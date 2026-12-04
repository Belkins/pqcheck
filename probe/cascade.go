package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	maxCascadeBodyBytes    = 16 << 10 // 16 KiB
	maxCascadeDomains      = 25
	cascadeRateLimitMax    = 10
	cascadeRateLimitWindow = 1 * time.Minute
	cascadeConcurrency     = 8
)

type CascadeRequest struct {
	Company string   `json:"company,omitempty"`
	Domains []string `json:"domains"`
}

type VendorNudgeTemplate struct {
	Domain          string `json:"domain"`
	Grade           string `json:"grade"`
	TlsVersion      string `json:"tlsVersion"`
	NegotiatedGroup string `json:"negotiatedGroup"`
	EdgeProvider    string `json:"edgeProvider"`
	Subject         string `json:"subject"`
	Body            string `json:"body"`
}

type CascadeResponse struct {
	Company              string                `json:"company,omitempty"`
	ScannedAt            string                `json:"scannedAt"`
	TotalVendors         int                   `json:"totalVendors"`
	ReachableCount       int                   `json:"reachableCount"`
	HybridPqCount        int                   `json:"hybridPqCount"`
	HybridPqPercent      float64               `json:"hybridPqPercent"`
	StrictACount         int                   `json:"strictACount"`
	WeakestGrade         string                `json:"weakestGrade"`
	HndlExposedDomains   []string              `json:"hndlExposedDomains"`
	Nsa256EccLeafCount   int                   `json:"nsa256EccLeafCount"`
	Results              []PqcEndpointResult   `json:"results"`
	VendorNudgeTemplates []VendorNudgeTemplate `json:"vendorNudgeTemplates"`
}

func buildVendorNudge(company string, res PqcEndpointResult, origin string) VendorNudgeTemplate {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	if origin == "" {
		origin = defaultPublicOrigin
	}
	sender := "our security team"
	if company != "" {
		sender = company + "'s security team"
	}

	fixHint := "enabling RFC 10024 hybrid X25519MLKEM768 on your TLS 1.3 edge/load balancer"
	switch res.Tls.EdgeProvider {
	case "AWS ALB":
		fixHint = "updating your AWS ALB listener ssl_policy to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09 (avoiding Terraform's legacy 2016-08 default)"
	case "AWS CloudFront":
		fixHint = "setting CloudFront minimum_protocol_version to TLSv1.3_2025"
	case "NGINX":
		fixHint = "upgrading to OpenSSL 3.5+ and configuring ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1"
	case "Cloudflare":
		fixHint = "confirming TLS 1.3 is enabled at the zone level (Cloudflare negotiates X25519MLKEM768 by default)"
	}

	certNote := ""
	if res.Tls.LeafNsa256EccFlag {
		certNote = fmt.Sprintf("\n- Leaf certificate: %s (flagged under the Dec 2, 2026 NSA 256-bit ECC inventory; please confirm your interim P-384 / RSA-3072 or ML-DSA roadmap).", res.Tls.LeafCertAlgorithm)
	}

	subject := fmt.Sprintf("Post-Quantum TLS (X25519MLKEM768) Inquiry — %s ahead of Jan 1, 2027 CNSA 2.0", res.Domain)
	body := fmt.Sprintf(`Hi %s Security Team,

As part of %s third-party Harvest-Now-Decrypt-Later (HNDL) and CNSA 2.0 readiness review ahead of the January 1, 2027 acquisition milestone, we ran a passive external TLS probe on %s:

- Observed Grade: %s (%d/100)
- Negotiated Protocol / KEX: %s · %s (classical only — no RFC 10024 X25519MLKEM768)
- Detected Edge: %s%s
- Live Reproducible Scorecard: %s/r/%s

Could you share your target date for %s? Once enabled, we can re-verify automatically via the link above.

Best regards,
%s`,
		res.Domain,
		sender,
		res.Domain,
		res.Grade, res.Score,
		res.Tls.TlsVersion, res.Tls.NegotiatedGroup,
		res.Tls.EdgeProvider,
		certNote,
		origin, res.Domain,
		fixHint,
		strings.ToUpper(sender[:1])+sender[1:],
	)

	return VendorNudgeTemplate{
		Domain:          res.Domain,
		Grade:           res.Grade,
		TlsVersion:      res.Tls.TlsVersion,
		NegotiatedGroup: res.Tls.NegotiatedGroup,
		EdgeProvider:    res.Tls.EdgeProvider,
		Subject:         subject,
		Body:            body,
	}
}

func (s *ProbeServer) probeDomainForBatch(ctx context.Context, domain string) PqcEndpointResult {
	// 1. O(1) hit against pre-scanned index
	if idx, err := s.getIndexPayload(); err == nil {
		if ep, ok := idx.byDomain[domain]; ok {
			return ep
		}
	}
	// 2. Bounded LRU scan cache hit
	cacheKey := fmt.Sprintf("%s|ssh=false|mx=false", domain)
	if cached, ok := s.cache.Get(cacheKey); ok {
		return cached
	}

	// 3. Coalesced live probe via SingleflightGroup + bounded semaphore
	res, _, err := s.flight.Do(ctx, cacheKey, func() (PqcEndpointResult, error) {
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-time.After(3 * time.Second):
			return PqcEndpointResult{}, scanQueueFullError{}
		}
		scanCtx, cancel := context.WithTimeout(context.Background(), defaultScanTimeout)
		defer cancel()
		r, err := s.scanFn(scanCtx, TargetSpec{Domain: domain}, false, false, false)
		if err != nil {
			return PqcEndpointResult{}, err
		}
		s.cache.Set(cacheKey, r)
		return r, nil
	})
	if err != nil {
		return PqcEndpointResult{
			Domain:    domain,
			ScannedAt: time.Now().UTC().Format(time.RFC3339),
			Grade:     "F",
			Score:     0,
			Headline:  "Endpoint unreachable during cascade probe",
			NsaDec2Notes: []string{
				fmt.Sprintf("Live probe failed: %v", err),
			},
			Tls: TlsProbeResult{
				Reachable:         false,
				Error:             err.Error(),
				TlsVersion:        "None",
				NegotiatedGroup:   "None",
				HybridPqStandard:  "None",
				LeafCertAlgorithm: "Unknown",
				LeafCertIssuer:    "Unknown",
				ChainAlgorithms:   []string{},
				EdgeProvider:      "Custom / Unknown",
			},
			Remediation: BuildRemediationSnippets(domain, TlsProbeResult{EdgeProvider: "Custom / Unknown"}, nil),
		}
	}
	return res
}

func (s *ProbeServer) handleCascade(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	clientIP := extractClientIP(r)
	if allowed, retrySec := s.cascadeLimiter.Allow(clientIP); !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": fmt.Sprintf("cascade scan rate limit exceeded (max %d/min); retry in %ds", cascadeRateLimitMax, retrySec),
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCascadeBodyBytes)
	defer r.Body.Close()

	var req CascadeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds 16KB limit"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}

	if len(req.Domains) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least 1 domain is required"})
		return
	}
	if len(req.Domains) > maxCascadeDomains {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("maximum %d domains allowed per cascade scan", maxCascadeDomains),
		})
		return
	}

	// Strictly validate & deduplicate EVERY domain before making any outbound connection
	seen := make(map[string]bool, len(req.Domains))
	cleanDomains := make([]string, 0, len(req.Domains))
	for _, raw := range req.Domains {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		d, err := NormalizeAndValidateDomain(trimmed)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": fmt.Sprintf("invalid/blocked domain %q: %v", trimmed, err),
			})
			return
		}
		if !seen[d] {
			seen[d] = true
			cleanDomains = append(cleanDomains, d)
		}
	}
	if len(cleanDomains) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "at least 1 valid domain is required"})
		return
	}

	company := sanitizeSingleLine(req.Company, 120)

	results := make([]PqcEndpointResult, len(cleanDomains))
	batchSem := make(chan struct{}, cascadeConcurrency)
	var wg sync.WaitGroup

	for i, d := range cleanDomains {
		wg.Add(1)
		go func(idx int, domain string) {
			defer wg.Done()
			batchSem <- struct{}{}
			defer func() { <-batchSem }()
			results[idx] = s.probeDomainForBatch(r.Context(), domain)
		}(i, d)
	}
	wg.Wait()

	resp := CascadeResponse{
		Company:              company,
		ScannedAt:            time.Now().UTC().Format(time.RFC3339),
		TotalVendors:         len(results),
		WeakestGrade:         "A",
		HndlExposedDomains:   []string{},
		Results:              results,
		VendorNudgeTemplates: []VendorNudgeTemplate{},
	}

	origin := s.publicOriginForRequest(r)
	weakestRank := 99

	for _, ep := range results {
		if rk := gradeRank(ep.Grade); rk < weakestRank {
			weakestRank = rk
			resp.WeakestGrade = ep.Grade
		}
		if ep.Grade == "A" {
			resp.StrictACount++
		}
		if ep.Tls.Reachable {
			resp.ReachableCount++
			if ep.Tls.HybridPqSupported {
				resp.HybridPqCount++
			} else {
				resp.HndlExposedDomains = append(resp.HndlExposedDomains, ep.Domain)
				resp.VendorNudgeTemplates = append(resp.VendorNudgeTemplates, buildVendorNudge(company, ep, origin))
			}
			if ep.Tls.LeafNsa256EccFlag {
				resp.Nsa256EccLeafCount++
			}
		} else {
			resp.HndlExposedDomains = append(resp.HndlExposedDomains, ep.Domain)
			resp.VendorNudgeTemplates = append(resp.VendorNudgeTemplates, buildVendorNudge(company, ep, origin))
		}
	}

	if resp.ReachableCount > 0 {
		resp.HybridPqPercent = round1(100 * float64(resp.HybridPqCount) / float64(resp.ReachableCount))
	}

	writeJSON(w, http.StatusOK, resp)
}
