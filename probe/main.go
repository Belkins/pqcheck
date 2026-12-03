package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultPort        = "4322"
	defaultScanTimeout = 6 * time.Second
	maxConcurrentScans = 16
	cacheTTL           = 5 * time.Minute
)

type cacheEntry struct {
	result    PqcEndpointResult
	expiresAt time.Time
}

type ProbeServer struct {
	indexPath string
	leads     *LeadStore
	sem       chan struct{}
	mu        sync.RWMutex
	cache     map[string]cacheEntry
}

func NewProbeServer(indexPath string) *ProbeServer {
	return &ProbeServer{
		indexPath: indexPath,
		leads: NewLeadStore(
			os.Getenv("PQCHECK_LEADS_PATH"),
			os.Getenv("PQCHECK_ADMIN_TOKEN"),
			os.Getenv("PQCHECK_LEAD_WEBHOOK_URL"),
		),
		sem:   make(chan struct{}, maxConcurrentScans),
		cache: make(map[string]cacheEntry),
	}
}

// ScanEndpoint runs a full live, SSRF-safe probe of a single target hostname.
func ScanEndpoint(ctx context.Context, spec TargetSpec, probeSsh bool, probeMx bool, mxStarttls bool) (PqcEndpointResult, error) {
	domain, err := NormalizeAndValidateDomain(spec.Domain)
	if err != nil {
		return PqcEndpointResult{}, err
	}

	scanCtx, cancel := context.WithTimeout(ctx, defaultScanTimeout)
	defer cancel()

	ip, err := ResolveSafeIP(scanCtx, domain)
	if err != nil {
		return PqcEndpointResult{}, err
	}

	var (
		tlsRes TlsProbeResult
		sshRes *SshProbeResult
		mxRes  *MxProbeResult
		wg     sync.WaitGroup
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		tlsRes = ProbeTls(scanCtx, domain, ip)
	}()

	if probeSsh {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := ProbeSsh(scanCtx, ip)
			sshRes = &r
		}()
	}

	if probeMx {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := ProbeMx(scanCtx, domain, mxStarttls)
			mxRes = &r
		}()
	}

	wg.Wait()

	grade, score, headline, notes := EvaluateGrade(domain, tlsRes, sshRes)
	remediation := BuildRemediationSnippets(domain, tlsRes, sshRes)

	return PqcEndpointResult{
		Domain:       domain,
		DisplayName:  spec.DisplayName,
		Category:     spec.Category,
		ScannedAt:    time.Now().UTC().Format(time.RFC3339),
		ResolvedIp:   ip.String(),
		Grade:        grade,
		Score:        score,
		Headline:     headline,
		NsaDec2Notes: notes,
		Tls:          tlsRes,
		Ssh:          sshRes,
		Mx:           mxRes,
		Remediation:  remediation,
	}, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	if payload == nil {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func (s *ProbeServer) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/index", s.handleIndex)
	mux.HandleFunc("/api/scan", s.handleScan)
	mux.HandleFunc("/api/leads", s.handleLeads)
	return mux
}

func (s *ProbeServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"engineVersion": EngineVersion,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *ProbeServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	raw, err := os.ReadFile(s.indexPath)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "pre-scanned index snapshot unavailable",
		})
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *ProbeServer) handleScan(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	rawDomain := r.URL.Query().Get("domain")
	domain, err := NormalizeAndValidateDomain(rawDomain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	probeSsh := r.URL.Query().Get("ssh") == "1" || strings.EqualFold(r.URL.Query().Get("ssh"), "true")
	probeMx := r.URL.Query().Get("mx") == "1" || strings.EqualFold(r.URL.Query().Get("mx"), "true")
	fresh := r.URL.Query().Get("fresh") == "1"

	cacheKey := fmt.Sprintf("%s|ssh=%t|mx=%t", domain, probeSsh, probeMx)
	if !fresh {
		s.mu.RLock()
		if ent, ok := s.cache[cacheKey]; ok && time.Now().Before(ent.expiresAt) {
			s.mu.RUnlock()
			writeJSON(w, http.StatusOK, ent.result)
			return
		}
		s.mu.RUnlock()
	}

	// Acquire bounded concurrency slot
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-r.Context().Done():
		writeJSON(w, http.StatusRequestTimeout, map[string]string{"error": "request canceled"})
		return
	case <-time.After(3 * time.Second):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "probe queue saturated; retry shortly"})
		return
	}

	result, err := ScanEndpoint(r.Context(), TargetSpec{Domain: domain}, probeSsh, probeMx, false)
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "SSRF guard") || strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "invalid") {
			status = http.StatusBadRequest
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	s.mu.Lock()
	s.cache[cacheKey] = cacheEntry{
		result:    result,
		expiresAt: time.Now().Add(cacheTTL),
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, result)
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func BuildIndexSnapshot(endpoints []PqcEndpointResult, snapshotDate string) SaasIndexSnapshot {
	summary := SaasIndexSummary{
		TotalScanned:         len(endpoints),
		SshHttpsSplitDomains: []string{},
		GradeDistribution: map[string]int{
			"A":  0,
			"A-": 0,
			"B":  0,
			"C":  0,
			"D":  0,
			"F":  0,
		},
		CategoryStats: map[string]CategoryStat{},
	}

	for _, ep := range endpoints {
		summary.GradeDistribution[ep.Grade]++

		cat := ep.Category
		if cat == "" {
			cat = "Other"
		}
		cs := summary.CategoryStats[cat]
		cs.Total++

		if ep.Tls.Reachable {
			summary.ReachableCount++
			cs.Reachable++
			if ep.Tls.HybridPqSupported {
				summary.HybridPqCount++
				cs.HybridPq++
			} else {
				summary.ClassicalOnlyCount++
			}
			if ep.Tls.LeafNsa256EccFlag {
				summary.Nsa256EccLeafCount++
				cs.Nsa256EccLeaf++
			}
		}

		if ep.Ssh != nil && ep.Ssh.Probed && ep.Ssh.Reachable {
			summary.SshProbedCount++
			if ep.Ssh.HybridPqKex != nil {
				summary.SshHybridPqCount++
				if ep.Tls.Reachable && !ep.Tls.HybridPqSupported {
					summary.SshHttpsSplitDomains = append(summary.SshHttpsSplitDomains, ep.Domain)
				}
			}
		}

		summary.CategoryStats[cat] = cs
	}

	denom := float64(summary.ReachableCount)
	if denom > 0 {
		summary.HybridPqPercent = round1(100 * float64(summary.HybridPqCount) / denom)
		summary.Nsa256EccLeafPercent = round1(100 * float64(summary.Nsa256EccLeafCount) / denom)
		summary.ClassicalOnlyPercent = round1(100 * float64(summary.ClassicalOnlyCount) / denom)
	}

	sort.Strings(summary.SshHttpsSplitDomains)

	return SaasIndexSnapshot{
		SchemaVersion: "1.0.0",
		SnapshotDate:  snapshotDate,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		EngineVersion: EngineVersion,
		MethodologyNote: "Primary live TLS 1.3 probes via Go 1.26 crypto/tls offering X25519MLKEM768 (RFC 10024), SecP256r1MLKEM768, and SecP384r1MLKEM1024 first with classical fallback, plus RFC 4253 SSH KEXINIT parsing on developer git hosts. Leaf cert ECDSA P-256 / Ed25519 keys are flagged per the Dec 2, 2026 NSA PQC advisory inventory rules (RSA 2048/3072+ and ECDSA P-384/P-521 treated as NSA interim stopgaps pending WebPKI ML-DSA / Merkle Tree Certificates).",
		Summary:       summary,
		Endpoints:     endpoints,
	}
}

func runBatchScan(outPath string, workers int) error {
	log.Printf("Starting live PQCheck scan of %d endpoints with %d workers...", len(CuratedTopSaasTargets), workers)

	results := make([]PqcEndpointResult, len(CuratedTopSaasTargets))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, target := range CuratedTopSaasTargets {
		wg.Add(1)
		go func(idx int, spec TargetSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res, err := ScanEndpoint(context.Background(), spec, spec.ProbeSsh, true, false)
			if err != nil {
				// Record honest unreachable entry if DNS or handshake failed
				results[idx] = PqcEndpointResult{
					Domain:      spec.Domain,
					DisplayName: spec.DisplayName,
					Category:    spec.Category,
					ScannedAt:   time.Now().UTC().Format(time.RFC3339),
					Grade:       "F",
					Score:       0,
					Headline:    "Endpoint unreachable during live scan",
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
					Remediation: BuildRemediationSnippets(spec.Domain, TlsProbeResult{EdgeProvider: "Custom / Unknown"}, nil),
				}
				log.Printf("  [%3d/%d] %-28s -> ERR (%v)", idx+1, len(CuratedTopSaasTargets), spec.Domain, err)
				return
			}
			results[idx] = res
			sshTag := ""
			if res.Ssh != nil && res.Ssh.Reachable {
				kex := "classical"
				if res.Ssh.HybridPqKex != nil {
					kex = *res.Ssh.HybridPqKex
				}
				sshTag = fmt.Sprintf(" | SSH=%s", kex)
			}
			log.Printf("  [%3d/%d] %-28s -> %-2s | %-16s | %-12s | %s%s",
				idx+1, len(CuratedTopSaasTargets), res.Domain, res.Grade, res.Tls.NegotiatedGroup, res.Tls.LeafCertAlgorithm, res.Tls.EdgeProvider, sshTag)
		}(i, target)
	}

	wg.Wait()

	// Sort cleanly: highest score first, then domain A-Z
	sort.SliceStable(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		return results[i].Domain < results[j].Domain
	})

	snapshot := BuildIndexSnapshot(results, "2026-12-03")

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	f, err := os.Create(outPath)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(snapshot); err != nil {
		return err
	}

	log.Printf("Saved snapshot to %s", outPath)
	log.Printf("SUMMARY: %d scanned (%d reachable) | Hybrid PQ: %d (%.1f%%) | Classical-only HNDL: %d (%.1f%%) | NSA 256-bit ECC leaf: %d (%.1f%%) | SSH/HTTPS splits: %v",
		snapshot.Summary.TotalScanned,
		snapshot.Summary.ReachableCount,
		snapshot.Summary.HybridPqCount,
		snapshot.Summary.HybridPqPercent,
		snapshot.Summary.ClassicalOnlyCount,
		snapshot.Summary.ClassicalOnlyPercent,
		snapshot.Summary.Nsa256EccLeafCount,
		snapshot.Summary.Nsa256EccLeafPercent,
		snapshot.Summary.SshHttpsSplitDomains,
	)
	return nil
}

func main() {
	mode := flag.String("mode", "serve", "Mode: serve | scan-index")
	out := flag.String("out", "../data/saas-index-2026-12-03.json", "Output path for scan-index mode")
	workers := flag.Int("workers", 14, "Concurrent workers for scan-index mode")
	flag.Parse()

	if *mode == "scan-index" {
		if err := runBatchScan(*out, *workers); err != nil {
			log.Fatalf("scan-index failed: %v", err)
		}
		return
	}

	port := os.Getenv("PORT")
	if port == "" {
		port = defaultPort
	}
	indexPath := os.Getenv("PQCHECK_INDEX_PATH")
	if indexPath == "" {
		indexPath = "../data/saas-index-2026-12-03.json"
	}

	srv := NewProbeServer(indexPath)
	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("PQCheck probe API (%s) listening on http://127.0.0.1:%s (index=%s)", EngineVersion, port, indexPath)
	if err := httpSrv.ListenAndServe(); err != nil {
		log.Fatalf("server failed: %v", err)
	}
}
