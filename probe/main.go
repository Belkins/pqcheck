package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultPort         = "4322"
	defaultScanTimeout  = 6 * time.Second
	maxConcurrentScans  = 16
	cacheTTL            = 5 * time.Minute
	defaultPublicOrigin = "https://pqcheck.vercel.app"
)

type indexPayload struct {
	raw      []byte
	gzipped  []byte
	etag     string
	byDomain map[string]PqcEndpointResult
}

func loadIndexPayload(path string) (*indexPayload, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(raw)
	etag := fmt.Sprintf(`"%s"`, hex.EncodeToString(sum[:8]))

	var gzBuf bytes.Buffer
	gzw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := gzw.Write(raw); err != nil {
		_ = gzw.Close()
		return nil, err
	}
	if err := gzw.Close(); err != nil {
		return nil, err
	}

	byDomain := make(map[string]PqcEndpointResult, 128)
	var snap SaasIndexSnapshot
	if err := json.Unmarshal(raw, &snap); err == nil {
		for _, ep := range snap.Endpoints {
			byDomain[strings.ToLower(ep.Domain)] = ep
		}
	}

	return &indexPayload{
		raw:      raw,
		gzipped:  gzBuf.Bytes(),
		etag:     etag,
		byDomain: byDomain,
	}, nil
}

type ProbeServer struct {
	indexPath     string
	indexPayload  atomic.Pointer[indexPayload]
	leads         *LeadStore
	sem           chan struct{}
	cache         *BoundedScanCache
	flight        *SingleflightGroup[PqcEndpointResult]
	scanLimiter   *SlidingWindowLimiter
	freshCooldown *FreshCooldownTracker
	ogCacheDir    string
	origin        string
	scanFn        func(ctx context.Context, spec TargetSpec, probeSsh bool, probeMx bool, mxStarttls bool) (PqcEndpointResult, error)
}

func NewProbeServer(indexPath string) *ProbeServer {
	origin := strings.TrimSuffix(strings.TrimSpace(os.Getenv("PQCHECK_PUBLIC_ORIGIN")), "/")
	if origin == "" {
		origin = defaultPublicOrigin
	}
	srv := &ProbeServer{
		indexPath: indexPath,
		leads: NewLeadStore(
			os.Getenv("PQCHECK_LEADS_PATH"),
			os.Getenv("PQCHECK_ADMIN_TOKEN"),
			os.Getenv("PQCHECK_LEAD_WEBHOOK_URL"),
		),
		sem:           make(chan struct{}, maxConcurrentScans),
		cache:         NewBoundedScanCache(maxCacheEntries, cacheTTL),
		flight:        NewSingleflightGroup[PqcEndpointResult](),
		scanLimiter:   NewSlidingWindowLimiter(scanRateLimitMax, scanRateLimitWindow),
		freshCooldown: NewFreshCooldownTracker(freshRescanCooldown),
		ogCacheDir:    resolveOGCacheDir(),
		origin:        origin,
		scanFn:        ScanEndpoint,
	}
	if idx, err := loadIndexPayload(indexPath); err == nil {
		srv.indexPayload.Store(idx)
	}
	return srv
}

func (s *ProbeServer) publicOrigin() string {
	if s.origin != "" {
		return s.origin
	}
	return defaultPublicOrigin
}

func (s *ProbeServer) StartBackground(ctx context.Context) {
	s.cache.StartJanitor(ctx, cacheJanitorInterval)
}

func (s *ProbeServer) getIndexPayload() (*indexPayload, error) {
	if p := s.indexPayload.Load(); p != nil {
		return p, nil
	}
	p, err := loadIndexPayload(s.indexPath)
	if err != nil {
		return nil, err
	}
	s.indexPayload.Store(p)
	return p, nil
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
	mux.HandleFunc("/api/og", s.handleOG)
	mux.HandleFunc("/og/", s.handleOG)
	mux.HandleFunc("/api/badge", s.handleBadge)
	mux.HandleFunc("/api/badge/", s.handleBadge)
	mux.HandleFunc("/r/", s.handleRenderShare)
	return mux
}

func (s *ProbeServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"engineVersion": EngineVersion,
		"timestamp":     time.Now().UTC().Format(time.RFC3339),
	})
}

func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	cleanTarget := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for _, part := range strings.Split(ifNoneMatch, ",") {
		p := strings.TrimSpace(part)
		if p == "*" {
			return true
		}
		if strings.TrimPrefix(p, "W/") == cleanTarget {
			return true
		}
	}
	return false
}

func (s *ProbeServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	payload, err := s.getIndexPayload()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "pre-scanned index snapshot unavailable",
		})
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", payload.etag)
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if etagMatches(r.Header.Get("If-None-Match"), payload.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if strings.Contains(strings.ToLower(r.Header.Get("Accept-Encoding")), "gzip") && len(payload.gzipped) > 0 {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(payload.gzipped)
		}
		return
	}

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(payload.raw)
	}
}

type scanQueueFullError struct{}

func (scanQueueFullError) Error() string { return "probe queue saturated; retry shortly" }

func (s *ProbeServer) runCoalescedScan(ctx context.Context, r *http.Request, domain string, probeSsh, probeMx, fresh bool) (PqcEndpointResult, int, error) {
	cacheKey := fmt.Sprintf("%s|ssh=%t|mx=%t", domain, probeSsh, probeMx)

	if !fresh {
		if cached, ok := s.cache.Get(cacheKey); ok {
			return cached, http.StatusOK, nil
		}
	}

	clientIP := extractClientIP(r)
	if allowed, retrySec := s.scanLimiter.Allow(clientIP); !allowed {
		return PqcEndpointResult{}, http.StatusTooManyRequests, fmt.Errorf("scan rate limit exceeded (max %d live scans/min); retry in %ds", scanRateLimitMax, retrySec)
	}

	flightKey := cacheKey
	if fresh {
		flightKey += "|fresh"
	}

	result, _, err := s.flight.Do(ctx, flightKey, func() (PqcEndpointResult, error) {
		// Acquire bounded concurrency slot inside singleflight so coalesced waiters share 1 slot
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-time.After(3 * time.Second):
			return PqcEndpointResult{}, scanQueueFullError{}
		}

		// Detached timeout context so one client disconnect does not abort shared waiters
		scanCtx, cancel := context.WithTimeout(context.Background(), defaultScanTimeout)
		defer cancel()

		res, err := s.scanFn(scanCtx, TargetSpec{Domain: domain}, probeSsh, probeMx, false)
		if err != nil {
			return PqcEndpointResult{}, err
		}
		s.cache.Set(cacheKey, res)
		if probeSsh || probeMx {
			s.cache.Set(fmt.Sprintf("%s|ssh=false|mx=false", domain), res)
		}
		return res, nil
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return PqcEndpointResult{}, http.StatusRequestTimeout, errors.New("request canceled")
		}
		var qErr scanQueueFullError
		if errors.As(err, &qErr) {
			return PqcEndpointResult{}, http.StatusTooManyRequests, err
		}
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "SSRF guard") || strings.Contains(err.Error(), "blocked") || strings.Contains(err.Error(), "invalid") {
			status = http.StatusBadRequest
		}
		return PqcEndpointResult{}, status, err
	}

	return result, http.StatusOK, nil
}

// resolveEndpointForCard returns a cached index result, LRU scan result, or coalesced live scan
// for OG PNG cards, SVG badges, and /r/:domain SSR pages.
func (s *ProbeServer) resolveEndpointForCard(ctx context.Context, r *http.Request, domain string) (PqcEndpointResult, int, error) {
	if idx, err := s.getIndexPayload(); err == nil {
		if ep, ok := idx.byDomain[domain]; ok {
			return ep, http.StatusOK, nil
		}
	}
	if cached, ok := s.cache.Get(fmt.Sprintf("%s|ssh=false|mx=false", domain)); ok {
		return cached, http.StatusOK, nil
	}
	return s.runCoalescedScan(ctx, r, domain, false, false, false)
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

	if fresh {
		if allowed, retrySec := s.freshCooldown.CheckAndMark(domain); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retrySec))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": fmt.Sprintf("fresh rescan cooldown active (60s per domain); retry in %ds or omit fresh=1", retrySec),
			})
			return
		}
	}

	result, status, err := s.runCoalescedScan(r.Context(), r, domain, probeSsh, probeMx, fresh)
	if err != nil {
		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "60")
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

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
		MethodologyNote: "Primary live TLS 1.3 probes via Go 1.26 crypto/tls offering X25519MLKEM768 (RFC 10024), SecP256r1MLKEM768, and SecP384r1MLKEM1024 first with classical fallback (recording middleboxPqDrop when large PQ ClientHellos fail while classical succeeds), plus RFC 4253 SSH KEXINIT parsing and intermediate CA chain inspection. Strict Grade A requires hybrid PQ KEX + CNSA 2.0 interim-safe leaf (RSA >= 3072, ECDSA P-384/P-521, or ML-DSA) + HSTS; legacy RSA 2048 and Dec 2 NSA-flagged 256-bit ECC leaves (ECDSA P-256 / Ed25519) cap at Grade A-.",
		Summary:       summary,
		Endpoints:     endpoints,
	}
}

func runBatchScan(targetsPath, outPath string, workers int) error {
	targets, err := LoadTargets(targetsPath)
	if err != nil {
		return err
	}
	log.Printf("Starting live PQCheck scan of %d endpoints with %d workers (targets=%s)...", len(targets), workers, targetsPath)

	results := make([]PqcEndpointResult, len(targets))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup

	for i, target := range targets {
		wg.Add(1)
		go func(idx int, spec TargetSpec) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res, err := ScanEndpoint(context.Background(), spec, spec.ProbeSsh, true, false)
			if err != nil {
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
				log.Printf("  [%3d/%d] %-28s -> ERR (%v)", idx+1, len(targets), spec.Domain, err)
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
			mbTag := ""
			if res.Tls.MiddleboxPqDrop {
				mbTag = " | MIDDLEBOX_PQ_DROP"
			}
			log.Printf("  [%3d/%d] %-28s -> %-2s | %-16s | %-12s | %s%s%s",
				idx+1, len(targets), res.Domain, res.Grade, res.Tls.NegotiatedGroup, res.Tls.LeafCertAlgorithm, res.Tls.EdgeProvider, sshTag, mbTag)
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

	snapshotDate := time.Now().UTC().Format("2006-01-02")
	snapshot := BuildIndexSnapshot(results, snapshotDate)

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

	log.Printf("Saved snapshot (%s) to %s", snapshotDate, outPath)
	log.Printf("SUMMARY: %d scanned (%d reachable) | Hybrid PQ: %d (%.1f%%) | Classical-only HNDL: %d (%.1f%%) | NSA 256-bit ECC leaf: %d (%.1f%%) | Grades: %v | SSH/HTTPS splits: %v",
		snapshot.Summary.TotalScanned,
		snapshot.Summary.ReachableCount,
		snapshot.Summary.HybridPqCount,
		snapshot.Summary.HybridPqPercent,
		snapshot.Summary.ClassicalOnlyCount,
		snapshot.Summary.ClassicalOnlyPercent,
		snapshot.Summary.Nsa256EccLeafCount,
		snapshot.Summary.Nsa256EccLeafPercent,
		snapshot.Summary.GradeDistribution,
		snapshot.Summary.SshHttpsSplitDomains,
	)
	return nil
}

func main() {
	mode := flag.String("mode", "serve", "Mode: serve | scan-index")
	targetsPath := flag.String("targets", "../data/targets.json", "Target list JSON path for scan-index mode")
	out := flag.String("out", "../data/saas-index-2026-12-03.json", "Output path for scan-index mode")
	workers := flag.Int("workers", 14, "Concurrent workers for scan-index mode")
	flag.Parse()

	if *mode == "scan-index" {
		if envTargets := strings.TrimSpace(os.Getenv("PQCHECK_TARGETS_PATH")); envTargets != "" && *targetsPath == "../data/targets.json" {
			*targetsPath = envTargets
		}
		if err := runBatchScan(*targetsPath, *out, *workers); err != nil {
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	srv := NewProbeServer(indexPath)
	srv.StartBackground(ctx)

	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("PQCheck probe API (%s) listening on http://127.0.0.1:%s (index=%s, ogCache=%s)", EngineVersion, port, indexPath, srv.ogCacheDir)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		if err != nil {
			log.Fatalf("server failed: %v", err)
		}
	case <-ctx.Done():
		log.Printf("Received shutdown signal; draining active HTTP requests...")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown error: %v", err)
		}
		log.Printf("PQCheck probe API stopped cleanly.")
	}
}
