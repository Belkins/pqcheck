package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyCertPublicKey_StrictRsa3072VsRsa2048(t *testing.T) {
	key2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa 2048: %v", err)
	}
	alg, bits, eccFlag, interimSafe := ClassifyCertPublicKey(&x509.Certificate{PublicKey: &key2048.PublicKey})
	if alg != "RSA 2048" || bits != 2048 || eccFlag || interimSafe {
		t.Fatalf("RSA 2048 got (%q, %d, ecc=%t, safe=%t), want (RSA 2048, 2048, false, false)", alg, bits, eccFlag, interimSafe)
	}
	if !IsLegacyRsa2048(alg, bits) {
		t.Fatalf("expected IsLegacyRsa2048=true for RSA 2048")
	}

	key3072, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatalf("generate rsa 3072: %v", err)
	}
	alg, bits, eccFlag, interimSafe = ClassifyCertPublicKey(&x509.Certificate{PublicKey: &key3072.PublicKey})
	if alg != "RSA 3072" || bits != 3072 || eccFlag || !interimSafe {
		t.Fatalf("RSA 3072 got (%q, %d, ecc=%t, safe=%t), want (RSA 3072, 3072, false, true)", alg, bits, eccFlag, interimSafe)
	}

	ec384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate p384: %v", err)
	}
	alg, bits, eccFlag, interimSafe = ClassifyCertPublicKey(&x509.Certificate{PublicKey: &ec384.PublicKey})
	if alg != "ECDSA P-384" || bits != 384 || eccFlag || !interimSafe {
		t.Fatalf("P-384 got (%q, %d, ecc=%t, safe=%t), want (ECDSA P-384, 384, false, true)", alg, bits, eccFlag, interimSafe)
	}
}

func TestEvaluateGrade_Rsa2048Cap_IntermediateChain_MiddleboxDrop(t *testing.T) {
	// 1. RSA 2048 + Hybrid PQ + HSTS -> A- (93), NOT strict Grade A
	g, sc, headline, notes := EvaluateGrade("rsa2048.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519MLKEM768",
		HybridPqSupported:  true,
		HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:  "RSA 2048",
		LeafCertKeyBits:    2048,
		LeafNsa256EccFlag:  false,
		LeafNsaInterimSafe: false,
		LeafRsa2048Legacy:  true,
		HstsPresent:        true,
	}, nil)
	if g != "A-" || sc != 93 {
		t.Fatalf("Hybrid PQ + RSA 2048 got (%s, %d), want (A-, 93)", g, sc)
	}
	if !strings.Contains(headline, "RSA 2048") || !strings.Contains(strings.Join(notes, " "), "CNSA 2.0") {
		t.Fatalf("expected RSA 2048 CNSA 2.0 interim note; headline=%q notes=%v", headline, notes)
	}

	// 2. RSA 3072 + Hybrid PQ + HSTS + P-256 intermediate -> Grade A with intermediate chain note & 2pt deduction
	g, sc, _, notes = EvaluateGrade("chain.example", TlsProbeResult{
		Reachable:                 true,
		TlsVersion:                "TLS 1.3",
		NegotiatedGroup:           "X25519MLKEM768",
		HybridPqSupported:         true,
		HybridPqStandard:          "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:         "RSA 3072",
		LeafCertKeyBits:           3072,
		LeafNsaInterimSafe:        true,
		ChainAlgorithms:           []string{"RSA 3072", "ECDSA P-256"},
		IntermediateNsa256EccFlag: true,
		HstsPresent:               true,
	}, nil)
	if g != "A" || sc != 96 {
		t.Fatalf("Hybrid PQ + RSA 3072 + P-256 intermediate got (%s, %d), want (A, 96)", g, sc)
	}
	if !strings.Contains(strings.Join(notes, " "), "Intermediate certificate chain") {
		t.Fatalf("expected intermediate chain finding note, got %v", notes)
	}

	// 3. Middlebox PQ ClientHello drop -> surfaces warning note & tailored remediation snippet
	mbTls := TlsProbeResult{
		Reachable:         true,
		TlsVersion:        "TLS 1.3",
		NegotiatedGroup:   "X25519",
		HybridPqSupported: false,
		LeafCertAlgorithm: "RSA 2048",
		LeafCertKeyBits:   2048,
		LeafRsa2048Legacy: true,
		MiddleboxPqDrop:   true,
		MiddleboxPqError:  "PQ ClientHello timed out (likely middlebox TCP fragmentation drop)",
	}
	g, _, _, notes = EvaluateGrade("middlebox.example", mbTls, nil)
	if g != "C" {
		t.Fatalf("middlebox classical fallback got grade %s, want C", g)
	}
	if !strings.Contains(strings.Join(notes, " "), "Middlebox PQ ClientHello drop detected") {
		t.Fatalf("expected middlebox drop note, got %v", notes)
	}
	snippets := BuildRemediationSnippets("middlebox.example", mbTls, nil)
	foundMb := false
	for _, s := range snippets {
		if s.ID == "middlebox-pq-clienthello-drop" {
			foundMb = true
		}
	}
	if !foundMb {
		t.Fatalf("expected middlebox-pq-clienthello-drop remediation snippet, got %+v", snippets)
	}
}

func TestSingleflightCoalescing_ConcurrentScans(t *testing.T) {
	srv := NewProbeServer(filepath.Join(t.TempDir(), "missing.json"))
	srv.ogCacheDir = t.TempDir()

	var calls atomic.Int32
	gate := make(chan struct{})
	srv.scanFn = func(ctx context.Context, spec TargetSpec, probeSsh, probeMx, mxStarttls bool) (PqcEndpointResult, error) {
		calls.Add(1)
		<-gate
		return PqcEndpointResult{
			Domain:    spec.Domain,
			ScannedAt: time.Now().UTC().Format(time.RFC3339),
			Grade:     "A-",
			Score:     93,
			Headline:  "Hybrid PQ live",
			Tls: TlsProbeResult{
				Reachable:         true,
				TlsVersion:        "TLS 1.3",
				NegotiatedGroup:   "X25519MLKEM768",
				HybridPqSupported: true,
				LeafCertAlgorithm: "RSA 2048",
				LeafRsa2048Legacy: true,
				EdgeProvider:      "Cloudflare",
				HstsPresent:       true,
			},
		}, nil
	}

	h := srv.Routes()
	const workers = 15
	var wg sync.WaitGroup
	errs := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodGet, "/api/scan?domain=coalesce.example", nil)
			req.RemoteAddr = fmt.Sprintf("203.0.113.%d:40000", 10+idx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("worker %d status=%d body=%s", idx, rec.Code, rec.Body.String())
			}
		}(i)
	}

	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected singleflight to coalesce %d concurrent requests into 1 dial, got %d", workers, got)
	}
}

func TestBoundedScanCache_LRUAndTTLEviction(t *testing.T) {
	now := time.Date(2026, 12, 3, 18, 0, 0, 0, time.UTC)
	c := NewBoundedScanCache(3, 5*time.Minute)
	c.nowFunc = func() time.Time { return now }

	c.Set("k1", PqcEndpointResult{Domain: "d1.example"})
	c.Set("k2", PqcEndpointResult{Domain: "d2.example"})
	c.Set("k3", PqcEndpointResult{Domain: "d3.example"})
	if c.Len() != 3 {
		t.Fatalf("len=%d, want 3", c.Len())
	}

	// Touch k1 so k2 becomes least-recently-used
	if _, ok := c.Get("k1"); !ok {
		t.Fatal("expected k1 hit")
	}

	// Inserting k4 must evict k2
	c.Set("k4", PqcEndpointResult{Domain: "d4.example"})
	if c.Len() != 3 {
		t.Fatalf("len=%d after eviction, want 3", c.Len())
	}
	if _, ok := c.Get("k2"); ok {
		t.Fatal("expected k2 to be evicted as LRU")
	}
	if _, ok := c.Get("k1"); !ok {
		t.Fatal("expected k1 to remain in cache")
	}

	// Advance clock past TTL -> EvictExpired clears all
	now = now.Add(6 * time.Minute)
	if evicted := c.EvictExpired(); evicted != 3 {
		t.Fatalf("EvictExpired()=%d, want 3", evicted)
	}
	if c.Len() != 0 {
		t.Fatalf("len=%d after TTL sweep, want 0", c.Len())
	}
}

func TestScanRateLimitAndFreshCooldown(t *testing.T) {
	srv := NewProbeServer(filepath.Join(t.TempDir(), "missing.json"))
	srv.scanFn = func(ctx context.Context, spec TargetSpec, probeSsh, probeMx, mxStarttls bool) (PqcEndpointResult, error) {
		return PqcEndpointResult{Domain: spec.Domain, Grade: "A", Score: 98, Tls: TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", HybridPqSupported: true}}, nil
	}
	h := srv.Routes()

	// 1. Fresh cooldown: first fresh=1 succeeds, immediate second returns 429 with Retry-After
	req1 := httptest.NewRequest(http.MethodGet, "/api/scan?domain=cool.example&fresh=1", nil)
	req1.RemoteAddr = "198.51.100.10:12345"
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first fresh=1 status=%d, want 200", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/scan?domain=cool.example&fresh=1", nil)
	req2.RemoteAddr = "198.51.100.11:12345" // even from a different IP, per-domain fresh cooldown protects target!
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests || rec2.Header().Get("Retry-After") == "" {
		t.Fatalf("second fresh=1 status=%d retryAfter=%q, want 429 with Retry-After", rec2.Code, rec2.Header().Get("Retry-After"))
	}

	// 2. Per-IP scan rate limit (20 live scans/min -> 21st returns 429)
	for i := 1; i <= 21; i++ {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/scan?domain=d%d.example", i), nil)
		req.RemoteAddr = "203.0.113.99:44444"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if i <= 20 && rec.Code != http.StatusOK {
			t.Fatalf("scan %d status=%d, want 200", i, rec.Code)
		}
		if i == 21 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("scan 21 status=%d, want 429", rec.Code)
		}
	}
}

func TestExtractClientIP_RightmostNonPrivateAndVercelHeader(t *testing.T) {
	// Spoofed leftmost X-Forwarded-For MUST NOT be trusted over rightmost non-private hop
	req := httptest.NewRequest(http.MethodGet, "/api/scan", nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.55, 10.0.0.2, 100.64.0.5")
	if got := extractClientIP(req); got != "203.0.113.55" {
		t.Fatalf("extractClientIP spoofed XFF = %q, want 203.0.113.55", got)
	}

	// X-Vercel-Forwarded-For overrides X-Forwarded-For
	req2 := httptest.NewRequest(http.MethodGet, "/api/scan", nil)
	req2.Header.Set("X-Forwarded-For", "1.1.1.1")
	req2.Header.Set("X-Vercel-Forwarded-For", "198.51.100.88")
	if got := extractClientIP(req2); got != "198.51.100.88" {
		t.Fatalf("extractClientIP X-Vercel-Forwarded-For = %q, want 198.51.100.88", got)
	}
}

func TestLeadsAPI_BoundedTailReadAndSprintDepositPlan(t *testing.T) {
	srv, leadsFile := newTestLeadServer(t, "admin-tok", "")
	// Write 1,050 lines directly to verify bounded 1,000-record tail cap
	var buf bytes.Buffer
	for i := 1; i <= 1050; i++ {
		rec := LeadRecord{
			ID:        fmt.Sprintf("pq-20261203-%04d", i),
			CreatedAt: "2026-12-03T18:00:00Z",
			Email:     fmt.Sprintf("user%d@example.com", i),
			Plan:      "sprint-deposit",
		}
		b, _ := json.Marshal(rec)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(leadsFile, buf.Bytes(), 0o600); err != nil {
		t.Fatalf("write leads: %v", err)
	}

	records, err := srv.leads.readRecords()
	if err != nil {
		t.Fatalf("readRecords: %v", err)
	}
	if len(records) != maxLeadsReturnCount {
		t.Fatalf("readRecords returned %d records, want capped %d", len(records), maxLeadsReturnCount)
	}
	if records[0].ID != "pq-20261203-0051" || records[len(records)-1].ID != "pq-20261203-1050" {
		t.Fatalf("expected trailing 1000 records (0051..1050), got %s..%s", records[0].ID, records[len(records)-1].ID)
	}

	// Verify POST /api/leads accepts sprint-deposit cleanly
	req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(`{"email":"cto@example.com","plan":"sprint-deposit","domain":"api.example.com"}`))
	req.RemoteAddr = "203.0.113.70:4444"
	rec := httptest.NewRecorder()
	srv.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("sprint-deposit POST status=%d body=%s, want 201", rec.Code, rec.Body.String())
	}
}

func TestIndexEndpoint_PreGzippedAndETag304(t *testing.T) {
	snap := BuildIndexSnapshot([]PqcEndpointResult{
		{
			Domain:   "proton.me",
			Grade:    "A",
			Score:    98,
			Headline: "Hybrid PQ live + RSA 4096",
			Tls: TlsProbeResult{
				Reachable:          true,
				TlsVersion:         "TLS 1.3",
				NegotiatedGroup:    "X25519MLKEM768",
				HybridPqSupported:  true,
				LeafCertAlgorithm:  "RSA 4096",
				LeafNsaInterimSafe: true,
				EdgeProvider:       "Custom / Unknown",
				HstsPresent:        true,
			},
		},
	}, "2026-12-03")
	tmpIdx := filepath.Join(t.TempDir(), "index.json")
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(tmpIdx, raw, 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}

	srv := NewProbeServer(tmpIdx)
	h := srv.Routes()

	// 1. Gzip request returns Content-Encoding: gzip + ETag
	req := httptest.NewRequest(http.MethodGet, "/api/index", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/index status=%d, want 200", rec.Code)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected ETag and gzip header; etag=%q encoding=%q", etag, rec.Header().Get("Content-Encoding"))
	}
	gzr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("invalid gzip body: %v", err)
	}
	unzipped, err := io.ReadAll(gzr)
	_ = gzr.Close()
	if err != nil || !bytes.Contains(unzipped, []byte("proton.me")) {
		t.Fatalf("unzipped body invalid: err=%v len=%d", err, len(unzipped))
	}

	// 2. Conditional GET with matching ETag returns 304 Not Modified
	req304 := httptest.NewRequest(http.MethodGet, "/api/index", nil)
	req304.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, req304)
	if rec304.Code != http.StatusNotModified {
		t.Fatalf("conditional GET status=%d, want 304", rec304.Code)
	}
}

func TestOG_Badge_RenderShare_AndSSRFReject(t *testing.T) {
	pqSsh := "mlkem768x25519-sha256"
	snap := BuildIndexSnapshot([]PqcEndpointResult{
		{
			Domain:    "github.com",
			ScannedAt: "2026-12-03T18:27:55Z",
			Grade:     "D",
			Score:     44,
			Headline:  "Classical X25519 only (HNDL exposed) + NSA-flagged ECDSA P-256 leaf cert",
			Tls: TlsProbeResult{
				Reachable:         true,
				TlsVersion:        "TLS 1.3",
				NegotiatedGroup:   "X25519",
				HybridPqSupported: false,
				LeafCertAlgorithm: "ECDSA P-256",
				LeafNsa256EccFlag: true,
				EdgeProvider:      "Custom / Unknown",
				HstsPresent:       true,
			},
			Ssh: &SshProbeResult{
				Probed:      true,
				Reachable:   true,
				HybridPqKex: &pqSsh,
			},
		},
	}, "2026-12-03")
	tmpDir := t.TempDir()
	tmpIdx := filepath.Join(tmpDir, "index.json")
	raw, _ := json.Marshal(snap)
	_ = os.WriteFile(tmpIdx, raw, 0o644)

	srv := NewProbeServer(tmpIdx)
	srv.ogCacheDir = filepath.Join(tmpDir, "og-cache")
	_ = os.MkdirAll(srv.ogCacheDir, 0o755)
	h := srv.Routes()

	// 1. /og/github.com.png -> valid 1200x630 PNG
	recOG := httptest.NewRecorder()
	h.ServeHTTP(recOG, httptest.NewRequest(http.MethodGet, "/og/github.com.png", nil))
	if recOG.Code != http.StatusOK || recOG.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("/og/github.com.png status=%d ct=%q", recOG.Code, recOG.Header().Get("Content-Type"))
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(recOG.Body.Bytes()))
	if err != nil {
		t.Fatalf("png.DecodeConfig failed: %v", err)
	}
	if cfg.Width != 1200 || cfg.Height != 630 {
		t.Fatalf("OG PNG dimensions = %dx%d, want 1200x630", cfg.Width, cfg.Height)
	}

	// Verify disk cache file written
	entries, _ := os.ReadDir(srv.ogCacheDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 cached OG PNG file on disk, got %d", len(entries))
	}

	// Also verify /api/og?domain=github.com
	recApiOG := httptest.NewRecorder()
	h.ServeHTTP(recApiOG, httptest.NewRequest(http.MethodGet, "/api/og?domain=github.com", nil))
	if recApiOG.Code != http.StatusOK || recApiOG.Header().Get("Content-Type") != "image/png" {
		t.Fatalf("/api/og status=%d ct=%q", recApiOG.Code, recApiOG.Header().Get("Content-Type"))
	}

	// 2. /api/badge/github.com.svg -> valid SVG
	recBadge := httptest.NewRecorder()
	h.ServeHTTP(recBadge, httptest.NewRequest(http.MethodGet, "/api/badge/github.com.svg", nil))
	if recBadge.Code != http.StatusOK || !strings.Contains(recBadge.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("/api/badge status=%d ct=%q", recBadge.Code, recBadge.Header().Get("Content-Type"))
	}
	svgBody := recBadge.Body.String()
	if !strings.HasPrefix(svgBody, "<svg ") || !strings.Contains(svgBody, "PQCheck") || !strings.Contains(svgBody, "D · Classical") {
		t.Fatalf("unexpected badge SVG: %s", svgBody)
	}

	// 3. /r/github.com -> HTML with OG meta tags + twitter card + instant redirect
	recR := httptest.NewRecorder()
	h.ServeHTTP(recR, httptest.NewRequest(http.MethodGet, "/r/github.com", nil))
	if recR.Code != http.StatusOK || !strings.Contains(recR.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("/r/github.com status=%d ct=%q", recR.Code, recR.Header().Get("Content-Type"))
	}
	htmlBody := recR.Body.String()
	for _, want := range []string{
		`property="og:title"`,
		`property="og:description"`,
		`property="og:image" content="https://pqcheck.vercel.app/og/github.com.png"`,
		`name="twitter:card" content="summary_large_image"`,
		`window.location.replace("/?domain=github.com")`,
	} {
		if !strings.Contains(htmlBody, want) {
			t.Fatalf("/r/github.com HTML missing %q", want)
		}
	}

	// 4. SSRF rejections across all 3 new routes MUST return 400
	for _, path := range []string{
		"/og/127.0.0.1.png",
		"/api/og?domain=169.254.169.254",
		"/api/badge/localhost.svg",
		"/r/metadata.google.internal",
		"/r/10.0.0.1",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("SSRF path %s status=%d, want 400 (body=%s)", path, rec.Code, rec.Body.String())
		}
	}
}

func TestLoadTargets_ExternalJSON(t *testing.T) {
	targets, err := LoadTargets("../data/targets.json")
	if err != nil {
		t.Fatalf("LoadTargets(../data/targets.json) failed: %v", err)
	}
	if len(targets) < 250 {
		t.Fatalf("loaded %d targets, want >= 250", len(targets))
	}
}
