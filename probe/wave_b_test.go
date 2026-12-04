package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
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

func newWaveBTestServer(t *testing.T, adminToken string) (*ProbeServer, string) {
	t.Helper()
	tmp := t.TempDir()
	idxPath := filepath.Join(tmp, "index.json")
	changesPath := filepath.Join(tmp, "changes.json")
	rssPath := filepath.Join(tmp, "changes.rss")
	histDir := filepath.Join(tmp, "history")

	pqSsh := "mlkem768x25519-sha256"
	snap := BuildIndexSnapshot([]PqcEndpointResult{
		{
			Domain:      "proton.me",
			DisplayName: "Proton",
			Category:    "Security & GRC",
			ScannedAt:   "2026-12-03T18:00:00Z",
			Grade:       "A",
			Score:       98,
			Headline:    "Hybrid PQ live + RSA 4096",
			Tls: TlsProbeResult{
				Reachable:          true,
				TlsVersion:         "TLS 1.3",
				NegotiatedGroup:    "X25519MLKEM768",
				HybridPqSupported:  true,
				HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
				LeafCertAlgorithm:  "RSA 4096",
				LeafCertKeyBits:    4096,
				LeafNsaInterimSafe: true,
				EdgeProvider:       "Custom / Unknown",
				HstsPresent:        true,
			},
		},
		{
			Domain:      "github.com",
			DisplayName: "GitHub",
			Category:    "DevTools",
			ScannedAt:   "2026-12-03T18:00:00Z",
			Grade:       "D",
			Score:       42,
			Headline:    "Classical X25519 only + ECDSA P-256",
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
		{
			Domain:      "stripe.com",
			DisplayName: "Stripe",
			Category:    "Payments & FinTech",
			ScannedAt:   "2026-12-03T18:00:00Z",
			Grade:       "D",
			Score:       44,
			Headline:    "Classical X25519 only + ECDSA P-256",
			Tls: TlsProbeResult{
				Reachable:         true,
				TlsVersion:        "TLS 1.3",
				NegotiatedGroup:   "X25519",
				HybridPqSupported: false,
				LeafCertAlgorithm: "ECDSA P-256",
				LeafNsa256EccFlag: true,
				EdgeProvider:      "NGINX",
				HstsPresent:       true,
			},
		},
	}, "2026-12-03")
	rawIdx, _ := json.MarshalIndent(snap, "", "  ")
	if err := os.WriteFile(idxPath, rawIdx, 0o644); err != nil {
		t.Fatalf("write index: %v", err)
	}

	t.Setenv("PQCHECK_SIGNING_KEY_PATH", filepath.Join(tmp, "ed25519.json"))
	t.Setenv("PQCHECK_TRUST_DIR", filepath.Join(tmp, "trust"))
	t.Setenv("PQCHECK_OG_CACHE_DIR", filepath.Join(tmp, "og"))
	t.Setenv("PQCHECK_CHANGES_PATH", changesPath)
	t.Setenv("PQCHECK_RSS_PATH", rssPath)
	t.Setenv("PQCHECK_HISTORY_DIR", histDir)
	t.Setenv("PQCHECK_ADMIN_TOKEN", adminToken)

	srv := NewProbeServer(idxPath)
	srv.scanFn = func(ctx context.Context, spec TargetSpec, probeSsh, probeMx, mxStarttls bool) (PqcEndpointResult, error) {
		return PqcEndpointResult{
			Domain:    spec.Domain,
			ScannedAt: time.Now().UTC().Format(time.RFC3339),
			Grade:     "A-",
			Score:     93,
			Headline:  "Hybrid PQ live · RSA 2048 legacy interim",
			Tls: TlsProbeResult{
				Reachable:         true,
				TlsVersion:        "TLS 1.3",
				NegotiatedGroup:   "X25519MLKEM768",
				HybridPqSupported: true,
				HybridPqStandard:  "RFC 10024 (X25519MLKEM768)",
				LeafCertAlgorithm: "RSA 2048",
				LeafCertKeyBits:   2048,
				LeafRsa2048Legacy: true,
				EdgeProvider:      "Cloudflare",
				HstsPresent:       true,
			},
		}, nil
	}
	return srv, tmp
}

func TestPulseDiff_AntiFlap_ChangesAPI_RSS_History_AndHotReload(t *testing.T) {
	pqSsh := "mlkem768x25519-sha256"
	prev := BuildIndexSnapshot([]PqcEndpointResult{
		{
			Domain: "github.com",
			Grade:  "D",
			Score:  42,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519", HybridPqSupported: false, LeafCertAlgorithm: "ECDSA P-256"},
			Ssh:    &SshProbeResult{Probed: true, Reachable: true, HybridPqKex: &pqSsh},
		},
		{
			Domain: "regress.example",
			Grade:  "A-",
			Score:  93,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", HybridPqSupported: true, LeafCertAlgorithm: "RSA 2048"},
		},
		{
			Domain: "flappy.example",
			Grade:  "D",
			Score:  44,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519", HybridPqSupported: false, LeafCertAlgorithm: "ECDSA P-256"},
		},
	}, "2026-12-02")

	curr := BuildIndexSnapshot([]PqcEndpointResult{
		{
			Domain: "github.com",
			Grade:  "A",
			Score:  98,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", HybridPqSupported: true, LeafCertAlgorithm: "RSA 3072"},
			Ssh:    &SshProbeResult{Probed: true, Reachable: true, HybridPqKex: &pqSsh},
		},
		{
			Domain: "regress.example",
			Grade:  "C",
			Score:  62,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519", HybridPqSupported: false, LeafCertAlgorithm: "RSA 2048"},
		},
		{
			Domain: "flappy.example",
			Grade:  "A-",
			Score:  91,
			Tls:    TlsProbeResult{Reachable: true, TlsVersion: "TLS 1.3", NegotiatedGroup: "X25519MLKEM768", HybridPqSupported: true, LeafCertAlgorithm: "ECDSA P-256"},
		},
	}, "2026-12-03")

	// Anti-flap verifier confirms github.com and regress.example, but flappy.example reverts on 2nd dial
	diff := ComputePulseDiff(&prev, curr, func(domain string, probeSsh bool) (PqcEndpointResult, error) {
		switch domain {
		case "github.com":
			return curr.Endpoints[0], nil
		case "regress.example":
			return curr.Endpoints[1], nil
		default:
			return prev.Endpoints[2], nil
		}
	})

	if len(diff.Upgraded) != 1 || diff.Upgraded[0].Domain != "github.com" || !diff.Upgraded[0].VerifiedTwice {
		t.Fatalf("expected github.com double-verified upgrade (flappy suppressed), got %+v", diff.Upgraded)
	}
	if len(diff.Regressed) != 1 || diff.Regressed[0].Domain != "regress.example" {
		t.Fatalf("expected regress.example regression, got %+v", diff.Regressed)
	}
	if len(diff.CertRotated) != 1 || diff.CertRotated[0].Domain != "github.com" {
		t.Fatalf("expected github.com cert rotation, got %+v", diff.CertRotated)
	}
	if len(diff.SshSplitResolved) != 1 || diff.SshSplitResolved[0].Domain != "github.com" {
		t.Fatalf("expected github.com sshSplitResolved, got %+v", diff.SshSplitResolved)
	}

	// Render & validate RSS XML
	rssBytes := RenderChangesRSS(diff, "https://pqcheck.vercel.app")
	var parsedRSS rssDocument
	if err := xml.Unmarshal(rssBytes, &parsedRSS); err != nil {
		t.Fatalf("invalid RSS XML: %v\n%s", err, string(rssBytes))
	}
	if parsedRSS.Version != "2.0" || len(parsedRSS.Channel.Items) < 3 {
		t.Fatalf("unexpected RSS items: version=%q count=%d", parsedRSS.Version, len(parsedRSS.Channel.Items))
	}

	// Verify HTTP routes: /api/changes, /api/changes.rss, /api/history, /api/admin/reload-index
	srv, tmp := newWaveBTestServer(t, "reload-secret")
	if _, err := WriteHistorySnapshot(filepath.Join(tmp, "history"), prev); err != nil {
		t.Fatalf("WriteHistorySnapshot: %v", err)
	}
	h := srv.Routes()

	recCh := httptest.NewRecorder()
	h.ServeHTTP(recCh, httptest.NewRequest(http.MethodGet, "/api/changes", nil))
	if recCh.Code != http.StatusOK {
		t.Fatalf("/api/changes status=%d", recCh.Code)
	}
	var chResp PulseChangesSnapshot
	if err := json.Unmarshal(recCh.Body.Bytes(), &chResp); err != nil || chResp.TotalTracked != 3 {
		t.Fatalf("unexpected /api/changes body: err=%v resp=%+v", err, chResp)
	}

	recRSS := httptest.NewRecorder()
	h.ServeHTTP(recRSS, httptest.NewRequest(http.MethodGet, "/api/changes.rss", nil))
	if recRSS.Code != http.StatusOK || !strings.Contains(recRSS.Header().Get("Content-Type"), "application/rss+xml") {
		t.Fatalf("/api/changes.rss status=%d ct=%q", recRSS.Code, recRSS.Header().Get("Content-Type"))
	}

	recHist := httptest.NewRecorder()
	h.ServeHTTP(recHist, httptest.NewRequest(http.MethodGet, "/api/history?domain=github.com", nil))
	if recHist.Code != http.StatusOK {
		t.Fatalf("/api/history status=%d", recHist.Code)
	}
	var histResp DomainHistoryResponse
	if err := json.Unmarshal(recHist.Body.Bytes(), &histResp); err != nil || len(histResp.Points) != 2 {
		t.Fatalf("expected 2 history points (Dec 2 + Dec 3), got err=%v resp=%+v", err, histResp)
	}

	// SSRF reject on /api/history
	recHistBad := httptest.NewRecorder()
	h.ServeHTTP(recHistBad, httptest.NewRequest(http.MethodGet, "/api/history?domain=127.0.0.1", nil))
	if recHistBad.Code != http.StatusBadRequest {
		t.Fatalf("/api/history SSRF status=%d, want 400", recHistBad.Code)
	}

	// Admin reload fail-closed (403) + authorized hot reload (200)
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodPost, "/api/admin/reload-index", nil))
	if recNoAuth.Code != http.StatusForbidden {
		t.Fatalf("unauth reload status=%d, want 403", recNoAuth.Code)
	}
	reqReload := httptest.NewRequest(http.MethodPost, "/api/admin/reload-index", nil)
	reqReload.Header.Set("Authorization", "Bearer reload-secret")
	recReload := httptest.NewRecorder()
	h.ServeHTTP(recReload, reqReload)
	if recReload.Code != http.StatusOK {
		t.Fatalf("authorized reload status=%d body=%s, want 200", recReload.Code, recReload.Body.String())
	}
}

func TestCascadeAPI_Batch_Cap25_AndSSRFReject(t *testing.T) {
	srv, _ := newWaveBTestServer(t, "")
	h := srv.Routes()

	// 1. Valid mixed cascade (cached index + live mock + dedupe)
	body := `{"company":"Acme Corp","domains":["proton.me","stripe.com","github.com","stripe.com","livevendor.example"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/cascade", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.10:50000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/cascade status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var resp CascadeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal cascade: %v", err)
	}
	if resp.TotalVendors != 4 || resp.HybridPqCount != 2 || resp.StrictACount != 1 || resp.WeakestGrade != "D" {
		t.Fatalf("unexpected cascade metrics: total=%d pq=%d strictA=%d weakest=%s",
			resp.TotalVendors, resp.HybridPqCount, resp.StrictACount, resp.WeakestGrade)
	}
	if len(resp.HndlExposedDomains) != 2 || len(resp.VendorNudgeTemplates) != 2 {
		t.Fatalf("expected 2 HNDL exposed & 2 nudge templates, got %d / %d", len(resp.HndlExposedDomains), len(resp.VendorNudgeTemplates))
	}
	if !strings.Contains(resp.VendorNudgeTemplates[0].Body, "X25519MLKEM768") {
		t.Fatalf("nudge body missing X25519MLKEM768 guidance: %s", resp.VendorNudgeTemplates[0].Body)
	}

	// 2. Reject >25 domains with 400
	tooMany := make([]string, 26)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("v%d.example.com", i+1)
	}
	overBody, _ := json.Marshal(CascadeRequest{Domains: tooMany})
	reqOver := httptest.NewRequest(http.MethodPost, "/api/cascade", bytes.NewReader(overBody))
	reqOver.RemoteAddr = "203.0.113.11:50000"
	recOver := httptest.NewRecorder()
	h.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusBadRequest {
		t.Fatalf(">25 domains status=%d, want 400", recOver.Code)
	}

	// 3. Reject SSRF inside domains list with 400
	ssrfBody := `{"domains":["proton.me","169.254.169.254"]}`
	reqSSRF := httptest.NewRequest(http.MethodPost, "/api/cascade", strings.NewReader(ssrfBody))
	reqSSRF.RemoteAddr = "203.0.113.12:50000"
	recSSRF := httptest.NewRecorder()
	h.ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusBadRequest {
		t.Fatalf("cascade SSRF status=%d, want 400", recSSRF.Code)
	}
}

func TestTrustPQC_JWKS_Ed25519Verify_ZeroEgressReject_AndSSR(t *testing.T) {
	srv, _ := newWaveBTestServer(t, "")
	h := srv.Routes()

	// 1. Fetch public Ed25519 JWKS
	recJWKS := httptest.NewRecorder()
	h.ServeHTTP(recJWKS, httptest.NewRequest(http.MethodGet, "/.well-known/pqcheck-jwks.json", nil))
	if recJWKS.Code != http.StatusOK {
		t.Fatalf("JWKS status=%d, want 200", recJWKS.Code)
	}
	var jwks JWKSResponse
	if err := json.Unmarshal(recJWKS.Body.Bytes(), &jwks); err != nil || len(jwks.Keys) != 1 {
		t.Fatalf("unexpected JWKS: err=%v body=%s", err, recJWKS.Body.String())
	}
	key := jwks.Keys[0]
	if key.Kty != "OKP" || key.Crv != "Ed25519" || key.Alg != "EdDSA" {
		t.Fatalf("unexpected JWK params: %+v", key)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(key.X)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		t.Fatalf("invalid JWK x bytes: err=%v len=%d", err, len(pubBytes))
	}

	// 2. Verify pre-seeded /api/trust/demo-pqcheck and /trust/demo-pqcheck
	recDemo := httptest.NewRecorder()
	h.ServeHTTP(recDemo, httptest.NewRequest(http.MethodGet, "/api/trust/demo-pqcheck", nil))
	if recDemo.Code != http.StatusOK {
		t.Fatalf("demo-pqcheck GET status=%d, want 200", recDemo.Code)
	}
	recDemoHTML := httptest.NewRecorder()
	h.ServeHTTP(recDemoHTML, httptest.NewRequest(http.MethodGet, "/trust/demo-pqcheck", nil))
	if recDemoHTML.Code != http.StatusOK || !strings.Contains(recDemoHTML.Body.String(), `window.location.replace("/?trust=demo-pqcheck")`) {
		t.Fatalf("/trust/demo-pqcheck SSR failed: status=%d", recDemoHTML.Code)
	}

	// 3. CRITICAL ZERO-EGRESS GUARD: reject ANY file/excerpt/path/snippet/findings key with 400!
	leaks := []string{
		`{"slug":"leak-1","companyName":"Leak","primaryDomain":"proton.me","zeroCbomNumbersOnly":{"countsByTier":{"P0":0},"file":"src/tls.go"}}`,
		`{"slug":"leak-2","companyName":"Leak","primaryDomain":"proton.me","zeroCbomNumbersOnly":{"nested":{"excerpt":"ssl_protocols TLSv1.2;"}}}`,
		`{"slug":"leak-3","companyName":"Leak","primaryDomain":"proton.me","zeroCbomNumbersOnly":{"findings":[{"ruleId":"ZC-P0"}]}}`,
		`{"slug":"leak-4","companyName":"Leak","primaryDomain":"proton.me","zeroCbomNumbersOnly":{"path":"/etc/nginx/nginx.conf"}}`,
	}
	for i, payload := range leaks {
		req := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(payload))
		req.RemoteAddr = fmt.Sprintf("203.0.113.%d:40000", 50+i)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("zero-egress leak case %d got status=%d, MUST reject with 400; body=%s", i+1, rec.Code, rec.Body.String())
		}
		if !strings.Contains(strings.ToLower(rec.Body.String()), "zero-egress") {
			t.Fatalf("expected zero-egress explanation, got %s", rec.Body.String())
		}
	}

	// 4. Create valid TrustPQC portal with clean --numbers-only ZeroCBOM digest & cryptographically verify Ed25519 signature!
	validBody := `{
		"slug": "acme-cloud",
		"companyName": "Acme Cloud Inc.",
		"primaryDomain": "proton.me",
		"extraDomains": ["app.acme.example"],
		"zeroCbomNumbersOnly": {
			"schemaVersion": "1.0.0",
			"tool": "zerocbom",
			"toolVersion": "0.2.0",
			"zeroEgress": true,
			"numbersOnly": true,
			"postureGrade": "A",
			"filesScanned": 42,
			"totalFindings": 3,
			"countsByTier": {"P0": 0, "P1": 0, "P2": 1, "SAFE": 2}
		}
	}`
	reqCreate := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(validBody))
	reqCreate.RemoteAddr = "203.0.113.80:40000"
	recCreate := httptest.NewRecorder()
	h.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("POST /api/trust status=%d body=%s, want 201", recCreate.Code, recCreate.Body.String())
	}

	var created struct {
		OK            bool             `json:"ok"`
		Slug          string           `json:"slug"`
		TrustURL      string           `json:"trustUrl"`
		VerifyJwksURL string           `json:"verifyJwksUrl"`
		Attestation   TrustAttestation `json:"attestation"`
		Profile       TrustProfile     `json:"profile"`
	}
	if err := json.Unmarshal(recCreate.Body.Bytes(), &created); err != nil {
		t.Fatalf("unmarshal create response: %v", err)
	}
	if !created.OK || created.Slug != "acme-cloud" || len(created.Profile.Questionnaire) != 14 {
		t.Fatalf("unexpected trust create response: ok=%t slug=%q qCount=%d", created.OK, created.Slug, len(created.Profile.Questionnaire))
	}

	// Verify Ed25519 signature against public key fetched from /.well-known/pqcheck-jwks.json
	sigBytes, err := base64.RawURLEncoding.DecodeString(created.Attestation.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), []byte(created.Attestation.CanonicalPayload), sigBytes) {
		t.Fatal("Ed25519 attestation signature FAILED verification against JWKS public key")
	}

	// Verify GET /api/trust/acme-cloud and GET /trust/acme-cloud
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, httptest.NewRequest(http.MethodGet, "/api/trust/acme-cloud", nil))
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /api/trust/acme-cloud status=%d, want 200", recGet.Code)
	}

	recShare := httptest.NewRecorder()
	h.ServeHTTP(recShare, httptest.NewRequest(http.MethodGet, "/trust/acme-cloud", nil))
	if recShare.Code != http.StatusOK {
		t.Fatalf("GET /trust/acme-cloud status=%d, want 200", recShare.Code)
	}
	shareBody := recShare.Body.String()
	for _, want := range []string{
		`property="og:image" content="https://pqcheck.vercel.app/og/proton.me.png"`,
		`name="twitter:card" content="summary_large_image"`,
		`window.location.replace("/?trust=acme-cloud")`,
	} {
		if !strings.Contains(shareBody, want) {
			t.Fatalf("/trust/acme-cloud HTML missing %q", want)
		}
	}

	// 404 on missing slug & 400 on invalid slug
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "/api/trust/nonexistent-org", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("missing slug status=%d, want 404", rec404.Code)
	}
	rec400 := httptest.NewRecorder()
	h.ServeHTTP(rec400, httptest.NewRequest(http.MethodGet, "/trust/bad_slug!", nil))
	if rec400.Code != http.StatusBadRequest {
		t.Fatalf("invalid slug status=%d, want 400", rec400.Code)
	}
}

func TestTrustPQC_RejectDuplicateSlugOverwriteAndConcurrentRace(t *testing.T) {
	srv, _ := newWaveBTestServer(t, "")
	h := srv.Routes()

	// 1. Sequential overwrite attempt MUST fail with 409 Conflict and preserve original owner
	firstReq := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(`{"slug":"locked-co","companyName":"Original Co","primaryDomain":"proton.me"}`))
	firstReq.RemoteAddr = "203.0.113.90:40000"
	firstRec := httptest.NewRecorder()
	h.ServeHTTP(firstRec, firstReq)
	if firstRec.Code != http.StatusCreated {
		t.Fatalf("initial create status=%d, want 201", firstRec.Code)
	}

	dupReq := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(`{"slug":"locked-co","companyName":"Attacker Co","primaryDomain":"github.com"}`))
	dupReq.RemoteAddr = "203.0.113.91:40000"
	dupRec := httptest.NewRecorder()
	h.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate slug overwrite status=%d body=%s, want 409", dupRec.Code, dupRec.Body.String())
	}

	// Verify original persisted profile is untouched
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/api/trust/locked-co", nil))
	var saved TrustProfile
	if err := json.Unmarshal(getRec.Body.Bytes(), &saved); err != nil {
		t.Fatalf("unmarshal saved profile: %v", err)
	}
	if saved.CompanyName != "Original Co" || saved.PrimaryDomain != "proton.me" {
		t.Fatalf("original profile was mutated: %+v", saved)
	}

	// 2. Concurrent race on the same fresh slug: exactly 1 gets 201, all others get 409
	const racers = 6
	var createdCount, conflictCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			body := fmt.Sprintf(`{"slug":"race-co","companyName":"Racer %d","primaryDomain":"proton.me"}`, idx)
			req := httptest.NewRequest(http.MethodPost, "/api/trust", strings.NewReader(body))
			req.RemoteAddr = fmt.Sprintf("198.51.100.%d:45000", 10+idx)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusCreated:
				createdCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			default:
				t.Errorf("racer %d unexpected status=%d body=%s", idx, rec.Code, rec.Body.String())
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if createdCount.Load() != 1 || conflictCount.Load() != racers-1 {
		t.Fatalf("concurrent slug race got created=%d conflict=%d, want 1 and %d",
			createdCount.Load(), conflictCount.Load(), racers-1)
	}
}

func TestMultiDomainDynamicOriginAllowlist(t *testing.T) {
	srv, _ := newWaveBTestServer(t, "test-secret")
	h := srv.Routes()

	// 1. Allowed personal subdomain via X-Forwarded-Host
	req := httptest.NewRequest(http.MethodGet, "/r/proton.me", nil)
	req.Header.Set("X-Forwarded-Host", "pqcheck.vladyslavpodoliako.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `content="https://pqcheck.vladyslavpodoliako.com/og/proton.me.png"`) {
		t.Fatalf("expected allowlisted personal origin in OG image, got: %s", rec.Body.String())
	}

	// 2. Allowed belkins.app subdomain via RSS
	req2 := httptest.NewRequest(http.MethodGet, "/api/changes.rss", nil)
	req2.Header.Set("X-Forwarded-Host", "pqcheck.belkins.app")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !strings.Contains(rec2.Body.String(), "https://pqcheck.belkins.app") {
		t.Fatalf("expected allowlisted belkins.app origin in RSS, status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	// 3. Spoofed Host/X-Forwarded-Host MUST fall back to default safe origin
	req3 := httptest.NewRequest(http.MethodGet, "/r/proton.me", nil)
	req3.Header.Set("X-Forwarded-Host", "evil.attacker.example")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if strings.Contains(rec3.Body.String(), "evil.attacker.example") {
		t.Fatalf("spoofed X-Forwarded-Host leaked into OG HTML")
	}
	if !strings.Contains(rec3.Body.String(), `content="https://pqcheck.vercel.app/og/proton.me.png"`) {
		t.Fatalf("expected default fallback origin on spoofed host")
	}
}

func TestAdminReloadIndex_JSONPushAndPersistAcrossRestart(t *testing.T) {
	pulseDir := t.TempDir()
	t.Setenv("PQCHECK_PULSE_STATE_DIR", pulseDir)
	srv, _ := newWaveBTestServer(t, "push-secret-token")
	h := srv.Routes()

	// Reject path-traversal date in historyDay
	badPayload := `{
		"index": {"schemaVersion":"1.0.0","generatedAt":"2026-12-05T06:15:00Z","snapshotDate":"2026-12-05","endpoints":[{"domain":"proton.me","grade":"A","score":98,"tls":{"reachable":true,"hybridPqSupported":true,"negotiatedGroup":"X25519MLKEM768"}}]},
		"historyDay": {"snapshotDate":"../../etc/passwd","endpoints":{}}
	}`
	reqBad := httptest.NewRequest(http.MethodPost, "/api/admin/reload-index", strings.NewReader(badPayload))
	reqBad.Header.Set("Authorization", "Bearer push-secret-token")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on bad historyDay date, got %d: %s", recBad.Code, recBad.Body.String())
	}

	// Push valid full Pulse payload
	goodPayload := `{
		"index": {
			"schemaVersion":"1.0.0",
			"generatedAt":"2026-12-05T06:15:00Z",
			"snapshotDate":"2026-12-05",
			"endpoints":[
				{"domain":"bitbucket.org","grade":"A-","score":92,"tls":{"reachable":true,"hybridPqSupported":true,"negotiatedGroup":"X25519MLKEM768","leafCertAlgorithm":"ECDSA P-256"}}
			]
		},
		"changes": {
			"schemaVersion":"1.0.0",
			"generatedAt":"2026-12-05T06:15:00Z",
			"snapshotDate":"2026-12-05",
			"previousDate":"2026-12-04",
			"totalTracked":1,
			"hybridPqCount":1,
			"hybridPqPercent":100,
			"strictACount":0,
			"upgraded":[{"domain":"bitbucket.org","eventType":"upgraded","previousGrade":"D","currentGrade":"A-","summary":"bitbucket.org upgraded"}],
			"regressed":[],
			"certRotated":[],
			"sshSplitResolved":[]
		},
		"historyDay": {
			"snapshotDate":"2026-12-05",
			"generatedAt":"2026-12-05T06:15:00Z",
			"endpoints":{
				"bitbucket.org":{"date":"2026-12-05","grade":"A-","score":92,"hybridPqSupported":true,"negotiatedGroup":"X25519MLKEM768","leafCertAlgorithm":"ECDSA P-256"}
			}
		}
	}`
	reqOk := httptest.NewRequest(http.MethodPost, "/api/admin/reload-index", strings.NewReader(goodPayload))
	reqOk.Header.Set("Authorization", "Bearer push-secret-token")
	recOk := httptest.NewRecorder()
	h.ServeHTTP(recOk, reqOk)
	if recOk.Code != http.StatusOK {
		t.Fatalf("expected 200 on push reload, got %d: %s", recOk.Code, recOk.Body.String())
	}
	if !strings.Contains(recOk.Body.String(), `"mode":"push"`) || !strings.Contains(recOk.Body.String(), `"persisted":true`) {
		t.Fatalf("unexpected push reload body: %s", recOk.Body.String())
	}

	// Verify /api/changes serves the pushed 2026-12-05 diff immediately
	reqCh := httptest.NewRequest(http.MethodGet, "/api/changes", nil)
	recCh := httptest.NewRecorder()
	h.ServeHTTP(recCh, reqCh)
	if recCh.Code != http.StatusOK || !strings.Contains(recCh.Body.String(), `"snapshotDate":"2026-12-05"`) {
		t.Fatalf("expected pushed changes in RAM, got %d: %s", recCh.Code, recCh.Body.String())
	}

	// Verify /api/history merges persisted pulseStateDir/history
	reqHist := httptest.NewRequest(http.MethodGet, "/api/history?domain=bitbucket.org", nil)
	recHist := httptest.NewRecorder()
	h.ServeHTTP(recHist, reqHist)
	if recHist.Code != http.StatusOK || !strings.Contains(recHist.Body.String(), `"2026-12-05"`) {
		t.Fatalf("expected pushed history day, got %d: %s", recHist.Code, recHist.Body.String())
	}

	// Simulate container restart pointing at same pulseStateDir
	restarted := NewProbeServer(srv.indexPath)
	reqAfter := httptest.NewRequest(http.MethodGet, "/api/changes", nil)
	recAfter := httptest.NewRecorder()
	restarted.Routes().ServeHTTP(recAfter, reqAfter)
	if recAfter.Code != http.StatusOK || !strings.Contains(recAfter.Body.String(), `"snapshotDate":"2026-12-05"`) {
		t.Fatalf("expected persisted pulse after restart, got %d: %s", recAfter.Code, recAfter.Body.String())
	}
}
