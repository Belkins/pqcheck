package main

import (
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestNormalizeAndValidateDomain(t *testing.T) {
	valid := map[string]string{
		"stripe.com":                   "stripe.com",
		"  HTTPS://API.OpenAI.COM/v1 ": "api.openai.com",
		"github.com.":                  "github.com",
		"sub-1.example.co.uk:443":      "sub-1.example.co.uk",
	}
	for in, want := range valid {
		got, err := NormalizeAndValidateDomain(in)
		if err != nil {
			t.Fatalf("NormalizeAndValidateDomain(%q) unexpected error: %v", in, err)
		}
		if got != want {
			t.Fatalf("NormalizeAndValidateDomain(%q) = %q, want %q", in, got, want)
		}
	}

	blocked := []string{
		"",
		"localhost",
		"foo.localhost",
		"metadata.google.internal",
		"printer.local",
		"127.0.0.1",
		"169.254.169.254",
		"10.0.0.1",
		"[::1]",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/admin",
		"2130706433",
		"127.1",
		"*.example.com",
		"-bad.example.com",
		"example",
	}
	for _, in := range blocked {
		if got, err := NormalizeAndValidateDomain(in); err == nil {
			t.Fatalf("NormalizeAndValidateDomain(%q) succeeded with %q, expected block", in, got)
		}
	}
}

func TestIsPublicIP_SSRFBlocking(t *testing.T) {
	blockedIPs := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"10.255.255.254",
		"172.16.0.1",
		"172.31.255.254",
		"192.168.1.1",
		"169.254.169.254", // AWS/GCP/Azure cloud metadata
		"100.64.0.1",      // CGNAT / Tailscale
		"0.0.0.0",
		"224.0.0.1",
		"255.255.255.255",
		"::1",
		"::",
		"fe80::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"ff02::1",
		"::ffff:127.0.0.1",       // IPv4-mapped loopback bypass
		"::ffff:169.254.169.254", // IPv4-mapped metadata bypass
		"::ffff:10.0.0.5",        // IPv4-mapped RFC1918 bypass
	}
	for _, raw := range blockedIPs {
		addr := netip.MustParseAddr(raw)
		if IsPublicIP(addr) {
			t.Fatalf("IsPublicIP(%q) = true, MUST be blocked for SSRF protection", raw)
		}
	}

	allowedIPs := []string{
		"1.1.1.1",
		"8.8.8.8",
		"140.82.121.4",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, raw := range allowedIPs {
		addr := netip.MustParseAddr(raw)
		if !IsPublicIP(addr) {
			t.Fatalf("IsPublicIP(%q) = false, expected public IP to be allowed", raw)
		}
	}
}

func TestEvaluateGrade_Dec2NsaInversion(t *testing.T) {
	// 1. Grade A: Hybrid PQ + RSA 3072 (NSA interim stopgap) + HSTS
	g, sc, _, _ := EvaluateGrade("good.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519MLKEM768",
		HybridPqSupported:  true,
		HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:  "RSA 3072",
		LeafNsa256EccFlag:  false,
		LeafNsaInterimSafe: true,
		HstsPresent:        true,
	}, nil)
	if g != "A" || sc < 95 {
		t.Fatalf("Hybrid PQ + RSA 3072 + HSTS got (%s, %d), want (A, >=95)", g, sc)
	}

	// 2. Grade A-: Hybrid PQ + ECDSA P-256 (Dec 2 NSA 256-bit ECC inversion!)
	g, sc, headline, notes := EvaluateGrade("p256.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519MLKEM768",
		HybridPqSupported:  true,
		HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:  "ECDSA P-256",
		LeafNsa256EccFlag:  true,
		LeafNsaInterimSafe: false,
		HstsPresent:        true,
	}, nil)
	if g != "A-" || sc != 91 {
		t.Fatalf("Hybrid PQ + P-256 got (%s, %d), want (A-, 91)", g, sc)
	}
	if !strings.Contains(headline, "256-bit ECC") || len(notes) < 2 {
		t.Fatalf("Expected Dec 2 NSA 256-bit ECC note, got headline=%q notes=%v", headline, notes)
	}

	// 3. Grade B: Hybrid PQ + P-384 but missing HSTS
	g, _, _, _ = EvaluateGrade("nohsts.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519MLKEM768",
		HybridPqSupported:  true,
		HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:  "ECDSA P-384",
		LeafNsa256EccFlag:  false,
		LeafNsaInterimSafe: true,
		HstsPresent:        false,
	}, nil)
	if g != "B" {
		t.Fatalf("Hybrid PQ + P-384 without HSTS got %s, want B", g)
	}

	// 4. Grade C: Classical TLS 1.3 + RSA 2048/3072 (HNDL exposed, cert interim-safe)
	g, _, _, _ = EvaluateGrade("classical-rsa.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519",
		HybridPqSupported:  false,
		LeafCertAlgorithm:  "RSA 2048",
		LeafNsa256EccFlag:  false,
		LeafNsaInterimSafe: true,
	}, nil)
	if g != "C" {
		t.Fatalf("Classical TLS 1.3 + RSA got %s, want C", g)
	}

	// 5. Grade D: Classical TLS 1.3 + ECDSA P-256 (HNDL exposed + NSA 256-bit ECC inversion!)
	pqSsh := "mlkem768x25519-sha256"
	g, _, _, notes = EvaluateGrade("github.example", TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		NegotiatedGroup:    "X25519",
		HybridPqSupported:  false,
		LeafCertAlgorithm:  "ECDSA P-256",
		LeafNsa256EccFlag:  true,
		LeafNsaInterimSafe: false,
	}, &SshProbeResult{
		Probed:             true,
		Reachable:          true,
		HybridPqKex:        &pqSsh,
		Ed25519HostKeyFlag: true,
	})
	if g != "D" {
		t.Fatalf("Classical TLS 1.3 + P-256 got %s, want D", g)
	}
	joined := strings.Join(notes, " ")
	if !strings.Contains(joined, "SSH vs HTTPS split") {
		t.Fatalf("Expected SSH vs HTTPS split note, got: %v", notes)
	}

	// 6. Grade F: TLS 1.2 only
	g, sc, _, _ = EvaluateGrade("old.example", TlsProbeResult{
		Reachable:  true,
		TlsVersion: "TLS 1.2",
	}, nil)
	if g != "F" || sc != 25 {
		t.Fatalf("TLS 1.2 only got (%s, %d), want (F, 25)", g, sc)
	}
}

func buildTestKexInitPayload(kexList, hostKeyList string) []byte {
	payload := make([]byte, 17)
	payload[0] = sshMsgKexInit
	appendList := func(s string) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
		payload = append(payload, lenBuf[:]...)
		payload = append(payload, []byte(s)...)
	}
	appendList(kexList)
	appendList(hostKeyList)
	return payload
}

func TestParseAndClassifySshKexInit(t *testing.T) {
	payload := buildTestKexInitPayload(
		"mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
		"ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512",
	)
	kex, hostKeys, err := ParseSshKexInitPayload(payload)
	if err != nil {
		t.Fatalf("ParseSshKexInitPayload error: %v", err)
	}
	if len(kex) != 3 || kex[0] != "mlkem768x25519-sha256" {
		t.Fatalf("unexpected kex list: %v", kex)
	}
	pqKex, pqHostKey, ed25519Flag := ClassifySshAlgorithms(kex, hostKeys)
	if pqKex == nil || *pqKex != "mlkem768x25519-sha256" {
		t.Fatalf("expected mlkem768x25519-sha256, got %v", pqKex)
	}
	if pqHostKey != nil {
		t.Fatalf("expected nil hybrid host key, got %v", *pqHostKey)
	}
	if !ed25519Flag {
		t.Fatalf("expected ed25519HostKeyFlag=true when bare ssh-ed25519 lacks ssh-mldsa44-ed25519")
	}

	// Now test OpenSSH 10.6 hybrid host key
	payload2 := buildTestKexInitPayload(
		"mlkem768x25519-sha256,curve25519-sha256",
		"ssh-mldsa44-ed25519,ssh-ed25519",
	)
	kex2, hk2, err := ParseSshKexInitPayload(payload2)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	_, pqHostKey2, ed25519Flag2 := ClassifySshAlgorithms(kex2, hk2)
	if pqHostKey2 == nil || *pqHostKey2 != "ssh-mldsa44-ed25519" {
		t.Fatalf("expected ssh-mldsa44-ed25519, got %v", pqHostKey2)
	}
	if ed25519Flag2 {
		t.Fatalf("expected ed25519HostKeyFlag=false when hybrid ML-DSA host key is present")
	}
}

func TestRemediationMatchesAwsAlbTrap(t *testing.T) {
	snippets := BuildRemediationSnippets("api.example.com", TlsProbeResult{
		Reachable:         true,
		TlsVersion:        "TLS 1.3",
		HybridPqSupported: false,
		EdgeProvider:      "AWS ALB",
		LeafCertAlgorithm: "ECDSA P-256",
		LeafNsa256EccFlag: true,
	}, nil)
	foundAlb := false
	foundCert := false
	for _, s := range snippets {
		if s.ID == "aws-alb-pq-policy" && strings.Contains(s.Code, "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09") {
			foundAlb = true
		}
		if s.ID == "nsa-dec2-cert-stopgap" && strings.Contains(s.Code, "secp384r1") {
			foundCert = true
		}
	}
	if !foundAlb || !foundCert {
		t.Fatalf("expected AWS ALB PQ policy snippet and P-384 cert stopgap snippet; got %+v", snippets)
	}
}

func TestHttpHandlers_HealthAndSsrfReject(t *testing.T) {
	srv := NewProbeServer("nonexistent.json")
	h := srv.Routes()

	// Health check
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/health status=%d, want 200", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil || health["ok"] != true {
		t.Fatalf("unexpected health body: %s", rec.Body.String())
	}

	// SSRF reject on /api/scan
	for _, target := range []string{"127.0.0.1", "169.254.169.254", "localhost", "http://metadata.google.internal"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/scan?domain="+target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("/api/scan?domain=%s status=%d, want 400 (body=%s)", target, rec.Code, rec.Body.String())
		}
	}
}
