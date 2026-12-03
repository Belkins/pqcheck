package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return "Unknown"
	}
}

func curveInfo(id tls.CurveID) (name string, isHybrid bool, standard string) {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768", true, "RFC 10024 (X25519MLKEM768)"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768", true, "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024", true, "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519", false, "None"
	case tls.CurveP256:
		return "P-256", false, "None"
	case tls.CurveP384:
		return "P-384", false, "None"
	case tls.CurveP521:
		return "P-521", false, "None"
	case 0:
		return "RSA / Unknown", false, "None"
	default:
		s := id.String()
		sl := strings.ToLower(s)
		if strings.Contains(sl, "mlkem") || strings.Contains(sl, "kyber") {
			return s, true, "RFC 10024 (X25519MLKEM768)"
		}
		return s, false, "None"
	}
}

// ClassifyCertPublicKey inspects an X.509 certificate's public key and classifies it
// against the Dec 2, 2026 NSA advisory & CNSA 2.0 interim inventory rules.
// Strict interimSafe requires RSA >= 3072, ECDSA P-384/P-521, or ML-DSA;
// RSA 2048 is classified separately as legacy interim (capped at Grade A-).
func ClassifyCertPublicKey(cert *x509.Certificate) (alg string, bits int, nsa256EccFlag bool, interimSafe bool) {
	if cert == nil {
		return "Unknown", 0, false, false
	}
	switch pub := cert.PublicKey.(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return "ECDSA P-256", 256, true, false
		case elliptic.P384():
			return "ECDSA P-384", 384, false, true
		case elliptic.P521():
			return "ECDSA P-521", 521, false, true
		case elliptic.P224():
			return "ECDSA P-224", 224, true, false
		default:
			b := pub.Curve.Params().BitSize
			return fmt.Sprintf("ECDSA %d-bit", b), b, b <= 256, b >= 384
		}
	case *rsa.PublicKey:
		b := pub.N.BitLen()
		return fmt.Sprintf("RSA %d", b), b, false, b >= 3072
	case ed25519.PublicKey:
		return "Ed25519", 256, true, false
	default:
		algName := cert.PublicKeyAlgorithm.String()
		if strings.Contains(strings.ToUpper(algName), "ML-DSA") || strings.Contains(strings.ToUpper(algName), "DILITHIUM") {
			return algName, 0, false, true
		}
		return algName, 0, false, false
	}
}

// IsLegacyRsa2048 returns true when the classified certificate is RSA 2048
// (below strict CNSA 2.0 RSA-3072 interim threshold, but not a 256-bit ECC key).
func IsLegacyRsa2048(alg string, bits int) bool {
	if strings.HasPrefix(alg, "RSA ") && bits >= 2048 && bits < 3072 {
		return true
	}
	return alg == "RSA 2048"
}

func classifyMiddleboxError(err error) string {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return "PQ ClientHello timed out (likely middlebox TCP fragmentation drop)"
	case strings.Contains(s, "reset by peer") || strings.Contains(s, "eof"):
		return "PQ ClientHello reset/closed by peer or inline firewall"
	case strings.Contains(s, "alert") || strings.Contains(s, "handshake") || strings.Contains(s, "decode"):
		return "PQ ClientHello rejected during TLS handshake (middlebox intolerance)"
	default:
		return "PQ ClientHello failed while classical ClientHello succeeded"
	}
}

// DetectEdgeProvider fingerprints CDN/reverse-proxy/edge infrastructure from HTTP headers.
func DetectEdgeProvider(headers http.Header, domain string) string {
	if headers == nil {
		return "Custom / Unknown"
	}
	server := strings.ToLower(headers.Get("Server"))
	via := strings.ToLower(headers.Get("Via"))
	powered := strings.ToLower(headers.Get("X-Powered-By"))

	switch {
	case headers.Get("CF-Ray") != "" || strings.Contains(server, "cloudflare"):
		return "Cloudflare"
	case headers.Get("X-Vercel-Id") != "" || strings.Contains(server, "vercel"):
		return "Vercel"
	case headers.Get("X-Amz-Cf-Id") != "" || headers.Get("X-Amz-Cf-Pop") != "" || strings.Contains(via, "cloudfront") || strings.Contains(server, "cloudfront"):
		return "AWS CloudFront"
	case strings.Contains(server, "awselb") || headers.Get("X-Amzn-Trace-Id") != "":
		return "AWS ALB"
	case headers.Get("X-GitHub-Request-Id") != "" && strings.Contains(server, "github.com") && !strings.HasSuffix(domain, "github.com"):
		return "GitHub Pages"
	case headers.Get("X-Fastly-Request-Id") != "" || strings.Contains(headers.Get("X-Served-By"), "cache-") || strings.Contains(via, "varnish") && headers.Get("X-Timer") != "":
		return "Fastly"
	case strings.Contains(server, "google frontend") || server == "gws" || server == "esf" || server == "sffe" || server == "scaffolding on http server2" || strings.Contains(via, "1.1 google"):
		return "Google Cloud"
	case headers.Get("X-Azure-Ref") != "" || strings.Contains(server, "ecacc") || strings.Contains(headers.Get("X-MSEdge-Ref"), "Ref"):
		return "Azure Front Door"
	case headers.Get("X-Akamai-Transformed") != "" || strings.Contains(server, "akamaighost") || strings.Contains(server, "akamai"):
		return "Akamai"
	case strings.Contains(server, "caddy"):
		return "Caddy"
	case strings.Contains(server, "nginx") || strings.Contains(server, "openresty"):
		return "NGINX"
	case strings.Contains(powered, "next.js") && headers.Get("X-Vercel-Cache") != "":
		return "Vercel"
	default:
		return "Custom / Unknown"
	}
}

func formatIssuer(cert *x509.Certificate) string {
	if cert == nil {
		return "Unknown"
	}
	if len(cert.Issuer.Organization) > 0 && cert.Issuer.Organization[0] != "" {
		if cert.Issuer.CommonName != "" && cert.Issuer.CommonName != cert.Issuer.Organization[0] {
			return fmt.Sprintf("%s (%s)", cert.Issuer.Organization[0], cert.Issuer.CommonName)
		}
		return cert.Issuer.Organization[0]
	}
	if cert.Issuer.CommonName != "" {
		return cert.Issuer.CommonName
	}
	return "Unknown"
}

// ProbeTls connects directly to a pre-validated public IP on port 443 with SNI=domain,
// negotiates TLS 1.3 offering hybrid PQ groups first, inspects the peer certificate chain,
// and performs a lightweight HTTP HEAD request on the same connection for edge detection.
func ProbeTls(ctx context.Context, domain string, ip netip.Addr) TlsProbeResult {
	start := time.Now()
	res := TlsProbeResult{
		TlsVersion:       "None",
		NegotiatedGroup:  "None",
		HybridPqStandard: "None",
		LeafCertAlgorithm: "Unknown",
		LeafCertIssuer:   "Unknown",
		ChainAlgorithms:  []string{},
		EdgeProvider:     "Custom / Unknown",
	}

	dialTLS := func(curves []tls.CurveID, timeout time.Duration) (*tls.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: timeout},
			Config: &tls.Config{
				ServerName:       domain,
				MinVersion:       tls.VersionTLS12,
				MaxVersion:       tls.VersionTLS13,
				CurvePreferences: curves,
				NextProtos:       []string{"http/1.1"},
			},
		}
		rawConn, err := dialer.DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), "443"))
		if err != nil {
			return nil, err
		}
		return rawConn.(*tls.Conn), nil
	}

	pqCurves := []tls.CurveID{
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.SecP384r1MLKEM1024,
		tls.X25519,
		tls.CurveP256,
		tls.CurveP384,
		tls.CurveP521,
	}

	conn, err := dialTLS(pqCurves, 4500*time.Millisecond)
	if err != nil {
		// Retry once with classical-only ClientHello in case a legacy middlebox rejects large PQ ClientHello
		classicalCurves := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
		conn2, err2 := dialTLS(classicalCurves, 2500*time.Millisecond)
		if err2 != nil {
			res.Error = err.Error()
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		res.MiddleboxPqDrop = true
		res.MiddleboxPqError = classifyMiddleboxError(err)
		conn = conn2
	}
	defer conn.Close()

	cs := conn.ConnectionState()
	res.Reachable = true
	res.TlsVersion = tlsVersionName(cs.Version)
	res.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)
	res.Alpn = cs.NegotiatedProtocol

	groupName, isHybrid, standard := curveInfo(cs.CurveID)
	res.NegotiatedGroup = groupName
	res.HybridPqSupported = isHybrid && cs.Version == tls.VersionTLS13
	res.HybridPqStandard = standard

	if len(cs.PeerCertificates) > 0 {
		leaf := cs.PeerCertificates[0]
		alg, bits, eccFlag, interimSafe := ClassifyCertPublicKey(leaf)
		res.LeafCertAlgorithm = alg
		res.LeafCertKeyBits = bits
		res.LeafNsa256EccFlag = eccFlag
		res.LeafNsaInterimSafe = interimSafe
		res.LeafRsa2048Legacy = IsLegacyRsa2048(alg, bits)
		res.LeafCertIssuer = formatIssuer(leaf)
		res.LeafCertNotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)

		chainAlgs := make([]string, 0, len(cs.PeerCertificates))
		for idx, c := range cs.PeerCertificates {
			ca, _, cEccFlag, _ := ClassifyCertPublicKey(c)
			chainAlgs = append(chainAlgs, ca)
			if idx > 0 && cEccFlag {
				res.IntermediateNsa256EccFlag = true
			}
		}
		res.ChainAlgorithms = chainAlgs
	}

	// Send lightweight HTTP HEAD over the already-established TLS connection for edge headers
	_ = conn.SetDeadline(time.Now().Add(1800 * time.Millisecond))
	headReq := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: PQCheck/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", domain)
	if _, werr := conn.Write([]byte(headReq)); werr == nil {
		resp, rerr := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodHead})
		if rerr == nil && resp != nil {
			if resp.Body != nil {
				_ = resp.Body.Close()
			}
			res.ServerHeader = resp.Header.Get("Server")
			res.HstsPresent = resp.Header.Get("Strict-Transport-Security") != ""
			res.EdgeProvider = DetectEdgeProvider(resp.Header, domain)
		}
	}

	// Fallback edge inference from cert issuer if HEAD timed out or returned no edge headers
	if res.EdgeProvider == "Custom / Unknown" {
		issuerLower := strings.ToLower(res.LeafCertIssuer)
		switch {
		case strings.Contains(issuerLower, "google trust services") && strings.HasSuffix(domain, "google.com"):
			res.EdgeProvider = "Google Cloud"
		case strings.Contains(issuerLower, "amazon") && strings.Contains(strings.ToLower(res.ServerHeader), "aws"):
			res.EdgeProvider = "AWS CloudFront"
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}
