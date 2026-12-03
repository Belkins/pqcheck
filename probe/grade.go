package main

import (
	"fmt"
	"strings"
)

// EvaluateGrade applies the tightened Dec 2, 2026 NSA Advisory & CNSA 2.0 interim rubric:
//   - A  (98): TLS 1.3 Hybrid PQ KEX live + strict CNSA 2.0 interim-safe leaf (RSA >= 3072, P-384/P-521, or ML-DSA) + HSTS
//   - A- (93): TLS 1.3 Hybrid PQ KEX live + legacy RSA 2048 leaf (NSA short-term WebPKI stopgap, below CNSA 2.0 RSA-3072) + HSTS
//   - A- (91): TLS 1.3 Hybrid PQ KEX live + ECDSA P-256 / Ed25519 leaf (Dec 2 NSA 256-bit ECC inversion flag)
//   - B  (85-88): TLS 1.3 Hybrid PQ KEX live with missing HSTS header or non-standard leaf key
//   - C  (62): Classical-only TLS 1.3 (HNDL exposed) + non-256-bit-ECC leaf (RSA 2048/3072+ or P-384/P-521)
//   - D  (44): Classical-only TLS 1.3 (HNDL exposed) + NSA-flagged 256-bit ECC leaf (ECDSA P-256 / Ed25519)
//   - F  (0-25): Unreachable, TLS 1.2 only, or handshake failure
func EvaluateGrade(domain string, tlsRes TlsProbeResult, sshRes *SshProbeResult) (grade string, score int, headline string, notes []string) {
	notes = []string{}

	if !tlsRes.Reachable {
		return "F", 0, "HTTPS endpoint unreachable on port 443", []string{
			fmt.Sprintf("TLS handshake failed: %s", tlsRes.Error),
		}
	}

	isLegacyRsa2048 := tlsRes.LeafRsa2048Legacy || IsLegacyRsa2048(tlsRes.LeafCertAlgorithm, tlsRes.LeafCertKeyBits)

	if tlsRes.MiddleboxPqDrop {
		errDetail := tlsRes.MiddleboxPqError
		if errDetail == "" {
			errDetail = "PQ ClientHello failed while classical ClientHello succeeded"
		}
		notes = append(notes, fmt.Sprintf("Middlebox PQ ClientHello drop detected: %s. An inline firewall, WAF, or load balancer is rejecting fragmented ~1.5 KB RFC 10024 PQ ClientHello handshakes.", errDetail))
	}

	if tlsRes.TlsVersion != "TLS 1.3" {
		notes = append(notes, fmt.Sprintf("Negotiated %s only — hybrid post-quantum key exchange (RFC 10024 X25519MLKEM768) requires TLS 1.3.", tlsRes.TlsVersion))
		if tlsRes.LeafNsa256EccFlag {
			notes = append(notes, fmt.Sprintf("Leaf certificate uses %s, which falls inside the 256-bit elliptic-curve family flagged for urgent inventory in the Dec 2, 2026 NSA advisory.", tlsRes.LeafCertAlgorithm))
		}
		return "F", 25, fmt.Sprintf("Legacy %s — no hybrid PQ key exchange possible", tlsRes.TlsVersion), notes
	}

	if tlsRes.HybridPqSupported {
		notes = append(notes, fmt.Sprintf("Harvest-Now-Decrypt-Later transport exposure closed: negotiated %s (%s).", tlsRes.NegotiatedGroup, tlsRes.HybridPqStandard))
		if tlsRes.LeafNsa256EccFlag {
			grade = "A-"
			score = 91
			headline = fmt.Sprintf("Hybrid PQ live (%s) · %s leaf flagged under Dec 2 NSA 256-bit ECC rule", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
			notes = append(notes, fmt.Sprintf("Dec 2 NSA ECC inversion: leaf cert is %s. NSA's inventory explicitly excludes P-256 and EdDSA while allowing RSA-3072+ or P-384 as strict CNSA 2.0 interim stopgaps pending WebPKI ML-DSA / Merkle Tree Certificates.", tlsRes.LeafCertAlgorithm))
		} else if tlsRes.LeafNsaInterimSafe {
			if tlsRes.HstsPresent {
				grade = "A"
				score = 98
				headline = fmt.Sprintf("Hybrid PQ live (%s) + strict CNSA 2.0 interim %s leaf cert", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
			} else {
				grade = "B"
				score = 88
				headline = fmt.Sprintf("Hybrid PQ live (%s) + %s leaf, missing HSTS header", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
				notes = append(notes, "Strict-Transport-Security (HSTS) header was not returned on HEAD / — add HSTS so browsers cannot be downgraded before TLS 1.3.")
			}
			notes = append(notes, fmt.Sprintf("Leaf certificate uses %s, meeting strict CNSA 2.0 / Dec 2 NSA interim stopgap parameters (RSA >= 3072 or ECDSA P-384/P-521) while WebPKI transitions to FIPS 204 ML-DSA.", tlsRes.LeafCertAlgorithm))
		} else if isLegacyRsa2048 {
			if tlsRes.HstsPresent {
				grade = "A-"
				score = 93
				headline = fmt.Sprintf("Hybrid PQ live (%s) · RSA 2048 legacy interim leaf (below CNSA 2.0 RSA-3072)", tlsRes.NegotiatedGroup)
			} else {
				grade = "B"
				score = 86
				headline = fmt.Sprintf("Hybrid PQ live (%s) · RSA 2048 legacy interim leaf, missing HSTS", tlsRes.NegotiatedGroup)
				notes = append(notes, "Strict-Transport-Security (HSTS) header was not returned on HEAD / — add HSTS so browsers cannot be downgraded before TLS 1.3.")
			}
			notes = append(notes, "RSA 2048 is an acceptable short-term WebPKI interim stopgap (avoids the Dec 2 256-bit ECC flag), but falls below strict CNSA 2.0 RSA-3072 / ECDSA P-384 Grade A parameters.")
		} else {
			grade = "B"
			score = 85
			headline = fmt.Sprintf("Hybrid PQ live (%s) with non-standard leaf cert (%s)", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
		}
	} else {
		// Classical TLS 1.3 only — HNDL exposed!
		notes = append(notes, fmt.Sprintf("HNDL exposure active: TLS 1.3 negotiated classical %s only (no X25519MLKEM768). Recorded traffic can be decrypted later.", tlsRes.NegotiatedGroup))
		if tlsRes.LeafNsa256EccFlag {
			grade = "D"
			score = 44
			headline = fmt.Sprintf("Classical %s only (HNDL exposed) + NSA-flagged %s leaf cert", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
			notes = append(notes, fmt.Sprintf("Double Dec 2 exposure: traffic lacks hybrid ML-KEM AND leaf cert uses %s (flagged under NSA's Dec 2 256-bit curve inventory). Upgrade TLS listener to X25519MLKEM768 first, then move cert profile to P-384 or RSA-3072.", tlsRes.LeafCertAlgorithm))
		} else if isLegacyRsa2048 {
			grade = "C"
			score = 62
			headline = fmt.Sprintf("Classical %s only (HNDL exposed) · RSA 2048 legacy interim leaf", tlsRes.NegotiatedGroup)
			notes = append(notes, "Leaf cert (RSA 2048) avoids the Dec 2 256-bit ECC trap, though it sits below CNSA 2.0 RSA-3072. Priority #1 is enabling RFC 10024 X25519MLKEM768 on your edge/load balancer.")
		} else {
			grade = "C"
			score = 64
			headline = fmt.Sprintf("Classical %s only (HNDL exposed) · %s leaf is interim-safe", tlsRes.NegotiatedGroup, tlsRes.LeafCertAlgorithm)
			notes = append(notes, fmt.Sprintf("Leaf cert (%s) meets strict CNSA 2.0 interim parameters, so priority #1 is enabling RFC 10024 X25519MLKEM768 on your edge/load balancer.", tlsRes.LeafCertAlgorithm))
		}
	}

	// Inspect intermediate certificate chain algorithms (ChainAlgorithms[1:])
	if len(tlsRes.ChainAlgorithms) > 1 {
		intermediates := tlsRes.ChainAlgorithms[1:]
		hasIntermEcc256 := tlsRes.IntermediateNsa256EccFlag
		hasIntermRsa2048 := false
		for _, alg := range intermediates {
			if alg == "ECDSA P-256" || alg == "ECDSA P-224" || alg == "Ed25519" {
				hasIntermEcc256 = true
			}
			if alg == "RSA 2048" {
				hasIntermRsa2048 = true
			}
		}
		if hasIntermEcc256 {
			notes = append(notes, fmt.Sprintf("Intermediate certificate chain (%s) includes a 256-bit ECC CA key flagged in NSA's Dec 2 inventory — track CA intermediate transition to P-384 / ML-DSA alongside leaf rotation.", strings.Join(intermediates, " -> ")))
			if score > 2 {
				score -= 2
			}
		} else if hasIntermRsa2048 {
			notes = append(notes, fmt.Sprintf("Intermediate certificate chain (%s) includes legacy RSA 2048 CA signing — below strict CNSA 2.0 RSA-3072 / P-384.", strings.Join(intermediates, " -> ")))
		}
	}

	// Add SSH vs HTTPS split insights when SSH was probed
	if sshRes != nil && sshRes.Probed && sshRes.Reachable {
		if sshRes.HybridPqKex != nil && !tlsRes.HybridPqSupported {
			notes = append(notes, fmt.Sprintf("SSH vs HTTPS split: port 22 already negotiates hybrid PQ (%s), while HTTPS (:443) is still classical %s!", *sshRes.HybridPqKex, tlsRes.NegotiatedGroup))
		} else if sshRes.HybridPqKex == nil && tlsRes.HybridPqSupported {
			notes = append(notes, fmt.Sprintf("HTTPS vs SSH split: HTTPS (:443) runs %s, but SSH (:22) still lacks mlkem768x25519-sha256.", tlsRes.NegotiatedGroup))
		} else if sshRes.HybridPqKex != nil {
			notes = append(notes, fmt.Sprintf("SSH (:22) also negotiates hybrid PQ key exchange (%s).", *sshRes.HybridPqKex))
		}
		if sshRes.Ed25519HostKeyFlag {
			notes = append(notes, "SSH advertises bare ssh-ed25519 host keys without OpenSSH 10.6 hybrid ssh-mldsa44-ed25519. Do not panic-rotate RSA host keys into bare Ed25519.")
		}
	}

	return grade, score, headline, notes
}

// BuildRemediationSnippets returns tailored, copy-paste 10-minute operator fixes matched
// to the detected edge provider, TLS posture, leaf cert algorithm, and SSH state.
func BuildRemediationSnippets(domain string, tlsRes TlsProbeResult, sshRes *SshProbeResult) []RemediationSnippet {
	snippets := []RemediationSnippet{}

	// 0. Inline middlebox PQ ClientHello drop remediation (highest priority when detected)
	if tlsRes.MiddleboxPqDrop {
		snippets = append(snippets, RemediationSnippet{
			ID:         "middlebox-pq-clienthello-drop",
			Title:      "Fix Inline Middlebox / WAF Dropping PQ ClientHello Packets",
			Target:     "Firewall / WAF / Load Balancer",
			EtaMinutes: 15,
			Summary:    "PQCheck observed a TLS handshake offering X25519MLKEM768 (~1.5 KB ClientHello spanning two TCP segments) fail while a smaller classical ClientHello succeeded. Update inline TLS inspection / WAF / ADC appliances before enabling ML-KEM.",
			Language:   "bash",
			Code: fmt.Sprintf(`# Reproduce PQ vs classical ClientHello behavior locally (OpenSSL 3.5+):
openssl s_client -connect %s:443 -servername %s -tls1_3 -groups X25519MLKEM768 </dev/null
openssl s_client -connect %s:443 -servername %s -tls1_3 -groups X25519 </dev/null

# Common middlebox fixes:
# - Palo Alto PAN-OS / FortiGate / Cisco FTD: upgrade firmware for TLS 1.3 multi-segment PQ ClientHello inspection
# - F5 BIG-IP / legacy Citrix ADC: enable TLS 1.3 ClientHello reassembly & check path MTU clamping`, domain, domain, domain, domain),
		})
	}

	// 1. Primary TLS transport remediation matched to detected edge
	if !tlsRes.HybridPqSupported {
		switch tlsRes.EdgeProvider {
		case "AWS ALB":
			snippets = append(snippets, RemediationSnippet{
				ID:         "aws-alb-pq-policy",
				Title:      "Fix the AWS ALB Terraform Default Trap (5 min)",
				Target:     "AWS ALB / Terraform",
				EtaMinutes: 5,
				Summary:    "AWS Console defaults new ALBs to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, but Terraform/CDK still default to legacy ELBSecurityPolicy-2016-08. Pin the PQ listener policy explicitly.",
				Language:   "hcl",
				Code: `resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  # Explicit PQ policy (avoids legacy ELBSecurityPolicy-2016-08 IaC default)
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.main.arn
}`,
			})
		case "AWS CloudFront":
			snippets = append(snippets, RemediationSnippet{
				ID:         "aws-cloudfront-pq",
				Title:      "Enable Hybrid PQ TLS on CloudFront Viewer & Origin",
				Target:     "AWS CloudFront",
				EtaMinutes: 10,
				Summary:    "Set CloudFront MinimumProtocolVersion to TLSv1.3_2025 (enables X25519MLKEM768) and upgrade downstream ALB origin policies to ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09.",
				Language:   "hcl",
				Code: `viewer_certificate {
  acm_certificate_arn      = aws_acm_certificate.edge.arn
  ssl_support_method       = "sni-only"
  minimum_protocol_version = "TLSv1.3_2025"
}`,
			})
		case "Cloudflare":
			snippets = append(snippets, RemediationSnippet{
				ID:         "cloudflare-edge-pq",
				Title:      "Verify Cloudflare TLS 1.3 & Origin Post-Quantum Mode",
				Target:     "Cloudflare Edge + Origin",
				EtaMinutes: 5,
				Summary:    "Cloudflare enables X25519MLKEM768 at the edge by default on TLS 1.3. Ensure Minimum TLS >= 1.2, TLS 1.3 = On, and enable Origin Post-Quantum Encryption for edge-to-origin traffic.",
				Language:   "bash",
				Code: `curl -X PATCH "https://api.cloudflare.com/client/v4/zones/$ZONE_ID/settings/tls_1_3" \
  -H "Authorization: Bearer $CF_API_TOKEN" \
  -H "Content-Type: application/json" \
  --data '{"value":"on"}'`,
			})
		case "NGINX":
			snippets = append(snippets, RemediationSnippet{
				ID:         "nginx-openssl35-pq",
				Title:      "Enable X25519MLKEM768 in NGINX (OpenSSL 3.5+ Required)",
				Target:     "NGINX + OpenSSL 3.5+",
				EtaMinutes: 10,
				Summary:    "Verify nginx -V links OpenSSL 3.5+ (or 4.x), then advertise X25519MLKEM768 first with classical X25519/P-256 fallback so older clients never break.",
				Language:   "nginx",
				Code: `# Verify OpenSSL >= 3.5 first: nginx -V 2>&1 | grep -i openssl
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;`,
			})
		case "Caddy":
			snippets = append(snippets, RemediationSnippet{
				ID:         "caddy-pq-tls",
				Title:      "Upgrade Caddy to v2.10+ (Go 1.24+ Native X25519MLKEM768)",
				Target:     "Caddy",
				EtaMinutes: 5,
				Summary:    "Caddy built on Go 1.24+ negotiates X25519MLKEM768 automatically when curves are not manually restricted. Remove legacy curves overrides and upgrade Caddy.",
				Language:   "caddyfile",
				Code: fmt.Sprintf(`%s {
    # Do NOT restrict tls { curves ... } — Go 1.24+/1.26 enables X25519MLKEM768 automatically
    header Strict-Transport-Security "max-age=63072000; includeSubDomains"
    reverse_proxy 127.0.0.1:8080
}`, domain),
			})
		case "Fastly", "Google Cloud", "Azure Front Door", "Akamai":
			snippets = append(snippets, RemediationSnippet{
				ID:         "cdn-edge-pq-upgrade",
				Title:      fmt.Sprintf("Enable TLS 1.3 Hybrid X25519MLKEM768 on %s", tlsRes.EdgeProvider),
				Target:     tlsRes.EdgeProvider,
				EtaMinutes: 10,
				Summary:    fmt.Sprintf("Detected %s at the edge negotiating classical %s. Switch your TLS profile to a 2025/2026 PQ-hybrid policy or front the endpoint with a PQ-capable edge proxy.", tlsRes.EdgeProvider, tlsRes.NegotiatedGroup),
				Language:   "nginx",
				Code: `# If terminating at origin (NGINX + OpenSSL 3.5+) or Envoy/ALB:
# 1. Confirm TLS 1.3 is enabled at the edge listener
# 2. Prefer X25519MLKEM768 with classical X25519 fallback:
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`,
			})
		default:
			snippets = append(snippets, RemediationSnippet{
				ID:         "generic-tls-pq-fix",
				Title:      "Enable RFC 10024 Hybrid X25519MLKEM768 on Your TLS Edge",
				Target:     "TLS 1.3 Reverse Proxy / LB",
				EtaMinutes: 10,
				Summary:    "Your TLS 1.3 listener negotiated classical key exchange only. Enable X25519MLKEM768 on NGINX (OpenSSL 3.5+), AWS ALB (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09), Caddy v2.10+, or Cloudflare.",
				Language:   "nginx",
				Code: `# NGINX (OpenSSL >= 3.5):
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;

# AWS ALB (Terraform — avoid legacy ELBSecurityPolicy-2016-08 default):
# ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"`,
			})
		}
	}

	// 2. Dec 2 NSA 256-bit ECC leaf certificate guidance
	if tlsRes.LeafNsa256EccFlag {
		snippets = append(snippets, RemediationSnippet{
			ID:         "nsa-dec2-cert-stopgap",
			Title:      "Move Off P-256 Leaf Certs to P-384 or RSA-3072 Stopgap",
			Target:     "ACME / Certbot / cert-manager",
			EtaMinutes: 10,
			Summary:    fmt.Sprintf("Your leaf cert uses %s (flagged under NSA's Dec 2 curve inventory). While WebPKI ML-DSA / Merkle Tree Certificates roll out, switch ACME issuance to ECDSA P-384 or RSA-3072.", tlsRes.LeafCertAlgorithm),
			Language:   "bash",
			Code: fmt.Sprintf(`# Certbot: issue NSA Dec 2 interim-safe ECDSA P-384 (or --key-type rsa --rsa-key-size 3072)
certbot certonly --nginx -d %s \
  --key-type ecdsa --elliptic-curve secp384r1

# cert-manager (Kubernetes) Certificate spec:
# privateKey:
#   algorithm: ECDSA
#   size: 384`, domain),
		})
	}

	// 3. SSH remediation snippet when SSH was probed and needs upgrade or hybrid host keys
	if sshRes != nil && sshRes.Probed && sshRes.Reachable && (sshRes.HybridPqKex == nil || sshRes.Ed25519HostKeyFlag) {
		snippets = append(snippets, RemediationSnippet{
			ID:         "openssh-10-6-hybrid",
			Title:      "Upgrade OpenSSH to 10.6+ Hybrid KEX & ML-DSA Host Keys",
			Target:     "OpenSSH 10.6+",
			EtaMinutes: 10,
			Summary:    "Do NOT panic-swap RSA keys into bare Ed25519. Use OpenSSH 10.6+ hybrid mlkem768x25519-sha256 KEX and ssh-mldsa44-ed25519 keys.",
			Language:   "bash",
			Code: `# Generate OpenSSH 10.6+ hybrid PQ key (incompatible with 10.4/10.5 draft @openssh.com format)
ssh-keygen -t mldsa44-ed25519 -a 100 -f ~/.ssh/id_mldsa44_ed25519

# /etc/ssh/sshd_config — prioritize hybrid ML-KEM key exchange
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256`,
		})
	}

	// 4. Always include exact live verification command
	snippets = append(snippets, RemediationSnippet{
		ID:         "verify-live-openssl",
		Title:      "Verify Live Hybrid Handshake Locally (1 min)",
		Target:     "OpenSSL 3.5+ / CLI",
		EtaMinutes: 1,
		Summary:    "Confirm X25519MLKEM768 negotiation directly from your terminal after applying any edge or load-balancer change.",
		Language:   "bash",
		Code: fmt.Sprintf(`# Requires OpenSSL 3.5+ (confirm "Server Temp Key: X25519MLKEM768")
echo | openssl s_client -connect %s:443 -servername %s -tls1_3 -groups X25519MLKEM768 2>/dev/null \
  | grep -E "Protocol|Cipher|Server Temp Key|Peer signature|Server public key"`, domain, domain),
	})

	// 5. WireGuard PSK quick hygiene snippet for operators auditing full fleet
	if !tlsRes.HybridPqSupported || (sshRes != nil && sshRes.Probed) {
		snippets = append(snippets, RemediationSnippet{
			ID:         "wireguard-psk-today",
			Title:      "Harden WireGuard Tunnels Today (256-bit PSK Before v2)",
			Target:     "WireGuard VPN",
			EtaMinutes: 5,
			Summary:    "Per Jason Donenfeld's Dec 2 WireGuard v2 advisory, add an offline 256-bit PresharedKey today to reduce tunnel confidentiality to symmetric 256-bit ChaCha20.",
			Language:   "bash",
			Code: `# Generate a 256-bit pre-shared key and attach it to each peer pair
wg genpsk > peer.psk
wg set wg0 peer <PEER_PUBLIC_KEY> preshared-key peer.psk`,
		})
	}

	return snippets
}
