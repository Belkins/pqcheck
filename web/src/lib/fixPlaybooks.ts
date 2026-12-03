import type { FixSnippet, PqcResult } from './types';

export const FIX_PLAYBOOKS: FixSnippet[] = [
  {
    id: 'aws-alb',
    title: 'AWS ALB (Fix the IaC Policy Trap)',
    edgeTag: 'AWS ALB / CloudFront',
    summary:
      'AWS Console defaults new ALBs to a PQ TLS policy, but Terraform, CDK, and AWS CLI still default to legacy ELBSecurityPolicy-2016-08 (classical-only). Pin the PQ policy explicitly in IaC.',
    language: 'hcl',
    commandOrConfig: `# Terraform: aws_lb_listener (HTTPS :443)
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.app.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate.main.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# Or update an existing listener immediately via AWS CLI:
aws elbv2 modify-listener \\
  --listener-arn arn:aws:elasticloadbalancing:us-east-1:ACCOUNT:listener/app/NAME/ID \\
  --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`,
    verificationCmd:
      'openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E "Protocol|Peer Temp Key|Cipher"',
    caveat:
      'Verify CloudFront distributions also use TLSv1.3_2025 or later so edge-to-viewer negotiates X25519MLKEM768.',
  },
  {
    id: 'cloudflare',
    title: 'Cloudflare & Google Cloud Edge',
    edgeTag: 'Cloudflare / GCP',
    summary:
      'Cloudflare and Google Cloud Load Balancing enable RFC 10024 X25519MLKEM768 at the edge by default, but origin-to-edge rules, Spectrum TCP proxies, or custom SSL cipher restrictions can silently disable it.',
    language: 'bash',
    commandOrConfig: `# 1. Verify hybrid PQ key exchange is actually negotiated end-to-end:
openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 \\
  | grep -E "Protocol|Peer Temp Key|Server public key"

# 2. Cloudflare Origin Pulls / Custom Hostnames:
# Dashboard -> SSL/TLS -> Edge Certificates -> Minimum TLS Version: TLS 1.3 (or 1.2+)
# Dashboard -> Speed -> Optimization -> Protocol Optimization -> Post-Quantum Encryption: ON

# 3. Google Cloud Global External ALB (verify TLS 1.3 profile):
gcloud compute ssl-policies describe YOUR_SSL_POLICY --format="yaml(profile,minTlsVersion)"`,
    verificationCmd:
      'curl -sI --tlsv1.3 https://yourdomain.com | grep -iE "^(server|cf-ray|alt-svc)"',
    caveat:
      'If your domain sits behind Cloudflare with a P-256 edge leaf cert, HNDL traffic encryption is protected by X25519MLKEM768; watch WebPKI ML-DSA / Merkle Tree Certificate rollout for leaf signatures.',
  },
  {
    id: 'nginx',
    title: 'NGINX (OpenSSL 3.5+ Hybrid Curves)',
    edgeTag: 'NGINX',
    summary:
      'OpenSSL 3.5+ natively supports X25519MLKEM768 without external OQS providers. Put X25519MLKEM768 first in ssl_ecdh_curve with classical fallbacks for legacy clients.',
    language: 'nginx',
    commandOrConfig: `# Check OpenSSL version first (requires >= 3.5.0 for native ML-KEM):
# nginx -V 2>&1 | grep -oE "OpenSSL [0-9.]+"

server {
    listen 443 ssl http2;
    server_name yourdomain.com;

    ssl_protocols TLSv1.3 TLSv1.2;
    ssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768:X25519:prime256v1;
    ssl_prefer_server_ciphers off;

    # Optional Dec 2 NSA interim stopgap if rotating off P-256 leaf certs:
    # Request RSA-3072 or ECDSA P-384 from ACME (e.g., certbot --key-type rsa --rsa-key-size 3072)
    ssl_certificate     /etc/letsencrypt/live/yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/yourdomain.com/privkey.pem;
}`,
    verificationCmd:
      'nginx -t && systemctl reload nginx && openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep "Peer Temp Key"',
    caveat:
      'On OpenSSL 3.0–3.4, adding X25519MLKEM768 directly will fail nginx -t. Upgrade to OpenSSL 3.5+ or terminate TLS behind a Go 1.24+ / Caddy / BoringSSL edge.',
  },
  {
    id: 'caddy',
    title: 'Caddy (v2.10+ / Go 1.24+ Native PQ)',
    edgeTag: 'Caddy',
    summary:
      'Caddy built with Go 1.24+ negotiates X25519MLKEM768 automatically by default unless overridden by a custom curves list or GODEBUG=tlsmlkem=0.',
    language: 'caddy',
    commandOrConfig: `# Confirm Go runtime >= 1.24 inside Caddy:
# caddy build-info | grep -E "go1\\.(2[4-9]|[3-9][0-9])"

yourdomain.com {
    tls {
        protocols tls1.3
        # Optional NSA Dec 2 interim stopgap for leaf certificate key type:
        # key_type p384   # or rsa4096 (default is p256)
    }
    reverse_proxy 127.0.0.1:8080
}`,
    verificationCmd:
      'caddy version && openssl s_client -connect yourdomain.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep "Peer Temp Key"',
    caveat:
      'Ensure no systemd unit or container env sets GODEBUG=tlsmlkem=0, which silently disables hybrid ML-KEM in Go 1.24+.',
  },
  {
    id: 'openssh',
    title: 'OpenSSH 10.6 (Hybrid KEX + ML-DSA Host Keys)',
    edgeTag: 'SSH (:22)',
    summary:
      'Upgrade servers and bastion hosts to OpenSSH 10.6+ for standardized mlkem768x25519-sha256 key exchange and hybrid mldsa44-ed25519 host/user keys.',
    language: 'bash',
    commandOrConfig: `# 1. Generate a hybrid ML-DSA-44 + Ed25519 key (OpenSSH 10.6+ standardized format):
ssh-keygen -t mldsa44-ed25519 -a 100 -f ~/.ssh/id_mldsa44_ed25519

# 2. Pin PQ hybrid KEX first in /etc/ssh/sshd_config:
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
HostKey /etc/ssh/ssh_host_ed25519_key

# 3. Verify what KEX your SSH server actually advertises:
ssh -vv -o BatchMode=yes -o ConnectTimeout=5 git@yourdomain.com 2>&1 | grep -i "kex: algorithm"`,
    verificationCmd: 'ssh -Q kex | grep -E "mlkem768|sntrup761"',
    caveat:
      'Warning: experimental @openssh.com ML-DSA keys generated by OpenSSH 10.4 / 10.5 are wire-incompatible with standardized OpenSSH 10.6 keys. Regenerate cleanly on 10.6+.',
  },
  {
    id: 'wireguard',
    title: 'WireGuard (Immediate 256-Bit PSK Mitigation)',
    edgeTag: 'WireGuard VPN',
    summary:
      'Per Jason Donenfeld\'s Dec 2, 2026 WireGuard v2 notice, adding a unique symmetric 256-bit PresharedKey per peer protects existing WireGuard tunnels against Harvest Now, Decrypt Later today.',
    language: 'ini',
    commandOrConfig: `# Generate a unique 256-bit pre-shared key per peer pair (out-of-band):
# wg genpsk > peer-a-b.psk

[Peer]
PublicKey = <PEER_CURVE25519_PUBLIC_KEY>
PresharedKey = <OUTPUT_OF_WG_GENPSK>
AllowedIPs = 10.200.0.2/32
Endpoint = vpn.yourdomain.com:51820
PersistentKeepalive = 25`,
    verificationCmd: 'sudo wg show | grep -E "peer:|preshared key:"',
    caveat:
      'A 256-bit symmetric PSK mixes directly into WireGuard\'s Noise handshake, neutralizing HNDL against Curve25519 while waiting for WireGuard v2 native hybrid PQ handshakes.',
  },
];

export function selectRecommendedPlaybookId(result: PqcResult | null): string {
  if (!result) return 'aws-alb';
  const edge = `${result.detectedEdge} ${result.serverHeader ?? ''}`.toLowerCase();
  if (result.ssh?.probed && result.ssh.reachable && !result.ssh.hybridPqKex) {
    return 'openssh';
  }
  if (edge.includes('aws') || edge.includes('elb') || edge.includes('cloudfront') || edge.includes('amazon')) {
    return 'aws-alb';
  }
  if (edge.includes('cloudflare') || edge.includes('google') || edge.includes('gws') || edge.includes('gfe')) {
    return 'cloudflare';
  }
  if (edge.includes('nginx')) {
    return 'nginx';
  }
  if (edge.includes('caddy')) {
    return 'caddy';
  }
  if (!result.hybridPqKex) {
    return 'aws-alb';
  }
  return 'cloudflare';
}
