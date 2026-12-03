package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

func detectMailProvider(mxHost string) string {
	h := strings.ToLower(strings.TrimSuffix(mxHost, "."))
	switch {
	case strings.Contains(h, "google.com") || strings.Contains(h, "googlemail.com"):
		return "Google Workspace"
	case strings.Contains(h, "mail.protection.outlook.com") || strings.Contains(h, "microsoft.com"):
		return "Microsoft 365"
	case strings.Contains(h, "pphosted.com") || strings.Contains(h, "proofpoint"):
		return "Proofpoint"
	case strings.Contains(h, "mimecast"):
		return "Mimecast"
	case strings.Contains(h, "protonmail.ch"):
		return "Proton Mail"
	case strings.Contains(h, "messagingengine.com"):
		return "Fastmail"
	case strings.Contains(h, "mx.cloudflare.net"):
		return "Cloudflare Email"
	case strings.Contains(h, "amazonses.com"):
		return "AWS SES"
	default:
		return "Custom / Other"
	}
}

// ProbeMx resolves DNS MX records and optionally attempts a fast SMTP STARTTLS handshake.
func ProbeMx(ctx context.Context, domain string, attemptStarttls bool) MxProbeResult {
	res := MxProbeResult{
		Probed:  true,
		MxHosts: []string{},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, 2000*time.Millisecond)
	defer cancel()

	records, err := net.DefaultResolver.LookupMX(lookupCtx, domain)
	if err != nil || len(records) == 0 {
		res.Note = "No MX records published on this hostname (common for API subdomains)."
		return res
	}

	for _, r := range records {
		h := strings.TrimSuffix(strings.ToLower(r.Host), ".")
		if h != "" {
			res.MxHosts = append(res.MxHosts, h)
		}
	}
	if len(res.MxHosts) == 0 {
		res.Note = "No valid MX targets found."
		return res
	}

	res.PrimaryMx = res.MxHosts[0]
	res.MailProvider = detectMailProvider(res.PrimaryMx)

	if !attemptStarttls {
		res.Note = "MX DNS resolved; SMTP port 25 STARTTLS probe skipped by flag."
		return res
	}

	res.StarttlsAttempted = true
	mxIp, err := ResolveSafeIP(lookupCtx, res.PrimaryMx)
	if err != nil {
		res.Note = fmt.Sprintf("MX host skipped by SSRF guard: %v", err)
		return res
	}

	dialCtx, dCancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer dCancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(mxIp.String(), "25"))
	if err != nil {
		res.Note = "Outbound TCP port 25 unreachable (commonly filtered by ISP/cloud egress firewall)."
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))

	reader := bufio.NewReader(conn)
	readResp := func() (string, error) {
		var sb strings.Builder
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return sb.String(), err
			}
			sb.WriteString(line)
			if len(line) >= 4 && line[3] == ' ' {
				return sb.String(), nil
			}
		}
	}

	if _, err := readResp(); err != nil {
		res.Note = "SMTP banner timed out."
		return res
	}
	_, _ = conn.Write([]byte("EHLO pqcheck.vercel.app\r\n"))
	ehlo, err := readResp()
	if err != nil {
		res.Note = "SMTP EHLO failed."
		return res
	}
	hasStarttls := strings.Contains(strings.ToUpper(ehlo), "STARTTLS")
	res.StarttlsSupported = &hasStarttls
	if !hasStarttls {
		res.Note = "MX server did not advertise STARTTLS."
		return res
	}

	_, _ = conn.Write([]byte("STARTTLS\r\n"))
	resp, err := readResp()
	if err != nil || !strings.HasPrefix(resp, "220") {
		res.Note = "SMTP STARTTLS rejected."
		return res
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: res.PrimaryMx,
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP256r1MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.X25519,
			tls.CurveP256,
		},
	})
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		res.Note = fmt.Sprintf("SMTP STARTTLS handshake failed: %v", err)
		return res
	}
	cs := tlsConn.ConnectionState()
	gName, isHybrid, _ := curveInfo(cs.CurveID)
	pqOk := isHybrid && cs.Version == tls.VersionTLS13
	res.StarttlsHybridPq = &pqOk
	res.StarttlsGroup = gName
	return res
}
