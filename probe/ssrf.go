package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
)

var (
	hostnamePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)

	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),          // Current network
		netip.MustParsePrefix("10.0.0.0/8"),         // RFC1918
		netip.MustParsePrefix("100.64.0.0/10"),      // CGNAT (RFC6598)
		netip.MustParsePrefix("127.0.0.0/8"),        // Loopback
		netip.MustParsePrefix("169.254.0.0/16"),     // Link-local / Cloud Metadata
		netip.MustParsePrefix("172.16.0.0/12"),      // RFC1918
		netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
		netip.MustParsePrefix("192.168.0.0/16"),     // RFC1918
		netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),        // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),        // Reserved
		netip.MustParsePrefix("255.255.255.255/32"), // Limited broadcast
		netip.MustParsePrefix("::/128"),             // Unspecified
		netip.MustParsePrefix("::1/128"),            // Loopback
		netip.MustParsePrefix("100::/64"),           // Discard-Only
		netip.MustParsePrefix("2001:db8::/32"),      // Documentation
		netip.MustParsePrefix("fc00::/7"),           // Unique Local Address (ULA)
		netip.MustParsePrefix("fe80::/10"),          // Link-local
		netip.MustParsePrefix("fec0::/10"),          // Deprecated site-local
		netip.MustParsePrefix("ff00::/8"),           // Multicast
	}

	blockedTLDs = []string{
		".localhost",
		".local",
		".internal",
		".lan",
		".home",
		".arpa",
		".corp",
		".intranet",
		".localdomain",
	}
)

// NormalizeAndValidateDomain extracts and strictly validates a public DNS hostname.
// Rejects raw IPs, loopback/internal suffixes, invalid characters, and overly long domains.
func NormalizeAndValidateDomain(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("domain is required")
	}

	// Allow users to paste a full URL like https://api.stripe.com/v1
	if strings.Contains(s, "://") {
		parsed, err := url.Parse(s)
		if err != nil {
			return "", fmt.Errorf("invalid URL: %w", err)
		}
		if parsed.Host == "" {
			return "", errors.New("missing host in URL")
		}
		s = parsed.Hostname()
	} else {
		// Strip trailing path/query/port if pasted without scheme
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
	}

	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")

	if len(s) == 0 || len(s) > 253 {
		return "", errors.New("domain length out of range (1..253)")
	}
	if s == "localhost" {
		return "", errors.New("localhost is blocked")
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", errors.New("raw IP addresses are blocked; provide a public DNS hostname")
	}
	for _, tld := range blockedTLDs {
		if strings.HasSuffix(s, tld) {
			return "", fmt.Errorf("internal/reserved domain suffix %q is blocked", tld)
		}
	}
	if !hostnamePattern.MatchString(s) {
		return "", errors.New("invalid DNS hostname syntax")
	}
	// Reject all-numeric final TLD (prevents obfuscated IPv4 like 2130706433 or 127.1)
	labels := strings.Split(s, ".")
	lastLabel := labels[len(labels)-1]
	allDigits := true
	for _, r := range lastLabel {
		if r < '0' || r > '9' {
			allDigits = false
			break
		}
	}
	if allDigits || len(lastLabel) < 2 {
		return "", errors.New("invalid public TLD")
	}

	return s, nil
}

// IsPublicIP returns true only if addr is a strictly routable global unicast IP.
// Unmaps IPv4-in-IPv6 addresses so ::ffff:127.0.0.1 and ::ffff:169.254.169.254 are blocked.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// ResolveSafeIP resolves host via DNS and enforces fail-closed SSRF protection:
// EVERY resolved IP must be strictly public (prevents mixed-record/rebinding bypasses).
// Prefers an IPv4 address if available, falling back to IPv6.
func ResolveSafeIP(ctx context.Context, host string) (netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("DNS resolution failed: %w", err)
	}
	if len(addrs) == 0 {
		return netip.Addr{}, errors.New("DNS returned zero addresses")
	}

	var ipv4Choice, ipv6Choice netip.Addr
	for _, a := range addrs {
		u := a.Unmap()
		if !IsPublicIP(u) {
			return netip.Addr{}, fmt.Errorf("SSRF guard blocked non-public resolved IP %s", u.String())
		}
		if u.Is4() && !ipv4Choice.IsValid() {
			ipv4Choice = u
		} else if u.Is6() && !ipv6Choice.IsValid() {
			ipv6Choice = u
		}
	}

	if ipv4Choice.IsValid() {
		return ipv4Choice, nil
	}
	if ipv6Choice.IsValid() {
		return ipv6Choice, nil
	}
	return netip.Addr{}, errors.New("no valid public IP found")
}
