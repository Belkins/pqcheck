package main

import (
	"fmt"
	"html"
	"net/http"
	"strings"
)

func badgeColorHex(grade string) string {
	switch grade {
	case "A":
		return "#059669"
	case "A-":
		return "#0D9488"
	case "B":
		return "#0284C7"
	case "C":
		return "#D97706"
	case "D":
		return "#EA580C"
	default:
		return "#DC2626"
	}
}

func badgeRightLabel(res PqcEndpointResult) string {
	if !res.Tls.Reachable {
		return "F · Unreachable"
	}
	if res.Tls.TlsVersion != "TLS 1.3" {
		return fmt.Sprintf("F · %s", res.Tls.TlsVersion)
	}
	if res.Tls.HybridPqSupported {
		return fmt.Sprintf("%s · %s", res.Grade, res.Tls.NegotiatedGroup)
	}
	return fmt.Sprintf("%s · Classical", res.Grade)
}

// RenderBadgeSVG produces a crisp shields.io-style flat SVG badge for READMEs and status pages.
func RenderBadgeSVG(res PqcEndpointResult) string {
	leftLabel := "PQCheck"
	rightLabel := badgeRightLabel(res)
	rightColor := badgeColorHex(res.Grade)

	leftWidth := 66
	// Approximate 6.6px per character + horizontal padding for Verdana/DejaVu Sans 11px
	rightWidth := int(float64(len([]rune(rightLabel)))*6.7) + 18
	if rightWidth < 80 {
		rightWidth = 80
	}
	totalWidth := leftWidth + rightWidth

	escLeft := html.EscapeString(leftLabel)
	escRight := html.EscapeString(rightLabel)
	escTitle := html.EscapeString(fmt.Sprintf("PQCheck %s: %s", res.Domain, rightLabel))

	leftTextX := leftWidth * 5
	rightTextX := (leftWidth*10 + rightWidth*5)

	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s">
  <title>%s</title>
  <linearGradient id="s" x2="0" y2="100%%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="%d" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="%d" height="20" fill="#181A1F"/>
    <rect x="%d" width="%d" height="20" fill="%s"/>
    <rect width="%d" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">
    <text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">%s</text>
    <text x="%d" y="140" transform="scale(.1)" fill="#fff">%s</text>
    <text aria-hidden="true" x="%d" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)">%s</text>
    <text x="%d" y="140" transform="scale(.1)" fill="#fff">%s</text>
  </g>
</svg>`,
		totalWidth, escTitle,
		escTitle,
		totalWidth,
		leftWidth,
		leftWidth, rightWidth, rightColor,
		totalWidth,
		leftTextX, escLeft,
		leftTextX, escLeft,
		rightTextX, escRight,
		rightTextX, escRight,
	)
}

func (s *ProbeServer) handleBadge(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	var rawDomain string
	if strings.HasPrefix(r.URL.Path, "/api/badge/") {
		rawDomain = strings.TrimPrefix(r.URL.Path, "/api/badge/")
		rawDomain = strings.TrimSuffix(rawDomain, ".svg")
	} else {
		rawDomain = r.URL.Query().Get("domain")
	}

	domain, err := NormalizeAndValidateDomain(rawDomain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	res, status, err := s.resolveEndpointForCard(r.Context(), r, domain)
	if err != nil {
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}

	svg := RenderBadgeSVG(res)
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600, s-maxage=3600")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(svg))
	}
}
