package main

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
)

// RenderSharePageHTML outputs a lightweight SSR HTML shell containing dynamic per-domain
// OpenGraph & Twitter meta tags (pointing to /og/<domain>.png) plus an instant JS redirect
// into the interactive SPA at /?domain=<domain>.
func RenderSharePageHTML(res PqcEndpointResult, origin string) string {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	if origin == "" {
		origin = "https://pqcheck.vercel.app"
	}

	escapedDomain := html.EscapeString(res.Domain)
	pathDomain := url.PathEscape(res.Domain)
	queryDomain := url.QueryEscape(res.Domain)

	title := fmt.Sprintf("%s — Grade %s (%d/100) | PQCheck Post-Quantum Audit", res.Domain, res.Grade, res.Score)
	desc := fmt.Sprintf("%s · TLS: %s (%s) · Leaf: %s · Edge: %s",
		res.Headline, res.Tls.NegotiatedGroup, res.Tls.TlsVersion, res.Tls.LeafCertAlgorithm, res.Tls.EdgeProvider)

	ogImageURL := fmt.Sprintf("%s/og/%s.png", origin, pathDomain)
	shareURL := fmt.Sprintf("%s/r/%s", origin, pathDomain)
	appRelURL := fmt.Sprintf("/?domain=%s", queryDomain)
	appAbsURL := fmt.Sprintf("%s/?domain=%s", origin, queryDomain)

	escTitle := html.EscapeString(title)
	escDesc := html.EscapeString(desc)
	escOgImage := html.EscapeString(ogImageURL)
	escShareURL := html.EscapeString(shareURL)
	escAppRel := html.EscapeString(appRelURL)
	escAppAbs := html.EscapeString(appAbsURL)

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <meta name="description" content="%s">
  <link rel="canonical" href="%s">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="PQCheck">
  <meta property="og:title" content="%s">
  <meta property="og:description" content="%s">
  <meta property="og:url" content="%s">
  <meta property="og:image" content="%s">
  <meta property="og:image:type" content="image/png">
  <meta property="og:image:width" content="1200">
  <meta property="og:image:height" content="630">
  <meta name="twitter:card" content="summary_large_image">
  <meta name="twitter:title" content="%s">
  <meta name="twitter:description" content="%s">
  <meta name="twitter:image" content="%s">
  <script>window.location.replace("%s");</script>
  <noscript><meta http-equiv="refresh" content="0;url=%s"></noscript>
</head>
<body style="margin:0;background:#0E0F11;color:#F8FAFC;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;padding:24px;">
  <main style="max-width:640px;background:#15181E;border:1px solid #262B35;border-radius:12px;padding:28px;">
    <p style="margin:0 0 8px;color:#94A3B8;font-size:13px;letter-spacing:.08em;text-transform:uppercase;">PQCheck · Live Post-Quantum Audit</p>
    <h1 style="margin:0 0 12px;font-size:26px;">%s — Grade %s (%d/100)</h1>
    <p style="margin:0 0 20px;color:#CBD5E1;line-height:1.5;">%s</p>
    <a href="%s" style="display:inline-block;background:#10B981;color:#052E16;font-weight:700;padding:10px 18px;border-radius:8px;text-decoration:none;">Open Live Interactive Scorecard &rarr;</a>
  </main>
</body>
</html>`,
		escTitle,
		escDesc,
		escAppAbs,
		escTitle,
		escDesc,
		escShareURL,
		escOgImage,
		escTitle,
		escDesc,
		escOgImage,
		escAppRel,
		escAppRel,
		escapedDomain, html.EscapeString(res.Grade), res.Score,
		escDesc,
		escAppRel,
	)
}

func (s *ProbeServer) handleRenderShare(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	rawDomain := strings.TrimPrefix(r.URL.Path, "/r/")
	rawDomain = strings.Trim(rawDomain, "/")
	if rawDomain == "" {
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

	doc := RenderSharePageHTML(res, s.publicOriginForRequest(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=600, s-maxage=600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(doc))
	}
}
