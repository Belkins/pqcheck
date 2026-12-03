package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	defaultLeadsPath      = "/tmp/pqcheck-leads.jsonl"
	maxLeadBodyBytes      = 16 << 10 // 16 KiB
	maxLeadsTailBytes     = 2 << 20  // 2 MiB bounded tail read on GET /api/leads
	maxLeadsReturnCount   = 1000     // Max records returned per GET /api/leads
	leadRateLimitMax      = 5
	leadRateLimitWindow   = 10 * time.Minute
	leadWebhookTimeout    = 4 * time.Second
	maxLeadWebhookWorkers = 8
)

var allowedLeadPlans = map[string]string{
	"drift-pro":      "Drift Monitoring Pro ($39/mo)",
	"drift-team":     "Drift Monitoring Team ($149/mo)",
	"trustpqc":       "TrustPQC Early Access ($249/mo)",
	"sprint-deposit": "72-Hour PQC Sprint Priority Deposit ($1,500)",
	"sprint-1500":    "72-Hour PQC Sprint Priority Deposit ($1,500)",
	"sprint-4500":    "72-Hour PQC Readiness Sprint ($4,500)",
	"sprint-9500":    "Enterprise Multi-Repo PQC Sprint ($9,500)",
	"zerocbom-cloud": "ZeroCBOM Cloud + TrustPQC ($249/mo)",
}

type LeadSubmission struct {
	Email   string `json:"email"`
	Plan    string `json:"plan"`
	Domain  string `json:"domain,omitempty"`
	Company string `json:"company,omitempty"`
	Notes   string `json:"notes,omitempty"`
	Website string `json:"website,omitempty"` // Hidden anti-spam honeypot
}

type LeadRecord struct {
	ID        string `json:"id"`
	CreatedAt string `json:"createdAt"`
	Email     string `json:"email"`
	Plan      string `json:"plan"`
	Domain    string `json:"domain,omitempty"`
	Company   string `json:"company,omitempty"`
	Notes     string `json:"notes,omitempty"`
	SourceIP  string `json:"sourceIp,omitempty"`
	UserAgent string `json:"userAgent,omitempty"`
}

type LeadStore struct {
	leadsPath     string
	adminToken    string
	webhookURL    string
	webhookClient *http.Client
	webhookSem    chan struct{}
	nowFunc       func() time.Time

	fileMu sync.Mutex

	rlMu      sync.Mutex
	rlBuckets map[string][]time.Time
}

func NewLeadStore(leadsPath, adminToken, webhookURL string) *LeadStore {
	if strings.TrimSpace(leadsPath) == "" {
		leadsPath = defaultLeadsPath
	}
	return &LeadStore{
		leadsPath:     leadsPath,
		adminToken:    strings.TrimSpace(adminToken),
		webhookURL:    strings.TrimSpace(webhookURL),
		webhookClient: &http.Client{Timeout: leadWebhookTimeout},
		webhookSem:    make(chan struct{}, maxLeadWebhookWorkers),
		nowFunc:       time.Now,
		rlBuckets:     make(map[string][]time.Time),
	}
}

func sanitizeSingleLine(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	s = strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func sanitizeNotes(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxLen {
		s = strings.TrimSpace(s[:maxLen])
	}
	return s
}

func sanitizeOptionalDomain(raw string) string {
	s := strings.ToLower(sanitizeSingleLine(raw, 253))
	s = strings.TrimPrefix(s, "https://")
	s = strings.TrimPrefix(s, "http://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.TrimSuffix(s, ".")
	return s
}

func validateLeadEmail(raw string) (string, error) {
	cleaned := strings.ToLower(sanitizeSingleLine(raw, 254))
	if cleaned == "" || strings.ContainsAny(cleaned, " \t\r\n<>") {
		return "", errors.New("valid email address is required")
	}
	addr, err := mail.ParseAddress(cleaned)
	if err != nil || addr.Address != cleaned {
		return "", errors.New("valid email address is required")
	}
	parts := strings.Split(cleaned, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", errors.New("valid email address is required")
	}
	host := parts[1]
	if !strings.Contains(host, ".") || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", errors.New("email domain must be a valid hostname")
	}
	return cleaned, nil
}

func generateLeadID(now time.Time) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("pq-%s-%08x", now.UTC().Format("20060102"), now.UnixNano()&0xffffffff)
	}
	return fmt.Sprintf("pq-%s-%s", now.UTC().Format("20060102"), hex.EncodeToString(b[:]))
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isInternalProxyIP(addr netip.Addr) bool {
	u := addr.Unmap()
	return !u.IsValid() ||
		u.IsLoopback() ||
		u.IsPrivate() ||
		u.IsLinkLocalUnicast() ||
		u.IsLinkLocalMulticast() ||
		u.IsUnspecified() ||
		cgnatPrefix.Contains(u)
}

func rightmostExternalIP(headerVal string) string {
	parts := strings.Split(headerVal, ",")
	fallback := ""
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
			raw = host
		}
		addr, err := netip.ParseAddr(strings.Trim(raw, "[]"))
		if err != nil {
			continue
		}
		u := addr.Unmap()
		if fallback == "" {
			fallback = u.String()
		}
		if !isInternalProxyIP(u) {
			return u.String()
		}
	}
	return fallback
}

// extractClientIP extracts the client IP safely without trusting attacker-spoofable
// leftmost X-Forwarded-For values: prefers X-Vercel-Forwarded-For, then the rightmost
// non-private hop in X-Forwarded-For, then X-Real-IP, then RemoteAddr.
func extractClientIP(r *http.Request) string {
	if xvff := r.Header.Get("X-Vercel-Forwarded-For"); xvff != "" {
		if ip := rightmostExternalIP(xvff); ip != "" {
			return ip
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if ip := rightmostExternalIP(xff); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := rightmostExternalIP(xri); ip != "" {
			return ip
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if strings.TrimSpace(r.RemoteAddr) != "" {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return "unknown"
}

func (ls *LeadStore) allowRate(ip string) bool {
	now := ls.nowFunc()
	cutoff := now.Add(-leadRateLimitWindow)

	ls.rlMu.Lock()
	defer ls.rlMu.Unlock()

	// Periodically prune expired keys if table grows
	if len(ls.rlBuckets) > 1024 {
		for k, times := range ls.rlBuckets {
			kept := times[:0]
			for _, t := range times {
				if t.After(cutoff) {
					kept = append(kept, t)
				}
			}
			if len(kept) == 0 {
				delete(ls.rlBuckets, k)
			} else {
				ls.rlBuckets[k] = kept
			}
		}
	}

	existing := ls.rlBuckets[ip]
	kept := make([]time.Time, 0, len(existing)+1)
	for _, t := range existing {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= leadRateLimitMax {
		ls.rlBuckets[ip] = kept
		return false
	}
	kept = append(kept, now)
	ls.rlBuckets[ip] = kept
	return true
}

func (ls *LeadStore) appendRecord(rec LeadRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	ls.fileMu.Lock()
	defer ls.fileMu.Unlock()

	dir := filepath.Dir(ls.leadsPath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}

	f, err := os.OpenFile(ls.leadsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()

	_ = f.Chmod(0o600)
	if _, err := f.Write(line); err != nil {
		return err
	}
	return nil
}

func (ls *LeadStore) readRecords() ([]LeadRecord, error) {
	ls.fileMu.Lock()
	defer ls.fileMu.Unlock()

	f, err := os.Open(ls.leadsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []LeadRecord{}, nil
		}
		return nil, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, err
	}

	seeked := false
	if st.Size() > maxLeadsTailBytes {
		if _, err := f.Seek(st.Size()-maxLeadsTailBytes, io.SeekStart); err != nil {
			return nil, err
		}
		seeked = true
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxLeadsTailBytes+1))
	if err != nil {
		return nil, err
	}
	if seeked {
		// Discard potentially truncated first line after seeking into the middle of the file.
		if nl := bytes.IndexByte(raw, '\n'); nl >= 0 {
			raw = raw[nl+1:]
		} else {
			return []LeadRecord{}, nil
		}
	}

	lines := strings.Split(string(raw), "\n")
	records := make([]LeadRecord, 0, min(len(lines), maxLeadsReturnCount))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		var rec LeadRecord
		if err := json.Unmarshal([]byte(trimmed), &rec); err == nil {
			records = append(records, rec)
		}
	}
	if len(records) > maxLeadsReturnCount {
		records = records[len(records)-maxLeadsReturnCount:]
	}
	return records, nil
}

func (ls *LeadStore) notifyWebhookAsync(rec LeadRecord) {
	if ls.webhookURL == "" {
		return
	}
	select {
	case ls.webhookSem <- struct{}{}:
	default:
		log.Printf("LEAD_WEBHOOK_SKIPPED id=%s reason=queue_full", rec.ID)
		return
	}

	go func() {
		defer func() { <-ls.webhookSem }()

		planLabel := allowedLeadPlans[rec.Plan]
		summary := fmt.Sprintf("PQCheck lead [%s]: %s | plan=%s | domain=%s | company=%s",
			rec.ID, rec.Email, planLabel, rec.Domain, rec.Company)

		payload := map[string]any{
			"event": "pqcheck.lead",
			"text":  summary,
			"lead":  rec,
		}
		body, err := json.Marshal(payload)
		if err != nil {
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), leadWebhookTimeout)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ls.webhookURL, bytes.NewReader(body))
		if err != nil {
			log.Printf("LEAD_WEBHOOK_ERR id=%s err=%v", rec.ID, err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "PQCheck-Probe/1.0")

		resp, err := ls.webhookClient.Do(req)
		if err != nil {
			log.Printf("LEAD_WEBHOOK_ERR id=%s err=%v", rec.ID, err)
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		if resp.StatusCode >= 300 {
			log.Printf("LEAD_WEBHOOK_STATUS id=%s status=%d", rec.ID, resp.StatusCode)
		}
	}()
}

func (s *ProbeServer) handleLeads(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	switch r.Method {
	case http.MethodPost:
		s.handleCreateLead(w, r)
	case http.MethodGet:
		s.handleListLeads(w, r)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *ProbeServer) handleCreateLead(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r)
	if !s.leads.allowRate(clientIP) {
		w.Header().Set("Retry-After", "600")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "rate limit exceeded (max 5 requests per 10 minutes); please retry shortly",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLeadBodyBytes)
	defer r.Body.Close()

	var sub LeadSubmission
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(&sub); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
				"error": "request body exceeds 16KB limit",
			})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid JSON request body",
		})
		return
	}

	// Silent anti-spam honeypot: bots filling hidden `website` get 200 without storage or webhook
	if strings.TrimSpace(sub.Website) != "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"id":     "pq-ok",
			"status": "received",
		})
		return
	}

	email, err := validateLeadEmail(sub.Email)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	plan := strings.ToLower(strings.TrimSpace(sub.Plan))
	if _, ok := allowedLeadPlans[plan]; !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "unsupported plan; expected one of drift-pro, drift-team, trustpqc, sprint-deposit, sprint-1500, sprint-4500, sprint-9500, zerocbom-cloud",
		})
		return
	}

	now := s.leads.nowFunc().UTC()
	rec := LeadRecord{
		ID:        generateLeadID(now),
		CreatedAt: now.Format(time.RFC3339),
		Email:     email,
		Plan:      plan,
		Domain:    sanitizeOptionalDomain(sub.Domain),
		Company:   sanitizeSingleLine(sub.Company, 120),
		Notes:     sanitizeNotes(sub.Notes, 2000),
		SourceIP:  clientIP,
		UserAgent: sanitizeSingleLine(r.UserAgent(), 200),
	}

	if err := s.leads.appendRecord(rec); err != nil {
		log.Printf("LEAD_PERSIST_ERR id=%s err=%v", rec.ID, err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "unable to record request; please try again shortly",
		})
		return
	}

	// Durable structured log line captured by Railway/container stdout logs
	log.Printf("LEAD_CAPTURED id=%s plan=%s email=%q domain=%q company=%q createdAt=%s",
		rec.ID, rec.Plan, rec.Email, rec.Domain, rec.Company, rec.CreatedAt)

	s.leads.notifyWebhookAsync(rec)

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":        true,
		"id":        rec.ID,
		"plan":      rec.Plan,
		"planLabel": allowedLeadPlans[rec.Plan],
		"createdAt": rec.CreatedAt,
	})
}

func (s *ProbeServer) handleListLeads(w http.ResponseWriter, r *http.Request) {
	expected := s.leads.adminToken
	if expected == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "admin leads endpoint disabled",
		})
		return
	}

	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	const prefix = "Bearer "
	if !strings.HasPrefix(auth, prefix) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	provided := strings.TrimSpace(strings.TrimPrefix(auth, prefix))
	if subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) != 1 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}

	records, err := s.leads.readRecords()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": "failed to read leads store",
		})
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"count": len(records),
		"leads": records,
	})
}
