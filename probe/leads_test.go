package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestLeadServer(t *testing.T, adminToken, webhookURL string) (*ProbeServer, string) {
	t.Helper()
	leadsFile := filepath.Join(t.TempDir(), "leads.jsonl")
	srv := NewProbeServer(filepath.Join(t.TempDir(), "missing-index.json"))
	srv.leads = NewLeadStore(leadsFile, adminToken, webhookURL)
	return srv, leadsFile
}

func TestLeadsAPI_CreateValidAndWebhook(t *testing.T) {
	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		gotWebhook  map[string]any
		webhookHits int
	)
	wg.Add(1)
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer wg.Done()
		var payload map[string]any
		_ = json.NewDecoder(r.Body).Decode(&payload)
		mu.Lock()
		gotWebhook = payload
		webhookHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer hookSrv.Close()

	srv, leadsFile := newTestLeadServer(t, "secret-admin-token", hookSrv.URL)
	handler := srv.Routes()

	body := `{"email":"SecOps@Example.com","plan":"sprint-4500","domain":"https://api.example.com/v1","company":"Acme Corp","notes":"Need 72h audit ahead of Jan 1"}`
	req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:55123"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/leads status = %d, want 201; body=%s", rec.Code, rec.Body.String())
	}

	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if resp["ok"] != true {
		t.Fatalf("expected ok=true, got %v", resp)
	}
	id, _ := resp["id"].(string)
	if !strings.HasPrefix(id, "pq-") {
		t.Fatalf("expected receipt id starting with pq-, got %q", id)
	}

	// Verify file permissions are 0600 and JSONL contains sanitized values
	info, err := os.Stat(leadsFile)
	if err != nil {
		t.Fatalf("stat leads file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("leads file mode = %o, want 0600", perm)
	}
	raw, err := os.ReadFile(leadsFile)
	if err != nil {
		t.Fatalf("read leads file: %v", err)
	}
	var saved LeadRecord
	if err := json.Unmarshal(bytes.TrimSpace(raw), &saved); err != nil {
		t.Fatalf("unmarshal saved JSONL line: %v", err)
	}
	if saved.Email != "secops@example.com" || saved.Domain != "api.example.com" || saved.Plan != "sprint-4500" {
		t.Fatalf("unexpected saved record: %+v", saved)
	}

	// Wait briefly for async webhook delivery
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async webhook notification")
	}

	mu.Lock()
	defer mu.Unlock()
	if webhookHits != 1 || gotWebhook["event"] != "pqcheck.lead" {
		t.Fatalf("unexpected webhook payload: hits=%d payload=%v", webhookHits, gotWebhook)
	}
}

func TestLeadsAPI_ValidationErrors(t *testing.T) {
	srv, _ := newTestLeadServer(t, "", "")
	handler := srv.Routes()

	cases := []struct {
		name string
		body string
	}{
		{"invalid JSON", `{not json`},
		{"missing email", `{"email":"","plan":"drift-pro"}`},
		{"bad email no dot", `{"email":"user@localhost","plan":"drift-pro"}`},
		{"bad email display name", `{"email":"Bob <bob@example.com>","plan":"drift-pro"}`},
		{"invalid plan", `{"email":"sec@example.com","plan":"enterprise-free"}`},
		{"empty plan", `{"email":"sec@example.com","plan":""}`},
	}

	for i, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "198.51.100." + string(rune('1'+i)) + ":40000"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400; body=%s", tc.name, rec.Code, rec.Body.String())
		}
	}
}

func TestLeadsAPI_HoneypotSilentDrop(t *testing.T) {
	srv, leadsFile := newTestLeadServer(t, "tok", "")
	handler := srv.Routes()

	body := `{"email":"bot@spam.example","plan":"drift-pro","website":"https://spam.example"}`
	req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.20:41111"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("honeypot status = %d, want silent 200; body=%s", rec.Code, rec.Body.String())
	}
	if _, err := os.Stat(leadsFile); !os.IsNotExist(err) {
		t.Fatalf("honeypot submission MUST NOT write to leads file")
	}
}

func TestLeadsAPI_OversizePayload413(t *testing.T) {
	srv, _ := newTestLeadServer(t, "", "")
	handler := srv.Routes()

	hugeNotes := strings.Repeat("A", 20*1024)
	body := `{"email":"sec@example.com","plan":"drift-pro","notes":"` + hugeNotes + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(body))
	req.RemoteAddr = "203.0.113.30:42222"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}
}

func TestLeadsAPI_RateLimit429(t *testing.T) {
	srv, _ := newTestLeadServer(t, "", "")
	handler := srv.Routes()

	for i := 1; i <= 6; i++ {
		body := `{"email":"ops@example.com","plan":"drift-team","domain":"example.com"}`
		req := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(body))
		req.Header.Set("X-Forwarded-For", "198.51.100.77, 10.0.0.1")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if i <= 5 && rec.Code != http.StatusCreated {
			t.Fatalf("attempt %d: status = %d, want 201", i, rec.Code)
		}
		if i == 6 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("attempt 6: status = %d, want 429; body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestLeadsAPI_GetFailClosedAndBearerAuth(t *testing.T) {
	// 1. Unset admin token MUST fail closed with 403 even if Bearer header sent
	srvDisabled, _ := newTestLeadServer(t, "", "")
	req := httptest.NewRequest(http.MethodGet, "/api/leads", nil)
	req.Header.Set("Authorization", "Bearer anything")
	rec := httptest.NewRecorder()
	srvDisabled.Routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unset admin token GET /api/leads status = %d, want 403", rec.Code)
	}

	// 2. Configured admin token: reject missing/wrong token with 403, accept exact Bearer with 200
	srv, _ := newTestLeadServer(t, "top-secret-token-123", "")
	handler := srv.Routes()

	// Seed one lead
	postReq := httptest.NewRequest(http.MethodPost, "/api/leads", strings.NewReader(`{"email":"ciso@example.com","plan":"trustpqc","domain":"app.example.com"}`))
	postReq.RemoteAddr = "203.0.113.88:50000"
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("seed POST failed: %d", postRec.Code)
	}

	// Missing Authorization -> 403
	noAuthReq := httptest.NewRequest(http.MethodGet, "/api/leads", nil)
	noAuthRec := httptest.NewRecorder()
	handler.ServeHTTP(noAuthRec, noAuthReq)
	if noAuthRec.Code != http.StatusForbidden {
		t.Fatalf("missing auth GET /api/leads = %d, want 403", noAuthRec.Code)
	}

	// Wrong token -> 403
	wrongReq := httptest.NewRequest(http.MethodGet, "/api/leads", nil)
	wrongReq.Header.Set("Authorization", "Bearer wrong-token")
	wrongRec := httptest.NewRecorder()
	handler.ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusForbidden {
		t.Fatalf("wrong token GET /api/leads = %d, want 403", wrongRec.Code)
	}

	// Valid Bearer token -> 200 with persisted record
	okReq := httptest.NewRequest(http.MethodGet, "/api/leads", nil)
	okReq.Header.Set("Authorization", "Bearer top-secret-token-123")
	okRec := httptest.NewRecorder()
	handler.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("valid token GET /api/leads = %d, want 200; body=%s", okRec.Code, okRec.Body.String())
	}

	var listResp struct {
		OK    bool         `json:"ok"`
		Count int          `json:"count"`
		Leads []LeadRecord `json:"leads"`
	}
	if err := json.Unmarshal(okRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal list response: %v", err)
	}
	if !listResp.OK || listResp.Count != 1 || len(listResp.Leads) != 1 || listResp.Leads[0].Email != "ciso@example.com" {
		t.Fatalf("unexpected leads list: %+v", listResp)
	}
}
