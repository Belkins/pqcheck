package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var pulseDateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

const maxAdminPulseBodyBytes = 8 << 20 // 8 MiB max for full Top-284+ Pulse push

type AdminPulsePushPayload struct {
	Index      json.RawMessage `json:"index,omitempty"`
	Changes    json.RawMessage `json:"changes,omitempty"`
	Rss        string          `json:"rss,omitempty"`
	HistoryDay json.RawMessage `json:"historyDay,omitempty"`
}

func writeFileAtomic(destPath string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", destPath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

type PulseChangeEvent struct {
	Domain        string `json:"domain"`
	DisplayName   string `json:"displayName,omitempty"`
	Category      string `json:"category,omitempty"`
	EventType     string `json:"eventType"`
	DetectedAt    string `json:"detectedAt"`
	PreviousGrade string `json:"previousGrade"`
	CurrentGrade  string `json:"currentGrade"`
	PreviousGroup string `json:"previousGroup"`
	CurrentGroup  string `json:"currentGroup"`
	PreviousCert  string `json:"previousCert,omitempty"`
	CurrentCert   string `json:"currentCert,omitempty"`
	VerifiedTwice bool   `json:"verifiedTwice"`
	Summary       string `json:"summary"`
}

type PulseChangesSnapshot struct {
	SchemaVersion    string             `json:"schemaVersion"`
	GeneratedAt      string             `json:"generatedAt"`
	SnapshotDate     string             `json:"snapshotDate"`
	PreviousDate     string             `json:"previousDate,omitempty"`
	TotalTracked     int                `json:"totalTracked"`
	HybridPqCount    int                `json:"hybridPqCount"`
	HybridPqPercent  float64            `json:"hybridPqPercent"`
	StrictACount     int                `json:"strictACount"`
	Upgraded         []PulseChangeEvent `json:"upgraded"`
	Regressed        []PulseChangeEvent `json:"regressed"`
	CertRotated      []PulseChangeEvent `json:"certRotated"`
	SshSplitResolved []PulseChangeEvent `json:"sshSplitResolved"`
}

type DomainHistoryPoint struct {
	Date              string `json:"date"`
	Grade             string `json:"grade"`
	Score             int    `json:"score"`
	HybridPqSupported bool   `json:"hybridPqSupported"`
	NegotiatedGroup   string `json:"negotiatedGroup"`
	LeafCertAlgorithm string `json:"leafCertAlgorithm"`
}

type HistoryDaySnapshot struct {
	SnapshotDate string                        `json:"snapshotDate"`
	GeneratedAt  string                        `json:"generatedAt"`
	Summary      SaasIndexSummary              `json:"summary"`
	Endpoints    map[string]DomainHistoryPoint `json:"endpoints"`
}

type DomainHistoryResponse struct {
	Domain string               `json:"domain"`
	Points []DomainHistoryPoint `json:"points"`
}

type changesPayload struct {
	raw      []byte
	rss      []byte
	snapshot PulseChangesSnapshot
}

func gradeRank(grade string) int {
	switch grade {
	case "A":
		return 6
	case "A-":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	case "F":
		return 1
	default:
		return 0
	}
}

// ComputePulseDiff compares prev and curr snapshots to identify upgrades, regressions,
// leaf certificate rotations, and resolved SSH/HTTPS splits. When reverifyFn is non-nil,
// every candidate change is double-verified with a second live dial to prevent CDN flap noise.
func ComputePulseDiff(
	prev *SaasIndexSnapshot,
	curr SaasIndexSnapshot,
	reverifyFn func(domain string, probeSsh bool) (PqcEndpointResult, error),
) PulseChangesSnapshot {
	out := PulseChangesSnapshot{
		SchemaVersion:    "1.0.0",
		GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
		SnapshotDate:     curr.SnapshotDate,
		TotalTracked:     curr.Summary.TotalScanned,
		HybridPqCount:    curr.Summary.HybridPqCount,
		HybridPqPercent:  curr.Summary.HybridPqPercent,
		StrictACount:     curr.Summary.GradeDistribution["A"],
		Upgraded:         []PulseChangeEvent{},
		Regressed:        []PulseChangeEvent{},
		CertRotated:      []PulseChangeEvent{},
		SshSplitResolved: []PulseChangeEvent{},
	}

	if prev == nil {
		return out
	}
	out.PreviousDate = prev.SnapshotDate

	prevByDomain := make(map[string]PqcEndpointResult, len(prev.Endpoints))
	for _, ep := range prev.Endpoints {
		prevByDomain[strings.ToLower(ep.Domain)] = ep
	}
	prevSplitSet := make(map[string]bool, len(prev.Summary.SshHttpsSplitDomains))
	for _, d := range prev.Summary.SshHttpsSplitDomains {
		prevSplitSet[strings.ToLower(d)] = true
	}

	detectedAt := time.Now().UTC().Format(time.RFC3339)

	for _, cur := range curr.Endpoints {
		key := strings.ToLower(cur.Domain)
		old, ok := prevByDomain[key]
		if !ok || !old.Tls.Reachable || !cur.Tls.Reachable {
			continue
		}

		pqUpgraded := !old.Tls.HybridPqSupported && cur.Tls.HybridPqSupported
		pqRegressed := old.Tls.HybridPqSupported && !cur.Tls.HybridPqSupported
		gradeUp := gradeRank(cur.Grade) > gradeRank(old.Grade)
		gradeDown := gradeRank(cur.Grade) < gradeRank(old.Grade)
		certChanged := old.Tls.LeafCertAlgorithm != "" && cur.Tls.LeafCertAlgorithm != "" &&
			old.Tls.LeafCertAlgorithm != cur.Tls.LeafCertAlgorithm
		sshSplitFixed := prevSplitSet[key] && cur.Tls.HybridPqSupported

		if !pqUpgraded && !pqRegressed && !gradeUp && !gradeDown && !certChanged && !sshSplitFixed {
			continue
		}

		verifiedTwice := false
		effective := cur
		if reverifyFn != nil {
			probeSsh := cur.Ssh != nil && cur.Ssh.Probed
			if second, err := reverifyFn(cur.Domain, probeSsh); err == nil && second.Tls.Reachable {
				if second.Grade == cur.Grade &&
					second.Tls.HybridPqSupported == cur.Tls.HybridPqSupported &&
					second.Tls.LeafCertAlgorithm == cur.Tls.LeafCertAlgorithm {
					verifiedTwice = true
					effective = second
				} else {
					// Transient CDN edge flip detected — skip to avoid false-positive alerts
					continue
				}
			} else {
				continue
			}
		}

		if pqUpgraded || gradeUp {
			summary := fmt.Sprintf("%s upgraded from %s (%s) to %s (%s)",
				effective.Domain, old.Grade, old.Tls.NegotiatedGroup, effective.Grade, effective.Tls.NegotiatedGroup)
			if pqUpgraded {
				summary = fmt.Sprintf("%s enabled hybrid PQ %s (upgraded from classical %s · %s -> %s)",
					effective.Domain, effective.Tls.NegotiatedGroup, old.Tls.NegotiatedGroup, old.Grade, effective.Grade)
			}
			out.Upgraded = append(out.Upgraded, PulseChangeEvent{
				Domain:        effective.Domain,
				DisplayName:   effective.DisplayName,
				Category:      effective.Category,
				EventType:     "upgraded",
				DetectedAt:    detectedAt,
				PreviousGrade: old.Grade,
				CurrentGrade:  effective.Grade,
				PreviousGroup: old.Tls.NegotiatedGroup,
				CurrentGroup:  effective.Tls.NegotiatedGroup,
				PreviousCert:  old.Tls.LeafCertAlgorithm,
				CurrentCert:   effective.Tls.LeafCertAlgorithm,
				VerifiedTwice: verifiedTwice,
				Summary:       summary,
			})
		} else if pqRegressed || gradeDown {
			summary := fmt.Sprintf("%s regressed from %s (%s) to %s (%s)",
				effective.Domain, old.Grade, old.Tls.NegotiatedGroup, effective.Grade, effective.Tls.NegotiatedGroup)
			if pqRegressed {
				summary = fmt.Sprintf("%s REGRESSED from hybrid PQ %s back to classical %s (%s -> %s)",
					effective.Domain, old.Tls.NegotiatedGroup, effective.Tls.NegotiatedGroup, old.Grade, effective.Grade)
			}
			out.Regressed = append(out.Regressed, PulseChangeEvent{
				Domain:        effective.Domain,
				DisplayName:   effective.DisplayName,
				Category:      effective.Category,
				EventType:     "regressed",
				DetectedAt:    detectedAt,
				PreviousGrade: old.Grade,
				CurrentGrade:  effective.Grade,
				PreviousGroup: old.Tls.NegotiatedGroup,
				CurrentGroup:  effective.Tls.NegotiatedGroup,
				PreviousCert:  old.Tls.LeafCertAlgorithm,
				CurrentCert:   effective.Tls.LeafCertAlgorithm,
				VerifiedTwice: verifiedTwice,
				Summary:       summary,
			})
		}

		if certChanged {
			out.CertRotated = append(out.CertRotated, PulseChangeEvent{
				Domain:        effective.Domain,
				DisplayName:   effective.DisplayName,
				Category:      effective.Category,
				EventType:     "certRotated",
				DetectedAt:    detectedAt,
				PreviousGrade: old.Grade,
				CurrentGrade:  effective.Grade,
				PreviousGroup: old.Tls.NegotiatedGroup,
				CurrentGroup:  effective.Tls.NegotiatedGroup,
				PreviousCert:  old.Tls.LeafCertAlgorithm,
				CurrentCert:   effective.Tls.LeafCertAlgorithm,
				VerifiedTwice: verifiedTwice,
				Summary: fmt.Sprintf("%s rotated leaf cert from %s to %s",
					effective.Domain, old.Tls.LeafCertAlgorithm, effective.Tls.LeafCertAlgorithm),
			})
		}

		if sshSplitFixed {
			out.SshSplitResolved = append(out.SshSplitResolved, PulseChangeEvent{
				Domain:        effective.Domain,
				DisplayName:   effective.DisplayName,
				Category:      effective.Category,
				EventType:     "sshSplitResolved",
				DetectedAt:    detectedAt,
				PreviousGrade: old.Grade,
				CurrentGrade:  effective.Grade,
				PreviousGroup: old.Tls.NegotiatedGroup,
				CurrentGroup:  effective.Tls.NegotiatedGroup,
				PreviousCert:  old.Tls.LeafCertAlgorithm,
				CurrentCert:   effective.Tls.LeafCertAlgorithm,
				VerifiedTwice: verifiedTwice,
				Summary: fmt.Sprintf("%s closed its SSH/HTTPS PQ split by enabling %s on HTTPS (:443)",
					effective.Domain, effective.Tls.NegotiatedGroup),
			})
		}
	}

	sortEvents := func(list []PulseChangeEvent) {
		sort.SliceStable(list, func(i, j int) bool {
			return list[i].Domain < list[j].Domain
		})
	}
	sortEvents(out.Upgraded)
	sortEvents(out.Regressed)
	sortEvents(out.CertRotated)
	sortEvents(out.SshSplitResolved)

	return out
}

type rssDocument struct {
	XMLName xml.Name   `xml:"rss"`
	Version string     `xml:"version,attr"`
	Channel rssChannel `xml:"channel"`
}

type rssChannel struct {
	Title         string    `xml:"title"`
	Link          string    `xml:"link"`
	Description   string    `xml:"description"`
	LastBuildDate string    `xml:"lastBuildDate"`
	Items         []rssItem `xml:"item"`
}

type rssItem struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	GUID        string `xml:"guid"`
	PubDate     string `xml:"pubDate"`
	Description string `xml:"description"`
}

// RenderChangesRSS encodes a PulseChangesSnapshot as valid RSS 2.0 XML.
func RenderChangesRSS(changes PulseChangesSnapshot, origin string) []byte {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	if origin == "" {
		origin = defaultPublicOrigin
	}

	pubTime := time.Now().UTC()
	if t, err := time.Parse(time.RFC3339, changes.GeneratedAt); err == nil {
		pubTime = t.UTC()
	}

	items := make([]rssItem, 0, len(changes.Upgraded)+len(changes.Regressed)+len(changes.CertRotated)+len(changes.SshSplitResolved)+1)

	appendEvents := func(tag string, evs []PulseChangeEvent) {
		for _, ev := range evs {
			evTime := pubTime
			if t, err := time.Parse(time.RFC3339, ev.DetectedAt); err == nil {
				evTime = t.UTC()
			}
			link := fmt.Sprintf("%s/r/%s", origin, ev.Domain)
			items = append(items, rssItem{
				Title:       fmt.Sprintf("[%s] %s (%s -> %s)", tag, ev.Domain, ev.PreviousGrade, ev.CurrentGrade),
				Link:        link,
				GUID:        fmt.Sprintf("%s#%s-%s-%s", link, changes.SnapshotDate, ev.EventType, ev.CurrentGrade),
				PubDate:     evTime.Format(time.RFC1123Z),
				Description: ev.Summary,
			})
		}
	}

	appendEvents("REGRESSION", changes.Regressed)
	appendEvents("UPGRADE", changes.Upgraded)
	appendEvents("SSH SPLIT FIXED", changes.SshSplitResolved)
	appendEvents("CERT ROTATED", changes.CertRotated)

	// Always include a daily Pulse baseline digest item so feed readers have a valid item on day 1
	items = append(items, rssItem{
		Title: fmt.Sprintf("PQC Internet Pulse (%s): %.1f%% Hybrid PQ across %d top domains (%d strict Grade A)",
			changes.SnapshotDate, changes.HybridPqPercent, changes.TotalTracked, changes.StrictACount),
		Link:        origin,
		GUID:        fmt.Sprintf("%s/#pulse-%s", origin, changes.SnapshotDate),
		PubDate:     pubTime.Format(time.RFC1123Z),
		Description: fmt.Sprintf("Daily live Go 1.26 crypto/tls X25519MLKEM768 scan of %d endpoints: %d hybrid PQ (%.1f%%), %d strict CNSA 2.0 Grade A, %d upgrades, %d regressions.",
			changes.TotalTracked, changes.HybridPqCount, changes.HybridPqPercent, changes.StrictACount, len(changes.Upgraded), len(changes.Regressed)),
	})

	doc := rssDocument{
		Version: "2.0",
		Channel: rssChannel{
			Title:         "PQCheck — Daily PQC Internet Pulse",
			Link:          origin,
			Description:   "Daily live post-quantum TLS 1.3 (RFC 10024 X25519MLKEM768), SSH KEX, and Dec 2 NSA certificate transition feed.",
			LastBuildDate: pubTime.Format(time.RFC1123Z),
			Items:         items,
		},
	}

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	_ = enc.Encode(doc)
	buf.WriteByte('\n')
	return buf.Bytes()
}

// WriteHistorySnapshot writes a lean daily history JSON file (YYYY-MM-DD.json) for time-series lookups.
func WriteHistorySnapshot(historyDir string, snap SaasIndexSnapshot) (string, error) {
	if strings.TrimSpace(historyDir) == "" {
		return "", nil
	}
	if err := os.MkdirAll(historyDir, 0o755); err != nil {
		return "", err
	}
	date := snap.SnapshotDate
	if date == "" {
		date = time.Now().UTC().Format("2006-01-02")
	}
	day := HistoryDaySnapshot{
		SnapshotDate: date,
		GeneratedAt:  snap.GeneratedAt,
		Summary:      snap.Summary,
		Endpoints:    make(map[string]DomainHistoryPoint, len(snap.Endpoints)),
	}
	for _, ep := range snap.Endpoints {
		day.Endpoints[strings.ToLower(ep.Domain)] = DomainHistoryPoint{
			Date:              date,
			Grade:             ep.Grade,
			Score:             ep.Score,
			HybridPqSupported: ep.Tls.HybridPqSupported,
			NegotiatedGroup:   ep.Tls.NegotiatedGroup,
			LeafCertAlgorithm: ep.Tls.LeafCertAlgorithm,
		}
	}
	outPath := filepath.Join(historyDir, date+".json")
	raw, err := json.MarshalIndent(day, "", "  ")
	if err != nil {
		return "", err
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", outPath, time.Now().UnixNano())
	if err := os.WriteFile(tmpPath, append(raw, '\n'), 0o644); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, outPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", err
	}
	return outPath, nil
}

func loadChangesPayload(changesPath, rssPath string, idx *indexPayload, origin string) *changesPayload {
	if changesPath != "" {
		if raw, err := os.ReadFile(changesPath); err == nil {
			var snap PulseChangesSnapshot
			if jerr := json.Unmarshal(raw, &snap); jerr == nil && snap.SchemaVersion != "" {
				var rssBytes []byte
				if rssPath != "" {
					if rb, rerr := os.ReadFile(rssPath); rerr == nil && len(rb) > 0 {
						rssBytes = rb
					}
				}
				if len(rssBytes) == 0 {
					rssBytes = RenderChangesRSS(snap, origin)
				}
				return &changesPayload{raw: raw, rss: rssBytes, snapshot: snap}
			}
		}
	}

	// Graceful fallback: synthesize baseline pulse from loaded index snapshot
	var base PulseChangesSnapshot
	if idx != nil {
		var snap SaasIndexSnapshot
		if err := json.Unmarshal(idx.raw, &snap); err == nil {
			base = ComputePulseDiff(nil, snap, nil)
		}
	}
	if base.SchemaVersion == "" {
		base = PulseChangesSnapshot{
			SchemaVersion:    "1.0.0",
			GeneratedAt:      time.Now().UTC().Format(time.RFC3339),
			SnapshotDate:     time.Now().UTC().Format("2006-01-02"),
			Upgraded:         []PulseChangeEvent{},
			Regressed:        []PulseChangeEvent{},
			CertRotated:      []PulseChangeEvent{},
			SshSplitResolved: []PulseChangeEvent{},
		}
	}
	raw, _ := json.MarshalIndent(base, "", "  ")
	return &changesPayload{
		raw:      raw,
		rss:      RenderChangesRSS(base, origin),
		snapshot: base,
	}
}

func (s *ProbeServer) getChangesPayload() *changesPayload {
	if p := s.changesPayload.Load(); p != nil {
		return p
	}
	idx, _ := s.getIndexPayload()
	p := s.loadBestChangesFromDisk(idx, s.publicOrigin())
	s.changesPayload.Store(p)
	return p
}

func (s *ProbeServer) handleChanges(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	p := s.getChangesPayload()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(p.raw)
	}
}

func (s *ProbeServer) handleChangesRSS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	p := s.getChangesPayload()
	reqOrigin := s.publicOriginForRequest(r)
	rssOut := p.rss
	if reqOrigin != s.publicOrigin() {
		rssOut = RenderChangesRSS(p.snapshot, reqOrigin)
	}
	w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(rssOut)
	}
}

func (s *ProbeServer) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	domain, err := NormalizeAndValidateDomain(r.URL.Query().Get("domain"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	pointsByDate := make(map[string]DomainHistoryPoint)

	// 1. Read persisted daily history snapshots from baked historyDir and live pulseStateDir/history
	historyDirs := make([]string, 0, 2)
	if s.historyDir != "" {
		historyDirs = append(historyDirs, s.historyDir)
	}
	if s.pulseStateDir != "" {
		historyDirs = append(historyDirs, filepath.Join(s.pulseStateDir, "history"))
	}
	for _, dir := range historyDirs {
		if entries, err := os.ReadDir(dir); err == nil {
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				raw, rerr := os.ReadFile(filepath.Join(dir, ent.Name()))
				if rerr != nil {
					continue
				}
				var day HistoryDaySnapshot
				if jerr := json.Unmarshal(raw, &day); jerr != nil {
					continue
				}
				if pt, ok := day.Endpoints[domain]; ok {
					if pt.Date == "" {
						pt.Date = day.SnapshotDate
					}
					pointsByDate[pt.Date] = pt
				}
			}
		}
	}

	// 2. Ensure latest index snapshot point is represented
	if idx, err := s.getIndexPayload(); err == nil {
		if ep, ok := idx.byDomain[domain]; ok {
			d := idx.snapshotDate
			if d == "" && len(ep.ScannedAt) >= 10 {
				d = ep.ScannedAt[:10]
			}
			if d != "" {
				pointsByDate[d] = DomainHistoryPoint{
					Date:              d,
					Grade:             ep.Grade,
					Score:             ep.Score,
					HybridPqSupported: ep.Tls.HybridPqSupported,
					NegotiatedGroup:   ep.Tls.NegotiatedGroup,
					LeafCertAlgorithm: ep.Tls.LeafCertAlgorithm,
				}
			}
		}
	}

	dates := make([]string, 0, len(pointsByDate))
	for d := range pointsByDate {
		dates = append(dates, d)
	}
	sort.Strings(dates)

	points := make([]DomainHistoryPoint, 0, len(dates))
	for _, d := range dates {
		points = append(points, pointsByDate[d])
	}

	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, DomainHistoryResponse{
		Domain: domain,
		Points: points,
	})
}

func (s *ProbeServer) handleAdminReloadIndex(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	expected := s.leads.adminToken
	if expected == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "admin reload endpoint disabled"})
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

	var bodyBytes []byte
	if r.Body != nil {
		limited := io.LimitReader(r.Body, maxAdminPulseBodyBytes+1)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
			return
		}
		if len(rawBody) > maxAdminPulseBodyBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "pulse reload payload exceeds 8MB limit"})
			return
		}
		bodyBytes = bytes.TrimSpace(rawBody)
	}

	// Mode 1: Authenticated JSON push from daily-pulse.yml (persists to /data/pulse + hot-swaps RAM)
	if len(bodyBytes) > 0 {
		var push AdminPulsePushPayload
		if err := json.Unmarshal(bodyBytes, &push); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pulse reload JSON body"})
			return
		}
		if len(push.Index) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "index field is required when pushing a pulse snapshot"})
			return
		}
		var parsedIdx SaasIndexSnapshot
		if err := json.Unmarshal(push.Index, &parsedIdx); err != nil || len(parsedIdx.Endpoints) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "index must be a valid SaasIndexSnapshot with at least 1 endpoint"})
			return
		}
		newIdx, err := buildIndexPayload(push.Index)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("failed to build index payload: %v", err)})
			return
		}

		var newCh *changesPayload
		if len(push.Changes) > 0 {
			var parsedCh PulseChangesSnapshot
			if err := json.Unmarshal(push.Changes, &parsedCh); err != nil || parsedCh.SchemaVersion == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "changes must be a valid PulseChangesSnapshot"})
				return
			}
			rssBytes := []byte(strings.TrimSpace(push.Rss))
			if len(rssBytes) == 0 {
				rssBytes = RenderChangesRSS(parsedCh, s.publicOrigin())
			}
			newCh = &changesPayload{
				raw:      push.Changes,
				rss:      rssBytes,
				snapshot: parsedCh,
			}
		} else {
			base := ComputePulseDiff(nil, parsedIdx, nil)
			rawCh, _ := json.MarshalIndent(base, "", "  ")
			newCh = &changesPayload{
				raw:      rawCh,
				rss:      RenderChangesRSS(base, s.publicOrigin()),
				snapshot: base,
			}
		}

		var parsedDay *HistoryDaySnapshot
		if len(push.HistoryDay) > 0 {
			var day HistoryDaySnapshot
			if err := json.Unmarshal(push.HistoryDay, &day); err != nil || !pulseDateRe.MatchString(day.SnapshotDate) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "historyDay must be a valid HistoryDaySnapshot with YYYY-MM-DD snapshotDate"})
				return
			}
			parsedDay = &day
		}

		persisted := false
		if s.pulseStateDir != "" {
			if err := writeFileAtomic(filepath.Join(s.pulseStateDir, "saas-index.json"), push.Index, 0o644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("failed to persist index: %v", err)})
				return
			}
			if err := writeFileAtomic(filepath.Join(s.pulseStateDir, "changes.json"), newCh.raw, 0o644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("failed to persist changes: %v", err)})
				return
			}
			if err := writeFileAtomic(filepath.Join(s.pulseStateDir, "changes.rss"), newCh.rss, 0o644); err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("failed to persist rss: %v", err)})
				return
			}
			if parsedDay != nil {
				dayFile := filepath.Join(s.pulseStateDir, "history", parsedDay.SnapshotDate+".json")
				if err := writeFileAtomic(dayFile, push.HistoryDay, 0o644); err != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]string{"error": fmt.Sprintf("failed to persist history day: %v", err)})
					return
				}
			}
			persisted = true
		}

		s.indexPayload.Store(newIdx)
		s.changesPayload.Store(newCh)

		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"mode":         "push",
			"persisted":    persisted,
			"etag":         newIdx.etag,
			"domainsCount": len(newIdx.byDomain),
			"snapshotDate": newIdx.snapshotDate,
			"upgraded":     len(newCh.snapshot.Upgraded),
			"regressed":    len(newCh.snapshot.Regressed),
			"reloadedAt":   time.Now().UTC().Format(time.RFC3339),
		})
		return
	}

	// Mode 2: Disk reload (empty body)
	idx, err := s.loadBestIndexFromDisk()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("failed to reload index: %v", err),
		})
		return
	}
	s.indexPayload.Store(idx)

	ch := s.loadBestChangesFromDisk(idx, s.publicOrigin())
	s.changesPayload.Store(ch)

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"mode":         "disk",
		"etag":         idx.etag,
		"domainsCount": len(idx.byDomain),
		"snapshotDate": idx.snapshotDate,
		"reloadedAt":   time.Now().UTC().Format(time.RFC3339),
	})
}
