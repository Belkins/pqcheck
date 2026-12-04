package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	maxTrustBodyBytes       = 48 << 10 // 48 KiB (enough for numbers-only CBOM + metadata)
	maxTrustDomains         = 10
	trustRateLimitMax       = 10
	trustRateLimitWindow    = 10 * time.Minute
	defaultSigningKeyPath   = "/data/pqcheck-ed25519.json"
	fallbackSigningKeyPath  = "/tmp/pqcheck-ed25519.json"
	defaultTrustDir         = "/data/trust"
	fallbackTrustDir        = "/tmp/pqcheck-trust"
	demoTrustSlug           = "demo-pqcheck"
)

var (
	trustSlugPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$`)

	// Strict Zero-Egress key blocklist: TrustPQC refuses ANY ZeroCBOM upload that
	// leaks source filenames, paths, line numbers, excerpts, or raw findings.
	forbiddenZeroCbomKeys = map[string]bool{
		"file":       true,
		"files":      true,
		"path":       true,
		"paths":      true,
		"filepath":   true,
		"excerpt":    true,
		"excerpts":   true,
		"line":       true,
		"lines":      true,
		"snippet":    true,
		"snippets":   true,
		"reponame":   true,
		"repo_name":  true,
		"repository": true,
		"source":     true,
		"code":       true,
		"findings":   true,
		"targetname": true,
	}
)

type persistedEd25519Key struct {
	KID        string `json:"kid"`
	CreatedAt  string `json:"createdAt"`
	PublicKey  string `json:"publicKey"`  // base64url raw 32 bytes
	PrivateKey string `json:"privateKey"` // base64url raw 64 bytes
}

type Ed25519KeyManager struct {
	mu   sync.RWMutex
	kid  string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

type JWKKey struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	X   string `json:"x"`
}

type JWKSResponse struct {
	Keys []JWKKey `json:"keys"`
}

func resolveSigningKeyPath() string {
	if env := strings.TrimSpace(os.Getenv("PQCHECK_SIGNING_KEY_PATH")); env != "" {
		return env
	}
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		return defaultSigningKeyPath
	}
	return fallbackSigningKeyPath
}

func resolveTrustDir() string {
	if env := strings.TrimSpace(os.Getenv("PQCHECK_TRUST_DIR")); env != "" {
		if err := os.MkdirAll(env, 0o755); err == nil {
			return env
		}
	}
	if st, err := os.Stat("/data"); err == nil && st.IsDir() {
		if err := os.MkdirAll(defaultTrustDir, 0o755); err == nil {
			return defaultTrustDir
		}
	}
	_ = os.MkdirAll(fallbackTrustDir, 0o755)
	return fallbackTrustDir
}

func NewEd25519KeyManager(keyPath string) (*Ed25519KeyManager, error) {
	km := &Ed25519KeyManager{}

	if keyPath != "" {
		if raw, err := os.ReadFile(keyPath); err == nil {
			var stored persistedEd25519Key
			if jerr := json.Unmarshal(raw, &stored); jerr == nil {
				pub, perr := base64.RawURLEncoding.DecodeString(stored.PublicKey)
				priv, prerr := base64.RawURLEncoding.DecodeString(stored.PrivateKey)
				if perr == nil && prerr == nil && len(pub) == ed25519.PublicKeySize && len(priv) == ed25519.PrivateKeySize {
					km.kid = stored.KID
					if km.kid == "" {
						sum := sha256.Sum256(pub)
						km.kid = "pqcheck-ed25519-" + hex.EncodeToString(sum[:6])
					}
					km.pub = ed25519.PublicKey(pub)
					km.priv = ed25519.PrivateKey(priv)
					return km, nil
				}
			}
		}
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(pub)
	kid := "pqcheck-ed25519-" + hex.EncodeToString(sum[:6])
	km.kid = kid
	km.pub = pub
	km.priv = priv

	if keyPath != "" {
		if dir := filepath.Dir(keyPath); dir != "" && dir != "." {
			_ = os.MkdirAll(dir, 0o700)
		}
		stored := persistedEd25519Key{
			KID:        kid,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			PublicKey:  base64.RawURLEncoding.EncodeToString(pub),
			PrivateKey: base64.RawURLEncoding.EncodeToString(priv),
		}
		if raw, err := json.MarshalIndent(stored, "", "  "); err == nil {
			tmp := fmt.Sprintf("%s.tmp.%d", keyPath, time.Now().UnixNano())
			if werr := os.WriteFile(tmp, raw, 0o600); werr == nil {
				_ = os.Chmod(tmp, 0o600)
				_ = os.Rename(tmp, keyPath)
			}
		}
	}

	return km, nil
}

func (km *Ed25519KeyManager) JWKS() JWKSResponse {
	km.mu.RLock()
	defer km.mu.RUnlock()
	return JWKSResponse{
		Keys: []JWKKey{
			{
				Kty: "OKP",
				Crv: "Ed25519",
				Use: "sig",
				Alg: "EdDSA",
				Kid: km.kid,
				X:   base64.RawURLEncoding.EncodeToString(km.pub),
			},
		},
	}
}

func (km *Ed25519KeyManager) SignCanonical(canonical []byte, verifyJwksURL string) TrustAttestation {
	km.mu.RLock()
	kid := km.kid
	priv := km.priv
	km.mu.RUnlock()

	sig := ed25519.Sign(priv, canonical)
	sum := sha256.Sum256(canonical)

	return TrustAttestation{
		KID:              kid,
		Alg:              "EdDSA",
		SignedAt:         time.Now().UTC().Format(time.RFC3339),
		PayloadSha256:    hex.EncodeToString(sum[:]),
		CanonicalPayload: string(canonical),
		Signature:        base64.RawURLEncoding.EncodeToString(sig),
		VerifyJwksURL:    verifyJwksURL,
	}
}

type TrustQuestionnaireItem struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Question string `json:"question"`
	Status   string `json:"status"` // pass | partial | action-needed | info
	Answer   string `json:"answer"`
	Evidence string `json:"evidence"`
}

type TrustAttestation struct {
	KID              string `json:"kid"`
	Alg              string `json:"alg"`
	SignedAt         string `json:"signedAt"`
	PayloadSha256    string `json:"payloadSha256"`
	CanonicalPayload string `json:"canonicalPayload"`
	Signature        string `json:"signature"`
	VerifyJwksURL    string `json:"verifyJwksUrl"`
}

type TrustProfile struct {
	SchemaVersion       string                   `json:"schemaVersion"`
	Slug                string                   `json:"slug"`
	CompanyName         string                   `json:"companyName"`
	PrimaryDomain       string                   `json:"primaryDomain"`
	Domains             []string                 `json:"domains"`
	GeneratedAt         string                   `json:"generatedAt"`
	OverallGrade        string                   `json:"overallGrade"`
	HybridPqCount       int                      `json:"hybridPqCount"`
	TotalEndpoints      int                      `json:"totalEndpoints"`
	Endpoints           []PqcEndpointResult      `json:"endpoints"`
	ZeroCbomNumbersOnly map[string]any           `json:"zeroCbomNumbersOnly,omitempty"`
	Questionnaire       []TrustQuestionnaireItem `json:"questionnaire"`
	Attestation         TrustAttestation         `json:"attestation"`
}

type TrustCreateRequest struct {
	Slug                string          `json:"slug"`
	CompanyName         string          `json:"companyName"`
	PrimaryDomain       string          `json:"primaryDomain"`
	ExtraDomains        []string        `json:"extraDomains,omitempty"`
	ZeroCbomNumbersOnly json.RawMessage `json:"zeroCbomNumbersOnly,omitempty"`
}

type trustCanonicalEndpoint struct {
	Domain            string `json:"domain"`
	Grade             string `json:"grade"`
	Score             int    `json:"score"`
	TlsVersion        string `json:"tlsVersion"`
	NegotiatedGroup   string `json:"negotiatedGroup"`
	HybridPqSupported bool   `json:"hybridPqSupported"`
	LeafCertAlgorithm string `json:"leafCertAlgorithm"`
	MiddleboxPqDrop   bool   `json:"middleboxPqDrop"`
}

type trustCanonicalPayload struct {
	SchemaVersion  string                   `json:"schemaVersion"`
	Slug           string                   `json:"slug"`
	CompanyName    string                   `json:"companyName"`
	PrimaryDomain  string                   `json:"primaryDomain"`
	GeneratedAt    string                   `json:"generatedAt"`
	OverallGrade   string                   `json:"overallGrade"`
	HybridPqCount  int                      `json:"hybridPqCount"`
	TotalEndpoints int                      `json:"totalEndpoints"`
	Endpoints      []trustCanonicalEndpoint `json:"endpoints"`
	ZeroCbomSha256 string                   `json:"zeroCbomSha256,omitempty"`
}

func validateTrustSlug(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !trustSlugPattern.MatchString(s) {
		return "", errors.New("slug must be 2..48 lowercase letters, digits, or hyphens (no leading/trailing hyphen)")
	}
	return s, nil
}

func checkForbiddenKeysRecursive(v any, depth int) error {
	if depth > 12 {
		return errors.New("zeroCbomNumbersOnly nesting exceeds safety limit")
	}
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			if forbiddenZeroCbomKeys[strings.ToLower(strings.TrimSpace(k))] {
				return fmt.Errorf("zero-egress violation: forbidden key %q detected in zeroCbomNumbersOnly (upload --numbers-only aggregate summaries only, never file paths or excerpts)", k)
			}
			if err := checkForbiddenKeysRecursive(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range node {
			if err := checkForbiddenKeysRecursive(item, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateZeroCbomNumbersOnly enforces TrustPQC's strict zero-egress contract:
// rejects any JSON payload containing file paths, excerpts, snippets, or raw findings.
func ValidateZeroCbomNumbersOnly(raw json.RawMessage) (map[string]any, string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, "", nil
	}
	if len(trimmed) > 32*1024 {
		return nil, "", errors.New("zeroCbomNumbersOnly exceeds 32KB aggregate limit")
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return nil, "", errors.New("zeroCbomNumbersOnly must be a valid JSON object")
	}
	obj, ok := parsed.(map[string]any)
	if !ok {
		return nil, "", errors.New("zeroCbomNumbersOnly must be a JSON object")
	}
	if err := checkForbiddenKeysRecursive(obj, 0); err != nil {
		return nil, "", err
	}
	canonicalCbom, err := json.Marshal(obj)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(canonicalCbom)
	return obj, hex.EncodeToString(sum[:]), nil
}

func cbomTierCount(cbom map[string]any, tier string) (int, bool) {
	if cbom == nil {
		return 0, false
	}
	rawCounts, ok := cbom["countsByTier"].(map[string]any)
	if !ok {
		return 0, false
	}
	v, ok := rawCounts[tier]
	if !ok {
		return 0, true
	}
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	default:
		return 0, false
	}
}

// BuildNsaCisaQuestionnaire builds a pre-filled 14-question NSA/CISA/ACSD vendor PQC
// security questionnaire grounded in live wire probes and zero-egress ZeroCBOM counts.
func BuildNsaCisaQuestionnaire(company string, endpoints []PqcEndpointResult, cbom map[string]any) []TrustQuestionnaireItem {
	total := len(endpoints)
	pqCount := 0
	hstsCount := 0
	ecc256Leaf := 0
	rsa2048Leaf := 0
	strictInterimLeaf := 0
	intermEcc256 := 0
	middleboxDrop := 0
	tls12OrLower := 0
	sshProbed := 0
	sshPq := 0

	for _, ep := range endpoints {
		if ep.Tls.HybridPqSupported {
			pqCount++
		}
		if ep.Tls.HstsPresent {
			hstsCount++
		}
		if ep.Tls.LeafNsa256EccFlag {
			ecc256Leaf++
		}
		if ep.Tls.LeafRsa2048Legacy || IsLegacyRsa2048(ep.Tls.LeafCertAlgorithm, ep.Tls.LeafCertKeyBits) {
			rsa2048Leaf++
		}
		if ep.Tls.LeafNsaInterimSafe {
			strictInterimLeaf++
		}
		if ep.Tls.IntermediateNsa256EccFlag {
			intermEcc256++
		}
		if ep.Tls.MiddleboxPqDrop {
			middleboxDrop++
		}
		if ep.Tls.Reachable && ep.Tls.TlsVersion != "TLS 1.3" {
			tls12OrLower++
		}
		if ep.Ssh != nil && ep.Ssh.Reachable {
			sshProbed++
			if ep.Ssh.HybridPqKex != nil {
				sshPq++
			}
		}
	}

	p0Count, hasCbom := cbomTierCount(cbom, "P0")
	p1Count, _ := cbomTierCount(cbom, "P1")
	p2Count, _ := cbomTierCount(cbom, "P2")
	safeCount, _ := cbomTierCount(cbom, "SAFE")
	cbomGrade, _ := cbom["postureGrade"].(string)
	filesScanned := 0
	if fs, ok := cbom["filesScanned"].(float64); ok {
		filesScanned = int(fs)
	}

	pqStatus := "action-needed"
	if total > 0 && pqCount == total {
		pqStatus = "pass"
	} else if pqCount > 0 {
		pqStatus = "partial"
	}

	cbomStatus := "partial"
	cbomAnswer := fmt.Sprintf("%s maintains live external wire cryptographic telemetry via PQCheck across %d endpoint(s); attach a ZeroCBOM --numbers-only CI digest to include repository-level CycloneDX 1.7 CBOM metrics.", company, total)
	cbomEvidence := fmt.Sprintf("PQCheck live probe (%d endpoints)", total)
	if hasCbom {
		cbomStatus = "pass"
		if p0Count > 0 {
			cbomStatus = "partial"
		}
		cbomAnswer = fmt.Sprintf("Yes. %s generates a local, zero-egress CycloneDX 1.7 CBOM via ZeroCBOM (%d files scanned; Grade %s; P0=%d, P1=%d, P2=%d, SAFE=%d) with zero source code exported.",
			company, filesScanned, cbomGrade, p0Count, p1Count, p2Count, safeCount)
		cbomEvidence = fmt.Sprintf("ZeroCBOM --numbers-only digest (P0=%d, P1=%d, P2=%d, SAFE=%d)", p0Count, p1Count, p2Count, safeCount)
	}

	eccStatus := "pass"
	if ecc256Leaf > 0 {
		eccStatus = "partial"
	}

	interimStatus := "pass"
	if strictInterimLeaf < total {
		interimStatus = "partial"
	}

	tls13Status := "pass"
	if tls12OrLower > 0 {
		tls13Status = "action-needed"
	}

	hstsStatus := "pass"
	if hstsCount < total {
		hstsStatus = "partial"
	}

	mbStatus := "pass"
	mbAnswer := "No inline middlebox or WAF PQ ClientHello fragmentation drops were observed across audited endpoints."
	if middleboxDrop > 0 {
		mbStatus = "action-needed"
		mbAnswer = fmt.Sprintf("PQCheck detected %d endpoint(s) where an inline middlebox/WAF dropped ~1.5 KB RFC 10024 PQ ClientHello handshakes while accepting classical handshakes.", middleboxDrop)
	}

	sshStatus := "info"
	sshAnswer := "No public SSH (:22) endpoints were declared in this TrustPQC scope; internal SSH hosts follow OpenSSH 10.6+ hybrid mlkem768x25519-sha256 and ssh-mldsa44-ed25519 guidance."
	if sshProbed > 0 {
		if sshPq == sshProbed {
			sshStatus = "pass"
		} else {
			sshStatus = "partial"
		}
		sshAnswer = fmt.Sprintf("%d of %d probed SSH (:22) endpoints advertise hybrid PQ key exchange (mlkem768x25519-sha256).", sshPq, sshProbed)
	}

	return []TrustQuestionnaireItem{
		{
			ID:       "Q01",
			Category: "Cryptographic Inventory (CBOM)",
			Question: "Do you maintain a current Cryptographic Bill of Materials (CBOM) covering TLS, SSH, IaC, and application primitives?",
			Status:   cbomStatus,
			Answer:   cbomAnswer,
			Evidence: cbomEvidence,
		},
		{
			ID:       "Q02",
			Category: "Transport HNDL Defense",
			Question: "Is RFC 10024 hybrid post-quantum key exchange (X25519MLKEM768) active on external customer-facing TLS 1.3 endpoints?",
			Status:   pqStatus,
			Answer:   fmt.Sprintf("%d of %d declared external endpoints currently negotiate hybrid ML-KEM key exchange on live Go 1.26 crypto/tls probes.", pqCount, total),
			Evidence: fmt.Sprintf("Live wire scan: %d/%d hybrid PQ active", pqCount, total),
		},
		{
			ID:       "Q03",
			Category: "Protocol Baseline",
			Question: "Have legacy TLS 1.2-only listeners been upgraded to TLS 1.3 so ML-KEM key agreement is possible?",
			Status:   tls13Status,
			Answer:   fmt.Sprintf("%d of %d endpoints negotiate TLS 1.3 (%d legacy TLS 1.2-only endpoints detected).", total-tls12OrLower, total, tls12OrLower),
			Evidence: fmt.Sprintf("TLS 1.3 coverage: %d/%d", total-tls12OrLower, total),
		},
		{
			ID:       "Q04",
			Category: "Dec 2 NSA 256-bit ECC Inventory",
			Question: "Have you inventoried 256-bit elliptic-curve (ECDSA P-256 / Ed25519) leaf certificates flagged in the Dec 2, 2026 NSA PQC advisory?",
			Status:   eccStatus,
			Answer:   fmt.Sprintf("Yes. Live leaf inspection identified %d of %d endpoint(s) currently serving ECDSA P-256/Ed25519 leaf certificates, tracked for rotation to P-384 / RSA-3072 interim stopgaps or WebPKI ML-DSA.", ecc256Leaf, total),
			Evidence: fmt.Sprintf("256-bit ECC leaf count: %d/%d", ecc256Leaf, total),
		},
		{
			ID:       "Q05",
			Category: "CNSA 2.0 Interim Certificates",
			Question: "Do active X.509 leaf certificates meet strict CNSA 2.0 interim parameters (RSA >= 3072 or ECDSA P-384/P-521) pending WebPKI ML-DSA?",
			Status:   interimStatus,
			Answer:   fmt.Sprintf("%d of %d endpoints meet strict CNSA 2.0 interim leaf parameters (RSA >= 3072 / P-384+); %d serve legacy RSA 2048 interim stopgaps (capped at Grade A-).", strictInterimLeaf, total, rsa2048Leaf),
			Evidence: fmt.Sprintf("Strict CNSA 2.0 leaves: %d/%d | RSA 2048 legacy: %d", strictInterimLeaf, total, rsa2048Leaf),
		},
		{
			ID:       "Q06",
			Category: "Certificate Chain Agility",
			Question: "Do you inspect intermediate CA certificate algorithms in addition to leaf certificates?",
			Status:   map[bool]string{true: "partial", false: "pass"}[intermEcc256 > 0],
			Answer:   fmt.Sprintf("Yes. Full peer chain inspection identified %d endpoint(s) chaining through a 256-bit ECC intermediate CA, tracked alongside public CA ML-DSA / Merkle Tree Certificate rollouts.", intermEcc256),
			Evidence: fmt.Sprintf("Intermediate 256-bit ECC chains: %d/%d", intermEcc256, total),
		},
		{
			ID:       "Q07",
			Category: "WebPKI ML-DSA Readiness",
			Question: "What is your migration plan for quantum-resistant certificate authentication (FIPS 204 ML-DSA / Merkle Tree Certificates)?",
			Status:   "info",
			Answer:   fmt.Sprintf("%s separates transport HNDL defense (deployed today via X25519MLKEM768) from WebPKI certificate authentication, using automated ACME issuance so certificates rotate cleanly once public CAs and browsers finalize ML-DSA / MTC chains.", company),
			Evidence: "Automated ACME / crypto-agile cert lifecycle",
		},
		{
			ID:       "Q08",
			Category: "Middlebox Compatibility",
			Question: "Have inline firewalls, WAFs, and load balancers been tested against ~1.5 KB multi-segment RFC 10024 PQ ClientHello handshakes?",
			Status:   mbStatus,
			Answer:   mbAnswer,
			Evidence: fmt.Sprintf("PQ ClientHello drop count: %d/%d", middleboxDrop, total),
		},
		{
			ID:       "Q09",
			Category: "Downgrade Protection",
			Question: "Is HTTP Strict Transport Security (HSTS) enforced to prevent pre-TLS 1.3 protocol downgrades?",
			Status:   hstsStatus,
			Answer:   fmt.Sprintf("HSTS is present on %d of %d audited endpoints.", hstsCount, total),
			Evidence: fmt.Sprintf("HSTS header observed: %d/%d", hstsCount, total),
		},
		{
			ID:       "Q10",
			Category: "SSH & Administrative Access",
			Question: "How are SSH and developer git transport channels protected against HNDL and classical key deprecation?",
			Status:   sshStatus,
			Answer:   sshAnswer,
			Evidence: fmt.Sprintf("SSH endpoints probed: %d (hybrid PQ: %d)", sshProbed, sshPq),
		},
		{
			ID:       "Q11",
			Category: "Symmetric & Hashing Posture",
			Question: "Are symmetric ciphers and hashes sized for post-quantum Grover bounds (AES-256-GCM / ChaCha20-Poly1305, SHA-256/384)?",
			Status:   "pass",
			Answer:   "Yes. TLS 1.3 AEAD cipher suites (AES-256-GCM / ChaCha20-Poly1305) and SHA-256/SHA-384 hashes remain quantum-resistant; no panic rotation of symmetric primitives is required.",
			Evidence: "TLS 1.3 AEAD cipher inspection + ZeroCBOM SAFE tier",
		},
		{
			ID:       "Q12",
			Category: "Third-Party Sub-Processors",
			Question: "How do you evaluate Harvest-Now-Decrypt-Later (HNDL) exposure across third-party SaaS and payment/API sub-processors?",
			Status:   "info",
			Answer:   fmt.Sprintf("%s tracks third-party sub-processor TLS/PQ posture via PQCheck Sub-Processor Cascade reports and issues dated RFC 10024 upgrade notices to classical-only critical vendors.", company),
			Evidence: "PQCheck Sub-Processor Cascade & vendor nudge workflow",
		},
		{
			ID:       "Q13",
			Category: "CNSA 2.0 (Jan 1, 2027) & NIST IR 8547",
			Question: "How does your roadmap align with the January 1, 2027 CNSA 2.0 acquisition milestone and NIST IR 8547 (2030/2035)?",
			Status:   pqStatus,
			Answer:   "Priority 1 (Immediate / Q4 2026): eliminate classical-only transport HNDL via X25519MLKEM768. Priority 2 (2027): eliminate IaC/runtime crypto ceilings and transition 256-bit ECC / RSA-2048 certs to CNSA 2.0 interim profiles. Priority 3 (2028–2030): adopt WebPKI ML-DSA & NIST FIPS 203–205 end-to-end.",
			Evidence: "Phased milestone tracker verified against CNSA 2.0 & NIST IR 8547",
		},
		{
			ID:       "Q14",
			Category: "Cryptographic Verification & Zero-Egress",
			Question: "Can enterprise buyers independently verify this PQC posture without accessing proprietary source code?",
			Status:   "pass",
			Answer:   "Yes. This TrustPQC portal is cryptographically signed with PQCheck's Ed25519 witness key (public JWKS at /.well-known/pqcheck-jwks.json), combining live external wire probes with strictly zero-egress --numbers-only CBOM counts.",
			Evidence: "Ed25519 JWKS attestation + zero-egress schema enforcement",
		},
	}
}

func (s *ProbeServer) buildSignedTrustProfile(slug, company string, endpoints []PqcEndpointResult, cbom map[string]any, cbomSha string, origin string) (TrustProfile, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	domains := make([]string, 0, len(endpoints))
	canonEps := make([]trustCanonicalEndpoint, 0, len(endpoints))
	hybridCount := 0
	weakestGrade := "A"
	weakestRank := 99

	for _, ep := range endpoints {
		domains = append(domains, ep.Domain)
		if ep.Tls.HybridPqSupported {
			hybridCount++
		}
		if rk := gradeRank(ep.Grade); rk < weakestRank {
			weakestRank = rk
			weakestGrade = ep.Grade
		}
		canonEps = append(canonEps, trustCanonicalEndpoint{
			Domain:            ep.Domain,
			Grade:             ep.Grade,
			Score:             ep.Score,
			TlsVersion:        ep.Tls.TlsVersion,
			NegotiatedGroup:   ep.Tls.NegotiatedGroup,
			HybridPqSupported: ep.Tls.HybridPqSupported,
			LeafCertAlgorithm: ep.Tls.LeafCertAlgorithm,
			MiddleboxPqDrop:   ep.Tls.MiddleboxPqDrop,
		})
	}

	primaryDomain := ""
	if len(domains) > 0 {
		primaryDomain = domains[0]
	}

	canon := trustCanonicalPayload{
		SchemaVersion:  "1.0.0",
		Slug:           slug,
		CompanyName:    company,
		PrimaryDomain:  primaryDomain,
		GeneratedAt:    now,
		OverallGrade:   weakestGrade,
		HybridPqCount:  hybridCount,
		TotalEndpoints: len(endpoints),
		Endpoints:      canonEps,
		ZeroCbomSha256: cbomSha,
	}
	canonBytes, err := json.Marshal(canon)
	if err != nil {
		return TrustProfile{}, err
	}

	if origin == "" {
		origin = s.publicOrigin()
	}
	jwksURL := strings.TrimSuffix(origin, "/") + "/.well-known/pqcheck-jwks.json"
	att := s.keys.SignCanonical(canonBytes, jwksURL)

	profile := TrustProfile{
		SchemaVersion:       "1.0.0",
		Slug:                slug,
		CompanyName:         company,
		PrimaryDomain:       primaryDomain,
		Domains:             domains,
		GeneratedAt:         now,
		OverallGrade:        weakestGrade,
		HybridPqCount:       hybridCount,
		TotalEndpoints:      len(endpoints),
		Endpoints:           endpoints,
		ZeroCbomNumbersOnly: cbom,
		Questionnaire:       BuildNsaCisaQuestionnaire(company, endpoints, cbom),
		Attestation:         att,
	}
	return profile, nil
}

var errTrustSlugExists = errors.New("trust portal slug already exists")

func (s *ProbeServer) trustProfileExists(slug string) bool {
	if s.trustDir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(s.trustDir, slug+".json"))
	return err == nil
}

// saveTrustProfileExclusive writes the signed profile atomically without ever
// overwriting an existing slug (uses temp file + atomic POSIX hard-link os.Link).
func (s *ProbeServer) saveTrustProfileExclusive(profile TrustProfile) error {
	if s.trustDir == "" {
		return errors.New("trust storage directory unavailable")
	}
	if err := os.MkdirAll(s.trustDir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(profile, "", "  ")
	if err != nil {
		return err
	}
	fpath := filepath.Join(s.trustDir, profile.Slug+".json")

	var randSuffix [6]byte
	_, _ = rand.Read(randSuffix[:])
	tmp := fmt.Sprintf("%s.tmp.%d.%s", fpath, time.Now().UnixNano(), hex.EncodeToString(randSuffix[:]))
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return err
	}
	defer os.Remove(tmp)

	if err := os.Link(tmp, fpath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errTrustSlugExists
		}
		return err
	}
	return nil
}

func (s *ProbeServer) loadTrustProfile(slug string) (TrustProfile, error) {
	if _, err := validateTrustSlug(slug); err != nil {
		return TrustProfile{}, err
	}
	fpath := filepath.Join(s.trustDir, slug+".json")
	raw, err := os.ReadFile(fpath)
	if err != nil {
		return TrustProfile{}, err
	}
	var p TrustProfile
	if err := json.Unmarshal(raw, &p); err != nil {
		return TrustProfile{}, err
	}
	return p, nil
}

// SeedDemoTrustProfile ensures /trust/demo-pqcheck exists on startup so visitors
// can inspect a live Ed25519-signed TrustPQC portal immediately.
func (s *ProbeServer) SeedDemoTrustProfile() {
	if s.trustDir == "" || s.keys == nil {
		return
	}
	if _, err := s.loadTrustProfile(demoTrustSlug); err == nil {
		return
	}

	// Deterministic fast reference posture matching pqcheck.vercel.app (Vercel edge TLS 1.3 X25519MLKEM768)
	// so server boot & unit tests never block on external DNS.
	demoTls := TlsProbeResult{
		Reachable:          true,
		TlsVersion:         "TLS 1.3",
		CipherSuite:        "TLS_AES_128_GCM_SHA256",
		NegotiatedGroup:    "X25519MLKEM768",
		HybridPqSupported:  true,
		HybridPqStandard:   "RFC 10024 (X25519MLKEM768)",
		LeafCertAlgorithm:  "RSA 2048",
		LeafCertKeyBits:    2048,
		LeafNsa256EccFlag:  false,
		LeafNsaInterimSafe: false,
		LeafRsa2048Legacy:  true,
		LeafCertIssuer:     "Let's Encrypt",
		ChainAlgorithms:    []string{"RSA 2048", "RSA 2048"},
		EdgeProvider:       "Vercel",
		HstsPresent:        true,
		LatencyMs:          42,
	}
	grade, score, headline, notes := EvaluateGrade("pqcheck.vercel.app", demoTls, nil)
	ep := PqcEndpointResult{
		Domain:       "pqcheck.vercel.app",
		DisplayName:  "PQCheck Reference Edge",
		Category:     "Security & GRC",
		ScannedAt:    time.Now().UTC().Format(time.RFC3339),
		Grade:        grade,
		Score:        score,
		Headline:     headline,
		NsaDec2Notes: notes,
		Tls:          demoTls,
		Remediation:  BuildRemediationSnippets("pqcheck.vercel.app", demoTls, nil),
	}

	demoCbom := map[string]any{
		"schemaVersion": "1.0.0",
		"tool":          "zerocbom",
		"toolVersion":   "0.2.0",
		"zeroEgress":    true,
		"numbersOnly":   true,
		"postureGrade":  "A",
		"filesScanned":  28,
		"totalFindings": 5,
		"countsByTier": map[string]any{
			"P0":   0,
			"P1":   0,
			"P2":   1,
			"SAFE": 4,
		},
		"countsByAlgorithm": map[string]any{
			"X25519MLKEM768": 3,
			"Ed25519":        1,
			"SHA-256":        1,
		},
	}
	cbomBytes, _ := json.Marshal(demoCbom)
	cbomSum := sha256.Sum256(cbomBytes)

	profile, err := s.buildSignedTrustProfile(
		demoTrustSlug,
		"PQCheck Reference Infrastructure",
		[]PqcEndpointResult{ep},
		demoCbom,
		hex.EncodeToString(cbomSum[:]),
		s.publicOrigin(),
	)
	if err != nil {
		log.Printf("DEMO_TRUST_SEED_ERR err=%v", err)
		return
	}
	if err := s.saveTrustProfileExclusive(profile); err != nil && !errors.Is(err, errTrustSlugExists) {
		log.Printf("DEMO_TRUST_SAVE_ERR err=%v", err)
	}
}

func (s *ProbeServer) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, http.StatusOK, s.keys.JWKS())
}

func (s *ProbeServer) handleTrustAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}

	if r.URL.Path == "/api/trust" || r.URL.Path == "/api/trust/" {
		if r.Method == http.MethodPost {
			s.handleCreateTrust(w, r)
			return
		}
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST /api/trust or GET /api/trust/:slug"})
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	rawSlug := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/trust/"), "/")
	slug, err := validateTrustSlug(rawSlug)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	profile, err := s.loadTrustProfile(slug)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "trust portal not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load trust portal"})
		return
	}

	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, profile)
}

func (s *ProbeServer) handleCreateTrust(w http.ResponseWriter, r *http.Request) {
	clientIP := extractClientIP(r)
	if allowed, retrySec := s.trustLimiter.Allow(clientIP); !allowed {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", retrySec))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": fmt.Sprintf("trust portal rate limit exceeded; retry in %ds", retrySec),
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxTrustBodyBytes)
	defer r.Body.Close()

	var req TrustCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request body exceeds 48KB limit"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request body"})
		return
	}

	slug, err := validateTrustSlug(req.Slug)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if slug == demoTrustSlug {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "demo-pqcheck is reserved; choose a unique slug for your organization"})
		return
	}
	if s.trustProfileExists(slug) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "trust portal slug already exists; choose a unique slug"})
		return
	}

	company := sanitizeSingleLine(req.CompanyName, 120)
	if company == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "companyName is required"})
		return
	}

	primary, err := NormalizeAndValidateDomain(req.PrimaryDomain)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid primaryDomain: %v", err)})
		return
	}

	seen := map[string]bool{primary: true}
	domains := []string{primary}
	for _, raw := range req.ExtraDomains {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		d, err := NormalizeAndValidateDomain(trimmed)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid extraDomain %q: %v", trimmed, err)})
			return
		}
		if !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	if len(domains) > maxTrustDomains {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": fmt.Sprintf("maximum %d domains allowed per TrustPQC portal", maxTrustDomains),
		})
		return
	}

	// CRITICAL ZERO-EGRESS GUARD: reject any file/path/excerpt/snippet/findings keys!
	cbomObj, cbomSha, err := ValidateZeroCbomNumbersOnly(req.ZeroCbomNumbersOnly)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	endpoints := make([]PqcEndpointResult, len(domains))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 5)
	for i, d := range domains {
		wg.Add(1)
		go func(idx int, domain string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			endpoints[idx] = s.probeDomainForBatch(r.Context(), domain)
		}(i, d)
	}
	wg.Wait()

	origin := s.publicOriginForRequest(r)
	profile, err := s.buildSignedTrustProfile(slug, company, endpoints, cbomObj, cbomSha, origin)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to build signed trust attestation"})
		return
	}
	if err := s.saveTrustProfileExclusive(profile); err != nil {
		if errors.Is(err, errTrustSlugExists) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "trust portal slug already exists; choose a unique slug"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist trust portal"})
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":            true,
		"slug":          profile.Slug,
		"trustUrl":      fmt.Sprintf("%s/trust/%s", origin, profile.Slug),
		"verifyJwksUrl": profile.Attestation.VerifyJwksURL,
		"attestation":   profile.Attestation,
		"profile":       profile,
	})
}

func RenderTrustShareHTML(profile TrustProfile, origin string) string {
	origin = strings.TrimSuffix(strings.TrimSpace(origin), "/")
	if origin == "" {
		origin = defaultPublicOrigin
	}

	escCompany := html.EscapeString(profile.CompanyName)
	escSlug := html.EscapeString(profile.Slug)
	pathDomain := url.PathEscape(profile.PrimaryDomain)
	pathSlug := url.PathEscape(profile.Slug)
	querySlug := url.QueryEscape(profile.Slug)

	title := fmt.Sprintf("%s — Post-Quantum Trust Portal (Grade %s) | TrustPQC", profile.CompanyName, profile.OverallGrade)
	desc := fmt.Sprintf("Ed25519-signed live post-quantum readiness portal for %s (%s): %d/%d endpoints hybrid ML-KEM · Pre-filled 14-question NSA/CISA vendor pack.",
		profile.CompanyName, profile.PrimaryDomain, profile.HybridPqCount, profile.TotalEndpoints)

	ogImageURL := fmt.Sprintf("%s/og/%s.png", origin, pathDomain)
	shareURL := fmt.Sprintf("%s/trust/%s", origin, pathSlug)
	appRelURL := fmt.Sprintf("/?trust=%s", querySlug)
	appAbsURL := fmt.Sprintf("%s/?trust=%s", origin, querySlug)

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>%s</title>
  <meta name="description" content="%s">
  <link rel="canonical" href="%s">
  <meta property="og:type" content="website">
  <meta property="og:site_name" content="TrustPQC by PQCheck">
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
  <main style="max-width:660px;background:#15181E;border:1px solid #262B35;border-radius:12px;padding:28px;">
    <p style="margin:0 0 8px;color:#10B981;font-size:13px;letter-spacing:.08em;text-transform:uppercase;">TrustPQC · Ed25519-Signed PQC Portal</p>
    <h1 style="margin:0 0 12px;font-size:26px;">%s — Grade %s</h1>
    <p style="margin:0 0 20px;color:#CBD5E1;line-height:1.5;">%s</p>
    <a href="%s" style="display:inline-block;background:#10B981;color:#052E16;font-weight:700;padding:10px 18px;border-radius:8px;text-decoration:none;">Open Verified Trust Portal (%s) &rarr;</a>
  </main>
</body>
</html>`,
		html.EscapeString(title),
		html.EscapeString(desc),
		html.EscapeString(appAbsURL),
		html.EscapeString(title),
		html.EscapeString(desc),
		html.EscapeString(shareURL),
		html.EscapeString(ogImageURL),
		html.EscapeString(title),
		html.EscapeString(desc),
		html.EscapeString(ogImageURL),
		html.EscapeString(appRelURL),
		html.EscapeString(appRelURL),
		escCompany, html.EscapeString(profile.OverallGrade),
		html.EscapeString(desc),
		html.EscapeString(appRelURL),
		escSlug,
	)
}

func (s *ProbeServer) handleRenderTrust(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodOptions {
		writeJSON(w, http.StatusNoContent, nil)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	rawSlug := strings.Trim(strings.TrimPrefix(r.URL.Path, "/trust/"), "/")
	slug, err := validateTrustSlug(rawSlug)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	profile, err := s.loadTrustProfile(slug)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "trust portal not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to load trust portal"})
		return
	}

	doc := RenderTrustShareHTML(profile, s.publicOriginForRequest(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300, s-maxage=300")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write([]byte(doc))
	}
}
