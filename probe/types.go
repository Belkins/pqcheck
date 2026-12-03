package main

const EngineVersion = "pqcheck-go/2.0.0 (go1.26.2 crypto/tls X25519MLKEM768)"

type RemediationSnippet struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Target     string `json:"target"`
	EtaMinutes int    `json:"etaMinutes"`
	Summary    string `json:"summary"`
	Language   string `json:"language"`
	Code       string `json:"code"`
}

type TlsProbeResult struct {
	Reachable                 bool     `json:"reachable"`
	Error                     string   `json:"error,omitempty"`
	TlsVersion                string   `json:"tlsVersion"`
	CipherSuite               string   `json:"cipherSuite"`
	NegotiatedGroup           string   `json:"negotiatedGroup"`
	HybridPqSupported         bool     `json:"hybridPqSupported"`
	HybridPqStandard          string   `json:"hybridPqStandard"`
	Alpn                      string   `json:"alpn,omitempty"`
	LeafCertAlgorithm         string   `json:"leafCertAlgorithm"`
	LeafCertKeyBits           int      `json:"leafCertKeyBits"`
	LeafNsa256EccFlag         bool     `json:"leafNsa256EccFlag"`
	LeafNsaInterimSafe        bool     `json:"leafNsaInterimSafe"`
	LeafRsa2048Legacy         bool     `json:"leafRsa2048Legacy"`
	LeafCertIssuer            string   `json:"leafCertIssuer"`
	LeafCertNotAfter          string   `json:"leafCertNotAfter,omitempty"`
	ChainAlgorithms           []string `json:"chainAlgorithms"`
	IntermediateNsa256EccFlag bool     `json:"intermediateNsa256EccFlag"`
	MiddleboxPqDrop           bool     `json:"middleboxPqDrop"`
	MiddleboxPqError          string   `json:"middleboxPqError,omitempty"`
	EdgeProvider              string   `json:"edgeProvider"`
	ServerHeader              string   `json:"serverHeader,omitempty"`
	HstsPresent               bool     `json:"hstsPresent"`
	LatencyMs                 int64    `json:"latencyMs"`
}

type SshProbeResult struct {
	Probed             bool     `json:"probed"`
	Reachable          bool     `json:"reachable"`
	Error              string   `json:"error,omitempty"`
	Banner             string   `json:"banner,omitempty"`
	KexAlgorithms      []string `json:"kexAlgorithms"`
	HostKeyAlgorithms  []string `json:"hostKeyAlgorithms"`
	HybridPqKex        *string  `json:"hybridPqKex"`
	HybridPqHostKey    *string  `json:"hybridPqHostKey"`
	Ed25519HostKeyFlag bool     `json:"ed25519HostKeyFlag"`
	LatencyMs          int64    `json:"latencyMs"`
}

type MxProbeResult struct {
	Probed            bool     `json:"probed"`
	MxHosts           []string `json:"mxHosts"`
	PrimaryMx         string   `json:"primaryMx,omitempty"`
	MailProvider      string   `json:"mailProvider,omitempty"`
	StarttlsAttempted bool     `json:"starttlsAttempted"`
	StarttlsSupported *bool    `json:"starttlsSupported,omitempty"`
	StarttlsHybridPq  *bool    `json:"starttlsHybridPq,omitempty"`
	StarttlsGroup     string   `json:"starttlsGroup,omitempty"`
	Note              string   `json:"note,omitempty"`
}

type PqcEndpointResult struct {
	Domain       string               `json:"domain"`
	DisplayName  string               `json:"displayName,omitempty"`
	Category     string               `json:"category,omitempty"`
	ScannedAt    string               `json:"scannedAt"`
	ResolvedIp   string               `json:"resolvedIp,omitempty"`
	Grade        string               `json:"grade"`
	Score        int                  `json:"score"`
	Headline     string               `json:"headline"`
	NsaDec2Notes []string             `json:"nsaDec2Notes"`
	Tls          TlsProbeResult       `json:"tls"`
	Ssh          *SshProbeResult      `json:"ssh,omitempty"`
	Mx           *MxProbeResult       `json:"mx,omitempty"`
	Remediation  []RemediationSnippet `json:"remediation"`
}

type CategoryStat struct {
	Total         int `json:"total"`
	Reachable     int `json:"reachable"`
	HybridPq      int `json:"hybridPq"`
	Nsa256EccLeaf int `json:"nsa256EccLeaf"`
}

type SaasIndexSummary struct {
	TotalScanned         int                     `json:"totalScanned"`
	ReachableCount       int                     `json:"reachableCount"`
	HybridPqCount        int                     `json:"hybridPqCount"`
	HybridPqPercent      float64                 `json:"hybridPqPercent"`
	Nsa256EccLeafCount   int                     `json:"nsa256EccLeafCount"`
	Nsa256EccLeafPercent float64                 `json:"nsa256EccLeafPercent"`
	ClassicalOnlyCount   int                     `json:"classicalOnlyCount"`
	ClassicalOnlyPercent float64                 `json:"classicalOnlyPercent"`
	SshProbedCount       int                     `json:"sshProbedCount"`
	SshHybridPqCount     int                     `json:"sshHybridPqCount"`
	SshHttpsSplitDomains []string                `json:"sshHttpsSplitDomains"`
	GradeDistribution    map[string]int          `json:"gradeDistribution"`
	CategoryStats        map[string]CategoryStat `json:"categoryStats"`
}

type SaasIndexSnapshot struct {
	SchemaVersion   string              `json:"schemaVersion"`
	SnapshotDate    string              `json:"snapshotDate"`
	GeneratedAt     string              `json:"generatedAt"`
	EngineVersion   string              `json:"engineVersion"`
	MethodologyNote string              `json:"methodologyNote"`
	Summary         SaasIndexSummary    `json:"summary"`
	Endpoints       []PqcEndpointResult `json:"endpoints"`
}
