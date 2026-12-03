/**
 * PQCheck shared TypeScript schema for live API responses (/api/scan, /api/index)
 * and the pre-scanned Top-100+ SaaS & AI APIs dataset (saas-index-2026-12-03.json).
 *
 * Strictly reflects primary measurements from Go 1.26 crypto/tls (native
 * X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024), live SSH KEXINIT
 * negotiation, and DNS MX lookups.
 */

export type PqcGrade = 'A' | 'A-' | 'B' | 'C' | 'D' | 'F';

export type SaasCategory =
  | 'AI Labs'
  | 'DevTools'
  | 'Cloud & CDN'
  | 'Auth & Identity'
  | 'Payments & FinTech'
  | 'Banking & Enterprise'
  | 'Security & GRC'
  | 'Productivity & SaaS';

export type EdgeProvider =
  | 'Cloudflare'
  | 'AWS CloudFront'
  | 'AWS ALB'
  | 'Google Cloud'
  | 'Fastly'
  | 'Vercel'
  | 'Azure Front Door'
  | 'Akamai'
  | 'NGINX'
  | 'Caddy'
  | 'GitHub Pages'
  | 'Custom / Unknown';

export interface RemediationSnippet {
  id: string;
  title: string;
  target: string;
  etaMinutes: number;
  summary: string;
  language: string;
  code: string;
}

export interface TlsProbeResult {
  reachable: boolean;
  error?: string;
  tlsVersion: string;
  cipherSuite: string;
  negotiatedGroup: string;
  hybridPqSupported: boolean;
  hybridPqStandard:
    | 'RFC 10024 (X25519MLKEM768)'
    | 'SecP256r1MLKEM768'
    | 'SecP384r1MLKEM1024'
    | 'None';
  alpn?: string;
  leafCertAlgorithm: string;
  leafCertKeyBits: number;
  /**
   * True when the leaf certificate uses ECDSA P-256 or Ed25519 — the 256-bit
   * elliptic-curve family flagged for urgent inventory in the Dec 2, 2026 NSA
   * PQC advisory (per Filippo Valsorda's analysis of NSA's curve exclusions).
   */
  leafNsa256EccFlag: boolean;
  /**
   * True when the leaf certificate meets strict CNSA 2.0 / Dec 2 NSA interim
   * parameters (RSA >= 3072, ECDSA P-384, ECDSA P-521, or ML-DSA).
   */
  leafNsaInterimSafe: boolean;
  /**
   * True when the leaf certificate uses legacy RSA 2048 (acceptable short-term
   * WebPKI interim stopgap, but below strict CNSA 2.0 RSA-3072 -> capped at A-).
   */
  leafRsa2048Legacy?: boolean;
  leafCertIssuer: string;
  leafCertNotAfter?: string;
  chainAlgorithms: string[];
  /**
   * True when any intermediate certificate in chainAlgorithms[1:] uses a
   * Dec 2 NSA-flagged 256-bit elliptic curve (ECDSA P-256 / Ed25519).
   */
  intermediateNsa256EccFlag?: boolean;
  /**
   * True when the initial TLS 1.3 ClientHello offering hybrid PQ groups
   * (X25519MLKEM768) failed or timed out while a smaller classical-only
   * ClientHello succeeded — indicating an inline middlebox/WAF dropping
   * fragmented ~1.5 KB PQ ClientHello packets.
   */
  middleboxPqDrop?: boolean;
  middleboxPqError?: string;
  edgeProvider: EdgeProvider;
  serverHeader?: string;
  hstsPresent: boolean;
  latencyMs: number;
}

export interface SshProbeResult {
  probed: boolean;
  reachable: boolean;
  error?: string;
  banner?: string;
  kexAlgorithms: string[];
  hostKeyAlgorithms: string[];
  hybridPqKex: string | null;
  hybridPqHostKey: string | null;
  /**
   * True when server advertises classical ssh-ed25519 without hybrid
   * ssh-mldsa44-ed25519 (OpenSSH 10.6+).
   */
  ed25519HostKeyFlag: boolean;
  latencyMs: number;
}

export interface MxProbeResult {
  probed: boolean;
  mxHosts: string[];
  primaryMx?: string;
  mailProvider?: string;
  starttlsAttempted: boolean;
  starttlsSupported?: boolean;
  starttlsHybridPq?: boolean;
  starttlsGroup?: string;
  note?: string;
}

export interface PqcEndpointResult {
  domain: string;
  displayName?: string;
  category?: SaasCategory;
  scannedAt: string;
  resolvedIp?: string;
  grade: PqcGrade;
  score: number;
  headline: string;
  nsaDec2Notes: string[];
  tls: TlsProbeResult;
  ssh?: SshProbeResult;
  mx?: MxProbeResult;
  remediation: RemediationSnippet[];
}

export interface CategoryStat {
  total: number;
  reachable: number;
  hybridPq: number;
  nsa256EccLeaf: number;
}

export interface SaasIndexSummary {
  totalScanned: number;
  reachableCount: number;
  hybridPqCount: number;
  hybridPqPercent: number;
  nsa256EccLeafCount: number;
  nsa256EccLeafPercent: number;
  classicalOnlyCount: number;
  classicalOnlyPercent: number;
  sshProbedCount: number;
  sshHybridPqCount: number;
  sshHttpsSplitDomains: string[];
  gradeDistribution: Record<PqcGrade, number>;
  categoryStats: Record<string, CategoryStat>;
}

export interface SaasIndexSnapshot {
  schemaVersion: '1.0.0';
  snapshotDate: string;
  generatedAt: string;
  engineVersion: string;
  methodologyNote: string;
  summary: SaasIndexSummary;
  endpoints: PqcEndpointResult[];
}

// ==================== WAVE B: PQC INTERNET PULSE, CASCADE & TRUSTPQC ====================

export interface PulseChangeEvent {
  domain: string;
  displayName?: string;
  category?: SaasCategory | string;
  eventType: 'upgraded' | 'regressed' | 'certRotated' | 'sshSplitResolved';
  detectedAt: string;
  previousGrade: PqcGrade | string;
  currentGrade: PqcGrade | string;
  previousGroup: string;
  currentGroup: string;
  previousCert?: string;
  currentCert?: string;
  verifiedTwice: boolean;
  summary: string;
}

export interface PulseChangesSnapshot {
  schemaVersion: '1.0.0';
  generatedAt: string;
  snapshotDate: string;
  previousDate?: string;
  totalTracked: number;
  hybridPqCount: number;
  hybridPqPercent: number;
  strictACount: number;
  upgraded: PulseChangeEvent[];
  regressed: PulseChangeEvent[];
  certRotated: PulseChangeEvent[];
  sshSplitResolved: PulseChangeEvent[];
}

export interface DomainHistoryPoint {
  date: string;
  grade: PqcGrade | string;
  score: number;
  hybridPqSupported: boolean;
  negotiatedGroup: string;
  leafCertAlgorithm: string;
}

export interface DomainHistoryResponse {
  domain: string;
  points: DomainHistoryPoint[];
}

export interface CascadeRequest {
  company?: string;
  domains: string[];
}

export interface VendorNudgeTemplate {
  domain: string;
  grade: PqcGrade | string;
  tlsVersion: string;
  negotiatedGroup: string;
  edgeProvider: string;
  subject: string;
  body: string;
}

export interface CascadeResponse {
  company?: string;
  scannedAt: string;
  totalVendors: number;
  reachableCount: number;
  hybridPqCount: number;
  hybridPqPercent: number;
  strictACount: number;
  weakestGrade: PqcGrade | string;
  hndlExposedDomains: string[];
  nsa256EccLeafCount: number;
  results: PqcEndpointResult[];
  vendorNudgeTemplates: VendorNudgeTemplate[];
}

export interface ZeroCbomNumbersOnlySummary {
  schemaVersion?: string;
  tool?: string;
  toolVersion?: string;
  toolSha256?: string;
  scannedAt?: string;
  zeroEgress?: boolean;
  numbersOnly?: boolean;
  postureGrade?: string;
  filesScanned?: number;
  totalFindings?: number;
  suppressedCount?: number;
  countsByTier?: Record<string, number>;
  countsByCategory?: Record<string, number>;
  countsByRuleId?: Record<string, number>;
  countsByAlgorithm?: Record<string, number>;
}

export interface TrustQuestionnaireItem {
  id: string;
  category: string;
  question: string;
  status: 'pass' | 'partial' | 'action-needed' | 'info';
  answer: string;
  evidence: string;
}

export interface TrustAttestation {
  kid: string;
  alg: 'EdDSA';
  signedAt: string;
  payloadSha256: string;
  canonicalPayload: string;
  signature: string;
  verifyJwksUrl: string;
}

export interface TrustProfile {
  schemaVersion: '1.0.0';
  slug: string;
  companyName: string;
  primaryDomain: string;
  domains: string[];
  generatedAt: string;
  overallGrade: PqcGrade | string;
  hybridPqCount: number;
  totalEndpoints: number;
  endpoints: PqcEndpointResult[];
  zeroCbomNumbersOnly?: ZeroCbomNumbersOnlySummary | null;
  questionnaire: TrustQuestionnaireItem[];
  attestation: TrustAttestation;
}

export interface TrustCreateRequest {
  slug: string;
  companyName: string;
  primaryDomain: string;
  extraDomains?: string[];
  zeroCbomNumbersOnly?: ZeroCbomNumbersOnlySummary | null;
}

export interface TrustCreateResponse {
  ok: boolean;
  slug: string;
  trustUrl: string;
  verifyJwksUrl: string;
  attestation: TrustAttestation;
  profile: TrustProfile;
}
