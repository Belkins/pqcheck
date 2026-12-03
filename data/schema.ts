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
   * True when the leaf certificate uses an NSA Dec 2 interim-permitted
   * parameter (RSA 3072+, legacy RSA 2048, ECDSA P-384, ECDSA P-521) or ML-DSA.
   */
  leafNsaInterimSafe: boolean;
  leafCertIssuer: string;
  leafCertNotAfter?: string;
  chainAlgorithms: string[];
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
