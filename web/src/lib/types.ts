export type Grade = 'A' | 'A-' | 'B' | 'C' | 'D' | 'F';

export interface BackendRemediation {
  id: string;
  title: string;
  target: string;
  etaMinutes: number;
  summary: string;
  language: string;
  code: string;
}

export interface SshProbeResult {
  probed: boolean;
  reachable: boolean;
  banner?: string;
  hybridPqKex: boolean;
  hybridPqKexName?: string | null;
  hybridPqHostKeyName?: string | null;
  kexAlgorithms: string[];
  pqKexMatched: string[];
  hostKeyAlgorithms: string[];
  pqHostKeyMatched: string[];
  bareEd25519Only: boolean;
  latencyMs?: number;
  error?: string;
}

export interface MxProbeResult {
  probed: boolean;
  mxHost?: string;
  mailProvider?: string;
  startTlsSupported?: boolean;
  tlsVersion?: string;
  keyExchangeGroup?: string;
  hybridPqKex?: boolean;
  note?: string;
  error?: string;
}

export interface FixSnippet {
  id: string;
  title: string;
  edgeTag: string;
  summary: string;
  commandOrConfig: string;
  language: 'bash' | 'hcl' | 'nginx' | 'caddy' | 'ini';
  verificationCmd?: string;
  caveat?: string;
}

export interface PqcResult {
  domain: string;
  name?: string;
  category: string;
  scannedAt: string;
  resolvedIp?: string;
  source: 'live' | 'snapshot';
  reachable: boolean;
  grade: Grade;
  score?: number;
  gradeReason: string;
  nsaDec2Notes: string[];
  tlsVersion: string;
  cipherSuite: string;
  keyExchangeGroup: string;
  hybridPqKex: boolean;
  hybridPqStandard?: string;
  middleboxPqDrop?: boolean;
  middleboxPqError?: string;
  hstsPresent?: boolean;
  leafKeyAlgorithm: string;
  leafKeyBits?: number;
  leafNsa256EccFlag: boolean;
  leafNsaInterimSafe?: boolean;
  leafRsa2048Legacy: boolean;
  intermediateNsa256EccFlag?: boolean;
  leafIssuer: string;
  leafNotAfter?: string;
  chainAlgorithms: string[];
  detectedEdge: string;
  serverHeader?: string;
  latencyMs?: number;
  hndlExposed: boolean;
  ssh?: SshProbeResult;
  mx?: MxProbeResult;
  remediation: BackendRemediation[];
  error?: string;
}

export interface SaasIndexSummary {
  totalScanned: number;
  reachableCount: number;
  hybridPqCount: number;
  hybridPqPct: number;
  nsa256EccFlagCount: number;
  nsa256EccFlagPct: number;
  hndlExposedCount: number;
  sshProbedCount: number;
  sshHybridPqCount: number;
  sshSplitCount: number;
  sshHttpsSplitDomains: string[];
}

export interface SaasIndexData {
  generatedAt: string;
  snapshotDate?: string;
  engineVersion?: string;
  methodologyNote?: string;
  methodologyVersion: string;
  isPlaceholder?: boolean;
  endpoints: PqcResult[];
  summary: SaasIndexSummary;
}

export const GRADE_ORDER: Record<Grade, number> = {
  A: 1,
  'A-': 2,
  B: 3,
  C: 4,
  D: 5,
  F: 6,
};

export const CATEGORY_PRESETS = [
  'All',
  'AI Labs',
  'DevTools',
  'Cloud & CDN',
  'Auth & Identity',
  'Payments & FinTech',
  'Banking & Enterprise',
  'Security & GRC',
  'Productivity & SaaS',
] as const;

export const QUICK_TRY_DOMAINS: Array<{ domain: string; label: string; ssh?: boolean }> = [
  { domain: 'github.com', label: 'github.com (+SSH)', ssh: true },
  { domain: 'api.openai.com', label: 'api.openai.com' },
  { domain: 'api.anthropic.com', label: 'api.anthropic.com' },
  { domain: 'cloudflare.com', label: 'cloudflare.com' },
  { domain: 'stripe.com', label: 'stripe.com' },
  { domain: 'vanta.com', label: 'vanta.com' },
];

export type AppTab = 'grader' | 'pulse' | 'cascade' | 'trust';

export interface DomainHistoryPoint {
  date: string;
  grade: string;
  score: number;
  hybridPqSupported: boolean;
  negotiatedGroup: string;
  leafCertAlgorithm: string;
}

export interface DomainHistoryResponse {
  domain: string;
  points: DomainHistoryPoint[];
}

export interface PulseEvent {
  domain: string;
  displayName?: string;
  category?: string;
  eventType?: 'upgraded' | 'regressed' | 'certRotated' | 'sshSplitResolved' | string;
  previousGrade?: string;
  currentGrade?: string;
  previousGroup?: string;
  currentGroup?: string;
  previousCert?: string;
  currentCert?: string;
  verifiedTwice?: boolean;
  detail?: string;
  detectedAt?: string;
}

export interface PulseChangesData {
  generatedAt: string;
  previousDate?: string;
  currentDate?: string;
  totalTracked?: number;
  hybridPqCount?: number;
  hybridPqPercent?: number;
  strictACount?: number;
  upgraded: PulseEvent[];
  regressed: PulseEvent[];
  certRotated: PulseEvent[];
  sshSplitResolved: PulseEvent[];
}

export interface VendorNudgeTemplate {
  domain: string;
  grade: string;
  tlsVersion?: string;
  negotiatedGroup?: string;
  edgeProvider?: string;
  subject: string;
  body: string;
}

export interface CascadeResponse {
  company: string;
  scannedAt: string;
  totalVendors: number;
  reachableCount: number;
  hybridPqCount: number;
  hybridPqPercent: number;
  strictACount: number;
  weakestGrade: Grade;
  hndlExposedDomains: string[];
  nsa256EccLeafCount: number;
  results: PqcResult[];
  vendorNudgeTemplates: VendorNudgeTemplate[];
  source: 'live' | 'snapshot';
}

export interface TrustQuestionnaireItem {
  id: string;
  category?: string;
  question: string;
  status: string;
  answer: string;
  evidence?: string;
}

export interface TrustAttestation {
  alg: string;
  kid: string;
  issuedAt: string;
  signature: string;
  payloadSha256?: string;
  canonicalPayload?: string;
  verifyJwksUrl?: string;
}

export interface TrustProfile {
  slug: string;
  companyName: string;
  primaryDomain: string;
  domains: string[];
  updatedAt: string;
  overallGrade: Grade;
  hybridPqCount?: number;
  totalEndpoints?: number;
  endpoints: PqcResult[];
  zeroCbomSummary?: Record<string, unknown> | null;
  questionnaire: TrustQuestionnaireItem[];
  attestation?: TrustAttestation | null;
  trustUrl?: string;
  verifyJwksUrl?: string;
  rawJson?: unknown;
}

export const CASCADE_PRESETS: Array<{ label: string; company: string; domains: string[] }> = [
  {
    label: 'Modern SaaS Stack (10 vendors)',
    company: 'Modern B2B SaaS Stack',
    domains: [
      'github.com',
      'stripe.com',
      'slack.com',
      'okta.com',
      'cloudflare.com',
      'vercel.com',
      'datadoghq.com',
      'notion.so',
      'linear.app',
      'vanta.com',
    ],
  },
  {
    label: 'AI & FinTech Stack (10 vendors)',
    company: 'AI & FinTech Production Stack',
    domains: [
      'api.openai.com',
      'api.anthropic.com',
      'gemini.google.com',
      'stripe.com',
      'adyen.com',
      'plaid.com',
      'twilio.com',
      'snowflake.com',
      'mongodb.com',
      'docusign.com',
    ],
  },
];

export const COMPARE_PRESETS: Array<{ a: string; b: string; label: string }> = [
  { a: 'github.com', b: 'gitlab.com', label: 'github.com vs gitlab.com' },
  { a: 'stripe.com', b: 'adyen.com', label: 'stripe.com vs adyen.com' },
  { a: 'openai.com', b: 'anthropic.com', label: 'openai.com vs anthropic.com' },
  { a: 'twilio.com', b: 'cloudflare.com', label: 'twilio.com vs cloudflare.com' },
];
