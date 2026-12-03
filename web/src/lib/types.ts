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

export const COMPARE_PRESETS: Array<{ a: string; b: string; label: string }> = [
  { a: 'github.com', b: 'gitlab.com', label: 'github.com vs gitlab.com' },
  { a: 'stripe.com', b: 'adyen.com', label: 'stripe.com vs adyen.com' },
  { a: 'openai.com', b: 'anthropic.com', label: 'openai.com vs anthropic.com' },
  { a: 'twilio.com', b: 'cloudflare.com', label: 'twilio.com vs cloudflare.com' },
];
