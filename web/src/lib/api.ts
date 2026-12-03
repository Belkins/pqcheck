import type {
  BackendRemediation,
  Grade,
  MxProbeResult,
  PqcResult,
  SaasIndexData,
  SaasIndexSummary,
  SshProbeResult,
} from './types';

const rawApiBase =
  import.meta.env.PUBLIC_PROBE_API_URL ??
  import.meta.env.VITE_PROBE_API_URL ??
  'http://127.0.0.1:4322';

export const PROBE_API_BASE =
  rawApiBase === 'same-origin' ? '' : rawApiBase.replace(/\/+$/, '');

export const STRIPE_DRIFT_URL = (
  import.meta.env.PUBLIC_STRIPE_DRIFT_URL ||
  import.meta.env.VITE_STRIPE_DRIFT_URL ||
  ''
).trim();

export const STRIPE_SPRINT_URL = (
  import.meta.env.PUBLIC_STRIPE_SPRINT_URL ||
  import.meta.env.VITE_STRIPE_SPRINT_URL ||
  ''
).trim();

export type LeadPlan =
  | 'drift-pro'
  | 'drift-team'
  | 'trustpqc'
  | 'sprint-4500'
  | 'sprint-9500'
  | 'zerocbom-cloud';

export interface LeadSubmissionPayload {
  email: string;
  plan: LeadPlan;
  domain?: string;
  company?: string;
  notes?: string;
  website?: string;
}

export type LeadSubmissionResult =
  | {
      ok: true;
      id: string;
      plan: string;
      planLabel?: string;
      createdAt?: string;
    }
  | {
      ok: false;
      reason: 'offline' | 'api-error';
      message: string;
    };

export async function submitLead(payload: LeadSubmissionPayload): Promise<LeadSubmissionResult> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 9000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/leads`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      parsed = {};
    }

    if (!res.ok) {
      return {
        ok: false,
        reason: 'api-error',
        message: asStr(parsed.error ?? parsed.message, `Intake API returned HTTP ${res.status}.`),
      };
    }

    return {
      ok: true,
      id: asStr(parsed.id, 'pq-received'),
      plan: asStr(parsed.plan, payload.plan),
      planLabel: asStr(parsed.planLabel) || undefined,
      createdAt: asStr(parsed.createdAt) || undefined,
    };
  } catch {
    return {
      ok: false,
      reason: 'offline',
      message: 'Live intake API is currently unreachable (offline Snapshot Mode).',
    };
  } finally {
    window.clearTimeout(timer);
  }
}

function asStr(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}

function asNum(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function asBool(v: unknown, fallback = false): boolean {
  return typeof v === 'boolean' ? v : fallback;
}

function asStrArr(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

function normalizeGrade(v: unknown): Grade {
  const s = asStr(v, 'F').toUpperCase();
  if (s === 'A' || s === 'A-' || s === 'B' || s === 'C' || s === 'D' || s === 'F') {
    return s;
  }
  return 'F';
}

export function cleanDomainInput(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^ssh:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '')
    .replace(/\.$/, '');
}

export function normalizeEndpoint(raw: Record<string, unknown>, source: 'live' | 'snapshot'): PqcResult {
  const tls = (raw.tls && typeof raw.tls === 'object' ? raw.tls : {}) as Record<string, unknown>;

  const domain = asStr(raw.domain || raw.host || raw.hostname);
  const grade = normalizeGrade(raw.grade);

  const keyExchangeGroup = asStr(
    tls.negotiatedGroup ?? raw.keyExchangeGroup ?? raw.negotiatedGroup,
    'Unknown'
  );

  const hybridPqKex = asBool(
    tls.hybridPqSupported ?? raw.hybridPqSupported ?? raw.hybridPqKex,
    /mlkem|kyber|sntrup/i.test(keyExchangeGroup)
  );

  const hybridPqStandard = asStr(tls.hybridPqStandard);

  const leafKeyAlgorithm = asStr(
    tls.leafCertAlgorithm ?? raw.leafCertAlgorithm ?? raw.leafKeyAlgorithm,
    'Unknown'
  );

  const leafKeyBits = asNum(tls.leafCertKeyBits ?? raw.leafCertKeyBits ?? raw.leafKeyBits);

  const leafNsa256EccFlag = asBool(
    tls.leafNsa256EccFlag ?? raw.leafNsa256EccFlag,
    /p-?256|prime256|secp256r1|ed25519/i.test(leafKeyAlgorithm)
  );

  const leafNsaInterimSafe =
    typeof tls.leafNsaInterimSafe === 'boolean' ? tls.leafNsaInterimSafe : undefined;

  const leafRsa2048Legacy = asBool(
    tls.leafRsa2048Legacy ?? raw.leafRsa2048Legacy,
    !leafNsa256EccFlag &&
      (/rsa\s*2048/i.test(leafKeyAlgorithm) ||
        (/rsa/i.test(leafKeyAlgorithm) && leafKeyBits === 2048))
  );

  const intermediateNsa256EccFlag = asBool(
    tls.intermediateNsa256EccFlag ?? raw.intermediateNsa256EccFlag,
    false
  );
  const middleboxPqDrop = asBool(tls.middleboxPqDrop ?? raw.middleboxPqDrop, false);
  const middleboxPqError = asStr(tls.middleboxPqError ?? raw.middleboxPqError) || undefined;
  const chainAlgorithms = asStrArr(tls.chainAlgorithms ?? raw.chainAlgorithms);

  const tlsVersion = asStr(tls.tlsVersion ?? raw.tlsVersion, 'Unknown');
  const cipherSuite = asStr(tls.cipherSuite ?? raw.cipherSuite, '');
  const detectedEdge = asStr(
    tls.edgeProvider ?? raw.edgeProvider ?? raw.detectedEdge,
    'Custom / Unknown'
  );
  const serverHeader = asStr(tls.serverHeader ?? raw.serverHeader);
  const leafIssuer = asStr(tls.leafCertIssuer ?? raw.leafCertIssuer ?? raw.leafIssuer, 'Unknown');
  const leafNotAfter = asStr(tls.leafCertNotAfter ?? raw.leafCertNotAfter ?? raw.leafNotAfter);
  const errorStr = asStr(tls.error ?? raw.error);
  const reachable = asBool(tls.reachable ?? raw.reachable, !errorStr && tlsVersion !== 'Unknown');
  const hstsPresent = typeof tls.hstsPresent === 'boolean' ? tls.hstsPresent : undefined;

  const hndlExposed = reachable ? !hybridPqKex : true;

  const defaultReason = !reachable
    ? errorStr || 'TLS handshake unreachable or timed out.'
    : hybridPqKex
      ? leafNsa256EccFlag
        ? 'Hybrid PQ key exchange live; P-256 / 256-bit ECC leaf flagged by Dec 2 NSA inventory.'
        : 'Hybrid PQ key exchange live with interim-safe non-256-bit ECC leaf certificate.'
      : leafNsa256EccFlag
        ? 'Classical-only key exchange (HNDL exposed) plus Dec 2 NSA 256-bit ECC leaf flag.'
        : 'Classical-only key exchange (HNDL exposed); leaf certificate uses interim-safe key type.';

  let ssh: SshProbeResult | undefined;
  const rawSsh = raw.ssh && typeof raw.ssh === 'object' ? (raw.ssh as Record<string, unknown>) : null;
  if (rawSsh) {
    const kexAlgorithms = asStrArr(rawSsh.kexAlgorithms);
    const hostKeyAlgorithms = asStrArr(rawSsh.hostKeyAlgorithms);

    // schema.ts defines hybridPqKex: string | null and hybridPqHostKey: string | null
    const hybridKexStr = typeof rawSsh.hybridPqKex === 'string' && rawSsh.hybridPqKex ? rawSsh.hybridPqKex : null;
    const hybridHostKeyStr =
      typeof rawSsh.hybridPqHostKey === 'string' && rawSsh.hybridPqHostKey ? rawSsh.hybridPqHostKey : null;

    const pqKexMatched = hybridKexStr
      ? [hybridKexStr, ...kexAlgorithms.filter((k) => k !== hybridKexStr && /mlkem|sntrup|kyber/i.test(k))]
      : kexAlgorithms.filter((k) => /mlkem|sntrup|kyber/i.test(k));

    const pqHostKeyMatched = hybridHostKeyStr
      ? [hybridHostKeyStr]
      : hostKeyAlgorithms.filter((h) => /mldsa/i.test(h));

    const sshReachable = asBool(rawSsh.reachable, kexAlgorithms.length > 0);
    const sshHybrid =
      typeof rawSsh.hybridPqKex === 'boolean'
        ? rawSsh.hybridPqKex
        : Boolean(hybridKexStr) || pqKexMatched.length > 0;

    ssh = {
      probed: asBool(rawSsh.probed, true),
      reachable: sshReachable,
      banner: asStr(rawSsh.banner) || undefined,
      hybridPqKex: sshHybrid,
      hybridPqKexName: hybridKexStr,
      hybridPqHostKeyName: hybridHostKeyStr,
      kexAlgorithms,
      pqKexMatched,
      hostKeyAlgorithms,
      pqHostKeyMatched,
      bareEd25519Only: asBool(
        rawSsh.ed25519HostKeyFlag ?? rawSsh.bareEd25519Only,
        hostKeyAlgorithms.some((h) => /ed25519/i.test(h)) && pqHostKeyMatched.length === 0
      ),
      latencyMs: asNum(rawSsh.latencyMs),
      error: asStr(rawSsh.error) || undefined,
    };
  }

  let mx: MxProbeResult | undefined;
  const rawMx = raw.mx && typeof raw.mx === 'object' ? (raw.mx as Record<string, unknown>) : null;
  if (rawMx) {
    const mxHosts = asStrArr(rawMx.mxHosts);
    mx = {
      probed: asBool(rawMx.probed, true),
      mxHost: asStr(rawMx.primaryMx ?? rawMx.mxHost) || mxHosts[0] || undefined,
      mailProvider: asStr(rawMx.mailProvider) || undefined,
      startTlsSupported:
        typeof rawMx.starttlsSupported === 'boolean'
          ? rawMx.starttlsSupported
          : typeof rawMx.startTlsSupported === 'boolean'
            ? rawMx.startTlsSupported
            : undefined,
      keyExchangeGroup: asStr(rawMx.starttlsGroup ?? rawMx.keyExchangeGroup) || undefined,
      hybridPqKex:
        typeof rawMx.starttlsHybridPq === 'boolean'
          ? rawMx.starttlsHybridPq
          : typeof rawMx.hybridPqKex === 'boolean'
            ? rawMx.hybridPqKex
            : undefined,
      note: asStr(rawMx.note) || undefined,
      error: asStr(rawMx.error) || undefined,
    };
  }

  const rawRem = Array.isArray(raw.remediation) ? raw.remediation : [];
  const remediation: BackendRemediation[] = rawRem
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((o, idx) => ({
      id: asStr(o.id, `rem-${idx}`),
      title: asStr(o.title, 'Recommended Action'),
      target: asStr(o.target, detectedEdge),
      etaMinutes: asNum(o.etaMinutes) ?? 10,
      summary: asStr(o.summary),
      language: asStr(o.language, 'bash'),
      code: asStr(o.code),
    }))
    .filter((r) => Boolean(r.title && (r.code || r.summary)));

  return {
    domain,
    name: asStr(raw.displayName ?? raw.name) || undefined,
    category: asStr(raw.category, 'General'),
    scannedAt: asStr(raw.scannedAt, new Date().toISOString()),
    resolvedIp: asStr(raw.resolvedIp) || undefined,
    source,
    reachable,
    grade,
    score: asNum(raw.score),
    gradeReason: asStr(raw.headline ?? raw.gradeReason, defaultReason),
    nsaDec2Notes: asStrArr(raw.nsaDec2Notes),
    tlsVersion,
    cipherSuite,
    keyExchangeGroup,
    hybridPqKex,
    hybridPqStandard: hybridPqStandard || undefined,
    middleboxPqDrop,
    middleboxPqError,
    hstsPresent,
    leafKeyAlgorithm,
    leafKeyBits,
    leafNsa256EccFlag,
    leafNsaInterimSafe,
    leafRsa2048Legacy,
    intermediateNsa256EccFlag,
    leafIssuer,
    leafNotAfter: leafNotAfter || undefined,
    chainAlgorithms,
    detectedEdge,
    serverHeader: serverHeader || undefined,
    latencyMs: asNum(tls.latencyMs ?? raw.latencyMs),
    hndlExposed,
    ssh,
    mx,
    remediation,
    error: errorStr || undefined,
  };
}

export function computeSummary(endpoints: PqcResult[]): SaasIndexSummary {
  const totalScanned = endpoints.length;
  const reachable = endpoints.filter((e) => e.reachable);
  const reachableCount = reachable.length;
  const denom = reachableCount || 1;
  const hybridPqCount = reachable.filter((e) => e.hybridPqKex).length;
  const nsa256EccFlagCount = reachable.filter((e) => e.leafNsa256EccFlag).length;
  const hndlExposedCount = reachable.filter((e) => !e.hybridPqKex).length;
  const sshProbed = endpoints.filter((e) => e.ssh?.probed && e.ssh.reachable);
  const sshHybridPqCount = sshProbed.filter((e) => e.ssh?.hybridPqKex).length;
  const splitDomains = sshProbed
    .filter((e) => e.hybridPqKex !== Boolean(e.ssh?.hybridPqKex))
    .map((e) => e.domain);

  return {
    totalScanned,
    reachableCount,
    hybridPqCount,
    hybridPqPct: Math.round((hybridPqCount / denom) * 1000) / 10,
    nsa256EccFlagCount,
    nsa256EccFlagPct: Math.round((nsa256EccFlagCount / denom) * 1000) / 10,
    hndlExposedCount,
    sshProbedCount: sshProbed.length,
    sshHybridPqCount,
    sshSplitCount: splitDomains.length,
    sshHttpsSplitDomains: splitDomains,
  };
}

export function normalizeDataset(raw: unknown): SaasIndexData {
  const obj = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const listRaw = Array.isArray(obj.endpoints) ? obj.endpoints : Array.isArray(raw) ? raw : [];

  const endpoints = listRaw
    .filter((item): item is Record<string, unknown> => Boolean(item && typeof item === 'object'))
    .map((item) => normalizeEndpoint(item, 'snapshot'));

  return {
    generatedAt: asStr(obj.generatedAt, '2026-12-03T00:00:00Z'),
    snapshotDate: asStr(obj.snapshotDate) || undefined,
    engineVersion: asStr(obj.engineVersion) || undefined,
    methodologyNote: asStr(obj.methodologyNote) || undefined,
    methodologyVersion: asStr(obj.schemaVersion ?? obj.methodologyVersion, 'nsa-2026-12-02'),
    isPlaceholder: Boolean(obj.isPlaceholder),
    endpoints,
    summary: computeSummary(endpoints),
  };
}

export async function checkProbeHealth(): Promise<boolean> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 1800);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/health`, {
      signal: controller.signal,
    });
    return res.ok;
  } catch {
    return false;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function fetchLiveIndex(): Promise<SaasIndexData | null> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/index`, {
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const json: unknown = await res.json();
    const parsed = normalizeDataset(json);
    return parsed.endpoints.length > 0 ? parsed : null;
  } catch {
    return null;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function runLiveScan(
  domain: string,
  probeSsh: boolean
): Promise<
  { ok: true; result: PqcResult } | { ok: false; reason: 'offline' | 'api-error'; message: string }
> {
  const cleaned = cleanDomainInput(domain);
  if (
    !cleaned ||
    !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(cleaned)
  ) {
    return {
      ok: false,
      reason: 'api-error',
      message: 'Enter a valid public hostname such as stripe.com or api.openai.com.',
    };
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 11000);
  try {
    const url = `${PROBE_API_BASE}/api/scan?domain=${encodeURIComponent(cleaned)}&ssh=${probeSsh ? '1' : '0'}`;
    const res = await fetch(url, { signal: controller.signal });
    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      parsed = {};
    }

    if (!res.ok) {
      const errMsg = asStr(parsed.error ?? parsed.message, `Probe API returned HTTP ${res.status}.`);
      return { ok: false, reason: 'api-error', message: errMsg };
    }

    return { ok: true, result: normalizeEndpoint(parsed, 'live') };
  } catch {
    return {
      ok: false,
      reason: 'offline',
      message: `Live probe API (${PROBE_API_BASE}) is not running locally.`,
    };
  } finally {
    window.clearTimeout(timer);
  }
}
