import type {
  BackendRemediation,
  CascadeResponse,
  DomainHistoryResponse,
  Grade,
  MxProbeResult,
  PqcResult,
  PulseChangesData,
  PulseEvent,
  SaasIndexData,
  SaasIndexSummary,
  SshProbeResult,
  TrustAttestation,
  TrustProfile,
  TrustQuestionnaireItem,
  VendorNudgeTemplate,
} from './types';
import { GRADE_ORDER } from './types';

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

/* ======================== WAVE B: PULSE, CASCADE & TRUSTPQC ======================== */

const FORBIDDEN_ZEROCBOM_KEYS = new Set([
  'file',
  'files',
  'path',
  'paths',
  'filepath',
  'excerpt',
  'excerpts',
  'line',
  'lines',
  'snippet',
  'snippets',
  'reponame',
  'repo_name',
  'repository',
  'source',
  'code',
  'findings',
  'targetname',
]);

const TRUST_SLUG_REGEX = /^[a-z0-9][a-z0-9-]{0,46}[a-z0-9]$/;

/**
 * Recursively inspects a candidate ZeroCBOM --numbers-only JSON payload and
 * returns the first forbidden key path if source-code or filesystem metadata
 * is present. Mirrors the Go backend's strict zero-egress HTTP 400 gate.
 */
export function findForbiddenZeroCbomKey(value: unknown, trail = ''): string | null {
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      const hit = findForbiddenZeroCbomKey(value[i], `${trail}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const nextPath = trail ? `${trail}.${k}` : k;
      if (FORBIDDEN_ZEROCBOM_KEYS.has(k.toLowerCase())) {
        return nextPath;
      }
      const nested = findForbiddenZeroCbomKey(v, nextPath);
      if (nested) return nested;
    }
  }
  return null;
}

function normalizePulseEvent(raw: unknown): PulseEvent | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const domain = asStr(obj.domain);
  if (!domain) return null;
  return {
    domain,
    displayName: asStr(obj.displayName) || undefined,
    category: asStr(obj.category) || undefined,
    eventType: asStr(obj.eventType) || undefined,
    previousGrade: asStr(obj.previousGrade) || undefined,
    currentGrade: asStr(obj.currentGrade) || undefined,
    previousGroup: asStr(obj.previousGroup) || undefined,
    currentGroup: asStr(obj.currentGroup) || undefined,
    previousCert: asStr(obj.previousCert) || undefined,
    currentCert: asStr(obj.currentCert) || undefined,
    verifiedTwice: typeof obj.verifiedTwice === 'boolean' ? obj.verifiedTwice : undefined,
    detail: asStr(obj.summary ?? obj.detail) || undefined,
    detectedAt: asStr(obj.detectedAt) || undefined,
  };
}

function normalizePulseList(raw: unknown): PulseEvent[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .map((item) => normalizePulseEvent(item))
    .filter((item): item is PulseEvent => item !== null);
}

export function normalizePulseChanges(rawInput: unknown): PulseChangesData | null {
  if (!rawInput || typeof rawInput !== 'object') return null;
  const raw = rawInput as Record<string, unknown>;
  return {
    generatedAt: asStr(raw.generatedAt, new Date().toISOString()),
    previousDate: asStr(raw.previousDate) || undefined,
    currentDate: asStr(raw.snapshotDate ?? raw.currentDate) || undefined,
    totalTracked: asNum(raw.totalTracked),
    hybridPqCount: asNum(raw.hybridPqCount),
    hybridPqPercent: asNum(raw.hybridPqPercent),
    strictACount: asNum(raw.strictACount),
    upgraded: normalizePulseList(raw.upgraded),
    regressed: normalizePulseList(raw.regressed),
    certRotated: normalizePulseList(raw.certRotated),
    sshSplitResolved: normalizePulseList(raw.sshSplitResolved),
  };
}

export async function fetchPulseChanges(): Promise<PulseChangesData | null> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/changes`, { signal: controller.signal });
    if (!res.ok) return null;
    const raw = (await res.json()) as Record<string, unknown>;
    return normalizePulseChanges(raw);
  } catch {
    return null;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function fetchDomainHistory(domain: string): Promise<DomainHistoryResponse | null> {
  const cleaned = cleanDomainInput(domain);
  if (!cleaned) return null;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/history?domain=${encodeURIComponent(cleaned)}`, {
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const raw = (await res.json()) as Record<string, unknown>;
    const rawPoints = Array.isArray(raw.points) ? raw.points : [];
    const points = rawPoints
      .filter((pt): pt is Record<string, unknown> => Boolean(pt && typeof pt === 'object'))
      .map((pt) => ({
        date: asStr(pt.date),
        grade: asStr(pt.grade, '?'),
        score: asNum(pt.score) ?? 0,
        hybridPqSupported: Boolean(pt.hybridPqSupported),
        negotiatedGroup: asStr(pt.negotiatedGroup, 'Unknown'),
        leafCertAlgorithm: asStr(pt.leafCertAlgorithm, 'Unknown'),
      }))
      .filter((pt) => Boolean(pt.date));
    return {
      domain: asStr(raw.domain, cleaned),
      points,
    };
  } catch {
    return null;
  } finally {
    window.clearTimeout(timer);
  }
}

export function parseDomainListInput(raw: string, maxDomains = 25): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  const tokens = raw.split(/[\r\n,;\t\s]+/);
  for (const token of tokens) {
    const cleaned = cleanDomainInput(token.replace(/^["']|["']$/g, ''));
    if (!cleaned) continue;
    if (
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
        cleaned
      )
    ) {
      continue;
    }
    if (!seen.has(cleaned)) {
      seen.add(cleaned);
      out.push(cleaned);
      if (out.length >= maxDomains) break;
    }
  }
  return out;
}

export function buildVendorNudgeTemplate(ep: PqcResult, company?: string): VendorNudgeTemplate {
  const senderOrg = company?.trim() ? `${company.trim()} Security Team` : 'Vendor Security Review Team';
  const origin =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://pqcheck.vercel.app';
  const reportUrl = `${origin}/r/${encodeURIComponent(ep.domain)}`;
  const hndlLine = !ep.hybridPqKex
    ? `Currently ${ep.domain} negotiates classical-only ${ep.keyExchangeGroup} over ${ep.tlsVersion} (Grade ${ep.grade}), leaving recorded sessions exposed to Harvest-Now-Decrypt-Later (HNDL) capture.`
    : `${ep.domain} currently grades ${ep.grade} (${ep.keyExchangeGroup}; leaf cert ${ep.leafKeyAlgorithm}) under the Dec 2, 2026 NSA/CISA/ONCD PQC advisory rubric.`;

  return {
    domain: ep.domain,
    grade: ep.grade,
    tlsVersion: ep.tlsVersion,
    negotiatedGroup: ep.keyExchangeGroup,
    edgeProvider: ep.detectedEdge,
    subject: `Post-Quantum TLS (RFC 10024 X25519MLKEM768) Roadmap Inquiry — ${ep.domain}`,
    body: [
      `Hi ${ep.domain} Security Team,`,
      '',
      `As part of our vendor sub-processor review following the December 2, 2026 NSA / CISA / ONCD post-quantum cryptography advisory and ahead of the January 1, 2027 CNSA 2.0 acquisition milestone, we ran an external RFC 10024 TLS handshake check on ${ep.domain}.`,
      '',
      `Observed telemetry (${ep.detectedEdge}):`,
      `- ${hndlLine}`,
      `- Reproducible public telemetry card: ${reportUrl}`,
      '',
      'Could you confirm your target timeline for enabling hybrid post-quantum TLS key exchange (X25519MLKEM768 / RFC 10024) on this endpoint, and share your PKI roadmap for leaf certificates outside the 256-bit ECC interim advisory?',
      '',
      'Thank you,',
      senderOrg,
    ].join('\n'),
  };
}

export function buildOfflineCascade(
  company: string,
  domains: string[],
  dataset: SaasIndexData
): CascadeResponse {
  const cleanedList = parseDomainListInput(domains.join('\n'), 25);
  const byDomain = new Map(dataset.endpoints.map((ep) => [ep.domain.toLowerCase(), ep]));
  const nowIso = new Date().toISOString();

  const results: PqcResult[] = cleanedList.map((dom) => {
    const match = byDomain.get(dom);
    if (match) return match;
    return {
      domain: dom,
      category: 'Unindexed',
      grade: 'F',
      score: 0,
      gradeReason: 'Not present in offline static snapshot; connect live Probe API for real-time dial.',
      reachable: false,
      tlsVersion: 'Unprobed',
      cipherSuite: 'N/A',
      keyExchangeGroup: 'Unavailable (offline snapshot)',
      hybridPqKex: false,
      hndlExposed: true,
      leafKeyAlgorithm: 'Unknown',
      leafKeyBits: 0,
      leafNsa256EccFlag: false,
      leafNsaInterimSafe: false,
      leafRsa2048Legacy: false,
      leafIssuer: 'Unknown',
      chainAlgorithms: [],
      hstsPresent: false,
      detectedEdge: 'Custom / Unknown',
      latencyMs: 0,
      nsaDec2Notes: ['Domain not included in static snapshot — run against live Probe API.'],
      remediation: [],
      scannedAt: nowIso,
      source: 'snapshot',
    };
  });

  const reachable = results.filter((r) => r.reachable);
  const hybridPqCount = reachable.filter((r) => r.hybridPqKex).length;
  const strictACount = reachable.filter((r) => r.grade === 'A').length;
  const nsa256EccLeafCount = reachable.filter((r) => r.leafNsa256EccFlag).length;
  const hndlExposedDomains = reachable.filter((r) => !r.hybridPqKex).map((r) => r.domain);

  let weakestGrade: Grade = 'A';
  for (const r of results) {
    if (GRADE_ORDER[r.grade] > GRADE_ORDER[weakestGrade]) {
      weakestGrade = r.grade;
    }
  }

  const vendorNudgeTemplates = reachable
    .filter((r) => !r.hybridPqKex || r.grade !== 'A')
    .map((r) => buildVendorNudgeTemplate(r, company));

  return {
    company: company.trim() || 'Sub-Processor Stack',
    scannedAt: nowIso,
    totalVendors: results.length,
    reachableCount: reachable.length,
    hybridPqCount,
    hybridPqPercent: reachable.length ? Math.round((hybridPqCount / reachable.length) * 1000) / 10 : 0,
    strictACount,
    weakestGrade: results.length ? weakestGrade : 'F',
    hndlExposedDomains,
    nsa256EccLeafCount,
    results,
    vendorNudgeTemplates,
    source: 'snapshot',
  };
}

export async function runCascadeScan(
  company: string,
  domains: string[]
): Promise<
  { ok: true; data: CascadeResponse } | { ok: false; reason: 'offline' | 'api-error'; message: string }
> {
  const cleaned = parseDomainListInput(domains.join('\n'), 25);
  if (cleaned.length === 0) {
    return {
      ok: false,
      reason: 'api-error',
      message: 'Provide at least 1 valid public domain (up to 25).',
    };
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 30000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/cascade`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ company: company.trim(), domains: cleaned }),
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
        message: asStr(parsed.error ?? parsed.message, `Cascade API returned HTTP ${res.status}.`),
      };
    }

    const rawResults = Array.isArray(parsed.results)
      ? (parsed.results as Array<Record<string, unknown>>)
      : [];
    const results = rawResults.map((r) => normalizeEndpoint(r, 'live'));

    const rawNudges = Array.isArray(parsed.vendorNudgeTemplates)
      ? (parsed.vendorNudgeTemplates as Array<Record<string, unknown>>)
      : [];
    const vendorNudgeTemplates: VendorNudgeTemplate[] = rawNudges
      .map((n) => ({
        domain: asStr(n.domain),
        grade: asStr(n.grade, 'C'),
        tlsVersion: asStr(n.tlsVersion) || undefined,
        negotiatedGroup: asStr(n.negotiatedGroup) || undefined,
        edgeProvider: asStr(n.edgeProvider) || undefined,
        subject: asStr(n.subject),
        body: asStr(n.body),
      }))
      .filter((n) => Boolean(n.domain && n.body));

    const reachableCount = asNum(parsed.reachableCount) ?? results.filter((r) => r.reachable).length;
    const hybridPqCount =
      asNum(parsed.hybridPqCount) ?? results.filter((r) => r.reachable && r.hybridPqKex).length;

    return {
      ok: true,
      data: {
        company: asStr(parsed.company, company.trim() || 'Sub-Processor Stack'),
        scannedAt: asStr(parsed.scannedAt, new Date().toISOString()),
        totalVendors: asNum(parsed.totalVendors) ?? results.length,
        reachableCount,
        hybridPqCount,
        hybridPqPercent:
          asNum(parsed.hybridPqPercent) ??
          (reachableCount ? Math.round((hybridPqCount / reachableCount) * 1000) / 10 : 0),
        strictACount: asNum(parsed.strictACount) ?? results.filter((r) => r.grade === 'A').length,
        weakestGrade: normalizeGrade(parsed.weakestGrade),
        hndlExposedDomains: asStrArr(parsed.hndlExposedDomains),
        nsa256EccLeafCount:
          asNum(parsed.nsa256EccLeafCount) ??
          results.filter((r) => r.reachable && r.leafNsa256EccFlag).length,
        results,
        vendorNudgeTemplates,
        source: 'live',
      },
    };
  } catch {
    return {
      ok: false,
      reason: 'offline',
      message: `Live cascade API (${PROBE_API_BASE || 'same-origin'}) is currently unreachable.`,
    };
  } finally {
    window.clearTimeout(timer);
  }
}

function normalizeTrustAttestation(raw: unknown): TrustAttestation | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const signature = asStr(obj.signature);
  const kid = asStr(obj.kid);
  if (!signature && !kid) return null;
  return {
    alg: asStr(obj.alg, 'EdDSA'),
    kid: kid || 'pqcheck-ed25519',
    issuedAt: asStr(obj.signedAt ?? obj.issuedAt, new Date().toISOString()),
    signature,
    payloadSha256: asStr(obj.payloadSha256) || undefined,
    canonicalPayload: asStr(obj.canonicalPayload) || undefined,
    verifyJwksUrl: asStr(obj.verifyJwksUrl) || undefined,
  };
}

function normalizeTrustProfile(raw: unknown): TrustProfile {
  const outer = (raw && typeof raw === 'object' ? raw : {}) as Record<string, unknown>;
  const profileObj =
    outer.profile && typeof outer.profile === 'object'
      ? (outer.profile as Record<string, unknown>)
      : outer;

  const rawEndpoints = Array.isArray(profileObj.endpoints)
    ? (profileObj.endpoints as Array<Record<string, unknown>>)
    : [];
  const endpoints = rawEndpoints.map((ep) => normalizeEndpoint(ep, 'live'));

  const rawQuestions = Array.isArray(profileObj.questionnaire)
    ? (profileObj.questionnaire as Array<Record<string, unknown>>)
    : [];
  const questionnaire: TrustQuestionnaireItem[] = rawQuestions
    .map((q, idx) => ({
      id: asStr(q.id, `Q${idx + 1}`),
      category: asStr(q.category) || undefined,
      question: asStr(q.question),
      status: asStr(q.status, 'info'),
      answer: asStr(q.answer),
      evidence: asStr(q.evidence) || undefined,
    }))
    .filter((q) => Boolean(q.question));

  const att = normalizeTrustAttestation(profileObj.attestation ?? outer.attestation);
  const zeroCbomRaw = profileObj.zeroCbomNumbersOnly ?? profileObj.zeroCbomSummary ?? null;
  const zeroCbomSummary =
    zeroCbomRaw && typeof zeroCbomRaw === 'object' && !Array.isArray(zeroCbomRaw)
      ? (zeroCbomRaw as Record<string, unknown>)
      : null;

  const domains = asStrArr(profileObj.domains);
  const primaryDomain = asStr(profileObj.primaryDomain, domains[0] ?? endpoints[0]?.domain ?? '');

  return {
    slug: asStr(profileObj.slug ?? outer.slug),
    companyName: asStr(profileObj.companyName, primaryDomain || 'Organization'),
    primaryDomain,
    domains: domains.length > 0 ? domains : endpoints.map((e) => e.domain),
    updatedAt: asStr(profileObj.generatedAt ?? profileObj.updatedAt, new Date().toISOString()),
    overallGrade: normalizeGrade(profileObj.overallGrade),
    hybridPqCount:
      asNum(profileObj.hybridPqCount) ?? endpoints.filter((e) => e.reachable && e.hybridPqKex).length,
    totalEndpoints: asNum(profileObj.totalEndpoints) ?? endpoints.length,
    endpoints,
    zeroCbomSummary,
    questionnaire,
    attestation: att,
    trustUrl: asStr(outer.trustUrl) || undefined,
    verifyJwksUrl:
      asStr(outer.verifyJwksUrl ?? att?.verifyJwksUrl) || '/.well-known/pqcheck-jwks.json',
    rawJson: profileObj,
  };
}

export async function fetchTrustProfile(
  slug: string
): Promise<
  | { ok: true; profile: TrustProfile }
  | { ok: false; reason: 'not-found' | 'offline' | 'api-error'; message: string }
> {
  const cleanSlug = slug.trim().toLowerCase();
  if (!TRUST_SLUG_REGEX.test(cleanSlug)) {
    return {
      ok: false,
      reason: 'api-error',
      message:
        'Trust portal slug must be 2–48 lowercase letters, digits, or hyphens, starting and ending with a letter or digit.',
    };
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 12000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/trust/${encodeURIComponent(cleanSlug)}`, {
      signal: controller.signal,
    });
    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    try {
      parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      parsed = {};
    }

    if (res.status === 404) {
      return {
        ok: false,
        reason: 'not-found',
        message: asStr(parsed.error, `No signed TrustPQC profile found for slug "${cleanSlug}".`),
      };
    }
    if (!res.ok) {
      return {
        ok: false,
        reason: 'api-error',
        message: asStr(parsed.error ?? parsed.message, `TrustPQC API returned HTTP ${res.status}.`),
      };
    }

    return { ok: true, profile: normalizeTrustProfile(parsed) };
  } catch {
    return {
      ok: false,
      reason: 'offline',
      message: `Live TrustPQC API (${PROBE_API_BASE || 'same-origin'}) is offline. Start the Go probe server to load or verify signed trust profiles.`,
    };
  } finally {
    window.clearTimeout(timer);
  }
}

export interface CreateTrustPayload {
  slug: string;
  companyName: string;
  primaryDomain: string;
  extraDomains?: string[];
  zeroCbomNumbersOnly?: Record<string, unknown> | null;
}

export async function createTrustProfile(
  payload: CreateTrustPayload
): Promise<
  { ok: true; profile: TrustProfile } | { ok: false; reason: 'offline' | 'api-error'; message: string }
> {
  const cleanSlug = payload.slug.trim().toLowerCase();
  if (!TRUST_SLUG_REGEX.test(cleanSlug)) {
    return {
      ok: false,
      reason: 'api-error',
      message:
        'Slug must be 2–48 lowercase alphanumeric characters or hyphens, starting and ending with a letter or digit (e.g. acme-security).',
    };
  }
  const primary = cleanDomainInput(payload.primaryDomain);
  if (!primary) {
    return { ok: false, reason: 'api-error', message: 'Enter a valid primary public domain.' };
  }

  if (payload.zeroCbomNumbersOnly) {
    const forbidden = findForbiddenZeroCbomKey(payload.zeroCbomNumbersOnly);
    if (forbidden) {
      return {
        ok: false,
        reason: 'api-error',
        message: `Zero-egress guard blocked submission: forbidden key "${forbidden}" detected. Upload aggregate --numbers-only output with zero file paths, excerpts, line numbers, or repo names.`,
      };
    }
  }

  const extras = parseDomainListInput((payload.extraDomains ?? []).join('\n'), 9).filter(
    (d) => d !== primary
  );

  const body: Record<string, unknown> = {
    slug: cleanSlug,
    companyName: payload.companyName.trim() || primary,
    primaryDomain: primary,
    extraDomains: extras,
  };
  if (payload.zeroCbomNumbersOnly) {
    body.zeroCbomNumbersOnly = payload.zeroCbomNumbersOnly;
  }

  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), 25000);
  try {
    const res = await fetch(`${PROBE_API_BASE}/api/trust`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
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
        message: asStr(parsed.error ?? parsed.message, `TrustPQC creation returned HTTP ${res.status}.`),
      };
    }

    return { ok: true, profile: normalizeTrustProfile(parsed) };
  } catch {
    return {
      ok: false,
      reason: 'offline',
      message: `Live TrustPQC API (${PROBE_API_BASE || 'same-origin'}) is offline. Start the Go probe server to sign and publish TrustPQC profiles.`,
    };
  } finally {
    window.clearTimeout(timer);
  }
}
