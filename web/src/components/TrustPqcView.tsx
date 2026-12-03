import { useEffect, useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  Code2,
  Copy,
  ExternalLink,
  FileJson,
  KeyRound,
  Loader2,
  Lock,
  PlusCircle,
  Printer,
  Search,
  ShieldCheck,
  Sparkles,
  Upload,
} from 'lucide-react';
import {
  PROBE_API_BASE,
  createTrustProfile,
  fetchTrustProfile,
  findForbiddenZeroCbomKey,
  parseDomainListInput,
} from '../lib/api';
import type { PqcResult, TrustProfile } from '../lib/types';
import { gradeBadgeClasses } from './ScorecardView';

interface TrustPqcViewProps {
  initialSlug: string | null;
  profile: TrustProfile | null;
  onProfileLoaded: (profile: TrustProfile) => void;
  onInspectDomain: (ep: PqcResult) => void;
  onPrintTrust: (profile: TrustProfile) => void;
}

const SAMPLE_ZEROCBOM_AGGREGATE = {
  schemaVersion: '1.0.0',
  tool: 'zerocbom',
  toolVersion: '0.2.0',
  zeroEgress: true,
  numbersOnly: true,
  postureGrade: 'B',
  filesScanned: 412,
  totalFindings: 14,
  suppressedCount: 2,
  countsByTier: {
    P0: 0,
    P1: 4,
    P2: 6,
    SAFE: 4,
  },
  countsByAlgorithm: {
    'ECDSA-P256': 4,
    'RSA-2048': 6,
    X25519MLKEM768: 4,
  },
};

function slugifyCompany(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
}

function statusPillClasses(status: string): string {
  const s = status.toLowerCase();
  if (s === 'pass') {
    return 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]';
  }
  if (s === 'partial') {
    return 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]';
  }
  if (s === 'action-needed') {
    return 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]';
  }
  return 'border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--fg-secondary)]';
}

export function TrustPqcView({
  initialSlug,
  profile,
  onProfileLoaded,
  onInspectDomain,
  onPrintTrust,
}: TrustPqcViewProps) {
  const [subMode, setSubMode] = useState<'view' | 'create'>('view');
  const [slugLookup, setSlugLookup] = useState(initialSlug || profile?.slug || 'demo-pqcheck');
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'info' | 'success'; text: string } | null>(
    null
  );

  // Create form state
  const [companyName, setCompanyName] = useState('');
  const [slugInput, setSlugInput] = useState('');
  const [slugTouched, setSlugTouched] = useState(false);
  const [primaryDomain, setPrimaryDomain] = useState('');
  const [extraDomainsText, setExtraDomainsText] = useState('');
  const [zeroCbomJsonText, setZeroCbomJsonText] = useState('');
  const [creating, setCreating] = useState(false);
  const jsonFileRef = useRef<HTMLInputElement | null>(null);

  // Questionnaire & copy states
  const [qSearch, setQSearch] = useState('');
  const [qStatusFilter, setQStatusFilter] = useState<string>('all');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const origin =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://pqcheck.vercel.app';

  // Auto-load initialSlug (or live demo-pqcheck when entering View tab with no loaded profile)
  useEffect(() => {
    const target = initialSlug || (!profile ? 'demo-pqcheck' : null);
    if (!target) return;
    if (profile && profile.slug === target) return;
    void loadProfile(target, false);
  }, [initialSlug]);

  async function loadProfile(slug: string, updateUrl = true) {
    const clean = slug.trim().toLowerCase();
    if (!clean) return;
    setSubMode('view');
    setSlugLookup(clean);
    setLoading(true);
    setNotice(null);

    const res = await fetchTrustProfile(clean);
    setLoading(false);

    if (res.ok) {
      onProfileLoaded(res.profile);
      if (updateUrl && typeof window !== 'undefined') {
        const url = new URL(window.location.href);
        url.searchParams.delete('domain');
        url.searchParams.delete('compare');
        url.searchParams.set('view', 'trust');
        url.searchParams.set('trust', res.profile.slug);
        window.history.replaceState({}, '', url.toString());
      }
      return;
    }

    setNotice({ kind: 'error', text: res.message });
  }

  // Real-time ZeroCBOM --numbers-only client validation
  const zeroCbomValidation = useMemo<{
    parsed: Record<string, unknown> | null;
    error: string | null;
  }>(() => {
    const trimmed = zeroCbomJsonText.trim();
    if (!trimmed) return { parsed: null, error: null };
    try {
      const obj = JSON.parse(trimmed) as unknown;
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        return { parsed: null, error: 'ZeroCBOM evidence must be a JSON object.' };
      }
      const forbidden = findForbiddenZeroCbomKey(obj);
      if (forbidden) {
        return {
          parsed: null,
          error: `Zero-egress violation: forbidden key "${forbidden}" detected. Strip all file, path, excerpt, line, snippet, repoName, and source fields (re-run with --numbers-only).`,
        };
      }
      return { parsed: obj as Record<string, unknown>, error: null };
    } catch {
      return { parsed: null, error: 'Invalid JSON syntax — check braces and quotes.' };
    }
  }, [zeroCbomJsonText]);

  async function handleCreateSubmit(e: FormEvent) {
    e.preventDefault();
    if (zeroCbomValidation.error) {
      setNotice({ kind: 'error', text: zeroCbomValidation.error });
      return;
    }

    setCreating(true);
    setNotice(null);

    const extras = parseDomainListInput(extraDomainsText, 9);
    const res = await createTrustProfile({
      slug: slugInput.trim().toLowerCase(),
      companyName: companyName.trim(),
      primaryDomain: primaryDomain.trim(),
      extraDomains: extras,
      zeroCbomNumbersOnly: zeroCbomValidation.parsed,
    });

    setCreating(false);
    if (!res.ok) {
      setNotice({ kind: 'error', text: res.message });
      return;
    }

    onProfileLoaded(res.profile);
    setSlugLookup(res.profile.slug);
    setSubMode('view');
    setNotice({
      kind: 'success',
      text: `Signed TrustPQC portal published at /trust/${res.profile.slug} with Ed25519 attestation.`,
    });

    if (typeof window !== 'undefined') {
      const url = new URL(window.location.href);
      url.searchParams.delete('domain');
      url.searchParams.delete('compare');
      url.searchParams.set('view', 'trust');
      url.searchParams.set('trust', res.profile.slug);
      window.history.replaceState({}, '', url.toString());
    }
  }

  function handleJsonUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      setZeroCbomJsonText(text);
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  async function copyText(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((cur) => (cur === id ? null : cur));
      }, 2000);
    } catch {
      setNotice({ kind: 'error', text: 'Clipboard write failed in this browser context.' });
    }
  }

  const filteredQuestions = useMemo(() => {
    if (!profile) return [];
    const q = qSearch.trim().toLowerCase();
    return profile.questionnaire.filter((item) => {
      if (qStatusFilter !== 'all' && item.status.toLowerCase() !== qStatusFilter) return false;
      if (!q) return true;
      return (
        item.id.toLowerCase().includes(q) ||
        (item.category?.toLowerCase().includes(q) ?? false) ||
        item.question.toLowerCase().includes(q) ||
        item.answer.toLowerCase().includes(q) ||
        (item.evidence?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [profile, qSearch, qStatusFilter]);

  const questionnaireMarkdown = useMemo(() => {
    if (!profile) return '';
    const shareUrl = `${origin}/trust/${profile.slug}`;
    const lines = [
      `# Post-Quantum Security Questionnaire Pack — ${profile.companyName}`,
      `- **Primary Domain:** ${profile.primaryDomain}`,
      `- **Overall PQCheck Grade:** ${profile.overallGrade}`,
      `- **Verifiable Portal:** ${shareUrl}`,
      `- **Ed25519 Key ID:** ${profile.attestation?.kid || 'N/A'} (${origin}/.well-known/pqcheck-jwks.json)`,
      `- **Generated:** ${profile.updatedAt}`,
      '',
    ];
    for (const item of profile.questionnaire) {
      lines.push(`### ${item.id}. ${item.question}`);
      lines.push(`- **Status:** \`${item.status}\`${item.category ? ` · **Category:** ${item.category}` : ''}`);
      lines.push(`- **Answer:** ${item.answer}`);
      if (item.evidence) {
        lines.push(`- **Evidence:** ${item.evidence}`);
      }
      lines.push('');
    }
    return lines.join('\n');
  }, [profile, origin]);

  const jwksHref = `${PROBE_API_BASE}/.well-known/pqcheck-jwks.json`;
  const publicJwksDisplayUrl = `${origin}/.well-known/pqcheck-jwks.json`;
  const publicTrustShareUrl = profile ? `${origin}/trust/${profile.slug}` : '';
  const embedIframeSnippet = profile
    ? `<iframe\n  src="${origin}/?view=trust&trust=${profile.slug}"\n  title="${profile.companyName} — Verified Post-Quantum Trust Portal"\n  width="100%"\n  height="760"\n  style="border:1px solid #262b33;border-radius:12px;"\n  loading="lazy"\n></iframe>`
    : '';
  const embedBadgeHtml = profile
    ? `<a href="${publicTrustShareUrl}" target="_blank" rel="noopener noreferrer" style="display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:8px;border:1px solid #10b981;background:#0b1215;color:#ecfdf5;font-family:ui-monospace,monospace;font-size:12px;text-decoration:none;"><strong>PQCheck Verified</strong> · Grade ${profile.overallGrade} · Ed25519 Signed</a>`
    : '';

  return (
    <section id="trustpqc-portal" className="space-y-8">
      {/* Header & Mode Controls */}
      <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div className="max-w-3xl">
          <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-1 font-mono-tech text-[11px] font-semibold text-[var(--emerald)]">
            <ShieldCheck className="h-3.5 w-3.5" />
            <span>TRUSTPQC · ED25519 CRYPTOGRAPHICALLY SIGNED TRUST PORTAL</span>
          </div>

          <h1 className="font-display mt-4 text-3xl font-bold tracking-tight text-[var(--fg)] sm:text-4xl sm:leading-[1.12]">
            Verifiable Post-Quantum Proof for Enterprise Buyers &amp; Auditors.
          </h1>

          <p className="mt-3 text-base leading-relaxed text-[var(--fg-secondary)]">
            Replace static security PDFs with live RFC 10024 wire proofs, zero-egress{' '}
            <code className="font-mono-tech text-sm text-[var(--fg)]">ZeroCBOM --numbers-only</code>{' '}
            aggregate counts, Ed25519 JWKS attestations, and an auto-filled 14-question NSA / CISA
            vendor questionnaire.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadProfile('demo-pqcheck', true)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3.5 py-2 font-mono-tech text-xs font-semibold text-[var(--emerald)] transition-opacity hover:opacity-90"
          >
            <Sparkles className="h-3.5 w-3.5" />
            View Live Demo (/trust/demo-pqcheck)
          </button>
        </div>
      </div>

      {/* View vs Create Switcher */}
      <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--surface)] p-1 font-mono-tech text-xs">
        <button
          type="button"
          onClick={() => setSubMode('view')}
          className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 font-medium transition-colors ${
            subMode === 'view'
              ? 'bg-[var(--fg)] text-[var(--bg)]'
              : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
          }`}
        >
          <Search className="h-3.5 w-3.5" />
          Inspect Signed Portal
        </button>
        <button
          type="button"
          onClick={() => setSubMode('create')}
          className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 font-medium transition-colors ${
            subMode === 'create'
              ? 'bg-[var(--fg)] text-[var(--bg)]'
              : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
          }`}
        >
          <PlusCircle className="h-3.5 w-3.5" />
          Publish New Trust Page
        </button>
      </div>

      {/* Global Notice */}
      {notice && (
        <div
          className={`flex items-start gap-2.5 rounded-lg border px-4 py-3 text-xs ${
            notice.kind === 'error'
              ? 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]'
              : notice.kind === 'success'
                ? 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]'
                : 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]'
          }`}
        >
          {notice.kind === 'success' ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
          ) : (
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
          )}
          <span>{notice.text}</span>
        </div>
      )}

      {/* CREATE MODE FORM */}
      {subMode === 'create' ? (
        <form
          onSubmit={handleCreateSubmit}
          className="space-y-5 rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 shadow-sm sm:p-6"
        >
          <div className="border-b border-[var(--border)] pb-4">
            <h2 className="font-display text-xl font-bold text-[var(--fg)]">
              Publish a Cryptographically Signed TrustPQC Page
            </h2>
            <p className="mt-1 text-xs text-[var(--fg-secondary)]">
              The Probe API dials your live endpoints over TLS 1.3, answers all 14 NSA / CISA /
              ACSD questions from primary wire evidence, and signs the canonical JSON with Ed25519.
            </p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="trust-company"
                className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
              >
                Company Name *
              </label>
              <input
                id="trust-company"
                type="text"
                required
                value={companyName}
                onChange={(e) => {
                  const val = e.target.value;
                  setCompanyName(val);
                  if (!slugTouched) {
                    setSlugInput(slugifyCompany(val));
                  }
                }}
                placeholder="e.g. Acme Cloud Corp"
                className="mt-1.5 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="trust-slug"
                className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
              >
                Portal Slug * ([a-z0-9-], 2–48 chars)
              </label>
              <div className="mt-1.5 flex items-center rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 focus-within:border-[var(--accent)]">
                <span className="shrink-0 font-mono-tech text-xs text-[var(--fg-muted)]">
                  /trust/
                </span>
                <input
                  id="trust-slug"
                  type="text"
                  required
                  value={slugInput}
                  onChange={(e) => {
                    setSlugTouched(true);
                    setSlugInput(e.target.value.toLowerCase().replace(/[^a-z0-9-]/g, ''));
                  }}
                  placeholder="acme-cloud"
                  className="w-full bg-transparent py-2.5 pl-1 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="trust-primary-domain"
                className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
              >
                Primary Production Domain *
              </label>
              <input
                id="trust-primary-domain"
                type="text"
                required
                value={primaryDomain}
                onChange={(e) => setPrimaryDomain(e.target.value)}
                placeholder="e.g. stripe.com or api.example.com"
                className="mt-1.5 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="trust-extra-domains"
                className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
              >
                Additional Endpoints (Optional, up to 9)
              </label>
              <input
                id="trust-extra-domains"
                type="text"
                value={extraDomainsText}
                onChange={(e) => setExtraDomainsText(e.target.value)}
                placeholder="e.g. app.example.com, auth.example.com"
                className="mt-1.5 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>
          </div>

          {/* ZeroCBOM --numbers-only Section */}
          <div className="space-y-3 rounded-xl border border-[var(--amber-border)] bg-[var(--bg)] p-4">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[var(--amber)]" />
                <div>
                  <div className="font-mono-tech text-xs font-bold text-[var(--fg)]">
                    Optional Codebase Evidence: ZeroCBOM <code className="text-[var(--amber)]">--numbers-only</code> JSON
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-[var(--fg-secondary)]">
                    <strong>Strict Zero-Egress Enforcement:</strong> Paste or upload ONLY aggregate
                    counts produced locally by the{' '}
                    <a
                      href="https://github.com/Belkins/zerocbom"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="underline decoration-[var(--emerald)] underline-offset-2 hover:text-[var(--fg)]"
                    >
                      ZeroCBOM open-source CLI
                    </a>
                    . Both this client and the server hard-reject (<code className="font-mono-tech">HTTP 400</code>) any
                    JSON containing <code className="font-mono-tech">file</code>,{' '}
                    <code className="font-mono-tech">path</code>,{' '}
                    <code className="font-mono-tech">excerpt</code>,{' '}
                    <code className="font-mono-tech">line</code>,{' '}
                    <code className="font-mono-tech">snippet</code>,{' '}
                    <code className="font-mono-tech">repoName</code>, or{' '}
                    <code className="font-mono-tech">source</code> keys.
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <input
                  ref={jsonFileRef}
                  type="file"
                  accept=".json,application/json"
                  onChange={handleJsonUpload}
                  className="hidden"
                  aria-label="Upload ZeroCBOM numbers-only JSON file"
                />
                <button
                  type="button"
                  onClick={() => jsonFileRef.current?.click()}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                >
                  <Upload className="h-3.5 w-3.5" />
                  Upload JSON
                </button>
                <button
                  type="button"
                  onClick={() =>
                    setZeroCbomJsonText(JSON.stringify(SAMPLE_ZEROCBOM_AGGREGATE, null, 2))
                  }
                  className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                >
                  <FileJson className="h-3.5 w-3.5" />
                  Insert Sample Aggregate
                </button>
              </div>
            </div>

            <textarea
              id="trust-zerocbom-json"
              rows={5}
              value={zeroCbomJsonText}
              onChange={(e) => setZeroCbomJsonText(e.target.value)}
              placeholder='Optional: paste output of "zerocbom scan . --numbers-only --format json"'
              className="w-full rounded-lg border border-[var(--border)] bg-[var(--surface)] p-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
            />

            {zeroCbomValidation.error && (
              <div className="flex items-start gap-2 rounded-lg border border-[var(--red-border)] bg-[var(--red-soft)] px-3 py-2 font-mono-tech text-xs text-[var(--red)]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span>{zeroCbomValidation.error}</span>
              </div>
            )}

            {zeroCbomValidation.parsed && !zeroCbomValidation.error && (
              <div className="flex items-center gap-2 font-mono-tech text-xs text-[var(--emerald)]">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>Zero-egress aggregate schema validated — zero forbidden source keys found.</span>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
              Signed with Ed25519 (EdDSA) · Verifiable via /.well-known/pqcheck-jwks.json
            </span>
            <button
              type="submit"
              disabled={creating || Boolean(zeroCbomValidation.error)}
              className="inline-flex items-center gap-2 rounded-lg bg-[var(--emerald)] px-5 py-2.5 font-mono-tech text-xs font-bold text-[#090B0C] transition-opacity hover:opacity-90 disabled:opacity-60"
            >
              {creating ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Probing &amp; Signing…
                </>
              ) : (
                <>
                  <KeyRound className="h-4 w-4" />
                  Sign &amp; Publish Verifiable Trust Page
                </>
              )}
            </button>
          </div>
        </form>
      ) : (
        <>
          {/* VIEW MODE LOOKUP BAR */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void loadProfile(slugLookup, true);
            }}
            className="flex flex-col gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 sm:flex-row sm:items-center"
          >
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
              <input
                type="text"
                value={slugLookup}
                onChange={(e) => setSlugLookup(e.target.value)}
                placeholder="Enter TrustPQC portal slug (e.g. demo-pqcheck)"
                aria-label="TrustPQC portal slug"
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-2.5 pl-9 pr-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center justify-center gap-2 rounded-lg bg-[var(--fg)] px-4 py-2.5 font-mono-tech text-xs font-bold text-[var(--bg)] transition-opacity hover:opacity-90 disabled:opacity-60"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : 'Load Portal'}
            </button>
          </form>

          {/* LOADED PROFILE DISPLAY */}
          {loading && !profile && (
            <div className="flex items-center justify-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] py-12 font-mono-tech text-xs text-[var(--fg-secondary)]">
              <Loader2 className="h-4 w-4 animate-spin text-[var(--emerald)]" />
              Loading signed TrustPQC attestation…
            </div>
          )}

          {profile && (
            <div className="space-y-6">
              {/* Top Verifiable Identity Banner */}
              <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 sm:p-6">
                <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-start">
                  <div className="flex items-start gap-4">
                    <div
                      className={`flex h-16 w-16 shrink-0 flex-col items-center justify-center rounded-xl border-2 font-mono-tech ${gradeBadgeClasses(profile.overallGrade)}`}
                    >
                      <span className="text-[10px] font-bold uppercase tracking-wider opacity-80">
                        GRADE
                      </span>
                      <span className="text-2xl font-bold leading-none">
                        {profile.overallGrade}
                      </span>
                    </div>

                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="font-display text-2xl font-bold text-[var(--fg)]">
                          {profile.companyName}
                        </h2>
                        <span className="rounded-full border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2.5 py-0.5 font-mono-tech text-[10px] font-bold uppercase tracking-wider text-[var(--emerald)]">
                          Ed25519 Signed
                        </span>
                      </div>

                      <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
                        <span>Primary: {profile.primaryDomain}</span>
                        <span>·</span>
                        <span>
                          {profile.hybridPqCount ?? 0}/{profile.totalEndpoints ?? profile.endpoints.length}{' '}
                          Hybrid PQ endpoints
                        </span>
                        <span>·</span>
                        <span>Updated {profile.updatedAt.replace('T', ' ').slice(0, 19)} UTC</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void copyText('share-url', publicTrustShareUrl)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] hover:border-[var(--emerald)]"
                    >
                      {copiedId === 'share-url' ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                          Copied Link
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy /trust/{profile.slug}
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => onPrintTrust(profile)}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--fg)] px-3.5 py-2 font-mono-tech text-xs font-bold text-[var(--bg)] hover:opacity-90"
                    >
                      <Printer className="h-3.5 w-3.5" />
                      Print Evidence Pack (PDF)
                    </button>
                  </div>
                </div>
              </div>

              {/* 2-Column Grid: Ed25519 Attestation + ZeroCBOM Aggregate */}
              <div className="grid gap-5 lg:grid-cols-2">
                {/* Ed25519 Signed Attestation Card */}
                <div className="flex flex-col justify-between rounded-xl border border-[var(--emerald-border)] bg-[var(--surface)] p-5">
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <div className="inline-flex items-center gap-2 font-mono-tech text-xs font-bold uppercase tracking-wider text-[var(--emerald)]">
                        <KeyRound className="h-4 w-4" />
                        Ed25519 Signed Attestation
                      </div>
                      <span className="rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--fg)]">
                        alg: {profile.attestation?.alg || 'EdDSA'}
                      </span>
                    </div>

                    <dl className="mt-4 space-y-2.5 font-mono-tech text-xs">
                      <div className="flex flex-wrap justify-between gap-2 border-b border-[var(--border)] pb-2">
                        <dt className="text-[var(--fg-muted)]">Key ID (kid)</dt>
                        <dd className="break-all font-semibold text-[var(--fg)]">
                          {profile.attestation?.kid || 'Unavailable'}
                        </dd>
                      </div>
                      <div className="flex flex-wrap justify-between gap-2 border-b border-[var(--border)] pb-2">
                        <dt className="text-[var(--fg-muted)]">Signed At</dt>
                        <dd className="text-[var(--fg-secondary)]">
                          {profile.attestation?.issuedAt || profile.updatedAt}
                        </dd>
                      </div>
                      {profile.attestation?.payloadSha256 && (
                        <div className="border-b border-[var(--border)] pb-2">
                          <dt className="text-[var(--fg-muted)]">Payload SHA-256</dt>
                          <dd className="mt-1 break-all text-[11px] text-[var(--fg-secondary)]">
                            {profile.attestation.payloadSha256}
                          </dd>
                        </div>
                      )}
                      <div>
                        <dt className="text-[var(--fg-muted)]">Ed25519 Signature (Base64URL)</dt>
                        <dd className="mt-1 break-all rounded border border-[var(--border)] bg-[var(--bg)] p-2 text-[11px] text-[var(--emerald)]">
                          {profile.attestation?.signature
                            ? `${profile.attestation.signature.slice(0, 68)}…`
                            : 'Not present'}
                        </dd>
                      </div>
                    </dl>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center gap-2 pt-2">
                    <a
                      href={jwksHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-1.5 font-mono-tech text-xs font-semibold text-[var(--emerald)] hover:opacity-90"
                    >
                      <ExternalLink className="h-3.5 w-3.5" />
                      Verify via /.well-known/pqcheck-jwks.json
                    </a>
                    {profile.attestation?.signature && (
                      <button
                        type="button"
                        onClick={() =>
                          void copyText(
                            'att-sig',
                            JSON.stringify(profile.rawJson ?? profile, null, 2)
                          )
                        }
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5 font-mono-tech text-xs text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                      >
                        {copiedId === 'att-sig' ? (
                          <>
                            <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                            Copied Signed JSON
                          </>
                        ) : (
                          <>
                            <Copy className="h-3.5 w-3.5" />
                            Copy Signed JSON
                          </>
                        )}
                      </button>
                    )}
                  </div>
                </div>

                {/* ZeroCBOM Aggregate Codebase Summary */}
                <div className="flex flex-col justify-between rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <div className="inline-flex items-center gap-2 font-mono-tech text-xs font-bold uppercase tracking-wider text-[var(--accent)]">
                        <FileJson className="h-4 w-4" />
                        ZeroCBOM Aggregate Codebase Counts
                      </div>
                      <span className="rounded border border-[var(--border)] bg-[var(--bg)] px-2 py-0.5 font-mono-tech text-[10px] uppercase tracking-wider text-[var(--fg-muted)]">
                        Zero-Egress Only
                      </span>
                    </div>

                    {profile.zeroCbomSummary ? (
                      <div className="mt-4 space-y-3">
                        <div className="grid grid-cols-3 gap-2.5 font-mono-tech">
                          <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
                            <div className="text-[10px] uppercase text-[var(--fg-muted)]">
                              Posture
                            </div>
                            <div className="mt-1 text-xl font-bold text-[var(--fg)]">
                              {String(profile.zeroCbomSummary.postureGrade ?? 'Measured')}
                            </div>
                          </div>
                          <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
                            <div className="text-[10px] uppercase text-[var(--fg-muted)]">
                              Files Scanned
                            </div>
                            <div className="mt-1 text-xl font-bold text-[var(--fg)]">
                              {String(profile.zeroCbomSummary.filesScanned ?? '—')}
                            </div>
                          </div>
                          <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3">
                            <div className="text-[10px] uppercase text-[var(--fg-muted)]">
                              Findings
                            </div>
                            <div className="mt-1 text-xl font-bold text-[var(--amber)]">
                              {String(profile.zeroCbomSummary.totalFindings ?? '—')}
                            </div>
                          </div>
                        </div>

                        {Boolean(
                          profile.zeroCbomSummary.countsByTier &&
                            typeof profile.zeroCbomSummary.countsByTier === 'object'
                        ) && (
                            <div>
                              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                                Counts by Risk Tier
                              </div>
                              <div className="mt-1.5 flex flex-wrap gap-1.5">
                                {Object.entries(
                                  profile.zeroCbomSummary.countsByTier as Record<string, unknown>
                                ).map(([k, v]) => (
                                  <span
                                    key={k}
                                    className="rounded-md border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1 font-mono-tech text-[11px] text-[var(--fg-secondary)]"
                                  >
                                    {k}: <strong className="text-[var(--fg)]">{String(v)}</strong>
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}

                        {Boolean(
                          profile.zeroCbomSummary.countsByAlgorithm &&
                            typeof profile.zeroCbomSummary.countsByAlgorithm === 'object'
                        ) && (
                            <div>
                              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                                Counts by Algorithm
                              </div>
                              <div className="mt-1.5 flex flex-wrap gap-1.5">
                                {Object.entries(
                                  profile.zeroCbomSummary.countsByAlgorithm as Record<
                                    string,
                                    unknown
                                  >
                                ).map(([k, v]) => (
                                  <span
                                    key={k}
                                    className="rounded-md border border-[var(--border)] bg-[var(--bg)] px-2.5 py-1 font-mono-tech text-[11px] text-[var(--fg-secondary)]"
                                  >
                                    {k}: <strong className="text-[var(--fg)]">{String(v)}</strong>
                                  </span>
                                ))}
                              </div>
                            </div>
                          )}
                      </div>
                    ) : (
                      <div className="mt-4 rounded-lg border border-dashed border-[var(--border-strong)] bg-[var(--bg)] p-4 text-xs text-[var(--fg-secondary)]">
                        This TrustPQC profile attests live external wire proofs only. Re-publish
                        with{' '}
                        <code className="font-mono-tech">
                          zerocbom scan . --numbers-only --format json
                        </code>{' '}
                        aggregate output to attach private-codebase cryptography counts without
                        uploading a single line of source code.
                      </div>
                    )}
                  </div>

                  <p className="mt-4 font-mono-tech text-[11px] text-[var(--fg-muted)]">
                    Zero source files, paths, or excerpts stored · Verified by{' '}
                    <a
                      href="https://github.com/Belkins/zerocbom"
                      target="_blank"
                      rel="noopener noreferrer"
                      className="underline hover:text-[var(--fg)]"
                    >
                      ZeroCBOM open-source CLI
                    </a>
                  </p>
                </div>
              </div>

              {/* Live PQCheck Wire Proofs Table */}
              <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
                <div className="border-b border-[var(--border)] px-5 py-3.5">
                  <h3 className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[var(--fg)]">
                    Live PQCheck Wire Proofs ({profile.endpoints.length} Audited{' '}
                    {profile.endpoints.length === 1 ? 'Endpoint' : 'Endpoints'})
                  </h3>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[660px] border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[var(--border)] bg-[var(--surface-elevated)]/60 font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
                        <th className="px-5 py-2.5 font-semibold">Endpoint</th>
                        <th className="px-3 py-2.5 font-semibold">Grade</th>
                        <th className="px-3 py-2.5 font-semibold">TLS &amp; Key Exchange</th>
                        <th className="px-3 py-2.5 font-semibold">Leaf Certificate</th>
                        <th className="px-5 py-2.5 font-semibold">Edge</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border)]">
                      {profile.endpoints.map((ep) => (
                        <tr key={ep.domain} className="hover:bg-[var(--surface-elevated)]/40">
                          <td className="px-5 py-3">
                            <button
                              type="button"
                              onClick={() => onInspectDomain(ep)}
                              className="font-mono-tech font-semibold text-[var(--fg)] hover:text-[var(--accent)]"
                            >
                              {ep.domain}
                            </button>
                          </td>
                          <td className="px-3 py-3">
                            <span
                              className={`inline-flex min-w-[2.1rem] items-center justify-center rounded border px-2 py-0.5 font-mono-tech text-xs font-bold ${gradeBadgeClasses(ep.grade)}`}
                            >
                              {ep.grade}
                            </span>
                          </td>
                          <td className="px-3 py-3 font-mono-tech">
                            <span className="font-medium text-[var(--fg)]">
                              {ep.keyExchangeGroup}
                            </span>{' '}
                            <span className="text-[var(--fg-muted)]">({ep.tlsVersion})</span>
                          </td>
                          <td className="px-3 py-3 font-mono-tech text-[var(--fg-secondary)]">
                            {ep.leafKeyAlgorithm}
                            {ep.leafNsa256EccFlag && (
                              <span className="ml-2 text-[var(--amber)]">· NSA 256-bit ECC</span>
                            )}
                          </td>
                          <td className="px-5 py-3 font-mono-tech text-[var(--fg-secondary)]">
                            {ep.detectedEdge}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Searchable 14-Question NSA / CISA / ACSD Questionnaire Pack */}
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
                <div className="flex flex-col justify-between gap-4 border-b border-[var(--border)] pb-4 lg:flex-row lg:items-center">
                  <div>
                    <h3 className="font-display text-xl font-bold text-[var(--fg)]">
                      {profile.questionnaire.length}-Question NSA / CISA / ACSD Vendor Security
                      Questionnaire
                    </h3>
                    <p className="mt-1 text-xs text-[var(--fg-secondary)]">
                      Auto-answered directly from measured wire telemetry and optional ZeroCBOM
                      aggregate counts. Search, filter, copy Markdown, or print PDF for procurement.
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void copyText('q-md', questionnaireMarkdown)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] hover:border-[var(--emerald)]"
                    >
                      {copiedId === 'q-md' ? (
                        <>
                          <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                          Copied Markdown
                        </>
                      ) : (
                        <>
                          <Copy className="h-3.5 w-3.5" />
                          Copy Markdown Pack
                        </>
                      )}
                    </button>
                    <button
                      type="button"
                      onClick={() => onPrintTrust(profile)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] hover:border-[var(--accent)]"
                    >
                      <Printer className="h-3.5 w-3.5" />
                      Print PDF
                    </button>
                  </div>
                </div>

                {/* Search & Status Filters */}
                <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <div className="relative flex-1 max-w-md">
                    <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--fg-muted)]" />
                    <input
                      type="text"
                      value={qSearch}
                      onChange={(e) => setQSearch(e.target.value)}
                      placeholder="Filter questions (e.g. ML-KEM, CNSA, SSH, P-256, JWKS)…"
                      aria-label="Filter security questionnaire"
                      className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-2 pl-8 pr-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5 font-mono-tech text-[11px]">
                    {['all', 'pass', 'partial', 'action-needed', 'info'].map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setQStatusFilter(st)}
                        className={`rounded-md border px-2.5 py-1 uppercase transition-colors ${
                          qStatusFilter === st
                            ? 'border-[var(--fg)] bg-[var(--fg)] font-bold text-[var(--bg)]'
                            : 'border-[var(--border)] bg-[var(--bg)] text-[var(--fg-secondary)] hover:text-[var(--fg)]'
                        }`}
                      >
                        {st}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Question List */}
                <div className="mt-4 space-y-3">
                  {filteredQuestions.map((item) => (
                    <div
                      key={item.id}
                      className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-4"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono-tech text-xs font-bold text-[var(--accent)]">
                            {item.id}
                          </span>
                          {item.category && (
                            <span className="rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 font-mono-tech text-[10px] uppercase tracking-wider text-[var(--fg-muted)]">
                              {item.category}
                            </span>
                          )}
                        </div>
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono-tech text-[10px] font-bold uppercase tracking-wider ${statusPillClasses(item.status)}`}
                        >
                          {item.status}
                        </span>
                      </div>

                      <h4 className="mt-2 text-sm font-semibold text-[var(--fg)]">
                        {item.question}
                      </h4>
                      <p className="mt-1.5 text-xs leading-relaxed text-[var(--fg-secondary)]">
                        {item.answer}
                      </p>
                      {item.evidence && (
                        <div className="mt-2 rounded border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1.5 font-mono-tech text-[11px] text-[var(--fg-muted)]">
                          Evidence: <span className="text-[var(--fg-secondary)]">{item.evidence}</span>
                        </div>
                      )}
                    </div>
                  ))}

                  {filteredQuestions.length === 0 && (
                    <div className="rounded-lg border border-dashed border-[var(--border)] py-8 text-center font-mono-tech text-xs text-[var(--fg-muted)]">
                      No questionnaire items match "{qSearch}".
                    </div>
                  )}
                </div>
              </div>

              {/* Embeddable Vanta / Drata Trust Center Badge & Iframe */}
              <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
                <div className="flex items-center gap-2 font-mono-tech text-xs font-bold uppercase tracking-wider text-[var(--fg)]">
                  <Code2 className="h-4 w-4 text-[var(--emerald)]" />
                  Embed in Vanta, Drata, SafeBase, or Your Trust Center
                </div>
                <p className="mt-1.5 text-xs text-[var(--fg-secondary)]">
                  Drop the verified badge or live portal iframe directly into your security portal.
                  Buyers can independently verify the Ed25519 signature against{' '}
                  <code className="font-mono-tech text-[var(--fg)]">{publicJwksDisplayUrl}</code>.
                </p>

                <div className="mt-4 grid gap-4 lg:grid-cols-2">
                  {/* HTML Badge Snippet */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                        Trust Center Badge (HTML)
                      </span>
                      <button
                        type="button"
                        onClick={() => void copyText('badge-html', embedBadgeHtml)}
                        className="inline-flex items-center gap-1 font-mono-tech text-[11px] font-semibold text-[var(--emerald)] hover:underline"
                      >
                        {copiedId === 'badge-html' ? (
                          <>
                            <Check className="h-3 w-3" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            Copy HTML
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono-tech text-[11px] text-[var(--fg-secondary)]">
                      {embedBadgeHtml}
                    </pre>
                  </div>

                  {/* Iframe Embed Snippet */}
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                        Live Portal Embed (Iframe)
                      </span>
                      <button
                        type="button"
                        onClick={() => void copyText('iframe-html', embedIframeSnippet)}
                        className="inline-flex items-center gap-1 font-mono-tech text-[11px] font-semibold text-[var(--emerald)] hover:underline"
                      >
                        {copiedId === 'iframe-html' ? (
                          <>
                            <Check className="h-3 w-3" />
                            Copied
                          </>
                        ) : (
                          <>
                            <Copy className="h-3 w-3" />
                            Copy Iframe
                          </>
                        )}
                      </button>
                    </div>
                    <pre className="overflow-x-auto rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono-tech text-[11px] text-[var(--fg-secondary)]">
                      {embedIframeSnippet}
                    </pre>
                  </div>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
