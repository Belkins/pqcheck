import { useMemo, useRef, useState, type ChangeEvent, type FormEvent } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  FileSpreadsheet,
  Layers,
  Loader2,
  Mail,
  Printer,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import {
  buildOfflineCascade,
  buildVendorNudgeTemplate,
  parseDomainListInput,
  runCascadeScan,
} from '../lib/api';
import {
  CASCADE_PRESETS,
  type CascadeResponse,
  type PqcResult,
  type SaasIndexData,
  type VendorNudgeTemplate,
} from '../lib/types';
import { gradeBadgeClasses } from './ScorecardView';

interface CascadeViewProps {
  dataset: SaasIndexData;
  cascade: CascadeResponse | null;
  agencyName: string;
  onCascadeChange: (next: CascadeResponse) => void;
  onAgencyNameChange: (name: string) => void;
  onInspectDomain: (ep: PqcResult) => void;
  onPrintCascade: (data: CascadeResponse, agencyName: string) => void;
}

export function CascadeView({
  dataset,
  cascade,
  agencyName,
  onCascadeChange,
  onAgencyNameChange,
  onInspectDomain,
  onPrintCascade,
}: CascadeViewProps) {
  const [companyName, setCompanyName] = useState(cascade?.company || 'Modern B2B SaaS Stack');
  const [domainsText, setDomainsText] = useState(
    CASCADE_PRESETS[0].domains.join('\n')
  );
  const [loading, setLoading] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'info'; text: string } | null>(null);
  const [copiedDomain, setCopiedDomain] = useState<string | null>(null);
  const [copiedAll, setCopiedAll] = useState(false);
  const [expandedNudge, setExpandedNudge] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const parsedDomains = useMemo(() => parseDomainListInput(domainsText, 25), [domainsText]);

  const nudgeMap = useMemo(() => {
    const map = new Map<string, VendorNudgeTemplate>();
    if (!cascade) return map;
    for (const tpl of cascade.vendorNudgeTemplates) {
      map.set(tpl.domain.toLowerCase(), tpl);
    }
    for (const ep of cascade.results) {
      const key = ep.domain.toLowerCase();
      if (ep.reachable && (!ep.hybridPqKex || ep.grade !== 'A') && !map.has(key)) {
        map.set(key, buildVendorNudgeTemplate(ep, cascade.company));
      }
    }
    return map;
  }, [cascade]);

  async function executeCascade(targetCompany: string, rawDomains: string[]) {
    const cleaned = parseDomainListInput(rawDomains.join('\n'), 25);
    if (cleaned.length === 0) {
      setNotice({
        kind: 'error',
        text: 'Enter at least 1 valid public vendor domain (up to 25 per batch).',
      });
      return;
    }

    setLoading(true);
    setNotice(null);

    const live = await runCascadeScan(targetCompany, cleaned);
    setLoading(false);

    if (live.ok) {
      onCascadeChange(live.data);
      return;
    }

    if (live.reason === 'api-error') {
      setNotice({ kind: 'error', text: live.message });
      return;
    }

    const fallback = buildOfflineCascade(targetCompany, cleaned, dataset);
    onCascadeChange(fallback);
    setNotice({
      kind: 'info',
      text: `${live.message} Showing snapshot fallback for ${fallback.reachableCount}/${fallback.totalVendors} indexed vendors.`,
    });
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void executeCascade(companyName, parsedDomains);
  }

  function handlePresetClick(preset: (typeof CASCADE_PRESETS)[number]) {
    setCompanyName(preset.company);
    setDomainsText(preset.domains.join('\n'));
    void executeCascade(preset.company, preset.domains);
  }

  function handleCsvUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === 'string' ? reader.result : '';
      const extracted = parseDomainListInput(text, 25);
      if (extracted.length === 0) {
        setNotice({
          kind: 'error',
          text: `No valid public hostnames found in "${file.name}". Include one domain per line or in CSV columns.`,
        });
      } else {
        setDomainsText(extracted.join('\n'));
        setNotice({
          kind: 'info',
          text: `Loaded ${extracted.length} unique vendor domain${extracted.length === 1 ? '' : 's'} from ${file.name} (max 25).`,
        });
      }
    };
    reader.readAsText(file);
    e.target.value = '';
  }

  async function handleCopyNudge(tpl: VendorNudgeTemplate) {
    const fullEmail = `Subject: ${tpl.subject}\n\n${tpl.body}`;
    try {
      await navigator.clipboard.writeText(fullEmail);
      setCopiedDomain(tpl.domain);
      window.setTimeout(() => {
        setCopiedDomain((cur) => (cur === tpl.domain ? null : cur));
      }, 2000);
    } catch {
      setNotice({ kind: 'error', text: 'Clipboard write failed in this browser context.' });
    }
  }

  async function handleCopyAllNudges() {
    if (!cascade) return;
    const items = Array.from(nudgeMap.values());
    if (items.length === 0) return;
    const md = items
      .map(
        (tpl) =>
          `## ${tpl.domain} (Grade ${tpl.grade})\n**Subject:** ${tpl.subject}\n\n${tpl.body}`
      )
      .join('\n\n---\n\n');
    try {
      await navigator.clipboard.writeText(md);
      setCopiedAll(true);
      window.setTimeout(() => setCopiedAll(false), 2000);
    } catch {
      setNotice({ kind: 'error', text: 'Clipboard write failed in this browser context.' });
    }
  }

  return (
    <section id="cascade-mode" className="space-y-8">
      {/* Intro Header */}
      <div className="max-w-3xl">
        <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] px-3 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg-secondary)]">
          <Layers className="h-3.5 w-3.5 text-[var(--emerald)]" />
          <span>SUB-PROCESSOR CASCADE &amp; VCISO BATCH ENGINE</span>
          <span className="text-[var(--fg-muted)]">·</span>
          <span>UP TO 25 DOMAINS IN PARALLEL</span>
        </div>

        <h1 className="font-display mt-4 text-3xl font-bold tracking-tight text-[var(--fg)] sm:text-4xl sm:leading-[1.12]">
          Find the Weakest HNDL Link Across Your Entire Vendor Stack.
        </h1>

        <p className="mt-3 text-base leading-relaxed text-[var(--fg-secondary)]">
          Your post-quantum defense is only as strong as the slowest sub-processor handling customer
          traffic. Probe up to 25 critical SaaS, AI, and payment domains in one pass, copy
          evidence-backed vendor nudge emails, and print a white-label vCISO batch briefing.
        </p>
      </div>

      {/* Input & Preset Card */}
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 shadow-sm sm:p-6"
      >
        {/* Quick-Load Stack Presets */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] pb-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
              Quick-load stack:
            </span>
            {CASCADE_PRESETS.map((preset) => (
              <button
                key={preset.label}
                type="button"
                disabled={loading}
                onClick={() => handlePresetClick(preset)}
                className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--emerald)] hover:text-[var(--emerald)] disabled:opacity-60"
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".csv,.txt,text/csv,text/plain"
              onChange={handleCsvUpload}
              className="hidden"
              aria-label="Upload CSV or text file of vendor domains"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              <Upload className="h-3.5 w-3.5" />
              Import CSV / TXT
            </button>
          </div>
        </div>

        {/* Company & White-Label Agency Inputs */}
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="cascade-company"
              className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
            >
              Company / Client Stack Name
            </label>
            <div className="relative mt-1.5">
              <Building2 className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
              <input
                id="cascade-company"
                type="text"
                value={companyName}
                onChange={(e) => setCompanyName(e.target.value)}
                placeholder="e.g. Acme Payments Production Stack"
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-2.5 pl-9 pr-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="cascade-agency"
              className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
            >
              Agency / vCISO White-Label Header (Optional PDF Brand)
            </label>
            <div className="relative mt-1.5">
              <FileSpreadsheet className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
              <input
                id="cascade-agency"
                type="text"
                value={agencyName}
                onChange={(e) => onAgencyNameChange(e.target.value)}
                placeholder="e.g. Northstar Cyber Advisory (replaces PDF masthead)"
                className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-2.5 pl-9 pr-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
            </div>
          </div>
        </div>

        {/* Domain Textarea */}
        <div className="mt-4">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="cascade-domains"
              className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
            >
              Sub-Processor Domains (One per line or comma-separated)
            </label>
            <span className="font-mono-tech text-[11px] text-[var(--fg-secondary)]">
              <strong className="text-[var(--fg)]">{parsedDomains.length}</strong> / 25 unique valid
              domains
            </span>
          </div>
          <textarea
            id="cascade-domains"
            rows={5}
            value={domainsText}
            onChange={(e) => setDomainsText(e.target.value)}
            placeholder="github.com&#10;stripe.com&#10;okta.com&#10;api.openai.com"
            className="mt-1.5 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3 font-mono-tech text-xs leading-relaxed text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
          />
        </div>

        {/* Submit Row */}
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <p className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
            Parallel live Go 1.26 TLS 1.3 handshake dials · Strict SSRF private-IP blocklist active
          </p>

          <button
            type="submit"
            disabled={loading || parsedDomains.length === 0}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[var(--emerald)] px-5 py-2.5 font-mono-tech text-xs font-bold text-[#090B0C] transition-opacity hover:opacity-90 disabled:opacity-60"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Scanning {parsedDomains.length} Vendors…
              </>
            ) : (
              <>
                <Layers className="h-4 w-4" />
                Run Sub-Processor Cascade ({parsedDomains.length})
              </>
            )}
          </button>
        </div>

        {notice && (
          <div
            className={`mt-4 flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${
              notice.kind === 'error'
                ? 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]'
                : 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]'
            }`}
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{notice.text}</span>
          </div>
        )}
      </form>

      {/* Cascade Results */}
      {cascade && (
        <div className="space-y-6">
          {/* Weakest-Link HNDL Exposure Banner */}
          {cascade.hndlExposedDomains.length > 0 ? (
            <div className="rounded-xl border border-[var(--red-border)] bg-[var(--red-soft)] p-5">
              <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
                <div className="flex items-start gap-3">
                  <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-[var(--red)]" />
                  <div>
                    <div className="font-mono-tech text-[11px] font-bold uppercase tracking-wider text-[var(--red)]">
                      Weakest-Link HNDL Exposure Alert · Stack Grade {cascade.weakestGrade}
                    </div>
                    <h2 className="font-display mt-1 text-xl font-bold text-[var(--fg)]">
                      {cascade.hndlExposedDomains.length} of {cascade.reachableCount} reachable
                      sub-processors lack RFC 10024 Hybrid PQ TLS
                    </h2>
                    <p className="mt-1 text-xs leading-relaxed text-[var(--fg-secondary)]">
                      Even if your primary edge negotiates X25519MLKEM768, traffic routed to
                      classical-only vendors remains vulnerable to Harvest-Now-Decrypt-Later
                      recording. Use the 1-click vendor nudge emails below to request PQC timelines.
                    </p>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {cascade.hndlExposedDomains.map((dom) => (
                        <span
                          key={dom}
                          className="rounded border border-[var(--red-border)] bg-[var(--bg)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--red)]"
                        >
                          {dom}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                <div className="flex shrink-0 flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => onPrintCascade(cascade, agencyName)}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--fg)] px-3.5 py-2 font-mono-tech text-xs font-bold text-[var(--bg)] transition-opacity hover:opacity-90"
                  >
                    <Printer className="h-3.5 w-3.5" />
                    Export White-Label vCISO Report (PDF)
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--emerald-soft)] p-5">
              <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
                <div className="flex items-start gap-3">
                  <ShieldCheck className="mt-0.5 h-6 w-6 shrink-0 text-[var(--emerald)]" />
                  <div>
                    <div className="font-mono-tech text-[11px] font-bold uppercase tracking-wider text-[var(--emerald)]">
                      Zero HNDL-Exposed Vendors · Stack Weakest Grade {cascade.weakestGrade}
                    </div>
                    <h2 className="font-display mt-1 text-xl font-bold text-[var(--fg)]">
                      All {cascade.reachableCount} reachable sub-processors negotiate Hybrid PQ TLS
                    </h2>
                    <p className="mt-1 text-xs text-[var(--fg-secondary)]">
                      {cascade.nsa256EccLeafCount > 0
                        ? `${cascade.nsa256EccLeafCount} vendor${cascade.nsa256EccLeafCount === 1 ? '' : 's'} still carry a Dec 2 NSA 256-bit ECC leaf certificate (P-256 / Ed25519) — track during routine PKI renewals.`
                        : 'No urgent transport or 256-bit ECC leaf flags detected across scanned endpoints.'}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onPrintCascade(cascade, agencyName)}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-[var(--fg)] px-3.5 py-2 font-mono-tech text-xs font-bold text-[var(--bg)] transition-opacity hover:opacity-90"
                >
                  <Printer className="h-3.5 w-3.5" />
                  Export White-Label vCISO Report (PDF)
                </button>
              </div>
            </div>
          )}

          {/* KPI Strip */}
          <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
            <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                Stack Weakest Grade
              </div>
              <div className="mt-1.5 flex items-baseline gap-2 font-mono-tech">
                <span className="text-3xl font-bold text-[var(--fg)]">{cascade.weakestGrade}</span>
                <span className="text-xs text-[var(--fg-muted)]">
                  ({cascade.strictACount} strict A)
                </span>
              </div>
            </div>

            <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--surface)] p-4">
              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--emerald)]">
                Hybrid PQ Coverage
              </div>
              <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--emerald)]">
                {cascade.hybridPqPercent.toFixed(1)}%
              </div>
              <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
                {cascade.hybridPqCount} of {cascade.reachableCount} reachable
              </div>
            </div>

            <div className="rounded-xl border border-[var(--red-border)] bg-[var(--surface)] p-4">
              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--red)]">
                HNDL-Exposed Vendors
              </div>
              <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--red)]">
                {cascade.hndlExposedDomains.length}
              </div>
              <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
                Classical-only TLS transport
              </div>
            </div>

            <div className="rounded-xl border border-[var(--amber-border)] bg-[var(--surface)] p-4">
              <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--amber)]">
                Dec 2 NSA 256-Bit ECC
              </div>
              <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--amber)]">
                {cascade.nsa256EccLeafCount}
              </div>
              <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
                Leaf certs on P-256 / Ed25519
              </div>
            </div>
          </div>

          {/* Toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 font-mono-tech text-xs text-[var(--fg-secondary)]">
              <strong className="text-[var(--fg)]">{cascade.company}</strong>
              <span>·</span>
              <span>{cascade.totalVendors} vendors audited</span>
              <span className="rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 text-[10px] uppercase tracking-wider text-[var(--fg-muted)]">
                {cascade.source === 'live' ? 'Live Parallel Probe' : 'Snapshot Fallback'}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {nudgeMap.size > 0 && (
                <button
                  type="button"
                  onClick={() => void handleCopyAllNudges()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
                >
                  {copiedAll ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                      Copied {nudgeMap.size} Emails
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      Copy All Vendor Nudges ({nudgeMap.size})
                    </>
                  )}
                </button>
              )}
              <button
                type="button"
                onClick={() => onPrintCascade(cascade, agencyName)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--emerald)]"
              >
                <Printer className="h-3.5 w-3.5" />
                Print / PDF Report
              </button>
            </div>
          </div>

          {/* Per-Vendor Grade Matrix */}
          <div className="overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)]">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[740px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[var(--border)] bg-[var(--surface-elevated)]/60 font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
                    <th className="px-4 py-3 font-semibold">Vendor Domain</th>
                    <th className="px-3 py-3 font-semibold">Grade</th>
                    <th className="px-3 py-3 font-semibold">TLS &amp; Key Exchange</th>
                    <th className="px-3 py-3 font-semibold">Leaf Cert / NSA Flag</th>
                    <th className="px-3 py-3 font-semibold">Edge</th>
                    <th className="px-4 py-3 text-right font-semibold">Vendor Nudge</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border)]">
                  {cascade.results.map((ep) => {
                    const tpl = nudgeMap.get(ep.domain.toLowerCase());
                    const isExpanded = expandedNudge === ep.domain;
                    return (
                      <tr key={ep.domain} className="align-top transition-colors hover:bg-[var(--surface-elevated)]/40">
                        <td className="px-4 py-3">
                          <button
                            type="button"
                            onClick={() => onInspectDomain(ep)}
                            className="group inline-flex items-center gap-1.5 text-left font-mono-tech font-semibold text-[var(--fg)] hover:text-[var(--accent)]"
                          >
                            <span>{ep.domain}</span>
                            <ChevronRight className="h-3.5 w-3.5 text-[var(--fg-muted)] transition-transform group-hover:translate-x-0.5" />
                          </button>
                          <div className="mt-0.5 text-[11px] text-[var(--fg-muted)]">
                            {ep.reachable ? `${ep.latencyMs} ms` : 'Unreachable / Unindexed'}
                          </div>
                        </td>

                        <td className="px-3 py-3">
                          <span
                            className={`inline-flex min-w-[2.25rem] items-center justify-center rounded-md border px-2 py-0.5 font-mono-tech text-xs font-bold ${gradeBadgeClasses(ep.grade)}`}
                          >
                            {ep.grade}
                          </span>
                        </td>

                        <td className="px-3 py-3 font-mono-tech">
                          <div className="flex items-center gap-1.5">
                            {ep.hybridPqKex ? (
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[var(--emerald)]" />
                            ) : (
                              <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
                            )}
                            <span className="font-medium text-[var(--fg)]">{ep.keyExchangeGroup}</span>
                          </div>
                          <div className="mt-0.5 text-[11px] text-[var(--fg-muted)]">
                            {ep.tlsVersion}
                            {!ep.hybridPqKex && ep.reachable ? ' · HNDL Exposed' : ''}
                          </div>
                        </td>

                        <td className="px-3 py-3 font-mono-tech">
                          <div className="text-[var(--fg-secondary)]">{ep.leafKeyAlgorithm}</div>
                          {ep.leafNsa256EccFlag && (
                            <div className="mt-0.5 text-[11px] font-medium text-[var(--amber)]">
                              Dec 2 NSA 256-bit ECC flag
                            </div>
                          )}
                        </td>

                        <td className="px-3 py-3 font-mono-tech text-[var(--fg-secondary)]">
                          {ep.detectedEdge}
                        </td>

                        <td className="px-4 py-3 text-right">
                          {tpl ? (
                            <div className="inline-flex flex-col items-end gap-1.5">
                              <div className="flex items-center gap-1.5">
                                <button
                                  type="button"
                                  onClick={() => void handleCopyNudge(tpl)}
                                  className="inline-flex items-center gap-1 rounded-md border border-[var(--border-strong)] bg-[var(--bg)] px-2.5 py-1 font-mono-tech text-[11px] font-semibold text-[var(--fg)] transition-colors hover:border-[var(--emerald)] hover:text-[var(--emerald)]"
                                >
                                  {copiedDomain === tpl.domain ? (
                                    <>
                                      <Check className="h-3 w-3 text-[var(--emerald)]" />
                                      Copied
                                    </>
                                  ) : (
                                    <>
                                      <Mail className="h-3 w-3" />
                                      Copy Vendor Nudge Email
                                    </>
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() =>
                                    setExpandedNudge(isExpanded ? null : ep.domain)
                                  }
                                  aria-label={`Preview email for ${ep.domain}`}
                                  className="rounded-md border border-[var(--border)] bg-[var(--bg)] p-1 text-[var(--fg-muted)] hover:text-[var(--fg)]"
                                >
                                  <ChevronDown
                                    className={`h-3.5 w-3.5 transition-transform ${
                                      isExpanded ? 'rotate-180' : ''
                                    }`}
                                  />
                                </button>
                              </div>
                            </div>
                          ) : (
                            <span className="font-mono-tech text-[11px] text-[var(--emerald)]">
                              Strict A · No nudge needed
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Expanded Vendor Nudge Preview Drawer */}
          {expandedNudge && nudgeMap.get(expandedNudge.toLowerCase()) && (
            <div className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5">
              {(() => {
                const tpl = nudgeMap.get(expandedNudge.toLowerCase())!;
                return (
                  <div className="space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-mono-tech text-xs font-bold text-[var(--fg)]">
                        Vendor Nudge Draft — {tpl.domain}
                      </div>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleCopyNudge(tpl)}
                          className="inline-flex items-center gap-1.5 rounded-md bg-[var(--emerald)] px-3 py-1 font-mono-tech text-xs font-bold text-[#090B0C]"
                        >
                          {copiedDomain === tpl.domain ? (
                            <>
                              <Check className="h-3.5 w-3.5" />
                              Copied Email
                            </>
                          ) : (
                            <>
                              <Copy className="h-3.5 w-3.5" />
                              Copy Subject &amp; Body
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => setExpandedNudge(null)}
                          className="rounded-md border border-[var(--border)] px-2.5 py-1 font-mono-tech text-xs text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                        >
                          Close
                        </button>
                      </div>
                    </div>
                    <div className="rounded-lg border border-[var(--border)] bg-[var(--bg)] p-3.5 font-mono-tech text-xs leading-relaxed text-[var(--fg-secondary)]">
                      <div className="border-b border-[var(--border)] pb-2 text-[var(--fg)]">
                        <strong>Subject:</strong> {tpl.subject}
                      </div>
                      <pre className="mt-2.5 whitespace-pre-wrap font-mono-tech text-xs">
                        {tpl.body}
                      </pre>
                    </div>
                  </div>
                );
              })()}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
