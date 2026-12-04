import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  ArrowDownRight,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  RefreshCw,
  Rss,
  Search,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { PROBE_API_BASE, cleanDomainInput, fetchDomainHistory } from '../lib/api';
import type {
  DomainHistoryResponse,
  PqcResult,
  PulseChangesData,
  PulseEvent,
  SaasIndexData,
} from '../lib/types';

interface PulseViewProps {
  pulse: PulseChangesData | null;
  dataset: SaasIndexData;
  onInspectDomain: (ep: PqcResult) => void;
  onScanDomain: (domain: string) => void;
}

const HISTORY_QUICK_DOMAINS = [
  'bitbucket.org',
  'pulumi.com',
  'github.com',
  'stripe.com',
  'proton.me',
  'mastercard.com',
];

function EventCard({
  ev,
  tone,
  badge,
  onClick,
}: {
  ev: PulseEvent;
  tone: 'emerald' | 'red' | 'amber';
  badge: string;
  onClick: () => void;
}) {
  const toneClass =
    tone === 'emerald'
      ? 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]'
      : tone === 'red'
        ? 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]'
        : 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]';

  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full flex-col gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface-elevated)] p-4 text-left transition-colors hover:border-[var(--border-strong)]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono-tech text-sm font-bold text-[var(--fg)]">{ev.domain}</span>
        <span
          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-mono-tech text-[11px] font-semibold ${toneClass}`}
        >
          {tone === 'red' ? (
            <ArrowDownRight className="h-3.5 w-3.5" />
          ) : tone === 'amber' ? (
            <RefreshCw className="h-3 w-3" />
          ) : (
            <ArrowUpRight className="h-3.5 w-3.5" />
          )}
          {badge}
        </span>
      </div>
      {ev.detail && <p className="text-xs leading-relaxed text-[var(--fg-secondary)]">{ev.detail}</p>}
      <div className="flex flex-wrap items-center gap-3 font-mono-tech text-[11px] text-[var(--fg-muted)]">
        {ev.previousGroup && ev.currentGroup && (
          <span>
            KEX: {ev.previousGroup} → <strong className="text-[var(--fg)]">{ev.currentGroup}</strong>
          </span>
        )}
        {ev.currentCert && <span>Cert: {ev.currentCert}</span>}
        {ev.verifiedTwice && (
          <span className="inline-flex items-center gap-1 text-[var(--emerald)]">
            <CheckCircle2 className="h-3 w-3" />
            Anti-flap double-verified
          </span>
        )}
      </div>
    </button>
  );
}

export function PulseView({ pulse, dataset, onInspectDomain, onScanDomain }: PulseViewProps) {
  const [historyInput, setHistoryInput] = useState('bitbucket.org');
  const [historyData, setHistoryData] = useState<DomainHistoryResponse | null>(null);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const upgraded = pulse?.upgraded ?? [];
  const regressed = pulse?.regressed ?? [];
  const rotated = pulse?.certRotated ?? [];
  const sshResolved = pulse?.sshSplitResolved ?? [];
  const totalEvents = upgraded.length + regressed.length + rotated.length + sshResolved.length;
  const strictAList = dataset.endpoints.filter((e) => e.grade === 'A');
  const rssHref = `${PROBE_API_BASE}/api/changes.rss`;

  async function loadHistory(target: string) {
    const cleaned = cleanDomainInput(target);
    if (!cleaned) return;
    setHistoryInput(cleaned);
    setHistoryLoading(true);
    setHistoryError(null);
    const data = await fetchDomainHistory(cleaned);
    setHistoryLoading(false);
    if (!data) {
      const localEp = dataset.endpoints.find((e) => e.domain.toLowerCase() === cleaned);
      if (localEp) {
        setHistoryData({
          domain: localEp.domain,
          points: [
            {
              date: dataset.snapshotDate || localEp.scannedAt.slice(0, 10),
              grade: localEp.grade,
              score: localEp.score ?? 0,
              hybridPqSupported: localEp.hybridPqKex,
              negotiatedGroup: localEp.keyExchangeGroup,
              leafCertAlgorithm: localEp.leafKeyAlgorithm,
            },
          ],
        });
      } else {
        setHistoryData(null);
        setHistoryError(`No daily Pulse history found yet for "${cleaned}".`);
      }
      return;
    }
    setHistoryData(data);
  }

  useEffect(() => {
    void loadHistory(upgraded[0]?.domain || 'bitbucket.org');
  }, []);

  function openDomain(domain: string) {
    const hit = dataset.endpoints.find((e) => e.domain.toLowerCase() === domain.toLowerCase());
    if (hit) {
      onInspectDomain(hit);
    } else {
      onScanDomain(domain);
    }
  }

  function handleHistorySubmit(e: FormEvent) {
    e.preventDefault();
    void loadHistory(historyInput);
  }

  return (
    <section className="space-y-8">
      {/* Header */}
      <div className="flex flex-col justify-between gap-4 sm:flex-row sm:items-end">
        <div className="max-w-3xl space-y-3">
          <div className="inline-flex items-center gap-2 rounded-full border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-1 font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--emerald)]">
            <Activity className="h-3.5 w-3.5" />
            Automated 06:15 UTC Daily Scan · Anti-Flap Double-Verified
          </div>
          <h1 className="font-display text-3xl font-bold tracking-tight text-[var(--fg)] sm:text-4xl">
            PQC Internet Pulse Changelog
          </h1>
          <p className="text-sm leading-relaxed text-[var(--fg-secondary)] sm:text-base">
            Daily longitudinal tracker across{' '}
            <strong className="text-[var(--fg)]">{pulse?.totalTracked || dataset.summary.totalScanned}</strong>{' '}
            public SaaS, AI, FinTech, banking, and security endpoints. Every upgrade, regression,
            certificate rotation, and SSH/HTTPS split resolution is double-verified before publishing.
          </p>
        </div>

        <a
          href={rssHref}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex shrink-0 items-center gap-2 rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-4 py-2.5 font-mono-tech text-xs font-semibold text-[var(--fg)] transition-colors hover:border-[var(--amber)]"
        >
          <Rss className="h-4 w-4 text-[var(--amber)]" />
          Subscribe via RSS (/api/changes.rss)
        </a>
      </div>

      {/* KPI Strip */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
            Hybrid PQ Live (RFC 10024)
          </div>
          <div className="mt-1.5 font-mono-tech text-2xl font-bold text-[var(--emerald)]">
            {pulse?.hybridPqCount ?? dataset.summary.hybridPqCount} /{' '}
            {pulse?.totalTracked ?? dataset.summary.totalScanned}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
            {(pulse?.hybridPqPercent ?? dataset.summary.hybridPqPct).toFixed(1)}% protected vs HNDL
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
            Strict CNSA 2.0 Grade A
          </div>
          <div className="mt-1.5 font-mono-tech text-2xl font-bold text-[var(--fg)]">
            {pulse?.strictACount ?? strictAList.length} /{' '}
            {pulse?.totalTracked ?? dataset.summary.totalScanned}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
            {strictAList.map((e) => e.domain).join(', ') || 'proton.me, namecheap.com'}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
            Latest Diff Window
          </div>
          <div className="mt-1.5 font-mono-tech text-2xl font-bold text-[var(--fg)]">
            {totalEvents} {totalEvents === 1 ? 'change' : 'changes'}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
            {pulse?.previousDate && pulse?.currentDate
              ? `${pulse.previousDate} → ${pulse.currentDate}`
              : pulse?.currentDate || dataset.snapshotDate || '2026-12-04'}
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
            Classical-Only HNDL Exposed
          </div>
          <div className="mt-1.5 font-mono-tech text-2xl font-bold text-[var(--red)]">
            {dataset.summary.hndlExposedCount}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
            Zero ML-KEM hybrid KEX on :443
          </div>
        </div>
      </div>

      {/* Latest Verified Changes */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-2 font-mono-tech text-sm font-bold uppercase tracking-wider text-[var(--emerald)]">
              <ShieldCheck className="h-4 w-4" />
              Upgrades &amp; SSH Splits Resolved ({upgraded.length + sshResolved.length})
            </h2>
            <span className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
              Click any row to inspect
            </span>
          </div>
          {upgraded.length + sshResolved.length === 0 ? (
            <p className="rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)] p-4 font-mono-tech text-xs text-[var(--fg-muted)]">
              No new Hybrid PQ upgrades in the latest 24-hour window.
            </p>
          ) : (
            <div className="space-y-3">
              {upgraded.map((ev) => (
                <EventCard
                  key={`up-${ev.domain}`}
                  ev={ev}
                  tone="emerald"
                  badge={
                    ev.previousGrade && ev.currentGrade
                      ? `${ev.previousGrade} → ${ev.currentGrade}`
                      : 'Upgraded'
                  }
                  onClick={() => openDomain(ev.domain)}
                />
              ))}
              {sshResolved.map((ev) => (
                <EventCard
                  key={`ssh-${ev.domain}`}
                  ev={ev}
                  tone="emerald"
                  badge="SSH/HTTPS Split Resolved"
                  onClick={() => openDomain(ev.domain)}
                />
              ))}
            </div>
          )}
        </div>

        <div className="space-y-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <h2 className="inline-flex items-center gap-2 font-mono-tech text-sm font-bold uppercase tracking-wider text-[var(--amber)]">
              <ShieldAlert className="h-4 w-4" />
              Regressions &amp; Cert Rotations ({regressed.length + rotated.length})
            </h2>
            <span className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
              Anti-flap protected
            </span>
          </div>
          {regressed.length + rotated.length === 0 ? (
            <p className="rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)] p-4 font-mono-tech text-xs text-[var(--emerald)]">
              0 PQ regressions and 0 leaf-key rotations detected in the latest window.
            </p>
          ) : (
            <div className="space-y-3">
              {regressed.map((ev) => (
                <EventCard
                  key={`reg-${ev.domain}`}
                  ev={ev}
                  tone="red"
                  badge={
                    ev.previousGrade && ev.currentGrade
                      ? `${ev.previousGrade} → ${ev.currentGrade}`
                      : 'Regressed'
                  }
                  onClick={() => openDomain(ev.domain)}
                />
              ))}
              {rotated.map((ev) => (
                <EventCard
                  key={`rot-${ev.domain}`}
                  ev={ev}
                  tone="amber"
                  badge="Cert Rotated"
                  onClick={() => openDomain(ev.domain)}
                />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Longitudinal Per-Domain History Lookup */}
      <div className="space-y-4 rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
          <div>
            <h2 className="inline-flex items-center gap-2 font-mono-tech text-sm font-bold uppercase tracking-wider text-[var(--fg)]">
              <Clock className="h-4 w-4 text-[var(--emerald)]" />
              Per-Domain Daily History Lookup
            </h2>
            <p className="mt-1 text-xs text-[var(--fg-secondary)]">
              Inspect day-by-day grade, RFC 10024 key exchange, and leaf certificate shifts via{' '}
              <code className="font-mono-tech text-[var(--fg)]">GET /api/history?domain=</code>.
            </p>
          </div>
          <form onSubmit={handleHistorySubmit} className="flex items-center gap-2">
            <input
              type="text"
              value={historyInput}
              onChange={(e) => setHistoryInput(e.target.value)}
              placeholder="bitbucket.org"
              aria-label="Domain history lookup"
              className="w-48 rounded-lg border border-[var(--border-strong)] bg-[var(--bg)] px-3 py-1.5 font-mono-tech text-xs text-[var(--fg)] focus:border-[var(--emerald)] focus:outline-none sm:w-56"
            />
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--fg)] px-3 py-1.5 font-mono-tech text-xs font-semibold text-[var(--bg)] transition-opacity hover:opacity-90"
            >
              <Search className="h-3.5 w-3.5" />
              Lookup
            </button>
          </form>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {HISTORY_QUICK_DOMAINS.map((dom) => (
            <button
              key={dom}
              type="button"
              onClick={() => void loadHistory(dom)}
              className={`rounded-md border px-2.5 py-1 font-mono-tech text-[11px] transition-colors ${
                historyData?.domain === dom
                  ? 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] font-semibold text-[var(--emerald)]'
                  : 'border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--fg-secondary)] hover:text-[var(--fg)]'
              }`}
            >
              {dom}
            </button>
          ))}
        </div>

        {historyLoading && (
          <div className="py-4 font-mono-tech text-xs text-[var(--fg-muted)]">
            Loading daily snapshots…
          </div>
        )}

        {historyError && (
          <div className="rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] p-3 font-mono-tech text-xs text-[var(--amber)]">
            {historyError}
          </div>
        )}

        {historyData && !historyLoading && (
          <div className="overflow-x-auto rounded-lg border border-[var(--border)]">
            <table className="w-full min-w-[540px] text-left font-mono-tech text-xs">
              <thead className="border-b border-[var(--border)] bg-[var(--surface-elevated)] text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
                <tr>
                  <th className="px-4 py-2.5">Date (UTC)</th>
                  <th className="px-4 py-2.5">Grade</th>
                  <th className="px-4 py-2.5">Score</th>
                  <th className="px-4 py-2.5">Negotiated Group</th>
                  <th className="px-4 py-2.5">Leaf Certificate</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {historyData.points.map((pt) => (
                  <tr key={`${historyData.domain}-${pt.date}`} className="bg-[var(--bg)]/40">
                    <td className="px-4 py-2.5 font-semibold text-[var(--fg)]">{pt.date}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`inline-block rounded px-2 py-0.5 font-bold ${
                          pt.grade === 'A' || pt.grade === 'A-'
                            ? 'bg-[var(--emerald-soft)] text-[var(--emerald)]'
                            : pt.grade === 'B' || pt.grade === 'C'
                              ? 'bg-[var(--amber-soft)] text-[var(--amber)]'
                              : 'bg-[var(--red-soft)] text-[var(--red)]'
                        }`}
                      >
                        {pt.grade}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-[var(--fg-secondary)]">{pt.score}/100</td>
                    <td
                      className={`px-4 py-2.5 font-medium ${
                        pt.hybridPqSupported ? 'text-[var(--emerald)]' : 'text-[var(--red)]'
                      }`}
                    >
                      {pt.negotiatedGroup}
                    </td>
                    <td className="px-4 py-2.5 text-[var(--fg-secondary)]">
                      {pt.leafCertAlgorithm}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}
