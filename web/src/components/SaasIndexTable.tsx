import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpDown,
  CheckCircle2,
  ChevronRight,
  Search,
  Terminal,
} from 'lucide-react';
import { CATEGORY_PRESETS, GRADE_ORDER, type PqcResult, type SaasIndexData } from '../lib/types';
import { gradeBadgeClasses } from './ScorecardView';

interface SaasIndexTableProps {
  dataset: SaasIndexData;
  selectedDomain?: string;
  onSelectEndpoint: (endpoint: PqcResult) => void;
}

type SortKey = 'grade' | 'domain' | 'kex' | 'cert' | 'edge';
type QuickFilter = 'all' | 'hybrid' | 'hndl' | 'ecc256' | 'ssh';

export function SaasIndexTable({
  dataset,
  selectedDomain,
  onSelectEndpoint,
}: SaasIndexTableProps) {
  const [category, setCategory] = useState<string>('All');
  const [quickFilter, setQuickFilter] = useState<QuickFilter>('all');
  const [query, setQuery] = useState('');
  const [sortKey, setSortKey] = useState<SortKey>('grade');
  const [sortAsc, setSortAsc] = useState<boolean>(true);

  const categories = useMemo(() => {
    const present = new Set(dataset.endpoints.map((e) => e.category).filter(Boolean));
    const ordered: string[] = ['All'];
    for (const preset of CATEGORY_PRESETS) {
      if (preset !== 'All' && (present.has(preset) || dataset.endpoints.length === 0)) {
        ordered.push(preset);
      }
    }
    for (const c of Array.from(present).sort()) {
      if (!ordered.includes(c)) ordered.push(c);
    }
    return ordered;
  }, [dataset.endpoints]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = dataset.endpoints.filter((ep) => {
      if (category !== 'All' && ep.category !== category) return false;
      if (quickFilter === 'hybrid' && !ep.hybridPqKex) return false;
      if (quickFilter === 'hndl' && ep.hybridPqKex) return false;
      if (quickFilter === 'ecc256' && !ep.leafNsa256EccFlag) return false;
      if (quickFilter === 'ssh' && !(ep.ssh?.probed && ep.ssh.reachable)) return false;

      if (!q) return true;
      return (
        ep.domain.toLowerCase().includes(q) ||
        (ep.name?.toLowerCase().includes(q) ?? false) ||
        ep.category.toLowerCase().includes(q) ||
        ep.keyExchangeGroup.toLowerCase().includes(q) ||
        ep.leafKeyAlgorithm.toLowerCase().includes(q) ||
        ep.detectedEdge.toLowerCase().includes(q)
      );
    });

    const mult = sortAsc ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortKey) {
        case 'grade': {
          const diff = GRADE_ORDER[a.grade] - GRADE_ORDER[b.grade];
          return diff !== 0 ? diff * mult : a.domain.localeCompare(b.domain);
        }
        case 'domain':
          return a.domain.localeCompare(b.domain) * mult;
        case 'kex': {
          const diff = Number(b.hybridPqKex) - Number(a.hybridPqKex);
          return diff !== 0 ? diff * mult : a.keyExchangeGroup.localeCompare(b.keyExchangeGroup) * mult;
        }
        case 'cert': {
          const diff = Number(a.leafNsa256EccFlag) - Number(b.leafNsa256EccFlag);
          return diff !== 0 ? diff * mult : a.leafKeyAlgorithm.localeCompare(b.leafKeyAlgorithm) * mult;
        }
        case 'edge':
          return a.detectedEdge.localeCompare(b.detectedEdge) * mult;
      }
    });
  }, [dataset.endpoints, category, quickFilter, query, sortKey, sortAsc]);

  function toggleSort(next: SortKey) {
    if (sortKey === next) {
      setSortAsc((v) => !v);
    } else {
      setSortKey(next);
      setSortAsc(true);
    }
  }

  const { summary } = dataset;

  return (
    <section id="saas-index" className="scroll-mt-24 space-y-5">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
        <div>
          <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
            Live-Measured Public Benchmark · Snapshot {dataset.generatedAt.slice(0, 10)}
          </div>
          <h2 className="font-display mt-1 text-2xl font-bold text-[var(--fg)] sm:text-3xl">
            Top {summary.totalScanned || '100+'} B2B SaaS &amp; AI APIs PQC Index
          </h2>
          <p className="mt-1 text-sm text-[var(--fg-secondary)]">
            Primary TLS 1.3 and SSH handshakes measured directly against public endpoints. Click any row to load
            its full scorecard and edge-matched fixes.
          </p>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
            Endpoints Scanned
          </div>
          <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--fg)]">
            {summary.totalScanned}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
            {summary.reachableCount} reachable on :443
          </div>
        </div>

        <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--emerald)]">
            Hybrid PQ Live (ML-KEM)
          </div>
          <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--emerald)]">
            {summary.hybridPqPct.toFixed(1)}%
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
            {summary.hybridPqCount} of {summary.reachableCount} · {summary.hndlExposedCount} HNDL exposed
          </div>
        </div>

        <div className="rounded-xl border border-[var(--amber-border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--amber)]">
            Dec 2 NSA 256-Bit ECC Leaf
          </div>
          <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--amber)]">
            {summary.nsa256EccFlagPct.toFixed(1)}%
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
            {summary.nsa256EccFlagCount} of {summary.reachableCount} use P-256 / Ed25519
          </div>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
            SSH (:22) Hybrid &amp; Splits
          </div>
          <div className="mt-1.5 font-mono-tech text-3xl font-bold text-[var(--fg)]">
            {summary.sshHybridPqCount}/{summary.sshProbedCount}
          </div>
          <div className="mt-1 font-mono-tech text-xs text-[var(--fg-muted)]">
            {summary.sshSplitCount} HTTPS vs. SSH split
            {summary.sshHttpsSplitDomains.length > 0
              ? `: ${summary.sshHttpsSplitDomains.join(', ')}`
              : ''}
          </div>
        </div>
      </div>

      {/* Live Notable Splits & Grade-F Spotlight */}
      {dataset.endpoints.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3 text-xs">
          <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
            Notable live findings:
          </span>
          {['github.com', 'stripe.com', 'twilio.com', 'bitbucket.org', 'api.openai.com', 'gitlab.com']
            .map((dom) => dataset.endpoints.find((e) => e.domain === dom))
            .filter((e): e is PqcResult => Boolean(e))
            .map((ep) => (
              <button
                key={ep.domain}
                type="button"
                onClick={() => onSelectEndpoint(ep)}
                className="inline-flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface-elevated)]/70 px-2.5 py-1 font-mono-tech text-[11px] text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
              >
                <span>{ep.domain}</span>
                <span
                  className={`rounded border px-1 py-0 text-[10px] font-bold ${gradeBadgeClasses(ep.grade)}`}
                >
                  {ep.grade}
                </span>
              </button>
            ))}
        </div>
      )}

      {/* Controls Container */}
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
        {/* Category Pills */}
        <div className="flex flex-wrap gap-1.5">
          {categories.map((cat) => {
            const active = category === cat;
            return (
              <button
                key={cat}
                type="button"
                onClick={() => setCategory(cat)}
                className={`rounded-lg border px-3 py-1.5 font-mono-tech text-xs font-medium transition-colors ${
                  active
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--fg)]'
                    : 'border-[var(--border)] bg-transparent text-[var(--fg-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--fg)]'
                }`}
              >
                {cat}
              </button>
            );
          })}
        </div>

        {/* Search + Status Quick Filters + Sort */}
        <div className="mt-3.5 flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
          <div className="relative flex-1 md:max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter domain, edge (AWS ALB, Cloudflare), curve (P-256, X25519MLKEM768)…"
              className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-2 pl-9 pr-3 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                ['all', 'All'],
                ['hybrid', 'Hybrid PQ'],
                ['hndl', 'HNDL Exposed'],
                ['ecc256', 'P-256 Flag'],
                ['ssh', 'SSH Probed'],
              ] as Array<[QuickFilter, string]>
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setQuickFilter(key)}
                className={`rounded-md border px-2.5 py-1 font-mono-tech text-[11px] font-medium transition-colors ${
                  quickFilter === key
                    ? 'border-[var(--fg)] bg-[var(--fg)] text-[var(--bg)]'
                    : 'border-[var(--border)] text-[var(--fg-secondary)] hover:border-[var(--border-strong)]'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Table */}
        <div className="mt-4 overflow-x-auto rounded-lg border border-[var(--border)]">
          {dataset.endpoints.length === 0 ? (
            <div className="p-8 text-center font-mono-tech text-sm text-[var(--fg-muted)]">
              No snapshot entries bundled yet. Start the probe server on :4322 or generate{' '}
              <code>data/saas-index-2026-12-03.json</code>.
            </div>
          ) : filtered.length === 0 ? (
            <div className="p-8 text-center font-mono-tech text-sm text-[var(--fg-muted)]">
              No domains match the current filter.
            </div>
          ) : (
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[var(--border)] bg-[var(--surface-elevated)]/60 font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
                  <th className="px-3.5 py-3">
                    <button
                      type="button"
                      onClick={() => toggleSort('domain')}
                      className="inline-flex items-center gap-1 hover:text-[var(--fg)]"
                    >
                      Domain
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => toggleSort('grade')}
                      className="inline-flex items-center gap-1 hover:text-[var(--fg)]"
                    >
                      Grade
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => toggleSort('kex')}
                      className="inline-flex items-center gap-1 hover:text-[var(--fg)]"
                    >
                      TLS / KEX Group
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="px-3 py-3">
                    <button
                      type="button"
                      onClick={() => toggleSort('cert')}
                      className="inline-flex items-center gap-1 hover:text-[var(--fg)]"
                    >
                      Leaf Cert (Dec 2)
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="hidden px-3 py-3 md:table-cell">
                    <button
                      type="button"
                      onClick={() => toggleSort('edge')}
                      className="inline-flex items-center gap-1 hover:text-[var(--fg)]"
                    >
                      Edge
                      <ArrowUpDown className="h-3 w-3" />
                    </button>
                  </th>
                  <th className="hidden px-3 py-3 lg:table-cell">SSH (:22)</th>
                  <th className="w-10 px-3 py-3 text-right" aria-label="Inspect" />
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)] text-sm">
                {filtered.map((ep) => {
                  const isSelected = selectedDomain === ep.domain;
                  return (
                    <tr
                      key={ep.domain}
                      onClick={() => onSelectEndpoint(ep)}
                      className={`cursor-pointer transition-colors ${
                        isSelected
                          ? 'bg-[var(--accent-soft)]'
                          : 'hover:bg-[var(--surface-elevated)]/60'
                      }`}
                    >
                      <td className="px-3.5 py-3">
                        <div className="font-mono-tech font-semibold text-[var(--fg)]">{ep.domain}</div>
                        <div className="text-xs text-[var(--fg-muted)]">
                          {ep.name ? `${ep.name} · ` : ''}
                          {ep.category}
                        </div>
                      </td>

                      <td className="px-3 py-3">
                        <span
                          className={`inline-flex min-w-[2.25rem] justify-center rounded-md border px-2 py-0.5 font-mono-tech text-xs font-bold ${gradeBadgeClasses(ep.grade)}`}
                        >
                          {ep.grade}
                        </span>
                      </td>

                      <td className="px-3 py-3 font-mono-tech text-xs">
                        <div className="flex items-center gap-1.5">
                          {ep.hybridPqKex ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[var(--emerald)]" />
                          ) : (
                            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[var(--red)]" />
                          )}
                          <span
                            className={
                              ep.hybridPqKex
                                ? 'font-semibold text-[var(--emerald)]'
                                : 'font-medium text-[var(--red)]'
                            }
                          >
                            {ep.keyExchangeGroup}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-[var(--fg-muted)]">
                          {ep.tlsVersion}
                          {ep.middleboxPqDrop
                            ? ' · Middlebox PQ drop'
                            : !ep.hybridPqKex && ep.reachable
                              ? ' · HNDL exposed'
                              : ''}
                        </div>
                      </td>

                      <td className="px-3 py-3 font-mono-tech text-xs">
                        <div className="text-[var(--fg)]">{ep.leafKeyAlgorithm}</div>
                        {ep.leafNsa256EccFlag ? (
                          <span className="mt-0.5 inline-block text-[11px] font-medium text-[var(--amber)]">
                            NSA 256-bit ECC flag
                          </span>
                        ) : ep.leafRsa2048Legacy ? (
                          <span className="mt-0.5 inline-block text-[11px] font-medium text-[var(--amber)]">
                            RSA 2048 legacy interim
                          </span>
                        ) : ep.reachable ? (
                          <span className="mt-0.5 inline-block text-[11px] text-[var(--emerald)]">
                            Interim stopgap OK
                          </span>
                        ) : (
                          <span className="mt-0.5 inline-block text-[11px] text-[var(--fg-muted)]">
                            —
                          </span>
                        )}
                      </td>

                      <td className="hidden px-3 py-3 text-xs text-[var(--fg-secondary)] md:table-cell">
                        {ep.detectedEdge}
                      </td>

                      <td className="hidden px-3 py-3 font-mono-tech text-xs lg:table-cell">
                        {ep.ssh?.probed && ep.ssh.reachable ? (
                          <span
                            className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${
                              ep.ssh.hybridPqKex
                                ? 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]'
                                : 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]'
                            }`}
                          >
                            <Terminal className="h-3 w-3" />
                            {ep.ssh.hybridPqKex ? 'PQ KEX' : 'Classical'}
                          </span>
                        ) : (
                          <span className="text-[var(--fg-muted)]">—</span>
                        )}
                      </td>

                      <td className="px-3 py-3 text-right text-[var(--fg-muted)]">
                        <ChevronRight className="ml-auto h-4 w-4" />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 font-mono-tech text-xs text-[var(--fg-muted)]">
          <span>
            Showing {filtered.length} of {dataset.endpoints.length} endpoints
          </span>
          <span>Click any row to open full scorecard &amp; edge-specific fixes</span>
        </div>
      </div>
    </section>
  );
}
