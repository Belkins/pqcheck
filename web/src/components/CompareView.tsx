import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  Check,
  CheckCircle2,
  Copy,
  Link2,
  Loader2,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { buildCompareXPostText, getAppOrigin } from '../lib/scorecardSvg';
import { COMPARE_PRESETS, type PqcResult } from '../lib/types';
import { gradeBadgeClasses } from './ScorecardView';

interface CompareViewProps {
  left: PqcResult | null;
  right: PqcResult | null;
  loading: boolean;
  error: string | null;
  initialA: string;
  initialB: string;
  onRunCompare: (a: string, b: string) => void;
  onInspectSingle: (result: PqcResult) => void;
}

export function CompareView({
  left,
  right,
  loading,
  error,
  initialA,
  initialB,
  onRunCompare,
  onInspectSingle,
}: CompareViewProps) {
  const [domainA, setDomainA] = useState(initialA || 'github.com');
  const [domainB, setDomainB] = useState(initialB || 'gitlab.com');
  const [copiedPost, setCopiedPost] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!domainA.trim() || !domainB.trim()) return;
    onRunCompare(domainA.trim(), domainB.trim());
  }

  function handlePreset(a: string, b: string) {
    setDomainA(a);
    setDomainB(b);
    onRunCompare(a, b);
  }

  async function handleCopyPost() {
    if (!left || !right) return;
    try {
      await navigator.clipboard.writeText(buildCompareXPostText(left, right));
      setCopiedPost(true);
      window.setTimeout(() => setCopiedPost(false), 1800);
    } catch {
      // ignore
    }
  }

  async function handleCopyLink() {
    if (!left || !right) return;
    try {
      const url = `${getAppOrigin()}/?compare=${encodeURIComponent(left.domain)},${encodeURIComponent(right.domain)}`;
      await navigator.clipboard.writeText(url);
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // ignore
    }
  }

  const pair = [left, right] as const;

  return (
    <div className="space-y-5">
      {/* Compare Form */}
      <form
        onSubmit={handleSubmit}
        className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-4 sm:p-5"
      >
        <div className="flex flex-col gap-3 md:flex-row md:items-center">
          <input
            type="text"
            value={domainA}
            onChange={(e) => setDomainA(e.target.value)}
            placeholder="First domain (e.g. github.com)"
            aria-label="First domain to compare"
            className="flex-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3.5 py-2.5 font-mono-tech text-sm text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
          />
          <div className="flex items-center justify-center font-mono-tech text-xs font-bold uppercase text-[var(--fg-muted)]">
            <ArrowLeftRight className="h-4 w-4" />
          </div>
          <input
            type="text"
            value={domainB}
            onChange={(e) => setDomainB(e.target.value)}
            placeholder="Second domain (e.g. gitlab.com)"
            aria-label="Second domain to compare"
            className="flex-1 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3.5 py-2.5 font-mono-tech text-sm text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 rounded-lg bg-[var(--emerald)] px-5 py-2.5 font-mono-tech text-sm font-bold text-[#090B0C] transition-opacity hover:opacity-90 disabled:opacity-60"
          >
            {loading ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                Comparing…
              </>
            ) : (
              'Compare Live'
            )}
          </button>
        </div>

        <div className="mt-3.5 flex flex-wrap items-center gap-2">
          <span className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
            Viral pairs:
          </span>
          {COMPARE_PRESETS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => handlePreset(preset.a, preset.b)}
              className="rounded-md border border-[var(--border)] bg-[var(--surface-elevated)]/70 px-2.5 py-1 font-mono-tech text-xs text-[var(--fg-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--fg)]"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {error && (
          <div className="mt-3 rounded-lg border border-[var(--red-border)] bg-[var(--red-soft)] px-3.5 py-2.5 text-xs text-[var(--red)]">
            {error}
          </div>
        )}
      </form>

      {/* Side-by-Side VS Cards */}
      {left && right && (
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[var(--border)] pb-4">
            <div>
              <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
                Head-to-Head Post-Quantum Comparison
              </div>
              <h2 className="mt-1 font-mono-tech text-xl font-bold text-[var(--fg)] sm:text-2xl">
                {left.domain} <span className="text-[var(--fg-muted)]">vs.</span> {right.domain}
              </h2>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleCopyPost}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] hover:border-[var(--accent)]"
              >
                {copiedPost ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                    Copied VS Post
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy VS X Post
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={handleCopyLink}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
              >
                {copiedLink ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                    Copied Link
                  </>
                ) : (
                  <>
                    <Link2 className="h-3.5 w-3.5" />
                    Copy Compare Link
                  </>
                )}
              </button>
            </div>
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-2">
            {pair.map((ep) => {
              if (!ep) return null;
              return (
                <div
                  key={ep.domain}
                  className="min-w-0 rounded-xl border border-[var(--border)] bg-[var(--surface-elevated)]/40 p-4 sm:p-5"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="break-all font-mono-tech text-xl font-bold text-[var(--fg)]">
                        {ep.domain}
                      </div>
                      <p className="mt-1 text-xs leading-relaxed text-[var(--fg-secondary)]">
                        {ep.gradeReason}
                      </p>
                    </div>
                    <div
                      className={`flex h-16 w-16 shrink-0 flex-col items-center justify-center rounded-xl border-2 font-mono-tech ${gradeBadgeClasses(ep.grade)}`}
                    >
                      <span className="text-3xl font-bold leading-none">{ep.grade}</span>
                      {typeof ep.score === 'number' && (
                        <span className="mt-0.5 text-[10px] opacity-80">{ep.score}/100</span>
                      )}
                    </div>
                  </div>

                  <dl className="mt-4 space-y-2.5 border-t border-[var(--border)] pt-4 font-mono-tech text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-[var(--fg-muted)]">TLS Key Exchange</dt>
                      <dd className="flex items-center gap-1.5 font-semibold">
                        {ep.hybridPqKex ? (
                          <ShieldCheck className="h-3.5 w-3.5 text-[var(--emerald)]" />
                        ) : (
                          <ShieldAlert className="h-3.5 w-3.5 text-[var(--red)]" />
                        )}
                        <span className={ep.hybridPqKex ? 'text-[var(--emerald)]' : 'text-[var(--red)]'}>
                          {ep.keyExchangeGroup}
                        </span>
                      </dd>
                    </div>

                    {ep.middleboxPqDrop && (
                      <div className="flex items-center justify-between gap-2 text-[var(--amber)]">
                        <dt>Middlebox PQ Drop</dt>
                        <dd className="font-semibold">Detected (fell back to classical)</dd>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-[var(--fg-muted)]">Leaf Cert (Dec 2)</dt>
                      <dd className="flex items-center gap-1.5">
                        {ep.leafNsa256EccFlag || ep.leafRsa2048Legacy ? (
                          <AlertTriangle className="h-3.5 w-3.5 text-[var(--amber)]" />
                        ) : (
                          <CheckCircle2 className="h-3.5 w-3.5 text-[var(--emerald)]" />
                        )}
                        <span className="text-[var(--fg)]">{ep.leafKeyAlgorithm}</span>
                      </dd>
                    </div>

                    {ep.chainAlgorithms.length > 0 && (
                      <div className="flex items-center justify-between gap-2">
                        <dt className="text-[var(--fg-muted)]">Cert Chain</dt>
                        <dd className="truncate text-[var(--fg-secondary)]" title={ep.chainAlgorithms.join(' -> ')}>
                          {ep.chainAlgorithms.join(' → ')}
                        </dd>
                      </div>
                    )}

                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-[var(--fg-muted)]">Edge / HSTS</dt>
                      <dd className="text-[var(--fg-secondary)]">
                        {ep.detectedEdge} · HSTS {ep.hstsPresent ? 'On' : 'Off'}
                      </dd>
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <dt className="text-[var(--fg-muted)]">SSH (:22)</dt>
                      <dd className="text-[var(--fg-secondary)]">
                        {ep.ssh?.probed && ep.ssh.reachable
                          ? ep.ssh.hybridPqKex
                            ? ep.ssh.hybridPqKexName || 'Hybrid PQ Live'
                            : 'Classical Only'
                          : 'Not probed / closed'}
                      </dd>
                    </div>
                  </dl>

                  <div className="mt-4 border-t border-[var(--border)] pt-3">
                    <button
                      type="button"
                      onClick={() => onInspectSingle(ep)}
                      className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--surface)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
                    >
                      Open Full Scorecard &amp; 10-Min Fixes for {ep.domain} →
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
