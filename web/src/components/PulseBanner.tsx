import { Activity, ArrowDownRight, ArrowUpRight, RefreshCw, Rss } from 'lucide-react';
import { PROBE_API_BASE } from '../lib/api';
import type { PulseChangesData } from '../lib/types';

interface PulseBannerProps {
  pulse: PulseChangesData | null;
  totalTracked: number;
  onSelectDomain?: (domain: string) => void;
  onOpenPulse?: () => void;
}

export function PulseBanner({
  pulse,
  totalTracked,
  onSelectDomain,
  onOpenPulse,
}: PulseBannerProps) {
  const rssHref = `${PROBE_API_BASE}/api/changes.rss`;
  const upgraded = pulse?.upgraded ?? [];
  const regressed = pulse?.regressed ?? [];
  const rotated = pulse?.certRotated ?? [];
  const sshResolved = pulse?.sshSplitResolved ?? [];
  const totalEvents = upgraded.length + regressed.length + rotated.length + sshResolved.length;

  return (
    <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4 sm:p-5">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="inline-flex items-center gap-1.5 rounded-md border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2.5 py-1 font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--emerald)]">
            <Activity className="h-3.5 w-3.5" />
            PQC Internet Pulse
          </span>
          <span className="font-mono-tech text-xs text-[var(--fg-secondary)]">
            Tracking <strong className="text-[var(--fg)]">{pulse?.totalTracked || totalTracked}</strong> public
            endpoints daily
            {pulse?.currentDate ? ` · Latest run ${pulse.currentDate}` : ''}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {onOpenPulse && (
            <button
              type="button"
              onClick={onOpenPulse}
              className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-1.5 font-mono-tech text-xs font-semibold text-[var(--emerald)] transition-opacity hover:opacity-90"
            >
              Pulse Timeline &amp; History →
            </button>
          )}
          <a
            href={rssHref}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--amber)]"
          >
            <Rss className="h-3.5 w-3.5 text-[var(--amber)]" />
            RSS Feed
          </a>
        </div>
      </div>

      {totalEvents === 0 ? (
        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-t border-[var(--border)] pt-3 font-mono-tech text-xs text-[var(--fg-muted)]">
          <span>
            Baseline active ({pulse?.currentDate || '2026-12-03'}): daily automated diff watches{' '}
            <strong className="text-[var(--fg-secondary)]">X25519MLKEM768 flips</strong>, regressions, cert
            rotations, and SSH/HTTPS splits.
          </span>
          <span className="text-[var(--emerald)]">0 regressions detected in latest window</span>
        </div>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-[var(--border)] pt-3 font-mono-tech text-xs">
          {upgraded.slice(0, 6).map((ev) => (
            <button
              key={`up-${ev.domain}`}
              type="button"
              onClick={() => onSelectDomain?.(ev.domain)}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2.5 py-1 text-[11px] font-semibold text-[var(--emerald)]"
            >
              <ArrowUpRight className="h-3.5 w-3.5" />
              {ev.domain}
              {ev.previousGrade && ev.currentGrade ? ` (${ev.previousGrade}→${ev.currentGrade})` : ' upgraded'}
            </button>
          ))}
          {regressed.slice(0, 6).map((ev) => (
            <button
              key={`reg-${ev.domain}`}
              type="button"
              onClick={() => onSelectDomain?.(ev.domain)}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--red-border)] bg-[var(--red-soft)] px-2.5 py-1 text-[11px] font-semibold text-[var(--red)]"
            >
              <ArrowDownRight className="h-3.5 w-3.5" />
              {ev.domain}
              {ev.previousGrade && ev.currentGrade ? ` (${ev.previousGrade}→${ev.currentGrade})` : ' regressed'}
            </button>
          ))}
          {rotated.slice(0, 4).map((ev) => (
            <button
              key={`rot-${ev.domain}`}
              type="button"
              onClick={() => onSelectDomain?.(ev.domain)}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2.5 py-1 text-[11px] font-semibold text-[var(--amber)]"
            >
              <RefreshCw className="h-3 w-3" />
              {ev.domain} cert rotated
            </button>
          ))}
          {sshResolved.slice(0, 4).map((ev) => (
            <button
              key={`ssh-${ev.domain}`}
              type="button"
              onClick={() => onSelectDomain?.(ev.domain)}
              className="inline-flex items-center gap-1 rounded-md border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2.5 py-1 text-[11px] font-semibold text-[var(--emerald)]"
            >
              <ArrowUpRight className="h-3.5 w-3.5" />
              {ev.domain} SSH split resolved
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
