import { ArrowUpRight, Rss } from 'lucide-react';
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
  const total = pulse?.totalTracked || totalTracked;
  const pqCount = pulse?.hybridPqCount;
  const pqPct = pulse?.hybridPqPercent;

  return (
    <div className="rounded-2xl bg-[var(--surface-elevated)] px-5 py-4 sm:px-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
          <span className="inline-flex items-center gap-1.5 font-medium text-[var(--fg)]">
            <span className="h-2 w-2 rounded-full bg-[var(--emerald)]" />
            Daily Pulse
          </span>
          <span className="text-[var(--fg-secondary)]">
            {pqCount && pqPct
              ? `${pqCount} of ${total} domains protected (${pqPct.toFixed(1)}%)`
              : `Tracking ${total} domains daily`}
            {pulse?.strictACount ? ` · Only ${pulse.strictACount} earn strict A` : ''}
          </span>
          {upgraded.length > 0 && (
            <span className="inline-flex flex-wrap items-center gap-1.5">
              {upgraded.slice(0, 3).map((ev) => (
                <button
                  key={`up-${ev.domain}`}
                  type="button"
                  onClick={() => onSelectDomain?.(ev.domain)}
                  className="inline-flex items-center gap-0.5 rounded-full bg-[var(--emerald-soft)] px-2.5 py-0.5 font-mono-tech text-xs font-medium text-[var(--emerald)] transition-opacity hover:opacity-80"
                >
                  <ArrowUpRight className="h-3 w-3" />
                  {ev.domain}
                  {ev.previousGrade && ev.currentGrade ? ` ${ev.previousGrade}→${ev.currentGrade}` : ''}
                </button>
              ))}
            </span>
          )}
          {regressed.length > 0 && (
            <span className="text-xs font-medium text-[var(--red)]">
              {regressed.length} regression{regressed.length === 1 ? '' : 's'}
            </span>
          )}
        </div>

        <div className="flex shrink-0 items-center gap-3 text-xs font-medium">
          {onOpenPulse && (
            <button
              type="button"
              onClick={onOpenPulse}
              className="text-[var(--accent)] transition-opacity hover:opacity-75"
            >
              View timeline →
            </button>
          )}
          <a
            href={rssHref}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-[var(--fg-muted)] transition-colors hover:text-[var(--fg)]"
          >
            <Rss className="h-3.5 w-3.5" />
            RSS
          </a>
        </div>
      </div>
    </div>
  );
}
