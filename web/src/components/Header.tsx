import { Activity, Layers, Moon, Search, ShieldCheck, Sun } from 'lucide-react';
import type { AppTab } from '../lib/types';

interface HeaderProps {
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  apiOnline: boolean | null;
  dark: boolean;
  onToggleTheme: () => void;
}

const NAV_TABS: Array<{ id: AppTab; label: string; shortLabel: string }> = [
  { id: 'grader', label: 'Grader & Index', shortLabel: 'Grader' },
  { id: 'pulse', label: 'Daily Pulse', shortLabel: 'Pulse' },
  { id: 'cascade', label: 'Sub-Processor Cascade', shortLabel: 'Cascade' },
  { id: 'trust', label: 'TrustPQC Portal', shortLabel: 'TrustPQC' },
];

export function Header({ activeTab, onSelectTab, apiOnline, dark, onToggleTheme }: HeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-[var(--bg)]/92 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-6 lg:px-8">
        <button
          type="button"
          onClick={() => onSelectTab('grader')}
          className="flex items-center gap-2.5 text-left"
        >
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)]">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 2.5L4.5 5.8V11.6C4.5 16.5 7.7 20.8 12 22C16.3 20.8 19.5 16.5 19.5 11.6V5.8L12 2.5Z"
                stroke="currentColor"
                strokeWidth="1.9"
                className="text-[var(--emerald)]"
              />
              <path
                d="M8.8 12.1L11 14.3L15.4 9.8"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                className="text-[var(--emerald)]"
              />
            </svg>
          </div>
          <div className="flex items-baseline gap-2">
            <span className="font-mono-tech text-base font-bold tracking-tight text-[var(--fg)]">
              PQCheck
            </span>
            <span className="hidden rounded border border-[var(--border)] bg-[var(--surface)] px-1.5 py-0.5 font-mono-tech text-[10px] font-semibold tracking-wider text-[var(--fg-muted)] xl:inline-block">
              DEC 2026 NSA RUBRIC
            </span>
          </div>
        </button>

        {/* Segmented Product Mode Tabs */}
        <nav
          aria-label="PQCheck views"
          className="flex items-center rounded-lg border border-[var(--border)] bg-[var(--surface)] p-0.5 font-mono-tech text-xs"
        >
          {NAV_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 font-medium transition-colors sm:px-3 ${
                  active
                    ? 'bg-[var(--fg)] text-[var(--bg)]'
                    : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
                }`}
              >
                {tab.id === 'grader' && <Search className="hidden h-3.5 w-3.5 sm:inline" />}
                {tab.id === 'pulse' && <Activity className="hidden h-3.5 w-3.5 sm:inline" />}
                {tab.id === 'cascade' && <Layers className="hidden h-3.5 w-3.5 sm:inline" />}
                {tab.id === 'trust' && <ShieldCheck className="hidden h-3.5 w-3.5 sm:inline" />}
                <span className="hidden md:inline">{tab.label}</span>
                <span className="md:hidden">{tab.shortLabel}</span>
              </button>
            );
          })}
        </nav>

        <div className="flex items-center gap-2">
          <div
            className="hidden items-center gap-1.5 rounded-full border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] lg:flex"
            title={
              apiOnline
                ? 'Connected to live Go 1.26 TLS/SSH/TrustPQC probe API'
                : 'Showing verified static snapshot; start probe API on :4322 for live dials'
            }
          >
            <span
              className={`h-2 w-2 rounded-full ${
                apiOnline === true
                  ? 'bg-[var(--emerald)]'
                  : apiOnline === false
                    ? 'bg-[var(--amber)]'
                    : 'bg-[var(--fg-muted)]'
              }`}
            />
            <span className="text-[var(--fg-secondary)]">
              {apiOnline === true
                ? 'Live Probe API'
                : apiOnline === false
                  ? 'Snapshot Mode'
                  : 'Checking API'}
            </span>
          </div>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
            className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--border)] bg-[var(--surface)] text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
          >
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>
      </div>
    </header>
  );
}
