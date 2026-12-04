import { Moon, Sun } from 'lucide-react';
import type { AppTab } from '../lib/types';

interface HeaderProps {
  activeTab: AppTab;
  onSelectTab: (tab: AppTab) => void;
  apiOnline: boolean | null;
  dark: boolean;
  onToggleTheme: () => void;
}

const NAV_TABS: Array<{ id: AppTab; label: string; mobileLabel: string }> = [
  { id: 'grader', label: 'Check', mobileLabel: 'Check' },
  { id: 'pulse', label: 'Pulse', mobileLabel: 'Pulse' },
  { id: 'cascade', label: 'Vendors', mobileLabel: 'Vendors' },
  { id: 'trust', label: 'Trust Page', mobileLabel: 'Trust' },
];

export function Header({ activeTab, onSelectTab, apiOnline, dark, onToggleTheme }: HeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-[var(--bg)]/82 backdrop-blur-xl">
      <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-2 px-3 sm:gap-4 sm:px-6">
        <button
          type="button"
          onClick={() => onSelectTab('grader')}
          className="flex shrink-0 items-center gap-2 text-left transition-opacity hover:opacity-80"
        >
          <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg bg-[var(--fg)] text-[var(--bg)]">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <path
                d="M12 2.8L4.8 6V11.6C4.8 16.3 7.9 20.5 12 21.8C16.1 20.5 19.2 16.3 19.2 11.6V6L12 2.8Z"
                stroke="currentColor"
                strokeWidth="2"
              />
              <path
                d="M8.8 12.1L11 14.3L15.4 9.8"
                stroke="currentColor"
                strokeWidth="2.2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </span>
          <span className="text-sm font-semibold tracking-[-0.02em] text-[var(--fg)] sm:text-[15px]">
            PQCheck
          </span>
        </button>

        {/* Minimal Apple Top Navigation */}
        <nav aria-label="PQCheck views" className="flex items-center gap-0.5 text-xs sm:gap-1 sm:text-[13px]">
          {NAV_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => onSelectTab(tab.id)}
                className={`whitespace-nowrap rounded-full px-2.5 py-1.5 transition-colors sm:px-3.5 ${
                  active
                    ? 'bg-[var(--surface-elevated)] font-medium text-[var(--fg)]'
                    : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
                }`}
              >
                <span className="hidden sm:inline">{tab.label}</span>
                <span className="sm:hidden">{tab.mobileLabel}</span>
              </button>
            );
          })}
        </nav>

        <div className="flex shrink-0 items-center gap-2">
          <span
            className="hidden items-center gap-1.5 text-xs text-[var(--fg-muted)] sm:inline-flex"
            title={
              apiOnline
                ? 'Live Go 1.26 post-quantum probe online'
                : 'Using verified snapshot'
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
            <span className="hidden md:inline">{apiOnline === true ? 'Live' : 'Snapshot'}</span>
          </span>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={dark ? 'Switch to light theme' : 'Switch to dark theme'}
            className="flex h-8 w-8 items-center justify-center rounded-full text-[var(--fg-secondary)] transition-colors hover:bg-[var(--surface-elevated)] hover:text-[var(--fg)]"
          >
            {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>
      </div>
    </header>
  );
}
