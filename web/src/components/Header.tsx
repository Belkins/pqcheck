import { Moon, Sun } from 'lucide-react';

interface HeaderProps {
  apiOnline: boolean | null;
  dark: boolean;
  onToggleTheme: () => void;
}

export function Header({ apiOnline, dark, onToggleTheme }: HeaderProps) {
  return (
    <header className="sticky top-0 z-40 border-b border-[var(--border)] bg-[var(--bg)]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6 lg:px-8">
        <a href="#top" className="flex items-center gap-3 group">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)]">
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
          <div className="flex items-baseline gap-2.5">
            <span className="font-mono-tech text-base font-bold tracking-tight text-[var(--fg)]">
              PQCheck
            </span>
            <span className="hidden rounded border border-[var(--border)] bg-[var(--surface)] px-1.5 py-0.5 font-mono-tech text-[10px] font-semibold tracking-wider text-[var(--fg-muted)] sm:inline-block">
              DEC 2026 NSA RUBRIC
            </span>
          </div>
        </a>

        <nav className="hidden items-center gap-6 text-sm text-[var(--fg-secondary)] md:flex">
          <a href="#grader" className="transition-colors hover:text-[var(--fg)]">
            Live Grader
          </a>
          <a href="#saas-index" className="transition-colors hover:text-[var(--fg)]">
            SaaS PQC Index
          </a>
          <a href="#not-broken" className="transition-colors hover:text-[var(--fg)]">
            Not Broken Today
          </a>
          <a href="#readiness" className="transition-colors hover:text-[var(--fg)]">
            Monitoring &amp; CBOM
          </a>
        </nav>

        <div className="flex items-center gap-2.5">
          <div
            className="hidden items-center gap-1.5 rounded-full border border-[var(--border)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] sm:flex"
            title={
              apiOnline
                ? 'Connected to live Go/OpenSSL probe API'
                : 'Showing verified Dec 3, 2026 static snapshot; start probe API on :4322 for live dials'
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
