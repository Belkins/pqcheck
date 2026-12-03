import { useEffect, useRef, useState, type FormEvent } from 'react';
import { AlertCircle, Loader2, Search, Terminal } from 'lucide-react';
import { AntiPanicSection } from './components/AntiPanicSection';
import { ConversionSection, type LeadModalRequest } from './components/ConversionSection';
import { Header } from './components/Header';
import { SaasIndexTable } from './components/SaasIndexTable';
import { ScorecardView } from './components/ScorecardView';
import {
  PROBE_API_BASE,
  checkProbeHealth,
  cleanDomainInput,
  fetchLiveIndex,
  runLiveScan,
  type LeadPlan,
} from './lib/api';
import { loadBundledIndex } from './lib/indexLoader';
import { QUICK_TRY_DOMAINS, type PqcResult, type SaasIndexData } from './lib/types';

export default function App() {
  const [dark, setDark] = useState(true);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [dataset, setDataset] = useState<SaasIndexData>(() => loadBundledIndex());

  const [domainInput, setDomainInput] = useState('');
  const [probeSsh, setProbeSsh] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'info'; text: string } | null>(null);
  const [leadRequest, setLeadRequest] = useState<LeadModalRequest | null>(null);
  const [activeResult, setActiveResult] = useState<PqcResult | null>(() => {
    const bundled = loadBundledIndex();
    const params = new URLSearchParams(window.location.search);
    const paramDomain = cleanDomainInput(params.get('domain') || '');
    if (paramDomain) {
      const hit = bundled.endpoints.find((e) => e.domain.toLowerCase() === paramDomain);
      if (hit) return hit;
    }
    return (
      bundled.endpoints.find((e) => e.domain === 'github.com') ??
      bundled.endpoints[0] ??
      null
    );
  });

  const scorecardRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark);
  }, [dark]);

  useEffect(() => {
    let alive = true;
    (async () => {
      const healthy = await checkProbeHealth();
      if (!alive) return;
      setApiOnline(healthy);
      if (healthy) {
        const liveIdx = await fetchLiveIndex();
        if (!alive) return;
        if (liveIdx && liveIdx.endpoints.length > 0) {
          setDataset(liveIdx);
          setActiveResult((prev) => {
            if (prev) {
              const refreshed = liveIdx.endpoints.find((e) => e.domain === prev.domain);
              return refreshed ?? prev;
            }
            return (
              liveIdx.endpoints.find((e) => e.domain === 'github.com') ??
              liveIdx.endpoints[0] ??
              null
            );
          });
        }
      }
    })();

    const params = new URLSearchParams(window.location.search);
    const paramDomain = cleanDomainInput(params.get('domain') || '');
    if (paramDomain) {
      setDomainInput(paramDomain);
    }

    return () => {
      alive = false;
    };
  }, []);

  async function executeScan(targetRaw: string, sshFlag: boolean) {
    const cleaned = cleanDomainInput(targetRaw);
    if (!cleaned) {
      setNotice({ kind: 'error', text: 'Enter a public hostname such as stripe.com or github.com.' });
      return;
    }

    setDomainInput(cleaned);
    setProbeSsh(sshFlag);
    setScanning(true);
    setNotice(null);

    const url = new URL(window.location.href);
    url.searchParams.set('domain', cleaned);
    window.history.replaceState({}, '', url.toString());

    const live = await runLiveScan(cleaned, sshFlag);
    setScanning(false);

    if (live.ok) {
      setApiOnline(true);
      setActiveResult(live.result);
      return;
    }

    if (live.reason === 'api-error') {
      setNotice({ kind: 'error', text: live.message });
      return;
    }

    // Offline fallback: look up domain in pre-scanned SaaS index snapshot
    setApiOnline(false);
    const snapshotMatch = dataset.endpoints.find(
      (ep) => ep.domain.toLowerCase() === cleaned
    );

    if (snapshotMatch) {
      setActiveResult(snapshotMatch);
      setNotice({
        kind: 'info',
        text: `Live probe API (${PROBE_API_BASE}) is offline — showing verified Dec 3, 2026 snapshot for ${cleaned}.`,
      });
    } else {
      setNotice({
        kind: 'error',
        text: `Live probe API (${PROBE_API_BASE}) is offline and "${cleaned}" is not in the static snapshot. Start the local Go probe server to scan arbitrary domains live.`,
      });
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault();
    void executeScan(domainInput, probeSsh);
  }

  function handleSelectIndexRow(ep: PqcResult) {
    setActiveResult(ep);
    setDomainInput(ep.domain);
    setProbeSsh(Boolean(ep.ssh?.probed));
    setNotice(null);
    const url = new URL(window.location.href);
    url.searchParams.set('domain', ep.domain);
    window.history.replaceState({}, '', url.toString());
    scorecardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  return (
    <div id="top" className="min-h-screen overflow-x-clip bg-[var(--bg)] text-[var(--fg)]">
      <Header
        apiOnline={apiOnline}
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
      />

      <main className="mx-auto max-w-7xl space-y-12 px-4 py-8 sm:px-6 sm:py-12 lg:px-8">
        {/* Hero + Interactive Grader */}
        <section id="grader" className="scroll-mt-24 space-y-6">
          <div className="max-w-3xl">
            <div className="inline-flex flex-wrap items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] px-3 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg-secondary)]">
              <span className="h-1.5 w-1.5 rounded-full bg-[var(--amber)]" />
              <span>NSA / CISA / ONCD DEC 2, 2026 ADVISORY</span>
              <span className="text-[var(--fg-muted)]">·</span>
              <span>CNSA 2.0 ACQUISITION CLIFF: JAN 1, 2027</span>
            </div>

            <h1 className="font-display mt-4 text-3xl font-bold tracking-tight text-[var(--fg)] sm:text-5xl sm:leading-[1.08]">
              Post-Quantum TLS &amp; SSH Grader Built for the Dec 2 NSA Inversion.
            </h1>

            <p className="mt-3.5 text-base leading-relaxed text-[var(--fg-secondary)] sm:text-lg">
              Measure live RFC 10024 <code className="font-mono-tech text-sm text-[var(--fg)]">X25519MLKEM768</code>{' '}
              key exchange, surface the Dec 2 NSA <code className="font-mono-tech text-sm text-[var(--fg)]">P-256 / Ed25519</code>{' '}
              leaf-certificate flag that legacy SSL checkers miss, probe SSH <code className="font-mono-tech text-sm text-[var(--fg)]">:22</code>,
              and copy edge-matched 10-minute fixes.
            </p>
          </div>

          {/* Scan Input Box */}
          <form
            onSubmit={handleFormSubmit}
            className="rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-4 shadow-sm sm:p-5"
          >
            <div className="flex flex-col gap-3 md:flex-row md:items-center">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
                <input
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="Enter any public domain (e.g. stripe.com, github.com, api.openai.com)"
                  aria-label="Domain to scan"
                  className="w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] py-3 pl-10 pr-4 font-mono-tech text-sm text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                />
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2.5 rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3.5 py-3 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] select-none">
                <input
                  type="checkbox"
                  checked={probeSsh}
                  onChange={(e) => setProbeSsh(e.target.checked)}
                  className="h-4 w-4 rounded accent-[var(--emerald)]"
                />
                <Terminal className="h-3.5 w-3.5 text-[var(--fg-muted)]" />
                <span>Probe SSH (:22)</span>
              </label>

              <button
                type="submit"
                disabled={scanning}
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-[var(--emerald)] px-5 py-3 font-mono-tech text-sm font-bold text-[#090B0C] transition-opacity hover:opacity-90 disabled:opacity-60"
              >
                {scanning ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    Probing…
                  </>
                ) : (
                  'Run Live Probe'
                )}
              </button>
            </div>

            {/* Quick-Try Chips */}
            <div className="mt-3.5 flex flex-wrap items-center gap-2">
              <span className="font-mono-tech text-[11px] uppercase tracking-wider text-[var(--fg-muted)]">
                Quick try:
              </span>
              {QUICK_TRY_DOMAINS.map((item) => (
                <button
                  key={item.domain}
                  type="button"
                  onClick={() => void executeScan(item.domain, Boolean(item.ssh))}
                  className="rounded-md border border-[var(--border)] bg-[var(--surface-elevated)]/70 px-2.5 py-1 font-mono-tech text-xs text-[var(--fg-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--fg)]"
                >
                  {item.label}
                </button>
              ))}
            </div>

            {notice && (
              <div
                className={`mt-3.5 flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${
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

          {/* Active Scorecard Result */}
          <div ref={scorecardRef} className="scroll-mt-24">
            {activeResult && (
              <ScorecardView
                result={activeResult}
                onRescanWithSsh={(dom) => void executeScan(dom, true)}
                onRequestOffer={(plan: LeadPlan, dom: string) =>
                  setLeadRequest({ plan, domain: dom, nonce: Date.now() })
                }
              />
            )}
          </div>
        </section>

        {/* Anti-Panic Box */}
        <AntiPanicSection />

        {/* Live Top 100+ SaaS PQC Index */}
        <SaasIndexTable
          dataset={dataset}
          selectedDomain={activeResult?.domain}
          onSelectEndpoint={handleSelectIndexRow}
        />

        {/* Conversion & Flywheel Offers */}
        <ConversionSection
          activeDomain={activeResult?.domain}
          externalRequest={leadRequest}
        />
      </main>

      {/* Clean Standalone Footer */}
      <footer className="mt-16 border-t border-[var(--border)] bg-[var(--surface)]/50">
        <div className="mx-auto flex max-w-7xl flex-col justify-between gap-4 px-4 py-8 text-xs text-[var(--fg-muted)] sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <div className="space-y-1">
            <div className="font-mono-tech font-semibold text-[var(--fg-secondary)]">
              PQCheck · Live RFC 10024 TLS &amp; SSH Post-Quantum Inspector
            </div>
            <p>
              Grading rubric reflects the Dec 2, 2026 NSA/CISA/ONCD PQC advisory and IETF RFC 10024
              (X25519MLKEM768). Point-in-time handshake telemetry, not a formal compliance certification.
            </p>
          </div>
          <div className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
            Zero private-IP dialing (SSRF-blocked) · Standard TLS 1.3 &amp; SSH KEXINIT probes only
          </div>
        </div>
      </footer>
    </div>
  );
}
