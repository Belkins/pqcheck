import { useEffect, useRef, useState, type FormEvent } from 'react';
import { AlertCircle, ArrowLeftRight, Loader2, Search, Terminal } from 'lucide-react';
import { AntiPanicSection } from './components/AntiPanicSection';
import { BoardReportPrint } from './components/BoardReportPrint';
import { CascadeView } from './components/CascadeView';
import { CompareView } from './components/CompareView';
import { ConversionSection, type LeadModalRequest } from './components/ConversionSection';
import { Header } from './components/Header';
import { PulseBanner } from './components/PulseBanner';
import { PulseView } from './components/PulseView';
import { SaasIndexTable } from './components/SaasIndexTable';
import { ScorecardView } from './components/ScorecardView';
import { TrustPqcView } from './components/TrustPqcView';
import { CascadePrintReport, TrustPrintReport } from './components/WaveBPrintReports';
import {
  PROBE_API_BASE,
  checkProbeHealth,
  cleanDomainInput,
  fetchLiveIndex,
  fetchPulseChanges,
  runLiveScan,
  type LeadPlan,
} from './lib/api';
import { loadBundledIndex, loadBundledPulse } from './lib/indexLoader';
import {
  QUICK_TRY_DOMAINS,
  type AppTab,
  type CascadeResponse,
  type PqcResult,
  type PulseChangesData,
  type SaasIndexData,
  type TrustProfile,
} from './lib/types';

function parseCompareQuery(): [string, string] | null {
  if (typeof window === 'undefined') return null;
  const params = new URLSearchParams(window.location.search);
  const raw = params.get('compare');
  if (!raw) return null;
  const parts = raw
    .split(',')
    .map((p) => cleanDomainInput(p))
    .filter(Boolean);
  if (parts.length >= 2) {
    return [parts[0], parts[1]];
  }
  return null;
}

function parseInitialTabAndTrust(): { tab: AppTab; trustSlug: string | null } {
  if (typeof window === 'undefined') return { tab: 'grader', trustSlug: null };
  const params = new URLSearchParams(window.location.search);
  const path = window.location.pathname.replace(/\/+$/, '').toLowerCase();
  const trustParam = params.get('trust')?.trim().toLowerCase() || null;
  const viewParam = params.get('view')?.trim().toLowerCase() || null;
  if (trustParam || viewParam === 'trust') {
    return { tab: 'trust', trustSlug: trustParam };
  }
  if (viewParam === 'pulse' || path === '/pulse') {
    return { tab: 'pulse', trustSlug: null };
  }
  if (viewParam === 'cascade' || path === '/cascade') {
    return { tab: 'cascade', trustSlug: null };
  }
  return { tab: 'grader', trustSlug: null };
}

export default function App() {
  const initialCompare = parseCompareQuery();
  const initialRoute = parseInitialTabAndTrust();
  const initialBundled = loadBundledIndex();

  const [dark, setDark] = useState(true);
  const [activeTab, setActiveTab] = useState<AppTab>(initialRoute.tab);
  const [initialTrustSlug, setInitialTrustSlug] = useState<string | null>(initialRoute.trustSlug);
  const [apiOnline, setApiOnline] = useState<boolean | null>(null);
  const [dataset, setDataset] = useState<SaasIndexData>(initialBundled);
  const [pulse, setPulse] = useState<PulseChangesData | null>(() => loadBundledPulse());
  const [mode, setMode] = useState<'single' | 'compare'>(initialCompare ? 'compare' : 'single');

  const [domainInput, setDomainInput] = useState('');
  const [probeSsh, setProbeSsh] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [notice, setNotice] = useState<{ kind: 'error' | 'info'; text: string } | null>(null);
  const [leadRequest, setLeadRequest] = useState<LeadModalRequest | null>(null);

  // Wave B state: Cascade + White-label Agency + TrustPQC + Print target
  const [cascadeResult, setCascadeResult] = useState<CascadeResponse | null>(null);
  const [agencyName, setAgencyName] = useState('');
  const [trustProfile, setTrustProfile] = useState<TrustProfile | null>(null);
  const [printTarget, setPrintTarget] = useState<'single' | 'cascade' | 'trust'>(
    initialRoute.tab === 'cascade'
      ? 'cascade'
      : initialRoute.tab === 'trust'
        ? 'trust'
        : 'single'
  );

  const [activeResult, setActiveResult] = useState<PqcResult | null>(() => {
    const params = new URLSearchParams(window.location.search);
    const paramDomain = cleanDomainInput(params.get('domain') || '');
    if (paramDomain) {
      const hit = initialBundled.endpoints.find((e) => e.domain.toLowerCase() === paramDomain);
      if (hit) return hit;
    }
    return (
      initialBundled.endpoints.find((e) => e.domain === 'github.com') ??
      initialBundled.endpoints[0] ??
      null
    );
  });

  const [compareLeft, setCompareLeft] = useState<PqcResult | null>(() => {
    const target = initialCompare?.[0] || 'github.com';
    return initialBundled.endpoints.find((e) => e.domain.toLowerCase() === target) ?? null;
  });
  const [compareRight, setCompareRight] = useState<PqcResult | null>(() => {
    const target = initialCompare?.[1] || 'gitlab.com';
    return initialBundled.endpoints.find((e) => e.domain.toLowerCase() === target) ?? null;
  });
  const [compareLoading, setCompareLoading] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);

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
        const [liveIdx, pulseData] = await Promise.all([fetchLiveIndex(), fetchPulseChanges()]);
        if (!alive) return;
        if (pulseData) {
          setPulse(pulseData);
        }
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

    const cmp = parseCompareQuery();
    if (cmp) {
      const hitA = initialBundled.endpoints.find((e) => e.domain.toLowerCase() === cmp[0]);
      const hitB = initialBundled.endpoints.find((e) => e.domain.toLowerCase() === cmp[1]);
      if (!hitA || !hitB) {
        void executeCompare(cmp[0], cmp[1]);
      }
    }

    return () => {
      alive = false;
    };
  }, []);

  function handleSelectTab(nextTab: AppTab) {
    setActiveTab(nextTab);
    setPrintTarget(nextTab === 'cascade' ? 'cascade' : nextTab === 'trust' ? 'trust' : 'single');

    const url = new URL(window.location.href);
    if (url.pathname === '/pulse' || url.pathname === '/cascade') {
      url.pathname = '/';
    }
    if (nextTab === 'grader') {
      url.searchParams.delete('view');
      url.searchParams.delete('trust');
    } else if (nextTab === 'pulse') {
      url.searchParams.delete('domain');
      url.searchParams.delete('compare');
      url.searchParams.delete('trust');
      url.searchParams.set('view', 'pulse');
    } else if (nextTab === 'cascade') {
      url.searchParams.delete('domain');
      url.searchParams.delete('compare');
      url.searchParams.delete('trust');
      url.searchParams.set('view', 'cascade');
    } else if (nextTab === 'trust') {
      url.searchParams.delete('domain');
      url.searchParams.delete('compare');
      url.searchParams.set('view', 'trust');
      if (trustProfile?.slug) {
        url.searchParams.set('trust', trustProfile.slug);
      }
    }
    window.history.replaceState({}, '', url.toString());
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  async function resolveOneForCompare(raw: string): Promise<PqcResult | string> {
    const cleaned = cleanDomainInput(raw);
    if (!cleaned) return 'Enter two valid public hostnames to compare.';
    const snapshotHit = dataset.endpoints.find((ep) => ep.domain.toLowerCase() === cleaned);
    if (snapshotHit) return snapshotHit;

    const live = await runLiveScan(cleaned, false);
    if (live.ok) {
      setApiOnline(true);
      return live.result;
    }
    return `${cleaned}: ${live.message}`;
  }

  async function executeCompare(rawA: string, rawB: string) {
    const cleanA = cleanDomainInput(rawA);
    const cleanB = cleanDomainInput(rawB);
    if (!cleanA || !cleanB) {
      setCompareError('Enter two valid public hostnames (e.g. github.com and gitlab.com).');
      return;
    }

    setActiveTab('grader');
    setMode('compare');
    setCompareLoading(true);
    setCompareError(null);

    const url = new URL(window.location.href);
    url.searchParams.delete('domain');
    url.searchParams.delete('view');
    url.searchParams.delete('trust');
    url.searchParams.set('compare', `${cleanA},${cleanB}`);
    window.history.replaceState({}, '', url.toString());

    const [resA, resB] = await Promise.all([
      resolveOneForCompare(cleanA),
      resolveOneForCompare(cleanB),
    ]);
    setCompareLoading(false);

    if (typeof resA === 'string' || typeof resB === 'string') {
      setCompareError([resA, resB].filter((x): x is string => typeof x === 'string').join(' · '));
      return;
    }

    setCompareLeft(resA);
    setCompareRight(resB);
  }

  async function executeScan(targetRaw: string, sshFlag: boolean) {
    const cleaned = cleanDomainInput(targetRaw);
    if (!cleaned) {
      setNotice({ kind: 'error', text: 'Enter a public hostname such as stripe.com or github.com.' });
      return;
    }

    setActiveTab('grader');
    setPrintTarget('single');
    setMode('single');
    setDomainInput(cleaned);
    setProbeSsh(sshFlag);
    setScanning(true);
    setNotice(null);

    const url = new URL(window.location.href);
    url.searchParams.delete('compare');
    url.searchParams.delete('view');
    url.searchParams.delete('trust');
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

    setApiOnline(false);
    const snapshotMatch = dataset.endpoints.find((ep) => ep.domain.toLowerCase() === cleaned);

    if (snapshotMatch) {
      setActiveResult(snapshotMatch);
      setNotice({
        kind: 'info',
        text: `Live probe API (${PROBE_API_BASE || 'same-origin'}) is offline — showing verified Dec 3, 2026 snapshot for ${cleaned}.`,
      });
    } else {
      setNotice({
        kind: 'error',
        text: `Live probe API (${PROBE_API_BASE || 'same-origin'}) is offline and "${cleaned}" is not in the static snapshot. Start the local Go probe server to scan arbitrary domains live.`,
      });
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault();
    void executeScan(domainInput, probeSsh);
  }

  function handleSelectIndexRow(ep: PqcResult) {
    setActiveTab('grader');
    setPrintTarget('single');
    setMode('single');
    setActiveResult(ep);
    setDomainInput(ep.domain);
    setProbeSsh(Boolean(ep.ssh?.probed));
    setNotice(null);
    const url = new URL(window.location.href);
    url.searchParams.delete('compare');
    url.searchParams.delete('view');
    url.searchParams.delete('trust');
    url.searchParams.set('domain', ep.domain);
    window.history.replaceState({}, '', url.toString());
    window.setTimeout(() => {
      scorecardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 50);
  }

  function handleStartCompareWith(domain: string) {
    const partner = domain === 'gitlab.com' ? 'github.com' : 'gitlab.com';
    void executeCompare(domain, partner);
    scorecardRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function triggerPrint(target: 'single' | 'cascade' | 'trust') {
    setPrintTarget(target);
    window.requestAnimationFrame(() => {
      window.setTimeout(() => {
        window.print();
      }, 60);
    });
  }

  function handlePrintCascade(data: CascadeResponse, agency: string) {
    setCascadeResult(data);
    setAgencyName(agency);
    triggerPrint('cascade');
  }

  function handlePrintTrust(profile: TrustProfile) {
    setTrustProfile(profile);
    triggerPrint('trust');
  }

  return (
    <>
      <div id="top" className="no-print min-h-screen overflow-x-clip bg-[var(--bg)] text-[var(--fg)]">
        <Header
          activeTab={activeTab}
          onSelectTab={handleSelectTab}
          apiOnline={apiOnline}
          dark={dark}
          onToggleTheme={() => setDark((d) => !d)}
        />

        <main className="mx-auto max-w-7xl space-y-12 px-4 py-8 sm:px-6 sm:py-12 lg:px-8">
          {activeTab === 'grader' && (
            <>
              {/* Hero + Interactive Grader / Head-to-Head Compare */}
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
                    Measure live RFC 10024{' '}
                    <code className="font-mono-tech text-sm text-[var(--fg)]">X25519MLKEM768</code>{' '}
                    key exchange, surface the Dec 2 NSA{' '}
                    <code className="font-mono-tech text-sm text-[var(--fg)]">P-256 / Ed25519</code>{' '}
                    leaf-certificate flag that legacy SSL checkers miss, probe SSH{' '}
                    <code className="font-mono-tech text-sm text-[var(--fg)]">:22</code>, and copy
                    edge-matched 10-minute fixes.
                  </p>
                </div>

                {/* Single Grader vs Compare Mode Switcher */}
                <div className="inline-flex rounded-lg border border-[var(--border)] bg-[var(--surface)] p-1 font-mono-tech text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setMode('single');
                      setPrintTarget('single');
                    }}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 font-medium transition-colors ${
                      mode === 'single'
                        ? 'bg-[var(--fg)] text-[var(--bg)]'
                        : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
                    }`}
                  >
                    <Search className="h-3.5 w-3.5" />
                    Single Domain Grader
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('compare')}
                    className={`inline-flex items-center gap-1.5 rounded-md px-3.5 py-1.5 font-medium transition-colors ${
                      mode === 'compare'
                        ? 'bg-[var(--fg)] text-[var(--bg)]'
                        : 'text-[var(--fg-secondary)] hover:text-[var(--fg)]'
                    }`}
                  >
                    <ArrowLeftRight className="h-3.5 w-3.5" />
                    Head-to-Head Compare
                  </button>
                </div>

                {mode === 'compare' ? (
                  <div ref={scorecardRef} className="scroll-mt-24">
                    <CompareView
                      left={compareLeft}
                      right={compareRight}
                      loading={compareLoading}
                      error={compareError}
                      initialA={compareLeft?.domain || initialCompare?.[0] || 'github.com'}
                      initialB={compareRight?.domain || initialCompare?.[1] || 'gitlab.com'}
                      onRunCompare={(a, b) => void executeCompare(a, b)}
                      onInspectSingle={handleSelectIndexRow}
                    />
                  </div>
                ) : (
                  <>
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
                          onCompareDomain={handleStartCompareWith}
                        />
                      )}
                    </div>
                  </>
                )}
              </section>

              {/* Anti-Panic Box */}
              <AntiPanicSection />

              {/* PQC Internet Pulse Ticker + Top 250+ SaaS PQC Index */}
              <div className="space-y-5">
                <PulseBanner
                  pulse={pulse}
                  totalTracked={dataset.summary.totalScanned}
                  onSelectDomain={(dom) => {
                    const hit = dataset.endpoints.find(
                      (ep) => ep.domain.toLowerCase() === dom.toLowerCase()
                    );
                    if (hit) {
                      handleSelectIndexRow(hit);
                    } else {
                      void executeScan(dom, false);
                    }
                  }}
                  onOpenPulse={() => handleSelectTab('pulse')}
                />
                <SaasIndexTable
                  dataset={dataset}
                  selectedDomain={activeResult?.domain}
                  onSelectEndpoint={handleSelectIndexRow}
                />
              </div>
            </>
          )}

          {activeTab === 'pulse' && (
            <PulseView
              pulse={pulse}
              dataset={dataset}
              onInspectDomain={handleSelectIndexRow}
              onScanDomain={(dom) => void executeScan(dom, false)}
            />
          )}

          {activeTab === 'cascade' && (
            <CascadeView
              dataset={dataset}
              cascade={cascadeResult}
              agencyName={agencyName}
              onCascadeChange={(next) => {
                setCascadeResult(next);
                setPrintTarget('cascade');
              }}
              onAgencyNameChange={setAgencyName}
              onInspectDomain={handleSelectIndexRow}
              onPrintCascade={handlePrintCascade}
            />
          )}

          {activeTab === 'trust' && (
            <TrustPqcView
              initialSlug={initialTrustSlug}
              profile={trustProfile}
              onProfileLoaded={(prof) => {
                setTrustProfile(prof);
                setInitialTrustSlug(prof.slug);
                setPrintTarget('trust');
              }}
              onInspectDomain={handleSelectIndexRow}
              onPrintTrust={handlePrintTrust}
            />
          )}

          {/* Conversion & Flywheel Offers */}
          <ConversionSection
            activeDomain={
              activeTab === 'trust'
                ? trustProfile?.primaryDomain
                : activeTab === 'cascade'
                  ? cascadeResult?.hndlExposedDomains[0] || cascadeResult?.results[0]?.domain
                  : activeResult?.domain
            }
            externalRequest={leadRequest}
          />
        </main>

        {/* Clean Standalone Footer */}
        <footer className="mt-16 border-t border-[var(--border)] bg-[var(--surface)]/50">
          <div className="mx-auto flex max-w-7xl flex-col justify-between gap-4 px-4 py-8 text-xs text-[var(--fg-muted)] sm:flex-row sm:items-center sm:px-6 lg:px-8">
            <div className="space-y-1">
              <div className="font-mono-tech font-semibold text-[var(--fg-secondary)]">
                PQCheck · Live RFC 10024 TLS, SSH &amp; TrustPQC Post-Quantum Inspector
              </div>
              <p>
                Grading rubric reflects the Dec 2, 2026 NSA/CISA/ONCD PQC advisory and IETF RFC
                10024 (X25519MLKEM768). Point-in-time handshake telemetry, not a formal compliance
                certification.
              </p>
            </div>
            <div className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
              Zero private-IP dialing (SSRF-blocked) · Standard TLS 1.3 &amp; SSH KEXINIT probes only
            </div>
          </div>
        </footer>
      </div>

      {/* Dedicated Light-Paper Print/PDF Report for Active Artifact */}
      {printTarget === 'cascade' && cascadeResult ? (
        <CascadePrintReport cascade={cascadeResult} agencyName={agencyName} />
      ) : printTarget === 'trust' && trustProfile ? (
        <TrustPrintReport profile={trustProfile} />
      ) : (
        <BoardReportPrint result={activeResult} />
      )}
    </>
  );
}
