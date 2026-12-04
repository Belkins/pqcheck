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

  const [dark, setDark] = useState(false);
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

        <main className="mx-auto max-w-5xl space-y-20 px-4 py-12 sm:px-6 sm:py-16">
          {activeTab === 'grader' && (
            <>
              {/* Apple-Style Centered Spotlight Hero + Live Grader */}
              <section id="grader" className="scroll-mt-24 space-y-10">
                <div className="mx-auto max-w-2xl text-center">
                  <p className="text-xs font-medium tracking-wide text-[var(--fg-muted)]">
                    Live Post-Quantum Security Check
                  </p>

                  <h1 className="font-display mt-3 text-4xl font-semibold tracking-[-0.035em] text-[var(--fg)] sm:text-6xl sm:leading-[1.06]">
                    Is your domain quantum-ready?
                  </h1>

                  <p className="mx-auto mt-4 max-w-xl text-base leading-relaxed text-[var(--fg-secondary)] sm:text-lg">
                    Enter any domain for a live encryption grade, plain-English verdict, and copy-paste fix in two seconds.
                  </p>
                </div>

                {mode === 'compare' ? (
                  <div ref={scorecardRef} className="scroll-mt-24 space-y-4">
                    <div className="flex justify-center">
                      <button
                        type="button"
                        onClick={() => {
                          setMode('single');
                          setPrintTarget('single');
                        }}
                        className="inline-flex items-center gap-1.5 rounded-full bg-[var(--surface-elevated)] px-4 py-1.5 text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:text-[var(--fg)]"
                      >
                        ← Back to single domain check
                      </button>
                    </div>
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
                    {/* Clean Spotlight Search Bar */}
                    <div className="mx-auto max-w-2xl">
                      <form
                        onSubmit={handleFormSubmit}
                        className="apple-card flex flex-col gap-2 rounded-2xl p-2 transition-all focus-within:border-[var(--accent)] focus-within:ring-4 focus-within:ring-[var(--accent-soft)] sm:flex-row sm:items-center"
                      >
                        <div className="relative flex-1">
                          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--fg-muted)]" />
                          <input
                            type="text"
                            value={domainInput}
                            onChange={(e) => setDomainInput(e.target.value)}
                            placeholder="stripe.com, github.com, yourdomain.com"
                            aria-label="Domain to scan"
                            className="w-full bg-transparent py-3 pl-10 pr-3 font-mono-tech text-sm text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:outline-none"
                          />
                        </div>

                        <button
                          type="submit"
                          disabled={scanning}
                          className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-[var(--fg)] px-6 py-3 text-sm font-medium text-[var(--bg)] transition-all hover:opacity-90 active:scale-[0.98] disabled:opacity-50"
                        >
                          {scanning ? (
                            <>
                              <Loader2 className="h-4 w-4 animate-spin" />
                              Checking…
                            </>
                          ) : (
                            'Check'
                          )}
                        </button>
                      </form>

                      {/* Quiet Quick-Try & Inline Controls */}
                      <div className="mt-4 flex flex-col items-center gap-2.5 text-xs text-[var(--fg-muted)]">
                        <div className="flex flex-wrap items-center justify-center gap-x-3 gap-y-1.5">
                          <span>Try:</span>
                          {QUICK_TRY_DOMAINS.slice(0, 4).map((item) => (
                            <button
                              key={item.domain}
                              type="button"
                              onClick={() => void executeScan(item.domain, Boolean(item.ssh))}
                              className="font-mono-tech text-[var(--fg-secondary)] underline decoration-[var(--border-strong)] underline-offset-4 transition-colors hover:text-[var(--fg)]"
                            >
                              {item.domain}
                            </button>
                          ))}
                        </div>

                        <div className="flex flex-wrap items-center justify-center gap-x-5 gap-y-1">
                          <label className="inline-flex cursor-pointer items-center gap-1.5 text-[var(--fg-secondary)] select-none hover:text-[var(--fg)]">
                            <input
                              type="checkbox"
                              checked={probeSsh}
                              onChange={(e) => setProbeSsh(e.target.checked)}
                              className="h-3.5 w-3.5 rounded accent-[var(--accent)]"
                            />
                            <Terminal className="h-3 w-3" />
                            <span>Include SSH (:22)</span>
                          </label>

                          <button
                            type="button"
                            onClick={() => setMode('compare')}
                            className="inline-flex items-center gap-1 font-medium text-[var(--accent)] transition-opacity hover:opacity-75"
                          >
                            <ArrowLeftRight className="h-3 w-3" />
                            Compare two domains
                          </button>
                        </div>
                      </div>

                      {notice && (
                        <div
                          className={`mt-4 flex items-start gap-2.5 rounded-xl border px-4 py-3 text-xs ${
                            notice.kind === 'error'
                              ? 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]'
                              : 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]'
                          }`}
                        >
                          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                          <span>{notice.text}</span>
                        </div>
                      )}
                    </div>

                    {/* Active Scorecard Result */}
                    <div ref={scorecardRef} className="mx-auto max-w-4xl scroll-mt-24">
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

              {/* Quiet Daily Pulse Strip + Top 284 Index */}
              <div className="space-y-8">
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

              {/* Plain-English Reality Check */}
              <AntiPanicSection />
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

        {/* Minimal Apple Footer */}
        <footer className="mt-24 border-t border-[var(--border)] bg-[var(--surface-elevated)]/60">
          <div className="mx-auto flex max-w-5xl flex-col justify-between gap-3 px-4 py-8 text-xs text-[var(--fg-muted)] sm:flex-row sm:items-center sm:px-6">
            <p>
              <strong className="font-medium text-[var(--fg-secondary)]">PQCheck</strong> · Live RFC 10024 TLS, SSH &amp; TrustPQC inspection. Point-in-time telemetry, not formal certification.
            </p>
            <p>Public endpoints only · SSRF-protected</p>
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
