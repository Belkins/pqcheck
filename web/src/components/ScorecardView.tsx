import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Award,
  Check,
  CheckCircle2,
  ClipboardList,
  Copy,
  Download,
  FileText,
  Image as ImageIcon,
  KeyRound,
  Link2,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { LeadPlan } from '../lib/api';
import {
  buildBadgeMarkdown,
  buildScorecardSvg,
  buildSlackJiraBrief,
  buildXPostText,
  downloadPngFile,
  downloadSvgFile,
  getBadgeSvgUrl,
  getShareReportUrl,
} from '../lib/scorecardSvg';
import type { Grade, PqcResult } from '../lib/types';
import { FixPanel } from './FixPanel';

interface ScorecardViewProps {
  result: PqcResult;
  onRescanWithSsh?: (domain: string) => void;
  onRequestOffer?: (plan: LeadPlan, domain: string) => void;
  onCompareDomain?: (domain: string) => void;
}

export function gradeBadgeClasses(grade: Grade): string {
  switch (grade) {
    case 'A':
    case 'A-':
      return 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]';
    case 'B':
      return 'border-[var(--accent)]/40 bg-[var(--accent-soft)] text-[var(--accent)]';
    case 'C':
      return 'border-[var(--amber-border)] bg-[var(--amber-soft)] text-[var(--amber)]';
    case 'D':
    case 'F':
    default:
      return 'border-[var(--red-border)] bg-[var(--red-soft)] text-[var(--red)]';
  }
}

export function ScorecardView({
  result,
  onRescanWithSsh,
  onRequestOffer,
  onCompareDomain,
}: ScorecardViewProps) {
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showSvgPreview, setShowSvgPreview] = useState(false);
  const [showBadgeBox, setShowBadgeBox] = useState(false);
  const [badgeImgFailed, setBadgeImgFailed] = useState(false);
  const [printPromptVisible, setPrintPromptVisible] = useState(false);
  const [pngBusy, setPngBusy] = useState(false);

  const svgDataUri = useMemo(() => {
    if (!showSvgPreview) return '';
    return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(buildScorecardSvg(result))}`;
  }, [result, showSvgPreview]);

  const badgeMarkdown = useMemo(() => buildBadgeMarkdown(result.domain), [result.domain]);
  const badgeSvgUrl = useMemo(() => getBadgeSvgUrl(result.domain), [result.domain]);

  async function copyValue(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // ignore clipboard errors in restricted contexts
    }
  }

  async function handleDownloadPng() {
    setPngBusy(true);
    try {
      await downloadPngFile(result);
    } finally {
      setPngBusy(false);
    }
  }

  function handleExportBoardPdf() {
    setPrintPromptVisible(true);
    window.print();
  }

  const hasHttpsSshSplit =
    Boolean(result.ssh?.probed && result.ssh.reachable) &&
    result.hybridPqKex !== Boolean(result.ssh?.hybridPqKex);

  return (
    <div className="space-y-5">
      {/* Main Grade Header Card */}
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-5 lg:flex-row lg:items-start">
          <div className="flex items-start gap-4">
            <div
              className={`flex h-20 w-20 shrink-0 flex-col items-center justify-center rounded-xl border-2 font-mono-tech ${gradeBadgeClasses(result.grade)}`}
            >
              <span className="text-[10px] font-semibold uppercase tracking-widest opacity-80">
                GRADE
              </span>
              <span className="text-4xl font-bold leading-none">{result.grade}</span>
              {typeof result.score === 'number' && (
                <span className="mt-0.5 text-[10px] opacity-80">{result.score}/100</span>
              )}
            </div>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="break-all font-mono-tech text-2xl font-bold text-[var(--fg)] sm:text-3xl">
                  {result.domain}
                </h2>
                <span
                  className={`rounded-full border px-2.5 py-0.5 font-mono-tech text-[11px] font-semibold ${
                    result.source === 'live'
                      ? 'border-[var(--emerald-border)] bg-[var(--emerald-soft)] text-[var(--emerald)]'
                      : 'border-[var(--border)] bg-[var(--surface-elevated)] text-[var(--fg-secondary)]'
                  }`}
                >
                  {result.source === 'live' ? 'LIVE DIAL' : 'DEC 3 SNAPSHOT'}
                </span>
                {result.middleboxPqDrop && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2.5 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--amber)]">
                    <AlertTriangle className="h-3 w-3" />
                    Middlebox PQ Drop
                  </span>
                )}
                {result.category && result.category !== 'General' && (
                  <span className="rounded-full border border-[var(--border)] px-2.5 py-0.5 font-mono-tech text-[11px] text-[var(--fg-muted)]">
                    {result.category}
                  </span>
                )}
              </div>

              <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[var(--fg-secondary)]">
                {result.gradeReason}
              </p>

              <div className="mt-2.5 flex flex-wrap items-center gap-x-4 gap-y-1 font-mono-tech text-xs text-[var(--fg-muted)]">
                <span>Measured: {result.scannedAt.replace('T', ' ').slice(0, 19)} UTC</span>
                {typeof result.latencyMs === 'number' && <span>Handshake: {result.latencyMs}ms</span>}
                {result.cipherSuite && <span>Cipher: {result.cipherSuite}</span>}
                {typeof result.hstsPresent === 'boolean' && (
                  <span>HSTS: {result.hstsPresent ? 'Present' : 'Absent'}</span>
                )}
              </div>
            </div>
          </div>

          {/* Dark-Social & Export Action Strip */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void copyValue('slack', buildSlackJiraBrief(result))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-2 font-mono-tech text-xs font-semibold text-[var(--emerald)] transition-colors hover:bg-[var(--emerald)] hover:text-[#090B0C]"
            >
              {copiedKey === 'slack' ? (
                <>
                  <Check className="h-3.5 w-3.5" />
                  Copied Brief
                </>
              ) : (
                <>
                  <ClipboardList className="h-3.5 w-3.5" />
                  Copy for Slack / Jira
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportBoardPdf}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
            >
              <FileText className="h-3.5 w-3.5" />
              Board Report (PDF)
            </button>

            <button
              type="button"
              onClick={() => downloadSvgFile(result)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
            >
              <Download className="h-3.5 w-3.5" />
              SVG
            </button>

            <button
              type="button"
              disabled={pngBusy}
              onClick={handleDownloadPng}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)] disabled:opacity-60"
            >
              <ImageIcon className="h-3.5 w-3.5" />
              {pngBusy ? 'Rendering…' : 'PNG'}
            </button>

            <button
              type="button"
              onClick={() => void copyValue('xpost', buildXPostText(result))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              {copiedKey === 'xpost' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                  Copied X Post
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  X Post
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => void copyValue('link', getShareReportUrl(result.domain))}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
              title="Copies /r/<domain> share link with live 1200x630 Open Graph scorecard unfurl"
            >
              {copiedKey === 'link' ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                  Copied /r/ Link
                </>
              ) : (
                <>
                  <Link2 className="h-3.5 w-3.5" />
                  Share Link
                </>
              )}
            </button>

            <button
              type="button"
              onClick={() => setShowBadgeBox((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              <Award className="h-3.5 w-3.5" />
              {showBadgeBox ? 'Hide Badge' : 'README Badge'}
            </button>

            <button
              type="button"
              onClick={() => setShowSvgPreview((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              {showSvgPreview ? 'Hide Card' : 'Preview Card'}
            </button>

            {onCompareDomain && (
              <button
                type="button"
                onClick={() => onCompareDomain(result.domain)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--fg)]"
              >
                Compare VS…
              </button>
            )}
          </div>
        </div>

        {/* Optional Post-PDF Export Lead Prompt */}
        {printPromptVisible && onRequestOffer && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--accent)]/40 bg-[var(--accent-soft)] px-4 py-2.5 text-xs">
            <span className="text-[var(--fg)]">
              Sharing this 2-page board brief internally? Get notified if{' '}
              <code className="font-mono-tech font-semibold">{result.domain}</code> drifts or book a 72-hr Sprint
              before Jan 1.
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => onRequestOffer('drift-pro', result.domain)}
                className="rounded border border-[var(--accent)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-semibold text-[var(--fg)]"
              >
                Email Me Updates / Monitor
              </button>
              <button
                type="button"
                onClick={() => onRequestOffer('sprint-4500', result.domain)}
                className="rounded bg-[var(--emerald)] px-2.5 py-1 font-mono-tech text-[11px] font-bold text-[#090B0C]"
              >
                Book 72-Hr Sprint
              </button>
              <button
                type="button"
                onClick={() => setPrintPromptVisible(false)}
                className="font-mono-tech text-[11px] text-[var(--fg-muted)] hover:text-[var(--fg)]"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Embeddable README Badge Copy Box */}
        {showBadgeBox && (
          <div className="mt-4 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/50 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-3">
                <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                  Live README / Trust-Page Badge
                </span>
                {!badgeImgFailed ? (
                  <img
                    src={badgeSvgUrl}
                    alt={`PQCheck badge for ${result.domain}`}
                    className="h-5"
                    onError={() => setBadgeImgFailed(true)}
                  />
                ) : (
                  <span className="inline-flex overflow-hidden rounded font-mono-tech text-[11px] font-semibold">
                    <span className="bg-[#1F2329] px-2 py-0.5 text-[#E5E7EB]">PQCheck</span>
                    <span
                      className={`px-2 py-0.5 text-[#090B0C] ${
                        result.hybridPqKex ? 'bg-[#10B981]' : 'bg-[#F87171]'
                      }`}
                    >
                      {result.grade} · {result.hybridPqKex ? 'X25519MLKEM768' : 'Classical'}
                    </span>
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => void copyValue('badge', badgeMarkdown)}
                className="inline-flex items-center gap-1.5 rounded border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg)] hover:border-[var(--accent)]"
              >
                {copiedKey === 'badge' ? (
                  <>
                    <Check className="h-3 w-3 text-[var(--emerald)]" />
                    Copied Markdown
                  </>
                ) : (
                  <>
                    <Copy className="h-3 w-3" />
                    Copy Markdown
                  </>
                )}
              </button>
            </div>
            <pre className="mt-2.5 overflow-x-auto rounded bg-[var(--surface-code)] p-2.5 font-mono-tech text-xs text-[#E8E6E0]">
              <code>{badgeMarkdown}</code>
            </pre>
          </div>
        )}

        {/* Optional Shareable SVG Preview */}
        {showSvgPreview && svgDataUri && (
          <div className="mt-5 overflow-hidden rounded-lg border border-[var(--border)] bg-[#0E0F11] p-3">
            <img
              src={svgDataUri}
              alt={`Shareable PQCheck scorecard for ${result.domain}`}
              className="mx-auto w-full max-w-3xl rounded"
            />
          </div>
        )}

        {/* Middlebox PQ Drop Warning */}
        {result.middleboxPqDrop && (
          <div className="mt-4 flex items-start gap-3 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] p-3.5 text-sm">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--amber)]" />
            <div>
              <span className="font-semibold text-[var(--fg)]">Middlebox PQ Drop Detected:</span>{' '}
              <span className="text-[var(--fg-secondary)]">
                The initial TLS 1.3 handshake offering <code className="font-mono-tech text-xs">X25519MLKEM768</code>{' '}
                failed or timed out, while classical fallback succeeded. This typically indicates a legacy firewall,
                load balancer, or MTU/fragmentation rule choking on the larger hybrid ML-KEM ClientHello (~1.2 KB).
              </span>
            </div>
          </div>
        )}

        {/* HTTPS vs SSH Split Callout */}
        {hasHttpsSshSplit && (
          <div className="mt-4 flex items-start gap-3 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] p-3.5 text-sm">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--amber)]" />
            <div>
              <span className="font-semibold text-[var(--fg)]">Protocol Split Detected (HTTPS vs. SSH):</span>{' '}
              <span className="text-[var(--fg-secondary)]">
                {result.hybridPqKex
                  ? `HTTPS (:443) negotiates ${result.keyExchangeGroup}, while SSH (:22) still exposes classical-only key exchange.`
                  : `SSH (:22) supports hybrid post-quantum KEX (${result.ssh?.pqKexMatched[0] ?? 'PQ hybrid'}), while HTTPS (:443) is still classical-only (${result.keyExchangeGroup}) and exposed to Harvest Now, Decrypt Later.`}
              </span>
            </div>
          </div>
        )}

        {/* 4 Telemetry Cards */}
        <div className="mt-5 grid grid-cols-1 gap-3.5 md:grid-cols-2 xl:grid-cols-4">
          {/* 1. TLS Key Exchange */}
          <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/45 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                TLS Key Exchange
              </span>
              {result.hybridPqKex ? (
                <ShieldCheck className="h-4 w-4 text-[var(--emerald)]" />
              ) : (
                <ShieldAlert className="h-4 w-4 text-[var(--red)]" />
              )}
            </div>
            <div className="mt-2 font-mono-tech text-lg font-bold text-[var(--fg)]">
              {result.keyExchangeGroup || 'Unknown'}
            </div>
            <div className="mt-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
              {result.tlsVersion || 'Unknown'}
              {result.hybridPqStandard && result.hybridPqStandard !== 'None'
                ? ` · ${result.hybridPqStandard}`
                : ''}
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {result.hybridPqKex ? (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--emerald)]">
                  <CheckCircle2 className="h-3 w-3" />
                  RFC 10024 Hybrid PQ Live
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--red-border)] bg-[var(--red-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--red)]">
                  <AlertTriangle className="h-3 w-3" />
                  Classical Only · HNDL Exposed
                </span>
              )}
            </div>
          </div>

          {/* 2. Leaf Cert (Dec 2 NSA Inversion + RSA 2048 Legacy Interim + Chain) */}
          <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/45 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                Leaf Certificate Key
              </span>
              <KeyRound
                className={`h-4 w-4 ${
                  result.leafNsa256EccFlag || result.leafRsa2048Legacy
                    ? 'text-[var(--amber)]'
                    : 'text-[var(--emerald)]'
                }`}
              />
            </div>
            <div className="mt-2 font-mono-tech text-lg font-bold text-[var(--fg)]">
              {result.leafKeyAlgorithm}
              {result.leafKeyBits && !result.leafKeyAlgorithm.includes(String(result.leafKeyBits))
                ? ` (${result.leafKeyBits}-bit)`
                : ''}
            </div>
            <div className="mt-1 truncate font-mono-tech text-xs text-[var(--fg-secondary)]" title={result.leafIssuer}>
              Issuer: {result.leafIssuer || 'Unknown'}
            </div>
            {result.chainAlgorithms.length > 1 && (
              <div
                className="mt-1 truncate font-mono-tech text-[11px] text-[var(--fg-muted)]"
                title={`Certificate chain: ${result.chainAlgorithms.join(' -> ')}`}
              >
                Chain: {result.chainAlgorithms.join(' → ')}
                {result.intermediateNsa256EccFlag ? ' (256-bit CA)' : ''}
              </div>
            )}
            <div className="mt-3">
              {result.leafNsa256EccFlag ? (
                <span
                  className="inline-flex items-center gap-1 rounded border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--amber)]"
                  title="Pre-Dec 2 scanners called P-256/Ed25519 modern; the Dec 2, 2026 NSA advisory explicitly flags 256-bit ECC for inventory ahead of WebPKI ML-DSA / Merkle Tree Certificates."
                >
                  <AlertTriangle className="h-3 w-3" />
                  Dec 2 NSA 256-bit ECC Flag
                </span>
              ) : result.leafRsa2048Legacy ? (
                <span
                  className="inline-flex items-center gap-1 rounded border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--amber)]"
                  title="RSA 2048 is accepted as a legacy stopgap in NSA guidance, but below strict CNSA 2.0 RSA-3072 / P-384 targets (capped at Grade A-)."
                >
                  <AlertTriangle className="h-3 w-3" />
                  RSA 2048 · Legacy Interim (A-)
                </span>
              ) : result.reachable ? (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--emerald)]">
                  <CheckCircle2 className="h-3 w-3" />
                  NSA Interim Stopgap OK
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 rounded border border-[var(--red-border)] bg-[var(--red-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--red)]">
                  Unreachable
                </span>
              )}
            </div>
          </div>

          {/* 3. Detected Edge */}
          <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/45 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                Edge / Termination
              </span>
              <Server className="h-4 w-4 text-[var(--fg-muted)]" />
            </div>
            <div className="mt-2 text-lg font-bold text-[var(--fg)]">{result.detectedEdge}</div>
            <div
              className="mt-1 truncate font-mono-tech text-xs text-[var(--fg-secondary)]"
              title={result.serverHeader || 'No Server header'}
            >
              Server: {result.serverHeader || 'Not advertised'}
            </div>
            {result.leafNotAfter && (
              <div className="mt-3 font-mono-tech text-[11px] text-[var(--fg-muted)]">
                Cert exp: {result.leafNotAfter.slice(0, 10)}
              </div>
            )}
          </div>

          {/* 4. SSH (:22) Probe */}
          <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/45 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                SSH (:22) KEX &amp; Host Key
              </span>
              <Terminal className="h-4 w-4 text-[var(--fg-muted)]" />
            </div>

            {result.ssh?.probed ? (
              result.ssh.reachable ? (
                <>
                  <div
                    className="mt-2 truncate font-mono-tech text-sm font-bold text-[var(--fg)]"
                    title={result.ssh.pqKexMatched.join(', ')}
                  >
                    {result.ssh.hybridPqKex
                      ? result.ssh.hybridPqKexName || result.ssh.pqKexMatched[0] || 'PQ Hybrid KEX'
                      : 'Classical KEX only'}
                  </div>
                  <div className="mt-1 truncate font-mono-tech text-xs text-[var(--fg-secondary)]">
                    Host:{' '}
                    {result.ssh.hybridPqHostKeyName ||
                      result.ssh.hostKeyAlgorithms.slice(0, 2).join(', ') ||
                      'Classical'}
                  </div>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {result.ssh.hybridPqKex ? (
                      <span className="inline-flex items-center gap-1 rounded border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--emerald)]">
                        SSH PQ KEX Live
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 rounded border border-[var(--red-border)] bg-[var(--red-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--red)]">
                        No SSH PQ KEX
                      </span>
                    )}
                    {result.ssh.bareEd25519Only && (
                      <span className="inline-flex items-center rounded border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--amber)]">
                        Bare Ed25519 Host
                      </span>
                    )}
                  </div>
                </>
              ) : (
                <>
                  <div className="mt-2 font-mono-tech text-sm font-semibold text-[var(--fg-secondary)]">
                    Port 22 closed / filtered
                  </div>
                  <p className="mt-1 text-xs text-[var(--fg-muted)]">
                    {result.ssh.error || 'No SSH banner reachable on TCP :22.'}
                  </p>
                </>
              )
            ) : (
              <>
                <div className="mt-2 font-mono-tech text-sm font-medium text-[var(--fg-secondary)]">
                  Not probed
                </div>
                <p className="mt-1 text-xs text-[var(--fg-muted)]">
                  Enable Probe SSH (:22) for git hosts or bastions.
                </p>
                {onRescanWithSsh && (
                  <button
                    type="button"
                    onClick={() => onRescanWithSsh(result.domain)}
                    className="mt-2.5 rounded border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg)] hover:border-[var(--accent)]"
                  >
                    Re-probe with :22 SSH
                  </button>
                )}
              </>
            )}
          </div>
        </div>

        {/* NSA Dec 2 Detailed Notes */}
        {result.nsaDec2Notes.length > 0 && (
          <div className="mt-4 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/30 p-3.5">
            <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
              Dec 2, 2026 NSA Advisory Assessment
            </div>
            <ul className="mt-2 space-y-1.5 text-xs leading-relaxed text-[var(--fg-secondary)]">
              {result.nsaDec2Notes.map((note, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--fg-muted)]" />
                  <span>{note}</span>
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Optional MX line */}
        {result.mx?.probed && (result.mx.mxHost || result.mx.note) && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/30 px-4 py-2.5 font-mono-tech text-xs text-[var(--fg-secondary)]">
            <span>
              MX: <strong className="text-[var(--fg)]">{result.mx.mxHost || 'None'}</strong>
              {result.mx.mailProvider ? ` (${result.mx.mailProvider})` : ''}
            </span>
            <span>
              {result.mx.startTlsSupported
                ? `STARTTLS ${result.mx.keyExchangeGroup || 'Negotiated'}${result.mx.hybridPqKex ? ' (Hybrid PQ)' : ' (Classical)'}`
                : result.mx.note || result.mx.error || 'DNS MX recorded'}
            </span>
          </div>
        )}
      </div>

      {/* Contextual Operator Action Bar */}
      {onRequestOffer && (
        <div className="flex flex-col justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-5 py-4 sm:flex-row sm:items-center">
          <div className="text-sm text-[var(--fg-secondary)]">
            <strong className="text-[var(--fg)]">Own {result.domain}?</strong>{' '}
            {result.hybridPqKex
              ? 'Watch for silent AWS ALB / CDN regressions or run a zero-egress local CBOM pass across your repos.'
              : 'Close HNDL exposure fast with daily drift alerts or reserve a 72-hour sprint ($1,500 card deposit).'}
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => onRequestOffer('drift-pro', result.domain)}
              className="rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] px-3 py-1.5 font-mono-tech text-xs font-semibold text-[var(--emerald)] transition-colors hover:bg-[var(--emerald)] hover:text-[#090B0C]"
            >
              Monitor {result.domain} ($39/mo)
            </button>
            <button
              type="button"
              onClick={() => onRequestOffer('sprint-4500', result.domain)}
              className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-1.5 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
            >
              72-Hr Sprint ($4,500)
            </button>
          </div>
        </div>
      )}

      {/* Tailored 10-Min Fix Panel */}
      <FixPanel result={result} />
    </div>
  );
}
