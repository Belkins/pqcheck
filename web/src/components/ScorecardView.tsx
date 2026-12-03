import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Image as ImageIcon,
  KeyRound,
  Link2,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  buildScorecardSvg,
  buildXPostText,
  downloadPngFile,
  downloadSvgFile,
} from '../lib/scorecardSvg';
import type { LeadPlan } from '../lib/api';
import type { Grade, PqcResult } from '../lib/types';
import { FixPanel } from './FixPanel';

interface ScorecardViewProps {
  result: PqcResult;
  onRescanWithSsh?: (domain: string) => void;
  onRequestOffer?: (plan: LeadPlan, domain: string) => void;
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

export function ScorecardView({ result, onRescanWithSsh, onRequestOffer }: ScorecardViewProps) {
  const [copiedX, setCopiedX] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [showSvgPreview, setShowSvgPreview] = useState(false);
  const [pngBusy, setPngBusy] = useState(false);

  const svgDataUri = useMemo(() => {
    if (!showSvgPreview) return '';
    return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(buildScorecardSvg(result))}`;
  }, [result, showSvgPreview]);

  async function handleCopyX() {
    try {
      await navigator.clipboard.writeText(buildXPostText(result));
      setCopiedX(true);
      window.setTimeout(() => setCopiedX(false), 1800);
    } catch {
      // ignore
    }
  }

  async function handleCopyLink() {
    try {
      const url = new URL(window.location.href);
      url.searchParams.set('domain', result.domain);
      await navigator.clipboard.writeText(url.toString());
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      // ignore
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

          {/* Export / Share Buttons */}
          <div className="flex flex-wrap items-center gap-2">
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
              {pngBusy ? 'Rendering…' : 'PNG 1200×630'}
            </button>
            <button
              type="button"
              onClick={handleCopyX}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg)] transition-colors hover:border-[var(--accent)]"
            >
              {copiedX ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                  Copied Post
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  Copy X Post
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleCopyLink}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              {copiedLink ? (
                <>
                  <Check className="h-3.5 w-3.5 text-[var(--emerald)]" />
                  Copied Link
                </>
              ) : (
                <>
                  <Link2 className="h-3.5 w-3.5" />
                  Link
                </>
              )}
            </button>
            <button
              type="button"
              onClick={() => setShowSvgPreview((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-transparent px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--border-strong)] hover:text-[var(--fg)]"
            >
              {showSvgPreview ? 'Hide Card' : 'Preview Card'}
            </button>
          </div>
        </div>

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

        {/* HTTPS vs SSH Split Callout */}
        {hasHttpsSshSplit && (
          <div className="mt-5 flex items-start gap-3 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] p-3.5 text-sm">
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
            <div className="mt-3">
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

          {/* 2. Leaf Cert (Dec 2 NSA Inversion) */}
          <div className="min-w-0 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/45 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                Leaf Certificate Key
              </span>
              <KeyRound
                className={`h-4 w-4 ${
                  result.leafNsa256EccFlag ? 'text-[var(--amber)]' : 'text-[var(--emerald)]'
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
            <div className="mt-3">
              {result.leafNsa256EccFlag ? (
                <span
                  className="inline-flex items-center gap-1 rounded border border-[var(--amber-border)] bg-[var(--amber-soft)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--amber)]"
                  title="Pre-Dec 2 scanners called P-256/Ed25519 modern; the Dec 2, 2026 NSA advisory explicitly flags 256-bit ECC for inventory ahead of WebPKI ML-DSA / Merkle Tree Certificates."
                >
                  <AlertTriangle className="h-3 w-3" />
                  Dec 2 NSA 256-bit ECC Flag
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
              : 'Close HNDL exposure fast with daily drift alerts or a 72-hour readiness sprint.'}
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
