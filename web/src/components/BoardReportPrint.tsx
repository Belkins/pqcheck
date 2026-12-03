import { FIX_PLAYBOOKS, selectRecommendedPlaybookId } from '../lib/fixPlaybooks';
import { getShareReportUrl } from '../lib/scorecardSvg';
import type { PqcResult } from '../lib/types';

interface BoardReportPrintProps {
  result: PqcResult | null;
}

export function BoardReportPrint({ result }: BoardReportPrintProps) {
  if (!result) return null;

  const recommended =
    FIX_PLAYBOOKS.find((p) => p.id === selectRecommendedPlaybookId(result)) ?? FIX_PLAYBOOKS[0];
  const topFix = result.remediation[0];
  const reportUrl = getShareReportUrl(result.domain);
  const measuredDate = result.scannedAt.replace('T', ' ').slice(0, 19);

  const leafClassification = result.leafNsa256EccFlag
    ? 'Flagged (Dec 2 NSA 256-bit ECC inventory: P-256 / Ed25519)'
    : result.leafRsa2048Legacy
      ? 'Legacy Interim Stopgap (RSA 2048 — below strict CNSA 2.0 RSA-3072)'
      : result.reachable
        ? 'NSA Dec 2 Interim Stopgap Compliant (RSA 3072+ / P-384+ / ML-DSA)'
        : 'Unreachable';

  return (
    <div className="print-board-report bg-white text-[#111317]" aria-hidden="true">
      {/* PAGE 1: Executive Summary & Risk Posture */}
      <div className="space-y-5">
        <div className="flex items-start justify-between border-b-2 border-[#111317] pb-4">
          <div>
            <div className="font-mono-tech text-[11px] font-bold uppercase tracking-widest text-[#059669]">
              PQCheck · Executive Cryptography Briefing (Page 1 of 2)
            </div>
            <h1 className="font-display mt-1 text-3xl font-bold text-[#111317]">
              Post-Quantum Readiness Assessment: {result.domain}
            </h1>
            <p className="mt-1 font-mono-tech text-xs text-[#4B5563]">
              Rubric: Dec 2, 2026 NSA / CISA / ONCD PQC Advisory &amp; IETF RFC 10024 · Measured {measuredDate} UTC
            </p>
          </div>
          <div className="rounded-lg border-2 border-[#111317] px-4 py-2 text-center font-mono-tech">
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#4B5563]">GRADE</div>
            <div className="text-4xl font-bold leading-none text-[#111317]">{result.grade}</div>
            {typeof result.score === 'number' && (
              <div className="mt-0.5 text-[11px] text-[#4B5563]">{result.score}/100</div>
            )}
          </div>
        </div>

        {/* Executive Verdict */}
        <div className="rounded-lg border border-[#D1D5DB] bg-[#F9FAFB] p-4">
          <div className="font-mono-tech text-[11px] font-bold uppercase tracking-wider text-[#374151]">
            Executive Verdict
          </div>
          <p className="mt-1.5 text-sm font-semibold text-[#111317]">{result.gradeReason}</p>
          <p className="mt-1.5 text-xs leading-relaxed text-[#374151]">
            On December 2–3, 2026, the NSA, CISA, ONCD, and eight major cloud and AI providers issued a joint
            call to accelerate post-quantum cryptography transitions ahead of the January 1, 2027 CNSA 2.0
            acquisition cliff. Priority action separates immediate Harvest-Now-Decrypt-Later (HNDL) transport
            protection (<code className="font-mono-tech">X25519MLKEM768</code>) from multi-quarter PKI certificate
            rollovers.
          </p>
        </div>

        {/* Measured Telemetry Table */}
        <div>
          <h2 className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#374151]">
            Measured Live Handshake Evidence
          </h2>
          <table className="mt-2 w-full border-collapse border border-[#D1D5DB] text-left text-xs">
            <tbody>
              <tr className="border-b border-[#D1D5DB]">
                <th className="w-52 bg-[#F3F4F6] px-3 py-2 font-mono-tech font-semibold">TLS Protocol &amp; KEX</th>
                <td className="px-3 py-2 font-mono-tech">
                  {result.tlsVersion} · <strong>{result.keyExchangeGroup}</strong>{' '}
                  ({result.hybridPqKex ? 'RFC 10024 Hybrid PQ Live' : 'Classical-Only — HNDL Exposed'})
                </td>
              </tr>
              {result.middleboxPqDrop && (
                <tr className="border-b border-[#D1D5DB] bg-[#FFFBEB]">
                  <th className="bg-[#FEF3C7] px-3 py-2 font-mono-tech font-semibold text-[#92400E]">
                    Middlebox PQ Drop
                  </th>
                  <td className="px-3 py-2 text-[#92400E]">
                    Detected: PQ ClientHello failed/timed out and fell back to classical TLS. Audit edge firewall/MTU
                    rules blocking larger ML-KEM ClientHello frames.
                  </td>
                </tr>
              )}
              <tr className="border-b border-[#D1D5DB]">
                <th className="bg-[#F3F4F6] px-3 py-2 font-mono-tech font-semibold">Leaf Certificate Key</th>
                <td className="px-3 py-2 font-mono-tech">
                  <strong>{result.leafKeyAlgorithm}</strong> — {leafClassification}
                </td>
              </tr>
              <tr className="border-b border-[#D1D5DB]">
                <th className="bg-[#F3F4F6] px-3 py-2 font-mono-tech font-semibold">Certificate Chain</th>
                <td className="px-3 py-2 font-mono-tech">
                  {result.chainAlgorithms.length > 0 ? result.chainAlgorithms.join(' -> ') : result.leafIssuer}
                </td>
              </tr>
              <tr className="border-b border-[#D1D5DB]">
                <th className="bg-[#F3F4F6] px-3 py-2 font-mono-tech font-semibold">Detected Edge / Server</th>
                <td className="px-3 py-2 font-mono-tech">
                  {result.detectedEdge} {result.serverHeader ? `(${result.serverHeader})` : ''} · HSTS:{' '}
                  {result.hstsPresent ? 'Present' : 'Absent'}
                </td>
              </tr>
              <tr>
                <th className="bg-[#F3F4F6] px-3 py-2 font-mono-tech font-semibold">SSH (:22) Surface</th>
                <td className="px-3 py-2 font-mono-tech">
                  {result.ssh?.probed
                    ? result.ssh.reachable
                      ? result.ssh.hybridPqKex
                        ? `Hybrid PQ live (${result.ssh.hybridPqKexName || result.ssh.pqKexMatched[0]})`
                        : 'Classical-only SSH KEX'
                      : 'Port 22 closed / unreachable'
                    : 'Not probed (TLS :443 scan)'}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        {/* Calm Anti-Panic Context for Board Members */}
        <div className="rounded-lg border border-[#A7F3D0] bg-[#ECFDF5] p-4">
          <div className="font-mono-tech text-[11px] font-bold uppercase tracking-wider text-[#065F46]">
            Board Context: What Is NOT Broken Today
          </div>
          <ul className="mt-2 list-disc space-y-1 pl-4 text-xs leading-relaxed text-[#064E3B]">
            <li>
              <strong>AES-256 symmetric encryption</strong> and <strong>full 64-step SHA-256</strong> remain secure;
              reduced-round 38-step academic preprints do not break production hashing.
            </li>
            <li>
              <strong>Anthropic&apos;s Nov 30 theoretical lattice papers</strong> require &gt;2<sup>1000</sup> quantum
              operations on NIST parameters and have zero practical impact on deployed cryptography today.
            </li>
            <li>
              <strong>WebPKI leaf certificates with P-256 + live X25519MLKEM768 (Grade A-)</strong> already close HNDL
              transport risk while public CAs roll out ML-DSA and Merkle Tree Certificates.
            </li>
          </ul>
        </div>
      </div>

      {/* PAGE 2: Prioritized 10-Min / 7-Day / 90-Day Action Plan */}
      <div className="print-page-break space-y-5">
        <div className="flex items-center justify-between border-b-2 border-[#111317] pb-3">
          <div>
            <div className="font-mono-tech text-[11px] font-bold uppercase tracking-widest text-[#0284C7]">
              PQCheck · Prioritized Engineering Ticket Pack (Page 2 of 2)
            </div>
            <h2 className="font-display mt-0.5 text-2xl font-bold text-[#111317]">
              30 / 60 / 90-Day Remediation Plan for {result.domain}
            </h2>
          </div>
          <div className="font-mono-tech text-xs text-[#4B5563]">{reportUrl}</div>
        </div>

        {/* Horizon Table */}
        <table className="w-full border-collapse border border-[#D1D5DB] text-left text-xs">
          <thead>
            <tr className="border-b border-[#D1D5DB] bg-[#F3F4F6] font-mono-tech uppercase">
              <th className="w-28 px-3 py-2">Horizon</th>
              <th className="w-44 px-3 py-2">Workstream</th>
              <th className="px-3 py-2">Concrete Action &amp; Acceptance Criteria</th>
            </tr>
          </thead>
          <tbody>
            <tr className="border-b border-[#D1D5DB]">
              <td className="px-3 py-2.5 font-mono-tech font-bold">Today (10m)</td>
              <td className="px-3 py-2.5 font-semibold">Close HNDL Transport Gap</td>
              <td className="px-3 py-2.5">
                {result.hybridPqKex
                  ? `Confirm X25519MLKEM768 stays pinned across all IaC listeners on ${result.detectedEdge} and enable daily drift alerts.`
                  : `Enable RFC 10024 X25519MLKEM768 on ${result.detectedEdge} (watch AWS ALB IaC default ELBSecurityPolicy-2016-08) and verify via OpenSSL 3.5+.`}
              </td>
            </tr>
            <tr className="border-b border-[#D1D5DB]">
              <td className="px-3 py-2.5 font-mono-tech font-bold">This Week</td>
              <td className="px-3 py-2.5 font-semibold">Zero-Egress Repo CBOM</td>
              <td className="px-3 py-2.5">
                Run open-source <code className="font-mono-tech">ZeroCBOM</code> locally (<code className="font-mono-tech">--numbers-only</code>)
                across Terraform, NGINX, Go, Node, Python, OpenSSH 10.6, and WireGuard (<code className="font-mono-tech">wg genpsk</code>)
                to export a CycloneDX 1.7 CBOM hunting 256-bit ECC dependencies.
              </td>
            </tr>
            <tr>
              <td className="px-3 py-2.5 font-mono-tech font-bold">Q1 2027</td>
              <td className="px-3 py-2.5 font-semibold">Crypto-Agility &amp; Vendor Pack</td>
              <td className="px-3 py-2.5">
                Rotate internal roots/leafs to NSA interim stopgaps (<code className="font-mono-tech">RSA-3072</code> /{' '}
                <code className="font-mono-tech">P-384</code>) where required, prepare ACME for WebPKI ML-DSA / MTC,
                and publish a live PQC Trust summary for Q1 2027 CNSA 2.0 vendor questionnaires.
              </td>
            </tr>
          </tbody>
        </table>

        {/* Primary Edge Snippet */}
        <div className="rounded-lg border border-[#D1D5DB] p-4">
          <div className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#111317]">
            Primary Edge Remediation ({topFix?.title || recommended.title})
          </div>
          <p className="mt-1 text-xs text-[#374151]">{topFix?.summary || recommended.summary}</p>
          <pre className="mt-2.5 overflow-x-auto rounded bg-[#F3F4F6] p-3 font-mono-tech text-[10.5px] leading-relaxed text-[#111317]">
            <code>{(topFix?.code || recommended.commandOrConfig).replaceAll('yourdomain.com', result.domain)}</code>
          </pre>
        </div>

        {/* Assessment Notes */}
        {result.nsaDec2Notes.length > 0 && (
          <div className="rounded-lg border border-[#D1D5DB] p-4">
            <div className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#374151]">
              Detailed Probe Findings
            </div>
            <ul className="mt-2 list-disc space-y-1 pl-4 text-xs text-[#374151]">
              {result.nsaDec2Notes.map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ul>
          </div>
        )}

        <div className="border-t border-[#D1D5DB] pt-3 font-mono-tech text-[10px] text-[#6B7280]">
          Point-in-time TLS/SSH handshake telemetry generated via PQCheck ({reportUrl}) — not a formal compliance
          certification. Pair with open-source ZeroCBOM (local zero-egress CLI) for internal source &amp; IaC CBOMs.
        </div>
      </div>
    </div>
  );
}
