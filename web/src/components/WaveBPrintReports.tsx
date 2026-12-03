import type { CascadeResponse, TrustProfile } from '../lib/types';

interface CascadePrintReportProps {
  cascade: CascadeResponse;
  agencyName?: string;
}

export function CascadePrintReport({ cascade, agencyName }: CascadePrintReportProps) {
  const masthead = agencyName?.trim()
    ? `${agencyName.trim()} · Post-Quantum Sub-Processor Batch Assessment`
    : 'PQCheck · Sub-Processor Cascade & vCISO Batch Assessment';
  const measuredDate = cascade.scannedAt.replace('T', ' ').slice(0, 19);

  return (
    <div className="print-board-report bg-white text-[#111317]" aria-hidden="true">
      <div className="space-y-5">
        <div className="flex items-start justify-between border-b-2 border-[#111317] pb-4">
          <div>
            <div className="font-mono-tech text-[11px] font-bold uppercase tracking-widest text-[#059669]">
              {masthead}
            </div>
            <h1 className="font-display mt-1 text-3xl font-bold text-[#111317]">
              Vendor Post-Quantum Readiness: {cascade.company}
            </h1>
            <p className="mt-1 font-mono-tech text-xs text-[#4B5563]">
              Rubric: Dec 2, 2026 NSA / CISA / ONCD PQC Advisory &amp; IETF RFC 10024 · Measured{' '}
              {measuredDate} UTC
            </p>
          </div>

          <div className="rounded-lg border-2 border-[#111317] px-4 py-2 text-center font-mono-tech">
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#4B5563]">
              WEAKEST LINK
            </div>
            <div className="text-4xl font-bold leading-none text-[#111317]">
              {cascade.weakestGrade}
            </div>
            <div className="mt-0.5 text-[11px] text-[#4B5563]">
              {cascade.hybridPqPercent.toFixed(1)}% PQ
            </div>
          </div>
        </div>

        {/* Executive Summary Strip */}
        <div className="grid grid-cols-4 gap-3 font-mono-tech text-xs">
          <div className="rounded border border-[#D1D5DB] bg-[#F9FAFB] p-3">
            <div className="text-[10px] uppercase text-[#4B5563]">Vendors Scanned</div>
            <div className="mt-1 text-xl font-bold text-[#111317]">
              {cascade.reachableCount}/{cascade.totalVendors}
            </div>
          </div>
          <div className="rounded border border-[#D1D5DB] bg-[#F9FAFB] p-3">
            <div className="text-[10px] uppercase text-[#4B5563]">Hybrid PQ Live</div>
            <div className="mt-1 text-xl font-bold text-[#059669]">
              {cascade.hybridPqCount} ({cascade.hybridPqPercent.toFixed(1)}%)
            </div>
          </div>
          <div className="rounded border border-[#D1D5DB] bg-[#F9FAFB] p-3">
            <div className="text-[10px] uppercase text-[#4B5563]">HNDL Exposed</div>
            <div className="mt-1 text-xl font-bold text-[#DC2626]">
              {cascade.hndlExposedDomains.length}
            </div>
          </div>
          <div className="rounded border border-[#D1D5DB] bg-[#F9FAFB] p-3">
            <div className="text-[10px] uppercase text-[#4B5563]">NSA 256-bit ECC Leaf</div>
            <div className="mt-1 text-xl font-bold text-[#B45309]">
              {cascade.nsa256EccLeafCount}
            </div>
          </div>
        </div>

        {/* Vendor Table */}
        <div>
          <h2 className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#374151]">
            Measured Sub-Processor Telemetry Matrix
          </h2>
          <table className="mt-2 w-full border-collapse border border-[#D1D5DB] text-left text-[11px]">
            <thead>
              <tr className="bg-[#F3F4F6] font-mono-tech">
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">Vendor Domain</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">Grade</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">TLS / KEX</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">Leaf Cert</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">Edge</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-2">Status</th>
              </tr>
            </thead>
            <tbody>
              {cascade.results.map((ep) => (
                <tr key={ep.domain} className="border-b border-[#E5E7EB]">
                  <td className="px-2.5 py-1.5 font-mono-tech font-semibold">{ep.domain}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech font-bold">{ep.grade}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech">
                    {ep.tlsVersion} · {ep.keyExchangeGroup}
                  </td>
                  <td className="px-2.5 py-1.5 font-mono-tech">
                    {ep.leafKeyAlgorithm}
                    {ep.leafNsa256EccFlag ? ' (NSA 256-bit ECC)' : ''}
                  </td>
                  <td className="px-2.5 py-1.5 font-mono-tech">{ep.detectedEdge}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech">
                    {!ep.reachable
                      ? 'Unreachable'
                      : ep.hybridPqKex
                        ? 'Hybrid PQ Live'
                        : 'HNDL Exposed'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Priority Vendor Follow-ups */}
        {cascade.hndlExposedDomains.length > 0 && (
          <div className="rounded-lg border border-[#FCA5A5] bg-[#FEF2F2] p-4">
            <div className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#991B1B]">
              Priority Vendor Remediation Queue ({cascade.hndlExposedDomains.length} HNDL-Exposed)
            </div>
            <p className="mt-1 text-xs leading-relaxed text-[#374151]">
              Request RFC 10024 (<code className="font-mono-tech">X25519MLKEM768</code>) rollout
              timelines from: <strong>{cascade.hndlExposedDomains.join(', ')}</strong>.
            </p>
          </div>
        )}

        <div className="border-t border-[#D1D5DB] pt-3 font-mono-tech text-[10px] text-[#6B7280]">
          {agencyName?.trim()
            ? `Prepared by ${agencyName.trim()} using live RFC 10024 TLS handshake telemetry.`
            : 'Generated by PQCheck live RFC 10024 TLS handshake telemetry.'}{' '}
          Point-in-time external wire observation; not a formal compliance certification.
        </div>
      </div>
    </div>
  );
}

interface TrustPrintReportProps {
  profile: TrustProfile;
}

export function TrustPrintReport({ profile }: TrustPrintReportProps) {
  const origin =
    typeof window !== 'undefined' && window.location.origin
      ? window.location.origin
      : 'https://pqcheck.vercel.app';

  return (
    <div className="print-board-report bg-white text-[#111317]" aria-hidden="true">
      <div className="space-y-5">
        <div className="flex items-start justify-between border-b-2 border-[#111317] pb-4">
          <div>
            <div className="font-mono-tech text-[11px] font-bold uppercase tracking-widest text-[#059669]">
              TrustPQC · Cryptographically Signed Post-Quantum Evidence Pack
            </div>
            <h1 className="font-display mt-1 text-3xl font-bold text-[#111317]">
              {profile.companyName} — Post-Quantum Security Disclosure
            </h1>
            <p className="mt-1 font-mono-tech text-xs text-[#4B5563]">
              Portal: {origin}/trust/{profile.slug} · Generated{' '}
              {profile.updatedAt.replace('T', ' ').slice(0, 19)} UTC
            </p>
          </div>

          <div className="rounded-lg border-2 border-[#111317] px-4 py-2 text-center font-mono-tech">
            <div className="text-[10px] font-bold uppercase tracking-wider text-[#4B5563]">
              OVERALL
            </div>
            <div className="text-4xl font-bold leading-none text-[#111317]">
              {profile.overallGrade}
            </div>
          </div>
        </div>

        {/* Attestation Metadata */}
        {profile.attestation && (
          <div className="rounded-lg border border-[#D1D5DB] bg-[#F9FAFB] p-3.5 font-mono-tech text-[11px]">
            <div className="font-bold uppercase tracking-wider text-[#059669]">
              Ed25519 Signed Attestation ({profile.attestation.alg})
            </div>
            <div className="mt-1 break-all text-[#374151]">
              <strong>kid:</strong> {profile.attestation.kid} · <strong>JWKS:</strong> {origin}
              /.well-known/pqcheck-jwks.json
            </div>
            {profile.attestation.payloadSha256 && (
              <div className="mt-1 break-all text-[#374151]">
                <strong>Payload SHA-256:</strong> {profile.attestation.payloadSha256}
              </div>
            )}
            <div className="mt-1 break-all text-[#4B5563]">
              <strong>Signature:</strong> {profile.attestation.signature}
            </div>
          </div>
        )}

        {/* Audited Endpoints */}
        <div>
          <h2 className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#374151]">
            Measured Live Wire Endpoints
          </h2>
          <table className="mt-2 w-full border-collapse border border-[#D1D5DB] text-left text-[11px]">
            <thead>
              <tr className="bg-[#F3F4F6] font-mono-tech">
                <th className="border-b border-[#D1D5DB] px-2.5 py-1.5">Domain</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-1.5">Grade</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-1.5">Negotiated KEX</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-1.5">Leaf Certificate</th>
                <th className="border-b border-[#D1D5DB] px-2.5 py-1.5">Edge</th>
              </tr>
            </thead>
            <tbody>
              {profile.endpoints.map((ep) => (
                <tr key={ep.domain} className="border-b border-[#E5E7EB]">
                  <td className="px-2.5 py-1.5 font-mono-tech font-semibold">{ep.domain}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech font-bold">{ep.grade}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech">
                    {ep.keyExchangeGroup} ({ep.tlsVersion})
                  </td>
                  <td className="px-2.5 py-1.5 font-mono-tech">{ep.leafKeyAlgorithm}</td>
                  <td className="px-2.5 py-1.5 font-mono-tech">{ep.detectedEdge}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* 14-Question Questionnaire */}
        <div className="space-y-2.5">
          <h2 className="font-mono-tech text-xs font-bold uppercase tracking-wider text-[#374151]">
            {profile.questionnaire.length}-Question NSA / CISA / ACSD Vendor Questionnaire
          </h2>
          {profile.questionnaire.map((q) => (
            <div key={q.id} className="rounded border border-[#D1D5DB] p-2.5 text-[11px]">
              <div className="flex items-center justify-between gap-2 font-mono-tech font-bold">
                <span>
                  {q.id}. {q.question}
                </span>
                <span className="uppercase text-[#374151]">[{q.status}]</span>
              </div>
              <p className="mt-1 text-[#111317]">{q.answer}</p>
              {q.evidence && (
                <div className="mt-1 font-mono-tech text-[10px] text-[#4B5563]">
                  Evidence: {q.evidence}
                </div>
              )}
            </div>
          ))}
        </div>

        <div className="border-t border-[#D1D5DB] pt-3 font-mono-tech text-[10px] text-[#6B7280]">
          Point-in-time verifiable telemetry attested via PQCheck Ed25519 JWKS. Not a formal
          third-party compliance certification.
        </div>
      </div>
    </div>
  );
}
