import type { Grade, PqcResult } from './types';

export function getAppOrigin(): string {
  if (typeof window !== 'undefined' && window.location?.origin) {
    return window.location.origin.replace(/\/+$/, '');
  }
  return 'https://pqcheck.vercel.app';
}

export function getOriginHost(): string {
  return getAppOrigin().replace(/^https?:\/\//, '');
}

export function getShareReportUrl(domain: string): string {
  return `${getAppOrigin()}/r/${encodeURIComponent(domain)}`;
}

export function getBadgeSvgUrl(domain: string): string {
  return `${getAppOrigin()}/api/badge/${encodeURIComponent(domain)}.svg`;
}

export function buildBadgeMarkdown(domain: string): string {
  return `[![PQCheck](${getBadgeSvgUrl(domain)})](${getShareReportUrl(domain)})`;
}

function escXml(str: string): string {
  return str
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function gradeColors(grade: Grade): { stroke: string; bg: string; fg: string } {
  switch (grade) {
    case 'A':
    case 'A-':
      return { stroke: '#10B981', bg: '#0E231D', fg: '#34D399' };
    case 'B':
      return { stroke: '#38BDF8', bg: '#0E1F2A', fg: '#38BDF8' };
    case 'C':
      return { stroke: '#F59E0B', bg: '#261D0D', fg: '#FBBF24' };
    case 'D':
    case 'F':
    default:
      return { stroke: '#EF4444', bg: '#281214', fg: '#F87171' };
  }
}

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, max - 1) + '…';
}

export function buildScorecardSvg(result: PqcResult): string {
  const gc = gradeColors(result.grade);
  const kexStatus = result.hybridPqKex
    ? 'HYBRID PQ LIVE'
    : result.middleboxPqDrop
      ? 'MIDDLEBOX PQ DROP · CLASSICAL ONLY'
      : 'CLASSICAL ONLY (HNDL)';
  const kexColor = result.hybridPqKex ? '#34D399' : '#F87171';

  const certStatus = result.leafNsa256EccFlag
    ? 'DEC 2 NSA 256-BIT ECC FLAG'
    : result.leafRsa2048Legacy
      ? 'RSA 2048 LEGACY INTERIM (A-)'
      : result.reachable
        ? 'NSA INTERIM STOPGAP OK'
        : 'UNREACHABLE';
  const certColor = result.leafNsa256EccFlag
    ? '#FBBF24'
    : result.leafRsa2048Legacy
      ? '#FBBF24'
      : result.reachable
        ? '#34D399'
        : '#F87171';

  const sshValue = result.ssh?.probed
    ? result.ssh.reachable
      ? result.ssh.hybridPqKex
        ? truncate(result.ssh.pqKexMatched[0] || 'mlkem768x25519-sha256', 28)
        : 'Classical SSH KEX only'
      : 'Port 22 closed / timeout'
    : 'Not probed (TLS :443 only)';
  const sshBadge = result.ssh?.probed
    ? result.ssh.reachable
      ? result.ssh.hybridPqKex
        ? 'SSH PQ HYBRID LIVE'
        : 'SSH CLASSICAL ONLY'
      : 'SSH UNREACHABLE'
    : 'OPTIONAL :22 PROBE';
  const sshColor = result.ssh?.probed
    ? result.ssh.reachable
      ? result.ssh.hybridPqKex
        ? '#34D399'
        : '#F87171'
      : '#9A9789'
    : '#9A9789';

  const leafAlg = result.leafKeyAlgorithm || 'Unknown';
  const leafText =
    result.leafKeyBits && !leafAlg.includes(String(result.leafKeyBits))
      ? `${leafAlg} (${result.leafKeyBits}-bit)`
      : leafAlg;
  const dateLabel = result.scannedAt ? result.scannedAt.slice(0, 10) : '2026-12-03';
  const domainDisplay = truncate(result.domain, 34);
  const reasonLine = truncate(result.gradeReason, 86);
  const edgeDisplay = truncate(result.detectedEdge || 'Unknown edge', 28);
  const kexGroupDisplay = truncate(result.keyExchangeGroup || 'Unknown', 26);
  const originHost = truncate(getOriginHost(), 36);

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1200 630" width="1200" height="630" font-family="Inter, -apple-system, BlinkMacSystemFont, 'Helvetica Neue', Arial, sans-serif">
  <rect width="1200" height="630" fill="#0E0F11"/>
  <rect x="24" y="24" width="1152" height="582" rx="16" fill="#131518" stroke="#262930" stroke-width="1.5"/>

  <!-- Top Bar -->
  <rect x="56" y="54" width="10" height="10" rx="2" fill="#10B981"/>
  <text x="76" y="64" fill="#F3F1EC" font-size="18" font-weight="700" letter-spacing="0.5">PQCheck</text>
  <text x="166" y="64" fill="#827F76" font-size="15" font-family="JetBrains Mono, Menlo, monospace">DEC 2, 2026 NSA / CISA / ONCD RUBRIC</text>
  <text x="1144" y="64" fill="#827F76" font-size="14" font-family="JetBrains Mono, Menlo, monospace" text-anchor="end">MEASURED ${escXml(dateLabel)}</text>
  <line x1="56" y1="84" x2="1144" y2="84" stroke="#262930" stroke-width="1"/>

  <!-- Domain + Grade Header -->
  <text x="56" y="138" fill="#827F76" font-size="14" font-weight="700" letter-spacing="1.2" font-family="JetBrains Mono, Menlo, monospace">ENDPOINT POST-QUANTUM SCORECARD</text>
  <text x="56" y="190" fill="#F3F1EC" font-size="44" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(domainDisplay)}</text>
  <text x="56" y="226" fill="#B7B3A8" font-size="19">${escXml(reasonLine)}</text>

  <!-- Grade Box -->
  <rect x="984" y="108" width="160" height="132" rx="14" fill="${gc.bg}" stroke="${gc.stroke}" stroke-width="2.5"/>
  <text x="1064" y="134" fill="${gc.fg}" font-size="13" font-weight="700" letter-spacing="1.4" text-anchor="middle" font-family="JetBrains Mono, Menlo, monospace">NSA RUBRIC</text>
  <text x="1064" y="204" fill="${gc.fg}" font-size="70" font-weight="700" text-anchor="middle" font-family="JetBrains Mono, Menlo, monospace">${escXml(result.grade)}</text>
  <text x="1064" y="228" fill="#B7B3A8" font-size="12" text-anchor="middle" font-family="JetBrains Mono, Menlo, monospace">${escXml(result.tlsVersion || 'TLS')}</text>

  <!-- 2x2 Telemetry Grid -->
  <rect x="56" y="268" width="526" height="132" rx="12" fill="#181A1F" stroke="#2B2E36" stroke-width="1.5"/>
  <text x="80" y="298" fill="#827F76" font-size="13" font-weight="700" letter-spacing="1" font-family="JetBrains Mono, Menlo, monospace">TLS KEY EXCHANGE (HNDL PROTECTION)</text>
  <text x="80" y="340" fill="#F3F1EC" font-size="28" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(kexGroupDisplay)}</text>
  <text x="80" y="376" fill="${kexColor}" font-size="15" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(kexStatus)}</text>

  <rect x="618" y="268" width="526" height="132" rx="12" fill="#181A1F" stroke="#2B2E36" stroke-width="1.5"/>
  <text x="642" y="298" fill="#827F76" font-size="13" font-weight="700" letter-spacing="1" font-family="JetBrains Mono, Menlo, monospace">LEAF CERTIFICATE (DEC 2 ECC INVERSION)</text>
  <text x="642" y="340" fill="#F3F1EC" font-size="28" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(truncate(leafText, 26))}</text>
  <text x="642" y="376" fill="${certColor}" font-size="15" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(certStatus)}</text>

  <rect x="56" y="420" width="526" height="114" rx="12" fill="#181A1F" stroke="#2B2E36" stroke-width="1.5"/>
  <text x="80" y="450" fill="#827F76" font-size="13" font-weight="700" letter-spacing="1" font-family="JetBrains Mono, Menlo, monospace">DETECTED EDGE / TLS TERMINATION</text>
  <text x="80" y="488" fill="#F3F1EC" font-size="24" font-weight="700">${escXml(edgeDisplay)}</text>
  <text x="80" y="516" fill="#827F76" font-size="14" font-family="JetBrains Mono, Menlo, monospace">Issuer: ${escXml(truncate(result.leafIssuer || 'Unknown', 42))}</text>

  <rect x="618" y="420" width="526" height="114" rx="12" fill="#181A1F" stroke="#2B2E36" stroke-width="1.5"/>
  <text x="642" y="450" fill="#827F76" font-size="13" font-weight="700" letter-spacing="1" font-family="JetBrains Mono, Menlo, monospace">SSH (:22) KEY EXCHANGE &amp; HOST KEY</text>
  <text x="642" y="488" fill="#F3F1EC" font-size="23" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(sshValue)}</text>
  <text x="642" y="516" fill="${sshColor}" font-size="14" font-weight="700" font-family="JetBrains Mono, Menlo, monospace">${escXml(sshBadge)}</text>

  <!-- Footer -->
  <line x1="56" y1="556" x2="1144" y2="556" stroke="#262930" stroke-width="1"/>
  <text x="56" y="584" fill="#827F76" font-size="14">Measured live TLS/SSH handshake snapshot — not a certification. AES-256 &amp; full SHA-256 are not broken.</text>
  <text x="1144" y="584" fill="#38BDF8" font-size="15" font-weight="700" font-family="JetBrains Mono, Menlo, monospace" text-anchor="end">${escXml(originHost)}</text>
</svg>`;
}

export function buildXPostText(result: PqcResult): string {
  const kexLine = result.hybridPqKex
    ? `TLS KEX: ${result.keyExchangeGroup} (Hybrid PQ live)`
    : `TLS KEX: ${result.keyExchangeGroup || 'Classical only'} (HNDL exposed${result.middleboxPqDrop ? ' · Middlebox PQ drop' : ''})`;
  const certLine = result.leafNsa256EccFlag
    ? `Leaf cert: ${result.leafKeyAlgorithm} (flagged by Dec 2 NSA 256-bit ECC inventory)`
    : result.leafRsa2048Legacy
      ? `Leaf cert: ${result.leafKeyAlgorithm} (NSA legacy interim stopgap, below RSA-3072)`
      : `Leaf cert: ${result.leafKeyAlgorithm} (NSA interim stopgap OK)`;
  const sshLine =
    result.ssh?.probed && result.ssh.reachable
      ? `\nSSH (:22): ${result.ssh.hybridPqKex ? result.ssh.pqKexMatched[0] || 'PQ hybrid live' : 'Classical KEX only'}`
      : '';

  return `Checked ${result.domain} against the Dec 2, 2026 NSA/CISA PQC rubric: Grade ${result.grade}\n${kexLine}\n${certLine}${sshLine}\nEdge: ${result.detectedEdge}\n\nLive scorecard & Top 100+ SaaS PQC Index: ${getShareReportUrl(result.domain)}`;
}

export function buildCompareXPostText(a: PqcResult, b: PqcResult): string {
  const url = `${getAppOrigin()}/?compare=${encodeURIComponent(a.domain)},${encodeURIComponent(b.domain)}`;
  return `Head-to-head Post-Quantum TLS check (Dec 2, 2026 NSA rubric):\n• ${a.domain}: Grade ${a.grade} (${a.keyExchangeGroup} · ${a.leafKeyAlgorithm})\n• ${b.domain}: Grade ${b.grade} (${b.keyExchangeGroup} · ${b.leafKeyAlgorithm})\n\nCompare any two stacks live: ${url}`;
}

export function buildSlackJiraBrief(result: PqcResult): string {
  const topFix = result.remediation[0];
  const certStatus = result.leafNsa256EccFlag
    ? 'FLAGGED (Dec 2 NSA 256-bit ECC inventory — plan move to P-384 / RSA-3072 / ML-DSA)'
    : result.leafRsa2048Legacy
      ? 'Legacy Interim (RSA 2048 — upgrade to RSA 3072 or P-384 for CNSA 2.0)'
      : 'NSA Interim Stopgap OK';

  const lines = [
    `### PQCheck Post-Quantum Audit: \`${result.domain}\` — Grade **${result.grade}**${typeof result.score === 'number' ? ` (${result.score}/100)` : ''}`,
    `- **Summary:** ${result.gradeReason}`,
    `- **TLS Key Exchange:** \`${result.tlsVersion}\` · \`${result.keyExchangeGroup}\` (${result.hybridPqKex ? 'RFC 10024 Hybrid PQ Live' : 'Classical-Only — HNDL Exposed'})`,
    ...(result.middleboxPqDrop
      ? ['- **Middlebox Alert:** PQ `X25519MLKEM768` ClientHello failed/dropped and fell back to classical TLS. Inspect edge firewall/middlebox MTU & TLS inspection rules.']
      : []),
    `- **Leaf Certificate:** \`${result.leafKeyAlgorithm}\` — ${certStatus}`,
    ...(result.chainAlgorithms.length > 0
      ? [`- **Certificate Chain:** ${result.chainAlgorithms.join(' -> ')}`]
      : []),
    `- **Detected Edge:** ${result.detectedEdge}${result.serverHeader ? ` (\`${result.serverHeader}\`)` : ''}`,
    ...(result.ssh?.probed && result.ssh.reachable
      ? [
          `- **SSH (:22):** ${result.ssh.hybridPqKex ? `Hybrid PQ (\`${result.ssh.pqKexMatched[0] || 'mlkem768x25519-sha256'}\`)` : 'Classical-Only KEX'} · Host keys: \`${result.ssh.hostKeyAlgorithms.slice(0, 3).join(', ')}\``,
        ]
      : []),
    `- **Live Re-Test & Scorecard:** ${getShareReportUrl(result.domain)}`,
  ];

  if (topFix) {
    lines.push(
      '',
      `**Recommended 10-Minute Fix (${topFix.title}):**`,
      topFix.summary,
      '```' + (topFix.language || 'bash'),
      topFix.code,
      '```'
    );
  }

  return lines.join('\n');
}

export function downloadSvgFile(result: PqcResult): void {
  const svg = buildScorecardSvg(result);
  const blob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `pqcheck-${result.domain.replaceAll(/[^a-zA-Z0-9.-]/g, '_')}.svg`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export async function downloadPngFile(result: PqcResult): Promise<void> {
  const svg = buildScorecardSvg(result);
  const svgBlob = new Blob([svg], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  try {
    const img = new Image();
    img.width = 1200;
    img.height = 630;
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error('Failed to render scorecard PNG'));
      img.src = url;
    });
    const canvas = document.createElement('canvas');
    canvas.width = 1200;
    canvas.height = 630;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas 2D unavailable');
    ctx.drawImage(img, 0, 0, 1200, 630);
    const pngUrl = canvas.toDataURL('image/png');
    const a = document.createElement('a');
    a.href = pngUrl;
    a.download = `pqcheck-${result.domain.replaceAll(/[^a-zA-Z0-9.-]/g, '_')}.png`;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}
