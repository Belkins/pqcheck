import { AlertTriangle, CheckCircle2, ShieldCheck } from 'lucide-react';

export function AntiPanicSection() {
  return (
    <section id="not-broken" className="scroll-mt-24">
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-7">
        <div className="flex flex-wrap items-baseline justify-between gap-2 border-b border-[var(--border)] pb-4">
          <div>
            <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--emerald)]">
              Anti-Panic Reality Filter · Verified Dec 3, 2026
            </div>
            <h2 className="font-display mt-1 text-2xl font-bold text-[var(--fg)] sm:text-3xl">
              What Actually Changed on Dec 2 vs. What Is Not Broken Today
            </h2>
          </div>
          <span className="font-mono-tech text-xs text-[var(--fg-muted)]">
            No &ldquo;100% Quantum-Proof&rdquo; hype
          </span>
        </div>

        <div className="mt-5 grid grid-cols-1 gap-5 lg:grid-cols-2">
          {/* Left: Real Urgency */}
          <div className="min-w-0 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)]/45 p-5">
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--amber)]">
              <AlertTriangle className="h-4 w-4" />
              Act On This (Real Operational Priority)
            </div>
            <ul className="mt-4 space-y-3.5 text-sm leading-relaxed text-[var(--fg-secondary)]">
              <li>
                <strong className="text-[var(--fg)]">
                  Classical-only TLS faces Harvest Now, Decrypt Later (HNDL):
                </strong>{' '}
                Recorded traffic encrypted with plain <code className="font-mono-tech text-xs">X25519</code> or{' '}
                <code className="font-mono-tech text-xs">P-256</code> today can be decrypted later. Enabling{' '}
                <code className="font-mono-tech text-xs text-[var(--fg)]">X25519MLKEM768</code> (RFC 10024) at your
                edge is a 10-minute change that stops HNDL immediately.
              </li>
              <li>
                <strong className="text-[var(--fg)]">
                  The Dec 2 NSA/CISA/ONCD 256-bit ECC inversion:
                </strong>{' '}
                Legacy SSL scanners still grade <code className="font-mono-tech text-xs">P-256</code> and{' '}
                <code className="font-mono-tech text-xs">Ed25519</code> as modern defaults. The Dec 2 advisory
                explicitly tells defenders to inventory non-P-384/P-521 curves, EdDSA, and pairing-based schemes,
                while permitting <code className="font-mono-tech text-xs">RSA-3072</code> /{' '}
                <code className="font-mono-tech text-xs">P-384</code> as interim stopgaps alongside hybrid KEM.
              </li>
              <li>
                <strong className="text-[var(--fg)]">
                  CNSA 2.0 procurement cliff hits Jan 1, 2027 (29 days):
                </strong>{' '}
                Enterprise and federal buyers backed by the Dec 3 eight-company joint statement are adding PQC
                readiness questions to Q1 2027 security questionnaires.
              </li>
              <li>
                <strong className="text-[var(--fg)]">SSH &amp; VPN blind spots:</strong> Teams that sit behind
                Cloudflare often pass HTTPS while leaving bastion SSH (<code className="font-mono-tech text-xs">:22</code>)
                or WireGuard tunnels classical-only. Use OpenSSH 10.6{' '}
                <code className="font-mono-tech text-xs">mlkem768x25519-sha256</code> and per-peer{' '}
                <code className="font-mono-tech text-xs">wg genpsk</code>.
              </li>
            </ul>
          </div>

          {/* Right: Not Broken Today */}
          <div className="min-w-0 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)]/45 p-5">
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--emerald)]">
              <ShieldCheck className="h-4 w-4" />
              Not Broken Today (Do Not Panic-Rotate These)
            </div>
            <ul className="mt-4 space-y-3.5 text-sm leading-relaxed text-[var(--fg-secondary)]">
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--emerald)]" />
                <span>
                  <strong className="text-[var(--fg)]">AES-256 symmetric encryption:</strong> Remains secure
                  under both classical and post-quantum models (Grover&apos;s algorithm leaves 128-bit security
                  margin). Do not tear out AES-256-GCM at rest.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--emerald)]" />
                <span>
                  <strong className="text-[var(--fg)]">Full 64-step SHA-256:</strong> Overnight academic work
                  published a reduced-round 38-step collision preprint. Full 64-step SHA-256 and SHA-384 are not
                  broken and are unrelated to the Dec 2 NSA ECC advisory.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--emerald)]" />
                <span>
                  <strong className="text-[var(--fg)]">Anthropic&apos;s Nov 30 lattice-crypto papers:</strong>{' '}
                  Four theoretical papers (541 pages + Lean 4 proofs) describe a &ldquo;galactic&rdquo; algorithm
                  requiring &gt;2<sup>1000</sup> quantum operations on NIST parameters. Zero practical break to
                  ML-KEM, ML-DSA, or RSA today.
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--emerald)]" />
                <span>
                  <strong className="text-[var(--fg)]">WebPKI leaf certificates with P-256 + Hybrid KEX:</strong>{' '}
                  Public CAs are still rolling out ML-DSA and Merkle Tree Certificates. That is why PQCheck
                  grades <code className="font-mono-tech text-xs">X25519MLKEM768</code> +{' '}
                  <code className="font-mono-tech text-xs">P-256</code> as <strong className="text-[var(--fg)]">A-</strong>{' '}
                  (honest inventory flag) rather than an alarmist F.
                </span>
              </li>
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
