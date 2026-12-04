export function AntiPanicSection() {
  return (
    <section id="not-broken" className="scroll-mt-24">
      <div className="rounded-3xl bg-[var(--surface-elevated)] p-7 sm:p-10">
        <div className="max-w-2xl">
          <p className="text-xs font-medium text-[var(--fg-muted)]">Plain-English Reality Check</p>
          <h2 className="font-display mt-2 text-2xl font-semibold tracking-tight text-[var(--fg)] sm:text-3xl">
            What actually needs action — and what is already safe.
          </h2>
        </div>

        <div className="mt-8 grid grid-cols-1 gap-8 md:grid-cols-2">
          {/* Left: Act on this */}
          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-[var(--fg)]">Fix these first</h3>
            <ul className="space-y-4 text-sm leading-relaxed text-[var(--fg-secondary)]">
              <li>
                <strong className="font-medium text-[var(--fg)]">Classical-only TLS:</strong> Traffic
                encrypted without <code className="font-mono-tech text-xs">X25519MLKEM768</code> can be
                recorded today and decrypted later (HNDL). Turning on hybrid key exchange at your CDN or
                load balancer takes 10 minutes.
              </li>
              <li>
                <strong className="font-medium text-[var(--fg)]">256-bit ECC inventory:</strong> The
                Dec 2 NSA/CISA advisory flags <code className="font-mono-tech text-xs">P-256</code> and{' '}
                <code className="font-mono-tech text-xs">Ed25519</code> while keeping{' '}
                <code className="font-mono-tech text-xs">RSA-3072</code> and{' '}
                <code className="font-mono-tech text-xs">P-384</code> as valid interim stopgaps.
              </li>
              <li>
                <strong className="font-medium text-[var(--fg)]">SSH &amp; VPN blind spots:</strong>{' '}
                Many teams enable PQ on Cloudflare HTTPS while leaving bastion SSH (
                <code className="font-mono-tech text-xs">:22</code>) or WireGuard tunnels classical-only.
              </li>
            </ul>
          </div>

          {/* Right: Not broken */}
          <div className="space-y-4 md:border-l md:border-[var(--border)] md:pl-8">
            <h3 className="text-sm font-semibold text-[var(--fg)]">Not broken today — don&apos;t panic</h3>
            <ul className="space-y-4 text-sm leading-relaxed text-[var(--fg-secondary)]">
              <li>
                <strong className="font-medium text-[var(--fg)]">AES-256 &amp; full SHA-256:</strong>{' '}
                Symmetric encryption at rest and full 64-step SHA-256 remain solid. Do not waste sprint
                cycles ripping them out.
              </li>
              <li>
                <strong className="font-medium text-[var(--fg)]">Anthropic&apos;s lattice papers:</strong>{' '}
                Theoretical work requiring &gt;2<sup>1000</sup> operations on NIST parameters. Zero
                practical break to ML-KEM or ML-DSA today.
              </li>
              <li>
                <strong className="font-medium text-[var(--fg)]">Grade A- with P-256 leaf:</strong>{' '}
                Public CAs are still rolling out ML-DSA leaf certs. If your key exchange is already{' '}
                <code className="font-mono-tech text-xs">X25519MLKEM768</code>, your traffic is protected
                today.
              </li>
            </ul>
          </div>
        </div>
      </div>
    </section>
  );
}
