import { useState, type FormEvent } from 'react';
import { Activity, ArrowRight, CheckCircle2, FileCode2, Shield } from 'lucide-react';

interface OfferCard {
  id: string;
  badge: string;
  title: string;
  price: string;
  cadence: string;
  description: string;
  bullets: string[];
  ctaLabel: string;
  mailtoSubject: string;
  icon: 'monitor' | 'cbom' | 'sprint';
}

const OFFERS: OfferCard[] = [
  {
    id: 'drift-monitoring',
    badge: 'CONTINUOUS ALERTS',
    title: 'PQCheck Drift Monitoring',
    price: '$39',
    cadence: '/mo Pro · $149/mo Team',
    description:
      'Daily X25519MLKEM768, TLS policy, and SSH KEX checks across every production domain so a Terraform apply or CDN rule never silently rolls you back to classical-only.',
    bullets: [
      'Up to 25 endpoints (Pro) or 250 endpoints + Slack/PagerDuty webhooks (Team)',
      'Instant diff alerts when an AWS ALB or CDN policy regresses',
      'Monthly PDF + CSV compliance ledger for security reviews',
    ],
    ctaLabel: 'Join Drift Waitlist',
    mailtoSubject: 'PQCheck Drift Monitoring ($39/$149 mo)',
    icon: 'monitor',
  },
  {
    id: 'zerocbom-trustpqc',
    badge: 'EARLY ACCESS · CNSA 2.0',
    title: 'ZeroCBOM + TrustPQC',
    price: '$249',
    cadence: '/mo Early Access',
    description:
      'Zero-egress local repository CBOM CLI (scans source code locally, never uploads code) paired with a live PQC Trust Center page for Vanta and Drata SaaS security teams.',
    bullets: [
      'CycloneDX 1.6 CBOM hunting P-256, Ed25519, RSA-2048, JWT/JWK, and WireGuard keys locally',
      'Hosted live PQC Trust Center answering NSA/CISA vendor questionnaires automatically',
      'Built for Q1 2027 CNSA 2.0 enterprise procurement reviews',
    ],
    ctaLabel: 'Request Early Access',
    mailtoSubject: 'ZeroCBOM + TrustPQC Early Access ($249/mo)',
    icon: 'cbom',
  },
  {
    id: 'readiness-sprint',
    badge: 'FIXED-FEE ADVISORY',
    title: '72-Hour PQC Readiness Sprint',
    price: '$4,500',
    cadence: 'Fixed Fee',
    description:
      'Rapid external + zero-egress internal cryptography audit delivered in 72 hours for CTOs and CISOs facing immediate board or enterprise buyer questions.',
    bullets: [
      'Full external TLS, API, SSH, VPN, and MX cryptographic surface scan',
      'Zero-egress local repo CBOM pass + 5-to-15-year HNDL data-shelf-life map',
      'Executive Board Memo + prioritized 30/60/90-day Jira/Linear engineering ticket pack',
    ],
    ctaLabel: 'Book 72-Hour Sprint',
    mailtoSubject: '72-Hour PQC Readiness Sprint ($4,500)',
    icon: 'sprint',
  },
];

export function ConversionSection() {
  const [activeOffer, setActiveOffer] = useState<OfferCard | null>(null);
  const [email, setEmail] = useState('');
  const [domain, setDomain] = useState('');
  const [submitted, setSubmitted] = useState(false);

  function handleOpen(offer: OfferCard) {
    setActiveOffer(offer);
    setSubmitted(false);
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!activeOffer || !email.trim()) return;
    setSubmitted(true);
  }

  function buildMailto(offer: OfferCard): string {
    const body = [
      `Plan: ${offer.title} (${offer.price} ${offer.cadence})`,
      domain ? `Primary domain(s): ${domain}` : 'Primary domain(s): ',
      email ? `Work email: ${email}` : '',
      '',
      'Please share onboarding details and next available slot.',
    ]
      .filter(Boolean)
      .join('\n');
    return `mailto:security@pqcheck.dev?subject=${encodeURIComponent(offer.mailtoSubject)}&body=${encodeURIComponent(body)}`;
  }

  return (
    <section id="readiness" className="scroll-mt-24 space-y-5">
      <div>
        <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
          Operationalize Ahead of Jan 1, 2027 CNSA 2.0
        </div>
        <h2 className="font-display mt-1 text-2xl font-bold text-[var(--fg)] sm:text-3xl">
          Keep Endpoints From Drifting &amp; Ship a Real CBOM
        </h2>
        <p className="mt-1 max-w-2xl text-sm text-[var(--fg-secondary)]">
          Start with the free grader above. When your team needs daily regression alerts, a zero-egress
          CycloneDX CBOM, or a board-ready migration pack, pick the scope that fits.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {OFFERS.map((offer) => (
          <div
            key={offer.id}
            className="flex flex-col justify-between rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 transition-colors hover:border-[var(--border-strong)]"
          >
            <div>
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                  {offer.badge}
                </span>
                {offer.icon === 'monitor' && <Activity className="h-4 w-4 text-[var(--emerald)]" />}
                {offer.icon === 'cbom' && <FileCode2 className="h-4 w-4 text-[var(--accent)]" />}
                {offer.icon === 'sprint' && <Shield className="h-4 w-4 text-[var(--amber)]" />}
              </div>

              <h3 className="mt-2.5 text-lg font-bold text-[var(--fg)]">{offer.title}</h3>
              <div className="mt-2 flex items-baseline gap-1.5">
                <span className="font-mono-tech text-3xl font-bold text-[var(--fg)]">{offer.price}</span>
                <span className="font-mono-tech text-xs text-[var(--fg-muted)]">{offer.cadence}</span>
              </div>

              <p className="mt-3 text-sm leading-relaxed text-[var(--fg-secondary)]">{offer.description}</p>

              <ul className="mt-4 space-y-2 border-t border-[var(--border)] pt-4 text-xs leading-relaxed text-[var(--fg-secondary)]">
                {offer.bullets.map((b, i) => (
                  <li key={i} className="flex items-start gap-2">
                    <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--emerald)]" />
                    <span>{b}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="mt-6 flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleOpen(offer)}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-[var(--fg)] bg-[var(--fg)] px-4 py-2.5 font-mono-tech text-xs font-semibold text-[var(--bg)] transition-opacity hover:opacity-90"
              >
                {offer.ctaLabel}
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ))}
      </div>

      {/* Clean inline waitlist / inquiry panel */}
      {activeOffer && (
        <div className="rounded-xl border border-[var(--accent)]/50 bg-[var(--surface)] p-5 sm:p-6">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
                Request Onboarding
              </div>
              <h3 className="mt-1 text-lg font-bold text-[var(--fg)]">
                {activeOffer.title} · {activeOffer.price} {activeOffer.cadence}
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setActiveOffer(null)}
              className="font-mono-tech text-xs text-[var(--fg-muted)] hover:text-[var(--fg)]"
            >
              Close
            </button>
          </div>

          {submitted ? (
            <div className="mt-4 rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] p-4 text-sm">
              <div className="font-semibold text-[var(--fg)]">
                Request prepared for {email}
              </div>
              <p className="mt-1 text-[var(--fg-secondary)]">
                This static build does not transmit form submissions to a third-party server. Click below to send
                your prefilled request directly via email:
              </p>
              <a
                href={buildMailto(activeOffer)}
                className="mt-3 inline-flex items-center gap-1.5 rounded-lg bg-[var(--emerald)] px-3.5 py-2 font-mono-tech text-xs font-semibold text-[#0B0D0F]"
              >
                Open Email Draft to security@pqcheck.dev
                <ArrowRight className="h-3.5 w-3.5" />
              </a>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Work email (e.g. sec@company.com)"
                className="rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3.5 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
              <input
                type="text"
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="Primary domain (e.g. api.company.com)"
                className="rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3.5 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
              />
              <div className="flex items-center gap-2">
                <button
                  type="submit"
                  className="flex-1 rounded-lg bg-[var(--accent)] px-4 py-2.5 font-mono-tech text-xs font-semibold text-[#0B0D0F] transition-opacity hover:opacity-90"
                >
                  Prepare Request
                </button>
                <a
                  href={buildMailto(activeOffer)}
                  className="rounded-lg border border-[var(--border-strong)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                >
                  Email Directly
                </a>
              </div>
            </form>
          )}
        </div>
      )}
    </section>
  );
}
