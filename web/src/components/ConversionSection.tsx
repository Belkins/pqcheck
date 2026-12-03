import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  FileCode2,
  GitBranch,
  Loader2,
  Shield,
  Terminal,
  X,
} from 'lucide-react';
import {
  STRIPE_DRIFT_URL,
  STRIPE_SPRINT_URL,
  submitLead,
  type LeadPlan,
} from '../lib/api';

type UiPlanChoice = LeadPlan | 'sprint-deposit-1500';

interface OfferCard {
  id: string;
  defaultChoice: UiPlanChoice;
  badge: string;
  title: string;
  price: string;
  cadence: string;
  description: string;
  bullets: string[];
  ctaLabel: string;
  secondaryCta?: { label: string; choice: UiPlanChoice };
  stripeUrl?: string;
  icon: 'monitor' | 'cbom' | 'sprint';
}

const PLAN_OPTIONS: Array<{
  value: UiPlanChoice;
  backendPlan: LeadPlan;
  label: string;
  notePrefix?: string;
  stripeUrl?: string;
}> = [
  {
    value: 'drift-pro',
    backendPlan: 'drift-pro',
    label: 'Drift Monitoring Pro ($39/mo)',
    stripeUrl: STRIPE_DRIFT_URL,
  },
  {
    value: 'drift-team',
    backendPlan: 'drift-team',
    label: 'Drift Monitoring Team ($149/mo)',
    stripeUrl: STRIPE_DRIFT_URL,
  },
  {
    value: 'trustpqc',
    backendPlan: 'trustpqc',
    label: 'TrustPQC Early Access ($249/mo)',
  },
  {
    value: 'zerocbom-cloud',
    backendPlan: 'zerocbom-cloud',
    label: 'ZeroCBOM Cloud + TrustPQC ($249/mo)',
  },
  {
    value: 'sprint-deposit-1500',
    backendPlan: 'sprint-4500',
    label: '$1,500 Priority Sprint Slot Deposit (toward $4,500 Core / $9,500 Enterprise)',
    notePrefix: '[Priority $1,500 Deposit requested] ',
    stripeUrl: STRIPE_SPRINT_URL,
  },
  {
    value: 'sprint-4500',
    backendPlan: 'sprint-4500',
    label: '72-Hour PQC Readiness Sprint ($4,500 Core)',
    stripeUrl: STRIPE_SPRINT_URL,
  },
  {
    value: 'sprint-9500',
    backendPlan: 'sprint-9500',
    label: 'Enterprise Multi-Repo PQC Sprint ($9,500)',
    stripeUrl: STRIPE_SPRINT_URL,
  },
];

const OFFERS: OfferCard[] = [
  {
    id: 'drift-monitoring',
    defaultChoice: 'drift-pro',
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
    ctaLabel: 'Start Drift Monitoring',
    stripeUrl: STRIPE_DRIFT_URL || undefined,
    icon: 'monitor',
  },
  {
    id: 'zerocbom-trustpqc',
    defaultChoice: 'trustpqc',
    badge: 'EARLY ACCESS · CNSA 2.0',
    title: 'ZeroCBOM + TrustPQC',
    price: '$249',
    cadence: '/mo Early Access',
    description:
      'Zero-egress local repository CBOM CLI (scans source code locally, never uploads code) paired with a live PQC Trust Center page for Vanta and Drata SaaS security teams.',
    bullets: [
      'CycloneDX 1.7 CBOM hunting P-256, Ed25519, RSA-2048, JWT/JWK, and WireGuard keys locally',
      'Hosted live PQC Trust Center answering NSA/CISA vendor questionnaires automatically',
      'Built for Q1 2027 CNSA 2.0 enterprise procurement reviews',
    ],
    ctaLabel: 'Request Early Access',
    icon: 'cbom',
  },
  {
    id: 'readiness-sprint',
    defaultChoice: 'sprint-4500',
    badge: 'FIXED-FEE ADVISORY',
    title: '72-Hour PQC Readiness Sprint',
    price: '$4,500',
    cadence: 'Core · $9,500 Multi-Repo',
    description:
      'Rapid external + zero-egress internal cryptography audit delivered in 72 hours for CTOs and CISOs facing immediate board or enterprise buyer questions.',
    bullets: [
      'Full external TLS, API, SSH, VPN, and MX surface scan + local ZeroCBOM repo pass',
      'Executive Board Memo + prioritized 30/60/90-day Jira/Linear engineering ticket pack',
      'Reserve immediately with a $1,500 priority card deposit (under $2,500 PO threshold, 100% credited)',
    ],
    ctaLabel: 'Book 72-Hour Sprint ($4,500)',
    secondaryCta: {
      label: 'Reserve Slot ($1,500 Card Deposit)',
      choice: 'sprint-deposit-1500',
    },
    stripeUrl: STRIPE_SPRINT_URL || undefined,
    icon: 'sprint',
  },
];

export interface LeadModalRequest {
  plan: LeadPlan;
  domain?: string;
  nonce: number;
}

interface ConversionSectionProps {
  activeDomain?: string;
  externalRequest?: LeadModalRequest | null;
}

export function ConversionSection({
  activeDomain,
  externalRequest,
}: ConversionSectionProps) {
  const [modalOpen, setModalOpen] = useState(false);
  const [selectedChoice, setSelectedChoice] = useState<UiPlanChoice>('drift-pro');
  const [email, setEmail] = useState('');
  const [domain, setDomain] = useState(activeDomain || '');
  const [company, setCompany] = useState('');
  const [notes, setNotes] = useState('');
  const [website, setWebsite] = useState(''); // hidden honeypot
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [offlineFallback, setOfflineFallback] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [receipt, setReceipt] = useState<{ id: string; planLabel: string; createdAt?: string } | null>(
    null
  );

  useEffect(() => {
    if (activeDomain && !modalOpen) {
      setDomain(activeDomain);
    }
  }, [activeDomain, modalOpen]);

  useEffect(() => {
    if (!externalRequest) return;
    setSelectedChoice(externalRequest.plan);
    setDomain(externalRequest.domain || activeDomain || '');
    setReceipt(null);
    setErrorMsg(null);
    setOfflineFallback(false);
    setModalOpen(true);
  }, [externalRequest, activeDomain]);

  useEffect(() => {
    if (!modalOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setModalOpen(false);
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [modalOpen]);

  function openPlanModal(choice: UiPlanChoice) {
    setSelectedChoice(choice);
    setDomain(activeDomain || domain);
    setReceipt(null);
    setErrorMsg(null);
    setOfflineFallback(false);
    setModalOpen(true);
  }

  const activeOption =
    PLAN_OPTIONS.find((o) => o.value === selectedChoice) ?? PLAN_OPTIONS[0];

  function buildCopyableInquirySummary(): string {
    return [
      `PQCheck Onboarding Request`,
      `Plan: ${activeOption.label}`,
      `Work email: ${email.trim() || '(not entered)'}`,
      `Primary domain: ${domain.trim() || '(not entered)'}`,
      company.trim() ? `Company: ${company.trim()}` : '',
      notes.trim() ? `Notes: ${notes.trim()}` : '',
    ]
      .filter(Boolean)
      .join('\n');
  }

  async function handleCopyInquirySummary() {
    try {
      await navigator.clipboard.writeText(buildCopyableInquirySummary());
      setCopiedSummary(true);
      window.setTimeout(() => setCopiedSummary(false), 1800);
    } catch {
      // ignore
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!email.trim()) return;
    setSubmitting(true);
    setErrorMsg(null);
    setOfflineFallback(false);

    const prefixedNotes = activeOption.notePrefix
      ? `${activeOption.notePrefix}${notes.trim()}`
      : notes.trim();

    const res = await submitLead({
      email: email.trim(),
      plan: activeOption.backendPlan,
      domain: domain.trim() || undefined,
      company: company.trim() || undefined,
      notes: prefixedNotes || undefined,
      website,
    });
    setSubmitting(false);

    if (res.ok) {
      setReceipt({
        id: res.id,
        planLabel: activeOption.label || res.planLabel || activeOption.backendPlan,
        createdAt: res.createdAt,
      });
      return;
    }

    if (res.reason === 'offline') {
      setOfflineFallback(true);
      setErrorMsg(res.message);
      return;
    }

    setErrorMsg(res.message);
  }

  const activeStripeUrl = activeOption.stripeUrl || '';

  return (
    <section id="readiness" className="scroll-mt-24 space-y-6">
      {/* Open-Source Companion Callout: ZeroCBOM */}
      <div className="rounded-xl border border-[var(--emerald-border)] bg-[var(--surface)] p-5 sm:p-6">
        <div className="flex flex-col justify-between gap-4 lg:flex-row lg:items-center">
          <div className="max-w-3xl space-y-2">
            <div className="inline-flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--emerald)]">
              <Terminal className="h-3.5 w-3.5" />
              Open-Source Companion · Local Code &amp; IaC Scanner
            </div>
            <h2 className="font-display text-2xl font-bold text-[var(--fg)]">
              Pair External Probing With ZeroCBOM Inside Your Repos
            </h2>
            <p className="text-sm leading-relaxed text-[var(--fg-secondary)]">
              PQCheck inspects public TLS and SSH handshakes from the outside. Run{' '}
              <strong className="text-[var(--fg)]">ZeroCBOM</strong> locally on your own hardware to scan
              Terraform, NGINX, OpenSSH, WireGuard, Go, Node, and Python codebases with zero source-code egress
              (<code className="font-mono-tech text-xs text-[var(--fg)]">--numbers-only</code>), emit{' '}
              <strong className="text-[var(--fg)]">CycloneDX 1.7</strong> and{' '}
              <strong className="text-[var(--fg)]">SARIF 2.1.0</strong> for GitHub Actions, or connect directly
              as a local stdio MCP server inside Claude Code, Codex, and Antigravity.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <a
              href="https://github.com/Belkins/zerocbom"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-lg border border-[var(--emerald)] bg-[var(--emerald-soft)] px-4 py-2.5 font-mono-tech text-xs font-semibold text-[var(--emerald)] transition-colors hover:bg-[var(--emerald)] hover:text-[#090B0C]"
            >
              <GitBranch className="h-4 w-4" />
              ZeroCBOM on GitHub
              <ExternalLink className="h-3.5 w-3.5" />
            </a>
          </div>
        </div>
      </div>

      {/* Commercial Offers Heading */}
      <div>
        <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
          Operationalize Ahead of Jan 1, 2027 CNSA 2.0
        </div>
        <h2 className="font-display mt-1 text-2xl font-bold text-[var(--fg)] sm:text-3xl">
          Keep Endpoints From Drifting &amp; Ship a Real CBOM
        </h2>
        <p className="mt-1 max-w-2xl text-sm text-[var(--fg-secondary)]">
          Start with the free grader above. When your team needs daily regression alerts, a zero-egress
          CycloneDX CBOM + Trust Center, or a 72-hour board-ready sprint, pick the scope that fits.
        </p>
      </div>

      {/* 3 Offer Cards */}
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

            <div className="mt-6 flex flex-col gap-2">
              <button
                type="button"
                onClick={() => openPlanModal(offer.defaultChoice)}
                className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--fg)] bg-[var(--fg)] px-4 py-2.5 font-mono-tech text-xs font-semibold text-[var(--bg)] transition-opacity hover:opacity-90"
              >
                {offer.ctaLabel}
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
              {offer.secondaryCta && (
                <button
                  type="button"
                  onClick={() => openPlanModal(offer.secondaryCta!.choice)}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--amber-border)] bg-[var(--amber-soft)] px-4 py-2 font-mono-tech text-xs font-semibold text-[var(--amber)] transition-colors hover:border-[var(--amber)]"
                >
                  {offer.secondaryCta.label}
                </button>
              )}
              {offer.stripeUrl && (
                <a
                  href={offer.stripeUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-transparent px-4 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] transition-colors hover:border-[var(--accent)] hover:text-[var(--fg)]"
                >
                  Instant Checkout via Stripe
                  <ExternalLink className="h-3.5 w-3.5" />
                </a>
              )}
            </div>
          </div>
        ))}
      </div>

      {/* Live Lead Intake Modal (POST /api/leads) */}
      {modalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-labelledby="lead-modal-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setModalOpen(false);
          }}
        >
          <div className="w-full max-w-lg rounded-xl border border-[var(--border-strong)] bg-[var(--surface)] p-5 shadow-2xl sm:p-6">
            <div className="flex items-start justify-between gap-3 border-b border-[var(--border)] pb-3.5">
              <div>
                <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--emerald)]">
                  Direct Operator Intake
                </div>
                <h3 id="lead-modal-title" className="mt-1 text-lg font-bold text-[var(--fg)]">
                  Request Onboarding or Reserve a Sprint Slot
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                aria-label="Close intake modal"
                className="rounded-lg border border-[var(--border)] p-1.5 text-[var(--fg-muted)] hover:text-[var(--fg)]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {receipt ? (
              <div className="mt-4 space-y-4">
                <div className="rounded-lg border border-[var(--emerald-border)] bg-[var(--emerald-soft)] p-4">
                  <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--emerald)]">
                    <CheckCircle2 className="h-4 w-4" />
                    Request Confirmed
                  </div>
                  <div className="mt-2 font-mono-tech text-sm font-bold text-[var(--fg)]">
                    Receipt ID: {receipt.id}
                  </div>
                  <p className="mt-1.5 text-sm leading-relaxed text-[var(--fg-secondary)]">
                    Logged for <strong className="text-[var(--fg)]">{receipt.planLabel}</strong>
                    {domain ? (
                      <>
                        {' '}
                        covering <code className="font-mono-tech text-xs text-[var(--fg)]">{domain}</code>
                      </>
                    ) : null}
                    . Expect a direct engineering reply at{' '}
                    <span className="font-mono-tech text-xs text-[var(--fg)]">{email}</span> within one
                    business day.
                  </p>
                </div>

                <div className="flex flex-wrap items-center justify-end gap-2">
                  {activeStripeUrl && (
                    <a
                      href={activeStripeUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--emerald)] px-4 py-2 font-mono-tech text-xs font-semibold text-[#090B0C]"
                    >
                      Continue to Stripe Checkout
                      <ExternalLink className="h-3.5 w-3.5" />
                    </a>
                  )}
                  <button
                    type="button"
                    onClick={() => setModalOpen(false)}
                    className="rounded-lg border border-[var(--border-strong)] bg-[var(--surface-elevated)] px-4 py-2 font-mono-tech text-xs font-medium text-[var(--fg)]"
                  >
                    Done
                  </button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
                {/* Hidden anti-spam honeypot */}
                <div className="hidden" aria-hidden="true">
                  <label htmlFor="pq-lead-website">Website</label>
                  <input
                    id="pq-lead-website"
                    type="text"
                    name="website"
                    tabIndex={-1}
                    autoComplete="off"
                    value={website}
                    onChange={(e) => setWebsite(e.target.value)}
                  />
                </div>

                <div>
                  <label
                    htmlFor="pq-lead-plan"
                    className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
                  >
                    Plan / Scope
                  </label>
                  <select
                    id="pq-lead-plan"
                    value={selectedChoice}
                    onChange={(e) => setSelectedChoice(e.target.value as UiPlanChoice)}
                    className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] focus:border-[var(--accent)] focus:outline-none"
                  >
                    {PLAN_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="pq-lead-email"
                      className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
                    >
                      Work Email *
                    </label>
                    <input
                      id="pq-lead-email"
                      type="email"
                      required
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder="secops@company.com"
                      className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="pq-lead-domain"
                      className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
                    >
                      Primary Domain
                    </label>
                    <input
                      id="pq-lead-domain"
                      type="text"
                      value={domain}
                      onChange={(e) => setDomain(e.target.value)}
                      placeholder="api.company.com"
                      className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                    />
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="pq-lead-company"
                    className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
                  >
                    Company (Optional)
                  </label>
                  <input
                    id="pq-lead-company"
                    type="text"
                    value={company}
                    onChange={(e) => setCompany(e.target.value)}
                    placeholder="Acme Corp"
                    className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2.5 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                  />
                </div>

                <div>
                  <label
                    htmlFor="pq-lead-notes"
                    className="block font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]"
                  >
                    Endpoints / Timeline Notes (Optional)
                  </label>
                  <textarea
                    id="pq-lead-notes"
                    rows={3}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="e.g. 12 AWS ALBs + 2 git bastions ahead of Q1 CNSA 2.0 security review"
                    className="mt-1 w-full rounded-lg border border-[var(--border)] bg-[var(--bg)] px-3 py-2 font-mono-tech text-xs text-[var(--fg)] placeholder:text-[var(--fg-muted)] focus:border-[var(--accent)] focus:outline-none"
                  />
                </div>

                {errorMsg && (
                  <div className="flex items-start gap-2 rounded-lg border border-[var(--red-border)] bg-[var(--red-soft)] p-3 text-xs text-[var(--red)]">
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
                    <div className="min-w-0 flex-1 space-y-2">
                      <div>{errorMsg}</div>
                      {offlineFallback && (
                        <div className="space-y-2 rounded border border-[var(--border)] bg-[var(--surface)] p-2.5 text-[var(--fg)]">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono-tech text-[10px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                              Offline Inquiry Summary (Copy &amp; Retry When Online)
                            </span>
                            <button
                              type="button"
                              onClick={() => void handleCopyInquirySummary()}
                              className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] px-2 py-0.5 font-mono-tech text-[11px] font-semibold text-[var(--fg)]"
                            >
                              {copiedSummary ? (
                                <>
                                  <Check className="h-3 w-3 text-[var(--emerald)]" />
                                  Copied
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  Copy Summary
                                </>
                              )}
                            </button>
                          </div>
                          <pre className="overflow-x-auto whitespace-pre-wrap font-mono-tech text-[11px] text-[var(--fg-secondary)]">
                            {buildCopyableInquirySummary()}
                          </pre>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <span className="font-mono-tech text-[11px] text-[var(--fg-muted)]">
                    Direct intake via /api/leads · Zero third-party trackers
                  </span>
                  <div className="flex items-center gap-2">
                    {activeStripeUrl && (
                      <a
                        href={activeStripeUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 rounded-lg border border-[var(--border-strong)] px-3 py-2 font-mono-tech text-xs font-medium text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                      >
                        Stripe
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    )}
                    <button
                      type="submit"
                      disabled={submitting}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--emerald)] px-4 py-2 font-mono-tech text-xs font-bold text-[#090B0C] transition-opacity hover:opacity-90 disabled:opacity-60"
                    >
                      {submitting ? (
                        <>
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          Submitting…
                        </>
                      ) : (
                        <>
                          Submit Request
                          <ArrowRight className="h-3.5 w-3.5" />
                        </>
                      )}
                    </button>
                  </div>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
