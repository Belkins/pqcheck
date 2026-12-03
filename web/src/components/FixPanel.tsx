import { useEffect, useState } from 'react';
import { Check, Clock, Copy, Terminal, Wrench } from 'lucide-react';
import { FIX_PLAYBOOKS, selectRecommendedPlaybookId } from '../lib/fixPlaybooks';
import type { PqcResult } from '../lib/types';

interface FixPanelProps {
  result: PqcResult;
}

export function FixPanel({ result }: FixPanelProps) {
  const recommendedId = selectRecommendedPlaybookId(result);
  const [activeId, setActiveId] = useState<string>(recommendedId);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setActiveId(selectRecommendedPlaybookId(result));
  }, [result.domain, result.detectedEdge, result.hybridPqKex, result.ssh?.hybridPqKex]);

  const active = FIX_PLAYBOOKS.find((p) => p.id === activeId) ?? FIX_PLAYBOOKS[0];
  const domainReplacedConfig = active.commandOrConfig.replaceAll('yourdomain.com', result.domain);
  const domainReplacedVerify = active.verificationCmd?.replaceAll('yourdomain.com', result.domain);

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard blocked in non-HTTPS contexts
    }
  }

  return (
    <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 sm:p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[var(--accent)]">
            <Wrench className="h-3.5 w-3.5" />
            Tailored 10-Minute Engineering Fixes
          </div>
          <h3 className="mt-1 text-lg font-semibold text-[var(--fg)]">
            Edge &amp; Protocol Remediation for <span className="font-mono-tech">{result.domain}</span>
          </h3>
        </div>
        <span className="rounded-md border border-[var(--border)] bg-[var(--surface-elevated)] px-2.5 py-1 font-mono-tech text-xs text-[var(--fg-secondary)]">
          Detected: {result.detectedEdge}
        </span>
      </div>

      {/* Probe-Generated Tailored Snippets */}
      {result.remediation.length > 0 && (
        <div className="mt-4 space-y-3">
          {result.remediation.map((rem) => (
            <div
              key={rem.id}
              className="overflow-hidden rounded-lg border border-[var(--emerald-border)]/70 bg-[var(--surface-elevated)]/40"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="rounded bg-[var(--emerald-soft)] px-1.5 py-0.5 font-mono-tech text-[10px] font-semibold uppercase text-[var(--emerald)]">
                      RECOMMENDED
                    </span>
                    <span className="font-semibold text-sm text-[var(--fg)]">{rem.title}</span>
                  </div>
                  {rem.summary && (
                    <p className="mt-1 text-xs leading-relaxed text-[var(--fg-secondary)]">{rem.summary}</p>
                  )}
                </div>
                <div className="flex items-center gap-2">
                  <span className="inline-flex items-center gap-1 rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 font-mono-tech text-[11px] text-[var(--fg-muted)]">
                    <Clock className="h-3 w-3" />~{rem.etaMinutes}m
                  </span>
                  {rem.code && (
                    <button
                      type="button"
                      onClick={() => copyText(rem.id, rem.code)}
                      className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] bg-[var(--surface)] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[var(--fg)] hover:border-[var(--accent)]"
                    >
                      {copiedKey === rem.id ? (
                        <>
                          <Check className="h-3 w-3 text-[var(--emerald)]" />
                          Copied
                        </>
                      ) : (
                        <>
                          <Copy className="h-3 w-3" />
                          Copy
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>
              {rem.code && (
                <pre className="overflow-x-auto border-t border-[var(--border)] bg-[var(--surface-code)] p-3.5 font-mono-tech text-xs leading-6 text-[#E8E6E0]">
                  <code>{rem.code}</code>
                </pre>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Full Edge Reference Playbook Tabs */}
      <div className="mt-5 border-t border-[var(--border)] pt-4">
        <div className="font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
          Edge &amp; Protocol Runbook Library
        </div>

        <div className="mt-2.5 flex flex-wrap gap-1.5 pb-3">
          {FIX_PLAYBOOKS.map((pb) => {
            const isSelected = pb.id === active.id;
            const isRecommended = pb.id === recommendedId;
            return (
              <button
                key={pb.id}
                type="button"
                onClick={() => setActiveId(pb.id)}
                className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-mono-tech text-xs font-medium transition-colors ${
                  isSelected
                    ? 'border-[var(--accent)] bg-[var(--accent-soft)] text-[var(--fg)]'
                    : 'border-[var(--border)] bg-transparent text-[var(--fg-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--fg)]'
                }`}
              >
                <span>{pb.edgeTag}</span>
                {isRecommended && (
                  <span className="rounded bg-[var(--emerald-soft)] px-1.5 py-0.5 text-[10px] font-semibold text-[var(--emerald)]">
                    EDGE
                  </span>
                )}
              </button>
            );
          })}
        </div>

        <div>
          <h4 className="font-semibold text-[var(--fg)]">{active.title}</h4>
          <p className="mt-1 text-sm leading-relaxed text-[var(--fg-secondary)]">{active.summary}</p>

          <div className="mt-3 overflow-hidden rounded-lg border border-[var(--border)] bg-[var(--surface-code)]">
            <div className="flex items-center justify-between border-b border-[#252830] px-3.5 py-2">
              <span className="font-mono-tech text-[11px] uppercase tracking-wider text-[#8C8980]">
                {active.language} · {active.edgeTag}
              </span>
              <button
                type="button"
                onClick={() => copyText('main', domainReplacedConfig)}
                className="flex items-center gap-1.5 rounded border border-[#323640] bg-[#181B20] px-2.5 py-1 font-mono-tech text-[11px] font-medium text-[#E5E3DD] transition-colors hover:border-[#4B505E] hover:text-white"
              >
                {copiedKey === 'main' ? (
                  <>
                    <Check className="h-3.5 w-3.5 text-[#10B981]" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy Fix
                  </>
                )}
              </button>
            </div>
            <pre className="overflow-x-auto p-4 font-mono-tech text-xs leading-6 text-[#E8E6E0]">
              <code>{domainReplacedConfig}</code>
            </pre>
          </div>

          {domainReplacedVerify && (
            <div className="mt-3 rounded-lg border border-[var(--border)] bg-[var(--surface-elevated)]/50 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-mono-tech text-[11px] font-semibold uppercase tracking-wider text-[var(--fg-muted)]">
                  <Terminal className="h-3.5 w-3.5" />
                  Verify After Deploy
                </div>
                <button
                  type="button"
                  onClick={() => copyText('verify', domainReplacedVerify)}
                  className="flex items-center gap-1 rounded border border-[var(--border)] bg-[var(--surface)] px-2 py-0.5 font-mono-tech text-[11px] text-[var(--fg-secondary)] hover:text-[var(--fg)]"
                >
                  {copiedKey === 'verify' ? (
                    <>
                      <Check className="h-3 w-3 text-[var(--emerald)]" />
                      Copied
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      Copy Command
                    </>
                  )}
                </button>
              </div>
              <pre className="mt-2 overflow-x-auto font-mono-tech text-xs text-[var(--fg)]">
                <code>{domainReplacedVerify}</code>
              </pre>
            </div>
          )}

          {active.caveat && (
            <p className="mt-3 text-xs leading-relaxed text-[var(--fg-muted)]">
              <strong className="font-semibold text-[var(--fg-secondary)]">Operator note:</strong> {active.caveat}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
