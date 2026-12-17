'use client';

import { CheckCircle2, CircleDashed, HelpCircle, Lock, MinusCircle, XCircle } from 'lucide-react';
import { type ReactNode, useId } from 'react';
import {
  type CockpitCopy,
  type CockpitCopyOverrides,
  cascade,
  DEFAULT_COCKPIT_COPY,
  type Evidence,
  type GateBlockKind,
  type GateReason,
  gateState,
  isTau,
  LAYERS,
  type ProofStep,
  type ProofVerdictReason,
  type ProofVerdictReasonCode,
  type ProofVerdictStatus,
  proofVerdict,
  resolveCockpitCopy,
  TAU,
  type Tau,
  type TriadKind,
  triadState,
} from './rules';

export type {
  CockpitCopy,
  CockpitCopyOverrides,
  Evidence,
  GateBlockKind,
  GateReason,
  ProofStep,
  ProofVerdictReason,
  ProofVerdictReasonCode,
  ProofVerdictStatus,
  Tau,
  TriadKind,
};
export {
  cascade,
  DEFAULT_COCKPIT_COPY,
  gateState,
  isTau,
  LAYERS,
  proofVerdict,
  resolveCockpitCopy,
  TAU,
  triadState,
};

const TAU_STYLE: Record<Tau, string> = {
  LEMMA: 'text-ck-lemma bg-ck-lemma/10 border-ck-lemma/40',
  CONJECTURE: 'text-ck-conjecture bg-ck-conjecture/10 border-ck-conjecture/40',
  REFUTED: 'text-ck-refuted bg-ck-refuted/10 border-ck-refuted/40',
  PENDING: 'text-ck-pending bg-ck-pending/10 border-ck-pending/40',
};
const TAU_STROKE: Record<Tau, string> = {
  LEMMA: 'stroke-ck-lemma',
  CONJECTURE: 'stroke-ck-conjecture',
  REFUTED: 'stroke-ck-refuted',
  PENDING: 'stroke-ck-pending',
};

/** Emblema de estado epistêmico. O rótulo é sempre textual; a cor apenas reforça. */
export function TauBadge({
  tau,
  children,
  copy,
}: {
  tau: Tau;
  children?: ReactNode;
  copy?: CockpitCopyOverrides;
}) {
  const resolved = resolveCockpitCopy(copy);
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-ck-mono text-ck-meta ${TAU_STYLE[tau]}`}
    >
      {resolved.tauPrefix} {resolved.tauLabels[tau]}
      {children ? <span className="text-ck-text-2">· {children}</span> : null}
    </span>
  );
}

/**
 * Uma das três garantias independentes (integridade, autoridade, disponibilidade).
 */
export function TriadGauge({
  kind,
  have,
  need,
  tau,
  detail,
  copy,
}: {
  kind: TriadKind;
  have: number;
  need: number;
  tau: Tau;
  detail: string;
  copy?: CockpitCopyOverrides;
}) {
  const resolved = resolveCockpitCopy(copy);
  const title = resolved.triadTitles[kind];
  const state = triadState({ have, need, tau });
  const r = 34;
  const circumference = 2 * Math.PI * r;
  return (
    <section
      className="flex flex-col gap-3 rounded-lg border border-ck-border bg-ck-surface p-4"
      aria-label={title}
    >
      <div className="flex items-center justify-between gap-2">
        <h3 className="m-0 font-ck-mono text-ck-label uppercase text-ck-muted">{title}</h3>
        <TauBadge tau={state.tau} copy={copy} />
      </div>
      <div className="flex items-center gap-4">
        <svg
          width="84"
          height="84"
          viewBox="0 0 84 84"
          role="img"
          aria-label={`${title} ${state.label}, ${resolved.tauLabels[state.tau]}`}
        >
          <circle cx="42" cy="42" r={r} fill="none" className="stroke-ck-border" strokeWidth="8" />
          <circle
            cx="42"
            cy="42"
            r={r}
            fill="none"
            className={TAU_STROKE[state.tau]}
            strokeWidth="8"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={circumference * (1 - state.fraction)}
            transform="rotate(-90 42 42)"
          />
          <text
            x="42"
            y="47"
            textAnchor="middle"
            className="fill-ck-text font-ck-mono"
            fontSize={state.label.length > 5 ? 12 : 16}
          >
            {state.label}
          </text>
        </svg>
        <p className="m-0 text-ck-body">{detail}</p>
      </div>
    </section>
  );
}

/** Pilha L0–L9 com nomes canônicos. Camada refutada bloqueia todas as superiores. */
export function LayerStack({
  states,
  copy,
}: {
  states: Partial<Record<string, Tau>>;
  copy?: CockpitCopyOverrides;
}) {
  const resolved = resolveCockpitCopy(copy);
  const rows = cascade(states as Record<string, unknown>)
    .slice()
    .reverse();
  return (
    <ol className="m-0 flex list-none flex-col gap-1 p-0" aria-label={resolved.layerStackLabel}>
      {rows.map((row) => (
        <li
          key={row.id}
          className={`flex items-center gap-3 rounded border px-3 py-2 ${row.blockedBy ? 'border-dashed border-ck-refuted/40 bg-ck-canvas' : 'border-ck-border bg-ck-surface'}`}
        >
          <span className="w-8 font-ck-mono text-ck-label text-ck-muted">{row.id}</span>
          <span className={`flex-1 text-ck-body ${row.blockedBy ? 'text-ck-text-2' : ''}`}>
            {resolved.layerNames[row.id] ?? row.name}
          </span>
          {row.authority ? (
            <Lock
              size={14}
              className="text-ck-muted"
              role="img"
              aria-label={resolved.authorityLayerLabel}
            />
          ) : null}
          {row.blockedBy ? (
            <span className="font-ck-mono text-ck-meta text-ck-refuted">
              {resolved.formatBlockedBy(row.blockedBy)}
            </span>
          ) : (
            <TauBadge tau={row.tau} copy={copy} />
          )}
        </li>
      ))}
    </ol>
  );
}

const STEP_GLYPH = {
  pass: { Icon: CheckCircle2, text: '[✔]', className: 'text-ck-lemma' },
  fail: { Icon: XCircle, text: '[✗]', className: 'text-ck-refuted' },
  pending: { Icon: CircleDashed, text: '[ ]', className: 'text-ck-pending' },
  skipped: { Icon: MinusCircle, text: '[–]', className: 'text-ck-muted' },
} as const;

/** Etapas de verificação com veredito derivado; etapas desconhecidas permanecem pendentes. */
export function ProofStepTree({
  steps,
  copy,
}: {
  steps: ProofStep[];
  copy?: CockpitCopyOverrides;
}) {
  const resolved = resolveCockpitCopy(copy);
  const verdict = proofVerdict(steps);
  const verdictTau = verdict.tau;
  const formattedReason = verdict.reasonDetail
    ? resolved.formatProofReason(verdict.reasonDetail)
    : null;
  return (
    <section className="rounded-lg border border-ck-border bg-ck-surface p-4">
      <div
        className={`mb-4 flex flex-wrap items-center gap-3 rounded border px-3 py-2 ${TAU_STYLE[verdictTau]}`}
        role="status"
      >
        <strong className="font-ck-mono text-ck-label">
          {resolved.verdictLabels[verdict.verdict]}
        </strong>
        {formattedReason ? (
          <code className="font-ck-mono text-ck-label">{formattedReason}</code>
        ) : null}
      </div>
      <ol className="m-0 flex list-none flex-col gap-2 p-0">
        {steps.map((step) => {
          const status = (
            step.status in STEP_GLYPH ? step.status : 'pending'
          ) as keyof typeof STEP_GLYPH;
          const glyph = STEP_GLYPH[status];
          return (
            <li
              key={step.id}
              className="flex gap-3 rounded border border-ck-border bg-ck-elevated px-3 py-2"
            >
              <glyph.Icon size={16} className={`mt-0.5 ${glyph.className}`} aria-hidden="true" />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-baseline gap-2">
                  <span className={`font-ck-mono text-ck-label ${glyph.className}`}>
                    {glyph.text}
                  </span>
                  <span className="text-ck-body">{step.title}</span>
                  {step.optional ? (
                    <span className="font-ck-mono text-ck-meta text-ck-muted">
                      {resolved.optionalStepLabel}
                    </span>
                  ) : null}
                </div>
                {step.detail ? (
                  <p className="m-0 mt-1 break-all font-ck-mono text-ck-label">{step.detail}</p>
                ) : null}
              </div>
            </li>
          );
        })}
      </ol>
    </section>
  );
}

/**
 * Ação habilitada apenas com evidência `{ ok: true }`. Caso contrário, permanece
 * desabilitada e exibe o motivo tipado. Sem bypass por design.
 */
export function FailClosedGate({
  label,
  evidence,
  onAction,
  copy,
}: {
  label: string;
  evidence: Evidence | null | undefined;
  onAction: () => void;
  copy?: CockpitCopyOverrides;
}) {
  const resolved = resolveCockpitCopy(copy);
  const gate = gateState(evidence);
  const reasonId = useId();
  const formattedReason = gate.reasonDetail ? resolved.formatGateReason(gate.reasonDetail) : null;
  return (
    <div
      className={`flex flex-wrap items-center gap-3 rounded-lg border p-3 ${gate.enabled ? 'border-ck-lemma/40 bg-ck-lemma/5' : 'border-ck-refuted/40 bg-ck-refuted/5'}`}
    >
      <button
        type="button"
        disabled={!gate.enabled}
        onClick={gate.enabled ? onAction : undefined}
        aria-describedby={formattedReason ? reasonId : undefined}
        className={`inline-flex min-h-[44px] items-center gap-2 rounded border px-4 font-ck-mono text-ck-label ${gate.enabled ? 'border-ck-lemma bg-ck-lemma/15 text-ck-lemma' : 'border-ck-border bg-ck-canvas text-ck-muted'}`}
      >
        {gate.enabled ? (
          <CheckCircle2 size={16} aria-hidden="true" />
        ) : (
          <Lock size={16} aria-hidden="true" />
        )}
        {label}
      </button>
      {formattedReason ? (
        <code id={reasonId} className="font-ck-mono text-ck-label text-ck-refuted">
          {formattedReason}
        </code>
      ) : (
        <span className="inline-flex items-center gap-1 font-ck-mono text-ck-meta text-ck-muted">
          <HelpCircle size={12} aria-hidden="true" />
          {resolved.evidencePresentLabel}
        </span>
      )}
    </div>
  );
}
