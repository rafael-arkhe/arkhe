'use client';

import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  HelpCircle,
  Lock,
  MinusCircle,
  XCircle,
} from 'lucide-react';
import { type ReactNode, useId } from 'react';
import { type MessageCatalog, useLocale } from '../i18n';
import {
  type CockpitCopy,
  type CockpitCopyOverrides,
  cascade,
  classifyGoalShiftParity,
  DEFAULT_COCKPIT_COPY,
  type Evidence,
  type GateBlockKind,
  type GateReason,
  type GateReasonCode,
  type GateReasonParams,
  type GateState,
  type GoalShiftParityInput,
  type GoalShiftParityState,
  type GoalShiftParityStatus,
  gateState,
  isTau,
  LAYERS,
  type LayerId,
  type ProofStep,
  type ProofVerdictDetailCode,
  type ProofVerdictReason,
  type ProofVerdictReasonCode,
  type ProofVerdictReasonParams,
  type ProofVerdictResult,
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
  GateReasonCode,
  GateReasonParams,
  GateState,
  GoalShiftParityInput,
  GoalShiftParityState,
  GoalShiftParityStatus,
  LayerId,
  ProofStep,
  ProofVerdictDetailCode,
  ProofVerdictReason,
  ProofVerdictReasonCode,
  ProofVerdictReasonParams,
  ProofVerdictResult,
  ProofVerdictStatus,
  Tau,
  TriadKind,
};
export {
  cascade,
  classifyGoalShiftParity,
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
  CONFIRMADO: 'text-ck-lemma bg-ck-lemma/10 border-ck-lemma/40',
  DERIVADO: 'text-ck-pending bg-ck-pending/10 border-ck-pending/40',
  HIPÓTESE: 'text-ck-conjecture bg-ck-conjecture/10 border-ck-conjecture/40',
  REPORTADO: 'text-ck-conjecture bg-ck-conjecture/10 border-ck-conjecture/40',
  'NÃO ENCONTRADO': 'text-ck-refuted bg-ck-refuted/10 border-ck-refuted/40',
};
const TAU_STROKE: Record<Tau, string> = {
  CONFIRMADO: 'stroke-ck-lemma',
  DERIVADO: 'stroke-ck-pending',
  HIPÓTESE: 'stroke-ck-conjecture',
  REPORTADO: 'stroke-ck-conjecture',
  'NÃO ENCONTRADO': 'stroke-ck-refuted',
};

function formatProofReason(
  verdict: ProofVerdictResult,
  cockpitCatalog: MessageCatalog['cockpit'],
): string | null {
  switch (verdict.reasonCode) {
    case 'step-failed': {
      const label = verdict.reasonParams?.stepTitle || verdict.reasonParams?.stepId || '—';
      return cockpitCatalog.proof.reasons.stepFailed(label);
    }
    case 'no-steps':
      return cockpitCatalog.proof.reasons.noSteps;
    case 'steps-missing': {
      const titles = verdict.reasonParams?.missingTitles?.filter(Boolean);
      const ids = verdict.reasonParams?.missingIds?.filter(Boolean);
      const list = titles && titles.length > 0 ? titles : ids;
      return list && list.length > 0
        ? cockpitCatalog.proof.reasons.stepsMissing(list.join(', '))
        : cockpitCatalog.proof.reasons.noSteps;
    }
    default:
      return null;
  }
}

function formatGateReason(
  gate: GateState,
  cockpitCatalog: MessageCatalog['cockpit'],
): string | null {
  const detail = gate.reasonParams?.detail;
  switch (gate.reasonCode) {
    case 'evidence-missing':
      return cockpitCatalog.gate.reasons.evidenceMissing;
    case 'incomplete':
      return detail
        ? cockpitCatalog.gate.reasons.incomplete(detail)
        : cockpitCatalog.gate.reasons.evidenceMissing;
    case 'refuted':
      return cockpitCatalog.gate.reasons.refuted(
        detail ?? cockpitCatalog.gate.reasons.evidenceMissing,
      );
    case 'pending':
      return cockpitCatalog.gate.reasons.pending(
        detail ?? cockpitCatalog.gate.reasons.evidenceMissing,
      );
    default:
      return null;
  }
}

/** Emblema de estado epistêmico ACAL. O rótulo é sempre textual; a cor apenas reforça. */
export function TauBadge({
  tau,
  degraded = false,
  children,
  copy,
  className,
  'data-testid': dataTestId,
}: {
  tau: Tau;
  degraded?: boolean;
  children?: ReactNode;
  copy?: CockpitCopyOverrides;
  className?: string;
  'data-testid'?: string;
}) {
  const { catalog } = useLocale();
  const tauPrefix = copy?.tauPrefix ?? 'τ:';
  const tauLabel = copy?.tauLabels?.[tau] ?? catalog.cockpit.tau[tau];
  const degradedLabel = copy?.tauDegradedLabel ?? catalog.cockpit.tauDegraded;
  return (
    <span
      data-testid={dataTestId}
      data-tau={tau}
      data-degraded={degraded ? 'true' : undefined}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-ck-mono text-ck-meta ${TAU_STYLE[tau]}${degraded ? ' border-dashed' : ''}${className ? ` ${className}` : ''}`}
    >
      <span className="sr-only">Status epistêmico tau: </span>
      <span aria-hidden="true">{tauPrefix}</span> {tauLabel}
      {degraded ? <span className="font-semibold text-ck-refuted">· {degradedLabel}</span> : null}
      {children ? <span className="text-ck-text-2">· {children}</span> : null}
    </span>
  );
}

const PARITY_STYLE: Record<GoalShiftParityStatus, string> = {
  PARITY_HELD: 'text-ck-lemma bg-ck-lemma/10 border-ck-lemma/40',
  FRONTIER_REGRESSION: 'text-ck-refuted bg-ck-refuted/10 border-ck-refuted/40 border-dashed',
  BASELINE_UNAVAILABLE: 'text-ck-refuted bg-ck-refuted/10 border-ck-refuted/40 border-dashed',
};

/**
 * Indicador explícito de estabilidade de paridade frente ao baseline humano sob
 * mudança dinâmica de objetivo. Fail-closed quando o baseline humano está ausente.
 */
export function GoalShiftParityIndicator({
  parity,
  copy,
  className,
}: {
  parity: GoalShiftParityInput | GoalShiftParityState | null | undefined;
  copy?: CockpitCopyOverrides;
  className?: string;
}) {
  const { catalog } = useLocale();
  const state = classifyGoalShiftParity(parity);
  const parityCatalog = catalog.cockpit.goalShiftParity;
  const isAlert = state.status !== 'PARITY_HELD';

  const statusLabel =
    state.status === 'PARITY_HELD'
      ? parityCatalog.parityHeld
      : state.status === 'FRONTIER_REGRESSION'
        ? parityCatalog.frontierRegression
        : parityCatalog.baselineUnavailable;

  const detailText =
    state.baselineScore !== null && state.currentScore !== null
      ? parityCatalog.revisionSummary(
          state.goalRevision,
          state.currentScore.toFixed(2),
          state.baselineScore.toFixed(2),
        )
      : parityCatalog.baselineUnavailableDetail(state.goalRevision);

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid={isAlert ? 'goal-shift-parity-alert' : undefined}
      data-parity-status={state.status}
      data-goal-revision={String(state.goalRevision)}
      data-degraded={state.degraded ? 'true' : undefined}
      className={`inline-flex flex-wrap items-center gap-2 rounded border px-2.5 py-1 font-ck-mono text-ck-meta ${PARITY_STYLE[state.status]}${className ? ` ${className}` : ''}`}
    >
      {isAlert ? (
        <AlertTriangle size={14} aria-hidden="true" />
      ) : (
        <CheckCircle2 size={14} aria-hidden="true" />
      )}
      <span className="font-semibold">{statusLabel}</span>
      <span className="text-ck-text-2">{detailText}</span>
      <TauBadge tau={state.tau} degraded={state.degraded} copy={copy} />
    </div>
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
  goalShiftParity,
  copy,
}: {
  kind: TriadKind;
  have: number;
  need: number;
  tau: Tau;
  detail: string;
  goalShiftParity?: GoalShiftParityInput | GoalShiftParityState | null;
  copy?: CockpitCopyOverrides;
}) {
  const { catalog } = useLocale();
  const state = triadState({ have, need, tau });
  const title = copy?.triadTitles?.[kind] ?? catalog.cockpit.triad[kind];
  const tauLabel = copy?.tauLabels?.[state.tau] ?? catalog.cockpit.tau[state.tau];
  const r = 34;
  const circumference = 2 * Math.PI * r;
  return (
    <section
      className="flex flex-col gap-3 rounded-lg border border-ck-border bg-ck-surface p-4"
      aria-label={title}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="m-0 font-ck-mono text-ck-label uppercase text-ck-muted">{title}</h3>
        {goalShiftParity !== undefined ? (
          <GoalShiftParityIndicator parity={goalShiftParity} copy={copy} />
        ) : (
          <TauBadge tau={state.tau} copy={copy} />
        )}
      </div>
      <div className="flex items-center gap-4">
        <svg
          width="84"
          height="84"
          viewBox="0 0 84 84"
          role="img"
          aria-label={catalog.cockpit.triad.gaugeAriaLabel(title, state.label, tauLabel)}
        >
          <circle cx="42" cy="42" r={r} fill="none" className="stroke-ck-track" strokeWidth="8" />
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
  const { catalog } = useLocale();
  const rows = cascade(states as Record<string, unknown>)
    .slice()
    .reverse();
  const listAriaLabel = copy?.layerStackLabel ?? catalog.cockpit.layers.listAriaLabel;
  const authorityAriaLabel = copy?.authorityLayerLabel ?? catalog.cockpit.layers.authorityAriaLabel;
  return (
    <ol className="m-0 flex list-none flex-col gap-1 p-0" aria-label={listAriaLabel}>
      {rows.map((row) => (
        <li
          key={row.id}
          className={`flex items-center gap-3 rounded border px-3 py-2 ${row.blockedBy ? 'border-dashed border-ck-refuted/40 bg-ck-canvas' : 'border-ck-border bg-ck-surface'}`}
        >
          <span className="w-8 font-ck-mono text-ck-label text-ck-muted">{row.id}</span>
          <span className={`flex-1 text-ck-body ${row.blockedBy ? 'text-ck-text-2' : ''}`}>
            {copy?.layerNames?.[row.id] ?? catalog.cockpit.layers.names[row.id]}
          </span>
          {row.authority ? (
            <Lock size={14} className="text-ck-muted" role="img" aria-label={authorityAriaLabel} />
          ) : null}
          <span role="status" aria-live="polite">
            {row.blockedBy ? (
              <span className="font-ck-mono text-ck-meta text-ck-refuted">
                {copy?.formatBlockedBy
                  ? copy.formatBlockedBy(row.blockedBy)
                  : catalog.cockpit.layers.blockedBy(row.blockedBy)}
              </span>
            ) : (
              <TauBadge tau={row.tau} copy={copy} />
            )}
          </span>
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
  const { catalog } = useLocale();
  const verdict = proofVerdict(steps);
  const verdictTau = verdict.tau;
  const verdictLabel =
    copy?.verdictLabels?.[verdict.verdict] ?? catalog.cockpit.proof.verdicts[verdict.verdict];
  const reasonText = copy?.formatProofReason
    ? verdict.reasonDetail
      ? copy.formatProofReason(verdict.reasonDetail)
      : null
    : formatProofReason(verdict, catalog.cockpit);
  const optionalBadge = copy?.optionalStepLabel ?? catalog.cockpit.proof.optionalBadge;
  return (
    <section className="rounded-lg border border-ck-border bg-ck-surface p-4">
      <div
        className={`mb-4 flex flex-wrap items-center gap-3 rounded border px-3 py-2 ${TAU_STYLE[verdictTau]}`}
        role="status"
      >
        <strong className="font-ck-mono text-ck-label">{verdictLabel}</strong>
        {reasonText ? <span className="font-ck-mono text-ck-label">{reasonText}</span> : null}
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
                  <span
                    className={`font-ck-mono text-ck-label ${glyph.className}`}
                    aria-hidden="true"
                  >
                    {glyph.text}
                  </span>
                  <span className="sr-only">{catalog.cockpit.proof.stepStatuses[status]}: </span>
                  <span className="text-ck-body">{step.title}</span>
                  {step.optional ? (
                    <span className="font-ck-mono text-ck-meta text-ck-muted">{optionalBadge}</span>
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
  const { catalog } = useLocale();
  const gate = gateState(evidence);
  const reasonId = useId();
  const reasonText = copy?.formatGateReason
    ? gate.reasonDetail
      ? copy.formatGateReason(gate.reasonDetail)
      : null
    : formatGateReason(gate, catalog.cockpit);
  const evidencePresent = copy?.evidencePresentLabel ?? catalog.cockpit.gate.evidencePresent;
  return (
    <div
      className={`flex flex-wrap items-center gap-3 rounded-lg border p-3 ${gate.enabled ? 'border-ck-lemma/40 bg-ck-lemma/5' : 'border-ck-refuted/40 bg-ck-refuted/5'}`}
    >
      <button
        type="button"
        disabled={!gate.enabled}
        onClick={gate.enabled ? onAction : undefined}
        aria-describedby={reasonText ? reasonId : undefined}
        className={`inline-flex min-h-[44px] items-center gap-2 rounded border px-4 font-ck-mono text-ck-label ${gate.enabled ? 'border-ck-lemma bg-ck-lemma/15 text-ck-lemma' : 'border-ck-border bg-ck-canvas text-ck-muted'}`}
      >
        {gate.enabled ? (
          <CheckCircle2 size={16} aria-hidden="true" />
        ) : (
          <Lock size={16} aria-hidden="true" />
        )}
        {label}
      </button>
      <div role="status" aria-live="polite">
        {reasonText ? (
          <code id={reasonId} className="font-ck-mono text-ck-label text-ck-refuted">
            {reasonText}
          </code>
        ) : (
          <span className="inline-flex items-center gap-1 font-ck-mono text-ck-meta text-ck-muted">
            <HelpCircle size={12} aria-hidden="true" />
            {evidencePresent}
          </span>
        )}
      </div>
    </div>
  );
}
