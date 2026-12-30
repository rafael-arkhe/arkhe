'use client';

import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  HelpCircle,
  Lock,
  MinusCircle,
  RefreshCw,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { type ReactNode, useId } from 'react';
import { type I18nCatalog, useLocale } from '../i18n';
import {
  type EpistemicTauBadgeTone,
  type EpistemicTauRecord,
  type EpistemicTauState,
  mapEpistemicStateToCanonicalTau,
  resolveEpistemicTauDescriptor,
} from './epistemic-tau';
import {
  COCKPIT_OOD_OPERATIONAL_MODES,
  type CockpitCopy,
  type CockpitCopyOverrides,
  type CockpitOodModeDescriptor,
  type CockpitOodOperationalMode,
  cascade,
  classifyGoalShiftParity,
  DEFAULT_COCKPIT_COPY,
  describeCockpitOodOperationalMode,
  type Evidence,
  effectiveTauForOperationalMode,
  type GateBlockKind,
  type GateReason,
  type GateReasonCode,
  type GateReasonParams,
  type GateState,
  type GateStateOptions,
  type GoalShiftParityInput,
  type GoalShiftParityState,
  type GoalShiftParityStatus,
  gateState,
  isCockpitOodOperationalMode,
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
  resolveCockpitOodOperationalMode,
  TAU,
  type Tau,
  type TriadKind,
  triadState,
} from './rules';

export {
  CANONICAL_TAU_LABELS,
  type CanonicalTauLabel,
  createEpistemicTauRecord,
  createUsfStudioEpistemicRecord,
  EPISTEMIC_STATE_TO_CANONICAL_TAU,
  EPISTEMIC_TAU_DESCRIPTORS_PT_BR,
  EPISTEMIC_TAU_LABELS_PT_BR,
  EPISTEMIC_TAU_STATES,
  type EpistemicTauBadgeTone,
  type EpistemicTauDescriptor,
  type EpistemicTauLiveRegionProps,
  type EpistemicTauPillClass,
  type EpistemicTauProvenance,
  type EpistemicTauRecord,
  type EpistemicTauState,
  isCanonicalNonPlaceholderSha256Digest,
  isCanonicalTauLabel,
  isEpistemicTauState,
  isPlaceholderSha256Digest,
  mapEpistemicStateToCanonicalTau,
  resolveEpistemicTauDescriptor,
  type UsfStudioEpistemicInput,
} from './epistemic-tau';
export type {
  CockpitCopy,
  CockpitCopyOverrides,
  CockpitOodModeDescriptor,
  CockpitOodOperationalMode,
  Evidence,
  GateBlockKind,
  GateReason,
  GateReasonCode,
  GateReasonParams,
  GateState,
  GateStateOptions,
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
  COCKPIT_OOD_OPERATIONAL_MODES,
  cascade,
  classifyGoalShiftParity,
  DEFAULT_COCKPIT_COPY,
  describeCockpitOodOperationalMode,
  effectiveTauForOperationalMode,
  gateState,
  isCockpitOodOperationalMode,
  isTau,
  LAYERS,
  proofVerdict,
  resolveCockpitCopy,
  resolveCockpitOodOperationalMode,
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
  cockpitCatalog: I18nCatalog['cockpit'],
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

function formatGateReason(gate: GateState, cockpitCatalog: I18nCatalog['cockpit']): string | null {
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
    case 'ood-hold':
      return cockpitCatalog.gate.reasons.oodHold;
    default:
      return null;
  }
}

const OOD_MODE_BADGE_STYLE: Record<CockpitOodOperationalMode, string> = {
  nominal: 'text-ck-lemma',
  'ood-hold': 'text-ck-refuted',
  recovering: 'text-ck-conjecture',
};

const OOD_BANNER_STYLE: Record<CockpitOodOperationalMode, string> = {
  nominal: 'border-ck-lemma/40 bg-ck-lemma/10 text-ck-text',
  'ood-hold': 'border-dashed border-ck-refuted/60 bg-ck-refuted/10 text-ck-text',
  recovering: 'border-dashed border-ck-conjecture/60 bg-ck-conjecture/10 text-ck-text',
};

const EPISTEMIC_TAU_BADGE_STYLE: Readonly<Record<EpistemicTauBadgeTone, string>> = {
  verified: 'border-status-verified-fg bg-status-verified-bg text-status-verified-fg',
  warning: 'border-status-partial-fg bg-status-partial-bg text-status-partial-fg',
  pending: 'border-border-control bg-status-pending-bg text-status-pending-fg',
  error: 'border-status-error-fg bg-status-error-bg text-status-error-fg',
};

export interface EpistemicTauBadgeProps {
  readonly state?: EpistemicTauState;
  readonly record?: EpistemicTauRecord | null;
  readonly liveRegion?: boolean;
  readonly compact?: boolean;
  readonly className?: string;
  readonly 'data-testid'?: string;
}

/**
 * Emblema acessível do estado epistêmico canônico `τ` (`CONFIRMADO | REPORTADO |
 * DERIVADO | HIPÓTESE | NÃO ENCONTRADO`) em `pt-BR`.
 *
 * Cumpre WCAG 2.2 SC 1.4.1 (texto explícito), SC 1.4.3 (>= 4.5:1) e SC 1.4.11
 * (>= 3:1) nos temas claro e escuro via tokens `--status-*`, além de SC 4.1.3
 * quando `liveRegion` está ativo.
 */
export function EpistemicTauBadge({
  state,
  record,
  liveRegion = false,
  compact = false,
  className,
  'data-testid': dataTestId,
}: EpistemicTauBadgeProps) {
  const effectiveState = record ? record.state : state;
  const descriptor = resolveEpistemicTauDescriptor(effectiveState);
  const canonicalTau = mapEpistemicStateToCanonicalTau(descriptor.state);
  const liveProps = liveRegion ? descriptor.liveRegion : undefined;
  const paddingClass = compact ? 'px-2 py-0.5 text-[0.6875rem]' : 'px-2.5 py-0.5 text-xs';
  const borderStyleClass = descriptor.state === 'VERIFICADO' ? '' : 'border-dashed';

  return (
    <span
      data-slot="epistemic-tau-badge"
      data-testid={dataTestId}
      data-epistemic-tau={descriptor.state}
      data-tau={canonicalTau}
      data-epistemic-source={record?.provenance.source}
      data-promotion-blocked={descriptor.blocksPromotion ? 'true' : 'false'}
      className={`inline-flex max-w-full items-center gap-1.5 rounded-full border font-mono font-medium whitespace-normal break-words ${paddingClass} ${EPISTEMIC_TAU_BADGE_STYLE[descriptor.tone]} ${borderStyleClass}${className ? ` ${className}` : ''}`}
      {...liveProps}
    >
      <span className="sr-only">Estado epistêmico tau: </span>
      <span aria-hidden="true">τ:</span>
      <span>{descriptor.labelPtBr}</span>
    </span>
  );
}

/** Emblema de estado epistêmico ACAL com modo operacional graduado (Nominal | OOD-HOLD | Recuperando). */
export function TauBadge({
  tau,
  operationalMode,
  degraded,
  children,
  copy,
  className,
  'data-testid': dataTestId,
}: {
  tau: Tau;
  operationalMode?: CockpitOodOperationalMode;
  /** @deprecated Prefira `operationalMode` (`'nominal' | 'ood-hold' | 'recovering'`). */
  degraded?: boolean;
  children?: ReactNode;
  copy?: CockpitCopyOverrides;
  className?: string;
  'data-testid'?: string;
}) {
  const { catalog } = useLocale();
  const resolvedMode = resolveCockpitOodOperationalMode(operationalMode, degraded);
  const effectiveTau = effectiveTauForOperationalMode(tau, resolvedMode);
  const isNonNominal = resolvedMode !== 'nominal';
  const showModeLabel = operationalMode !== undefined || isNonNominal;
  const showLegacyDegradedLabel = degraded === true && operationalMode === undefined;
  const tauPrefix = copy?.tauPrefix ?? 'τ:';
  const tauLabel = copy?.tauLabels?.[effectiveTau] ?? catalog.cockpit.tau[effectiveTau];
  const modeLabel =
    copy?.oodModeLabels?.[resolvedMode] ?? catalog.cockpit.oodMode.labels[resolvedMode];
  const degradedLabel = copy?.tauDegradedLabel ?? catalog.cockpit.tauDegraded;
  return (
    <span
      data-testid={dataTestId}
      data-tau={effectiveTau}
      data-operational-mode={resolvedMode}
      data-degraded={isNonNominal ? 'true' : undefined}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-ck-mono text-ck-meta ${TAU_STYLE[effectiveTau]}${isNonNominal ? ' border-dashed' : ''}${className ? ` ${className}` : ''}`}
    >
      <span className="sr-only">{catalog.cockpit.tauSrOnlyPrefix} </span>
      <span aria-hidden="true">{tauPrefix}</span> {tauLabel}
      {showModeLabel ? (
        <span className={`font-semibold ${OOD_MODE_BADGE_STYLE[resolvedMode]}`}>· {modeLabel}</span>
      ) : null}
      {showLegacyDegradedLabel ? (
        <span className="font-semibold text-ck-refuted">· {degradedLabel}</span>
      ) : null}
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
 * Banner de orientação honesta para o modo operacional do Cockpit (`Nominal | OOD-HOLD | Recuperando`).
 * Em `ood-hold`, informa que ações autônomas foram pausadas fora do envelope validado e lista passos
 * de verificação/recuperação. Em `recovering`, exibe estado intermediário sem simular `CONFIRMADO`.
 */
export function OodOperationalBanner({
  mode,
  tau = 'CONFIRMADO',
  copy,
  className,
  'data-testid': dataTestId,
}: {
  mode: CockpitOodOperationalMode;
  tau?: Tau;
  copy?: CockpitCopyOverrides;
  className?: string;
  'data-testid'?: string;
}) {
  const { catalog } = useLocale();
  const resolvedMode = resolveCockpitOodOperationalMode(mode);
  const effectiveTau = effectiveTauForOperationalMode(tau, resolvedMode);
  const descriptor = describeCockpitOodOperationalMode(resolvedMode);
  const oodCatalog = catalog.cockpit.oodMode;
  const modeLabel = copy?.oodModeLabels?.[resolvedMode] ?? oodCatalog.labels[resolvedMode];

  const title =
    resolvedMode === 'ood-hold'
      ? oodCatalog.oodHoldTitle
      : resolvedMode === 'recovering'
        ? oodCatalog.recoveringTitle
        : modeLabel;
  const summary =
    resolvedMode === 'ood-hold'
      ? oodCatalog.oodHoldSummary
      : resolvedMode === 'recovering'
        ? oodCatalog.recoveringSummary
        : oodCatalog.nominalSummary;
  const stepsHeading =
    resolvedMode === 'ood-hold'
      ? oodCatalog.oodHoldStepsHeading
      : resolvedMode === 'recovering'
        ? oodCatalog.recoveringStepsHeading
        : null;
  const steps =
    resolvedMode === 'ood-hold'
      ? oodCatalog.oodHoldSteps
      : resolvedMode === 'recovering'
        ? oodCatalog.recoveringSteps
        : descriptor.recoverySteps;

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid={dataTestId}
      data-operational-mode={resolvedMode}
      data-blocks-actions={descriptor.blocksAutonomousActions ? 'true' : 'false'}
      className={`flex flex-col gap-2 rounded-lg border p-4 ${OOD_BANNER_STYLE[resolvedMode]}${className ? ` ${className}` : ''}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {resolvedMode === 'nominal' ? (
            <CheckCircle2 size={16} className="text-ck-lemma" aria-hidden="true" />
          ) : resolvedMode === 'ood-hold' ? (
            <AlertTriangle size={16} className="text-ck-refuted" aria-hidden="true" />
          ) : (
            <RefreshCw size={16} className="text-ck-conjecture" aria-hidden="true" />
          )}
          <strong className={`font-ck-mono text-ck-label ${OOD_MODE_BADGE_STYLE[resolvedMode]}`}>
            {title}
          </strong>
        </div>
        <TauBadge tau={effectiveTau} operationalMode={resolvedMode} copy={copy} />
      </div>
      <p className="m-0 text-ck-body">{summary}</p>
      {stepsHeading && steps.length > 0 ? (
        <div className="mt-1 flex flex-col gap-1">
          <span className="font-ck-mono text-ck-meta text-ck-muted">{stepsHeading}</span>
          <ol className="m-0 list-decimal pl-5 text-ck-body">
            {steps.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
        </div>
      ) : null}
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
            <>
              <Lock size={14} className="text-ck-muted" aria-hidden="true" />
              <span className="sr-only">{authorityAriaLabel}</span>
            </>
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

export interface RuleShiftAlertState {
  readonly fromRule: string;
  readonly toRule: string;
  readonly tau?: Tau;
}

export interface RuleShiftAlertProps extends RuleShiftAlertState {
  readonly active?: boolean;
  readonly copy?: CockpitCopyOverrides;
  readonly className?: string;
  readonly 'data-testid'?: string;
}

/** Alerta fail-closed para transição de regra em tempo real no cockpit. */
export function RuleShiftAlert({
  active = true,
  fromRule,
  toRule,
  tau = 'HIPÓTESE',
  copy,
  className,
  'data-testid': dataTestId = 'cockpit-rule-shift-alert',
}: RuleShiftAlertProps) {
  const { catalog } = useLocale();
  if (!active) return null;
  const fromLabel = fromRule.trim() || '—';
  const toLabel = toRule.trim() || '—';
  return (
    <section
      role="alert"
      aria-live="assertive"
      aria-label={catalog.cockpit.ruleShift.ariaLabel}
      data-testid={dataTestId}
      className={`flex flex-col gap-2 rounded-lg border border-ck-refuted/40 bg-ck-refuted/5 p-3${className ? ` ${className}` : ''}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-2 font-ck-mono text-ck-label font-semibold text-ck-refuted">
          <AlertTriangle size={16} aria-hidden="true" />
          <span>{catalog.cockpit.ruleShift.badge}</span>
        </div>
        <TauBadge tau={tau} degraded copy={copy} />
      </div>
      <p className="m-0 font-ck-mono text-ck-label font-semibold text-ck-text">
        {catalog.cockpit.ruleShift.title}
      </p>
      <p className="m-0 text-ck-body text-ck-text-2">
        {catalog.cockpit.ruleShift.summary(fromLabel, toLabel)}
      </p>
      <p className="m-0 font-ck-mono text-ck-meta text-ck-muted">
        {catalog.cockpit.ruleShift.holdNotice}
      </p>
    </section>
  );
}

export interface CalibratedAbstentionState {
  readonly reason?: string | null;
  readonly tau?: Tau;
}

export interface CalibratedAbstentionAlertProps extends CalibratedAbstentionState {
  readonly active?: boolean;
  readonly copy?: CockpitCopyOverrides;
  readonly className?: string;
  readonly 'data-testid'?: string;
}

/** Alerta observacional de abstenção calibrada sob incerteza fora do envelope. */
export function CalibratedAbstentionAlert({
  active = true,
  reason,
  tau = 'HIPÓTESE',
  copy,
  className,
  'data-testid': dataTestId = 'cockpit-abstention-alert',
}: CalibratedAbstentionAlertProps) {
  const { catalog } = useLocale();
  if (!active) return null;
  const resolvedReason = reason?.trim() || catalog.cockpit.abstention.defaultReason;
  return (
    <section
      role="status"
      aria-live="polite"
      aria-label={catalog.cockpit.abstention.ariaLabel}
      data-testid={dataTestId}
      className={`flex flex-col gap-2 rounded-lg border border-ck-conjecture/40 bg-ck-conjecture/5 p-3${className ? ` ${className}` : ''}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex items-center gap-2 font-ck-mono text-ck-label font-semibold text-ck-conjecture">
          <ShieldAlert size={16} aria-hidden="true" />
          <span>{catalog.cockpit.abstention.badge}</span>
        </div>
        <TauBadge tau={tau} copy={copy} />
      </div>
      <p className="m-0 font-ck-mono text-ck-label font-semibold text-ck-text">
        {catalog.cockpit.abstention.title}
      </p>
      <p className="m-0 text-ck-body text-ck-text-2">
        {catalog.cockpit.abstention.summary(resolvedReason)}
      </p>
      <p className="m-0 font-ck-mono text-ck-meta text-ck-muted">
        {catalog.cockpit.abstention.epistemicNotice}
      </p>
    </section>
  );
}

/**
 * Ação habilitada apenas com evidência `{ ok: true }` e sem transição de regra
 * ou abstenção calibrada ativa. Caso contrário, permanece desabilitada e exibe
 * o motivo tipado. Sem bypass por design.
 */
export function FailClosedGate({
  label,
  evidence,
  operationalMode,
  onAction,
  copy,
  ruleShift,
  abstention,
}: {
  label: string;
  evidence: Evidence | null | undefined;
  operationalMode?: CockpitOodOperationalMode;
  onAction: () => void;
  copy?: CockpitCopyOverrides;
  ruleShift?: RuleShiftAlertState | null;
  abstention?: CalibratedAbstentionState | null;
}) {
  const { catalog } = useLocale();
  const resolvedMode = resolveCockpitOodOperationalMode(operationalMode);
  const gate = gateState(evidence, { operationalMode: resolvedMode });
  const reasonId = useId();
  const blockedByFrontier = Boolean(ruleShift || abstention);
  const effectiveEnabled = gate.enabled && !blockedByFrontier;
  const reasonText =
    gate.reasonCode === 'ood-hold' && copy?.oodHoldGateReason
      ? copy.oodHoldGateReason
      : copy?.formatGateReason
        ? gate.reasonDetail
          ? copy.formatGateReason(gate.reasonDetail)
          : null
        : formatGateReason(gate, catalog.cockpit);
  const frontierReason = ruleShift
    ? catalog.cockpit.ruleShift.title
    : abstention
      ? catalog.cockpit.abstention.title
      : null;
  const displayedReason = frontierReason ?? reasonText;
  const evidencePresent = copy?.evidencePresentLabel ?? catalog.cockpit.gate.evidencePresent;
  return (
    <div className="flex flex-col gap-3" data-operational-mode={resolvedMode}>
      <div
        className={`flex flex-wrap items-center gap-3 rounded-lg border p-3 ${effectiveEnabled ? 'border-ck-lemma/40 bg-ck-lemma/5' : 'border-ck-refuted/40 bg-ck-refuted/5'}`}
      >
        <button
          type="button"
          disabled={!effectiveEnabled}
          onClick={effectiveEnabled ? onAction : undefined}
          aria-describedby={displayedReason ? reasonId : undefined}
          className={`inline-flex min-h-[44px] items-center gap-2 rounded border px-4 font-ck-mono text-ck-label ${effectiveEnabled ? 'border-ck-lemma bg-ck-lemma/15 text-ck-lemma' : 'border-ck-border bg-ck-canvas text-ck-muted'}`}
        >
          {effectiveEnabled ? (
            <CheckCircle2 size={16} aria-hidden="true" />
          ) : (
            <Lock size={16} aria-hidden="true" />
          )}
          {label}
        </button>
        <div role="status" aria-live="polite">
          {displayedReason ? (
            <code id={reasonId} className="font-ck-mono text-ck-label text-ck-refuted">
              {displayedReason}
            </code>
          ) : (
            <span className="inline-flex items-center gap-1 font-ck-mono text-ck-meta text-ck-muted">
              <HelpCircle size={12} aria-hidden="true" />
              {evidencePresent}
            </span>
          )}
        </div>
      </div>
      {ruleShift ? (
        <RuleShiftAlert
          fromRule={ruleShift.fromRule}
          toRule={ruleShift.toRule}
          tau={ruleShift.tau}
          copy={copy}
        />
      ) : null}
      {abstention ? (
        <CalibratedAbstentionAlert reason={abstention.reason} tau={abstention.tau} copy={copy} />
      ) : null}
    </div>
  );
}
