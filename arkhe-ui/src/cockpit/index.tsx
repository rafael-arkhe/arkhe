'use client';

import {
  AlertTriangle,
  CheckCircle2,
  CircleDashed,
  HelpCircle,
  Lock,
  MinusCircle,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import { type ReactNode, useId } from 'react';
import { type I18nCatalog, useLocale } from '../i18n';
import {
  type CockpitCopy,
  type CockpitCopyOverrides,
  cascade,
  DEFAULT_COCKPIT_COPY,
  type Evidence,
  type GateBlockKind,
  type GateReason,
  type GateReasonCode,
  type GateReasonParams,
  type GateState,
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
      <span className="sr-only">{catalog.cockpit.tauSrOnlyPrefix} </span>
      <span aria-hidden="true">{tauPrefix}</span> {tauLabel}
      {degraded ? <span className="font-semibold text-ck-refuted">· {degradedLabel}</span> : null}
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
  onAction,
  copy,
  ruleShift,
  abstention,
}: {
  label: string;
  evidence: Evidence | null | undefined;
  onAction: () => void;
  copy?: CockpitCopyOverrides;
  ruleShift?: RuleShiftAlertState | null;
  abstention?: CalibratedAbstentionState | null;
}) {
  const { catalog } = useLocale();
  const gate = gateState(evidence);
  const reasonId = useId();
  const blockedByFrontier = Boolean(ruleShift || abstention);
  const effectiveEnabled = gate.enabled && !blockedByFrontier;
  const reasonText = copy?.formatGateReason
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
    <div className="flex flex-col gap-3">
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
