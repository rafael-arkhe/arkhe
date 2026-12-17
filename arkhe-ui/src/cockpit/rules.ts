// Regras puras de apresentação para os componentes de cockpit do Arkhe.
// Fail-closed: qualquer evidência ausente ou malformada bloqueia a ação.

export const TAU = Object.freeze(['LEMMA', 'CONJECTURE', 'REFUTED', 'PENDING'] as const);
export type Tau = (typeof TAU)[number];

export type LayerId = 'L0' | 'L1' | 'L2' | 'L3' | 'L4' | 'L5' | 'L6' | 'L7' | 'L8' | 'L9';

export interface LayerDefinition {
  readonly id: LayerId;
  readonly name: string;
  readonly authority: boolean;
}

export interface LayerRow extends LayerDefinition {
  readonly tau: Tau;
  readonly blockedBy: LayerId | null;
}

export type ProofStepStatus = 'pass' | 'fail' | 'pending' | 'skipped';

export interface ProofStep {
  readonly id: string;
  readonly title: string;
  readonly status: ProofStepStatus | string;
  readonly detail?: string;
  readonly optional?: boolean;
}

export type ProofVerdictReasonCode = 'step-failed' | 'no-steps' | 'steps-missing';

export interface ProofVerdictReasonParams {
  readonly stepId?: string;
  readonly stepTitle?: string;
  readonly missingIds?: readonly string[];
  readonly missingTitles?: readonly string[];
}

export interface ProofVerdictResult {
  readonly verdict: 'Verified' | 'Rejected' | 'Incomplete';
  readonly tau: Tau;
  readonly reason: string | null;
  readonly reasonCode: ProofVerdictReasonCode | null;
  readonly reasonParams: ProofVerdictReasonParams | null;
}

export interface Evidence {
  readonly ok: boolean;
  readonly kind?: 'Incomplete' | 'Refuted' | 'Pending' | string;
  readonly detail?: string;
}

export type GateReasonCode = 'evidence-missing' | 'incomplete' | 'refuted' | 'pending';

export interface GateReasonParams {
  readonly detail?: string;
}

export interface GateState {
  readonly enabled: boolean;
  readonly reason: string | null;
  readonly reasonCode: GateReasonCode | null;
  readonly reasonParams: GateReasonParams | null;
}

export interface TriadState {
  readonly tau: Tau;
  readonly fraction: number;
  readonly label: string;
}

/** Camadas canônicas L0–L9; L2 e L3 detêm autoridade. */
export const LAYERS: readonly LayerDefinition[] = Object.freeze([
  { id: 'L0', name: 'Base de execução e cadeia de suprimento', authority: false },
  { id: 'L1', name: 'Primitivas canônicas', authority: false },
  { id: 'L2', name: 'Kernel (TCB)', authority: true },
  { id: 'L3', name: 'Governança', authority: true },
  { id: 'L4', name: 'Evidência', authority: false },
  { id: 'L5', name: 'Verificação pura', authority: false },
  { id: 'L6', name: 'Cognição', authority: false },
  { id: 'L7', name: 'Trabalho e orquestração', authority: false },
  { id: 'L8', name: 'Distribuição', authority: false },
  { id: 'L9', name: 'Interfaces e descoberta', authority: false },
]);

export function isTau(value: unknown): value is Tau {
  return typeof value === 'string' && (TAU as readonly string[]).includes(value);
}

/**
 * Estado por camada. Uma camada refutada bloqueia todas as camadas acima dela;
 * estados ausentes ou desconhecidos são tratados como PENDING, nunca LEMMA.
 */
export function cascade(states: Record<string, unknown> = {}): LayerRow[] {
  let blockedBy: LayerId | null = null;
  return LAYERS.map((layer) => {
    const raw = states[layer.id];
    const tau: Tau = isTau(raw) ? raw : 'PENDING';
    const row: LayerRow = { ...layer, tau, blockedBy };
    if (!blockedBy && tau === 'REFUTED') blockedBy = layer.id;
    return row;
  });
}

const STEP_STATUS: readonly string[] = ['pass', 'fail', 'pending', 'skipped'];

/**
 * Veredito sobre etapas de verificação. Qualquer falha rejeita; qualquer etapa
 * obrigatória não aprovada deixa o resultado incompleto; lista vazia é incompleta.
 */
export function proofVerdict(steps: readonly ProofStep[] = []): ProofVerdictResult {
  const normalized = steps.map((step) => ({
    ...step,
    status: STEP_STATUS.includes(step.status) ? step.status : 'pending',
  }));
  const failed = normalized.find((s) => s.status === 'fail');
  if (failed) {
    return {
      verdict: 'Rejected',
      tau: 'REFUTED',
      reason: `Refuted{${failed.id}}`,
      reasonCode: 'step-failed',
      reasonParams: {
        stepId: failed.id,
        stepTitle: failed.title,
      },
    };
  }
  const missing = normalized.filter(
    (s) => s.status !== 'pass' && !(s.optional && s.status === 'skipped'),
  );
  if (normalized.length === 0) {
    return {
      verdict: 'Incomplete',
      tau: 'CONJECTURE',
      reason: 'Incomplete{no-steps}',
      reasonCode: 'no-steps',
      reasonParams: null,
    };
  }
  if (missing.length > 0) {
    const missingIds = missing.map((s) => s.id);
    const missingTitles = missing.map((s) => s.title);
    return {
      verdict: 'Incomplete',
      tau: 'CONJECTURE',
      reason: `Incomplete{${missingIds.join(',')}}`,
      reasonCode: 'steps-missing',
      reasonParams: {
        missingIds,
        missingTitles,
      },
    };
  }
  return {
    verdict: 'Verified',
    tau: 'LEMMA',
    reason: null,
    reasonCode: null,
    reasonParams: null,
  };
}

const BLOCK_KINDS = ['Incomplete', 'Refuted', 'Pending'] as const;
type BlockKind = (typeof BLOCK_KINDS)[number];

const BLOCK_KIND_REASON_CODE: Record<BlockKind, Exclude<GateReasonCode, 'evidence-missing'>> = {
  Incomplete: 'incomplete',
  Refuted: 'refuted',
  Pending: 'pending',
};

/**
 * Gate de ação. Somente `{ ok: true }` habilita; qualquer outro caso produz
 * bloqueio tipado. Não há parâmetro de bypass por design.
 */
export function gateState(evidence: Evidence | null | undefined): GateState {
  if (evidence && evidence.ok === true) {
    return { enabled: true, reason: null, reasonCode: null, reasonParams: null };
  }
  const kind: BlockKind =
    evidence?.kind && (BLOCK_KINDS as readonly string[]).includes(evidence.kind)
      ? (evidence.kind as BlockKind)
      : 'Incomplete';
  const rawDetail =
    typeof evidence?.detail === 'string' && evidence.detail.trim() ? evidence.detail.trim() : null;
  const detail = rawDetail ?? 'evidence-missing';
  const reasonCode: GateReasonCode =
    !rawDetail && kind === 'Incomplete' ? 'evidence-missing' : BLOCK_KIND_REASON_CODE[kind];
  return {
    enabled: false,
    reason: `${kind}{${detail}}`,
    reasonCode,
    reasonParams: rawDetail ? { detail: rawDetail } : null,
  };
}

/**
 * Estado do medidor de tríade a partir de observação k-de-n.
 * Um LEMMA alegado sem quórum suficiente é rebaixado para CONJECTURE.
 */
export function triadState({
  have,
  need,
  tau,
}: {
  have: number;
  need: number;
  tau?: unknown;
}): TriadState {
  const valid = Number.isInteger(have) && Number.isInteger(need) && have >= 0 && need > 0;
  if (!valid) return { tau: 'PENDING', fraction: 0, label: '—' };
  const fraction = Math.min(have / need, 1);
  let shown: Tau = isTau(tau) ? tau : 'PENDING';
  if (shown === 'LEMMA' && have < need) shown = 'CONJECTURE';
  return { tau: shown, fraction, label: `${have}/${need}` };
}
