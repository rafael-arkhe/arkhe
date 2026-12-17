// Regras puras de apresentação para os componentes de cockpit do Arkhe.
// Fail-closed: qualquer evidência ausente ou malformada bloqueia a ação.

export const TAU = Object.freeze(['LEMMA', 'CONJECTURE', 'REFUTED', 'PENDING'] as const);
export type Tau = (typeof TAU)[number];

export interface LayerDefinition {
  readonly id: string;
  readonly name: string;
  readonly authority: boolean;
}

export interface LayerRow extends LayerDefinition {
  readonly tau: Tau;
  readonly blockedBy: string | null;
}

export type ProofStepStatus = 'pass' | 'fail' | 'pending' | 'skipped';

export interface ProofStep {
  readonly id: string;
  readonly title: string;
  readonly status: ProofStepStatus | string;
  readonly detail?: string;
  readonly optional?: boolean;
}

export type TriadKind = 'integrity' | 'authority' | 'availability';

export type ProofVerdictStatus = 'Verified' | 'Rejected' | 'Incomplete';

export type ProofVerdictReasonCode = 'refuted' | 'no-steps' | 'missing-steps';

export interface ProofVerdictReason {
  readonly code: ProofVerdictReasonCode;
  readonly stepIds: readonly string[];
}

export interface ProofVerdictResult {
  readonly verdict: ProofVerdictStatus;
  readonly tau: Tau;
  readonly reason: string | null;
  readonly reasonDetail?: ProofVerdictReason | null;
}

export type GateBlockKind = 'Incomplete' | 'Refuted' | 'Pending';

export interface GateReason {
  readonly kind: GateBlockKind;
  readonly detail: string;
}

export interface Evidence {
  readonly ok: boolean;
  readonly kind?: GateBlockKind | string;
  readonly detail?: string;
}

export interface GateState {
  readonly enabled: boolean;
  readonly reason: string | null;
  readonly reasonDetail?: GateReason | null;
}

export interface TriadState {
  readonly tau: Tau;
  readonly fraction: number;
  readonly label: string;
}

export interface CockpitCopy {
  readonly tauPrefix: string;
  readonly tauLabels: Readonly<Record<Tau, string>>;
  readonly triadTitles: Readonly<Record<TriadKind, string>>;
  readonly layerStackLabel: string;
  readonly layerNames: Readonly<Record<string, string>>;
  readonly authorityLayerLabel: string;
  readonly formatBlockedBy: (layerId: string) => string;
  readonly verdictLabels: Readonly<Record<ProofVerdictStatus, string>>;
  readonly formatProofReason: (reason: ProofVerdictReason) => string;
  readonly optionalStepLabel: string;
  readonly formatGateReason: (reason: GateReason) => string;
  readonly evidencePresentLabel: string;
}

export type CockpitCopyOverrides = Partial<
  Omit<CockpitCopy, 'tauLabels' | 'triadTitles' | 'layerNames' | 'verdictLabels'>
> & {
  readonly tauLabels?: Partial<Record<Tau, string>>;
  readonly triadTitles?: Partial<Record<TriadKind, string>>;
  readonly layerNames?: Partial<Record<string, string>>;
  readonly verdictLabels?: Partial<Record<ProofVerdictStatus, string>>;
};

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
  let blockedBy: string | null = null;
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
  if (failed) return { verdict: 'Rejected', tau: 'REFUTED', reason: `Refuted{${failed.id}}` };
  const missing = normalized.filter(
    (s) => s.status !== 'pass' && !(s.optional && s.status === 'skipped'),
  );
  if (normalized.length === 0 || missing.length > 0) {
    const ids = missing.map((s) => s.id).join(',') || 'no-steps';
    return { verdict: 'Incomplete', tau: 'CONJECTURE', reason: `Incomplete{${ids}}` };
  }
  return { verdict: 'Verified', tau: 'LEMMA', reason: null };
}

const BLOCK_KINDS: readonly string[] = ['Incomplete', 'Refuted', 'Pending'];

/**
 * Gate de ação. Somente `{ ok: true }` habilita; qualquer outro caso produz
 * bloqueio tipado. Não há parâmetro de bypass por design.
 */
export function gateState(evidence: Evidence | null | undefined): GateState {
  if (evidence && evidence.ok === true) return { enabled: true, reason: null };
  const kind = evidence?.kind && BLOCK_KINDS.includes(evidence.kind) ? evidence.kind : 'Incomplete';
  const detail =
    typeof evidence?.detail === 'string' && evidence.detail ? evidence.detail : 'evidence-missing';
  return { enabled: false, reason: `${kind}{${detail}}` };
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
