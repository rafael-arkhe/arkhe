// Regras puras de apresentação para os componentes de cockpit do Arkhe.
// Fail-closed: qualquer evidência ausente ou malformada bloqueia a ação.

export {
  CANONICAL_TAU_LABELS,
  type CanonicalTauLabel,
  createEpistemicTauRecord,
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
  isCanonicalTauLabel,
  isEpistemicTauState,
  mapEpistemicStateToCanonicalTau,
  resolveEpistemicTauDescriptor,
} from './epistemic-tau';

export const TAU = Object.freeze([
  'CONFIRMADO',
  'DERIVADO',
  'HIPÓTESE',
  'REPORTADO',
  'NÃO ENCONTRADO',
] as const);
export type Tau = (typeof TAU)[number];

export const COCKPIT_OOD_OPERATIONAL_MODES = Object.freeze([
  'nominal',
  'ood-hold',
  'recovering',
] as const);
export type CockpitOodOperationalMode = (typeof COCKPIT_OOD_OPERATIONAL_MODES)[number];

export interface CockpitOodModeDescriptor {
  readonly mode: CockpitOodOperationalMode;
  readonly label: string;
  readonly blocksAutonomousActions: boolean;
  readonly allowsConfirmedTau: boolean;
  readonly bannerTitle: string | null;
  readonly bannerSummary: string | null;
  readonly recoverySteps: readonly string[];
}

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

export type TriadKind = 'integrity' | 'authority' | 'availability';

export type ProofVerdictStatus = 'Verified' | 'Rejected' | 'Incomplete';

export type ProofVerdictReasonCode = 'step-failed' | 'no-steps' | 'steps-missing';

export interface ProofVerdictReasonParams {
  readonly stepId?: string;
  readonly stepTitle?: string;
  readonly missingIds?: readonly string[];
  readonly missingTitles?: readonly string[];
}

export type ProofVerdictDetailCode = 'refuted' | 'no-steps' | 'missing-steps';

export interface ProofVerdictReason {
  readonly code: ProofVerdictDetailCode;
  readonly stepIds: readonly string[];
}

export interface ProofVerdictResult {
  readonly verdict: ProofVerdictStatus;
  readonly tau: Tau;
  readonly reason: string | null;
  readonly reasonCode: ProofVerdictReasonCode | null;
  readonly reasonParams: ProofVerdictReasonParams | null;
  readonly reasonDetail: ProofVerdictReason | null;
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

export type GateReasonCode = 'evidence-missing' | 'incomplete' | 'refuted' | 'pending' | 'ood-hold';

export interface GateStateOptions {
  readonly operationalMode?: CockpitOodOperationalMode;
}

export interface GateReasonParams {
  readonly detail?: string;
}

export interface GateState {
  readonly enabled: boolean;
  readonly reason: string | null;
  readonly reasonCode: GateReasonCode | null;
  readonly reasonParams: GateReasonParams | null;
  readonly reasonDetail: GateReason | null;
}

export interface TriadState {
  readonly tau: Tau;
  readonly fraction: number;
  readonly label: string;
}

export type GoalShiftParityStatus = 'PARITY_HELD' | 'FRONTIER_REGRESSION' | 'BASELINE_UNAVAILABLE';

export interface GoalShiftParityInput {
  readonly baselineScore?: number | null;
  readonly currentScore?: number | null;
  readonly goalRevision: number;
  readonly previousGoalRevision?: number;
  readonly tau?: unknown;
}

export interface GoalShiftParityState {
  readonly baselineScore: number | null;
  readonly currentScore: number | null;
  readonly goalRevision: number;
  readonly status: GoalShiftParityStatus;
  readonly tau: Tau;
  readonly degraded: boolean;
  readonly goalShifted: boolean;
}

export interface CockpitCopy {
  readonly tauPrefix: string;
  readonly tauLabels: Readonly<Record<Tau, string>>;
  readonly tauDegradedLabel?: string;
  readonly oodModeLabels?: Readonly<Record<CockpitOodOperationalMode, string>>;
  readonly oodHoldGateReason?: string;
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
  Omit<CockpitCopy, 'tauLabels' | 'oodModeLabels' | 'triadTitles' | 'layerNames' | 'verdictLabels'>
> & {
  readonly tauLabels?: Partial<Record<Tau, string>>;
  readonly oodModeLabels?: Partial<Record<CockpitOodOperationalMode, string>>;
  readonly triadTitles?: Partial<Record<TriadKind, string>>;
  readonly layerNames?: Partial<Record<string, string>>;
  readonly verdictLabels?: Partial<Record<ProofVerdictStatus, string>>;
};

const DEFAULT_LAYER_NAMES: Readonly<Record<string, string>> = Object.freeze({
  L0: 'Base de execução e cadeia de suprimento',
  L1: 'Primitivas canônicas',
  L2: 'Kernel (TCB)',
  L3: 'Governança',
  L4: 'Evidência',
  L5: 'Verificação pura',
  L6: 'Cognição',
  L7: 'Trabalho e orquestração',
  L8: 'Distribuição',
  L9: 'Interfaces e descoberta',
});

export const DEFAULT_COCKPIT_COPY: Readonly<CockpitCopy> = Object.freeze({
  tauPrefix: 'τ:',
  tauLabels: Object.freeze({
    CONFIRMADO: 'CONFIRMADO',
    DERIVADO: 'DERIVADO',
    HIPÓTESE: 'HIPÓTESE',
    REPORTADO: 'REPORTADO',
    'NÃO ENCONTRADO': 'NÃO ENCONTRADO',
  }),
  tauDegradedLabel: 'ACAL degradado',
  oodModeLabels: Object.freeze({
    nominal: 'Nominal',
    'ood-hold': 'OOD-HOLD',
    recovering: 'Recuperando',
  }),
  oodHoldGateReason: 'Bloqueado em OOD-HOLD: ações autônomas pausadas fora do envelope validado',
  triadTitles: Object.freeze({
    integrity: 'Integridade',
    authority: 'Autoridade',
    availability: 'Disponibilidade',
  }),
  layerStackLabel: 'Pilha de camadas L0 a L9',
  layerNames: DEFAULT_LAYER_NAMES,
  authorityLayerLabel: 'Camada com autoridade',
  formatBlockedBy: (layerId: string) => `Bloqueada por ${layerId}`,
  verdictLabels: Object.freeze({
    Verified: 'Verificado',
    Rejected: 'Rejeitado',
    Incomplete: 'Incompleto',
  }),
  formatProofReason: (reason: ProofVerdictReason) => {
    switch (reason.code) {
      case 'refuted':
        return `Etapa reprovada: ${reason.stepIds.join(', ')}`;
      case 'no-steps':
        return 'Nenhuma etapa de verificação informada';
      case 'missing-steps':
        return `Etapas pendentes: ${reason.stepIds.join(', ')}`;
    }
  },
  optionalStepLabel: 'opcional',
  formatGateReason: (reason: GateReason) => {
    if (reason.detail === 'evidence-missing' && reason.kind === 'Incomplete') {
      return 'Evidência ausente';
    }
    const detail = reason.detail === 'evidence-missing' ? 'evidência ausente' : reason.detail;
    switch (reason.kind) {
      case 'Refuted':
        return `Evidência refutada: ${detail}`;
      case 'Pending':
        return `Evidência pendente: ${detail}`;
      case 'Incomplete':
        return `Evidência incompleta: ${detail}`;
    }
  },
  evidencePresentLabel: 'evidência presente',
});

function mergeLayerNames(
  base: Readonly<Record<string, string>>,
  overrides?: Partial<Record<string, string>>,
): Readonly<Record<string, string>> {
  if (!overrides) return base;
  const merged: Record<string, string> = { ...base };
  for (const [key, value] of Object.entries(overrides)) {
    if (value !== undefined) {
      merged[key] = value;
    }
  }
  return merged;
}

export function resolveCockpitCopy(overrides?: CockpitCopyOverrides): CockpitCopy {
  if (!overrides) return DEFAULT_COCKPIT_COPY;
  return {
    tauPrefix: overrides.tauPrefix ?? DEFAULT_COCKPIT_COPY.tauPrefix,
    tauLabels: { ...DEFAULT_COCKPIT_COPY.tauLabels, ...overrides.tauLabels },
    tauDegradedLabel: overrides.tauDegradedLabel ?? DEFAULT_COCKPIT_COPY.tauDegradedLabel,
    oodModeLabels: overrides.oodModeLabels
      ? {
          ...(DEFAULT_COCKPIT_COPY.oodModeLabels as Readonly<
            Record<CockpitOodOperationalMode, string>
          >),
          ...overrides.oodModeLabels,
        }
      : DEFAULT_COCKPIT_COPY.oodModeLabels,
    oodHoldGateReason: overrides.oodHoldGateReason ?? DEFAULT_COCKPIT_COPY.oodHoldGateReason,
    triadTitles: { ...DEFAULT_COCKPIT_COPY.triadTitles, ...overrides.triadTitles },
    layerStackLabel: overrides.layerStackLabel ?? DEFAULT_COCKPIT_COPY.layerStackLabel,
    layerNames: mergeLayerNames(DEFAULT_COCKPIT_COPY.layerNames, overrides.layerNames),
    authorityLayerLabel: overrides.authorityLayerLabel ?? DEFAULT_COCKPIT_COPY.authorityLayerLabel,
    formatBlockedBy: overrides.formatBlockedBy ?? DEFAULT_COCKPIT_COPY.formatBlockedBy,
    verdictLabels: { ...DEFAULT_COCKPIT_COPY.verdictLabels, ...overrides.verdictLabels },
    formatProofReason: overrides.formatProofReason ?? DEFAULT_COCKPIT_COPY.formatProofReason,
    optionalStepLabel: overrides.optionalStepLabel ?? DEFAULT_COCKPIT_COPY.optionalStepLabel,
    formatGateReason: overrides.formatGateReason ?? DEFAULT_COCKPIT_COPY.formatGateReason,
    evidencePresentLabel:
      overrides.evidencePresentLabel ?? DEFAULT_COCKPIT_COPY.evidencePresentLabel,
  };
}

/** Camadas canônicas L0–L9; L2 e L3 detêm autoridade. */
export const LAYERS: readonly LayerDefinition[] = Object.freeze([
  { id: 'L0', name: DEFAULT_LAYER_NAMES.L0, authority: false },
  { id: 'L1', name: DEFAULT_LAYER_NAMES.L1, authority: false },
  { id: 'L2', name: DEFAULT_LAYER_NAMES.L2, authority: true },
  { id: 'L3', name: DEFAULT_LAYER_NAMES.L3, authority: true },
  { id: 'L4', name: DEFAULT_LAYER_NAMES.L4, authority: false },
  { id: 'L5', name: DEFAULT_LAYER_NAMES.L5, authority: false },
  { id: 'L6', name: DEFAULT_LAYER_NAMES.L6, authority: false },
  { id: 'L7', name: DEFAULT_LAYER_NAMES.L7, authority: false },
  { id: 'L8', name: DEFAULT_LAYER_NAMES.L8, authority: false },
  { id: 'L9', name: DEFAULT_LAYER_NAMES.L9, authority: false },
]);

export function isTau(value: unknown): value is Tau {
  return typeof value === 'string' && (TAU as readonly string[]).includes(value);
}

export function isCockpitOodOperationalMode(value: unknown): value is CockpitOodOperationalMode {
  return (
    typeof value === 'string' &&
    (COCKPIT_OOD_OPERATIONAL_MODES as readonly string[]).includes(value)
  );
}

/**
 * Resolve o modo operacional graduado (`nominal | ood-hold | recovering`).
 * Valores desconhecidos explícitos falham fechado para `ood-hold`; o sinalizador
 * legado `degraded: true` mapeia para `ood-hold`.
 */
export function resolveCockpitOodOperationalMode(
  mode?: unknown,
  degraded?: boolean,
): CockpitOodOperationalMode {
  if (isCockpitOodOperationalMode(mode)) return mode;
  if (mode !== undefined && mode !== null) return 'ood-hold';
  return degraded === true ? 'ood-hold' : 'nominal';
}

/**
 * Impede simular certeza `CONFIRMADO` fora do modo `nominal` validado.
 */
export function effectiveTauForOperationalMode(tau: Tau, mode: CockpitOodOperationalMode): Tau {
  if (mode === 'nominal') return tau;
  return tau === 'CONFIRMADO' ? 'HIPÓTESE' : tau;
}

const OOD_MODE_DESCRIPTORS: Readonly<Record<CockpitOodOperationalMode, CockpitOodModeDescriptor>> =
  Object.freeze({
    nominal: Object.freeze({
      mode: 'nominal',
      label: 'Nominal',
      blocksAutonomousActions: false,
      allowsConfirmedTau: true,
      bannerTitle: null,
      bannerSummary: null,
      recoverySteps: Object.freeze([]),
    }),
    'ood-hold': Object.freeze({
      mode: 'ood-hold',
      label: 'OOD-HOLD',
      blocksAutonomousActions: true,
      allowsConfirmedTau: false,
      bannerTitle: 'OOD-HOLD — ações autônomas pausadas',
      bannerSummary:
        'O agente pausou ações autônomas porque o runtime detectou operação fora do envelope validado. Nenhuma ação crítica será executada até a verificação e recuperação do envelope.',
      recoverySteps: Object.freeze([
        'Inspecione a telemetria e as evidências do desvio fora do envelope validado.',
        'Confirme o retorno ao domínio validado e a integridade das camadas L0–L9.',
        'Aguarde a transição para Recuperando e nova validação antes de retomar ações autônomas.',
      ]),
    }),
    recovering: Object.freeze({
      mode: 'recovering',
      label: 'Recuperando',
      blocksAutonomousActions: false,
      allowsConfirmedTau: false,
      bannerTitle: 'Recuperando — validação intermediária em andamento',
      bannerSummary:
        'O runtime está retornando ao envelope validado em modo intermediário. O estado epistêmico permanece provisório (HIPÓTESE) até a conclusão integral das verificações.',
      recoverySteps: Object.freeze([
        'Acompanhe a revalidação das etapas de prova e do quórum antes de tratar o estado como Nominal.',
      ]),
    }),
  });

/**
 * Retorna a descrição pura em `pt-BR` e as garantias operacionais de cada modo OOD.
 */
export function describeCockpitOodOperationalMode(
  mode: CockpitOodOperationalMode,
): CockpitOodModeDescriptor {
  return OOD_MODE_DESCRIPTORS[resolveCockpitOodOperationalMode(mode)];
}

/**
 * Estado por camada. Uma camada marcada como NÃO ENCONTRADO bloqueia todas as camadas acima dela;
 * estados ausentes ou desconhecidos são tratados como HIPÓTESE, nunca CONFIRMADO.
 */
export function cascade(states: Record<string, unknown> = {}): LayerRow[] {
  let blockedBy: LayerId | null = null;
  return LAYERS.map((layer) => {
    const raw = states[layer.id];
    const tau: Tau = isTau(raw) ? raw : 'HIPÓTESE';
    const row: LayerRow = { ...layer, tau, blockedBy };
    if (!blockedBy && tau === 'NÃO ENCONTRADO') blockedBy = layer.id;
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
      tau: 'NÃO ENCONTRADO',
      reason: `Refuted{${failed.id}}`,
      reasonCode: 'step-failed',
      reasonParams: {
        stepId: failed.id,
        stepTitle: failed.title,
      },
      reasonDetail: { code: 'refuted', stepIds: [failed.id] },
    };
  }
  const missing = normalized.filter(
    (s) => s.status !== 'pass' && !(s.optional && s.status === 'skipped'),
  );
  if (normalized.length === 0) {
    return {
      verdict: 'Incomplete',
      tau: 'HIPÓTESE',
      reason: 'Incomplete{no-steps}',
      reasonCode: 'no-steps',
      reasonParams: null,
      reasonDetail: { code: 'no-steps', stepIds: [] },
    };
  }
  if (missing.length > 0) {
    const missingIds = missing.map((s) => s.id);
    const missingTitles = missing.map((s) => s.title);
    return {
      verdict: 'Incomplete',
      tau: 'HIPÓTESE',
      reason: `Incomplete{${missingIds.join(',')}}`,
      reasonCode: 'steps-missing',
      reasonParams: {
        missingIds,
        missingTitles,
      },
      reasonDetail: { code: 'missing-steps', stepIds: missingIds },
    };
  }
  return {
    verdict: 'Verified',
    tau: 'CONFIRMADO',
    reason: null,
    reasonCode: null,
    reasonParams: null,
    reasonDetail: null,
  };
}

const BLOCK_KINDS: readonly GateBlockKind[] = ['Incomplete', 'Refuted', 'Pending'];

function isGateBlockKind(value: unknown): value is GateBlockKind {
  return typeof value === 'string' && (BLOCK_KINDS as readonly string[]).includes(value);
}

const BLOCK_KIND_REASON_CODE: Record<GateBlockKind, Exclude<GateReasonCode, 'evidence-missing'>> = {
  Incomplete: 'incomplete',
  Refuted: 'refuted',
  Pending: 'pending',
};

/**
 * Gate de ação. Somente `{ ok: true }` fora de `ood-hold` habilita; qualquer outro
 * caso produz bloqueio tipado. Não há parâmetro de bypass por design.
 */
export function gateState(
  evidence: Evidence | null | undefined,
  options?: GateStateOptions,
): GateState {
  if (options?.operationalMode === 'ood-hold') {
    const detail = 'ood-hold';
    return {
      enabled: false,
      reason: `Refuted{${detail}}`,
      reasonCode: 'ood-hold',
      reasonParams: { detail },
      reasonDetail: { kind: 'Refuted', detail },
    };
  }
  if (evidence && evidence.ok === true) {
    return {
      enabled: true,
      reason: null,
      reasonCode: null,
      reasonParams: null,
      reasonDetail: null,
    };
  }
  const kind: GateBlockKind = isGateBlockKind(evidence?.kind) ? evidence.kind : 'Incomplete';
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
    reasonDetail: { kind, detail },
  };
}

/**
 * Estado do medidor de tríade a partir de observação k-de-n.
 * Um CONFIRMADO alegado sem quórum suficiente é rebaixado para HIPÓTESE.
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
  if (!valid) return { tau: 'NÃO ENCONTRADO', fraction: 0, label: '—' };
  const fraction = Math.min(have / need, 1);
  let shown: Tau = isTau(tau) ? tau : 'HIPÓTESE';
  if (shown === 'CONFIRMADO' && have < need) shown = 'HIPÓTESE';
  return { tau: shown, fraction, label: `${have}/${need}` };
}

function isValidParityScore(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0;
}

function isValidGoalRevision(value: unknown): value is number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0;
}

/**
 * Classificação pura de paridade frente ao baseline humano sob mudança dinâmica
 * de objetivo na mesma sessão operacional.
 * Fail-closed: ausência de baseline humano ou escore atual degrada para
 * `BASELINE_UNAVAILABLE` com `tau: 'NÃO ENCONTRADO'`; perda de paridade após
 * troca de `goalRevision` sinaliza `FRONTIER_REGRESSION` e impede `CONFIRMADO`/`DERIVADO`.
 */
export function classifyGoalShiftParity(
  input: GoalShiftParityInput | null | undefined,
): GoalShiftParityState {
  const goalRevision = isValidGoalRevision(input?.goalRevision) ? input.goalRevision : 0;
  const hasPrev = isValidGoalRevision(input?.previousGoalRevision);
  const goalShifted = hasPrev ? goalRevision !== input?.previousGoalRevision : goalRevision > 0;
  const baselineScore = isValidParityScore(input?.baselineScore) ? input.baselineScore : null;
  const currentScore = isValidParityScore(input?.currentScore) ? input.currentScore : null;

  if (baselineScore === null || currentScore === null) {
    return {
      baselineScore,
      currentScore,
      goalRevision,
      status: 'BASELINE_UNAVAILABLE',
      tau: 'NÃO ENCONTRADO',
      degraded: true,
      goalShifted,
    };
  }

  const baseTau: Tau = isTau(input?.tau) ? input.tau : 'HIPÓTESE';

  if (currentScore < baselineScore && goalShifted) {
    const regressedTau: Tau =
      baseTau === 'CONFIRMADO' || baseTau === 'DERIVADO' ? 'HIPÓTESE' : baseTau;
    return {
      baselineScore,
      currentScore,
      goalRevision,
      status: 'FRONTIER_REGRESSION',
      tau: regressedTau,
      degraded: true,
      goalShifted: true,
    };
  }

  const heldTau: Tau =
    currentScore < baselineScore && baseTau === 'CONFIRMADO' ? 'HIPÓTESE' : baseTau;

  return {
    baselineScore,
    currentScore,
    goalRevision,
    status: 'PARITY_HELD',
    tau: heldTau,
    degraded: false,
    goalShifted,
  };
}
