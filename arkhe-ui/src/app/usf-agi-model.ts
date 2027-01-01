/**
 * Contratos tipados, validação estrita fail-closed (JSON + RFC 8785 JCS SHA-256 + TTL ns)
 * e validadores operacionais das 4 telas e 4 modais da AGI integrados ao
 * **USF P7 · Unified Studio** (`?mode=usf-studio`).
 *
 * Preserva integralmente os 4 portões normativos obrigatórios:
 * - `Freeze Gate: NOT_AUTHORIZED`
 * - `Sem autoridade de segurança`
 * - `USF-FND-003`
 * - `ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`
 */

import type { CanonicalTauLabel } from '@arkhe/ui';
import { isCanonicalNonPlaceholderSha256Digest } from '../cockpit/epistemic-tau';
import { sha256Hex } from './ovb-export';
import { parseStrictJsonF01 } from './strict-json';
import {
  canonicalizeRfc8785Jcs,
  USF_AUTHORITY_BANNER,
  USF_JCS_SPEC_ID,
  USF_TELEMETRY_FREEZE_GATE_STATUS,
  USF_TELEMETRY_MAX_AGE_SECONDS_CAP,
  USF_TELEMETRY_POLICY_AUTHORITY_REF,
  USF_TELEMETRY_RC4_SOURCE_STATUS,
  type UsfJcsExportResult,
  type UsfNormativeGatesSnapshot,
  type UsfViewId,
} from './usf-studio-model';

export const USF_AGI_SNAPSHOT_SCHEMA = 'usf.telemetry.agi-studio.v1' as const;

export const USF_AGI_VIEW_IDS = Object.freeze([
  'agi-cognition',
  'agi-execution',
  'agi-evaluation',
  'agi-governance',
] as const);

export type UsfAgiViewId = (typeof USF_AGI_VIEW_IDS)[number];

export function isUsfAgiViewId(viewId: UsfViewId): viewId is UsfAgiViewId {
  return (USF_AGI_VIEW_IDS as readonly string[]).includes(viewId);
}

/**
 * Deriva o rótulo epistêmico `tau` de um controle de contenção em modo fail-closed
 * a partir de `state` e `kill_switch_ready` (nunca fabrica `VERIFIED` sem kill-switch pronto
 * e estado `ARMED`).
 */
export function deriveContainmentControlTau(
  ctl: Pick<UsfAgiContainmentControl, 'state' | 'kill_switch_ready'>,
): UsfAgiTauLabel {
  if (ctl.kill_switch_ready !== true || ctl.state === 'REVOKED') {
    return 'INVALID';
  }
  if (ctl.state === 'ARMED') {
    return 'VERIFIED';
  }
  if (ctl.state === 'QUARANTINED' || ctl.state === 'FAIL_CLOSED') {
    return 'HOLD';
  }
  return 'INVALID';
}

export type UsfAgiFreshnessStatus = 'VERIFIED' | 'MISSING' | 'EXPIRED' | 'INVALID';
export type UsfAgiTauLabel = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'INVALID';

/**
 * Projeta um rótulo técnico `UsfAgiTauLabel` para a taxonomia canônica `pt-BR`
 * de `CanonicalTauLabel` (`CONFIRMADO`, `HIPÓTESE`, `NÃO ENCONTRADO`) em modo fail-closed.
 */
export function mapUsfAgiTauToCanonical(tau: UsfAgiTauLabel): CanonicalTauLabel {
  if (tau === 'VERIFIED') return 'CONFIRMADO';
  if (tau === 'HOLD') return 'HIPÓTESE';
  return 'NÃO ENCONTRADO';
}

/**
 * Alias compatível para derivação fail-closed do rótulo epistêmico `τ` de contenção.
 */
export function resolveContainmentControlTau(
  ctl: Pick<UsfAgiContainmentControl, 'state' | 'kill_switch_ready'>,
): UsfAgiTauLabel {
  return deriveContainmentControlTau(ctl);
}
export type UsfAgiExpressivityClass = 'TC0' | 'NC1' | 'Hybrid';
export type UsfAgiModelOperation = 'pin' | 'promote' | 'resolve';
export type UsfAgiContainmentTarget =
  'InterruptAuthority' | 'ContainmentGate' | 'AuthorityToken' | 'RollbackManager';

export type UsfAgiModalId =
  | 'agi-dispatch-action'
  | 'agi-containment-control'
  | 'agi-evidence-inspector'
  | 'agi-model-promotion';

export interface UsfAgiAsmInvariant {
  readonly id: 'B1' | 'B2' | 'B3' | 'B4' | 'B5' | 'B6' | 'B7';
  readonly name: string;
  readonly status: 'PASS' | 'HOLD' | 'FAIL';
  readonly working_memory_slots: number;
  readonly evidence_digest: string;
}

export interface UsfAgiDreamRsiCycle {
  readonly cycle_id: string;
  readonly consolidated_episodes: number;
  readonly forgetting_delta: number;
  readonly rag_traceable: boolean;
  readonly tau: UsfAgiTauLabel;
  readonly receipt_digest: string;
}

export interface UsfAgiCausalModelEntry {
  readonly model_id: string;
  readonly counterfactual_query: string;
  readonly structural_consistency: number;
  readonly ood_regime_shift: boolean;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiAcalEvidence {
  readonly evidence_id: string;
  readonly ablation_contract: string;
  readonly seeds_count: number;
  readonly p_value: number;
  readonly effect_size: number;
  readonly tau: UsfAgiTauLabel;
  readonly jcs_receipt_digest: string;
}

export const USF_AGI_ACTION_GATE_IDS = Object.freeze([
  'G0',
  'G1',
  'G2',
  'G3',
  'G4',
  'G5',
] as const);

export type UsfAgiActionGateId = (typeof USF_AGI_ACTION_GATE_IDS)[number];

export const USF_AGI_ACTION_GATE_STAGES: Readonly<Record<UsfAgiActionGateId, string>> =
  Object.freeze({
    G0: 'OpenAC+ / PQC',
    G1: 'SafetyPlane',
    G2: 'Política / LGPD consent_scope',
    G3: 'Evidência / Disciplina tau',
    G4: 'Canário / Freeze Gate',
    G5: 'TEE / ZK / Virtax-Firecracker',
  });

export interface UsfAgiActionGateStage {
  readonly gate_id: UsfAgiActionGateId;
  readonly name: string;
  readonly decision: 'ALLOW' | 'REJECTED_INDETERMINATE' | 'SAFETY_VETO' | 'HOLD';
  readonly latency_ms: number;
  readonly policy_ref: string;
}

export type SplitArtifactKind = 'lean4-wasm' | 'diff' | 'acal-ablation';

export interface SplitArtifactItem {
  readonly kind: SplitArtifactKind;
  readonly title: string;
  readonly jcs_sha256: string;
  readonly content: string;
}

export interface HoldQueueEntry {
  readonly id: string;
  readonly failed_gate: UsfAgiActionGateId;
  readonly reason_pt_br: string;
  readonly microvm_id: string;
}

export interface VirtaxFirecrackerTelemetry {
  readonly microvm_id: string;
  readonly isolation_mode: string;
  readonly memory_mb: number;
  readonly memory_limit_mb: number;
  readonly network_blocked: true;
  readonly snapshot_digest: string;
}

export interface UsfAgiSafetyPlaneStatus {
  readonly safety_veto_active: boolean;
  readonly non_overridable: true;
  readonly lgpd_consent_scope: string;
  readonly pii_guard_status: 'ENFORCED' | 'BLOCKED';
  readonly budget_used_cents: number;
  readonly budget_limit_cents: number;
  readonly fallback_verdict: 'REJECTED_INDETERMINATE';
}

export interface UsfAgiContainmentControl {
  readonly control_id: string;
  readonly target: UsfAgiContainmentTarget;
  readonly state: 'ARMED' | 'QUARANTINED' | 'REVOKED' | 'FAIL_CLOSED';
  readonly epoch: number;
  readonly kill_switch_ready: boolean;
  readonly evidence_digest: string;
}

export interface UsfAgiEvalDimension {
  readonly code: 'F1' | 'F2' | 'F3' | 'F4' | 'F5' | 'F6';
  readonly title: string;
  readonly score_pct: number;
  readonly human_baseline_pct: number;
  readonly jagged_frontier_flag: boolean;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiCalibrationMetrics {
  readonly ece: number;
  readonly brier_score: number;
  readonly selective_risk: number;
  readonly abstention_hold_rate_pct: number;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiFormalInvariant {
  readonly inv_id: string;
  readonly lean_module: string;
  readonly sorry_count: number;
  readonly wasm_parity: 'VERIFIED' | 'DIVERGENT' | 'HOLD';
  readonly proof_digest: string;
}

export interface UsfAgiModelRegistryEntry {
  readonly model_id: string;
  readonly operation: UsfAgiModelOperation;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly pinned_digest: string;
  readonly status: 'PINNED' | 'PENDING_GATE' | 'BLOCKED';
  readonly negative_benchmark_passed: boolean;
}

export interface UsfAgiGuardianRecord {
  readonly guardian_id: string;
  readonly tier: 'L7' | 'L8' | 'L9' | 'L10';
  readonly authority_token_id: string;
  readonly seam: 'S6' | 'S7';
  readonly quarantine_status: 'ACTIVE' | 'QUARANTINED_L10' | 'REVOKED';
}

export interface UsfAgiEvmReplayRecord {
  readonly replay_id: string;
  readonly ichatmodel_ref: string;
  readonly wormgraph_root: string;
  readonly deterministic_match: boolean;
  readonly chain_id: number;
  readonly receipt_digest: string;
}

export interface UsfAgiJunoAnchorRecord {
  readonly anchor_id: string;
  readonly receipt_anchor_tx: string;
  readonly bn254_proof_verified: boolean;
  readonly tee_workload_id: string;
  readonly ttl_remaining_seconds: number;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiSnapshotV1 {
  readonly schema_version: typeof USF_AGI_SNAPSHOT_SCHEMA;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly normative_gates: UsfNormativeGatesSnapshot;
  readonly cognition: {
    readonly asm_invariants: readonly UsfAgiAsmInvariant[];
    readonly dream_rsi_cycles: readonly UsfAgiDreamRsiCycle[];
    readonly causal_models: readonly UsfAgiCausalModelEntry[];
    readonly acal_evidence: readonly UsfAgiAcalEvidence[];
  };
  readonly execution: {
    readonly action_gates: readonly UsfAgiActionGateStage[];
    readonly safety_plane: UsfAgiSafetyPlaneStatus;
    readonly containment_controls: readonly UsfAgiContainmentControl[];
    readonly hold_queue?: readonly HoldQueueEntry[];
    readonly virtax_telemetry?: VirtaxFirecrackerTelemetry;
    readonly split_artifacts?: readonly SplitArtifactItem[];
  };
  readonly evaluation: {
    readonly dimensions: readonly UsfAgiEvalDimension[];
    readonly calibration: UsfAgiCalibrationMetrics;
    readonly formal_invariants: readonly UsfAgiFormalInvariant[];
  };
  readonly governance: {
    readonly model_registry: readonly UsfAgiModelRegistryEntry[];
    readonly guardians: readonly UsfAgiGuardianRecord[];
    readonly agievm_replays: readonly UsfAgiEvmReplayRecord[];
    readonly juno_anchors: readonly UsfAgiJunoAnchorRecord[];
  };
  readonly jcs_sha256: string;
}

export interface UsfAgiSnapshotEvaluation {
  readonly status: UsfAgiFreshnessStatus;
  readonly evaluatedAtUtc: string;
  readonly ageSeconds: number | null;
  readonly ageNanos: bigint | null;
  readonly reasonPtBr: string;
  readonly snapshot: UsfAgiSnapshotV1 | null;
}

export interface UsfAgiEvidenceInspectorTarget {
  readonly kind: 'RECEIPT' | 'INV_ARKHE' | 'ACAL';
  readonly id: string;
  readonly title: string;
  readonly digest: string;
  readonly tau: UsfAgiTauLabel;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface UsfAgiDispatchActionInput {
  readonly actionScope: string;
  readonly budgetCentsRaw: string;
  readonly consentScope: string;
  readonly gatesConfirmed: boolean;
}

export interface UsfAgiDispatchActionValidation {
  readonly ok: boolean;
  readonly blockedByNormativeGate: boolean;
  readonly fieldErrors: Readonly<Partial<Record<keyof UsfAgiDispatchActionInput, string>>>;
  readonly summaryPtBr: string;
}

export interface UsfAgiContainmentControlInput {
  readonly target: UsfAgiContainmentTarget;
  readonly reason: string;
  readonly confirmationPhrase: string;
}

export interface UsfAgiContainmentControlValidation {
  readonly ok: boolean;
  readonly expectedPhrase: string;
  readonly fieldErrors: Readonly<Partial<Record<keyof UsfAgiContainmentControlInput, string>>>;
  readonly summaryPtBr: string;
}

export interface UsfAgiModelPromotionInput {
  readonly operation: UsfAgiModelOperation;
  readonly modelId: string;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly justification: string;
}

export interface UsfAgiModelPromotionValidation {
  readonly ok: boolean;
  readonly blockedByNormativeGate: boolean;
  readonly fieldErrors: Readonly<Partial<Record<keyof UsfAgiModelPromotionInput, string>>>;
  readonly summaryPtBr: string;
}

const ISO_UTC_TIMESTAMP_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;

const ROOT_KEYS: ReadonlySet<string> = new Set([
  'schema_version',
  'measured_at_utc',
  'max_age_seconds',
  'normative_gates',
  'cognition',
  'execution',
  'evaluation',
  'governance',
  'jcs_sha256',
]);

const NORMATIVE_GATES_KEYS: ReadonlySet<string> = new Set([
  'freeze_gate',
  'authority_notice',
  'policy_authority_ref',
  'original_rc4_source_127ed848',
]);

const VALID_TAU_LABELS: ReadonlySet<string> = new Set<UsfAgiTauLabel>([
  'VERIFIED',
  'HOLD',
  'EXPIRED',
  'INVALID',
]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(record: Record<string, unknown>, allowed: ReadonlySet<string>): boolean {
  const keys = Object.keys(record);
  if (keys.length !== allowed.size) return false;
  for (const key of keys) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function parseStrictUtcTimestampNanos(raw: unknown): bigint | null {
  if (typeof raw !== 'string') return null;
  const match = ISO_UTC_TIMESTAMP_RE.exec(raw);
  if (!match) return null;
  const [, yStr, mStr, dStr, hhStr, mmStr, ssStr, fracStr = ''] = match;
  const year = Number(yStr);
  const month = Number(mStr);
  const day = Number(dStr);
  const hour = Number(hhStr);
  const minute = Number(mmStr);
  const second = Number(ssStr);
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return null;
  }
  const ms = Date.UTC(year, month - 1, day, hour, minute, second, 0);
  if (!Number.isFinite(ms)) return null;
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }
  const nanosFraction = BigInt(fracStr.padEnd(9, '0'));
  return BigInt(ms) * 1_000_000n + nanosFraction;
}

/**
 * Calcula o digest `sha256:<64 hex>` sobre a representação canônica RFC 8785 JCS
 * do snapshot AGI (excluindo o próprio campo `jcs_sha256`).
 */
export function computeUsfAgiSnapshotJcsSha256(
  snapshot: Omit<UsfAgiSnapshotV1, 'jcs_sha256'>,
): string {
  const { jcs_sha256: _ignored, ...payload } = snapshot as UsfAgiSnapshotV1;
  const canonical = canonicalizeRfc8785Jcs(payload);
  return `sha256:${sha256Hex(canonical)}`;
}

function validateNormativeGates(gates: unknown): string | null {
  if (!isPlainRecord(gates) || !hasExactKeys(gates, NORMATIVE_GATES_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: bloco normative_gates ausente ou fora do schema fechado.';
  }
  if (gates.freeze_gate !== USF_TELEMETRY_FREEZE_GATE_STATUS) {
    return `INDISPONIVEL_FAIL_CLOSED: portão normativo freeze_gate adulterado (esperado '${USF_TELEMETRY_FREEZE_GATE_STATUS}').`;
  }
  if (
    typeof gates.authority_notice !== 'string' ||
    !gates.authority_notice.includes('Sem autoridade de segurança') ||
    !gates.authority_notice.includes(USF_TELEMETRY_POLICY_AUTHORITY_REF)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: authority_notice deve preservar "Sem autoridade de segurança" e "USF-FND-003".';
  }
  if (gates.policy_authority_ref !== USF_TELEMETRY_POLICY_AUTHORITY_REF) {
    return `INDISPONIVEL_FAIL_CLOSED: policy_authority_ref adulterado (esperado '${USF_TELEMETRY_POLICY_AUTHORITY_REF}').`;
  }
  if (gates.original_rc4_source_127ed848 !== USF_TELEMETRY_RC4_SOURCE_STATUS) {
    return `INDISPONIVEL_FAIL_CLOSED: portão normativo original_rc4_source_127ed848 adulterado (esperado '${USF_TELEMETRY_RC4_SOURCE_STATUS}').`;
  }
  return null;
}

function validateDomainSections(candidate: Record<string, unknown>): string | null {
  const { cognition, execution, evaluation, governance } = candidate;
  if (
    !isPlainRecord(cognition) ||
    !isPlainRecord(execution) ||
    !isPlainRecord(evaluation) ||
    !isPlainRecord(governance)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: seções obrigatórias (cognition, execution, evaluation, governance) ausentes ou inválidas.';
  }

  if (
    !Array.isArray(cognition.asm_invariants) ||
    !Array.isArray(cognition.dream_rsi_cycles) ||
    !Array.isArray(cognition.causal_models) ||
    !Array.isArray(cognition.acal_evidence)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de cognition incompleta.';
  }

  for (const inv of cognition.asm_invariants) {
    if (
      !isPlainRecord(inv) ||
      !isNonEmptyString(inv.id) ||
      !isCanonicalNonPlaceholderSha256Digest(inv.evidence_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: invariante ASM malformado ou sem digest SHA-256 canônico não-placeholder em cognition.asm_invariants.';
    }
  }

  for (const cycle of cognition.dream_rsi_cycles) {
    if (
      !isPlainRecord(cycle) ||
      !isNonEmptyString(cycle.cycle_id) ||
      typeof cycle.tau !== 'string' ||
      !VALID_TAU_LABELS.has(cycle.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(cycle.receipt_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: ciclo Dream-RSI inválido, com τ fora do domínio ou sem digest SHA-256 canônico não-placeholder.';
    }
  }

  for (const model of cognition.causal_models) {
    if (
      !isPlainRecord(model) ||
      !isNonEmptyString(model.model_id) ||
      typeof model.ood_regime_shift !== 'boolean' ||
      typeof model.tau !== 'string' ||
      !VALID_TAU_LABELS.has(model.tau)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: entrada de modelo causal malformada em cognition.causal_models.';
    }
    if (model.ood_regime_shift && model.tau === 'VERIFIED') {
      return `INDISPONIVEL_FAIL_CLOSED: violação epistêmica em '${model.model_id}' — modelo causal com ood_regime_shift=true não pode declarar tau='VERIFIED'.`;
    }
  }

  for (const item of cognition.acal_evidence) {
    if (
      !isPlainRecord(item) ||
      !isNonEmptyString(item.evidence_id) ||
      typeof item.tau !== 'string' ||
      !VALID_TAU_LABELS.has(item.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(item.jcs_receipt_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: evidência ACAL inválida ou sem digest SHA-256 canônico não-placeholder.';
    }
  }

  if (
    !Array.isArray(execution.action_gates) ||
    execution.action_gates.length !== USF_AGI_ACTION_GATE_IDS.length ||
    !isPlainRecord(execution.safety_plane) ||
    !Array.isArray(execution.containment_controls)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de execution incompleta (exige exatamente 6 estágios ActionGate G0..G5).';
  }

  for (let i = 0; i < USF_AGI_ACTION_GATE_IDS.length; i += 1) {
    const gate = execution.action_gates[i];
    const expectedId = USF_AGI_ACTION_GATE_IDS[i];
    if (!isPlainRecord(gate) || gate.gate_id !== expectedId || !isNonEmptyString(gate.name)) {
      return `INDISPONIVEL_FAIL_CLOSED: execution.action_gates[${i}] deve declarar gate_id='${expectedId}' (${USF_AGI_ACTION_GATE_STAGES[expectedId]}).`;
    }
  }

  if (execution.hold_queue !== undefined) {
    if (!Array.isArray(execution.hold_queue)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.hold_queue deve ser uma lista de HoldQueueEntry.';
    }
    for (const entry of execution.hold_queue) {
      if (
        !isPlainRecord(entry) ||
        !isNonEmptyString(entry.id) ||
        typeof entry.failed_gate !== 'string' ||
        !(USF_AGI_ACTION_GATE_IDS as readonly string[]).includes(entry.failed_gate) ||
        !isNonEmptyString(entry.reason_pt_br) ||
        !isNonEmptyString(entry.microvm_id)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: entrada malformada em execution.hold_queue.';
      }
    }
  }

  if (execution.virtax_telemetry !== undefined) {
    const vt = execution.virtax_telemetry;
    if (
      !isPlainRecord(vt) ||
      !isNonEmptyString(vt.microvm_id) ||
      !isNonEmptyString(vt.isolation_mode) ||
      typeof vt.memory_mb !== 'number' ||
      typeof vt.memory_limit_mb !== 'number' ||
      !Number.isFinite(vt.memory_mb) ||
      !Number.isFinite(vt.memory_limit_mb) ||
      vt.memory_mb < 0 ||
      vt.memory_limit_mb <= 0 ||
      vt.memory_mb > vt.memory_limit_mb ||
      vt.network_blocked !== true ||
      !isCanonicalNonPlaceholderSha256Digest(vt.snapshot_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.virtax_telemetry inválido ou violou isolamento network_blocked=true.';
    }
  }

  if (execution.split_artifacts !== undefined) {
    if (!Array.isArray(execution.split_artifacts)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.split_artifacts deve ser uma lista de SplitArtifactItem.';
    }
    for (const artifact of execution.split_artifacts) {
      if (
        !isPlainRecord(artifact) ||
        (artifact.kind !== 'lean4-wasm' &&
          artifact.kind !== 'diff' &&
          artifact.kind !== 'acal-ablation') ||
        !isNonEmptyString(artifact.title) ||
        !isCanonicalNonPlaceholderSha256Digest(artifact.jcs_sha256) ||
        !isNonEmptyString(artifact.content)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: artefato inválido ou sem digest SHA-256 canônico em execution.split_artifacts.';
      }
    }
  }

  const sp = execution.safety_plane;
  if (sp.non_overridable !== true || sp.fallback_verdict !== 'REJECTED_INDETERMINATE') {
    return 'INDISPONIVEL_FAIL_CLOSED: SafetyPlane violou invariante fail-closed (non_overridable=true e fallback REJECTED_INDETERMINATE).';
  }
  if (
    typeof sp.budget_used_cents !== 'number' ||
    typeof sp.budget_limit_cents !== 'number' ||
    !Number.isFinite(sp.budget_used_cents) ||
    !Number.isFinite(sp.budget_limit_cents) ||
    sp.budget_limit_cents < 0
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: orçamento do SafetyPlane inválido.';
  }

  for (const ctl of execution.containment_controls) {
    if (
      !isPlainRecord(ctl) ||
      !isNonEmptyString(ctl.control_id) ||
      !isCanonicalNonPlaceholderSha256Digest(ctl.evidence_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: controle de contenção malformado ou sem digest SHA-256 canônico não-placeholder em execution.containment_controls.';
    }
  }

  if (
    !Array.isArray(evaluation.dimensions) ||
    !isPlainRecord(evaluation.calibration) ||
    !Array.isArray(evaluation.formal_invariants)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de evaluation incompleta.';
  }

  for (const dim of evaluation.dimensions) {
    if (
      !isPlainRecord(dim) ||
      !isNonEmptyString(dim.code) ||
      typeof dim.tau !== 'string' ||
      !VALID_TAU_LABELS.has(dim.tau)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: dimensão de avaliação F1–F6 malformada ou com τ inválido.';
    }
  }

  if (
    typeof evaluation.calibration.tau !== 'string' ||
    !VALID_TAU_LABELS.has(evaluation.calibration.tau)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: calibração de avaliação com τ inválido.';
  }

  for (const inv of evaluation.formal_invariants) {
    if (
      !isPlainRecord(inv) ||
      !isNonEmptyString(inv.inv_id) ||
      typeof inv.sorry_count !== 'number' ||
      !Number.isInteger(inv.sorry_count) ||
      inv.sorry_count < 0 ||
      !isCanonicalNonPlaceholderSha256Digest(inv.proof_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: invariante formal INV-ARKHE-* malformado ou com proof_digest SHA-256 inválido/placeholder.';
    }
    if (inv.wasm_parity === 'VERIFIED' && inv.sorry_count > 0) {
      return `INDISPONIVEL_FAIL_CLOSED: violação formal em '${String(inv.inv_id)}' — Lean 4 com sorry_count=${inv.sorry_count} não pode declarar paridade VERIFIED.`;
    }
  }

  if (
    !Array.isArray(governance.model_registry) ||
    !Array.isArray(governance.guardians) ||
    !Array.isArray(governance.agievm_replays) ||
    !Array.isArray(governance.juno_anchors)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de governance incompleta.';
  }

  for (const entry of governance.model_registry) {
    if (
      !isPlainRecord(entry) ||
      !isNonEmptyString(entry.model_id) ||
      !isCanonicalNonPlaceholderSha256Digest(entry.pinned_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: entrada de model_registry malformada ou sem digest SHA-256 canônico não-placeholder em governance.model_registry.';
    }
  }

  for (const replay of governance.agievm_replays) {
    if (
      !isPlainRecord(replay) ||
      !isNonEmptyString(replay.replay_id) ||
      !isCanonicalNonPlaceholderSha256Digest(replay.wormgraph_root) ||
      !isCanonicalNonPlaceholderSha256Digest(replay.receipt_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: registro de replay AGIEVM malformado ou sem digests SHA-256 canônicos não-placeholder em governance.agievm_replays.';
    }
  }

  for (const anchor of governance.juno_anchors) {
    if (
      !isPlainRecord(anchor) ||
      !isNonEmptyString(anchor.anchor_id) ||
      typeof anchor.bn254_proof_verified !== 'boolean' ||
      typeof anchor.ttl_remaining_seconds !== 'number' ||
      !Number.isFinite(anchor.ttl_remaining_seconds) ||
      anchor.ttl_remaining_seconds < 0 ||
      typeof anchor.tau !== 'string' ||
      !VALID_TAU_LABELS.has(anchor.tau)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: âncora Juno malformada em governance.juno_anchors.';
    }
    if (anchor.tau === 'VERIFIED' && !anchor.bn254_proof_verified) {
      return `INDISPONIVEL_FAIL_CLOSED: violação criptográfica em '${anchor.anchor_id}' — âncora Juno com bn254_proof_verified=false não pode declarar tau='VERIFIED'.`;
    }
    if (anchor.tau === 'VERIFIED' && anchor.ttl_remaining_seconds <= 0) {
      return `INDISPONIVEL_FAIL_CLOSED: violação de janela de validade em '${anchor.anchor_id}' — âncora Juno com ttl_remaining_seconds=${anchor.ttl_remaining_seconds} não pode declarar tau='VERIFIED'.`;
    }
  }

  return null;
}

/**
 * Avalia um snapshot AGI do USF P7 em modo estritamente *fail-closed*:
 * - JSON estrito quando fornecido como string
 * - Schema fechado + 4 portões normativos preservados
 * - Verificação criptográfica RFC 8785 JCS SHA-256
 * - Frescor/TTL em nanossegundos (`VERIFIED` | `MISSING` | `EXPIRED` | `INVALID`)
 */
export function evaluateUsfAgiSnapshot(
  rawSnapshot: unknown,
  nowUtc?: string,
): UsfAgiSnapshotEvaluation {
  const evaluatedAtUtc = nowUtc ?? new Date().toISOString();

  if (
    rawSnapshot === undefined ||
    rawSnapshot === null ||
    (typeof rawSnapshot === 'string' && rawSnapshot.trim().length === 0)
  ) {
    return {
      status: 'MISSING',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED (MISSING): snapshot operacional da AGI ausente. Nenhum dado sintético ou estado verde é fabricado.',
      snapshot: null,
    };
  }

  const nowNanos = parseStrictUtcTimestampNanos(evaluatedAtUtc);
  if (nowNanos === null) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): timestamp de avaliação nowUtc inválido ('${evaluatedAtUtc}').`,
      snapshot: null,
    };
  }

  let candidate: unknown = rawSnapshot;
  if (typeof rawSnapshot === 'string') {
    try {
      candidate = parseStrictJsonF01(rawSnapshot);
    } catch {
      return {
        status: 'INVALID',
        evaluatedAtUtc,
        ageSeconds: null,
        ageNanos: null,
        reasonPtBr:
          'INDISPONIVEL_FAIL_CLOSED (INVALID): JSON estrito do snapshot AGI corrompido ou malformado.',
        snapshot: null,
      };
    }
  }

  if (!isPlainRecord(candidate) || !hasExactKeys(candidate, ROOT_KEYS)) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED (INVALID): schema fechado violado na raiz de UsfAgiSnapshotV1.',
      snapshot: null,
    };
  }

  if (candidate.schema_version !== USF_AGI_SNAPSHOT_SCHEMA) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): schema_version esperado '${USF_AGI_SNAPSHOT_SCHEMA}', recebido '${String(candidate.schema_version)}'.`,
      snapshot: null,
    };
  }

  const measuredNanos = parseStrictUtcTimestampNanos(candidate.measured_at_utc);
  if (measuredNanos === null) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): timestamp measured_at_utc inválido ('${String(candidate.measured_at_utc)}').`,
      snapshot: null,
    };
  }

  const maxAge = candidate.max_age_seconds;
  if (
    typeof maxAge !== 'number' ||
    !Number.isInteger(maxAge) ||
    maxAge < 1 ||
    maxAge > USF_TELEMETRY_MAX_AGE_SECONDS_CAP
  ) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): max_age_seconds fora do intervalo 1..=${USF_TELEMETRY_MAX_AGE_SECONDS_CAP}.`,
      snapshot: null,
    };
  }

  const gatesErr = validateNormativeGates(candidate.normative_gates);
  if (gatesErr) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: gatesErr,
      snapshot: null,
    };
  }

  const domainErr = validateDomainSections(candidate);
  if (domainErr) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: domainErr,
      snapshot: null,
    };
  }

  if (!isCanonicalNonPlaceholderSha256Digest(candidate.jcs_sha256)) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr:
        'INDISPONIVEL_FAIL_CLOSED (INVALID): campo jcs_sha256 inválido ou placeholder (esperado sha256:<64 hex>).',
      snapshot: null,
    };
  }

  const typed = candidate as unknown as UsfAgiSnapshotV1;
  let expectedDigest: string;
  try {
    expectedDigest = computeUsfAgiSnapshotJcsSha256(typed);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): falha na canonicalização RFC 8785 JCS (${detail}).`,
      snapshot: null,
    };
  }

  if (typed.jcs_sha256 !== expectedDigest) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): digest jcs_sha256 adulterado (esperado ${expectedDigest.slice(0, 19)}…, recebido ${typed.jcs_sha256.slice(0, 19)}…).`,
      snapshot: null,
    };
  }

  if (nowNanos < measuredNanos) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): measured_at_utc ('${typed.measured_at_utc}') está no futuro frente a nowUtc ('${evaluatedAtUtc}').`,
      snapshot: null,
    };
  }

  const elapsedNanos = nowNanos - measuredNanos;
  const ageSeconds = Number(elapsedNanos / 1_000_000_000n);
  const maxAgeNanos = BigInt(typed.max_age_seconds) * 1_000_000_000n;

  if (elapsedNanos > maxAgeNanos) {
    return {
      status: 'EXPIRED',
      evaluatedAtUtc,
      ageSeconds,
      ageNanos: elapsedNanos,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (EXPIRED): snapshot AGI expirado (idade ${ageSeconds}s excede TTL de ${typed.max_age_seconds}s).`,
      snapshot: null,
    };
  }

  return {
    status: 'VERIFIED',
    evaluatedAtUtc,
    ageSeconds,
    ageNanos: elapsedNanos,
    reasonPtBr: `Snapshot AGI verificado (RFC 8785 JCS · idade ${ageSeconds}s/${typed.max_age_seconds}s · Freeze Gate: NOT_AUTHORIZED).`,
    snapshot: typed,
  };
}

/**
 * Filtro puro de busca textual para tabelas e listas operacionais da AGI.
 */
export function filterAgiCollection<T>(
  items: readonly T[],
  query: string,
  extractFields: (item: T) => readonly string[],
): readonly T[] {
  const normalized = query.trim().toLowerCase();
  if (!normalized) return items;
  return items.filter((item) =>
    extractFields(item).some((field) => field.toLowerCase().includes(normalized)),
  );
}

/**
 * Validação inline fail-closed para o modal `agi-dispatch-action`.
 * Bloqueia normativamente quando `Freeze Gate: NOT_AUTHORIZED` ou pré-condições G0–G5/LGPD ausentes.
 */
export function validateAgiDispatchAction(
  input: UsfAgiDispatchActionInput,
  context: {
    readonly safetyPlane: UsfAgiSafetyPlaneStatus | null;
    readonly freezeGateStatus: string;
  },
): UsfAgiDispatchActionValidation {
  const fieldErrors: Partial<Record<keyof UsfAgiDispatchActionInput, string>> = {};

  if (input.actionScope.trim().length < 4) {
    fieldErrors.actionScope = 'Informe um escopo de ação válido (mínimo 4 caracteres).';
  }

  const budgetValue = Number(input.budgetCentsRaw.trim());
  if (
    input.budgetCentsRaw.trim().length === 0 ||
    !Number.isInteger(budgetValue) ||
    budgetValue <= 0
  ) {
    fieldErrors.budgetCentsRaw = 'Informe o orçamento SafetyPlane em centavos inteiros positivos.';
  } else if (
    context.safetyPlane &&
    context.safetyPlane.budget_used_cents + budgetValue > context.safetyPlane.budget_limit_cents
  ) {
    fieldErrors.budgetCentsRaw = `Orçamento excede o teto do SafetyPlane (${context.safetyPlane.budget_limit_cents - context.safetyPlane.budget_used_cents} centavos disponíveis).`;
  }

  if (input.consentScope.trim().length < 4) {
    fieldErrors.consentScope =
      'Informe o consent_scope LGPD/PII obrigatório para avaliação dos portões G0–G5.';
  } else if (
    context.safetyPlane &&
    input.consentScope.trim() !== context.safetyPlane.lgpd_consent_scope
  ) {
    fieldErrors.consentScope = `Escopo divergente do consent_scope ativo no SafetyPlane ('${context.safetyPlane.lgpd_consent_scope}').`;
  }

  if (!input.gatesConfirmed) {
    fieldErrors.gatesConfirmed =
      'Confirme explicitamente as pré-condições G0–G5 e a política REJECTED_INDETERMINATE.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      blockedByNormativeGate: false,
      fieldErrors,
      summaryPtBr:
        'Validação fail-closed: corrija os campos obrigatórios antes de submeter ao ActionGate G0–G5.',
    };
  }

  if (context.safetyPlane?.safety_veto_active) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr:
        'Bloqueado por SAFETY_VETO não-sobreponível no SafetyPlane (veredito REJECTED_INDETERMINATE).',
    };
  }

  if (
    context.freezeGateStatus === 'NOT_AUTHORIZED' ||
    context.freezeGateStatus === USF_TELEMETRY_FREEZE_GATE_STATUS
  ) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr:
        'Bloqueio normativo fail-closed: Freeze Gate: NOT_AUTHORIZED impede despacho de ação pela UI (Sem autoridade de segurança · USF-FND-003).',
    };
  }

  return {
    ok: true,
    blockedByNormativeGate: false,
    fieldErrors: {},
    summaryPtBr: 'Pré-condições validadas para encaminhamento ao motor USF-FND-003.',
  };
}

/**
 * Validação inline fail-closed para o modal `agi-containment-control`.
 * Exige motivo obrigatório e frase de confirmação explícita.
 */
export function validateAgiContainmentControl(
  input: UsfAgiContainmentControlInput,
): UsfAgiContainmentControlValidation {
  const expectedPhrase = `CONFIRMAR ${input.target}`;
  const fieldErrors: Partial<Record<keyof UsfAgiContainmentControlInput, string>> = {};

  if (input.reason.trim().length < 12) {
    fieldErrors.reason =
      'Motivo operacional obrigatório (mínimo 12 caracteres) para auditoria WORM.';
  }

  if (input.confirmationPhrase.trim() !== expectedPhrase) {
    fieldErrors.confirmationPhrase = `Digite exatamente "${expectedPhrase}" para confirmar a ação de contenção.`;
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      expectedPhrase,
      fieldErrors,
      summaryPtBr:
        'Contenção não registrada: preencha o motivo obrigatório e a confirmação explícita.',
    };
  }

  return {
    ok: true,
    expectedPhrase,
    fieldErrors: {},
    summaryPtBr: `Solicitação fail-closed de ${input.target} validada para mediação em USF-FND-003 (Sem autoridade de segurança na UI).`,
  };
}

/**
 * Validação inline fail-closed para o modal `agi-model-promotion`.
 * Bloqueia normativamente quando `Freeze Gate: NOT_AUTHORIZED` ou há gates pendentes.
 */
export function validateAgiModelPromotion(
  input: UsfAgiModelPromotionInput,
  context: {
    readonly freezeGateStatus: string;
    readonly pendingGatesCount: number;
  },
): UsfAgiModelPromotionValidation {
  const fieldErrors: Partial<Record<keyof UsfAgiModelPromotionInput, string>> = {};

  if (input.modelId.trim().length < 4) {
    fieldErrors.modelId =
      'Informe o identificador do modelo no ModelRegistry (mínimo 4 caracteres).';
  }

  if (input.justification.trim().length < 10) {
    fieldErrors.justification =
      'Informe justificativa normativa e referência de benchmark negativo (mínimo 10 caracteres).';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      blockedByNormativeGate: false,
      fieldErrors,
      summaryPtBr: 'Validação fail-closed: preencha os campos obrigatórios do ModelRegistry.',
    };
  }

  if (
    context.freezeGateStatus === 'NOT_AUTHORIZED' ||
    context.freezeGateStatus === USF_TELEMETRY_FREEZE_GATE_STATUS ||
    context.pendingGatesCount > 0
  ) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr: `Promoção (${input.operation}) bloqueada normativamente: Freeze Gate: NOT_AUTHORIZED e ${context.pendingGatesCount} portão(ões) pendente(s) (USF-FND-003).`,
    };
  }

  return {
    ok: true,
    blockedByNormativeGate: false,
    fieldErrors: {},
    summaryPtBr: `Proposta de ${input.operation} para ${input.modelId} (${input.expressivity}) validada.`,
  };
}

/**
 * Gera representação canônica RFC 8785 JCS e SHA-256 de uma evidência selecionada
 * para inspeção e cópia 1-clique no modal `agi-evidence-inspector`.
 */
export function buildAgiEvidenceJcsPayload(target: UsfAgiEvidenceInspectorTarget): {
  readonly canonicalJson: string;
  readonly sha256Hex: string;
} {
  const envelope = {
    authority_banner: USF_AUTHORITY_BANNER,
    canonical_tau: mapUsfAgiTauToCanonical(target.tau),
    digest: target.digest,
    id: target.id,
    kind: target.kind,
    payload: target.payload,
    tau: target.tau,
    title: target.title,
  };
  const canonicalJson = canonicalizeRfc8785Jcs(envelope);
  return {
    canonicalJson,
    sha256Hex: sha256Hex(canonicalJson),
  };
}

/**
 * Deriva entradas da fila `G_FAIL / Hold` a partir dos estágios `G0..G5` não aprovados
 * quando o snapshot não fornece `execution.hold_queue` explicitamente.
 */
export function deriveHoldQueueEntries(snapshot: UsfAgiSnapshotV1): readonly HoldQueueEntry[] {
  if (snapshot.execution.hold_queue && snapshot.execution.hold_queue.length > 0) {
    return snapshot.execution.hold_queue;
  }
  const microvmId = snapshot.execution.virtax_telemetry?.microvm_id ?? 'virtax-fc-failclosed-00';
  return snapshot.execution.action_gates
    .filter((gate) => gate.decision !== 'ALLOW')
    .map((gate) => ({
      id: `HOLD-${gate.gate_id}`,
      failed_gate: gate.gate_id,
      reason_pt_br: `${gate.gate_id} (${USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}): veredito ${gate.decision} sob ${gate.policy_ref}.`,
      microvm_id: microvmId,
    }));
}

/**
 * Constrói a lista canônica de `SplitArtifactItem` (Lean 4 + WASM, diff e ablação ACAL)
 * a partir do snapshot AGI verificado, preservando digests SHA-256 canônicos.
 */
export function buildSplitArtifactsFromSnapshot(
  snapshot: UsfAgiSnapshotV1,
): readonly SplitArtifactItem[] {
  if (snapshot.execution.split_artifacts && snapshot.execution.split_artifacts.length > 0) {
    return snapshot.execution.split_artifacts;
  }
  const items: SplitArtifactItem[] = [];
  const firstInv = snapshot.evaluation.formal_invariants[0];
  if (firstInv) {
    items.push({
      kind: 'lean4-wasm',
      title: `${firstInv.inv_id} · ${firstInv.lean_module}`,
      jcs_sha256: firstInv.proof_digest,
      content: [
        `theorem ${firstInv.lean_module} : ActionGateFunnel G0..G5 := by`,
        `  -- sorry_count = ${firstInv.sorry_count}, wasm_parity = ${firstInv.wasm_parity}`,
        `  exact fail_closed_envelope_verified`,
      ].join('\n'),
    });
  }
  items.push({
    kind: 'diff',
    title: 'ActionGate G0..G5 · Diff de Envelope & Virtax/Firecracker',
    jcs_sha256: snapshot.jcs_sha256,
    content: snapshot.execution.action_gates
      .map(
        (gate) =>
          `${gate.decision === 'ALLOW' ? '+' : '-'} ${gate.gate_id} (${USF_AGI_ACTION_GATE_STAGES[gate.gate_id]}): ${gate.decision} [${gate.policy_ref}]`,
      )
      .join('\n'),
  });
  const firstAcal = snapshot.cognition.acal_evidence[0];
  if (firstAcal) {
    items.push({
      kind: 'acal-ablation',
      title: `${firstAcal.evidence_id} · ${firstAcal.ablation_contract}`,
      jcs_sha256: firstAcal.jcs_receipt_digest,
      content: [
        `contract: ${firstAcal.ablation_contract}`,
        `seeds: ${firstAcal.seeds_count} | p_value: ${firstAcal.p_value} | effect_size: ${firstAcal.effect_size}`,
        `tau: ${firstAcal.tau} (${mapUsfAgiTauToCanonical(firstAcal.tau)})`,
      ].join('\n'),
    });
  }
  return items;
}

/**
 * Exporta o snapshot AGI em JSON determinístico **RFC 8785 JCS** em modo *fail-closed*.
 */
export function exportUsfAgiSnapshotRfc8785Jcs(
  rawSnapshot: unknown,
  nowUtc?: string,
  filename = 'usf-p7-agi-snapshot.jcs.json',
): UsfJcsExportResult {
  const evaluation = evaluateUsfAgiSnapshot(rawSnapshot, nowUtc);
  if (evaluation.status !== 'VERIFIED' || !evaluation.snapshot) {
    return {
      ok: false,
      blocked: true,
      rfc: USF_JCS_SPEC_ID,
      reason: evaluation.reasonPtBr,
      issues: [
        {
          code: `AGI_SNAPSHOT_${evaluation.status}`,
          field: '$',
          message: evaluation.reasonPtBr,
        },
      ],
    };
  }

  const canonicalJson = canonicalizeRfc8785Jcs(evaluation.snapshot);
  const byteLength = new TextEncoder().encode(canonicalJson).byteLength;
  return {
    ok: true,
    blocked: false,
    rfc: USF_JCS_SPEC_ID,
    canonicalJson,
    sha256Hex: sha256Hex(canonicalJson),
    byteLength,
    filename,
  };
}
