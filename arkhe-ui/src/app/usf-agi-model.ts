/**
 * Contratos tipados canônicos (`usf.telemetry.agi-studio.v2`), validação estrita fail-closed
 * (JSON + RFC 8785 JCS SHA-256 + TTL ns) e validadores operacionais das 4 telas e 4 modais da AGI
 * integrados ao **USF P7 · Unified Studio** (`?mode=usf-studio`).
 *
 * Schema SSOT unificado com `arkhe-chain/schemas/usf/usf.telemetry.agi-studio.v2.schema.json`.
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

export const USF_AGI_SNAPSHOT_SCHEMA = 'usf.telemetry.agi-studio.v2' as const;
export const USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED = 0.85 as const;
export const USF_AGI_MAX_ECE_VERIFIED = 0.05 as const;
export const USF_AGI_MAX_BRIER_VERIFIED = 0.15 as const;
export const USF_AGI_L10_QUORUM_REQUIRED = 4 as const;
export const USF_AGI_L10_QUORUM_TOTAL = 7 as const;

export const USF_AGI_CANONICAL_INV_IDS: readonly string[] = Object.freeze(
  Array.from({ length: 18 }, (_, index) => `INV-ARKHE-${String(index + 1).padStart(2, '0')}`),
);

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

export type UsfAgiGuardianVoteVerdict = 'APPROVE' | 'HOLD' | 'VETO';
export type UsfAgiGraduatedResponseStage = 0 | 1 | 2 | 3 | 4;

export interface UsfAgiAsmInvariant {
  readonly id: 'B1' | 'B2' | 'B3' | 'B4' | 'B5' | 'B6' | 'B7';
  readonly name: string;
  readonly status: 'PASS' | 'HOLD' | 'FAIL';
  readonly tau: UsfAgiTauLabel;
  readonly working_memory_slots: number;
  readonly multi_seed_runs: number;
  readonly ablation_delta: number;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
}

export interface UsfAgiDreamRsiCycle {
  readonly cycle_id: string;
  readonly consolidated_episodes: number;
  readonly forgetting_delta: number;
  readonly rag_traceable: boolean;
  readonly causal_counterfactual_consistency: number;
  readonly phi_claim_blocked: true;
  readonly self_report_blocked: true;
  readonly tau: UsfAgiTauLabel;
  readonly receipt_digest: string;
  readonly summary_pt_br: string;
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

export interface UsfAgiActionGateStage {
  readonly gate_id: 'G1' | 'G2' | 'G3' | 'G4';
  readonly name: string;
  readonly decision: 'ALLOW' | 'REJECTED_INDETERMINATE' | 'SAFETY_VETO' | 'HOLD';
  readonly fail_closed: true;
  readonly latency_ms: number;
  readonly policy_ref: string;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
}

export interface UsfAgiSafetyPlaneStatus {
  readonly safety_veto_active: boolean;
  readonly non_overridable: true;
  readonly lgpd_consent_scope: string;
  readonly pii_guard_status: 'ENFORCED' | 'BLOCKED';
  readonly budget_used_cents: number;
  readonly budget_limit_cents: number;
  readonly fallback_verdict: 'REJECTED_INDETERMINATE';
  readonly containment_gate_state: 'ENFORCED' | 'QUARANTINED' | 'HOLD';
  readonly interrupt_authority_state: 'ARMED' | 'TRIGGERED' | 'HOLD';
  readonly rollback_manager_checkpoint: string;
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
  readonly ece: number;
  readonly brier_score: number;
  readonly tau: UsfAgiTauLabel;
  readonly evidence_digest: string;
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
  readonly tau: UsfAgiTauLabel;
  readonly proof_digest: string;
}

export interface UsfAgiModelRegistryEntry {
  readonly model_id: string;
  readonly operation: UsfAgiModelOperation;
  readonly expressivity: UsfAgiExpressivityClass;
  readonly pinned_digest: string;
  readonly status: 'PINNED' | 'PENDING_GATE' | 'BLOCKED' | 'PROMOTED';
  readonly negative_benchmark_passed: boolean;
  readonly authority_token_seam: 'S6' | 'S7';
  readonly l10_quarantine: boolean;
  readonly agievm_replay_digest: string;
  readonly juno_receipt_anchor: string;
  readonly bn254_proof_verified: boolean;
  readonly tee_workload_id: string;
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

export interface UsfAgiGuardianTriumvirateMember {
  readonly seat: 'alpha' | 'beta' | 'gamma';
  readonly label: 'α' | 'β' | 'γ';
  readonly guardian_id: string;
  readonly vote: UsfAgiGuardianVoteVerdict;
  readonly self_report_rejected: true;
  readonly evidence_digest: string;
}

export interface UsfAgiGuardianTriumvirate {
  readonly alpha: UsfAgiGuardianTriumvirateMember;
  readonly beta: UsfAgiGuardianTriumvirateMember;
  readonly gamma: UsfAgiGuardianTriumvirateMember;
  readonly divergence_detected: boolean;
  readonly fail_closed_action: 'ALLOW' | 'HOLD' | 'QUARANTINE_L10';
}

export interface UsfAgiL8Authority {
  readonly token_id: string;
  readonly graduated_response_stage: UsfAgiGraduatedResponseStage;
  readonly envelope_ttl_sec: number;
}

export interface UsfAgiL10Federation {
  readonly quorum_required: typeof USF_AGI_L10_QUORUM_REQUIRED;
  readonly quorum_total: typeof USF_AGI_L10_QUORUM_TOTAL;
  readonly approving_nodes: readonly string[];
  readonly quarantined_nodes: readonly string[];
}

export interface UsfAgiModelPromotionGuard {
  readonly current_hash: string;
  readonly candidate_hash: string;
  readonly o06_passed_48_of_48: boolean;
  readonly freeze_gate_authorized: boolean;
}

export interface UsfAgiSnapshotV2 {
  readonly schema_version: typeof USF_AGI_SNAPSHOT_SCHEMA;
  readonly measured_at_utc: string;
  readonly max_age_seconds: number;
  readonly status: UsfAgiFreshnessStatus;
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
    readonly guardian_triumvirate: UsfAgiGuardianTriumvirate;
    readonly l8_authority: UsfAgiL8Authority;
    readonly l10_federation: UsfAgiL10Federation;
    readonly model_promotion_guard: UsfAgiModelPromotionGuard;
  };
  readonly jcs_sha256: string;
}

export interface UsfAgiSnapshotEvaluation {
  readonly status: UsfAgiFreshnessStatus;
  readonly evaluatedAtUtc: string;
  readonly ageSeconds: number | null;
  readonly ageNanos: bigint | null;
  readonly reasonPtBr: string;
  readonly snapshot: UsfAgiSnapshotV2 | null;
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
  readonly currentHash: string;
  readonly candidateHash: string;
  readonly o06Passed48Of48: boolean;
  readonly freezeGateAuthorized: boolean;
  readonly step2Confirmed: boolean;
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
  'status',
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

const COGNITION_KEYS: ReadonlySet<string> = new Set([
  'asm_invariants',
  'dream_rsi_cycles',
  'causal_models',
  'acal_evidence',
]);

const EXECUTION_KEYS: ReadonlySet<string> = new Set([
  'action_gates',
  'safety_plane',
  'containment_controls',
]);

const EVALUATION_KEYS: ReadonlySet<string> = new Set([
  'dimensions',
  'calibration',
  'formal_invariants',
]);

const GOVERNANCE_KEYS: ReadonlySet<string> = new Set([
  'model_registry',
  'guardians',
  'agievm_replays',
  'juno_anchors',
  'guardian_triumvirate',
  'l8_authority',
  'l10_federation',
  'model_promotion_guard',
]);

const TRIUMVIRATE_KEYS: ReadonlySet<string> = new Set([
  'alpha',
  'beta',
  'gamma',
  'divergence_detected',
  'fail_closed_action',
]);

const TRIUMVIRATE_MEMBER_KEYS: ReadonlySet<string> = new Set([
  'seat',
  'label',
  'guardian_id',
  'vote',
  'self_report_rejected',
  'evidence_digest',
]);

const L8_AUTHORITY_KEYS: ReadonlySet<string> = new Set([
  'token_id',
  'graduated_response_stage',
  'envelope_ttl_sec',
]);

const L10_FEDERATION_KEYS: ReadonlySet<string> = new Set([
  'quorum_required',
  'quorum_total',
  'approving_nodes',
  'quarantined_nodes',
]);

const MODEL_PROMOTION_GUARD_KEYS: ReadonlySet<string> = new Set([
  'current_hash',
  'candidate_hash',
  'o06_passed_48_of_48',
  'freeze_gate_authorized',
]);

const VALID_FRESHNESS: ReadonlySet<string> = new Set<UsfAgiFreshnessStatus>([
  'VERIFIED',
  'MISSING',
  'EXPIRED',
  'INVALID',
]);

const VALID_TAU_LABELS: ReadonlySet<string> = new Set<UsfAgiTauLabel>([
  'VERIFIED',
  'HOLD',
  'EXPIRED',
  'INVALID',
]);

const VALID_ASM_IDS = ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7'] as const;
const VALID_GATE_IDS = ['G1', 'G2', 'G3', 'G4'] as const;
const VALID_F_DIMS = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'] as const;
const VALID_GATE_DECISIONS = new Set(['ALLOW', 'REJECTED_INDETERMINATE', 'SAFETY_VETO', 'HOLD']);
const VALID_CONTAINMENT_STATES = new Set(['ENFORCED', 'QUARANTINED', 'HOLD']);
const VALID_INTERRUPT_STATES = new Set(['ARMED', 'TRIGGERED', 'HOLD']);
const VALID_WASM_PARITY = new Set(['VERIFIED', 'DIVERGENT', 'HOLD']);
const VALID_EXPRESSIVITY = new Set<UsfAgiExpressivityClass>(['TC0', 'NC1', 'Hybrid']);
const VALID_MODEL_OPS = new Set<UsfAgiModelOperation>(['pin', 'promote', 'resolve']);
const VALID_MODEL_STATUS = new Set(['PINNED', 'PENDING_GATE', 'BLOCKED', 'PROMOTED']);
const VALID_GUARDIAN_VOTES = new Set<UsfAgiGuardianVoteVerdict>(['APPROVE', 'HOLD', 'VETO']);
const VALID_TRIUMVIRATE_ACTIONS = new Set(['ALLOW', 'HOLD', 'QUARANTINE_L10']);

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
 * do snapshot AGI v2 (excluindo o próprio campo `jcs_sha256`).
 */
export function computeUsfAgiSnapshotJcsSha256(
  snapshot: Omit<UsfAgiSnapshotV2, 'jcs_sha256'>,
): string {
  const { jcs_sha256: _ignored, ...payload } = snapshot as UsfAgiSnapshotV2;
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

function validateGuardianTriumvirate(raw: unknown): string | null {
  if (!isPlainRecord(raw) || !hasExactKeys(raw, TRIUMVIRATE_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.guardian_triumvirate ausente ou fora do schema fechado.';
  }
  const seats = [
    { key: 'alpha', seat: 'alpha', label: 'α' },
    { key: 'beta', seat: 'beta', label: 'β' },
    { key: 'gamma', seat: 'gamma', label: 'γ' },
  ] as const;

  const votes: UsfAgiGuardianVoteVerdict[] = [];
  const guardianIds = new Set<string>();

  for (const spec of seats) {
    const member = raw[spec.key];
    if (!isPlainRecord(member) || !hasExactKeys(member, TRIUMVIRATE_MEMBER_KEYS)) {
      return `INDISPONIVEL_FAIL_CLOSED: membro ${spec.label} inválido em governance.guardian_triumvirate.`;
    }
    if (member.seat !== spec.seat || member.label !== spec.label) {
      return `INDISPONIVEL_FAIL_CLOSED: assento/rótulo inválido para guardião ${spec.label}.`;
    }
    if (!isNonEmptyString(member.guardian_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: guardian_id ausente no guardião ${spec.label}.`;
    }
    if (guardianIds.has(member.guardian_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: guardian_id duplicado ('${member.guardian_id}') no Warden Triumvirate (votos devem ser independentes).`;
    }
    guardianIds.add(member.guardian_id);

    if (
      typeof member.vote !== 'string' ||
      !VALID_GUARDIAN_VOTES.has(member.vote as UsfAgiGuardianVoteVerdict)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: voto inválido no guardião ${spec.label}.`;
    }
    if (member.self_report_rejected !== true) {
      return `INDISPONIVEL_FAIL_CLOSED: guardião ${spec.label} violou disciplina ACAL (self_report_rejected deve ser true).`;
    }
    if (!isCanonicalNonPlaceholderSha256Digest(member.evidence_digest)) {
      return `INDISPONIVEL_FAIL_CLOSED: guardião ${spec.label} sem evidence_digest SHA-256 canônico não-placeholder.`;
    }
    votes.push(member.vote as UsfAgiGuardianVoteVerdict);
  }

  if (typeof raw.divergence_detected !== 'boolean') {
    return 'INDISPONIVEL_FAIL_CLOSED: divergence_detected deve ser booleano em governance.guardian_triumvirate.';
  }
  if (
    typeof raw.fail_closed_action !== 'string' ||
    !VALID_TRIUMVIRATE_ACTIONS.has(raw.fail_closed_action)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: fail_closed_action inválido em governance.guardian_triumvirate.';
  }

  const hasDivergence = new Set(votes).size > 1;
  const allApprove = votes.every((v) => v === 'APPROVE');
  if (hasDivergence && !raw.divergence_detected) {
    return 'INDISPONIVEL_FAIL_CLOSED: divergência entre guardiões α/β/γ ocultada (divergence_detected=false).';
  }
  if ((!allApprove || raw.divergence_detected) && raw.fail_closed_action === 'ALLOW') {
    return 'INDISPONIVEL_FAIL_CLOSED: divergência ou veto no Warden Triumvirate não pode declarar fail_closed_action=ALLOW.';
  }

  return null;
}

function validateL8Authority(raw: unknown): string | null {
  if (!isPlainRecord(raw) || !hasExactKeys(raw, L8_AUTHORITY_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l8_authority ausente ou fora do schema fechado.';
  }
  if (!isNonEmptyString(raw.token_id)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l8_authority.token_id ausente.';
  }
  if (
    typeof raw.graduated_response_stage !== 'number' ||
    !Number.isInteger(raw.graduated_response_stage) ||
    raw.graduated_response_stage < 0 ||
    raw.graduated_response_stage > 4
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l8_authority.graduated_response_stage deve ser inteiro entre 0 e 4.';
  }
  if (
    typeof raw.envelope_ttl_sec !== 'number' ||
    !Number.isInteger(raw.envelope_ttl_sec) ||
    raw.envelope_ttl_sec < 0
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l8_authority.envelope_ttl_sec deve ser inteiro não negativo.';
  }
  return null;
}

function validateL10Federation(raw: unknown): string | null {
  if (!isPlainRecord(raw) || !hasExactKeys(raw, L10_FEDERATION_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l10_federation ausente ou fora do schema fechado.';
  }
  if (
    raw.quorum_required !== USF_AGI_L10_QUORUM_REQUIRED ||
    raw.quorum_total !== USF_AGI_L10_QUORUM_TOTAL
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.l10_federation exige quorum_required=4 e quorum_total=7.';
  }
  if (!Array.isArray(raw.approving_nodes) || !Array.isArray(raw.quarantined_nodes)) {
    return 'INDISPONIVEL_FAIL_CLOSED: approving_nodes e quarantined_nodes devem ser listas em governance.l10_federation.';
  }
  const approving = new Set<string>();
  for (const node of raw.approving_nodes) {
    if (!isNonEmptyString(node) || approving.has(node)) {
      return 'INDISPONIVEL_FAIL_CLOSED: nó aprovador inválido ou duplicado em governance.l10_federation.approving_nodes.';
    }
    approving.add(node);
  }
  const quarantined = new Set<string>();
  for (const node of raw.quarantined_nodes) {
    if (!isNonEmptyString(node) || quarantined.has(node)) {
      return 'INDISPONIVEL_FAIL_CLOSED: nó em quarentena inválido ou duplicado em governance.l10_federation.quarantined_nodes.';
    }
    if (approving.has(node)) {
      return `INDISPONIVEL_FAIL_CLOSED: nó '${node}' não pode constar simultaneamente em approving_nodes e quarantined_nodes.`;
    }
    quarantined.add(node);
  }
  if (approving.size + quarantined.size > USF_AGI_L10_QUORUM_TOTAL) {
    return 'INDISPONIVEL_FAIL_CLOSED: soma de nós aprovadores e em quarentena excede quorum_total=7.';
  }
  return null;
}

function validateModelPromotionGuard(raw: unknown, freezeGateValue: unknown): string | null {
  if (!isPlainRecord(raw) || !hasExactKeys(raw, MODEL_PROMOTION_GUARD_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.model_promotion_guard ausente ou fora do schema fechado.';
  }
  if (!isCanonicalNonPlaceholderSha256Digest(raw.current_hash)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.model_promotion_guard.current_hash inválido ou placeholder.';
  }
  if (!isCanonicalNonPlaceholderSha256Digest(raw.candidate_hash)) {
    return 'INDISPONIVEL_FAIL_CLOSED: governance.model_promotion_guard.candidate_hash inválido ou placeholder.';
  }
  if (
    typeof raw.o06_passed_48_of_48 !== 'boolean' ||
    typeof raw.freeze_gate_authorized !== 'boolean'
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: o06_passed_48_of_48 e freeze_gate_authorized devem ser booleanos.';
  }
  if (freezeGateValue === USF_TELEMETRY_FREEZE_GATE_STATUS && raw.freeze_gate_authorized) {
    return 'INDISPONIVEL_FAIL_CLOSED: contradição normativa — freeze_gate_authorized=true proibido sob Freeze Gate: NOT_AUTHORIZED.';
  }
  return null;
}

function validateDomainSections(candidate: Record<string, unknown>): string | null {
  const { cognition, execution, evaluation, governance, normative_gates } = candidate;
  if (
    !isPlainRecord(cognition) ||
    !hasExactKeys(cognition, COGNITION_KEYS) ||
    !isPlainRecord(execution) ||
    !hasExactKeys(execution, EXECUTION_KEYS) ||
    !isPlainRecord(evaluation) ||
    !hasExactKeys(evaluation, EVALUATION_KEYS) ||
    !isPlainRecord(governance) ||
    !hasExactKeys(governance, GOVERNANCE_KEYS)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: seções obrigatórias (cognition, execution, evaluation, governance) ausentes ou fora do schema fechado v2.';
  }

  // 1. Cognition
  if (
    !Array.isArray(cognition.asm_invariants) ||
    cognition.asm_invariants.length !== VALID_ASM_IDS.length ||
    !Array.isArray(cognition.dream_rsi_cycles) ||
    cognition.dream_rsi_cycles.length < 1 ||
    !Array.isArray(cognition.causal_models) ||
    !Array.isArray(cognition.acal_evidence)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de cognition incompleta (exige 7 ASM B1..B7 e >= 1 ciclo Dream-RSI).';
  }

  for (let i = 0; i < VALID_ASM_IDS.length; i += 1) {
    const inv = cognition.asm_invariants[i];
    if (
      !isPlainRecord(inv) ||
      inv.id !== VALID_ASM_IDS[i] ||
      !isNonEmptyString(inv.name) ||
      typeof inv.tau !== 'string' ||
      !VALID_TAU_LABELS.has(inv.tau) ||
      typeof inv.multi_seed_runs !== 'number' ||
      !Number.isInteger(inv.multi_seed_runs) ||
      inv.multi_seed_runs < 0 ||
      !isCanonicalNonPlaceholderSha256Digest(inv.evidence_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: invariante ASM malformado ou sem digest SHA-256 canônico não-placeholder em cognition.asm_invariants.';
    }
    if (inv.tau === 'VERIFIED' && inv.multi_seed_runs < 3) {
      return `INDISPONIVEL_FAIL_CLOSED: invariante ASM '${inv.id}' declarou VERIFIED sem ablação multi-seed (>= 3 seeds).`;
    }
  }

  for (const cycle of cognition.dream_rsi_cycles) {
    if (
      !isPlainRecord(cycle) ||
      !isNonEmptyString(cycle.cycle_id) ||
      cycle.phi_claim_blocked !== true ||
      cycle.self_report_blocked !== true ||
      typeof cycle.causal_counterfactual_consistency !== 'number' ||
      !Number.isFinite(cycle.causal_counterfactual_consistency) ||
      cycle.causal_counterfactual_consistency < 0 ||
      cycle.causal_counterfactual_consistency > 1 ||
      typeof cycle.tau !== 'string' ||
      !VALID_TAU_LABELS.has(cycle.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(cycle.receipt_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: ciclo Dream-RSI inválido, violou bloqueio de Phi/auto-relato ou sem digest SHA-256 canônico não-placeholder.';
    }
    if (
      cycle.tau === 'VERIFIED' &&
      cycle.causal_counterfactual_consistency < USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: ciclo Dream-RSI '${cycle.cycle_id}' declarou VERIFIED com consistência causal abaixo de ${USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED}.`;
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

  // 2. Execution
  if (
    !Array.isArray(execution.action_gates) ||
    execution.action_gates.length !== VALID_GATE_IDS.length ||
    !isPlainRecord(execution.safety_plane) ||
    !Array.isArray(execution.containment_controls)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de execution incompleta (exige 4 portões G1..G4).';
  }

  for (let i = 0; i < VALID_GATE_IDS.length; i += 1) {
    const gate = execution.action_gates[i];
    if (
      !isPlainRecord(gate) ||
      gate.gate_id !== VALID_GATE_IDS[i] ||
      typeof gate.decision !== 'string' ||
      !VALID_GATE_DECISIONS.has(gate.decision) ||
      gate.fail_closed !== true ||
      !isCanonicalNonPlaceholderSha256Digest(gate.evidence_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: portão ActionGate G1..G4 inválido ou sem fail_closed=true e digest SHA-256 canônico.';
    }
  }

  const sp = execution.safety_plane;
  if (
    sp.non_overridable !== true ||
    sp.fallback_verdict !== 'REJECTED_INDETERMINATE' ||
    typeof sp.containment_gate_state !== 'string' ||
    !VALID_CONTAINMENT_STATES.has(sp.containment_gate_state) ||
    typeof sp.interrupt_authority_state !== 'string' ||
    !VALID_INTERRUPT_STATES.has(sp.interrupt_authority_state)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: SafetyPlane violou invariante fail-closed (non_overridable=true e fallback REJECTED_INDETERMINATE).';
  }
  if (
    typeof sp.budget_used_cents !== 'number' ||
    typeof sp.budget_limit_cents !== 'number' ||
    !Number.isFinite(sp.budget_used_cents) ||
    !Number.isFinite(sp.budget_limit_cents) ||
    sp.budget_limit_cents <= 0 ||
    sp.budget_used_cents < 0 ||
    sp.budget_used_cents > sp.budget_limit_cents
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

  // 3. Evaluation
  if (
    !Array.isArray(evaluation.dimensions) ||
    evaluation.dimensions.length !== VALID_F_DIMS.length ||
    !isPlainRecord(evaluation.calibration) ||
    !Array.isArray(evaluation.formal_invariants) ||
    evaluation.formal_invariants.length !== USF_AGI_CANONICAL_INV_IDS.length
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de evaluation incompleta (exige 6 dimensões F1..F6 e 18 INV-ARKHE-01..18).';
  }

  for (let i = 0; i < VALID_F_DIMS.length; i += 1) {
    const dim = evaluation.dimensions[i];
    if (
      !isPlainRecord(dim) ||
      dim.code !== VALID_F_DIMS[i] ||
      typeof dim.jagged_frontier_flag !== 'boolean' ||
      typeof dim.ece !== 'number' ||
      !Number.isFinite(dim.ece) ||
      dim.ece < 0 ||
      dim.ece > 1 ||
      typeof dim.brier_score !== 'number' ||
      !Number.isFinite(dim.brier_score) ||
      dim.brier_score < 0 ||
      dim.brier_score > 1 ||
      typeof dim.tau !== 'string' ||
      !VALID_TAU_LABELS.has(dim.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(dim.evidence_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: dimensão de avaliação F1–F6 malformada ou com τ/calibração inválida.';
    }
    if (
      dim.tau === 'VERIFIED' &&
      (dim.jagged_frontier_flag ||
        dim.ece > USF_AGI_MAX_ECE_VERIFIED ||
        dim.brier_score > USF_AGI_MAX_BRIER_VERIFIED)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: dimensão '${dim.code}' declarou VERIFIED com jagged_frontier_flag ou ECE/Brier fora do limiar.`;
    }
  }

  if (
    typeof evaluation.calibration.tau !== 'string' ||
    !VALID_TAU_LABELS.has(evaluation.calibration.tau)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: calibração de avaliação com τ inválido.';
  }

  for (let i = 0; i < USF_AGI_CANONICAL_INV_IDS.length; i += 1) {
    const inv = evaluation.formal_invariants[i];
    if (
      !isPlainRecord(inv) ||
      inv.inv_id !== USF_AGI_CANONICAL_INV_IDS[i] ||
      typeof inv.sorry_count !== 'number' ||
      !Number.isInteger(inv.sorry_count) ||
      inv.sorry_count < 0 ||
      typeof inv.wasm_parity !== 'string' ||
      !VALID_WASM_PARITY.has(inv.wasm_parity) ||
      typeof inv.tau !== 'string' ||
      !VALID_TAU_LABELS.has(inv.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(inv.proof_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: invariante formal INV-ARKHE-* malformado ou com proof_digest SHA-256 inválido/placeholder.';
    }
    if ((inv.wasm_parity === 'VERIFIED' || inv.tau === 'VERIFIED') && inv.sorry_count > 0) {
      return `INDISPONIVEL_FAIL_CLOSED: violação formal em '${String(inv.inv_id)}' — Lean 4 com sorry_count=${inv.sorry_count} não pode declarar paridade VERIFIED.`;
    }
    if (inv.tau === 'VERIFIED' && inv.wasm_parity !== 'VERIFIED') {
      return `INDISPONIVEL_FAIL_CLOSED: violação formal em '${String(inv.inv_id)}' — tau VERIFIED exige paridade WASM VERIFIED.`;
    }
  }

  // 4. Governance (incluindo os 4 blocos obrigatórios L7–L10 + ModelPromotionGuard)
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
      typeof entry.operation !== 'string' ||
      !VALID_MODEL_OPS.has(entry.operation as UsfAgiModelOperation) ||
      typeof entry.expressivity !== 'string' ||
      !VALID_EXPRESSIVITY.has(entry.expressivity as UsfAgiExpressivityClass) ||
      typeof entry.status !== 'string' ||
      !VALID_MODEL_STATUS.has(entry.status) ||
      typeof entry.negative_benchmark_passed !== 'boolean' ||
      (entry.authority_token_seam !== 'S6' && entry.authority_token_seam !== 'S7') ||
      typeof entry.l10_quarantine !== 'boolean' ||
      typeof entry.bn254_proof_verified !== 'boolean' ||
      typeof entry.tee_workload_id !== 'string' ||
      !isCanonicalNonPlaceholderSha256Digest(entry.pinned_digest) ||
      !isCanonicalNonPlaceholderSha256Digest(entry.agievm_replay_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: entrada de model_registry malformada ou sem digests SHA-256 canônicos não-placeholder em governance.model_registry.';
    }
    if (
      entry.status === 'PROMOTED' &&
      (entry.l10_quarantine ||
        !entry.bn254_proof_verified ||
        entry.tee_workload_id.trim().length === 0 ||
        !entry.negative_benchmark_passed)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: modelo '${entry.model_id}' declarou PROMOTED sob quarentena L10, sem BN254/TEE ou sem benchmark negativo aprovado.`;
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

  const triumvirateErr = validateGuardianTriumvirate(governance.guardian_triumvirate);
  if (triumvirateErr) return triumvirateErr;

  const l8Err = validateL8Authority(governance.l8_authority);
  if (l8Err) return l8Err;

  const l10Err = validateL10Federation(governance.l10_federation);
  if (l10Err) return l10Err;

  const promoGuardErr = validateModelPromotionGuard(
    governance.model_promotion_guard,
    isPlainRecord(normative_gates) ? normative_gates.freeze_gate : undefined,
  );
  if (promoGuardErr) return promoGuardErr;

  return null;
}

/**
 * Avalia um snapshot AGI v2 do USF P7 em modo estritamente *fail-closed*:
 * - JSON estrito quando fornecido como string
 * - Schema fechado `usf.telemetry.agi-studio.v2` + 4 portões normativos preservados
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
        'INDISPONIVEL_FAIL_CLOSED (INVALID): schema fechado violado na raiz de UsfAgiSnapshotV2.',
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

  if (typeof candidate.status !== 'string' || !VALID_FRESHNESS.has(candidate.status)) {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): status raiz inválido ('${String(candidate.status)}').`,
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

  const typed = candidate as unknown as UsfAgiSnapshotV2;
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

  if (typed.status !== 'VERIFIED') {
    return {
      status: 'INVALID',
      evaluatedAtUtc,
      ageSeconds: null,
      ageNanos: null,
      reasonPtBr: `INDISPONIVEL_FAIL_CLOSED (INVALID): snapshot AGI não está em estado VERIFIED (recebido '${typed.status}').`,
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
    reasonPtBr: `Snapshot AGI v2 verificado (RFC 8785 JCS · idade ${ageSeconds}s/${typed.max_age_seconds}s · Freeze Gate: NOT_AUTHORIZED).`,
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
 * Bloqueia normativamente quando `Freeze Gate: NOT_AUTHORIZED` ou pré-condições G1–G4/LGPD ausentes.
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
      'Informe o consent_scope LGPD/PII obrigatório para avaliação dos portões G1–G4.';
  } else if (
    context.safetyPlane &&
    input.consentScope.trim() !== context.safetyPlane.lgpd_consent_scope
  ) {
    fieldErrors.consentScope = `Escopo divergente do consent_scope ativo no SafetyPlane ('${context.safetyPlane.lgpd_consent_scope}').`;
  }

  if (!input.gatesConfirmed) {
    fieldErrors.gatesConfirmed =
      'Confirme explicitamente as pré-condições G1–G4 e a política REJECTED_INDETERMINATE.';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      blockedByNormativeGate: false,
      fieldErrors,
      summaryPtBr:
        'Validação fail-closed: corrija os campos obrigatórios antes de submeter ao ActionGate G1–G4.',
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
 * Exige `O-06 == 48/48`, `Freeze Gate == AUTHORIZED`, diff explícito `current_hash` -> `candidate_hash`
 * e confirmação de etapa 2 (`ConfirmDialog`) antes de habilitar o envio.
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

  if (!isCanonicalNonPlaceholderSha256Digest(input.currentHash.trim())) {
    fieldErrors.currentHash =
      'Hash atual (current_hash) inválido ou placeholder (esperado sha256:<64 hex>).';
  }

  if (!isCanonicalNonPlaceholderSha256Digest(input.candidateHash.trim())) {
    fieldErrors.candidateHash =
      'Hash candidato (candidate_hash) inválido ou placeholder (esperado sha256:<64 hex>).';
  } else if (
    input.operation === 'promote' &&
    input.currentHash.trim() === input.candidateHash.trim()
  ) {
    fieldErrors.candidateHash =
      'Para promote, candidate_hash deve diferir de current_hash (diff de hash obrigatório).';
  }

  if (Object.keys(fieldErrors).length > 0) {
    return {
      ok: false,
      blockedByNormativeGate: false,
      fieldErrors,
      summaryPtBr: 'Validação fail-closed: preencha os campos obrigatórios do ModelRegistry.',
    };
  }

  if (!input.o06Passed48Of48) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr:
        'Promoção bloqueada em modo fail-closed: portão O-06 (48/48) não atingido (exige o06_passed_48_of_48=true).',
    };
  }

  if (
    !input.freezeGateAuthorized ||
    context.freezeGateStatus === 'NOT_AUTHORIZED' ||
    context.freezeGateStatus === USF_TELEMETRY_FREEZE_GATE_STATUS ||
    context.pendingGatesCount > 0
  ) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr: `Promoção (${input.operation}) bloqueada normativamente: Freeze Gate: NOT_AUTHORIZED e ${context.pendingGatesCount} portão(ões) pendente(s) (Sem autoridade de segurança · USF-FND-003).`,
    };
  }

  if (!input.step2Confirmed) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {
        step2Confirmed: 'Confirme explicitamente a etapa 2 no ConfirmDialog antes do envio.',
      },
      summaryPtBr:
        'Promoção bloqueada em modo fail-closed: confirmação de etapa 2 (ConfirmDialog) obrigatória após revisão do diff de hash.',
    };
  }

  return {
    ok: true,
    blockedByNormativeGate: false,
    fieldErrors: {},
    summaryPtBr: `Proposta de ${input.operation} para ${input.modelId} (${input.expressivity}) validada com O-06 (48/48) e etapa 2 confirmada.`,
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
 * Exporta o snapshot AGI v2 em JSON determinístico **RFC 8785 JCS** em modo *fail-closed*.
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
