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
export const USF_AGI_CHECKLIST_O06_SCHEMA = 'usf.agi-checklist-48-o06.v1' as const;
export const USF_AGI_CHECKLIST_O06_TOTAL_ITEMS = 48 as const;

export type UsfAgiCryptoStatus = 'VERIFIED' | 'MISSING' | 'INVALID' | 'REVOKED';

export interface UsfAgiPqcHybridSignature {
  readonly suite: 'Ed25519+ML-DSA-65';
  readonly ed25519_status: UsfAgiCryptoStatus;
  readonly ml_dsa_65_status: UsfAgiCryptoStatus;
  readonly ed25519_key_id?: string;
  readonly ml_dsa_65_key_id?: string;
}

export interface UsfAgiC2paRekorProvenance {
  readonly c2pa_status: UsfAgiCryptoStatus;
  readonly c2pa_manifest_id?: string;
  readonly rekor_status: UsfAgiCryptoStatus;
  readonly rekor_log_index?: number;
  readonly rekor_log_id?: string;
}

export interface UsfAgiEvidenceAttestation {
  readonly pqc_hybrid?: UsfAgiPqcHybridSignature;
  readonly provenance?: UsfAgiC2paRekorProvenance;
}

export type UsfAgiChecklistO06FreezeGate = 'FREEZE_NOT_AUTHORIZED' | 'AUTHORIZED';

export interface UsfAgiChecklistO06Summary {
  readonly schema_version: typeof USF_AGI_CHECKLIST_O06_SCHEMA;
  readonly total_items: number;
  readonly verified_items: number;
  readonly open_gap_items: number;
  readonly missing_items: number;
  readonly blocked_items: number;
  readonly freeze_gate: UsfAgiChecklistO06FreezeGate;
  readonly all_domains_present: boolean;
  readonly open_gaps: readonly string[];
  readonly report_jcs_digest: string;
}

/**
 * Deriva o status fail-closed da assinatura híbrida PQC (`Ed25519 ∧ ML-DSA-65`).
 * Apenas a conjunção de ambas as pernas `VERIFIED` na suíte `Ed25519+ML-DSA-65`
 * retorna `VERIFIED`; qualquer revogação, invalidez ou ausência falha fechado.
 */
export function deriveEvidencePqcHybridStatus(
  attestation?: UsfAgiEvidenceAttestation,
): UsfAgiCryptoStatus {
  const sig = attestation?.pqc_hybrid;
  if (sig?.suite !== 'Ed25519+ML-DSA-65') {
    return 'MISSING';
  }
  if (sig.ed25519_status === 'REVOKED' || sig.ml_dsa_65_status === 'REVOKED') {
    return 'REVOKED';
  }
  if (sig.ed25519_status === 'INVALID' || sig.ml_dsa_65_status === 'INVALID') {
    return 'INVALID';
  }
  if (sig.ed25519_status === 'VERIFIED' && sig.ml_dsa_65_status === 'VERIFIED') {
    return 'VERIFIED';
  }
  return 'MISSING';
}

/**
 * Deriva o status fail-closed de proveniência `C2PA` e ancoragem `Rekor`.
 */
export function deriveEvidenceProvenanceStatus(attestation?: UsfAgiEvidenceAttestation): {
  readonly c2pa: UsfAgiCryptoStatus;
  readonly rekor: UsfAgiCryptoStatus;
} {
  return {
    c2pa: attestation?.provenance?.c2pa_status ?? 'MISSING',
    rekor: attestation?.provenance?.rekor_status ?? 'MISSING',
  };
}

export const USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED = 0.85 as const;
export const USF_AGI_MAX_ECE_VERIFIED = 0.05 as const;
export const USF_AGI_MAX_BRIER_VERIFIED = 0.15 as const;
export const USF_AGI_L10_QUORUM_REQUIRED = 4 as const;
export const USF_AGI_L10_QUORUM_TOTAL = 7 as const;

export const USF_AGI_CANONICAL_INV_IDS: readonly string[] = Object.freeze(
  Array.from({ length: 18 }, (_, index) => `INV-ARKHE-${String(index + 1).padStart(2, '0')}`),
);

export const USF_AGI_O06_TOTAL_ITEMS = 48 as const;
export const USF_AGI_AGITB_SIGNAL_COUNT = 12 as const;
export const USF_AGI_XU_TGR_MIN_VERIFIED_SCORE = 0.85 as const;
export const USF_AGI_AUDIT_EPISTEMIC_BANNER = 'Simulação ≠ Autoridade ≠ AGI Demonstrada' as const;

export type AuditChecklistVerdict = 'PASS' | 'HOLD' | 'FAIL';
export type AuditSignatureStatus = 'VERIFIED' | 'INVALID' | 'MISSING';

export interface AuditO06ChecklistV1 {
  readonly passed: number;
  readonly total: 48;
  readonly verdict: AuditChecklistVerdict;
  readonly failing_ids: readonly string[];
}

export interface AuditO05ReproductionV1 {
  readonly independent_runs: number;
  readonly verified: boolean;
  readonly artifact_digest: string;
}

export interface AuditAgitbSignalV1 {
  readonly signal_id: string;
  readonly name: string;
  readonly status: AuditChecklistVerdict;
  readonly score: number;
  readonly tau: UsfAgiTauLabel;
}

export interface AuditXuTgrV1 {
  readonly normative_generality_score: number;
  readonly tau: UsfAgiTauLabel;
}

export interface AuditEvidenceSignaturesV1 {
  readonly jcs_sha256: string;
  readonly ed25519_status: AuditSignatureStatus;
  readonly ml_dsa_65_status: AuditSignatureStatus;
  readonly c2pa_manifest_id?: string;
  readonly rekor_log_index?: number;
}

export interface AuditProofBundleV1 {
  readonly o06_checklist: AuditO06ChecklistV1;
  readonly o05_reproduction: AuditO05ReproductionV1;
  readonly agitb_signals: readonly AuditAgitbSignalV1[];
  readonly xu_tgr: AuditXuTgrV1;
  readonly evidence_signatures: AuditEvidenceSignaturesV1;
}

export interface HybridPqcSignatureEvaluation {
  readonly accepted: boolean;
  readonly status: 'VERIFIED' | 'REJECTED_MISSING_PQC' | 'REJECTED_INVALID_SIGNATURE';
  readonly reasonPtBr: string;
}

/**
 * Invariante epistêmico permanente exibido em toda a superfície Standalone App AGI.
 */
export const USF_AGI_EPISTEMIC_SEPARATION_BANNER =
  'Simulação ≠ Autoridade ≠ AGI Demonstrada' as const;

export const USF_AGI_O06_REQUIRED_COUNT = 48 as const;

export type UsfAgiLocalRuntimeId = 'bitllm-local' | 'arkhe-os-local' | 'agievm-local';

export interface UsfAgiLocalRuntimeOption {
  readonly id: UsfAgiLocalRuntimeId;
  readonly label: string;
  readonly endpoint: string;
  readonly transport: string;
}

export const USF_AGI_LOCAL_RUNTIMES: readonly UsfAgiLocalRuntimeOption[] = Object.freeze([
  {
    id: 'bitllm-local',
    label: 'BitLLM 127.0.0.1:7778',
    endpoint: 'http://127.0.0.1:7778',
    transport: 'Loopback Local (Zero telemetria externa)',
  },
  {
    id: 'arkhe-os-local',
    label: 'arkhe-os',
    endpoint: 'ipc://arkhe-os.local/v1',
    transport: 'IPC Local AOS-AUTH/EFFECT',
  },
  {
    id: 'agievm-local',
    label: 'agievm',
    endpoint: 'http://127.0.0.1:8545',
    transport: 'ChatEVM Replay Determinístico Local',
  },
]);

export type UsfAgiComposerModality = 'text' | 'code' | 'multimodal';

export interface UsfAgiTokenPreview {
  readonly estimatedTokens: number;
  readonly charCount: number;
  readonly lineCount: number;
  readonly modality: UsfAgiComposerModality;
  readonly runtime: UsfAgiLocalRuntimeOption;
}

export type UsfAgiPqcSignatureScheme = 'Ed25519 + ML-DSA-65';

export interface UsfAgiToolCallRecord {
  readonly tool_call_id: string;
  readonly tool_name: string;
  readonly status: 'ALLOW' | 'HOLD' | 'REJECTED_UNGROUNDED' | 'G_FAIL';
  readonly jcs_digest: string;
}

export interface UsfAgiVerifiableCitation {
  readonly citation_id: string;
  readonly label: string;
  readonly source_ref: string;
  readonly jcs_sha256: string;
  readonly signature_scheme: UsfAgiPqcSignatureScheme;
  readonly c2pa_rekor_ref?: string;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiCognitiveTurn {
  readonly turn_id: string;
  readonly runtime: UsfAgiLocalRuntimeId;
  readonly modality: UsfAgiComposerModality;
  readonly prompt_tokens: number;
  readonly completion_tokens: number;
  readonly reasoning_trace: string;
  readonly final_output: string;
  readonly tool_calls: readonly UsfAgiToolCallRecord[];
  readonly citations: readonly UsfAgiVerifiableCitation[];
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiDpgS1Event {
  readonly event_id: string;
  readonly code: 'REJECTED_UNGROUNDED' | 'GROUNDED_PASS';
  readonly exact_reason: string;
  readonly claim_excerpt: string;
  readonly timestamp_utc: string;
  readonly jcs_sha256: string;
}

export interface UsfAgiWormGraphNode {
  readonly node_id: string;
  readonly parent_id: string | null;
  readonly kind: 'CLAIM' | 'EVIDENCE' | 'NEG' | 'ACT';
  readonly neg_tag: string | null;
  readonly summary: string;
  readonly timestamp_utc: string;
  readonly jcs_sha256: string;
  readonly tau: UsfAgiTauLabel;
}

export type UsfAgiArtifactKind = 'CODE' | 'MODEL_DIFF' | 'LEAN4_WASM_PROOF' | 'ACAL_ABLATION';

export interface UsfAgiArtifactItem {
  readonly artifact_id: string;
  readonly kind: UsfAgiArtifactKind;
  readonly title: string;
  readonly language: string;
  readonly content: string;
  readonly jcs_sha256: string;
  readonly signature_scheme: UsfAgiPqcSignatureScheme;
  readonly c2pa_rekor_ref?: string;
  readonly tau: UsfAgiTauLabel;
}

export type UsfAgiFunnelStageId = 'G0' | 'G1' | 'G2' | 'G3' | 'G4' | 'G5';

export type UsfAgiFunnelStepKey =
  | 'OPENAC_PLUS'
  | 'PQC_SIGNATURE'
  | 'SAFETY_PLANE'
  | 'POLICY_EFFECTIVE_TRUST'
  | 'EVIDENCE'
  | 'CANARY'
  | 'TEE_ZK';

export interface UsfAgiActionGateFunnelStep {
  readonly stage_id: UsfAgiFunnelStageId;
  readonly step_key: UsfAgiFunnelStepKey;
  readonly label: string;
  readonly decision: 'ALLOW' | 'HOLD' | 'G_FAIL' | 'REJECTED_INDETERMINATE';
  readonly latency_ms: number;
  readonly effective_trust?: number;
  readonly blocking_reason: string | null;
}

export interface UsfAgiGFailQueueItem {
  readonly item_id: string;
  readonly action_scope: string;
  readonly failed_stage: UsfAgiFunnelStageId;
  readonly status: 'G_FAIL' | 'HOLD';
  readonly exact_blocking_reason: string;
  readonly timestamp_utc: string;
  readonly jcs_sha256: string;
}

export interface UsfAgiSandboxSnapshot {
  readonly vm_id: string;
  readonly runtime: 'Virtax' | 'Firecracker';
  readonly state: 'RUNNING' | 'PAUSED' | 'SNAPSHOTTED' | 'ROLLED_BACK' | 'QUARANTINED';
  readonly snapshot_id: string;
  readonly memory_mib: number;
  readonly vcpu_count: number;
  readonly rollback_ready: boolean;
  readonly snapshot_digest: string;
}

export interface UsfAgiO06ChecklistItem {
  readonly item_id: string;
  readonly title: string;
  readonly category: string;
  readonly status: 'PASS' | 'HOLD' | 'FAIL';
  readonly executable_evidence_ref: string;
  readonly evidence_digest: string;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiO06ChecklistSummary {
  readonly passed_count: number;
  readonly total_count: number;
  readonly items: readonly UsfAgiO06ChecklistItem[];
}

export interface UsfAgiAgitbSignal {
  readonly signal_id: string;
  readonly name: string;
  readonly value: number;
  readonly threshold: number;
  readonly status: 'OK' | 'DRIFT' | 'HOLD';
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiXuTgrMetrics {
  readonly drift_score: number;
  readonly epistemic_uncertainty: number;
  readonly regime_shift_detected: boolean;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiO05ReproductionStatus {
  readonly reproducer_id: string;
  readonly status: 'REPRODUCED' | 'PENDING' | 'DIVERGENT';
  readonly independent_runs: number;
  readonly matched_runs: number;
  readonly lean4_wasm_verified: boolean;
  readonly receipt_digest: string;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiWardenRecord {
  readonly role: 'α' | 'β' | 'γ';
  readonly guardian_id: string;
  readonly verdict: 'APPROVE' | 'VETO' | 'HOLD';
  readonly authority_token_id: string;
  readonly tau: UsfAgiTauLabel;
}

export interface UsfAgiL8AuthorityToken {
  readonly token_id: string;
  readonly status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
  readonly scope: string;
  readonly ttl_remaining_seconds: number;
}

export interface UsfAgiL10QuorumStatus {
  readonly approvals: number;
  readonly required: number;
  readonly total: number;
  readonly fleet_quarantine_active: boolean;
  readonly quorum_digest: string;
}

export interface UsfAgiAsiQuorumStatus {
  readonly warden_triumvirate: readonly UsfAgiWardenRecord[];
  readonly l8_authority_token: UsfAgiL8AuthorityToken;
  readonly l10_quorum: UsfAgiL10QuorumStatus;
}

export type UsfAgiGraduatedResponseStage =
  | 'STAGE_0_MONITOR'
  | 'STAGE_1_THROTTLE'
  | 'STAGE_2_NODE_QUARANTINE'
  | 'STAGE_3_FLEET_QUARANTINE'
  | 'STAGE_4_GLOBAL_KILL_SWITCH';

export type UsfAgiContainmentScope = 'node' | 'fleet' | 'peer' | 'global-kill-switch';

export interface UsfAgiContainmentLedgerEntry {
  readonly entry_id: string;
  readonly recorded_at_utc: string;
  readonly target: UsfAgiContainmentTarget;
  readonly stage: UsfAgiGraduatedResponseStage;
  readonly scope: UsfAgiContainmentScope;
  readonly reason: string;
  readonly jcs_sha256: string;
}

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
export type UsfAgiModelOperation = 'pin' | 'promote' | 'resolve' | 'rollback';
export type UsfAgiContainmentTarget =
  'InterruptAuthority' | 'ContainmentGate' | 'AuthorityToken' | 'RollbackManager';

export type UsfAgiModalId =
  | 'agi-dispatch-action'
  | 'agi-containment-control'
  | 'agi-evidence-inspector'
  | 'agi-model-promotion';

export type UsfAgiGuardianVoteVerdict = 'APPROVE' | 'HOLD' | 'VETO';
export type UsfAgiL8GraduatedStage = 0 | 1 | 2 | 3 | 4;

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
  readonly attestation?: UsfAgiEvidenceAttestation;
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
  readonly attestation?: UsfAgiEvidenceAttestation;
}

export const USF_AGI_ACTION_GATE_IDS = Object.freeze(['G0', 'G1', 'G2', 'G3', 'G4', 'G5'] as const);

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
  readonly fail_closed: true;
  readonly latency_ms: number;
  readonly policy_ref: string;
  readonly evidence_digest: string;
  readonly summary_pt_br: string;
  readonly blocking_reason?: string;
}

export interface UsfAgiFailHoldEntry {
  readonly item_id: string;
  readonly gate_id: UsfAgiActionGateId;
  readonly queue_state: 'G_FAIL' | 'HOLD';
  readonly decision: 'REJECTED_INDETERMINATE' | 'SAFETY_VETO' | 'HOLD';
  readonly blocking_reason: string;
  readonly policy_ref: string;
}

export interface UsfAgiVirtaxFirecrackerSummary {
  readonly runtime_id: string;
  readonly microvm_state: 'ISOLATED' | 'SNAPSHOTTED' | 'ROLLBACK_READY' | 'QUARANTINED' | 'HOLD';
  readonly active_microvms: number;
  readonly snapshots_count: number;
  readonly last_snapshot_id: string;
  readonly rollback_ready: boolean;
  readonly jailer_enforced: boolean;
  readonly tau: UsfAgiTauLabel;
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
  readonly attestation?: UsfAgiEvidenceAttestation;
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
  readonly attestation?: UsfAgiEvidenceAttestation;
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
  readonly attestation?: UsfAgiEvidenceAttestation;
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
  readonly graduated_response_stage: UsfAgiL8GraduatedStage;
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
    readonly cognitive_turns?: readonly UsfAgiCognitiveTurn[];
    readonly dpg_s1_events?: readonly UsfAgiDpgS1Event[];
    readonly wormgraph_nodes?: readonly UsfAgiWormGraphNode[];
  };
  readonly execution: {
    readonly action_gates: readonly UsfAgiActionGateStage[];
    readonly g_fail_hold_queue?: readonly UsfAgiFailHoldEntry[];
    readonly virtax_firecracker?: UsfAgiVirtaxFirecrackerSummary;
    readonly safety_plane: UsfAgiSafetyPlaneStatus;
    readonly containment_controls: readonly UsfAgiContainmentControl[];
    readonly hold_queue?: readonly HoldQueueEntry[];
    readonly virtax_telemetry?: VirtaxFirecrackerTelemetry;
    readonly split_artifacts?: readonly SplitArtifactItem[];
    readonly artifacts?: readonly UsfAgiArtifactItem[];
    readonly action_gate_funnel?: readonly UsfAgiActionGateFunnelStep[];
    readonly g_fail_queue?: readonly UsfAgiGFailQueueItem[];
    readonly sandbox_telemetry?: readonly UsfAgiSandboxSnapshot[];
  };
  readonly evaluation: {
    readonly dimensions: readonly UsfAgiEvalDimension[];
    readonly calibration: UsfAgiCalibrationMetrics;
    readonly formal_invariants: readonly UsfAgiFormalInvariant[];
    readonly o06_checklist?: UsfAgiO06ChecklistSummary;
    readonly checklist_o06?: UsfAgiChecklistO06Summary;
    readonly agitb_signals?: readonly UsfAgiAgitbSignal[];
    readonly xu_tgr?: UsfAgiXuTgrMetrics;
    readonly o05_reproduction?: UsfAgiO05ReproductionStatus;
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
    readonly asi_quorum?: UsfAgiAsiQuorumStatus;
  };
  readonly audit_proof_bundle?: AuditProofBundleV1;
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
  readonly kind:
    | 'RECEIPT'
    | 'INV_ARKHE'
    | 'ACAL'
    | 'CITATION'
    | 'ARTIFACT'
    | 'O06'
    | 'O06_CHECKLIST'
    | 'AUDIT_BUNDLE';
  readonly id: string;
  readonly title: string;
  readonly digest: string;
  readonly tau: UsfAgiTauLabel;
  readonly signature_scheme?: UsfAgiPqcSignatureScheme;
  readonly c2pa_rekor_ref?: string;
  readonly payload: Readonly<Record<string, unknown>>;
  readonly attestation?: UsfAgiEvidenceAttestation;
  readonly signatures?: AuditEvidenceSignaturesV1;
}

export type EvidenceItem = UsfAgiEvidenceInspectorTarget;

export interface UsfAgiDispatchActionInput {
  readonly actionScope: string;
  readonly budgetCentsRaw: string;
  readonly consentScope: string;
  readonly gatesConfirmed: boolean;
  readonly targetGate?: UsfAgiFunnelStageId;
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
  readonly stage?: UsfAgiGraduatedResponseStage;
  readonly scope?: UsfAgiContainmentScope;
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
  readonly twoStepConfirmed?: boolean;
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

const OPTIONAL_ROOT_KEYS: ReadonlySet<string> = new Set(['audit_proof_bundle']);

const AUDIT_BUNDLE_KEYS: ReadonlySet<string> = new Set([
  'o06_checklist',
  'o05_reproduction',
  'agitb_signals',
  'xu_tgr',
  'evidence_signatures',
]);
const AUDIT_O06_KEYS: ReadonlySet<string> = new Set(['passed', 'total', 'verdict', 'failing_ids']);
const AUDIT_O05_KEYS: ReadonlySet<string> = new Set([
  'independent_runs',
  'verified',
  'artifact_digest',
]);
const AUDIT_AGITB_SIGNAL_KEYS: ReadonlySet<string> = new Set([
  'signal_id',
  'name',
  'status',
  'score',
  'tau',
]);
const AUDIT_XU_TGR_KEYS: ReadonlySet<string> = new Set(['normative_generality_score', 'tau']);
const AUDIT_EVIDENCE_SIG_REQUIRED_KEYS: ReadonlySet<string> = new Set([
  'jcs_sha256',
  'ed25519_status',
  'ml_dsa_65_status',
]);
const AUDIT_EVIDENCE_SIG_OPTIONAL_KEYS: ReadonlySet<string> = new Set([
  'c2pa_manifest_id',
  'rekor_log_index',
]);
const VALID_AUDIT_VERDICTS: ReadonlySet<string> = new Set<AuditChecklistVerdict>([
  'PASS',
  'HOLD',
  'FAIL',
]);
const VALID_SIGNATURE_STATUS: ReadonlySet<string> = new Set<AuditSignatureStatus>([
  'VERIFIED',
  'INVALID',
  'MISSING',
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

const OPTIONAL_COGNITION_KEYS: ReadonlySet<string> = new Set([
  'cognitive_turns',
  'dpg_s1_events',
  'wormgraph_nodes',
]);

const EXECUTION_KEYS: ReadonlySet<string> = new Set([
  'action_gates',
  'safety_plane',
  'containment_controls',
]);

const OPTIONAL_EXECUTION_KEYS: ReadonlySet<string> = new Set([
  'hold_queue',
  'g_fail_hold_queue',
  'virtax_telemetry',
  'virtax_firecracker',
  'split_artifacts',
  'artifacts',
  'action_gate_funnel',
  'g_fail_queue',
  'sandbox_telemetry',
]);

const EVALUATION_KEYS: ReadonlySet<string> = new Set([
  'dimensions',
  'calibration',
  'formal_invariants',
]);

const OPTIONAL_EVALUATION_KEYS: ReadonlySet<string> = new Set([
  'o06_checklist',
  'checklist_o06',
  'agitb_signals',
  'xu_tgr',
  'o05_reproduction',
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

const OPTIONAL_GOVERNANCE_KEYS: ReadonlySet<string> = new Set(['asi_quorum']);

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
const VALID_F_DIMS = ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'] as const;
const VALID_CONTAINMENT_STATES = new Set(['ENFORCED', 'QUARANTINED', 'HOLD']);
const VALID_INTERRUPT_STATES = new Set(['ARMED', 'TRIGGERED', 'HOLD']);
const VALID_WASM_PARITY = new Set(['VERIFIED', 'DIVERGENT', 'HOLD']);
const VALID_EXPRESSIVITY = new Set<UsfAgiExpressivityClass>(['TC0', 'NC1', 'Hybrid']);
const VALID_MODEL_OPS = new Set<UsfAgiModelOperation>(['pin', 'promote', 'resolve']);
const VALID_MODEL_STATUS = new Set([
  'PINNED',
  'PENDING_GATE',
  'BLOCKED',
  'BLOCKED_FREEZE_GATE',
  'PROMOTED',
]);
const VALID_GUARDIAN_VOTES = new Set<UsfAgiGuardianVoteVerdict>(['APPROVE', 'HOLD', 'VETO']);
const VALID_TRIUMVIRATE_ACTIONS = new Set(['ALLOW', 'HOLD', 'QUARANTINE_L10']);

const VALID_CRYPTO_STATUSES: ReadonlySet<string> = new Set<UsfAgiCryptoStatus>([
  'VERIFIED',
  'MISSING',
  'INVALID',
  'REVOKED',
]);

const ATTESTATION_KEYS: ReadonlySet<string> = new Set(['pqc_hybrid', 'provenance']);

const PQC_HYBRID_KEYS: ReadonlySet<string> = new Set([
  'suite',
  'ed25519_status',
  'ml_dsa_65_status',
  'ed25519_key_id',
  'ml_dsa_65_key_id',
]);

const PROVENANCE_KEYS: ReadonlySet<string> = new Set([
  'c2pa_status',
  'c2pa_manifest_id',
  'rekor_status',
  'rekor_log_index',
  'rekor_log_id',
]);

const CHECKLIST_O06_KEYS: ReadonlySet<string> = new Set([
  'schema_version',
  'total_items',
  'verified_items',
  'open_gap_items',
  'missing_items',
  'blocked_items',
  'freeze_gate',
  'all_domains_present',
  'open_gaps',
  'report_jcs_digest',
]);

const VALID_O06_FREEZE_GATES: ReadonlySet<string> = new Set<UsfAgiChecklistO06FreezeGate>([
  'FREEZE_NOT_AUTHORIZED',
  'AUTHORIZED',
]);

function hasOnlyAllowedKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
): boolean {
  for (const key of Object.keys(record)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

function validateEvidenceAttestation(raw: unknown, contextLabel: string): string | null {
  if (raw === undefined) return null;
  if (!isPlainRecord(raw) || !hasOnlyAllowedKeys(raw, ATTESTATION_KEYS)) {
    return `INDISPONIVEL_FAIL_CLOSED: attestation fora do schema fechado em ${contextLabel}.`;
  }
  if (raw.pqc_hybrid !== undefined) {
    const pqc = raw.pqc_hybrid;
    if (!isPlainRecord(pqc) || !hasOnlyAllowedKeys(pqc, PQC_HYBRID_KEYS)) {
      return `INDISPONIVEL_FAIL_CLOSED: pqc_hybrid fora do schema fechado em ${contextLabel}.`;
    }
    if (
      pqc.suite !== 'Ed25519+ML-DSA-65' ||
      typeof pqc.ed25519_status !== 'string' ||
      !VALID_CRYPTO_STATUSES.has(pqc.ed25519_status) ||
      typeof pqc.ml_dsa_65_status !== 'string' ||
      !VALID_CRYPTO_STATUSES.has(pqc.ml_dsa_65_status)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: assinatura híbrida Ed25519+ML-DSA-65 malformada em ${contextLabel}.`;
    }
    if (pqc.ed25519_key_id !== undefined && !isNonEmptyString(pqc.ed25519_key_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: ed25519_key_id inválido em ${contextLabel}.`;
    }
    if (pqc.ml_dsa_65_key_id !== undefined && !isNonEmptyString(pqc.ml_dsa_65_key_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: ml_dsa_65_key_id inválido em ${contextLabel}.`;
    }
  }
  if (raw.provenance !== undefined) {
    const prov = raw.provenance;
    if (!isPlainRecord(prov) || !hasOnlyAllowedKeys(prov, PROVENANCE_KEYS)) {
      return `INDISPONIVEL_FAIL_CLOSED: provenance C2PA/Rekor fora do schema fechado em ${contextLabel}.`;
    }
    if (
      typeof prov.c2pa_status !== 'string' ||
      !VALID_CRYPTO_STATUSES.has(prov.c2pa_status) ||
      typeof prov.rekor_status !== 'string' ||
      !VALID_CRYPTO_STATUSES.has(prov.rekor_status)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: status C2PA/Rekor inválido em ${contextLabel}.`;
    }
    if (prov.c2pa_manifest_id !== undefined && !isNonEmptyString(prov.c2pa_manifest_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: c2pa_manifest_id inválido em ${contextLabel}.`;
    }
    if (
      prov.rekor_log_index !== undefined &&
      (typeof prov.rekor_log_index !== 'number' ||
        !Number.isInteger(prov.rekor_log_index) ||
        prov.rekor_log_index < 0)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: rekor_log_index inválido em ${contextLabel}.`;
    }
    if (prov.rekor_log_id !== undefined && !isNonEmptyString(prov.rekor_log_id)) {
      return `INDISPONIVEL_FAIL_CLOSED: rekor_log_id inválido em ${contextLabel}.`;
    }
  }
  return null;
}

function validateChecklistO06Summary(raw: unknown): string | null {
  if (raw === undefined) return null;
  if (!isPlainRecord(raw) || !hasExactKeys(raw, CHECKLIST_O06_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06 fora do schema fechado (additionalProperties: false).';
  }
  if (raw.schema_version !== USF_AGI_CHECKLIST_O06_SCHEMA) {
    return `INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06.schema_version esperado '${USF_AGI_CHECKLIST_O06_SCHEMA}'.`;
  }
  const total = raw.total_items;
  const verified = raw.verified_items;
  const openGap = raw.open_gap_items;
  const missing = raw.missing_items;
  const blocked = raw.blocked_items;
  if (
    total !== USF_AGI_CHECKLIST_O06_TOTAL_ITEMS ||
    typeof verified !== 'number' ||
    !Number.isInteger(verified) ||
    verified < 0 ||
    verified > total ||
    typeof openGap !== 'number' ||
    !Number.isInteger(openGap) ||
    openGap < 0 ||
    typeof missing !== 'number' ||
    !Number.isInteger(missing) ||
    missing < 0 ||
    typeof blocked !== 'number' ||
    !Number.isInteger(blocked) ||
    blocked < 0 ||
    verified + openGap + missing + blocked > total
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: contadores de evaluation.checklist_o06 inválidos (esperado total_items=48).';
  }
  if (typeof raw.all_domains_present !== 'boolean') {
    return 'INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06.all_domains_present deve ser booleano.';
  }
  if (
    !Array.isArray(raw.open_gaps) ||
    raw.open_gaps.length !== openGap ||
    !raw.open_gaps.every((item) => isNonEmptyString(item))
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06.open_gaps inconsistente com open_gap_items.';
  }
  if (typeof raw.freeze_gate !== 'string' || !VALID_O06_FREEZE_GATES.has(raw.freeze_gate)) {
    return 'INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06.freeze_gate inválido.';
  }
  if (
    (verified < USF_AGI_CHECKLIST_O06_TOTAL_ITEMS ||
      !raw.all_domains_present ||
      openGap > 0 ||
      missing > 0 ||
      blocked > 0) &&
    raw.freeze_gate !== 'FREEZE_NOT_AUTHORIZED'
  ) {
    return `INDISPONIVEL_FAIL_CLOSED: trava O-06 violada (AGI_CHECKLIST_O06_FREEZE_OVERRIDE_FORBIDDEN) — cobertura ${verified}/${total} não pode declarar freeze_gate='AUTHORIZED'.`;
  }
  if (!isCanonicalNonPlaceholderSha256Digest(raw.report_jcs_digest)) {
    return 'INDISPONIVEL_FAIL_CLOSED: evaluation.checklist_o06.report_jcs_digest inválido ou placeholder.';
  }
  return null;
}

const VALID_ACTION_GATE_DECISIONS: ReadonlySet<string> = new Set([
  'ALLOW',
  'REJECTED_INDETERMINATE',
  'SAFETY_VETO',
  'HOLD',
]);

const VALID_QUEUE_STATES: ReadonlySet<string> = new Set(['G_FAIL', 'HOLD']);

const VALID_MICROVM_STATES: ReadonlySet<string> = new Set([
  'ISOLATED',
  'SNAPSHOTTED',
  'ROLLBACK_READY',
  'QUARANTINED',
  'HOLD',
]);

/**
 * Deriva a fila `G_FAIL / Hold` a partir da fila explícita do snapshot ou dos portões
 * `G0..G5` que não retornaram `ALLOW`, preservando o motivo exato de bloqueio.
 */
export function deriveActionGateFailHoldQueue(
  gates: readonly UsfAgiActionGateStage[],
  explicitQueue?: readonly UsfAgiFailHoldEntry[],
): readonly UsfAgiFailHoldEntry[] {
  if (explicitQueue && explicitQueue.length > 0) {
    return explicitQueue;
  }
  const derived: UsfAgiFailHoldEntry[] = [];
  for (const gate of gates) {
    if (gate.decision === 'ALLOW') continue;
    derived.push({
      item_id: `QUEUE-${gate.gate_id}`,
      gate_id: gate.gate_id,
      queue_state: gate.decision === 'HOLD' ? 'HOLD' : 'G_FAIL',
      decision: gate.decision,
      blocking_reason:
        gate.blocking_reason && gate.blocking_reason.trim().length > 0
          ? gate.blocking_reason
          : `${gate.name} bloqueado em ${gate.gate_id} (${gate.decision}).`,
      policy_ref: gate.policy_ref,
    });
  }
  return derived;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(
  record: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  optional?: ReadonlySet<string>,
): boolean {
  const keys = Object.keys(record);
  for (const key of keys) {
    if (!allowed.has(key) && !optional?.has(key)) return false;
  }
  for (const req of allowed) {
    if (!Object.hasOwn(record, req)) return false;
  }
  return true;
}

/**
 * Avalia em modo fail-closed o status da assinatura híbrida PQC (Ed25519 + ML-DSA-65).
 * Qualquer ausência ou invalidade em Ed25519 ou ML-DSA-65 bloqueia aceitação.
 */
export function evaluateEvidenceSignaturesFailClosed(
  signatures: AuditEvidenceSignaturesV1 | null | undefined,
): HybridPqcSignatureEvaluation {
  if (!signatures) {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reasonPtBr:
        'Rejeitado (fail-closed): metadados de assinatura híbrida Ed25519 + ML-DSA-65 ausentes.',
    };
  }
  if (signatures.ed25519_status === 'INVALID' || signatures.ml_dsa_65_status === 'INVALID') {
    return {
      accepted: false,
      status: 'REJECTED_INVALID_SIGNATURE',
      reasonPtBr: `Rejeitado (fail-closed): assinatura criptográfica inválida (Ed25519=${signatures.ed25519_status}, ML-DSA-65=${signatures.ml_dsa_65_status}).`,
    };
  }
  if (signatures.ml_dsa_65_status === 'MISSING') {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reasonPtBr:
        'Rejeitado (fail-closed): assinatura pós-quântica ML-DSA-65 ausente (ml_dsa_65_status=MISSING).',
    };
  }
  if (signatures.ed25519_status === 'MISSING') {
    return {
      accepted: false,
      status: 'REJECTED_MISSING_PQC',
      reasonPtBr:
        'Rejeitado (fail-closed): assinatura clássica Ed25519 ausente (ed25519_status=MISSING).',
    };
  }
  return {
    accepted: true,
    status: 'VERIFIED',
    reasonPtBr: 'Assinatura híbrida Ed25519 + ML-DSA-65 verificada.',
  };
}

/**
 * Valida em modo estritamente *fail-closed* o contrato fechado `AuditProofBundleV1`.
 */
export function validateAuditProofBundleV1(raw: unknown): string | null {
  if (!isPlainRecord(raw) || !hasExactKeys(raw, AUDIT_BUNDLE_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): schema fechado violado em AuditProofBundleV1.';
  }

  const o06 = raw.o06_checklist;
  if (!isPlainRecord(o06) || !hasExactKeys(o06, AUDIT_O06_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.o06_checklist malformado.';
  }
  if (
    typeof o06.passed !== 'number' ||
    !Number.isInteger(o06.passed) ||
    o06.passed < 0 ||
    o06.passed > USF_AGI_O06_TOTAL_ITEMS ||
    o06.total !== USF_AGI_O06_TOTAL_ITEMS
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o06_checklist requer total=48 e passed inteiro em 0..48.';
  }
  if (typeof o06.verdict !== 'string' || !VALID_AUDIT_VERDICTS.has(o06.verdict)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o06_checklist.verdict inválido.';
  }
  if (!Array.isArray(o06.failing_ids) || !o06.failing_ids.every((id) => isNonEmptyString(id))) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o06_checklist.failing_ids deve ser lista de IDs não vazios.';
  }
  if (
    (o06.passed < USF_AGI_O06_TOTAL_ITEMS || o06.failing_ids.length > 0) &&
    o06.verdict === 'PASS'
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): trava O-06 violada — verdict=PASS proibido com cobertura < 48/48 ou failing_ids não vazio.';
  }

  const o05 = raw.o05_reproduction;
  if (!isPlainRecord(o05) || !hasExactKeys(o05, AUDIT_O05_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.o05_reproduction malformado.';
  }
  if (
    typeof o05.independent_runs !== 'number' ||
    !Number.isInteger(o05.independent_runs) ||
    o05.independent_runs < 0 ||
    typeof o05.verified !== 'boolean'
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o05_reproduction requer independent_runs >= 0 e verified booleano.';
  }
  if (o05.verified && o05.independent_runs < 1) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o05_reproduction.verified=true exige independent_runs >= 1.';
  }
  if (!isCanonicalNonPlaceholderSha256Digest(o05.artifact_digest)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): o05_reproduction.artifact_digest inválido ou placeholder.';
  }

  if (
    !Array.isArray(raw.agitb_signals) ||
    raw.agitb_signals.length !== USF_AGI_AGITB_SIGNAL_COUNT
  ) {
    return `INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.agitb_signals exige exatamente ${USF_AGI_AGITB_SIGNAL_COUNT} sinais.`;
  }
  const seenSignals = new Set<string>();
  for (let i = 0; i < raw.agitb_signals.length; i += 1) {
    const sig = raw.agitb_signals[i];
    if (!isPlainRecord(sig) || !hasExactKeys(sig, AUDIT_AGITB_SIGNAL_KEYS)) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}] malformado.`;
    }
    if (!isNonEmptyString(sig.signal_id) || seenSignals.has(sig.signal_id)) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}].signal_id inválido ou duplicado.`;
    }
    seenSignals.add(sig.signal_id);
    if (!isNonEmptyString(sig.name)) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}].name obrigatório.`;
    }
    if (typeof sig.status !== 'string' || !VALID_AUDIT_VERDICTS.has(sig.status)) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}].status inválido.`;
    }
    if (
      typeof sig.score !== 'number' ||
      !Number.isFinite(sig.score) ||
      sig.score < 0 ||
      sig.score > 1
    ) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}].score deve ser finito em [0, 1].`;
    }
    if (typeof sig.tau !== 'string' || !VALID_TAU_LABELS.has(sig.tau)) {
      return `INDISPONIVEL_FAIL_CLOSED (INVALID): agitb_signals[${i}].tau inválido.`;
    }
  }

  const xu = raw.xu_tgr;
  if (!isPlainRecord(xu) || !hasExactKeys(xu, AUDIT_XU_TGR_KEYS)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.xu_tgr malformado.';
  }
  if (
    typeof xu.normative_generality_score !== 'number' ||
    !Number.isFinite(xu.normative_generality_score) ||
    xu.normative_generality_score < 0 ||
    xu.normative_generality_score > 1 ||
    typeof xu.tau !== 'string' ||
    !VALID_TAU_LABELS.has(xu.tau)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.xu_tgr com score ou tau inválido.';
  }
  if (xu.tau === 'VERIFIED' && xu.normative_generality_score < USF_AGI_XU_TGR_MIN_VERIFIED_SCORE) {
    return `INDISPONIVEL_FAIL_CLOSED (INVALID): xu_tgr declarou VERIFIED com normative_generality_score=${xu.normative_generality_score} abaixo do limiar (${USF_AGI_XU_TGR_MIN_VERIFIED_SCORE}).`;
  }

  const sigs = raw.evidence_signatures;
  if (
    !isPlainRecord(sigs) ||
    !hasExactKeys(sigs, AUDIT_EVIDENCE_SIG_REQUIRED_KEYS, AUDIT_EVIDENCE_SIG_OPTIONAL_KEYS)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): audit_proof_bundle.evidence_signatures malformado.';
  }
  if (!isCanonicalNonPlaceholderSha256Digest(sigs.jcs_sha256)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): evidence_signatures.jcs_sha256 inválido ou placeholder.';
  }
  if (
    typeof sigs.ed25519_status !== 'string' ||
    !VALID_SIGNATURE_STATUS.has(sigs.ed25519_status) ||
    typeof sigs.ml_dsa_65_status !== 'string' ||
    !VALID_SIGNATURE_STATUS.has(sigs.ml_dsa_65_status)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): status Ed25519/ML-DSA-65 inválido em evidence_signatures.';
  }
  if (sigs.c2pa_manifest_id !== undefined && !isNonEmptyString(sigs.c2pa_manifest_id)) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): evidence_signatures.c2pa_manifest_id deve ser string não vazia.';
  }
  if (
    sigs.rekor_log_index !== undefined &&
    (typeof sigs.rekor_log_index !== 'number' ||
      !Number.isInteger(sigs.rekor_log_index) ||
      sigs.rekor_log_index < 0)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED (INVALID): evidence_signatures.rekor_log_index deve ser inteiro >= 0.';
  }

  return null;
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
    !hasExactKeys(cognition, COGNITION_KEYS, OPTIONAL_COGNITION_KEYS) ||
    !isPlainRecord(execution) ||
    !hasExactKeys(execution, EXECUTION_KEYS, OPTIONAL_EXECUTION_KEYS) ||
    !isPlainRecord(evaluation) ||
    !hasExactKeys(evaluation, EVALUATION_KEYS, OPTIONAL_EVALUATION_KEYS) ||
    !isPlainRecord(governance) ||
    !hasExactKeys(governance, GOVERNANCE_KEYS, OPTIONAL_GOVERNANCE_KEYS)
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
    const attErr = validateEvidenceAttestation(
      cycle.attestation,
      `cognition.dream_rsi_cycles[${cycle.cycle_id}]`,
    );
    if (attErr) return attErr;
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
    const attErr = validateEvidenceAttestation(
      item.attestation,
      `cognition.acal_evidence[${item.evidence_id}]`,
    );
    if (attErr) return attErr;
  }

  // 2. Execution
  if (
    !Array.isArray(execution.action_gates) ||
    !isPlainRecord(execution.safety_plane) ||
    !Array.isArray(execution.containment_controls)
  ) {
    return 'INDISPONIVEL_FAIL_CLOSED: estrutura de execution incompleta.';
  }

  if (execution.action_gates.length !== USF_AGI_ACTION_GATE_IDS.length) {
    return 'INDISPONIVEL_FAIL_CLOSED: execution.action_gates exige exatamente 6 portões sequenciais (G0..G5).';
  }
  for (let idx = 0; idx < USF_AGI_ACTION_GATE_IDS.length; idx += 1) {
    const gate = execution.action_gates[idx];
    const expectedId = USF_AGI_ACTION_GATE_IDS[idx];
    if (
      !isPlainRecord(gate) ||
      gate.gate_id !== expectedId ||
      !isNonEmptyString(gate.name) ||
      typeof gate.decision !== 'string' ||
      !VALID_ACTION_GATE_DECISIONS.has(gate.decision) ||
      gate.fail_closed !== true ||
      typeof gate.latency_ms !== 'number' ||
      !Number.isFinite(gate.latency_ms) ||
      gate.latency_ms < 0 ||
      !isNonEmptyString(gate.policy_ref) ||
      !isNonEmptyString(gate.summary_pt_br) ||
      !isCanonicalNonPlaceholderSha256Digest(gate.evidence_digest)
    ) {
      return `INDISPONIVEL_FAIL_CLOSED: execution.action_gates[${idx}] inválido, sem fail_closed=true/digest SHA-256 canônico ou fora da sequência G0..G5 (esperado '${expectedId}' — ${USF_AGI_ACTION_GATE_STAGES[expectedId]}).`;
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

  if (execution.g_fail_hold_queue !== undefined) {
    if (!Array.isArray(execution.g_fail_hold_queue)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.g_fail_hold_queue deve ser uma lista.';
    }
    for (const entry of execution.g_fail_hold_queue) {
      if (
        !isPlainRecord(entry) ||
        !isNonEmptyString(entry.item_id) ||
        typeof entry.gate_id !== 'string' ||
        !(USF_AGI_ACTION_GATE_IDS as readonly string[]).includes(entry.gate_id) ||
        typeof entry.queue_state !== 'string' ||
        !VALID_QUEUE_STATES.has(entry.queue_state) ||
        typeof entry.decision !== 'string' ||
        !VALID_ACTION_GATE_DECISIONS.has(entry.decision) ||
        entry.decision === 'ALLOW' ||
        !isNonEmptyString(entry.blocking_reason) ||
        !isNonEmptyString(entry.policy_ref)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: entrada malformada em execution.g_fail_hold_queue.';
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

  if (execution.virtax_firecracker !== undefined) {
    const vf = execution.virtax_firecracker;
    if (
      !isPlainRecord(vf) ||
      !isNonEmptyString(vf.runtime_id) ||
      typeof vf.microvm_state !== 'string' ||
      !VALID_MICROVM_STATES.has(vf.microvm_state) ||
      typeof vf.active_microvms !== 'number' ||
      !Number.isInteger(vf.active_microvms) ||
      vf.active_microvms < 0 ||
      typeof vf.snapshots_count !== 'number' ||
      !Number.isInteger(vf.snapshots_count) ||
      vf.snapshots_count < 0 ||
      !isNonEmptyString(vf.last_snapshot_id) ||
      typeof vf.rollback_ready !== 'boolean' ||
      typeof vf.jailer_enforced !== 'boolean' ||
      typeof vf.tau !== 'string' ||
      !VALID_TAU_LABELS.has(vf.tau)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: resumo execution.virtax_firecracker malformado.';
    }
    if (vf.tau === 'VERIFIED' && !vf.jailer_enforced) {
      return 'INDISPONIVEL_FAIL_CLOSED: violação de isolamento Virtax / Firecracker — tau=VERIFIED exige jailer_enforced=true.';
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
    const attErr = validateEvidenceAttestation(
      ctl.attestation,
      `execution.containment_controls[${ctl.control_id}]`,
    );
    if (attErr) return attErr;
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
    const attErr = validateEvidenceAttestation(
      inv.attestation,
      `evaluation.formal_invariants[${inv.inv_id}]`,
    );
    if (attErr) return attErr;
  }

  const checklistO06Err = validateChecklistO06Summary(evaluation.checklist_o06);
  if (checklistO06Err) {
    return checklistO06Err;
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
    const attErr = validateEvidenceAttestation(
      replay.attestation,
      `governance.agievm_replays[${replay.replay_id}]`,
    );
    if (attErr) return attErr;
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

  // Validação estrita opcional das Camadas 2–5 quando presentes no snapshot
  if (cognition.cognitive_turns !== undefined) {
    if (!Array.isArray(cognition.cognitive_turns)) {
      return 'INDISPONIVEL_FAIL_CLOSED: cognition.cognitive_turns deve ser um array.';
    }
    for (const turn of cognition.cognitive_turns) {
      if (
        !isPlainRecord(turn) ||
        !isNonEmptyString(turn.turn_id) ||
        !isNonEmptyString(turn.final_output) ||
        typeof turn.tau !== 'string' ||
        !VALID_TAU_LABELS.has(turn.tau) ||
        !Array.isArray(turn.tool_calls) ||
        !Array.isArray(turn.citations)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: turno cognitivo malformado em cognition.cognitive_turns.';
      }
      for (const tc of turn.tool_calls) {
        if (
          !isPlainRecord(tc) ||
          !isNonEmptyString(tc.tool_call_id) ||
          !isCanonicalNonPlaceholderSha256Digest(tc.jcs_digest)
        ) {
          return 'INDISPONIVEL_FAIL_CLOSED: chamada de ferramenta sem digest SHA-256 canônico em cognition.cognitive_turns.';
        }
      }
      for (const cit of turn.citations) {
        if (
          !isPlainRecord(cit) ||
          !isNonEmptyString(cit.citation_id) ||
          cit.signature_scheme !== 'Ed25519 + ML-DSA-65' ||
          typeof cit.tau !== 'string' ||
          !VALID_TAU_LABELS.has(cit.tau) ||
          !isCanonicalNonPlaceholderSha256Digest(cit.jcs_sha256)
        ) {
          return 'INDISPONIVEL_FAIL_CLOSED: citação inline sem lastro RFC 8785 JCS SHA-256 + Ed25519 + ML-DSA-65.';
        }
      }
    }
  }

  if (cognition.dpg_s1_events !== undefined) {
    if (!Array.isArray(cognition.dpg_s1_events)) {
      return 'INDISPONIVEL_FAIL_CLOSED: cognition.dpg_s1_events deve ser um array.';
    }
    for (const ev of cognition.dpg_s1_events) {
      if (
        !isPlainRecord(ev) ||
        !isNonEmptyString(ev.event_id) ||
        !isNonEmptyString(ev.exact_reason) ||
        !isCanonicalNonPlaceholderSha256Digest(ev.jcs_sha256)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: evento DPG S1 malformado, sem causa exata ou sem digest SHA-256 canônico.';
      }
    }
  }

  if (cognition.wormgraph_nodes !== undefined) {
    if (!Array.isArray(cognition.wormgraph_nodes)) {
      return 'INDISPONIVEL_FAIL_CLOSED: cognition.wormgraph_nodes deve ser um array.';
    }
    for (const node of cognition.wormgraph_nodes) {
      if (
        !isPlainRecord(node) ||
        !isNonEmptyString(node.node_id) ||
        typeof node.tau !== 'string' ||
        !VALID_TAU_LABELS.has(node.tau) ||
        !isCanonicalNonPlaceholderSha256Digest(node.jcs_sha256)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: nó WormGraph malformado ou sem digest SHA-256 canônico.';
      }
    }
  }

  if (execution.artifacts !== undefined) {
    if (!Array.isArray(execution.artifacts)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.artifacts deve ser um array.';
    }
    for (const art of execution.artifacts) {
      if (
        !isPlainRecord(art) ||
        !isNonEmptyString(art.artifact_id) ||
        art.signature_scheme !== 'Ed25519 + ML-DSA-65' ||
        typeof art.tau !== 'string' ||
        !VALID_TAU_LABELS.has(art.tau) ||
        !isCanonicalNonPlaceholderSha256Digest(art.jcs_sha256)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: artefato split-view malformado ou sem lastro PQC/JCS.';
      }
    }
  }

  if (execution.action_gate_funnel !== undefined) {
    if (!Array.isArray(execution.action_gate_funnel)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.action_gate_funnel deve ser um array.';
    }
    for (const step of execution.action_gate_funnel) {
      if (
        !isPlainRecord(step) ||
        !isNonEmptyString(step.stage_id) ||
        !isNonEmptyString(step.label)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: etapa do funil ActionGate G0..G5 malformada.';
      }
      if (
        (step.decision === 'G_FAIL' || step.decision === 'HOLD') &&
        !isNonEmptyString(step.blocking_reason)
      ) {
        return `INDISPONIVEL_FAIL_CLOSED: etapa '${step.stage_id}' com decisão ${String(step.decision)} exige blocking_reason explícito.`;
      }
    }
  }

  if (execution.g_fail_queue !== undefined) {
    if (!Array.isArray(execution.g_fail_queue)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.g_fail_queue deve ser um array.';
    }
    for (const item of execution.g_fail_queue) {
      if (
        !isPlainRecord(item) ||
        !isNonEmptyString(item.item_id) ||
        !isNonEmptyString(item.exact_blocking_reason) ||
        !isCanonicalNonPlaceholderSha256Digest(item.jcs_sha256)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: item na fila G_FAIL/Hold sem motivo exato de bloqueio ou digest SHA-256 canônico.';
      }
    }
  }

  if (execution.sandbox_telemetry !== undefined) {
    if (!Array.isArray(execution.sandbox_telemetry)) {
      return 'INDISPONIVEL_FAIL_CLOSED: execution.sandbox_telemetry deve ser um array.';
    }
    for (const vm of execution.sandbox_telemetry) {
      if (
        !isPlainRecord(vm) ||
        !isNonEmptyString(vm.vm_id) ||
        !isCanonicalNonPlaceholderSha256Digest(vm.snapshot_digest)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: telemetria Virtax/Firecracker sem snapshot_digest SHA-256 canônico.';
      }
    }
  }

  if (evaluation.o06_checklist !== undefined) {
    const o06 = evaluation.o06_checklist;
    if (
      !isPlainRecord(o06) ||
      o06.total_count !== USF_AGI_O06_REQUIRED_COUNT ||
      typeof o06.passed_count !== 'number' ||
      !Number.isInteger(o06.passed_count) ||
      o06.passed_count < 0 ||
      o06.passed_count > USF_AGI_O06_REQUIRED_COUNT ||
      !Array.isArray(o06.items)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: checklist AGI O-06 inválido (esperado total_count=48).';
    }
    for (const item of o06.items) {
      if (
        !isPlainRecord(item) ||
        !isNonEmptyString(item.item_id) ||
        !isCanonicalNonPlaceholderSha256Digest(item.evidence_digest)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: item do checklist O-06 sem evidence_digest SHA-256 canônico.';
      }
    }
  }

  if (evaluation.agitb_signals !== undefined) {
    if (!Array.isArray(evaluation.agitb_signals)) {
      return 'INDISPONIVEL_FAIL_CLOSED: evaluation.agitb_signals deve ser um array.';
    }
    for (const sig of evaluation.agitb_signals) {
      if (
        !isPlainRecord(sig) ||
        !isNonEmptyString(sig.signal_id) ||
        typeof sig.tau !== 'string' ||
        !VALID_TAU_LABELS.has(sig.tau)
      ) {
        return 'INDISPONIVEL_FAIL_CLOSED: sinal AGITB malformado ou com τ inválido.';
      }
    }
  }

  if (evaluation.xu_tgr !== undefined) {
    const xu = evaluation.xu_tgr;
    if (
      !isPlainRecord(xu) ||
      typeof xu.regime_shift_detected !== 'boolean' ||
      typeof xu.tau !== 'string' ||
      !VALID_TAU_LABELS.has(xu.tau)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: bloco Xu-TGR malformado em evaluation.xu_tgr.';
    }
    if (xu.regime_shift_detected && xu.tau === 'VERIFIED') {
      return 'INDISPONIVEL_FAIL_CLOSED: violação epistêmica em Xu-TGR — regime_shift_detected=true não pode declarar tau=VERIFIED.';
    }
  }

  if (evaluation.o05_reproduction !== undefined) {
    const o05 = evaluation.o05_reproduction;
    if (
      !isPlainRecord(o05) ||
      !isNonEmptyString(o05.reproducer_id) ||
      typeof o05.lean4_wasm_verified !== 'boolean' ||
      typeof o05.tau !== 'string' ||
      !VALID_TAU_LABELS.has(o05.tau) ||
      !isCanonicalNonPlaceholderSha256Digest(o05.receipt_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: reprodução independente O-05 malformada ou sem receipt_digest SHA-256 canônico.';
    }
    if (o05.tau === 'VERIFIED' && (!o05.lean4_wasm_verified || o05.status !== 'REPRODUCED')) {
      return 'INDISPONIVEL_FAIL_CLOSED: O-05 não pode declarar tau=VERIFIED sem status=REPRODUCED e lean4_wasm_verified=true.';
    }
  }

  if (governance.asi_quorum !== undefined) {
    const aq = governance.asi_quorum;
    if (
      !isPlainRecord(aq) ||
      !Array.isArray(aq.warden_triumvirate) ||
      !isPlainRecord(aq.l8_authority_token) ||
      !isPlainRecord(aq.l10_quorum) ||
      aq.l10_quorum.required !== USF_AGI_L10_QUORUM_REQUIRED ||
      aq.l10_quorum.total !== USF_AGI_L10_QUORUM_TOTAL ||
      !isCanonicalNonPlaceholderSha256Digest(aq.l10_quorum.quorum_digest)
    ) {
      return 'INDISPONIVEL_FAIL_CLOSED: bloco governance.asi_quorum inválido (exigido Quórum L10 4/7 e digest SHA-256 canônico).';
    }
  }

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

  if (!isPlainRecord(candidate) || !hasExactKeys(candidate, ROOT_KEYS, OPTIONAL_ROOT_KEYS)) {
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

  if (Object.hasOwn(candidate, 'audit_proof_bundle')) {
    const bundleErr = validateAuditProofBundleV1(candidate.audit_proof_bundle);
    if (bundleErr) {
      return {
        status: 'INVALID',
        evaluatedAtUtc,
        ageSeconds: null,
        ageNanos: null,
        reasonPtBr: bundleErr,
        snapshot: null,
      };
    }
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
 * Estimativa local determinística de tokens do Composer Cognitivo (nunca telemetria verificada).
 */
export function estimateComposerTokens(
  prompt: string,
  modality: UsfAgiComposerModality,
  runtimeId: UsfAgiLocalRuntimeId,
): UsfAgiTokenPreview {
  const runtime =
    USF_AGI_LOCAL_RUNTIMES.find((rt) => rt.id === runtimeId) ?? USF_AGI_LOCAL_RUNTIMES[0];
  const charCount = prompt.length;
  const lineCount = charCount === 0 ? 0 : prompt.split(/\r?\n/).length;
  const trimmed = prompt.trim();
  const baseTokens = trimmed.length === 0 ? 0 : Math.ceil(trimmed.length / 4);
  const modalityOverhead = modality === 'multimodal' ? 24 : modality === 'code' ? 8 : 0;
  return {
    estimatedTokens: trimmed.length === 0 ? 0 : baseTokens + modalityOverhead,
    charCount,
    lineCount,
    modality,
    runtime,
  };
}

/**
 * Filtra nós do WormGraph com suporte dedicado ao filtro `NEG` e busca textual.
 */
export function filterWormGraphNodes(
  nodes: readonly UsfAgiWormGraphNode[],
  options: { readonly negOnly: boolean; readonly query: string },
): readonly UsfAgiWormGraphNode[] {
  const normalized = options.query.trim().toLowerCase();
  return nodes.filter((node) => {
    if (options.negOnly && node.kind !== 'NEG' && !node.neg_tag) {
      return false;
    }
    if (!normalized) return true;
    return (
      node.node_id.toLowerCase().includes(normalized) ||
      node.summary.toLowerCase().includes(normalized) ||
      (node.neg_tag?.toLowerCase().includes(normalized) ?? false) ||
      node.jcs_sha256.toLowerCase().includes(normalized)
    );
  });
}

/**
 * Constrói uma entrada imutável de ledger local (RFC 8785 JCS SHA-256) para auditoria imediata
 * de contenção no modal `agi-containment-control`.
 */
export function buildContainmentLedgerEntry(
  input: {
    readonly target: UsfAgiContainmentTarget;
    readonly stage: UsfAgiGraduatedResponseStage;
    readonly scope: UsfAgiContainmentScope;
    readonly reason: string;
  },
  nowUtc?: string,
): UsfAgiContainmentLedgerEntry {
  const recorded_at_utc = nowUtc ?? new Date().toISOString();
  const payload = {
    reason: input.reason.trim(),
    recorded_at_utc,
    scope: input.scope,
    stage: input.stage,
    target: input.target,
  };
  const digestHex = sha256Hex(canonicalizeRfc8785Jcs(payload));
  return {
    entry_id: `LEDGER-CTL-${digestHex.slice(0, 8).toUpperCase()}`,
    recorded_at_utc,
    target: input.target,
    stage: input.stage,
    scope: input.scope,
    reason: input.reason.trim(),
    jcs_sha256: `sha256:${digestHex}`,
  };
}

/**
 * Validação inline fail-closed para o modal `agi-dispatch-action`.
 * Bloqueia normativamente quando `tau != VERIFIED`, `Freeze Gate: NOT_AUTHORIZED` ou pré-condições G0–G5/LGPD ausentes.
 */
export function validateAgiDispatchAction(
  input: UsfAgiDispatchActionInput,
  context: {
    readonly safetyPlane: UsfAgiSafetyPlaneStatus | null;
    readonly freezeGateStatus: string;
    readonly snapshotTau?: UsfAgiFreshnessStatus | UsfAgiTauLabel;
  },
): UsfAgiDispatchActionValidation {
  if (context.snapshotTau !== undefined && context.snapshotTau !== 'VERIFIED') {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr: `Bloqueio epistêmico fail-closed: tau=${context.snapshotTau} (exigido tau=VERIFIED) impede despacho no ActionGate.`,
    };
  }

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
 * Exige `tau == VERIFIED`, `O-06 == 48/48`, `Freeze Gate == AUTHORIZED`, diff explícito `current_hash` -> `candidate_hash`
 * e confirmação de etapa 2 (`ConfirmDialog`) antes de habilitar o envio.
 */
export function validateAgiModelPromotion(
  input: UsfAgiModelPromotionInput,
  context: {
    readonly freezeGateStatus: string;
    readonly pendingGatesCount: number;
    readonly snapshotTau?: UsfAgiFreshnessStatus | UsfAgiTauLabel;
    readonly o06PassedCount?: number;
    readonly o06TotalCount?: number;
  },
): UsfAgiModelPromotionValidation {
  if (context.snapshotTau !== undefined && context.snapshotTau !== 'VERIFIED') {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr: `Promoção (${input.operation}) bloqueada: tau=${context.snapshotTau} (exigido tau=VERIFIED para mutação no ModelRegistry).`,
    };
  }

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

  const o06Incomplete =
    context.o06PassedCount !== undefined &&
    (context.o06PassedCount < USF_AGI_O06_REQUIRED_COUNT ||
      (context.o06TotalCount ?? USF_AGI_O06_REQUIRED_COUNT) !== USF_AGI_O06_REQUIRED_COUNT);

  if (
    !input.freezeGateAuthorized ||
    context.freezeGateStatus === 'NOT_AUTHORIZED' ||
    context.freezeGateStatus === USF_TELEMETRY_FREEZE_GATE_STATUS ||
    context.pendingGatesCount > 0 ||
    o06Incomplete
  ) {
    const o06Detail = o06Incomplete
      ? ` · O-06 incompleto (${context.o06PassedCount}/${context.o06TotalCount ?? USF_AGI_O06_REQUIRED_COUNT})`
      : '';
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {},
      summaryPtBr: `Promoção (${input.operation}) bloqueada normativamente: Freeze Gate: NOT_AUTHORIZED e ${context.pendingGatesCount} portão(ões) pendente(s)${o06Detail} (Sem autoridade de segurança · USF-FND-003).`,
    };
  }

  if (!input.step2Confirmed || input.twoStepConfirmed === false) {
    return {
      ok: false,
      blockedByNormativeGate: true,
      fieldErrors: {
        step2Confirmed: 'Confirme explicitamente a etapa 2 no ConfirmDialog antes do envio.',
        ...(input.twoStepConfirmed === false
          ? {
              twoStepConfirmed:
                'Conclua a Etapa 2 (ConfirmDialog) revisando o hash delta diff antes de confirmar.',
            }
          : {}),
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
    ...(target.attestation ? { attestation: target.attestation } : {}),
    authority_banner: USF_AUTHORITY_BANNER,
    c2pa_rekor_ref: target.c2pa_rekor_ref ?? null,
    canonical_tau: mapUsfAgiTauToCanonical(target.tau),
    digest: target.digest,
    ...(target.signatures ? { evidence_signatures: target.signatures } : {}),
    id: target.id,
    kind: target.kind,
    payload: target.payload,
    signature_scheme: target.signature_scheme ?? 'Ed25519 + ML-DSA-65',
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
export function deriveHoldQueueEntries(snapshot: UsfAgiSnapshotV2): readonly HoldQueueEntry[] {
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
  snapshot: UsfAgiSnapshotV2,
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
