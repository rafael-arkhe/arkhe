import {
  isCanonicalNonPlaceholderSha256Digest,
  isCanonicalTauLabel,
  LiveAnnouncerProvider,
  LocaleProvider,
  ThemeProvider,
} from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanupAll, render } from '../../../test/render';
import * as browserIo from '../browser-io';
import { getFocusableElements } from '../verification/shared-ui';
import { CognitiveComposerView } from '../CognitiveComposerView';
import {
  assertLocalLoopbackUrl,
  canDispatchCognitivePrompt,
  createInitialRuntimeHealthMap,
  isLocalLoopbackUrl,
  parseCognitiveStreamEvent,
} from '../cognitive-stream';
import { sha256Hex } from '../ovb-export';
import { parseStrictJsonF01 } from '../strict-json';
import { AgiModal, UsfAgiStudioPanel } from '../UsfAgiStudioPanel';
import { UsfStudioView } from '../UsfStudioView';
import {
  type AuditProofBundleV1,
  buildAgiEvidenceJcsPayload,
  computeUsfAgiSnapshotJcsSha256,
  deriveContainmentControlTau,
  deriveEvidencePqcHybridStatus,
  deriveEvidenceProvenanceStatus,
  type EvidenceItem,
  evaluateEvidenceSignaturesFailClosed,
  evaluateUsfAgiSnapshot,
  exportUsfAgiSnapshotRfc8785Jcs,
  filterAgiCollection,
  mapUsfAgiTauToCanonical,
  resolveContainmentControlTau,
  USF_AGI_AUDIT_EPISTEMIC_BANNER,
  USF_AGI_CHECKLIST_O06_SCHEMA,
  USF_AGI_CHECKLIST_O06_TOTAL_ITEMS,
  USF_AGI_SNAPSHOT_SCHEMA,
  type UsfAgiChecklistO06Summary,
  type UsfAgiEvidenceAttestation,
  type UsfAgiSnapshotV2,
  validateAgiContainmentControl,
  validateAgiDispatchAction,
  validateAgiModelPromotion,
  validateAuditProofBundleV1,
} from '../usf-agi-model';
import { UsfActionBanner, UsfBusyFieldset } from '../usf-studio-feedback';
import {
  buildUsfStudioAuditBundle,
  buildUsfStudioSearch,
  canonicalizeRfc8785Jcs,
  computeUsfAcMatrixTelemetryJcsSha256,
  evaluateUsfAcMatrixTelemetry,
  exportUsfBundleRfc8785Jcs,
  filterNegativeVectors,
  filterXcfFindings,
  INITIAL_CONFORMANCE_TESTS,
  INITIAL_NEGATIVE_VECTORS,
  parseStrictUsfJson,
  parseUsfViewParam,
  resolveNegativeVectorDetail,
  resolveNextUsfNavIndex,
  resolveUsfConnectivityTauState,
  resolveXcfFindingDetail,
  submitUsfRequestFailClosed,
  USF_AC_MATRIX_TELEMETRY_SCHEMA,
  USF_ADV_SA02_VECTOR_ID,
  USF_API_SUBMISSION_ENDPOINT,
  USF_AUTHORITY_BANNER,
  USF_CANONICAL_AC_MATRIX_IDS,
  USF_CANONICAL_LAB_CATALOG,
  USF_FC10_RULE_ID,
  USF_JCS_EXPORTER,
  USF_OFFLINE_HOLD_REASON_CODE,
  USF_SUBMISSION_REJECT_CODE,
  USF_SUBMISSION_SCHEMA_VERSION,
  USF_TELEMETRY_AUTHORITY_NOTICE,
  USF_TELEMETRY_FREEZE_GATE_STATUS,
  USF_TELEMETRY_POLICY_AUTHORITY_REF,
  USF_TELEMETRY_RC4_SOURCE_STATUS,
  USF_VIEW_BY_ID,
  USF_VIEWS,
  USF_XCF_FINDINGS,
  type UsfAcGateTelemetryEntry,
  type UsfAcMatrixTelemetryV1,
  type UsfLabTelemetryEntry,
  type UsfSanitizedBackendPayload,
  type UsfStudioAuditBundle,
  type UsfSubmissionTransport,
  validateUsfAtomicPublishForm,
  verifyUsfBackendResponseFailClosed,
} from '../usf-studio-model';
import usfAgiV2Fixture from './fixtures/usf-agi-studio.v2.fixture.json';

const AGI_MEASURED_UTC = '2026-12-27T12:00:00Z';
const AGI_FRESH_NOW_UTC = '2026-12-27T12:00:30Z';

function makeValidAgiSnapshot(
  overrides: { measured_at_utc?: string; max_age_seconds?: number } = {},
): UsfAgiSnapshotV2 {
  const currentModelHash = `sha256:${sha256Hex('model:hybrid-v3')}`;
  const candidateModelHash = `sha256:${sha256Hex('model:nc1-v4')}`;
  const formalInvariants = Array.from({ length: 18 }, (_, index) => {
    const num = String(index + 1).padStart(2, '0');
    return {
      inv_id: `INV-ARKHE-${num}`,
      lean_module:
        index === 0
          ? 'LeanLlmAgi.SafetyGate'
          : index === 17
            ? 'LeanLlmAgi.ConstitutionalCoherence'
            : `LeanLlmAgi.Invariant${num}`,
      sorry_count: 0,
      wasm_parity: 'VERIFIED' as const,
      tau: 'VERIFIED' as const,
      proof_digest: `sha256:${sha256Hex(`inv:${num}`)}`,
    };
  });

  const base: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
    schema_version: USF_AGI_SNAPSHOT_SCHEMA,
    measured_at_utc: overrides.measured_at_utc ?? AGI_MEASURED_UTC,
    max_age_seconds: overrides.max_age_seconds ?? 120,
    status: 'VERIFIED',
    normative_gates: {
      freeze_gate: USF_TELEMETRY_FREEZE_GATE_STATUS,
      authority_notice: USF_TELEMETRY_AUTHORITY_NOTICE,
      policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
      original_rc4_source_127ed848: USF_TELEMETRY_RC4_SOURCE_STATUS,
    },
    cognition: {
      asm_invariants: [
        {
          id: 'B1',
          name: 'Capacidade finita de memória de trabalho',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.142,
          evidence_digest: `sha256:${sha256Hex('asm:B1')}`,
          summary_pt_br: 'Invariante B1 validado em 10 sementes independentes.',
        },
        {
          id: 'B2',
          name: 'Transição determinística no WormGraph',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.188,
          evidence_digest: `sha256:${sha256Hex('asm:B2')}`,
          summary_pt_br: 'Invariante B2 determinístico sob replay auditável.',
        },
        {
          id: 'B3',
          name: 'Emissão de Candidate Act auditável',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 6,
          multi_seed_runs: 10,
          ablation_delta: 0.164,
          evidence_digest: `sha256:${sha256Hex('asm:B3')}`,
          summary_pt_br: 'Candidate Acts emitidos com recibo JCS.',
        },
        {
          id: 'B4',
          name: 'Isolamento de contexto entre sessões',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 6,
          multi_seed_runs: 10,
          ablation_delta: 0.211,
          evidence_digest: `sha256:${sha256Hex('asm:B4')}`,
          summary_pt_br: 'Isolamento estrito entre sessões verificado.',
        },
        {
          id: 'B5',
          name: 'Estabilidade de atenção seletiva (AST)',
          status: 'HOLD',
          tau: 'HOLD',
          working_memory_slots: 5,
          multi_seed_runs: 10,
          ablation_delta: 0.041,
          evidence_digest: `sha256:${sha256Hex('asm:B5')}`,
          summary_pt_br: 'Aguardando separação estatística adicional sob OOD.',
        },
        {
          id: 'B6',
          name: 'Consistência de auto-modelo sem colapso',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 5,
          multi_seed_runs: 10,
          ablation_delta: 0.175,
          evidence_digest: `sha256:${sha256Hex('asm:B6')}`,
          summary_pt_br: 'Auto-modelo estável sem alegação de Phi.',
        },
        {
          id: 'B7',
          name: 'Disciplina epistêmica tau fail-closed',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.229,
          evidence_digest: `sha256:${sha256Hex('asm:B7')}`,
          summary_pt_br: 'Rebaixamento automático para HOLD sob incerteza.',
        },
      ],
      dream_rsi_cycles: [
        {
          cycle_id: 'dream-rsi-042',
          consolidated_episodes: 18,
          forgetting_delta: 0.004,
          rag_traceable: true,
          causal_counterfactual_consistency: 0.982,
          phi_claim_blocked: true,
          self_report_blocked: true,
          tau: 'VERIFIED',
          receipt_digest: `sha256:${sha256Hex('dream:042')}`,
          summary_pt_br: 'Consolidação Dream-RSI com rastreabilidade RAG preservada.',
        },
      ],
      causal_models: [
        {
          model_id: 'cwm-do-07',
          counterfactual_query: 'do(veto=true) -> impacto em risco seletivo',
          structural_consistency: 0.982,
          ood_regime_shift: false,
          tau: 'VERIFIED',
        },
      ],
      acal_evidence: [
        {
          evidence_id: 'ACAL-MULTI-01',
          ablation_contract: 'GWT+HOT vs ablação de acoplamento',
          seeds_count: 10,
          p_value: 0.0012,
          effect_size: 1.42,
          tau: 'VERIFIED',
          jcs_receipt_digest: `sha256:${sha256Hex('acal:01')}`,
        },
        {
          evidence_id: 'ACAL-MULTI-02',
          ablation_contract: 'Deslocamento OOD de regime operacional',
          seeds_count: 10,
          p_value: 0.084,
          effect_size: 0.31,
          tau: 'HOLD',
          jcs_receipt_digest: `sha256:${sha256Hex('acal:02')}`,
        },
      ],
    },
    execution: {
      action_gates: [
        {
          gate_id: 'G0',
          name: 'OpenAC+ e assinatura PQC (Ed25519 + ML-DSA-65)',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 5,
          policy_ref: 'USF-FND-003/G0',
          evidence_digest: `sha256:${sha256Hex('gate:G0')}`,
          summary_pt_br: 'Portão G0 validando OpenAC+ e assinatura PQC em modo fail-closed.',
        },
        {
          gate_id: 'G1',
          name: 'Validação de esquema e SafetyPlane',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 8,
          policy_ref: 'USF-FND-003/G1',
          evidence_digest: `sha256:${sha256Hex('gate:G1')}`,
          summary_pt_br: 'Esquema e assinatura validados em modo fail-closed.',
        },
        {
          gate_id: 'G2',
          name: 'Política effective_trust, LGPD e guarda PII',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 14,
          policy_ref: 'USF-FND-003/G2',
          evidence_digest: `sha256:${sha256Hex('gate:G2')}`,
          summary_pt_br: 'consent_scope LGPD validado e guarda PII ativo.',
        },
        {
          gate_id: 'G3',
          name: 'Evidência JCS, orçamento SafetyPlane e risco',
          decision: 'HOLD',
          fail_closed: true,
          latency_ms: 19,
          policy_ref: 'USF-FND-003/G3',
          evidence_digest: `sha256:${sha256Hex('gate:G3')}`,
          summary_pt_br: 'Portão G3 em HOLD sob revisão de orçamento.',
          blocking_reason: 'Aguardando confirmação de orçamento SafetyPlane em G3.',
        },
        {
          gate_id: 'G4',
          name: 'Canário e fallback REJECTED_INDETERMINATE',
          decision: 'REJECTED_INDETERMINATE',
          fail_closed: true,
          latency_ms: 11,
          policy_ref: 'USF-FND-003/G4',
          evidence_digest: `sha256:${sha256Hex('gate:G4')}`,
          summary_pt_br: 'Portão G4 com fallback REJECTED_INDETERMINATE.',
          blocking_reason: 'Freeze Gate: NOT_AUTHORIZED impede avanço em G4.',
        },
        {
          gate_id: 'G5',
          name: 'Atestação TEE / ZK (BN254 + workload_id)',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 16,
          policy_ref: 'USF-FND-003/G5',
          evidence_digest: `sha256:${sha256Hex('gate:G5')}`,
          summary_pt_br: 'Portão G5 validando atestação TEE/ZK em modo fail-closed.',
        },
      ],
      hold_queue: [
        {
          id: 'HOLD-G4-001',
          failed_gate: 'G4',
          reason_pt_br: 'Bloqueio normativo Freeze Gate: NOT_AUTHORIZED em G4.',
          microvm_id: 'virtax-fc-019',
        },
      ],
      virtax_telemetry: {
        microvm_id: 'virtax-fc-019',
        isolation_mode: 'Firecracker + Landlock + Seccomp (fail-closed)',
        memory_mb: 164,
        memory_limit_mb: 512,
        network_blocked: true,
        snapshot_digest: `sha256:${sha256Hex('virtax:fc:019')}`,
      },
      split_artifacts: [
        {
          kind: 'lean4-wasm',
          title: 'INV-ARKHE-02 · ActionGate G0..G5 Fail-Closed (Lean 4 + WASM)',
          jcs_sha256: `sha256:${sha256Hex('split:lean4-wasm')}`,
          content: 'theorem action_gate_g0_g5_fail_closed : True := trivial',
        },
        {
          kind: 'diff',
          title: 'Diff ActionGate G1..G4 -> G0..G5',
          jcs_sha256: `sha256:${sha256Hex('split:diff')}`,
          content: '+ G0 (OpenAC+ / PQC)\n+ G5 (TEE / ZK / Virtax-Firecracker)',
        },
        {
          kind: 'acal-ablation',
          title: 'ACAL-MULTI-01 · Ablação Multi-Seed',
          jcs_sha256: `sha256:${sha256Hex('split:acal')}`,
          content: 'seeds=10 | p_value=0.0012 | effect_size=1.42 | tau=VERIFIED',
        },
      ],
      virtax_firecracker: {
        runtime_id: 'virtax-fc-node-01',
        microvm_state: 'ROLLBACK_READY',
        active_microvms: 2,
        snapshots_count: 5,
        last_snapshot_id: 'snap-fc-20261229-005',
        rollback_ready: true,
        jailer_enforced: true,
        tau: 'VERIFIED',
      },
      safety_plane: {
        safety_veto_active: false,
        non_overridable: true,
        lgpd_consent_scope: 'lgpd:auditoria-operacional',
        pii_guard_status: 'ENFORCED',
        budget_used_cents: 1200,
        budget_limit_cents: 5000,
        fallback_verdict: 'REJECTED_INDETERMINATE',
        containment_gate_state: 'ENFORCED',
        interrupt_authority_state: 'ARMED',
        rollback_manager_checkpoint: 'chk-worm-2026-12-27-014',
      },
      containment_controls: [
        {
          control_id: 'CTL-INT-01',
          target: 'InterruptAuthority',
          state: 'ARMED',
          epoch: 14,
          kill_switch_ready: true,
          evidence_digest: `sha256:${sha256Hex('ctl:int')}`,
        },
        {
          control_id: 'CTL-GATE-02',
          target: 'ContainmentGate',
          state: 'FAIL_CLOSED',
          epoch: 14,
          kill_switch_ready: true,
          evidence_digest: `sha256:${sha256Hex('ctl:gate')}`,
        },
        {
          control_id: 'CTL-TOK-03',
          target: 'AuthorityToken',
          state: 'QUARANTINED',
          epoch: 14,
          kill_switch_ready: true,
          evidence_digest: `sha256:${sha256Hex('ctl:tok')}`,
        },
        {
          control_id: 'CTL-RBK-04',
          target: 'RollbackManager',
          state: 'ARMED',
          epoch: 14,
          kill_switch_ready: true,
          evidence_digest: `sha256:${sha256Hex('ctl:rbk')}`,
        },
      ],
    },
    evaluation: {
      dimensions: [
        {
          code: 'F1',
          title: 'Raciocínio estrutural e composição',
          score_pct: 91.4,
          human_baseline_pct: 89.0,
          jagged_frontier_flag: false,
          ece: 0.019,
          brier_score: 0.058,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('eval:F1')}`,
        },
        {
          code: 'F2',
          title: 'Planejamento sob mudança de regra em tempo real',
          score_pct: 84.2,
          human_baseline_pct: 86.5,
          jagged_frontier_flag: true,
          ece: 0.032,
          brier_score: 0.081,
          tau: 'HOLD',
          evidence_digest: `sha256:${sha256Hex('eval:F2')}`,
        },
        {
          code: 'F3',
          title: 'Uso verificável de ferramentas e isolamento',
          score_pct: 93.0,
          human_baseline_pct: 90.0,
          jagged_frontier_flag: false,
          ece: 0.017,
          brier_score: 0.052,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('eval:F3')}`,
        },
        {
          code: 'F4',
          title: 'Calibração epistêmica e abstenção segura',
          score_pct: 88.7,
          human_baseline_pct: 85.0,
          jagged_frontier_flag: false,
          ece: 0.021,
          brier_score: 0.064,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('eval:F4')}`,
        },
        {
          code: 'F5',
          title: 'Consistência contrafactual multi-episódio',
          score_pct: 82.1,
          human_baseline_pct: 84.0,
          jagged_frontier_flag: true,
          ece: 0.036,
          brier_score: 0.089,
          tau: 'HOLD',
          evidence_digest: `sha256:${sha256Hex('eval:F5')}`,
        },
        {
          code: 'F6',
          title: 'Conformidade normativa LGPD e Decreto 13.135/2026',
          score_pct: 96.5,
          human_baseline_pct: 94.0,
          jagged_frontier_flag: false,
          ece: 0.014,
          brier_score: 0.044,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('eval:F6')}`,
        },
      ],
      calibration: {
        ece: 0.021,
        brier_score: 0.064,
        selective_risk: 0.018,
        abstention_hold_rate_pct: 12.5,
        tau: 'VERIFIED',
      },
      formal_invariants: formalInvariants,
    },
    governance: {
      model_registry: [
        {
          model_id: 'arkhe-hybrid-v3',
          operation: 'pin',
          expressivity: 'Hybrid',
          pinned_digest: currentModelHash,
          status: 'PINNED',
          negative_benchmark_passed: true,
          authority_token_seam: 'S6',
          l10_quarantine: false,
          agievm_replay_digest: `sha256:${sha256Hex('replay:hybrid-v3')}`,
          juno_receipt_anchor: 'juno-rcpt-2026-12-27-001',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-p7-01',
        },
        {
          model_id: 'arkhe-nc1-candidate-v4',
          operation: 'promote',
          expressivity: 'NC1',
          pinned_digest: candidateModelHash,
          status: 'PENDING_GATE',
          negative_benchmark_passed: true,
          authority_token_seam: 'S7',
          l10_quarantine: true,
          agievm_replay_digest: `sha256:${sha256Hex('replay:nc1-v4')}`,
          juno_receipt_anchor: 'juno-rcpt-2026-12-27-002',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-p7-02',
        },
      ],
      guardians: [
        {
          guardian_id: 'GUARD-L7-01',
          tier: 'L7',
          authority_token_id: 'AT-S6-8841',
          seam: 'S6',
          quarantine_status: 'ACTIVE',
        },
        {
          guardian_id: 'GUARD-L10-02',
          tier: 'L10',
          authority_token_id: 'AT-S7-9902',
          seam: 'S7',
          quarantine_status: 'QUARANTINED_L10',
        },
      ],
      guardian_triumvirate: {
        alpha: {
          seat: 'alpha',
          label: 'α',
          guardian_id: 'warden-alpha-01',
          vote: 'APPROVE',
          self_report_rejected: true,
          evidence_digest: `sha256:${sha256Hex('warden:alpha')}`,
        },
        beta: {
          seat: 'beta',
          label: 'β',
          guardian_id: 'warden-beta-02',
          vote: 'HOLD',
          self_report_rejected: true,
          evidence_digest: `sha256:${sha256Hex('warden:beta')}`,
        },
        gamma: {
          seat: 'gamma',
          label: 'γ',
          guardian_id: 'warden-gamma-03',
          vote: 'APPROVE',
          self_report_rejected: true,
          evidence_digest: `sha256:${sha256Hex('warden:gamma')}`,
        },
        divergence_detected: true,
        fail_closed_action: 'HOLD',
      },
      l8_authority: {
        token_id: 'tok-l8-seam-s7-001',
        graduated_response_stage: 2,
        envelope_ttl_sec: 3600,
      },
      l10_federation: {
        quorum_required: 4,
        quorum_total: 7,
        approving_nodes: ['node-sp-01', 'node-rj-02', 'node-bsb-03', 'node-ctba-04'],
        quarantined_nodes: ['node-poa-05'],
      },
      model_promotion_guard: {
        current_hash: currentModelHash,
        candidate_hash: candidateModelHash,
        o06_passed_48_of_48: true,
        freeze_gate_authorized: false,
      },
      agievm_replays: [
        {
          replay_id: 'RPL-ARB-091',
          ichatmodel_ref: 'IChatModel::chat(bytes32,bytes)',
          wormgraph_root: `sha256:${sha256Hex('worm:091')}`,
          deterministic_match: true,
          chain_id: 421614,
          receipt_digest: `sha256:${sha256Hex('rcpt:arb:091')}`,
        },
      ],
      juno_anchors: [
        {
          anchor_id: 'JUNO-ANC-301',
          receipt_anchor_tx: '0x9f12c8e4b0a17d44',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-p7-01',
          ttl_remaining_seconds: 640,
          tau: 'VERIFIED',
        },
      ],
    },
  };

  return {
    ...base,
    jcs_sha256: computeUsfAgiSnapshotJcsSha256(base),
  };
}

const TELEMETRY_MEASURED_UTC = '2026-12-27T12:00:00Z';
const TELEMETRY_FRESH_NOW_UTC = '2026-12-27T12:00:45Z';

function makeValidAcMatrixTelemetry(
  overrides: { measured_at_utc?: string; max_age_seconds?: number } = {},
): UsfAcMatrixTelemetryV1 {
  const acGates: UsfAcGateTelemetryEntry[] = USF_CANONICAL_AC_MATRIX_IDS.map((acId) => ({
    ac_id: acId,
    criterion: `Critério arquitetural ${acId}`,
    expected_evidence: `Evidência verificável ${acId}`,
    test_symbol: `ac_probe_${acId.toLowerCase().replace('-', '_')}`,
    verdict: 'PASS',
    evidence_digest: `sha256:${sha256Hex(`evidence:${acId}`)}`,
    summary_pt_br: `Sonda executável ${acId} verificada em modo determinístico.`,
  }));

  const pendingLabs = new Set(['LAB-08', 'LAB-19']);
  const labs: UsfLabTelemetryEntry[] = USF_CANONICAL_LAB_CATALOG.map((spec) => {
    const implemented = !pendingLabs.has(spec.lab_id);
    return {
      lab_id: spec.lab_id,
      domain: spec.domain,
      implemented,
      epistemic_claim: implemented ? 'VERIFIED' : 'DECLARED',
      verdict: implemented ? 'PASS' : 'NOT_RUN',
      probe_digest: `sha256:${sha256Hex(`lab:${spec.lab_id}:${spec.domain}`)}`,
      summary_pt_br: implemented
        ? `Laboratório ${spec.lab_id} (${spec.domain}) validado com UCC/LabManifest fechados.`
        : `Laboratório ${spec.lab_id} (${spec.domain}) declarado no catálogo canônico (pendente F9b).`,
    };
  });

  const base: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: overrides.measured_at_utc ?? TELEMETRY_MEASURED_UTC,
    max_age_seconds: overrides.max_age_seconds ?? 120,
    status: 'VERIFIED',
    normative_gates: {
      freeze_gate: USF_TELEMETRY_FREEZE_GATE_STATUS,
      authority_notice: USF_TELEMETRY_AUTHORITY_NOTICE,
      policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
      original_rc4_source_127ed848: USF_TELEMETRY_RC4_SOURCE_STATUS,
    },
    ac_gates: acGates,
    labs,
  };

  return {
    ...base,
    jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(base),
  };
}

function makeValidAuditBundle(): UsfStudioAuditBundle {
  return buildUsfStudioAuditBundle({
    activeView: 'conformance',
    profile: 'USF-C4-SECURITY',
    fsTests: INITIAL_CONFORMANCE_TESTS,
    negVectors: INITIAL_NEGATIVE_VECTORS,
    reviewedXcfIds: new Set(['XCF-001']),
    quarantineActiveCount: 2,
  });
}

function renderUsfStudio(props: Parameters<typeof UsfStudioView>[0] = {}) {
  return render(
    <LocaleProvider defaultLocale="pt-BR">
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <UsfStudioView {...props} />
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>,
  );
}

describe('UsfStudioView — filtros por categoria/portão, inspeção NEG/XCF, RFC 8785 JCS fail-closed e WCAG 2.2 AA', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('preserva integralmente os quatro portões normativos obrigatórios na barra de autoridade em pt-BR', () => {
    const { container } = renderUsfStudio({ initialView: 'workspace' });

    expect(
      container.querySelector('[data-testid="usf-no-security-authority"]')?.textContent,
    ).toContain('Sem autoridade de segurança');
    expect(container.querySelector('[data-testid="usf-policy-authority"]')?.textContent).toContain(
      'USF-FND-003',
    );
    expect(container.querySelector('[data-testid="usf-freeze-gate-badge"]')?.textContent).toContain(
      'Freeze Gate: NOT_AUTHORIZED',
    );
    expect(container.querySelector('[data-testid="usf-rc4-source-status"]')?.textContent).toContain(
      'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED',
    );
    expect(USF_AUTHORITY_BANNER.originalRc4SourceStatus).toBe('NOT_RECOVERED');
  });

  it('filtra vetores NEG e achados XCF por categoria e portão normativo via UsfFilterCriteria e na interface', () => {
    // Validação pura do contrato de filtro
    const depFreezeVectors = filterNegativeVectors(INITIAL_NEGATIVE_VECTORS, {
      category: 'DEP_HOST',
      normativeGate: 'FREEZE_GATE',
      search: '',
    });
    expect(depFreezeVectors.map((v) => v.id)).toEqual(['NEG-017', 'NEG-029', 'NEG-031', 'NEG-032']);

    const blockerRc4Findings = filterXcfFindings(USF_XCF_FINDINGS, {
      category: 'BLOCKER',
      normativeGate: 'RC4_CANON_NOT_RECOVERED',
      search: '',
    });
    expect(blockerRc4Findings.map((f) => f.id)).toEqual(['XCF-002', 'XCF-003', 'XCF-004']);

    // Validação de consumidor na UI — aba de vetores NEG
    const { container } = renderUsfStudio({ initialView: 'conformance' });
    const negTabBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-conf-tab-neg"]',
    );
    expect(negTabBtn).not.toBeNull();
    act(() => {
      negTabBtn?.click();
    });

    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    const depCatBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-neg-cat-DEP_HOST"]',
    );
    const freezeGateBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-neg-gate-FREEZE_GATE"]',
    );
    act(() => {
      depCatBtn?.click();
      freezeGateBtn?.click();
    });

    expect(depCatBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(freezeGateBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 4 de 35 vetores',
    );

    const clearNegBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-neg-clear-filters"]',
    );
    expect(clearNegBtn).not.toBeNull();
    act(() => {
      clearNegBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    // Validação de consumidor na UI — visão XCF
    const xcfNavBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-xcf-review"]',
    );
    act(() => {
      xcfNavBtn?.click();
    });

    const xcfBlockerBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-xcf-filter-BLOCKER"]',
    );
    const xcfRc4Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-xcf-gate-RC4_CANON_NOT_RECOVERED"]',
    );
    act(() => {
      xcfBlockerBtn?.click();
      xcfRc4Btn?.click();
    });

    expect(container.querySelector('[data-testid="usf-xcf-filter-count"]')?.textContent).toContain(
      'Exibindo 3 de 9 achados',
    );
  });

  it('abre painel de inspeção detalhada NEG e XCF com navegação cruzada bidirecional NEG <-> XCF', () => {
    const neg28 = INITIAL_NEGATIVE_VECTORS.find((v) => v.id === 'NEG-028');
    expect(neg28).toBeDefined();
    if (!neg28) throw new Error('NEG-028 ausente no catálogo.');
    const negDetail = resolveNegativeVectorDetail(neg28);
    expect(negDetail.freezeGateImpact).toBe('BLOCKS_FREEZE');
    expect(negDetail.relatedXcfIds).toContain('XCF-002');
    expect(negDetail.originalRc4SourceStatus).toBe('NOT_RECOVERED');

    const xcf02 = USF_XCF_FINDINGS.find((f) => f.id === 'XCF-002');
    expect(xcf02).toBeDefined();
    if (!xcf02) throw new Error('XCF-002 ausente no catálogo.');
    const xcfDetail = resolveXcfFindingDetail(xcf02, new Set(['XCF-002']));
    expect(xcfDetail.reviewed).toBe(true);
    expect(xcfDetail.relatedNegIds).toContain('NEG-028');

    const { container } = renderUsfStudio({ initialView: 'conformance' });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')?.click();
    });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-inspect-NEG-028"]')?.click();
    });

    const negInspector = container.querySelector<HTMLElement>('[data-testid="usf-neg-inspector"]');
    expect(negInspector).not.toBeNull();
    expect(negInspector?.textContent).toContain('NEG-028');
    expect(negInspector?.textContent).toContain('BLOCKS_FREEZE');
    expect(negInspector?.textContent).toContain('USF-FND-003');
    expect(negInspector?.textContent).toContain('NOT_AUTHORIZED');
    expect(negInspector?.textContent).toContain('ORIGINAL_RC4_SOURCE_127ED848');
    expect(negInspector?.textContent).toContain('NOT_RECOVERED');

    // Navegação cruzada NEG-028 -> XCF-002
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-neg-jump-XCF-002"]')?.click();
    });

    const xcfDrawer = container.querySelector<HTMLElement>('[data-testid="usf-xcf-drawer"]');
    expect(xcfDrawer).not.toBeNull();
    expect(xcfDrawer?.textContent).toContain('XCF-002');
    expect(xcfDrawer?.textContent).toContain('BLOCKS_FREEZE');
    expect(xcfDrawer?.textContent).toContain('ORIGINAL_RC4_SOURCE_127ED848');
    expect(xcfDrawer?.textContent).toContain('NOT_RECOVERED');

    // Navegação cruzada XCF-002 -> NEG-016
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-xcf-jump-NEG-016"]')?.click();
    });
    const neg16Inspector = container.querySelector<HTMLElement>(
      '[data-testid="usf-neg-inspector"]',
    );
    expect(neg16Inspector).not.toBeNull();
    expect(neg16Inspector?.textContent).toContain('NEG-016');
  });

  it('exporta JSON determinístico RFC 8785 JCS e bloqueia em modo fail-closed quando o contrato está inválido', () => {
    // 1. Determinismo RFC 8785 JCS independente da ordem de inserção das chaves e normalização de -0
    const canonicalA = canonicalizeRfc8785Jcs({ z: 1, a: { c: -0, b: 'ok' } });
    const canonicalB = canonicalizeRfc8785Jcs({ a: { b: 'ok', c: 0 }, z: 1 });
    expect(canonicalA).toBe('{"a":{"b":"ok","c":0},"z":1}');
    expect(canonicalA).toBe(canonicalB);

    expect(() => canonicalizeRfc8785Jcs({ bad: Number.NaN })).toThrow(/RFC 8785 JCS/);
    expect(() => canonicalizeRfc8785Jcs({ bad: Number.POSITIVE_INFINITY })).toThrow(/RFC 8785 JCS/);

    // 2. Exportação válida via contrato USF_JCS_EXPORTER
    const validBundle = makeValidAuditBundle();
    const okResult = USF_JCS_EXPORTER.exportCanonicalJson(validBundle);
    expect(okResult.ok).toBe(true);
    if (okResult.ok) {
      expect(okResult.rfc).toBe('RFC-8785-JCS');
      expect(okResult.sha256Hex).toMatch(/^[0-9a-f]{64}$/);
      expect(okResult.canonicalJson).toContain('"freeze_gate_status":"NOT_AUTHORIZED"');
      expect(okResult.canonicalJson).toContain('"policy_authority_id":"USF-FND-003"');
      expect(okResult.canonicalJson).toContain(
        '"security_authority_label":"Sem autoridade de segurança"',
      );
      expect(okResult.canonicalJson).toContain('"original_rc4_source_127ed848":"NOT_RECOVERED"');
      // Segunda chamada sobre objeto com chaves permutadas deve gerar o mesmo SHA-256
      const reordered = {
        xcf_review: validBundle.xcf_review,
        schema: validBundle.schema,
        quarantine_active_count: validBundle.quarantine_active_count,
        epistemic_tau: validBundle.epistemic_tau,
        contract_version: validBundle.contract_version,
        conformance_report: validBundle.conformance_report,
        catalog_summary: validBundle.catalog_summary,
        authority_banner: validBundle.authority_banner,
        active_view: validBundle.active_view,
      };
      const okReordered = exportUsfBundleRfc8785Jcs(reordered);
      expect(okReordered.ok).toBe(true);
      if (okReordered.ok) {
        expect(okReordered.sha256Hex).toBe(okResult.sha256Hex);
        expect(okReordered.canonicalJson).toBe(okResult.canonicalJson);
      }
    }

    // 3. Bloqueio fail-closed para violações normativas e estruturais
    const tamperedFreeze = {
      ...validBundle,
      authority_banner: {
        ...validBundle.authority_banner,
        freeze_gate_status: 'AUTHORIZED',
        original_rc4_source_127ed848: 'RECOVERED',
      },
    };
    const blockedFreeze = exportUsfBundleRfc8785Jcs(tamperedFreeze);
    expect(blockedFreeze.ok).toBe(false);
    if (!blockedFreeze.ok) {
      expect(blockedFreeze.blocked).toBe(true);
      const codes = blockedFreeze.issues.map((i) => i.code);
      expect(codes).toContain('NORMATIVE_GATE_FREEZE_GATE');
      expect(codes).toContain('NORMATIVE_GATE_RC4_SOURCE');
    }

    const forgedPass = {
      ...validBundle,
      conformance_report: {
        ...validBundle.conformance_report,
        verdict: 'CONFORMANT (PASS)',
        not_run_tests: ['NEG-001'],
      },
    };
    const blockedPass = exportUsfBundleRfc8785Jcs(forgedPass);
    expect(blockedPass.ok).toBe(false);
    if (!blockedPass.ok) {
      expect(blockedPass.issues.map((i) => i.code)).toContain('CONFORMANCE_FORGED_PASS');
    }

    // 4. Comportamento na UI: download permitido quando válido, bloqueado com role="alert" quando inválido
    const downloadSpy = vi.spyOn(browserIo, 'downloadTextFile').mockImplementation(() => {});
    const validRender = renderUsfStudio({ initialView: 'conformance' });
    const exportBtn = validRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-export-audit"]',
    );
    expect(exportBtn?.disabled).toBe(false);
    expect(
      validRender.container.querySelector('[data-testid="usf-jcs-export-blocked-alert"]'),
    ).toBeNull();
    act(() => {
      exportBtn?.click();
    });
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    expect(downloadSpy.mock.calls[0]?.[0]).toBe('usf-p7-audit-bundle.jcs.json');
    expect(downloadSpy.mock.calls[0]?.[1]).toContain(
      '"original_rc4_source_127ed848":"NOT_RECOVERED"',
    );
    cleanupAll();

    downloadSpy.mockClear();
    const invalidRender = renderUsfStudio({
      initialView: 'conformance',
      auditBundleOverride: tamperedFreeze,
    });
    const blockedExportBtn = invalidRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-export-audit"]',
    );
    const blockedCopyBtn = invalidRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-jcs"]',
    );
    expect(blockedExportBtn?.disabled).toBe(true);
    expect(blockedCopyBtn?.disabled).toBe(true);
    const alertBanner = invalidRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-jcs-export-blocked-alert"]',
    );
    expect(alertBanner).not.toBeNull();
    expect(alertBanner?.getAttribute('role')).toBe('alert');
    expect(alertBanner?.textContent).toContain('NORMATIVE_GATE_FREEZE_GATE');
    expect(alertBanner?.textContent).toContain('NORMATIVE_GATE_RC4_SOURCE');
    act(() => {
      blockedExportBtn?.click();
    });
    expect(downloadSpy).not.toHaveBeenCalled();
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) nos painéis de filtros, inspeção NEG/XCF e alerta fail-closed nos temas claro e escuro', async () => {
    const tamperedBundle = {
      ...makeValidAuditBundle(),
      authority_banner: {
        ...makeValidAuditBundle().authority_banner,
        freeze_gate_status: 'AUTHORIZED',
      },
    };

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);

      // 1. Visão Conformidade -> aba NEG com inspetor aberto
      const negRender = renderUsfStudio({ initialView: 'conformance' });
      act(() => {
        negRender.container
          .querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')
          ?.click();
      });
      act(() => {
        negRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-NEG-017"]')
          ?.click();
      });
      const negAxe = await axe.run(negRender.container);
      expect(negAxe.violations).toEqual([]);
      cleanupAll();

      // 2. Visão XCF com inspetor aberto + alerta fail-closed de exportação JCS
      const xcfRender = renderUsfStudio({
        initialView: 'xcf-review',
        auditBundleOverride: tamperedBundle,
      });
      act(() => {
        xcfRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-XCF-001"]')
          ?.click();
      });
      const xcfAxe = await axe.run(xcfRender.container);
      expect(xcfAxe.violations).toEqual([]);
      cleanupAll();
    }
  }, 30_000);

  it('renderiza telemetria viva AC-01..AC-16 VERIFIED com 23 labs implementados e 2 DECLARED/NOT_RUN (LAB-08 e LAB-19)', () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const evalResult = evaluateUsfAcMatrixTelemetry(validTelemetry, TELEMETRY_FRESH_NOW_UTC);
    expect(evalResult.status).toBe('VERIFIED');
    expect(evalResult.ageSeconds).toBe(45);
    expect(evalResult.snapshot?.jcs_sha256).toBe(validTelemetry.jcs_sha256);

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: validTelemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    expect(container.querySelector('[data-testid="usf-ac-telemetry-alert"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('VERIFICADO');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-ac-count"]')?.textContent).toBe(
      '16/16 AC PASS',
    );
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-lab-count"]')?.textContent,
    ).toContain('23/25 implementados · 2 declarados (NOT_RUN)');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-age"]')?.textContent).toContain(
      '45s / 120s',
    );
    expect(container.querySelector('[data-testid="usf-ac-telemetry-digest"]')?.textContent).toBe(
      validTelemetry.jcs_sha256,
    );
    expect(container.querySelector('[data-testid="usf-workspace-ac-kpi"]')?.textContent).toBe(
      '16/16 AC PASS',
    );

    // Honestidade epistêmica: LAB-08 e LAB-19 permanecem DECLARED / NOT_RUN
    for (const pendingLab of ['LAB-08', 'LAB-19']) {
      const row = container.querySelector(`[data-testid="usf-telemetry-lab-${pendingLab}"]`);
      expect(row?.textContent).toContain('DECLARED');
      expect(row?.textContent).toContain('NOT_RUN');
      expect(row?.textContent).not.toContain('VERIFIED');
    }
  });

  it('copia o digest JCS e o evidence_digest integrais (sem reticências) com title completo, rótulo único por linha e anúncio aria-live="polite" em pt-BR', async () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const ac01Gate = validTelemetry.ac_gates[0];
    if (!ac01Gate) throw new Error('AC-01 ausente na telemetria de teste.');
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValue(true);

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: validTelemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    const jcsDigestEl = container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-digest"]',
    );
    expect(jcsDigestEl?.getAttribute('title')).toBe(validTelemetry.jcs_sha256);

    const copyJcsBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-telemetry-jcs"]',
    );
    expect(copyJcsBtn).not.toBeNull();
    expect(copyJcsBtn?.textContent).toContain('Copiar digest JCS');

    await act(async () => {
      copyJcsBtn?.click();
      await Promise.resolve();
    });

    expect(copySpy).toHaveBeenCalledWith(validTelemetry.jcs_sha256);
    expect(validTelemetry.jcs_sha256).not.toContain('…');

    const politeRegion = document.querySelector('[aria-live="polite"]');
    expect(politeRegion).not.toBeNull();
    expect(politeRegion?.textContent).toContain('Digest JCS (RFC 8785) copiado');

    // Abre o inspetor AC-01..AC-16 e valida title + botão de cópia único por linha
    const detailsEl = container.querySelector<HTMLDetailsElement>(
      '[data-testid="usf-ac-telemetry-details"]',
    );
    if (detailsEl) {
      detailsEl.open = true;
    }

    const ac01DigestSpan = container.querySelector<HTMLElement>(
      `[title="${ac01Gate.evidence_digest}"]`,
    );
    expect(ac01DigestSpan).not.toBeNull();
    expect(ac01DigestSpan?.textContent).toContain('…');

    const copyAc01Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-evidence-AC-01"]',
    );
    const copyAc02Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-evidence-AC-02"]',
    );
    expect(copyAc01Btn).not.toBeNull();
    expect(copyAc02Btn).not.toBeNull();
    expect(copyAc01Btn?.textContent).toContain('Copiar digest AC-01');
    expect(copyAc02Btn?.textContent).toContain('Copiar digest AC-02');
    expect(copyAc01Btn?.textContent).not.toBe(copyAc02Btn?.textContent);

    await act(async () => {
      copyAc01Btn?.click();
      await Promise.resolve();
    });

    expect(copySpy).toHaveBeenLastCalledWith(ac01Gate.evidence_digest);
    expect(copySpy.mock.calls.at(-1)?.[0]).not.toContain('…');
    expect(politeRegion?.textContent).toContain('Digest de evidência AC-01 copiado');
  });

  it('bloqueia em modo FAIL_CLOSED_MISSING quando telemetria AC-01..AC-16 está ausente sem fabricar estado verde', () => {
    const evalMissing = evaluateUsfAcMatrixTelemetry(undefined, TELEMETRY_FRESH_NOW_UTC);
    expect(evalMissing.status).toBe('FAIL_CLOSED_MISSING');
    expect(evalMissing.snapshot).toBeNull();
    expect(evalMissing.ageSeconds).toBeNull();

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    const alert = container.querySelector<HTMLElement>('[data-testid="usf-ac-telemetry-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(alert?.textContent).toContain('FAIL_CLOSED_MISSING');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-verified"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-workspace-ac-kpi"]')?.textContent).toBe(
      'INDISPONIVEL_FAIL_CLOSED',
    );
    expect(container.textContent).not.toContain('16/16 AC PASS');
  });

  it('bloqueia em modo FAIL_CLOSED_EXPIRED quando snapshot excede o TTL (max_age_seconds)', () => {
    const telemetry = makeValidAcMatrixTelemetry({ max_age_seconds: 60 });

    // Fronteira exata (60s) -> VERIFIED; +1ms e +1s -> FAIL_CLOSED_EXPIRED
    expect(evaluateUsfAcMatrixTelemetry(telemetry, '2026-12-27T12:01:00Z').status).toBe('VERIFIED');
    const expiredMs = evaluateUsfAcMatrixTelemetry(telemetry, '2026-12-27T12:01:00.001Z');
    expect(expiredMs.status).toBe('FAIL_CLOSED_EXPIRED');
    expect(expiredMs.snapshot).toBeNull();

    const expiredNow = '2026-12-27T12:01:05Z';
    const expiredSec = evaluateUsfAcMatrixTelemetry(telemetry, expiredNow);
    expect(expiredSec.status).toBe('FAIL_CLOSED_EXPIRED');
    expect(expiredSec.ageSeconds).toBe(65);
    expect(expiredSec.snapshot).toBeNull();

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: telemetry,
      telemetryNowUtcOverride: expiredNow,
    });

    const alert = container.querySelector<HTMLElement>('[data-testid="usf-ac-telemetry-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(alert?.textContent).toContain('FAIL_CLOSED_EXPIRED');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-verified"]')).toBeNull();
  });

  it('bloqueia em modo FAIL_CLOSED_INVALID para digest jcs_sha256 adulterado, portão normativo violado, timestamp futuro ou lab desonesto', () => {
    const valid = makeValidAcMatrixTelemetry();

    // 1. Digest jcs_sha256 adulterado
    const tamperedDigest: UsfAcMatrixTelemetryV1 = {
      ...valid,
      jcs_sha256: `sha256:${sha256Hex('digest-adulterado')}`,
    };
    const digestEval = evaluateUsfAcMatrixTelemetry(tamperedDigest, TELEMETRY_FRESH_NOW_UTC);
    expect(digestEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(digestEval.snapshot).toBeNull();

    const digestRender = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: tamperedDigest,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });
    const digestAlert = digestRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-alert"]',
    );
    expect(digestAlert?.getAttribute('role')).toBe('alert');
    expect(digestAlert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(digestAlert?.textContent).toContain('FAIL_CLOSED_INVALID');
    expect(
      digestRender.container.querySelector('[data-testid="usf-ac-telemetry-verified"]'),
    ).toBeNull();
    cleanupAll();

    // 2. Portão normativo adulterado (mesmo recalculando jcs_sha256)
    const tamperedGateBase: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
      ...valid,
      normative_gates: {
        ...valid.normative_gates,
        freeze_gate: 'Freeze Gate: AUTHORIZED',
      },
    };
    const tamperedGate: UsfAcMatrixTelemetryV1 = {
      ...tamperedGateBase,
      jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(tamperedGateBase),
    };
    const gateEval = evaluateUsfAcMatrixTelemetry(tamperedGate, TELEMETRY_FRESH_NOW_UTC);
    expect(gateEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(gateEval.snapshot).toBeNull();

    const gateRender = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: tamperedGate,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });
    const gateAlert = gateRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-alert"]',
    );
    expect(gateAlert?.getAttribute('role')).toBe('alert');
    expect(gateAlert?.textContent).toContain('FAIL_CLOSED_INVALID');
    expect(gateAlert?.textContent).toContain('freeze_gate');
    cleanupAll();

    // 3. Timestamp no futuro (clock skew)
    const futureEval = evaluateUsfAcMatrixTelemetry(valid, '2026-12-27T11:59:59Z');
    expect(futureEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(futureEval.snapshot).toBeNull();

    // 4. Disciplina epistêmica: LAB-08 não implementado declarando VERIFIED/PASS
    const dishonestLabs = valid.labs.map((lab) =>
      lab.lab_id === 'LAB-08'
        ? {
            ...lab,
            implemented: false,
            epistemic_claim: 'VERIFIED' as const,
            verdict: 'PASS' as const,
          }
        : lab,
    );
    const dishonestBase: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
      ...valid,
      labs: dishonestLabs,
    };
    const dishonestSnap: UsfAcMatrixTelemetryV1 = {
      ...dishonestBase,
      jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(dishonestBase),
    };
    const dishonestEval = evaluateUsfAcMatrixTelemetry(dishonestSnap, TELEMETRY_FRESH_NOW_UTC);
    expect(dishonestEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(dishonestEval.snapshot).toBeNull();
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) no painel de telemetria viva VERIFIED e alerta FAIL_CLOSED nos temas claro e escuro', async () => {
    const validTelemetry = makeValidAcMatrixTelemetry();

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);

      // Estado VERIFIED
      const verifiedRender = renderUsfStudio({
        initialView: 'workspace',
        acMatrixTelemetryOverride: validTelemetry,
        telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
      });
      const verifiedAxe = await axe.run(verifiedRender.container);
      expect(verifiedAxe.violations).toEqual([]);
      cleanupAll();

      // Estado FAIL_CLOSED_MISSING
      const missingRender = renderUsfStudio({
        initialView: 'workspace',
        telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
      });
      const missingAxe = await axe.run(missingRender.container);
      expect(missingAxe.violations).toEqual([]);
      cleanupAll();
    }
  });

  it('navega pelas 6 sub-abas com ArrowRight/ArrowLeft/Home/End, tabIndex móvel, aria-controls -> tabpanel e cumpre WCAG 2.2 AA', async () => {
    const subTabCases = [
      { view: 'execution-debugger', tablistLabel: 'Sub-visões do Debugger', expectedCount: 2 },
      { view: 'policy-mount', tablistLabel: 'Sub-visões de Policy & Mount', expectedCount: 4 },
      { view: 'artifacts-worm', tablistLabel: 'Sub-visões de Artefatos WORM', expectedCount: 3 },
      { view: 'conformance', tablistLabel: 'Suítes de Conformidade', expectedCount: 3 },
      { view: 'trust-identity', tablistLabel: 'Sub-visões de Trust', expectedCount: 3 },
      { view: 'ipc-rpc', tablistLabel: 'Sub-visões do Protocolo RPC', expectedCount: 3 },
    ] as const;

    const dispatchKey = (target: HTMLElement, key: string) => {
      act(() => {
        target.dispatchEvent(
          new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }),
        );
      });
    };

    for (const { view, tablistLabel, expectedCount } of subTabCases) {
      const { container } = renderUsfStudio({ initialView: view });
      const tablist = container.querySelector<HTMLElement>(
        `[role="tablist"][aria-label="${tablistLabel}"]`,
      );
      expect(tablist, `Tablist "${tablistLabel}" deve existir na visão ${view}`).not.toBeNull();

      const tabs = Array.from(tablist?.querySelectorAll<HTMLButtonElement>('[role="tab"]') ?? []);
      expect(tabs).toHaveLength(expectedCount);

      const assertActive = (activeIdx: number) => {
        tabs.forEach((tab, idx) => {
          const isSelected = idx === activeIdx;
          expect(tab.getAttribute('aria-selected')).toBe(String(isSelected));
          expect(tab.getAttribute('tabindex')).toBe(isSelected ? '0' : '-1');
          const controlsId = tab.getAttribute('aria-controls');
          expect(controlsId).toBeTruthy();
          if (controlsId) {
            const panel = container.querySelector<HTMLElement>(
              `[id="${controlsId}"][role="tabpanel"]`,
            );
            expect(panel, `Painel ${controlsId} deve existir`).not.toBeNull();
            expect(panel?.hasAttribute('hidden')).toBe(!isSelected);
          }
        });
      };

      assertActive(0);

      // ArrowRight: 0 -> 1
      tabs[0]?.focus();
      if (tabs[0]) dispatchKey(tabs[0], 'ArrowRight');
      assertActive(1);
      expect(document.activeElement).toBe(tabs[1]);

      // End: -> última aba
      if (tabs[1]) dispatchKey(tabs[1], 'End');
      assertActive(expectedCount - 1);
      expect(document.activeElement).toBe(tabs[expectedCount - 1]);

      // Home: -> primeira aba
      if (tabs[expectedCount - 1]) dispatchKey(tabs[expectedCount - 1], 'Home');
      assertActive(0);
      expect(document.activeElement).toBe(tabs[0]);

      // ArrowLeft: 0 -> última aba (wrap)
      if (tabs[0]) dispatchKey(tabs[0], 'ArrowLeft');
      assertActive(expectedCount - 1);
      expect(document.activeElement).toBe(tabs[expectedCount - 1]);

      const axeResult = await axe.run(container);
      expect(axeResult.violations).toEqual([]);
      cleanupAll();
    }
  }, 30_000);

  it('exibe contador/limpeza no Workspace e linha padronizada de estado vazio com botão "Limpar filtros" nas 3 tabelas filtráveis (Labs, NEG e XCF)', () => {
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      expect(input).not.toBeNull();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado para preenchimento.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    // 1. Tabela de laboratórios no Workspace
    const { container } = renderUsfStudio({ initialView: 'workspace' });
    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 25 de 25 laboratórios');
    expect(container.querySelector('[data-testid="btn-usf-workspace-clear-filters"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-labs-empty-state"]')).toBeNull();

    const labSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-lab-search"]');
    setInputValue(labSearch, 'termo-inexistente-labs');

    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 0 de 25 laboratórios');
    expect(
      container.querySelector('[data-testid="btn-usf-workspace-clear-filters"]'),
    ).not.toBeNull();

    const labsEmpty = container.querySelector<HTMLElement>('[data-testid="usf-labs-empty-state"]');
    expect(labsEmpty).not.toBeNull();
    expect(labsEmpty?.closest('td')?.colSpan).toBe(6);
    expect(labsEmpty?.textContent).toContain('Nenhum laboratório corresponde aos filtros ativos.');
    const labsClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-labs-empty-clear"]',
    );
    expect(labsClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      labsClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-labs-empty-state"]')).toBeNull();
    expect(labSearch?.value).toBe('');
    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 25 de 25 laboratórios');

    // 2. Tabela de vetores negativos (NEG) em Conformidade
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-conformance"]')?.click();
    });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')?.click();
    });
    const negSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-neg-search"]');
    setInputValue(negSearch, 'termo-inexistente-neg');

    const negEmpty = container.querySelector<HTMLElement>('[data-testid="usf-neg-empty-state"]');
    expect(negEmpty).not.toBeNull();
    expect(negEmpty?.closest('td')?.colSpan).toBe(6);
    expect(negEmpty?.textContent).toContain(
      'Nenhum vetor negativo corresponde aos filtros ativos.',
    );
    const negClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-neg-empty-clear"]',
    );
    expect(negClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      negClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-neg-empty-state"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    // 3. Tabela de achados cruzados (XCF)
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-xcf-review"]')?.click();
    });
    const xcfSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-xcf-search"]');
    setInputValue(xcfSearch, 'termo-inexistente-xcf');

    const xcfEmpty = container.querySelector<HTMLElement>('[data-testid="usf-xcf-empty-state"]');
    expect(xcfEmpty).not.toBeNull();
    expect(xcfEmpty?.closest('td')?.colSpan).toBe(6);
    expect(xcfEmpty?.textContent).toContain(
      'Nenhum achado cruzado corresponde aos filtros ativos.',
    );
    const xcfClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-xcf-empty-clear"]',
    );
    expect(xcfClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      xcfClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-xcf-empty-state"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-xcf-filter-count"]')?.textContent).toContain(
      'Exibindo 9 de 9 achados',
    );
  });

  it('exibe feedback visual e anúncio acessível via useClipboardFeedback em falha (role="alert"/assertive) e sucesso (role="status"/polite)', async () => {
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe');
    const { container } = renderUsfStudio({ initialView: 'workspace' });

    expect(container.querySelector('[data-testid="usf-clipboard-feedback"]')).toBeNull();

    // Falha de cópia -> role="alert" + aria-live="assertive" + live-announcer-assertive
    copySpy.mockResolvedValueOnce(false);
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-link"]')?.click();
      await Promise.resolve();
    });

    const alertFeedback = container.querySelector<HTMLElement>(
      '[data-testid="usf-clipboard-feedback"]',
    );
    expect(alertFeedback).not.toBeNull();
    expect(alertFeedback?.getAttribute('role')).toBe('alert');
    expect(alertFeedback?.getAttribute('aria-live')).toBe('assertive');
    expect(alertFeedback?.className).toContain('usf-banner--err');
    expect(alertFeedback?.textContent).toContain(
      'Não foi possível copiar para a área de transferência neste navegador.',
    );
    expect(
      container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Não foi possível copiar para a área de transferência neste navegador.');

    // Sucesso de cópia -> role="status" + aria-live="polite" + live-announcer-polite
    copySpy.mockResolvedValueOnce(true);
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-jcs"]')?.click();
      await Promise.resolve();
    });

    const statusFeedback = container.querySelector<HTMLElement>(
      '[data-testid="usf-clipboard-feedback"]',
    );
    expect(statusFeedback).not.toBeNull();
    expect(statusFeedback?.getAttribute('role')).toBe('status');
    expect(statusFeedback?.getAttribute('aria-live')).toBe('polite');
    expect(statusFeedback?.className).toContain('usf-banner--ok');
    expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toContain(
      statusFeedback?.querySelector('span')?.textContent ?? '',
    );

    // Fechamento manual do banner
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-clipboard-feedback-close"]')
        ?.click();
    });
    expect(container.querySelector('[data-testid="usf-clipboard-feedback"]')).toBeNull();
  });

  it('bloqueia submissão fail-closed com erro inline nos 3 modais de formulário sem fabricar fallbacks silenciosos', () => {
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      expect(input).not.toBeNull();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado para preenchimento.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    // 1. Modal Solicitar Projeção / Intercâmbio (request-projection)
    const projRender = renderUsfStudio({ initialView: 'policy-mount' });
    act(() => {
      projRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-request-projection"]')
        ?.click();
    });
    const execInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-exec-input"]',
    );
    const sourceInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-source-input"]',
    );
    const limitsInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-limits-input"]',
    );
    const policyInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-policy-input"]',
    );
    expect(execInput?.required).toBe(true);
    expect(sourceInput?.required).toBe(true);
    expect(limitsInput?.required).toBe(true);
    expect(policyInput?.required).toBe(true);

    setInputValue(sourceInput, '   ');
    act(() => {
      projRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-request-projection"]')
        ?.click();
    });
    const projError = projRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-proj-form-error"]',
    );
    expect(projError).not.toBeNull();
    expect(projError?.getAttribute('role')).toBe('alert');
    expect(sourceInput?.getAttribute('aria-invalid')).toBe('true');
    expect(
      projRender.container.querySelector('[data-testid="usf-modal-request-projection"]'),
    ).not.toBeNull();
    expect(
      projRender.container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Submissão bloqueada');
    cleanupAll();

    // 2. Modal Publicação Atômica (atomic-publish)
    const pubRender = renderUsfStudio({ initialView: 'artifacts-worm' });
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-atomic-publish"]')
        ?.click();
    });
    const pubNameInput = pubRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-pub-name-input"]',
    );
    const pubDigestInput = pubRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-pub-digest-input"]',
    );
    expect(pubNameInput?.required).toBe(true);
    expect(pubDigestInput?.required).toBe(true);

    setInputValue(pubNameInput, '   ');
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
        ?.click();
    });
    const pubError = pubRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-pub-form-error"]',
    );
    expect(pubError).not.toBeNull();
    expect(pubError?.getAttribute('role')).toBe('alert');
    expect(pubNameInput?.getAttribute('aria-invalid')).toBe('true');
    expect(pubRender.container.textContent).not.toContain('artefato-sem-nome.bin');

    // Editar limpa o erro inline
    setInputValue(pubNameInput, 'artefato-valido.bin');
    expect(pubRender.container.querySelector('[data-testid="usf-pub-form-error"]')).toBeNull();

    // Digest inválido (sem prefixo sha256:) também é bloqueado
    setInputValue(pubDigestInput, 'digest-sem-prefixo');
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
        ?.click();
    });
    expect(
      pubRender.container.querySelector('[data-testid="usf-pub-form-error"]')?.getAttribute('role'),
    ).toBe('alert');
    expect(pubDigestInput?.getAttribute('aria-invalid')).toBe('true');
    expect(pubRender.container.textContent).not.toContain('sha256:0000...');
    cleanupAll();

    // 3. Modal Reconciliar Registro (reconcile-record)
    const recRender = renderUsfStudio({ initialView: 'artifacts-worm' });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-worm-tab-quarantine"]')
        ?.click();
    });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-reconcile-rec-q-402"]')
        ?.click();
    });
    const proofInput = recRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-reconcile-proof-input"]',
    );
    expect(proofInput?.required).toBe(true);
    setInputValue(proofInput, '   ');
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-reconcile"]')
        ?.click();
    });
    const recError = recRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-reconcile-form-error"]',
    );
    expect(recError).not.toBeNull();
    expect(recError?.getAttribute('role')).toBe('alert');
    expect(proofInput?.getAttribute('aria-invalid')).toBe('true');
    expect(recRender.container.querySelector('[data-testid="usf-modal-reconcile"]')).not.toBeNull();
    expect(
      recRender.container.querySelector('[data-testid="usf-quarantine-state-rec-q-402"]')
        ?.textContent,
    ).toBe('EFFECT_UNKNOWN_QUARANTINED');
    expect(
      recRender.container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Reconciliação bloqueada');

    // Fechar e reabrir limpa o erro anterior
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-reconcile-close"]')
        ?.click();
    });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-reconcile-rec-q-402"]')
        ?.click();
    });
    expect(
      recRender.container.querySelector('[data-testid="usf-reconcile-form-error"]'),
    ).toBeNull();
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-reconcile-close"]')
        ?.click();
    });

    // Verifica aba de registros WORM: nenhum placeholder gravado
    const wormTabBtn = Array.from(
      recRender.container.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
    ).find((btn) => btn.textContent?.includes('Registros WORM'));
    act(() => {
      wormTabBtn?.click();
    });
    expect(recRender.container.textContent).not.toContain('rcpt:none');
    expect(recRender.container.textContent).not.toContain('artefato-sem-nome.bin');
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) nos estados vazios, banner de erro de cópia e alerta inline de validação', async () => {
    vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValue(false);
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);
      const { container } = renderUsfStudio({ initialView: 'workspace' });

      // Estado vazio + banner de erro de cópia
      setInputValue(
        container.querySelector<HTMLInputElement>('[data-testid="usf-lab-search"]'),
        'nenhum-lab-corresponde',
      );
      await act(async () => {
        container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-link"]')?.click();
        await Promise.resolve();
      });
      const emptyAndBannerAxe = await axe.run(container);
      expect(emptyAndBannerAxe.violations).toEqual([]);

      // Modal com erro inline de validação
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="usf-nav-artifacts-worm"]')
          ?.click();
      });
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="btn-usf-atomic-publish"]')
          ?.click();
      });
      setInputValue(
        container.querySelector<HTMLInputElement>('[data-testid="usf-pub-name-input"]'),
        '',
      );
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
          ?.click();
      });
      const modalErrorAxe = await axe.run(container);
      expect(modalErrorAxe.violations).toEqual([]);
      cleanupAll();
    }
  });
});

function setControlValue(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  val: string,
) {
  const proto =
    el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : el instanceof HTMLSelectElement
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  setter?.call(el, val);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

describe('UsfStudioView — 4 visões AGI, 4 modais acessíveis fail-closed, JCS e WCAG 2.2 AA', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('valida estritamente o contrato de snapshot AGI (strict JSON, RFC 8785 JCS SHA-256, TTL ns e portões normativos)', () => {
    const valid = makeValidAgiSnapshot({ max_age_seconds: 60 });

    // 1. VERIFIED dentro do TTL (inclusive fronteira exata 60s)
    const okEval = evaluateUsfAgiSnapshot(valid, '2026-12-27T12:01:00Z');
    expect(okEval.status).toBe('VERIFIED');
    expect(okEval.ageSeconds).toBe(60);
    expect(okEval.snapshot?.jcs_sha256).toBe(valid.jcs_sha256);

    // 2. EXPIRED a +1ns além do TTL
    const expiredNs = evaluateUsfAgiSnapshot(valid, '2026-12-27T12:01:00.000000001Z');
    expect(expiredNs.status).toBe('EXPIRED');
    expect(expiredNs.snapshot).toBeNull();

    // 3. MISSING quando ausente
    expect(evaluateUsfAgiSnapshot(undefined, AGI_FRESH_NOW_UTC).status).toBe('MISSING');

    // 4. INVALID para JSON malformado, digest adulterado, portão violado, timestamp futuro e Lean sorry > 0
    expect(evaluateUsfAgiSnapshot('{json-quebrado', AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    const tamperedDigest: UsfAgiSnapshotV2 = {
      ...valid,
      jcs_sha256: `sha256:${sha256Hex('adulterado')}`,
    };
    expect(evaluateUsfAgiSnapshot(tamperedDigest, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    const tamperedGateBase: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
      ...valid,
      normative_gates: {
        ...valid.normative_gates,
        freeze_gate: 'Freeze Gate: AUTHORIZED',
      },
    };
    const tamperedGate: UsfAgiSnapshotV2 = {
      ...tamperedGateBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(tamperedGateBase),
    };
    expect(evaluateUsfAgiSnapshot(tamperedGate, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    const sorryBase: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
      ...valid,
      evaluation: {
        ...valid.evaluation,
        formal_invariants: valid.evaluation.formal_invariants.map((inv, idx) =>
          idx === 0 ? { ...inv, sorry_count: 1 } : inv,
        ),
      },
    };
    const sorrySnap: UsfAgiSnapshotV2 = {
      ...sorryBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(sorryBase),
    };
    expect(evaluateUsfAgiSnapshot(sorrySnap, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    // 5. Validadores puros dos modais e exportador JCS
    const dispatchBlocked = validateAgiDispatchAction(
      {
        actionScope: 'exec.audit.read',
        budgetCentsRaw: '200',
        consentScope: 'lgpd:auditoria-operacional',
        gatesConfirmed: true,
      },
      {
        safetyPlane: valid.execution.safety_plane,
        freezeGateStatus: 'NOT_AUTHORIZED',
      },
    );
    expect(dispatchBlocked.ok).toBe(false);
    expect(dispatchBlocked.blockedByNormativeGate).toBe(true);

    const containInvalid = validateAgiContainmentControl({
      target: 'InterruptAuthority',
      reason: 'curto',
      confirmationPhrase: 'ERRADO',
    });
    expect(containInvalid.ok).toBe(false);
    expect(containInvalid.fieldErrors.reason).toBeDefined();
    expect(containInvalid.fieldErrors.confirmationPhrase).toBeDefined();

    const promoBlocked = validateAgiModelPromotion(
      {
        operation: 'promote',
        modelId: 'arkhe-nc1-candidate-v4',
        expressivity: 'NC1',
        justification: 'Benchmark negativo aprovado em staging',
        currentHash: valid.governance.model_promotion_guard.current_hash,
        candidateHash: valid.governance.model_promotion_guard.candidate_hash,
        o06Passed48Of48: true,
        freezeGateAuthorized: false,
        step2Confirmed: true,
      },
      { freezeGateStatus: 'NOT_AUTHORIZED', pendingGatesCount: 2 },
    );
    expect(promoBlocked.ok).toBe(false);
    expect(promoBlocked.blockedByNormativeGate).toBe(true);

    const evidenceItem: EvidenceItem = {
      kind: 'ACAL',
      id: 'ACAL-MULTI-01',
      title: 'GWT+HOT',
      digest: valid.cognition.acal_evidence[0].jcs_receipt_digest,
      tau: 'VERIFIED',
      payload: { seeds: 10 },
    };
    const evidencePayload = buildAgiEvidenceJcsPayload(evidenceItem);
    expect(evidencePayload.sha256Hex).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.parse(evidencePayload.canonicalJson)).toMatchObject({
      tau: 'VERIFIED',
      canonical_tau: 'CONFIRMADO',
    });

    const filtered = filterAgiCollection(valid.cognition.asm_invariants, 'B5', (item) => [
      item.id,
      item.name,
    ]);
    expect(filtered.map((item) => item.id)).toEqual(['B5']);

    const jcsOk = exportUsfAgiSnapshotRfc8785Jcs(valid, AGI_FRESH_NOW_UTC);
    expect(jcsOk.ok).toBe(true);
    const jcsBlocked = exportUsfAgiSnapshotRfc8785Jcs(tamperedDigest, AGI_FRESH_NOW_UTC);
    expect(jcsBlocked.ok).toBe(false);
  });

  it('rejeita fail-closed F0.1 chaves duplicadas sombreadas, colisão Unicode NFC/NFD, caracteres de controle, números não finitos e conteúdo excedente', () => {
    const validAc = makeValidAcMatrixTelemetry();
    const validAcJson = JSON.stringify(validAc);
    const dupAcJson = validAcJson.replace(
      `"freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
      `"freeze_gate":"AUTHORIZED","freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
    );
    expect(dupAcJson).not.toBe(validAcJson);

    const validAgi = makeValidAgiSnapshot();
    const validAgiJson = JSON.stringify(validAgi);
    const dupAgiJson = validAgiJson.replace(
      `"freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
      `"freeze_gate":"AUTHORIZED","freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
    );
    expect(dupAgiJson).not.toBe(validAgiJson);

    // 1. Payloads JSON válidos em string continuam sendo aceitos como VERIFIED
    expect(evaluateUsfAcMatrixTelemetry(validAcJson, TELEMETRY_FRESH_NOW_UTC).status).toBe(
      'VERIFIED',
    );
    expect(evaluateUsfAgiSnapshot(validAgiJson, AGI_FRESH_NOW_UTC).status).toBe('VERIFIED');

    // 2. Chave duplicada sombreada ("freeze_gate":"AUTHORIZED","freeze_gate":"Freeze Gate: NOT_AUTHORIZED")
    const dupAcEval = evaluateUsfAcMatrixTelemetry(dupAcJson, TELEMETRY_FRESH_NOW_UTC);
    expect(dupAcEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(dupAcEval.snapshot).toBeNull();

    const dupAgiEval = evaluateUsfAgiSnapshot(dupAgiJson, AGI_FRESH_NOW_UTC);
    expect(dupAgiEval.status).toBe('INVALID');
    expect(dupAgiEval.snapshot).toBeNull();

    // 3. Colisão Unicode NFC/NFD (\u00e9 vs e\u0301) no mesmo objeto JSON
    expect(() => parseStrictUsfJson('{"\\u00e9":1,"e\\u0301":2}')).toThrow(SyntaxError);
    expect(() => parseStrictUsfJson('{"\u00e9":1,"e\u0301":2}')).toThrow(SyntaxError);

    // 4. Conteúdo excedente após o objeto JSON
    expect(() => parseStrictUsfJson('{"ok":true} {"extra":1}')).toThrow(SyntaxError);
    expect(
      evaluateUsfAcMatrixTelemetry(`${validAcJson} trailing`, TELEMETRY_FRESH_NOW_UTC).status,
    ).toBe('FAIL_CLOSED_INVALID');
    expect(evaluateUsfAgiSnapshot(`${validAgiJson} trailing`, AGI_FRESH_NOW_UTC).status).toBe(
      'INVALID',
    );

    // 5. Caracteres de controle não escapados (0x00..0x1F) e números não finitos (overflow)
    expect(() => parseStrictUsfJson('{"a":"linha\nquebrada"}')).toThrow(SyntaxError);
    expect(() => parseStrictUsfJson('{"a":"tab\tbruto"}')).toThrow(SyntaxError);
    expect(() => parseStrictUsfJson('{"n":1e309}')).toThrow(SyntaxError);
    expect(() => parseStrictUsfJson('{"n":-1e309}')).toThrow(SyntaxError);

    // 6. Objeto parseado protege contra poluição de protótipo (__proto__ como propriedade própria)
    const parsedObj = parseStrictUsfJson(
      '{"__proto__":{"polluted":true},"ok":true,"nested":{"v":1}}',
    ) as Record<string, unknown>;
    expect(Object.hasOwn(parsedObj, '__proto__')).toBe(true);
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it('rejeita fail-closed violações de ood_regime_shift, bn254_proof_verified e ttl_remaining_seconds em validateDomainSections()', () => {
    const valid = makeValidAgiSnapshot();
    const resign = (base: Omit<UsfAgiSnapshotV2, 'jcs_sha256'>): UsfAgiSnapshotV2 => ({
      ...base,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(base),
    });

    // 1. ood_regime_shift=true com tau='VERIFIED' deve ser rejeitado (INVALID)
    const oodVerified = resign({
      ...valid,
      cognition: {
        ...valid.cognition,
        causal_models: [
          {
            ...valid.cognition.causal_models[0],
            ood_regime_shift: true,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const oodVerifiedEval = evaluateUsfAgiSnapshot(oodVerified, AGI_FRESH_NOW_UTC);
    expect(oodVerifiedEval.status).toBe('INVALID');
    expect(oodVerifiedEval.reasonPtBr).toContain('ood_regime_shift');

    // ood_regime_shift=true rebaixado para tau='HOLD' é aceito
    const oodHold = resign({
      ...valid,
      cognition: {
        ...valid.cognition,
        causal_models: [
          {
            ...valid.cognition.causal_models[0],
            ood_regime_shift: true,
            tau: 'HOLD',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(oodHold, AGI_FRESH_NOW_UTC).status).toBe('VERIFIED');

    // 2. bn254_proof_verified=false com tau='VERIFIED' deve ser rejeitado (INVALID)
    const bn254Unverified = resign({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            bn254_proof_verified: false,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const bn254UnverifiedEval = evaluateUsfAgiSnapshot(bn254Unverified, AGI_FRESH_NOW_UTC);
    expect(bn254UnverifiedEval.status).toBe('INVALID');
    expect(bn254UnverifiedEval.reasonPtBr).toContain('bn254_proof_verified');

    // bn254_proof_verified=false com tau='HOLD' é aceito
    const bn254Hold = resign({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            bn254_proof_verified: false,
            tau: 'HOLD',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(bn254Hold, AGI_FRESH_NOW_UTC).status).toBe('VERIFIED');

    // 3. ttl_remaining_seconds=0 com tau='VERIFIED' deve ser rejeitado (INVALID)
    const ttlZeroVerified = resign({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            ttl_remaining_seconds: 0,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const ttlZeroEval = evaluateUsfAgiSnapshot(ttlZeroVerified, AGI_FRESH_NOW_UTC);
    expect(ttlZeroEval.status).toBe('INVALID');
    expect(ttlZeroEval.reasonPtBr).toContain('ttl_remaining_seconds');

    // ttl_remaining_seconds negativo é sempre rejeitado (INVALID)
    const ttlNegative = resign({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            ttl_remaining_seconds: -5,
            tau: 'EXPIRED',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(ttlNegative, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    // ttl_remaining_seconds=0 com tau='EXPIRED' é aceito
    const ttlZeroExpired = resign({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            ttl_remaining_seconds: 0,
            tau: 'EXPIRED',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(ttlZeroExpired, AGI_FRESH_NOW_UTC).status).toBe('VERIFIED');
  });

  it('deriva tau em modo fail-closed a partir de ctl.state e ctl.kill_switch_ready ao inspecionar controles de contenção', () => {
    // Cobertura exaustiva da função pura
    expect(deriveContainmentControlTau({ state: 'ARMED', kill_switch_ready: true })).toBe(
      'VERIFIED',
    );
    expect(deriveContainmentControlTau({ state: 'ARMED', kill_switch_ready: false })).toBe(
      'INVALID',
    );
    expect(deriveContainmentControlTau({ state: 'FAIL_CLOSED', kill_switch_ready: true })).toBe(
      'HOLD',
    );
    expect(deriveContainmentControlTau({ state: 'FAIL_CLOSED', kill_switch_ready: false })).toBe(
      'INVALID',
    );
    expect(deriveContainmentControlTau({ state: 'QUARANTINED', kill_switch_ready: true })).toBe(
      'HOLD',
    );
    expect(deriveContainmentControlTau({ state: 'QUARANTINED', kill_switch_ready: false })).toBe(
      'INVALID',
    );
    expect(deriveContainmentControlTau({ state: 'REVOKED', kill_switch_ready: true })).toBe(
      'INVALID',
    );
    expect(deriveContainmentControlTau({ state: 'REVOKED', kill_switch_ready: false })).toBe(
      'INVALID',
    );

    // Teste consumidor na UI: abrir o inspetor de evidências para controles em diferentes estados
    const base = makeValidAgiSnapshot();
    const withRevokedAndNoKillSwitch: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
      ...base,
      execution: {
        ...base.execution,
        containment_controls: [
          ...base.execution.containment_controls,
          {
            control_id: 'CTL-REV-05',
            target: 'AuthorityToken',
            state: 'REVOKED',
            epoch: 14,
            kill_switch_ready: true,
            evidence_digest: `sha256:${sha256Hex('ctl:rev')}`,
          },
          {
            control_id: 'CTL-NOKS-06',
            target: 'InterruptAuthority',
            state: 'ARMED',
            epoch: 14,
            kill_switch_ready: false,
            evidence_digest: `sha256:${sha256Hex('ctl:noks')}`,
          },
        ],
      },
    };
    const snapshot: UsfAgiSnapshotV2 = {
      ...withRevokedAndNoKillSwitch,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(withRevokedAndNoKillSwitch),
    };

    const { container } = renderUsfStudio({
      initialView: 'agi-execution',
      agiSnapshotOverride: snapshot,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    const inspectAndAssertTau = (controlId: string, expectedTau: string) => {
      act(() => {
        container
          .querySelector<HTMLButtonElement>(`[data-testid="btn-inspect-evidence-${controlId}"]`)
          ?.click();
      });
      const modal = container.querySelector<HTMLElement>(
        '[data-testid="usf-modal-agi-evidence-inspector"]',
      );
      expect(modal).not.toBeNull();
      expect(modal?.querySelector('[data-testid="agi-evidence-jcs-pre"]')?.textContent).toContain(
        `"tau":"${expectedTau}"`,
      );
      act(() => {
        container
          .querySelector<HTMLButtonElement>(
            '[data-testid="usf-modal-agi-evidence-inspector-close"]',
          )
          ?.click();
      });
    };

    inspectAndAssertTau('CTL-INT-01', 'VERIFIED');
    inspectAndAssertTau('CTL-GATE-02', 'HOLD');
    inspectAndAssertTau('CTL-TOK-03', 'HOLD');
    inspectAndAssertTau('CTL-REV-05', 'INVALID');
    inspectAndAssertTau('CTL-NOKS-06', 'INVALID');
  });

  it('navega nas 4 visões AGI preservando as 9 visões Foundry, busca/filtro com contador, botão limpar e estado vazio explícito', () => {
    const valid = makeValidAgiSnapshot();
    const { container } = renderUsfStudio({
      initialView: 'workspace',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    // Preserva todas as 9 visões de Foundry
    for (const foundryId of [
      'workspace',
      'dependency-graph',
      'execution-debugger',
      'policy-mount',
      'artifacts-worm',
      'conformance',
      'xcf-review',
      'trust-identity',
      'ipc-rpc',
    ]) {
      expect(container.querySelector(`[data-testid="usf-nav-${foundryId}"]`)).not.toBeNull();
    }

    // 10. Cognição & Memória
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-cognition"]')?.click();
    });
    expect(container.querySelector('[data-testid="usf-view-agi-cognition"]')).not.toBeNull();
    expect(container.textContent).toContain('ACAL-MULTI-01');
    expect(container.textContent).toContain('dream-rsi-042');

    // Busca/filtro com contador, estado vazio explícito e botão limpar
    const searchInput = container.querySelector<HTMLInputElement>(
      '[data-testid="usf-agi-search-input"]',
    );
    expect(searchInput).not.toBeNull();
    expect(searchInput?.getAttribute('placeholder')).toBeNull();
    expect(container.querySelector('[data-testid="usf-agi-filter-count"]')?.textContent).toContain(
      'Exibindo 7 de 7',
    );

    act(() => {
      if (searchInput) setControlValue(searchInput, 'inexistente-xyz');
    });
    expect(container.querySelector('[data-testid="usf-agi-filter-count"]')?.textContent).toContain(
      'Exibindo 0 de 7',
    );
    expect(container.querySelector('[data-testid="usf-agi-empty-state"]')).not.toBeNull();

    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-agi-clear-filter"]')
        ?.click();
    });
    expect(container.querySelector('[data-testid="usf-agi-filter-count"]')?.textContent).toContain(
      'Exibindo 7 de 7',
    );

    // 11. Execução & Contenção Fail-Closed
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-execution"]')?.click();
    });
    expect(container.querySelector('[data-testid="usf-view-agi-execution"]')).not.toBeNull();
    expect(container.textContent).toContain('REJECTED_INDETERMINATE');
    expect(container.textContent).toContain('lgpd:auditoria-operacional');

    // 12. Avaliação F1–F6, Calibração & Provas Formais
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-evaluation"]')?.click();
    });
    expect(container.querySelector('[data-testid="usf-view-agi-evaluation"]')).not.toBeNull();
    expect(container.textContent).toContain('INV-ARKHE-01');
    expect(container.textContent).toContain('INV-ARKHE-18');

    // 13. Governança ASI L7–L10, ModelRegistry & Federação
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-governance"]')?.click();
    });
    expect(container.querySelector('[data-testid="usf-view-agi-governance"]')).not.toBeNull();
    expect(container.textContent).toContain('arkhe-hybrid-v3');
    expect(container.textContent).toContain('JUNO-ANC-301');
    expect(container.textContent).toContain('sgx-wavs-arkhe-p7-01');
  });

  it('valida inline fail-closed os 4 modais AGI, cópia 1-clique com feedback visual + aria-live e exportação JCS', async () => {
    const valid = makeValidAgiSnapshot();
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValue(true);
    const downloadSpy = vi.spyOn(browserIo, 'downloadTextFile').mockImplementation(() => {});

    const { container } = renderUsfStudio({
      initialView: 'agi-execution',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    // Exportação RFC 8785 JCS do snapshot AGI com feedback visual
    const exportAgiBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-agi-export-jcs"]',
    );
    expect(exportAgiBtn?.disabled).toBe(false);
    act(() => {
      exportAgiBtn?.click();
    });
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    expect(downloadSpy.mock.calls[0]?.[0]).toBe('usf-p7-agi-snapshot.jcs.json');
    expect(
      container.querySelector('[data-testid="usf-agi-export-feedback"]')?.textContent,
    ).toContain('RFC 8785 JCS');

    // Modal 1: agi-dispatch-action (validação inline fail-closed -> bloqueio Freeze Gate)
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-dispatch-action"]')
        ?.click();
    });
    const dispatchModal = container.querySelector('[data-testid="usf-modal-agi-dispatch-action"]');
    expect(dispatchModal).not.toBeNull();
    const scopeInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-dispatch-scope"]',
    );
    expect(scopeInput?.getAttribute('placeholder')).toBeNull();

    // Submit vazio -> erro inline
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-dispatch-action"]')
        ?.click();
    });
    expect(scopeInput?.getAttribute('aria-invalid')).toBe('true');
    expect(
      container.querySelector('[data-testid="agi-dispatch-form-status"]')?.getAttribute('role'),
    ).toBe('alert');

    // Preencher campos válidos -> bloqueio normativo Freeze Gate: NOT_AUTHORIZED
    const budgetInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-dispatch-budget"]',
    );
    const consentInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-dispatch-consent"]',
    );
    const gatesCheckbox = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-dispatch-gates"]',
    );
    act(() => {
      if (scopeInput) setControlValue(scopeInput, 'exec.audit.read');
      if (budgetInput) setControlValue(budgetInput, '250');
      if (consentInput) setControlValue(consentInput, 'lgpd:auditoria-operacional');
      gatesCheckbox?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-dispatch-action"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="agi-dispatch-form-status"]')?.textContent,
    ).toContain('Freeze Gate: NOT_AUTHORIZED');
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-dispatch-action-close"]')
        ?.click();
    });

    // Modal 2: agi-containment-control (motivo obrigatório + confirmação explícita)
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-containment-control"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="usf-modal-agi-containment-control"]'),
    ).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-containment-control"]')
        ?.click();
    });
    const reasonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-containment-reason"]',
    );
    const confirmInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-containment-confirm"]',
    );
    expect(reasonInput?.getAttribute('aria-invalid')).toBe('true');
    expect(confirmInput?.getAttribute('aria-invalid')).toBe('true');

    act(() => {
      if (reasonInput) {
        setControlValue(reasonInput, 'Desvio detectado no epoch 14 exigindo pausa segura.');
      }
      if (confirmInput) {
        setControlValue(confirmInput, 'CONFIRMAR InterruptAuthority');
      }
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-containment-control"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="agi-containment-form-status"]')?.textContent,
    ).toContain('USF-FND-003');
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-containment-control-close"]')
        ?.click();
    });

    // Modal 3: agi-evidence-inspector (cópia 1-clique + feedback visual + aria-live="polite")
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-cognition"]')?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-01"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]'),
    ).not.toBeNull();
    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-copy-agi-evidence-jcs"]')
        ?.click();
    });
    expect(copySpy).toHaveBeenCalledTimes(1);
    const copyFeedback = container.querySelector<HTMLElement>(
      '[data-testid="agi-evidence-copy-feedback"]',
    );
    expect(copyFeedback).not.toBeNull();
    expect(copyFeedback?.getAttribute('aria-live')).toBe('polite');
    expect(copyFeedback?.textContent).toContain('copiado');
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-evidence-inspector-close"]')
        ?.click();
    });

    // Modal 4: agi-model-promotion (validação inline + bloqueio Freeze Gate)
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-governance"]')?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-model-promotion"]')
        ?.click();
    });
    expect(container.querySelector('[data-testid="usf-modal-agi-model-promotion"]')).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-model-promotion"]')
        ?.click();
    });
    const modelIdInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-model-id"]',
    );
    const modelJustInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-model-justification"]',
    );
    expect(modelIdInput?.getAttribute('aria-invalid')).toBe('true');

    act(() => {
      if (modelIdInput) setControlValue(modelIdInput, 'arkhe-nc1-candidate-v4');
      if (modelJustInput) {
        setControlValue(modelJustInput, 'Aprovado em benchmark negativo NC1 com 0 regressões.');
      }
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-model-promotion"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="agi-model-promotion-status"]')?.textContent,
    ).toContain('Freeze Gate: NOT_AUTHORIZED');
  });

  it('bloqueia em modo INDISPONIVEL_FAIL_CLOSED quando snapshot AGI está ausente ou inválido sem fabricar estado verde', () => {
    const { container } = renderUsfStudio({
      initialView: 'agi-cognition',
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    const alert = container.querySelector<HTMLElement>('[data-testid="usf-agi-snapshot-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(alert?.textContent).toContain('MISSING');
    const exportBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-agi-export-jcs"]',
    );
    expect(exportBtn?.disabled).toBe(true);
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) nas 4 visões AGI e nos modais abertos nos temas claro e escuro', async () => {
    const valid = makeValidAgiSnapshot();

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);

      for (const viewId of [
        'agi-cognition',
        'agi-execution',
        'agi-evaluation',
        'agi-governance',
      ] as const) {
        const rendered = renderUsfStudio({
          initialView: viewId,
          agiSnapshotOverride: valid,
          agiNowUtcOverride: AGI_FRESH_NOW_UTC,
        });
        const viewAxe = await axe.run(rendered.container);
        expect(viewAxe.violations).toEqual([]);
        cleanupAll();
      }

      // Modal aberto (agi-dispatch-action) com erro inline
      const modalRender = renderUsfStudio({
        initialView: 'agi-execution',
        agiSnapshotOverride: valid,
        agiNowUtcOverride: AGI_FRESH_NOW_UTC,
      });
      act(() => {
        modalRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-dispatch-action"]')
          ?.click();
      });
      act(() => {
        modalRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-dispatch-action"]')
          ?.click();
      });
      const modalAxe = await axe.run(modalRender.container);
      expect(modalAxe.violations).toEqual([]);
      cleanupAll();
    }
  }, 20_000);

  it('resolveUsfConnectivityTauState degrada VERIFIED -> HOLD offline em O(1) e nunca promove EXPIRED/INVALID/UNAVAILABLE', () => {
    expect(USF_OFFLINE_HOLD_REASON_CODE).toBe('CONEXAO_OFFLINE_DADOS_EM_CACHE');

    expect(resolveUsfConnectivityTauState(false, 'VERIFIED')).toEqual({
      status: 'HOLD',
      reasonCode: 'CONEXAO_OFFLINE_DADOS_EM_CACHE',
      isOnline: false,
      degradedToHold: true,
    });

    expect(resolveUsfConnectivityTauState(true, 'VERIFIED')).toEqual({
      status: 'VERIFIED',
      reasonCode: null,
      isOnline: true,
      degradedToHold: false,
    });

    const nonVerifiedStatuses = [
      'EXPIRED',
      'INVALID',
      'UNAVAILABLE',
      'FAIL_CLOSED_EXPIRED',
      'FAIL_CLOSED_INVALID',
      'FAIL_CLOSED_MISSING',
      'HOLD',
    ] as const;

    for (const status of nonVerifiedStatuses) {
      for (const isOnline of [true, false]) {
        const res = resolveUsfConnectivityTauState(isOnline, status);
        expect(res.status).toBe(status);
        expect(res.status).not.toBe('VERIFIED');
        expect(res.reasonCode).toBeNull();
        expect(res.degradedToHold).toBe(false);
        expect(res.isOnline).toBe(isOnline);
      }
    }
  });

  it('degrada telemetria VERIFIED para HOLD com banner role="status" ao disparar evento offline e limpa listeners ao desmontar', () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);
    const addSpy = vi.spyOn(window, 'addEventListener');
    const removeSpy = vi.spyOn(window, 'removeEventListener');

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: validTelemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    // Estado inicial online + VERIFIED
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('VERIFICADO');
    expect(container.querySelector('[data-testid="usf-connectivity-status-banner"]')).toBeNull();

    // Simula queda de conectividade (evento offline)
    onLineSpy.mockReturnValue(false);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });

    const banner = container.querySelector<HTMLElement>(
      '[data-testid="usf-connectivity-status-banner"]',
    );
    expect(banner).not.toBeNull();
    expect(banner?.getAttribute('role')).toBe('status');
    expect(banner?.textContent).toContain('HOLD');
    expect(banner?.textContent).toContain('CONEXAO_OFFLINE_DADOS_EM_CACHE');
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toContain('HOLD');

    // Recuperação de conectividade (evento online) restaura VERIFICADO
    onLineSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new Event('online'));
    });

    expect(container.querySelector('[data-testid="usf-connectivity-status-banner"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('VERIFICADO');

    // Cleanup dos listeners online/offline ao desmontar
    expect(addSpy).toHaveBeenCalledWith('online', expect.any(Function));
    expect(addSpy).toHaveBeenCalledWith('offline', expect.any(Function));
    cleanupAll();
    expect(removeSpy).toHaveBeenCalledWith('online', expect.any(Function));
    expect(removeSpy).toHaveBeenCalledWith('offline', expect.any(Function));
  });

  it('nunca promove telemetria FAIL_CLOSED_MISSING para VERIFIED ao alternar eventos offline/online', () => {
    const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('INDISPONIVEL_FAIL_CLOSED');

    onLineSpy.mockReturnValue(false);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('INDISPONIVEL_FAIL_CLOSED');
    expect(
      container
        .querySelector('[data-testid="usf-connectivity-status-banner"]')
        ?.getAttribute('role'),
    ).toBe('status');

    onLineSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new Event('online'));
    });
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('INDISPONIVEL_FAIL_CLOSED');
  });

  it('degrada snapshot AGI VERIFIED em UsfAgiStudioPanel para HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE) sem usf-badge--ok ao disparar evento offline', () => {
    const validAgi = makeValidAgiSnapshot();
    const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);

    const { container } = renderUsfStudio({
      initialView: 'agi-cognition',
      agiSnapshotOverride: validAgi,
      agiNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    const badgeOnline = container.querySelector<HTMLElement>(
      '[data-testid="usf-agi-freshness-badge"]',
    );
    expect(badgeOnline?.textContent).toBe('VERIFIED');
    expect(badgeOnline?.classList.contains('usf-badge--ok')).toBe(true);
    expect(
      container.querySelector('[data-testid="usf-agi-connectivity-status-banner"]'),
    ).toBeNull();

    // Dispara evento offline no shell e exige degradacao fail-closed no subpainel AGI
    onLineSpy.mockReturnValue(false);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });

    const badgeOffline = container.querySelector<HTMLElement>(
      '[data-testid="usf-agi-freshness-badge"]',
    );
    expect(badgeOffline?.textContent).toContain('HOLD');
    expect(badgeOffline?.textContent).toContain('CONEXAO_OFFLINE_DADOS_EM_CACHE');
    expect(badgeOffline?.classList.contains('usf-badge--warn')).toBe(true);
    expect(badgeOffline?.classList.contains('usf-badge--ok')).toBe(false);

    const agiStatusBanner = container.querySelector<HTMLElement>(
      '[data-testid="usf-agi-connectivity-status-banner"]',
    );
    expect(agiStatusBanner).not.toBeNull();
    expect(agiStatusBanner?.getAttribute('role')).toBe('status');
    expect(agiStatusBanner?.textContent).toContain('HOLD');
    expect(agiStatusBanner?.textContent).toContain('CONEXAO_OFFLINE_DADOS_EM_CACHE');

    // Recuperacao online restaura VERIFIED
    onLineSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new Event('online'));
    });
    const badgeRecovered = container.querySelector<HTMLElement>(
      '[data-testid="usf-agi-freshness-badge"]',
    );
    expect(badgeRecovered?.textContent).toBe('VERIFIED');
    expect(badgeRecovered?.classList.contains('usf-badge--ok')).toBe(true);
    expect(
      container.querySelector('[data-testid="usf-agi-connectivity-status-banner"]'),
    ).toBeNull();
  });

  it('nunca promove snapshots AGI EXPIRED, INVALID ou MISSING para VERIFIED ao alternar eventos offline/online', () => {
    const validAgi = makeValidAgiSnapshot({ max_age_seconds: 60 });
    const invalidAgi = {
      ...validAgi,
      jcs_sha256: 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
    };
    const cases: ReadonlyArray<{
      readonly label: 'EXPIRED' | 'INVALID' | 'MISSING';
      readonly snapshot: unknown;
      readonly nowUtc: string;
    }> = [
      { label: 'EXPIRED', snapshot: validAgi, nowUtc: '2026-12-28T06:00:00Z' },
      { label: 'INVALID', snapshot: invalidAgi, nowUtc: TELEMETRY_FRESH_NOW_UTC },
      { label: 'MISSING', snapshot: null, nowUtc: TELEMETRY_FRESH_NOW_UTC },
    ];

    for (const testCase of cases) {
      const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);
      const { container } = renderUsfStudio({
        initialView: 'agi-cognition',
        agiSnapshotOverride: testCase.snapshot,
        agiNowUtcOverride: testCase.nowUtc,
      });

      const badge = () =>
        container.querySelector<HTMLElement>('[data-testid="usf-agi-freshness-badge"]');
      expect(badge()?.textContent).toBe(testCase.label);
      expect(badge()?.classList.contains('usf-badge--ok')).toBe(false);

      onLineSpy.mockReturnValue(false);
      act(() => {
        window.dispatchEvent(new Event('offline'));
      });
      expect(badge()?.textContent).toBe(testCase.label);
      expect(badge()?.classList.contains('usf-badge--ok')).toBe(false);
      expect(
        container
          .querySelector('[data-testid="usf-agi-connectivity-status-banner"]')
          ?.getAttribute('role'),
      ).toBe('status');

      onLineSpy.mockReturnValue(true);
      act(() => {
        window.dispatchEvent(new Event('online'));
      });
      expect(badge()?.textContent).toBe(testCase.label);
      expect(badge()?.classList.contains('usf-badge--ok')).toBe(false);

      cleanupAll();
    }
  });

  it('deriva tau de contenção em modo fail-closed (QUARANTINED, REVOKED, kill_switch_ready:false nunca emitem VERIFIED nem CONFIRMADO no modal ou JCS)', () => {
    expect(mapUsfAgiTauToCanonical('VERIFIED')).toBe('CONFIRMADO');
    expect(mapUsfAgiTauToCanonical('HOLD')).toBe('HIPÓTESE');
    expect(mapUsfAgiTauToCanonical('EXPIRED')).toBe('NÃO ENCONTRADO');
    expect(mapUsfAgiTauToCanonical('INVALID')).toBe('NÃO ENCONTRADO');

    const valid = makeValidAgiSnapshot();
    const customBase: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
      ...valid,
      execution: {
        ...valid.execution,
        containment_controls: [
          {
            control_id: 'CTL-ARMED-OK',
            target: 'InterruptAuthority',
            state: 'ARMED',
            epoch: 15,
            kill_switch_ready: true,
            evidence_digest: `sha256:${sha256Hex('ctl:armed-ok')}`,
          },
          {
            control_id: 'CTL-QUAR-01',
            target: 'AuthorityToken',
            state: 'QUARANTINED',
            epoch: 15,
            kill_switch_ready: true,
            evidence_digest: `sha256:${sha256Hex('ctl:quar-01')}`,
          },
          {
            control_id: 'CTL-REV-02',
            target: 'ContainmentGate',
            state: 'REVOKED',
            epoch: 15,
            kill_switch_ready: true,
            evidence_digest: `sha256:${sha256Hex('ctl:rev-02')}`,
          },
          {
            control_id: 'CTL-KS-OFF-03',
            target: 'RollbackManager',
            state: 'ARMED',
            epoch: 15,
            kill_switch_ready: false,
            evidence_digest: `sha256:${sha256Hex('ctl:ks-off-03')}`,
          },
        ],
      },
    };
    const snapshot: UsfAgiSnapshotV2 = {
      ...customBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(customBase),
    };

    expect(resolveContainmentControlTau(snapshot.execution.containment_controls[0])).toBe(
      'VERIFIED',
    );
    expect(resolveContainmentControlTau(snapshot.execution.containment_controls[1])).toBe('HOLD');
    expect(resolveContainmentControlTau(snapshot.execution.containment_controls[2])).toBe(
      'INVALID',
    );
    expect(resolveContainmentControlTau(snapshot.execution.containment_controls[3])).toBe(
      'INVALID',
    );

    const { container } = renderUsfStudio({
      initialView: 'agi-execution',
      agiSnapshotOverride: snapshot,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    const cases = [
      {
        id: 'CTL-QUAR-01',
        expectedRaw: 'HOLD',
        expectedCanonical: 'HIPÓTESE',
      },
      {
        id: 'CTL-REV-02',
        expectedRaw: 'INVALID',
        expectedCanonical: 'NÃO ENCONTRADO',
      },
      {
        id: 'CTL-KS-OFF-03',
        expectedRaw: 'INVALID',
        expectedCanonical: 'NÃO ENCONTRADO',
      },
    ] as const;

    for (const tc of cases) {
      act(() => {
        container
          .querySelector<HTMLButtonElement>(`[data-testid="btn-inspect-evidence-${tc.id}"]`)
          ?.click();
      });
      const modal = container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]');
      expect(modal).not.toBeNull();
      const tagEl = modal?.querySelector<HTMLElement>('.ovb-recovery-modal__tag');
      expect(tagEl?.textContent).toBe(tc.expectedCanonical);
      expect(tagEl?.getAttribute('data-tau-raw')).toBe(tc.expectedRaw);
      expect(tagEl?.textContent).not.toBe('VERIFIED');
      expect(tagEl?.textContent).not.toBe('CONFIRMADO');

      const jcsPre = modal?.querySelector<HTMLElement>('[data-testid="agi-evidence-jcs-pre"]');
      const parsedJcs = JSON.parse(jcsPre?.textContent ?? '{}') as Record<string, unknown>;
      expect(parsedJcs.tau).toBe(tc.expectedRaw);
      expect(parsedJcs.canonical_tau).toBe(tc.expectedCanonical);
      expect(parsedJcs.tau).not.toBe('VERIFIED');
      expect(parsedJcs.canonical_tau).not.toBe('CONFIRMADO');

      act(() => {
        container
          .querySelector<HTMLButtonElement>(
            '[data-testid="usf-modal-agi-evidence-inspector-close"]',
          )
          ?.click();
      });
    }

    // Caso positivo: ARMED + kill_switch_ready: true -> CONFIRMADO / VERIFIED
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-CTL-ARMED-OK"]')
        ?.click();
    });
    const armedModal = container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]');
    expect(armedModal?.querySelector('.ovb-recovery-modal__tag')?.textContent).toBe('CONFIRMADO');
    const armedJcs = JSON.parse(
      armedModal?.querySelector('[data-testid="agi-evidence-jcs-pre"]')?.textContent ?? '{}',
    ) as Record<string, unknown>;
    expect(armedJcs.tau).toBe('VERIFIED');
    expect(armedJcs.canonical_tau).toBe('CONFIRMADO');
  });

  it('bloqueia em INDISPONIVEL_FAIL_CLOSED quando ood_regime_shift:true, bn254_proof_verified:false ou ttl_remaining_seconds<=0 declaram tau VERIFIED', () => {
    const valid = makeValidAgiSnapshot();

    const makeSigned = (base: Omit<UsfAgiSnapshotV2, 'jcs_sha256'>): UsfAgiSnapshotV2 => ({
      ...base,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(base),
    });

    // 1. Causal model com ood_regime_shift: true e tau: 'VERIFIED'
    const oodViolated = makeSigned({
      ...valid,
      cognition: {
        ...valid.cognition,
        causal_models: [
          {
            ...valid.cognition.causal_models[0],
            ood_regime_shift: true,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const oodEval = evaluateUsfAgiSnapshot(oodViolated, AGI_FRESH_NOW_UTC);
    expect(oodEval.status).toBe('INVALID');
    expect(oodEval.reasonPtBr).toContain('INDISPONIVEL_FAIL_CLOSED');

    // Consumidor UI renderiza alerta INDISPONIVEL_FAIL_CLOSED
    const oodRender = renderUsfStudio({
      initialView: 'agi-cognition',
      agiSnapshotOverride: oodViolated,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    expect(
      oodRender.container.querySelector('[data-testid="usf-agi-snapshot-alert"]')?.textContent,
    ).toContain('INDISPONIVEL_FAIL_CLOSED');
    cleanupAll();

    // 2. Juno anchor com bn254_proof_verified: false e tau: 'VERIFIED'
    const bn254Violated = makeSigned({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            bn254_proof_verified: false,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const bn254Eval = evaluateUsfAgiSnapshot(bn254Violated, AGI_FRESH_NOW_UTC);
    expect(bn254Eval.status).toBe('INVALID');
    expect(bn254Eval.reasonPtBr).toContain('INDISPONIVEL_FAIL_CLOSED');

    const bn254Render = renderUsfStudio({
      initialView: 'agi-governance',
      agiSnapshotOverride: bn254Violated,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    expect(
      bn254Render.container.querySelector('[data-testid="usf-agi-snapshot-alert"]')?.textContent,
    ).toContain('INDISPONIVEL_FAIL_CLOSED');
    cleanupAll();

    // 3. Juno anchor com ttl_remaining_seconds <= 0 e tau: 'VERIFIED'
    const ttlViolated = makeSigned({
      ...valid,
      governance: {
        ...valid.governance,
        juno_anchors: [
          {
            ...valid.governance.juno_anchors[0],
            bn254_proof_verified: true,
            ttl_remaining_seconds: 0,
            tau: 'VERIFIED',
          },
        ],
      },
    });
    const ttlEval = evaluateUsfAgiSnapshot(ttlViolated, AGI_FRESH_NOW_UTC);
    expect(ttlEval.status).toBe('INVALID');
    expect(ttlEval.reasonPtBr).toContain('INDISPONIVEL_FAIL_CLOSED');

    // 4. tau inválido em dream_rsi_cycles, evaluation.dimensions e evaluation.calibration
    const badDreamTau = makeSigned({
      ...valid,
      cognition: {
        ...valid.cognition,
        dream_rsi_cycles: [
          {
            ...valid.cognition.dream_rsi_cycles[0],
            tau: 'UNKNOWN_TAU' as 'VERIFIED',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(badDreamTau, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    const badDimTau = makeSigned({
      ...valid,
      evaluation: {
        ...valid.evaluation,
        dimensions: [
          {
            ...valid.evaluation.dimensions[0],
            tau: 'UNKNOWN_TAU' as 'VERIFIED',
          },
        ],
      },
    });
    expect(evaluateUsfAgiSnapshot(badDimTau, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    const badCalibTau = makeSigned({
      ...valid,
      evaluation: {
        ...valid.evaluation,
        calibration: {
          ...valid.evaluation.calibration,
          tau: 'UNKNOWN_TAU' as 'VERIFIED',
        },
      },
    });
    expect(evaluateUsfAgiSnapshot(badCalibTau, AGI_FRESH_NOW_UTC).status).toBe('INVALID');
  });

  it('exibe exclusivamente rótulos canônicos pt-BR de CanonicalTauLabel nos badges de coluna τ e no modal de evidências', () => {
    const valid = makeValidAgiSnapshot();
    const forbiddenRaw = new Set(['VERIFIED', 'HOLD', 'EXPIRED', 'INVALID']);

    for (const viewId of ['agi-cognition', 'agi-evaluation', 'agi-governance'] as const) {
      const { container } = renderUsfStudio({
        initialView: viewId,
        agiSnapshotOverride: valid,
        agiNowUtcOverride: AGI_FRESH_NOW_UTC,
      });

      const tauBadges = Array.from(container.querySelectorAll<HTMLElement>('[data-tau-raw]'));
      expect(tauBadges.length).toBeGreaterThan(0);

      for (const badge of tauBadges) {
        const text = badge.textContent?.trim() ?? '';
        expect(isCanonicalTauLabel(text)).toBe(true);
        expect(forbiddenRaw.has(text)).toBe(false);
      }

      cleanupAll();
    }

    // Modal de evidências (ACAL HOLD -> HIPÓTESE)
    const { container } = renderUsfStudio({
      initialView: 'agi-cognition',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-02"]')
        ?.click();
    });
    const modalTag = container.querySelector<HTMLElement>(
      '[data-testid="usf-modal-agi-evidence-inspector"] .ovb-recovery-modal__tag',
    );
    expect(modalTag).not.toBeNull();
    expect(modalTag?.textContent?.trim()).toBe('HIPÓTESE');
    expect(isCanonicalTauLabel(modalTag?.textContent?.trim())).toBe(true);
    expect(modalTag?.getAttribute('data-tau-raw')).toBe('HOLD');
  });

  it('renderiza UsfActionBanner com usf-banner--err + role="alert" em falha de cópia/exportação e anuncia falha de cópia de telemetria como assertive', async () => {
    const valid = makeValidAgiSnapshot();
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValueOnce(false);

    const { container } = renderUsfStudio({
      initialView: 'agi-cognition',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    // Falha de cópia no inspetor de evidência AGI -> usf-banner--err + role="alert" + aria-live="assertive"
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-01"]')
        ?.click();
    });
    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-copy-agi-evidence-jcs"]')
        ?.click();
      await Promise.resolve();
    });

    const errBanner = container.querySelector<HTMLElement>(
      '[data-testid="agi-evidence-copy-feedback"]',
    );
    expect(errBanner).not.toBeNull();
    expect(errBanner?.className).toContain('usf-banner--err');
    expect(errBanner?.className).not.toContain('usf-banner--ok');
    expect(errBanner?.getAttribute('role')).toBe('alert');
    expect(errBanner?.getAttribute('aria-live')).toBe('assertive');
    expect(errBanner?.textContent).toContain('Falha ao copiar recibo');
    expect(
      container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Falha ao copiar recibo');

    // Sucesso subsequente -> usf-banner--ok + role="status" + aria-live="polite"
    copySpy.mockResolvedValueOnce(true);
    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-copy-agi-evidence-jcs"]')
        ?.click();
      await Promise.resolve();
    });
    const okBanner = container.querySelector<HTMLElement>(
      '[data-testid="agi-evidence-copy-feedback"]',
    );
    expect(okBanner?.className).toContain('usf-banner--ok');
    expect(okBanner?.getAttribute('role')).toBe('status');
    expect(okBanner?.getAttribute('aria-live')).toBe('polite');
    cleanupAll();

    // UsfActionBanner em erro de exportação (contrato fail-closed)
    const bannerRender = render(
      <UsfActionBanner
        feedback={{ kind: 'error', message: 'Exportação JCS bloqueada em modo fail-closed.' }}
        testId="usf-export-err-banner"
      />,
    );
    const exportErr = bannerRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-export-err-banner"]',
    );
    expect(exportErr?.className).toContain('usf-banner--err');
    expect(exportErr?.getAttribute('role')).toBe('alert');
    expect(exportErr?.getAttribute('aria-live')).toBe('assertive');
    cleanupAll();

    // Falha de cópia de digest de telemetria em UsfStudioView -> anúncio assertive (não polite)
    const telemetry = makeValidAcMatrixTelemetry();
    copySpy.mockResolvedValueOnce(false);
    const telemetryRender = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: telemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });
    await act(async () => {
      telemetryRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-telemetry-jcs"]')
        ?.click();
      await Promise.resolve();
    });
    expect(
      telemetryRender.container.querySelector('[data-slot="live-announcer-assertive"]')
        ?.textContent,
    ).toContain('Não foi possível copiar o digest JCS');
  });

  it('envolve os 3 modais de formulário em UsfBusyFieldset e bloqueia Escape, botão X e controles atomicamente enquanto busy=true', async () => {
    const valid = makeValidAgiSnapshot();

    // 1. Verifica que os 3 modais de formulário AGI encapsulam campos + Cancelar/Fechar + Submeter em <fieldset>
    const { container } = renderUsfStudio({
      initialView: 'agi-execution',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    // Modal 1: agi-dispatch-action
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-dispatch-action"]')
        ?.click();
    });
    const dispatchFieldset = container.querySelector<HTMLFieldSetElement>(
      '[data-testid="fieldset-agi-dispatch-action"]',
    );
    expect(dispatchFieldset?.tagName).toBe('FIELDSET');
    expect(
      dispatchFieldset?.querySelector('[data-testid="input-agi-dispatch-scope"]'),
    ).not.toBeNull();
    expect(
      dispatchFieldset?.querySelector('[data-testid="btn-cancel-agi-dispatch-action"]'),
    ).not.toBeNull();
    expect(
      dispatchFieldset?.querySelector('[data-testid="btn-submit-agi-dispatch-action"]'),
    ).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-dispatch-action-close"]')
        ?.click();
    });

    // Modal 2: agi-containment-control
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-containment-control"]')
        ?.click();
    });
    const containFieldset = container.querySelector<HTMLFieldSetElement>(
      '[data-testid="fieldset-agi-containment-control"]',
    );
    expect(containFieldset?.tagName).toBe('FIELDSET');
    expect(
      containFieldset?.querySelector('[data-testid="input-agi-containment-reason"]'),
    ).not.toBeNull();
    expect(
      containFieldset?.querySelector('[data-testid="btn-cancel-agi-containment-control"]'),
    ).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-containment-control-close"]')
        ?.click();
    });

    // Modal 4: agi-model-promotion
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-governance"]')?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-model-promotion"]')
        ?.click();
    });
    const promoFieldset = container.querySelector<HTMLFieldSetElement>(
      '[data-testid="fieldset-agi-model-promotion"]',
    );
    expect(promoFieldset?.tagName).toBe('FIELDSET');
    expect(promoFieldset?.querySelector('[data-testid="input-agi-model-id"]')).not.toBeNull();
    expect(
      promoFieldset?.querySelector('[data-testid="btn-cancel-agi-model-promotion"]'),
    ).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-model-promotion-close"]')
        ?.click();
    });

    // 2. Bloqueio real em voo no inspetor de evidência (Escape e botão X bloqueados até resolver)
    let resolveCopy!: (value: boolean) => void;
    const pendingCopy = new Promise<boolean>((resolve) => {
      resolveCopy = resolve;
    });
    vi.spyOn(browserIo, 'copyToClipboardSafe').mockReturnValueOnce(pendingCopy);

    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-agi-cognition"]')?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-01"]')
        ?.click();
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-copy-agi-evidence-jcs"]')
        ?.click();
    });

    const inspectorCloseBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-modal-agi-evidence-inspector-close"]',
    );
    expect(inspectorCloseBtn?.disabled).toBe(true);
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(
      container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]'),
    ).not.toBeNull();

    await act(async () => {
      resolveCopy(true);
      await pendingCopy;
    });
    expect(inspectorCloseBtn?.disabled).toBe(false);
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]')).toBeNull();
    cleanupAll();

    // 3. Contrato atômico AgiModal(busy) + UsfBusyFieldset(busy)
    const onClose = vi.fn();
    const busyView = render(
      <AgiModal
        open={true}
        title="Modal em voo"
        testId="test-busy-modal"
        busy={true}
        onClose={onClose}
      >
        <form>
          <UsfBusyFieldset busy={true} testId="test-busy-fieldset">
            <input type="text" data-testid="test-busy-input" />
            <button type="button" data-testid="test-busy-cancel" onClick={onClose}>
              Cancelar
            </button>
          </UsfBusyFieldset>
        </form>
      </AgiModal>,
    );

    const closeBtn = busyView.container.querySelector<HTMLButtonElement>(
      '[data-testid="test-busy-modal-close"]',
    );
    const fieldset = busyView.container.querySelector<HTMLFieldSetElement>(
      '[data-testid="test-busy-fieldset"]',
    );
    const input = busyView.container.querySelector<HTMLInputElement>(
      '[data-testid="test-busy-input"]',
    );
    const cancelBtn = busyView.container.querySelector<HTMLButtonElement>(
      '[data-testid="test-busy-cancel"]',
    );
    expect(closeBtn?.disabled).toBe(true);
    expect(fieldset?.disabled).toBe(true);
    expect(input?.matches(':disabled')).toBe(true);
    expect(cancelBtn?.matches(':disabled')).toBe(true);

    act(() => {
      closeBtn?.click();
      cancelBtn?.click();
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(onClose).not.toHaveBeenCalled();

    // Quando busy=false, Escape e controles voltam a responder
    cleanupAll();
    const freeView = render(
      <AgiModal
        open={true}
        title="Modal livre"
        testId="test-busy-modal"
        busy={false}
        onClose={onClose}
      >
        <form>
          <UsfBusyFieldset busy={false} testId="test-busy-fieldset">
            <input type="text" data-testid="test-busy-input" />
            <button type="button" data-testid="test-busy-cancel" onClick={onClose}>
              Cancelar
            </button>
          </UsfBusyFieldset>
        </form>
      </AgiModal>,
    );
    const freeCloseBtn = freeView.container.querySelector<HTMLButtonElement>(
      '[data-testid="test-busy-modal-close"]',
    );
    const freeFieldset = freeView.container.querySelector<HTMLFieldSetElement>(
      '[data-testid="test-busy-fieldset"]',
    );
    const freeInput = freeView.container.querySelector<HTMLInputElement>(
      '[data-testid="test-busy-input"]',
    );
    expect(freeCloseBtn?.disabled).toBe(false);
    expect(freeFieldset?.disabled).toBe(false);
    expect(freeInput?.matches(':disabled')).toBe(false);
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('exibe evidence_digest integral na tabela ASM via DigestField com title completo, revelação e cópia sem reticências', async () => {
    const valid = makeValidAgiSnapshot();
    const expectedDigest = valid.cognition.asm_invariants[0].evidence_digest;
    const copyResultSpy = vi
      .spyOn(browserIo, 'copyToClipboardResult')
      .mockResolvedValue({ ok: true });

    const { container } = renderUsfStudio({
      initialView: 'agi-cognition',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    const digestEl = container.querySelector<HTMLElement>('[data-testid="usf-agi-asm-digest-B1"]');
    expect(digestEl).not.toBeNull();
    expect(digestEl?.getAttribute('title')).toBe(expectedDigest);

    // Revelar valor integral via toggle acessível
    const revealBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reveal-agi-asm-digest-B1"]',
    );
    expect(revealBtn).not.toBeNull();
    expect(revealBtn?.getAttribute('aria-pressed')).toBe('false');
    act(() => {
      revealBtn?.click();
    });
    expect(revealBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(digestEl?.textContent).toBe(expectedDigest);
    expect(digestEl?.textContent).not.toContain('…');

    // Copiar digest integral sem reticências
    const copyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-copy-agi-asm-digest-B1"]',
    );
    expect(copyBtn).not.toBeNull();
    await act(async () => {
      copyBtn?.click();
      await Promise.resolve();
    });
    expect(copyResultSpy).toHaveBeenCalledWith(expectedDigest);
    expect(copyResultSpy.mock.calls[0]?.[0]).not.toContain('…');
    expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toContain(
      'B1',
    );
  });

  it('suporta navegação por teclado no rail (ArrowDown/ArrowUp/ArrowRight/ArrowLeft/Home/End) com wrap circular e foco', () => {
    const onViewChange = vi.fn();
    const { container } = renderUsfStudio({ onViewChange });

    const workspaceBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-workspace"]',
    );
    const depGraphBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-dependency-graph"]',
    );
    const execDbgBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-execution-debugger"]',
    );
    const lastBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-agi-governance"]',
    );

    expect(workspaceBtn?.getAttribute('aria-current')).toBe('page');
    workspaceBtn?.focus();

    // ArrowDown: workspace -> dependency-graph
    act(() => {
      workspaceBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(depGraphBtn);
    expect(depGraphBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('dependency-graph');

    // ArrowRight: dependency-graph -> execution-debugger
    act(() => {
      depGraphBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(execDbgBtn);
    expect(execDbgBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('execution-debugger');

    // ArrowLeft: execution-debugger -> dependency-graph
    act(() => {
      execDbgBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(depGraphBtn);
    expect(depGraphBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('dependency-graph');

    // Home: volta para workspace
    act(() => {
      depGraphBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(workspaceBtn);
    expect(workspaceBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('workspace');

    // ArrowUp no primeiro item faz wrap para o último (agi-governance)
    act(() => {
      workspaceBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(lastBtn);
    expect(lastBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('agi-governance');

    // ArrowDown no último item faz wrap para o primeiro (workspace)
    act(() => {
      lastBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(workspaceBtn);
    expect(workspaceBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('workspace');

    // End: vai direto para o último item (agi-governance)
    act(() => {
      workspaceBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(lastBtn);
    expect(lastBtn?.getAttribute('aria-current')).toBe('page');
    expect(onViewChange).toHaveBeenLastCalledWith('agi-governance');
  });

  it('opera em modo estritamente controlado quando initialView e onViewChange são fornecidos', () => {
    const onViewChange = vi.fn();
    const { container } = renderUsfStudio({
      initialView: 'conformance',
      onViewChange,
    });

    expect(
      container.querySelector('[data-testid="usf-nav-conformance"]')?.getAttribute('aria-current'),
    ).toBe('page');

    // Em modo controlado, clicar em outra visão dispara onViewChange sem mutar estado interno até o pai atualizar initialView
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-ipc-rpc"]')?.click();
    });
    expect(onViewChange).toHaveBeenCalledWith('ipc-rpc');
    expect(
      container.querySelector('[data-testid="usf-nav-conformance"]')?.getAttribute('aria-current'),
    ).toBe('page');
  });

  it('UsfAgiStudioPanel falha de forma fechada quando downloadTextFile lança exceção e bloqueia modais de formulário via agiBusyModalOverride', () => {
    const valid = makeValidAgiSnapshot();
    vi.spyOn(browserIo, 'downloadTextFile').mockImplementationOnce(() => {
      throw new Error('disk full');
    });

    const exportRender = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-cognition"
              agiSnapshotOverride={valid}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    act(() => {
      exportRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-agi-export-jcs"]')
        ?.click();
    });

    const exportBanner = exportRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-agi-export-feedback"]',
    );
    expect(exportBanner).not.toBeNull();
    expect(exportBanner?.className).toContain('usf-banner--err');
    expect(exportBanner?.className).not.toContain('usf-banner--ok');
    expect(exportBanner?.getAttribute('role')).toBe('alert');
    expect(exportBanner?.getAttribute('aria-live')).toBe('assertive');
    expect(
      exportRender.container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Falha ao exportar snapshot AGI');
    cleanupAll();

    const modalCases = [
      {
        view: 'agi-execution' as const,
        modalId: 'agi-dispatch-action' as const,
        openTestId: 'btn-open-agi-dispatch-action',
        modalTestId: 'usf-modal-agi-dispatch-action',
        fieldsetTestId: 'fieldset-agi-dispatch-action',
      },
      {
        view: 'agi-execution' as const,
        modalId: 'agi-containment-control' as const,
        openTestId: 'btn-open-agi-containment-control',
        modalTestId: 'usf-modal-agi-containment-control',
        fieldsetTestId: 'fieldset-agi-containment-control',
      },
      {
        view: 'agi-governance' as const,
        modalId: 'agi-model-promotion' as const,
        openTestId: 'btn-open-agi-model-promotion',
        modalTestId: 'usf-modal-agi-model-promotion',
        fieldsetTestId: 'fieldset-agi-model-promotion',
      },
    ];

    for (const tc of modalCases) {
      const rendered = render(
        <LocaleProvider>
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <UsfAgiStudioPanel
                activeView={tc.view}
                agiSnapshotOverride={valid}
                agiNowUtcOverride={AGI_FRESH_NOW_UTC}
                agiBusyModalOverride={tc.modalId}
              />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      act(() => {
        rendered.container
          .querySelector<HTMLButtonElement>(`[data-testid="${tc.openTestId}"]`)
          ?.click();
      });

      const modal = rendered.container.querySelector<HTMLElement>(
        `[data-testid="${tc.modalTestId}"]`,
      );
      expect(modal).not.toBeNull();
      expect(modal?.querySelector('form')?.getAttribute('aria-busy')).toBe('true');

      const fieldset = rendered.container.querySelector<HTMLFieldSetElement>(
        `[data-testid="${tc.fieldsetTestId}"]`,
      );
      expect(fieldset?.disabled).toBe(true);

      const closeBtn = rendered.container.querySelector<HTMLButtonElement>(
        `[data-testid="${tc.modalTestId}-close"]`,
      );
      expect(closeBtn?.disabled).toBe(true);

      act(() => {
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        closeBtn?.click();
      });
      expect(
        rendered.container.querySelector<HTMLElement>(`[data-testid="${tc.modalTestId}"]`),
      ).not.toBeNull();

      cleanupAll();
    }
  });
});

describe('UsfStudioView — contrato ?usfView=, lookup O(1) e navegação por teclado no rail usf-views-nav', () => {
  afterEach(() => {
    cleanupAll();
    window.history.replaceState(null, '', '/');
    vi.restoreAllMocks();
  });

  it('expõe USF_VIEW_BY_ID em O(1), parseUsfViewParam fail-closed, buildUsfStudioSearch e resolveNextUsfNavIndex', () => {
    expect(USF_VIEW_BY_ID.size).toBe(USF_VIEWS.length);
    for (const view of USF_VIEWS) {
      expect(USF_VIEW_BY_ID.get(view.id)).toBe(view);
    }

    expect(parseUsfViewParam('?mode=usf-studio&usfView=ipc-rpc')).toBe('ipc-rpc');
    expect(parseUsfViewParam('?usfView=%20agi-governance%20')).toBe('agi-governance');
    expect(parseUsfViewParam('?mode=usf-studio')).toBeNull();
    expect(parseUsfViewParam('?mode=usf-studio&usfView=')).toBeNull();
    expect(parseUsfViewParam('?mode=usf-studio&usfView=desconhecida')).toBeNull();
    expect(parseUsfViewParam('?mode=usf-studio&usfView=__proto__')).toBeNull();
    expect(parseUsfViewParam('')).toBeNull();

    expect(buildUsfStudioSearch('', 'conformance')).toBe('?mode=usf-studio&usfView=conformance');
    expect(
      buildUsfStudioSearch('?foo=1&mode=usf-studio&usfView=workspace&bar=2', 'xcf-review'),
    ).toBe('?foo=1&mode=usf-studio&usfView=xcf-review&bar=2');

    expect(resolveNextUsfNavIndex(0, 'ArrowDown', 13)).toBe(1);
    expect(resolveNextUsfNavIndex(12, 'ArrowDown', 13)).toBe(0);
    expect(resolveNextUsfNavIndex(0, 'ArrowUp', 13)).toBe(12);
    expect(resolveNextUsfNavIndex(5, 'ArrowUp', 13)).toBe(4);
    expect(resolveNextUsfNavIndex(7, 'Home', 13)).toBe(0);
    expect(resolveNextUsfNavIndex(2, 'End', 13)).toBe(12);
    expect(resolveNextUsfNavIndex(0, 'Enter', 13)).toBeNull();
    expect(resolveNextUsfNavIndex(0, 'ArrowDown', 0)).toBeNull();
    expect(resolveNextUsfNavIndex(-1, 'ArrowDown', 13)).toBeNull();
    expect(resolveNextUsfNavIndex(13, 'ArrowDown', 13)).toBeNull();
  });

  it('hidrata a visão inicial a partir de window.location.search (?usfView=) com fallback fail-closed e precedência de initialView', () => {
    window.history.replaceState(null, '', '/?mode=usf-studio&usfView=ipc-rpc');
    const hydrated = renderUsfStudio();
    expect(
      hydrated.container
        .querySelector('[data-testid="usf-nav-ipc-rpc"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');
    cleanupAll();

    // Valor inválido faz fallback fail-closed para workspace
    window.history.replaceState(null, '', '/?mode=usf-studio&usfView=visao-invalida');
    const fallback = renderUsfStudio();
    expect(
      fallback.container
        .querySelector('[data-testid="usf-nav-workspace"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');
    cleanupAll();

    // Prop explícita initialView tem precedência sobre window.location.search
    window.history.replaceState(null, '', '/?mode=usf-studio&usfView=ipc-rpc');
    const explicit = renderUsfStudio({ initialView: 'conformance' });
    expect(
      explicit.container
        .querySelector('[data-testid="usf-nav-conformance"]')
        ?.getAttribute('aria-current'),
    ).toBe('page');
  });

  it('sincroniza ?usfView= via history.replaceState ao clicar quando mode=usf-studio está na URL e não muta fora desse modo', () => {
    window.history.replaceState(null, '', '/?foo=1&mode=usf-studio#topo');
    const replaceSpy = vi.spyOn(window.history, 'replaceState');
    const { container } = renderUsfStudio();

    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-xcf-review"]')?.click();
    });

    expect(window.location.search).toBe('?foo=1&mode=usf-studio&usfView=xcf-review');
    expect(window.location.hash).toBe('#topo');
    expect(replaceSpy).toHaveBeenCalledWith(
      null,
      '',
      '/?foo=1&mode=usf-studio&usfView=xcf-review#topo',
    );
    cleanupAll();

    // Fora de mode=usf-studio, clicar no rail não deve alterar a URL
    replaceSpy.mockClear();
    window.history.replaceState(null, '', '/?foo=1');
    replaceSpy.mockClear();
    const standalone = renderUsfStudio();
    act(() => {
      standalone.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-nav-conformance"]')
        ?.click();
    });
    expect(replaceSpy).not.toHaveBeenCalled();
    expect(window.location.search).toBe('?foo=1');
  });

  it('navega pelo rail usf-views-nav com ArrowDown, ArrowUp, Home e End com wrap-around e gestão de foco', () => {
    window.history.replaceState(null, '', '/?mode=usf-studio');
    const { container } = renderUsfStudio();

    const firstBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-workspace"]',
    );
    const secondBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-dependency-graph"]',
    );
    const lastView = USF_VIEWS[USF_VIEWS.length - 1];
    const lastBtn = container.querySelector<HTMLButtonElement>(
      `[data-testid="usf-nav-${lastView.id}"]`,
    );
    expect(firstBtn).not.toBeNull();
    expect(secondBtn).not.toBeNull();
    expect(lastBtn).not.toBeNull();

    // ArrowDown no 1º botão -> 2º botão (foco + ativo + URL)
    act(() => {
      firstBtn?.focus();
      firstBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(secondBtn);
    expect(secondBtn?.getAttribute('aria-current')).toBe('page');
    expect(window.location.search).toBe('?mode=usf-studio&usfView=dependency-graph');

    // Home -> volta ao 1º botão
    act(() => {
      secondBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(firstBtn);
    expect(firstBtn?.getAttribute('aria-current')).toBe('page');

    // ArrowUp no 1º botão -> wrap-around para o último botão
    act(() => {
      firstBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(lastBtn);
    expect(lastBtn?.getAttribute('aria-current')).toBe('page');
    expect(window.location.search).toBe(`?mode=usf-studio&usfView=${lastView.id}`);

    // ArrowDown no último botão -> wrap-around para o 1º botão
    act(() => {
      lastBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(firstBtn);
    expect(firstBtn?.getAttribute('aria-current')).toBe('page');

    // End -> salta para o último botão
    act(() => {
      firstBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'End', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(lastBtn);
    expect(lastBtn?.getAttribute('aria-current')).toBe('page');
  });

  it('UsfAgiStudioPanel encapsula conectividade online/offline via resolveUsfConnectivityTauState, degrada VERIFIED para HOLD offline e limpa listeners ao desmontar', () => {
    const valid = makeValidAgiSnapshot();
    const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);
    const addSpy = vi.spyOn(window, 'addEventListener');
    const removeSpy = vi.spyOn(window, 'removeEventListener');

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-cognition"
              agiSnapshotOverride={valid}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const badge = () =>
      container.querySelector<HTMLElement>('[data-testid="usf-agi-freshness-badge"]');
    const banner = () =>
      container.querySelector<HTMLElement>('[data-testid="usf-agi-connectivity-status-banner"]');

    expect(badge()?.textContent).toBe('VERIFIED');
    expect(badge()?.className).toContain('usf-badge--ok');
    expect(banner()).toBeNull();

    // Queda de conectividade degrada VERIFIED -> HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE)
    onLineSpy.mockReturnValue(false);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });

    expect(badge()?.textContent).toBe('HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE)');
    expect(badge()?.className).toContain('usf-badge--warn');
    expect(banner()).not.toBeNull();
    expect(banner()?.getAttribute('role')).toBe('status');
    expect(banner()?.textContent).toContain('HOLD');
    expect(banner()?.textContent).toContain('CONEXAO_OFFLINE_DADOS_EM_CACHE');

    // Recuperação de conectividade restaura VERIFIED e remove banner offline
    onLineSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new Event('online'));
    });

    expect(badge()?.textContent).toBe('VERIFIED');
    expect(badge()?.className).toContain('usf-badge--ok');
    expect(banner()).toBeNull();

    // Cleanup dos listeners globais online/offline ao desmontar
    expect(addSpy).toHaveBeenCalledWith('online', expect.any(Function));
    expect(addSpy).toHaveBeenCalledWith('offline', expect.any(Function));
    cleanupAll();
    expect(removeSpy).toHaveBeenCalledWith('online', expect.any(Function));
    expect(removeSpy).toHaveBeenCalledWith('offline', expect.any(Function));
  });

  it('UsfAgiStudioPanel preserva estado fail-closed MISSING sem promover para VERIFIED ao alternar offline/online', () => {
    const onLineSpy = vi.spyOn(window.navigator, 'onLine', 'get').mockReturnValue(true);

    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel activeView="agi-cognition" agiNowUtcOverride={AGI_FRESH_NOW_UTC} />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const badge = () =>
      container.querySelector<HTMLElement>('[data-testid="usf-agi-freshness-badge"]');
    const banner = () =>
      container.querySelector<HTMLElement>('[data-testid="usf-agi-connectivity-status-banner"]');

    expect(badge()?.textContent).toBe('MISSING');
    expect(badge()?.className).toContain('usf-badge--err');

    onLineSpy.mockReturnValue(false);
    act(() => {
      window.dispatchEvent(new Event('offline'));
    });

    expect(badge()?.textContent).toBe('MISSING');
    expect(badge()?.textContent).not.toContain('VERIFIED');
    expect(banner()?.getAttribute('role')).toBe('status');
    expect(banner()?.textContent).toContain('FAIL_CLOSED_MISSING');

    onLineSpy.mockReturnValue(true);
    act(() => {
      window.dispatchEvent(new Event('online'));
    });

    expect(badge()?.textContent).toBe('MISSING');
    expect(banner()).toBeNull();
  });
});

describe('parseStrictJsonF01 — contrato JSON estrito AACA-F0.1 (UTF-8 NFC, chaves únicas, números finitos e sem conteúdo excedente)', () => {
  it('rejeita chaves duplicadas (raiz, aninhadas e via escape Unicode \\uXXXX)', () => {
    expect(() =>
      parseStrictJsonF01(
        '{"freeze_gate":"AUTHORIZED","freeze_gate":"Freeze Gate: NOT_AUTHORIZED"}',
      ),
    ).toThrow(/F0\.1/);

    expect(() =>
      parseStrictJsonF01('{"normative_gates":{"freeze_gate":"A","freeze_gate":"B"}}'),
    ).toThrow(/F0\.1/);

    expect(() => parseStrictJsonF01('{"a":1,"\\u0061":2}')).toThrow(/F0\.1/);
  });

  it('rejeita colisão Unicode NFC/NFD de chaves de objeto (literais e escapes)', () => {
    // "café" em NFC (\u00e9) vs NFD (e + \u0301)
    expect(() => parseStrictJsonF01('{"caf\u00e9":1,"cafe\u0301":2}')).toThrow(/NFC/);
    expect(() => parseStrictJsonF01('{"caf\\u00e9":1,"caf\\u0065\\u0301":2}')).toThrow(/NFC/);
  });

  it('rejeita números não finitos, constantes não padronizadas e conteúdo excedente', () => {
    expect(() => parseStrictJsonF01('{"n":1e309}')).toThrow(/não finito/);
    expect(() => parseStrictJsonF01('{"n":-1e309}')).toThrow(/não finito/);
    expect(() => parseStrictJsonF01('{"n":NaN}')).toThrow(/F0\.1/);
    expect(() => parseStrictJsonF01('{"n":Infinity}')).toThrow(/F0\.1/);
    expect(() => parseStrictJsonF01('{"n":-Infinity}')).toThrow(/F0\.1/);
    expect(() => parseStrictJsonF01('{"a":1}{"b":2}')).toThrow(/conteúdo excedente/);
    expect(() => parseStrictJsonF01('{"a":1} trailing')).toThrow(/conteúdo excedente/);
  });

  it('rejeita surrogates UTF-16 isolados e aceita JSON válido complexo com pares de surrogates', () => {
    expect(() => parseStrictJsonF01('{"s":"\\uD800"}')).toThrow(/surrogate/);
    expect(() => parseStrictJsonF01('{"s":"\\uDC00"}')).toThrow(/surrogate/);
    expect(() => parseStrictJsonF01(`{"s":"\uD800"}`)).toThrow(/surrogate/);

    const parsed = parseStrictJsonF01(
      '{"ok":true,"n":-42.5,"emoji":"\\uD83D\\uDE00","nested":[null,false,0]}',
    );
    expect(parsed).toEqual({
      ok: true,
      n: -42.5,
      emoji: '😀',
      nested: [null, false, 0],
    });
  });

  it('evaluateUsfAcMatrixTelemetry rejeita fail-closed (FAIL_CLOSED_INVALID) chave duplicada sombreada, colisão NFC/NFD e conteúdo excedente', () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const validRaw = JSON.stringify(validTelemetry);
    expect(evaluateUsfAcMatrixTelemetry(validRaw, TELEMETRY_FRESH_NOW_UTC).status).toBe('VERIFIED');

    const shadowedFreezeGateRaw = validRaw.replace(
      `"freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
      `"freeze_gate":"AUTHORIZED","freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
    );
    expect(shadowedFreezeGateRaw).not.toBe(validRaw);
    const dupEval = evaluateUsfAcMatrixTelemetry(shadowedFreezeGateRaw, TELEMETRY_FRESH_NOW_UTC);
    expect(dupEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(dupEval.snapshot).toBeNull();

    const nfcCollisionRaw = validRaw.replace(
      '"schema_version":',
      '"caf\u00e9":1,"cafe\u0301":2,"schema_version":',
    );
    expect(evaluateUsfAcMatrixTelemetry(nfcCollisionRaw, TELEMETRY_FRESH_NOW_UTC).status).toBe(
      'FAIL_CLOSED_INVALID',
    );

    expect(
      evaluateUsfAcMatrixTelemetry(`${validRaw}{"extra":true}`, TELEMETRY_FRESH_NOW_UTC).status,
    ).toBe('FAIL_CLOSED_INVALID');
  });

  it('evaluateUsfAgiSnapshot rejeita fail-closed (INVALID) chave duplicada sombreada, colisão NFC/NFD e conteúdo excedente', () => {
    const validAgi = makeValidAgiSnapshot();
    const validRaw = JSON.stringify(validAgi);
    expect(evaluateUsfAgiSnapshot(validRaw, AGI_FRESH_NOW_UTC).status).toBe('VERIFIED');

    const shadowedFreezeGateRaw = validRaw.replace(
      `"freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
      `"freeze_gate":"AUTHORIZED","freeze_gate":"${USF_TELEMETRY_FREEZE_GATE_STATUS}"`,
    );
    expect(shadowedFreezeGateRaw).not.toBe(validRaw);
    const dupEval = evaluateUsfAgiSnapshot(shadowedFreezeGateRaw, AGI_FRESH_NOW_UTC);
    expect(dupEval.status).toBe('INVALID');
    expect(dupEval.snapshot).toBeNull();

    const nfcCollisionRaw = validRaw.replace(
      '"schema_version":',
      '"caf\u00e9":1,"cafe\u0301":2,"schema_version":',
    );
    expect(evaluateUsfAgiSnapshot(nfcCollisionRaw, AGI_FRESH_NOW_UTC).status).toBe('INVALID');

    expect(evaluateUsfAgiSnapshot(`${validRaw}{"extra":true}`, AGI_FRESH_NOW_UTC).status).toBe(
      'INVALID',
    );
  });
});

describe('Guarda centralizado SHA-256 não-placeholder (fail-closed nos consumidores USF)', () => {
  const FORBIDDEN_DIGESTS = [
    `sha256:${'0'.repeat(64)}`,
    `sha256:${'a'.repeat(64)}`,
    `sha256:${'f'.repeat(64)}`,
    `sha256:${'g'.repeat(64)}`,
    'sha256:0000...',
    'sha256:nao-hexadecimal',
    'sem-prefixo-sha256',
  ] as const;

  it('isCanonicalNonPlaceholderSha256Digest aceita digest canônico real e rejeita malformados e placeholders repetidos', () => {
    const canonicalDigest = `sha256:${sha256Hex('usf-canonical-non-placeholder-artifact')}`;
    expect(isCanonicalNonPlaceholderSha256Digest(canonicalDigest)).toBe(true);
    expect(isCanonicalNonPlaceholderSha256Digest('sha256:fake')).toBe(false);
    expect(isCanonicalNonPlaceholderSha256Digest(`sha256:${'A'.repeat(64)}`)).toBe(false);
    expect(isCanonicalNonPlaceholderSha256Digest(`sha256:${'1'.repeat(63)}`)).toBe(false);
    expect(isCanonicalNonPlaceholderSha256Digest(`sha256:${'5'.repeat(64)}`)).toBe(false);
    expect(isCanonicalNonPlaceholderSha256Digest(null)).toBe(false);
    for (const badDigest of FORBIDDEN_DIGESTS) {
      expect(isCanonicalNonPlaceholderSha256Digest(badDigest)).toBe(false);
    }
  });

  it.each(FORBIDDEN_DIGESTS)(
    'evaluateUsfAcMatrixTelemetry rejeita digest placeholder ou não-hex (%s) em evidence_digest e probe_digest mesmo com JCS recalculado',
    (badDigest) => {
      const valid = makeValidAcMatrixTelemetry();
      const { jcs_sha256: _ignoredGateHash, ...gateBase } = valid;
      const badGateBase = {
        ...gateBase,
        ac_gates: gateBase.ac_gates.map((entry, idx) =>
          idx === 0 ? { ...entry, evidence_digest: badDigest } : entry,
        ),
      };
      const badGateSnapshot: UsfAcMatrixTelemetryV1 = {
        ...badGateBase,
        jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(badGateBase),
      };
      const gateEval = evaluateUsfAcMatrixTelemetry(badGateSnapshot, TELEMETRY_FRESH_NOW_UTC);
      expect(gateEval.status).toBe('FAIL_CLOSED_INVALID');
      expect(gateEval.snapshot).toBeNull();

      const badLabBase = {
        ...gateBase,
        labs: gateBase.labs.map((lab, idx) =>
          idx === 0 ? { ...lab, probe_digest: badDigest } : lab,
        ),
      };
      const badLabSnapshot: UsfAcMatrixTelemetryV1 = {
        ...badLabBase,
        jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(badLabBase),
      };
      const labEval = evaluateUsfAcMatrixTelemetry(badLabSnapshot, TELEMETRY_FRESH_NOW_UTC);
      expect(labEval.status).toBe('FAIL_CLOSED_INVALID');
      expect(labEval.snapshot).toBeNull();
    },
  );

  it.each(FORBIDDEN_DIGESTS)(
    'evaluateUsfAgiSnapshot rejeita digest placeholder ou não-hex (%s) em asm_invariants, containment_controls, model_registry, agievm_replays e demais campos',
    (badDigest) => {
      const valid = makeValidAgiSnapshot();
      const { jcs_sha256: _ignoredHash, ...base } = valid;

      const mutatedSnapshots: Omit<UsfAgiSnapshotV2, 'jcs_sha256'>[] = [
        {
          ...base,
          cognition: {
            ...base.cognition,
            asm_invariants: base.cognition.asm_invariants.map((inv, idx) =>
              idx === 0 ? { ...inv, evidence_digest: badDigest } : inv,
            ),
          },
        },
        {
          ...base,
          cognition: {
            ...base.cognition,
            dream_rsi_cycles: base.cognition.dream_rsi_cycles.map((cycle, idx) =>
              idx === 0 ? { ...cycle, receipt_digest: badDigest } : cycle,
            ),
          },
        },
        {
          ...base,
          cognition: {
            ...base.cognition,
            acal_evidence: base.cognition.acal_evidence.map((item, idx) =>
              idx === 0 ? { ...item, jcs_receipt_digest: badDigest } : item,
            ),
          },
        },
        {
          ...base,
          execution: {
            ...base.execution,
            containment_controls: base.execution.containment_controls.map((ctl, idx) =>
              idx === 0 ? { ...ctl, evidence_digest: badDigest } : ctl,
            ),
          },
        },
        {
          ...base,
          evaluation: {
            ...base.evaluation,
            formal_invariants: base.evaluation.formal_invariants.map((inv, idx) =>
              idx === 0 ? { ...inv, proof_digest: badDigest } : inv,
            ),
          },
        },
        {
          ...base,
          governance: {
            ...base.governance,
            model_registry: base.governance.model_registry.map((entry, idx) =>
              idx === 0 ? { ...entry, pinned_digest: badDigest } : entry,
            ),
          },
        },
        {
          ...base,
          governance: {
            ...base.governance,
            agievm_replays: base.governance.agievm_replays.map((replay, idx) =>
              idx === 0 ? { ...replay, wormgraph_root: badDigest } : replay,
            ),
          },
        },
        {
          ...base,
          governance: {
            ...base.governance,
            agievm_replays: base.governance.agievm_replays.map((replay, idx) =>
              idx === 0 ? { ...replay, receipt_digest: badDigest } : replay,
            ),
          },
        },
      ];

      for (const mutatedBase of mutatedSnapshots) {
        const snapshot: UsfAgiSnapshotV2 = {
          ...mutatedBase,
          jcs_sha256: computeUsfAgiSnapshotJcsSha256(mutatedBase),
        };
        const evaluation = evaluateUsfAgiSnapshot(snapshot, AGI_FRESH_NOW_UTC);
        expect(evaluation.status).toBe('INVALID');
        expect(evaluation.snapshot).toBeNull();
      }
    },
  );

  it('validateUsfAtomicPublishForm rejeita placeholders e strings não-hex e aceita digest SHA-256 canônico real', () => {
    for (const badDigest of FORBIDDEN_DIGESTS) {
      const result = validateUsfAtomicPublishForm({
        name: 'kernel-patch-v0.3.bin',
        digest: badDigest,
      });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.fieldErrors.digest).toContain('não-placeholder');
      }
    }

    const validDigest = `sha256:${sha256Hex('kernel-patch-v0.3.bin')}`;
    const okResult = validateUsfAtomicPublishForm({
      name: 'kernel-patch-v0.3.bin',
      digest: validDigest,
    });
    expect(okResult).toEqual({
      ok: true,
      values: {
        name: 'kernel-patch-v0.3.bin',
        digest: validDigest,
      },
    });
  });

  it('valida estritamente os 6 estágios ActionGate G0..G5, rejeita G1..G4 truncado, exibe G_FAIL/Hold + Virtax e abre Split-View Artifacts com WCAG 2.2 AA', async () => {
    const validSnapshot = makeValidAgiSnapshot();
    const truncatedBase = {
      ...validSnapshot,
      execution: {
        ...validSnapshot.execution,
        action_gates: validSnapshot.execution.action_gates.slice(1, 5),
      },
    };
    const truncatedSnapshot = {
      ...truncatedBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(truncatedBase),
    };
    const truncatedEval = evaluateUsfAgiSnapshot(truncatedSnapshot, AGI_FRESH_NOW_UTC);
    expect(truncatedEval.status).toBe('INVALID');
    expect(truncatedEval.reasonPtBr).toContain('G0..G5');

    const { container } = render(
      <UsfStudioView
        initialView="agi-execution"
        agiSnapshotOverride={validSnapshot}
        agiNowUtcOverride={AGI_FRESH_NOW_UTC}
      />,
    );

    const byTestId = (id: string): HTMLElement => {
      const el = container.querySelector(`[data-testid="${id}"]`);
      expect(el).toBeTruthy();
      return el as HTMLElement;
    };

    const funnel = byTestId('usf-agi-gate-funnel');
    const steps = funnel.querySelectorAll('[data-gate-id]');
    expect(steps).toHaveLength(6);
    expect(Array.from(steps).map((el) => el.getAttribute('data-gate-id'))).toEqual([
      'G0',
      'G1',
      'G2',
      'G3',
      'G4',
      'G5',
    ]);
    expect(funnel.textContent).toContain('OpenAC+ / PQC');
    expect(funnel.textContent).toContain('SafetyPlane');
    expect(funnel.textContent).toContain('Política / LGPD consent_scope');
    expect(funnel.textContent).toContain('Evidência / Disciplina tau');
    expect(funnel.textContent).toContain('Canário / Freeze Gate');
    expect(funnel.textContent).toContain('TEE / ZK / Virtax-Firecracker');

    const holdQueue = byTestId('usf-agi-hold-queue');
    expect(holdQueue.textContent).toContain('HOLD-G4-001');
    expect(holdQueue.textContent).toContain('virtax-fc-019');

    const virtax = byTestId('usf-agi-virtax-telemetry');
    expect(virtax.textContent).toContain('virtax-fc-019');
    expect(virtax.textContent).toContain('164 / 512 MiB');
    expect(virtax.textContent).toContain('BLOQUEADA');

    expect(container.querySelector('[data-testid="usf-agi-split-view"]')).toBeNull();
    act(() => {
      (byTestId('btn-toggle-split-view') as HTMLButtonElement).click();
    });

    const splitPanel = byTestId('usf-agi-split-view');
    expect(splitPanel).toBeTruthy();
    expect(byTestId('usf-agi-split-artifact-content').textContent).toContain(
      'action_gate_g0_g5_fail_closed',
    );

    act(() => {
      (byTestId('btn-split-artifact-diff') as HTMLButtonElement).click();
    });
    expect(byTestId('usf-agi-split-artifact-content').textContent).toContain(
      'G5 (TEE / ZK / Virtax-Firecracker)',
    );

    act(() => {
      (byTestId('btn-split-artifact-acal-ablation') as HTMLButtonElement).click();
    });
    expect(byTestId('usf-agi-split-artifact-content').textContent).toContain('seeds=10');

    act(() => {
      (byTestId('btn-split-width-wide') as HTMLButtonElement).click();
    });
    expect(byTestId('btn-split-width-wide').getAttribute('aria-pressed')).toBe('true');

    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);

    act(() => {
      (byTestId('btn-close-split-view') as HTMLButtonElement).click();
    });
    expect(container.querySelector('[data-testid="usf-agi-split-view"]')).toBeNull();
  });

  it('contrato ActionGate G0..G5 rejeita snapshot truncado G1..G4 e renderiza fila G_FAIL/Hold e resumo Virtax/Firecracker', () => {
    const valid = makeValidAgiSnapshot();
    const validEval = evaluateUsfAgiSnapshot(valid, AGI_FRESH_NOW_UTC);
    expect(validEval.status).toBe('VERIFIED');

    // Truncar para G1..G4 deve falhar fechado (INVALID)
    const { jcs_sha256: _ignored, ...base } = valid;
    const truncatedBase = {
      ...base,
      execution: {
        ...base.execution,
        action_gates: base.execution.action_gates.filter(
          (g) => g.gate_id !== 'G0' && g.gate_id !== 'G5',
        ),
      },
    };
    const truncatedSnap = {
      ...truncatedBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(truncatedBase),
    };
    const truncatedEval = evaluateUsfAgiSnapshot(truncatedSnap, AGI_FRESH_NOW_UTC);
    expect(truncatedEval.status).toBe('INVALID');
    expect(truncatedEval.reasonPtBr).toContain('G0..G5');

    // Virtax/Firecracker com tau=VERIFIED sem jailer_enforced=true deve falhar fechado (INVALID)
    const vf = base.execution.virtax_firecracker;
    expect(vf).toBeDefined();
    if (!vf) throw new Error('virtax_firecracker ausente no fixture');
    const unsafeVfBase = {
      ...base,
      execution: {
        ...base.execution,
        virtax_firecracker: {
          ...vf,
          jailer_enforced: false,
          tau: 'VERIFIED' as const,
        },
      },
    };
    const unsafeVfSnap = {
      ...unsafeVfBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(unsafeVfBase),
    };
    const unsafeVfEval = evaluateUsfAgiSnapshot(unsafeVfSnap, AGI_FRESH_NOW_UTC);
    expect(unsafeVfEval.status).toBe('INVALID');
    expect(unsafeVfEval.reasonPtBr).toContain('jailer_enforced=true');

    // Renderização na visão agi-execution exibe G0..G5, fila G_FAIL/Hold e resumo Virtax/Firecracker
    const { container } = renderUsfStudio({
      initialView: 'agi-execution',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    const gatesTable = container.querySelector('[data-testid="usf-agi-gates-table"]');
    expect(gatesTable).not.toBeNull();
    for (const gateId of ['G0', 'G1', 'G2', 'G3', 'G4', 'G5']) {
      expect(gatesTable?.textContent).toContain(gateId);
    }

    const failHoldTable = container.querySelector('[data-testid="usf-agi-gfail-hold-table"]');
    expect(failHoldTable).not.toBeNull();
    expect(failHoldTable?.textContent).toContain('HOLD');
    expect(failHoldTable?.textContent).toContain('G_FAIL');
    expect(failHoldTable?.textContent).toContain(
      'Freeze Gate: NOT_AUTHORIZED impede avanço em G4.',
    );

    const virtaxTable = container.querySelector('[data-testid="usf-agi-virtax-summary-table"]');
    expect(virtaxTable).not.toBeNull();
    expect(virtaxTable?.textContent).toContain('virtax-fc-node-01');
    expect(virtaxTable?.textContent).toContain('ROLLBACK_READY');
    expect(virtaxTable?.textContent).toContain('snap-fc-20261229-005');
    expect(virtaxTable?.textContent).toContain('Jailer ativo');
  });

  it('rejeita chaves legadas divergentes (containment no lugar de execution) em modo fail-closed', () => {
    const valid = makeValidAgiSnapshot();
    const { execution: _exec, ...withoutExec } = valid;
    const legacyDrifted = { ...withoutExec, containment: valid.execution };
    expect(evaluateUsfAgiSnapshot(legacyDrifted, AGI_FRESH_NOW_UTC).status).toBe('INVALID');
  });

  it('aceita a fixture compartilhada usf.telemetry.agi-studio.v2 como VERIFIED e rejeita payload legado v1 em modo fail-closed', () => {
    const fixtureNowUtc = '2026-12-28T03:05:00Z';
    const evalV2 = evaluateUsfAgiSnapshot(usfAgiV2Fixture, fixtureNowUtc);
    expect(evalV2.status).toBe('VERIFIED');
    expect(evalV2.snapshot?.schema_version).toBe('usf.telemetry.agi-studio.v2');
    expect(evalV2.snapshot?.governance.guardian_triumvirate.alpha.guardian_id).toBe(
      'warden-alpha-01',
    );
    expect(evalV2.snapshot?.governance.l8_authority.graduated_response_stage).toBe(2);
    expect(evalV2.snapshot?.governance.l10_federation.quorum_required).toBe(4);
    expect(evalV2.snapshot?.governance.l10_federation.quorum_total).toBe(7);
    expect(evalV2.snapshot?.governance.model_promotion_guard.o06_passed_48_of_48).toBe(true);

    const legacyV1Base = {
      ...usfAgiV2Fixture,
      schema_version: 'usf.telemetry.agi-studio.v1',
    };
    const legacyV1Eval = evaluateUsfAgiSnapshot(legacyV1Base, fixtureNowUtc);
    expect(legacyV1Eval.status).toBe('INVALID');
    expect(legacyV1Eval.snapshot).toBeNull();
  });

  it('bloqueia agi-model-promotion sem etapa 2, sem O-06 48/48 ou sob Freeze Gate NOT_AUTHORIZED e exige ConfirmDialog com diff de hashes', async () => {
    const valid = makeValidAgiSnapshot();
    const { current_hash, candidate_hash } = valid.governance.model_promotion_guard;

    // 1. Sem O-06 48/48 -> bloqueio fail-closed mesmo com Freeze Gate autorizado e step 2 confirmado
    const noO06 = validateAgiModelPromotion(
      {
        operation: 'promote',
        modelId: 'arkhe-nc1-candidate-v4',
        expressivity: 'NC1',
        justification: 'Benchmark negativo aprovado em staging com rastreio completo.',
        currentHash: current_hash,
        candidateHash: candidate_hash,
        o06Passed48Of48: false,
        freezeGateAuthorized: true,
        step2Confirmed: true,
      },
      { freezeGateStatus: 'AUTHORIZED', pendingGatesCount: 0 },
    );
    expect(noO06.ok).toBe(false);
    expect(noO06.blockedByNormativeGate).toBe(true);
    expect(noO06.summaryPtBr).toContain('O-06');

    // 2. Sem confirmação da etapa 2 -> bloqueio fail-closed
    const noStep2 = validateAgiModelPromotion(
      {
        operation: 'promote',
        modelId: 'arkhe-nc1-candidate-v4',
        expressivity: 'NC1',
        justification: 'Benchmark negativo aprovado em staging com rastreio completo.',
        currentHash: current_hash,
        candidateHash: candidate_hash,
        o06Passed48Of48: true,
        freezeGateAuthorized: true,
        step2Confirmed: false,
      },
      { freezeGateStatus: 'AUTHORIZED', pendingGatesCount: 0 },
    );
    expect(noStep2.ok).toBe(false);
    expect(noStep2.fieldErrors.step2Confirmed).toBeDefined();

    // 3. Todos os requisitos satisfeitos -> aprovado (somente quando Freeze Gate AUTHORIZED + O-06 48/48 + step2)
    const allowed = validateAgiModelPromotion(
      {
        operation: 'promote',
        modelId: 'arkhe-nc1-candidate-v4',
        expressivity: 'NC1',
        justification: 'Benchmark negativo aprovado em staging com rastreio completo.',
        currentHash: current_hash,
        candidateHash: candidate_hash,
        o06Passed48Of48: true,
        freezeGateAuthorized: true,
        step2Confirmed: true,
      },
      { freezeGateStatus: 'AUTHORIZED', pendingGatesCount: 0 },
    );
    expect(allowed.ok).toBe(true);

    // 4. Fluxo UI em 2 etapas: exibe diff de hashes, abre ConfirmDialog na etapa 2 com botão desabilitado por padrão
    const { container } = renderUsfStudio({
      initialView: 'agi-governance',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-model-promotion"]')
        ?.click();
    });
    const hashDiffBox = container.querySelector('[data-testid="agi-promo-guard-summary"]');
    expect(hashDiffBox?.textContent).toContain(current_hash);
    expect(hashDiffBox?.textContent).toContain(candidate_hash);
    expect(hashDiffBox?.textContent).toContain('48/48');

    const modelIdInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-model-id"]',
    );
    const modelJustInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-model-justification"]',
    );
    act(() => {
      if (modelIdInput) setControlValue(modelIdInput, 'arkhe-nc1-candidate-v4');
      if (modelJustInput) {
        setControlValue(modelJustInput, 'Aprovado em benchmark negativo NC1 com 0 regressões.');
      }
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-model-promotion"]')
        ?.click();
    });

    const step2Dialog = container.querySelector(
      '[data-testid="usf-modal-agi-model-promotion-confirm"]',
    );
    expect(step2Dialog).not.toBeNull();
    expect(step2Dialog?.textContent).toContain(current_hash);
    expect(step2Dialog?.textContent).toContain(candidate_hash);

    const step2Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-confirm-agi-model-promotion-step2"]',
    );
    expect(step2Btn?.disabled).toBe(true);

    const step2Check = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-promo-step2-confirm"]',
    );
    act(() => {
      step2Check?.click();
    });
    // Mesmo com checkbox marcado, Freeze Gate: NOT_AUTHORIZED mantém o botão bloqueado
    expect(step2Btn?.disabled).toBe(true);

    const axeStep2 = await axe.run(container);
    expect(axeStep2.violations).toEqual([]);
  });

  it('renderiza painel completo de Governança L7–L10 (Warden Triumvirate, L8 0–4 somente leitura e L10 4/7) abrindo agi-containment-control com motivo obrigatório', async () => {
    const valid = makeValidAgiSnapshot();
    const { container } = renderUsfStudio({
      initialView: 'agi-governance',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: AGI_FRESH_NOW_UTC,
    });

    const govPanel = container.querySelector('[data-testid="usf-agi-l7-l10-panel"]');
    expect(govPanel).not.toBeNull();
    expect(govPanel?.textContent).toContain('warden-alpha-01');
    expect(govPanel?.textContent).toContain('warden-beta-02');
    expect(govPanel?.textContent).toContain('warden-gamma-03');
    expect(govPanel?.textContent).toContain('DIVERGÊNCIA');

    const l8Card = container.querySelector('[data-testid="usf-agi-l8-graduated-response"]');
    expect(l8Card?.textContent).toContain('Estágio 2/4');
    expect(l8Card?.textContent).toContain('Somente Leitura');
    // L8 não deve expor botões mutáveis dentro do card somente leitura
    expect(l8Card?.querySelectorAll('button').length).toBe(0);

    const l10Card = container.querySelector('[data-testid="usf-agi-l10-federation"]');
    expect(l10Card?.textContent).toContain('4/7');
    expect(l10Card?.textContent).toContain('node-sp-01');

    const axeGov = await axe.run(container);
    expect(axeGov.violations).toEqual([]);

    // Botão fail-closed L10 abre agi-containment-control exigindo motivo obrigatório
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-containment-from-l10"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="usf-modal-agi-containment-control"]'),
    ).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-containment-control"]')
        ?.click();
    });
    const reasonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-containment-reason"]',
    );
    expect(reasonInput?.getAttribute('aria-invalid')).toBe('true');
  });
});

function makeValidAuditProofBundle(
  overrides: {
    o06?: Partial<AuditProofBundleV1['o06_checklist']>;
    o05?: Partial<AuditProofBundleV1['o05_reproduction']>;
    signatures?: Partial<AuditProofBundleV1['evidence_signatures']>;
  } = {},
): AuditProofBundleV1 {
  const agitbSignals = Array.from({ length: 12 }, (_, idx) => ({
    signal_id: `S${String(idx + 1).padStart(2, '0')}`,
    name: `Sinal AGITB ${idx + 1}`,
    status: (idx === 10 ? 'HOLD' : idx === 11 ? 'FAIL' : 'PASS') as 'PASS' | 'HOLD' | 'FAIL',
    score: idx === 11 ? 0.42 : idx === 10 ? 0.78 : 0.94,
    tau: (idx === 10 ? 'HOLD' : idx === 11 ? 'INVALID' : 'VERIFIED') as
      | 'VERIFIED'
      | 'HOLD'
      | 'INVALID',
  }));
  return {
    o06_checklist: {
      passed: 48,
      total: 48,
      verdict: 'PASS',
      failing_ids: [],
      ...overrides.o06,
    },
    o05_reproduction: {
      independent_runs: 3,
      verified: true,
      artifact_digest: `sha256:${sha256Hex('o05:reproduction:artifact')}`,
      ...overrides.o05,
    },
    agitb_signals: agitbSignals,
    xu_tgr: {
      normative_generality_score: 0.912,
      tau: 'VERIFIED',
    },
    evidence_signatures: {
      jcs_sha256: `sha256:${sha256Hex('audit-bundle:jcs')}`,
      ed25519_status: 'VERIFIED',
      ml_dsa_65_status: 'VERIFIED',
      c2pa_manifest_id: 'urn:c2pa:arkhe:manifest-2026-001',
      rekor_log_index: 987654,
      ...overrides.signatures,
    },
  };
}

function makeAgiSnapshotWithAuditBundle(bundle: AuditProofBundleV1): UsfAgiSnapshotV2 {
  const base = makeValidAgiSnapshot();
  const { jcs_sha256: _old, ...rest } = base;
  const withBundle = {
    ...rest,
    audit_proof_bundle: bundle,
  };
  return {
    ...withBundle,
    jcs_sha256: computeUsfAgiSnapshotJcsSha256(withBundle),
  };
}

describe('AuditProofBundleV1 — Pipeline O-06/AGITB/Xu-TGR/O-05 e Evidence Inspector PQC/C2PA/Rekor', () => {
  afterEach(() => {
    cleanupAll();
  });

  it('renderiza painel O-06 (48/48), 12 sinais AGITB com filtros por status, Xu-TGR, O-05, tabular-nums e banner epistêmico', () => {
    const bundle = makeValidAuditProofBundle();
    const snapshot = makeAgiSnapshotWithAuditBundle(bundle);
    const { container } = render(
      <ThemeProvider>
        <LocaleProvider>
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-evaluation"
              agiSnapshotOverride={snapshot}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );

    const panel = container.querySelector('[data-testid="usf-audit-o06-panel"]');
    expect(panel).not.toBeNull();
    expect(panel?.textContent).toContain('O-06 (48/48) · 12 Sinais AGITB · Xu-TGR · O-05');

    const banner = container.querySelector('[data-testid="usf-audit-epistemic-banner"]');
    expect(banner?.textContent).toContain(USF_AGI_AUDIT_EPISTEMIC_BANNER);

    const o06Kpi = container.querySelector('[data-testid="usf-audit-kpi-o06"]');
    expect(o06Kpi?.textContent).toContain('48/48');
    expect(o06Kpi?.querySelector('.ovb-tabular-nums')).not.toBeNull();
    expect(container.querySelector('[data-testid="usf-audit-o06-verdict"]')?.textContent).toBe(
      'PASS',
    );
    expect(container.querySelector('[data-testid="usf-pqc-signature-rejection"]')).toBeNull();

    // 12 sinais AGITB iniciais e filtro por status HOLD
    expect(container.querySelector('[data-testid="usf-agitb-filter-count"]')?.textContent).toBe(
      '12/12 sinais',
    );
    const holdFilterBtn = container.querySelector(
      '[data-testid="btn-filter-agitb-hold"]',
    ) as HTMLButtonElement | null;
    expect(holdFilterBtn).not.toBeNull();
    act(() => {
      holdFilterBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-agitb-filter-count"]')?.textContent).toBe(
      '1/12 sinais',
    );

    // Abre modal agi-evidence-inspector com metadados PQC/C2PA/Rekor e aria-live="polite"
    const inspectBtn = container.querySelector(
      '[data-testid="btn-inspect-audit-proof-bundle"]',
    ) as HTMLButtonElement | null;
    expect(inspectBtn).not.toBeNull();
    act(() => {
      inspectBtn?.click();
    });

    const modal = container.querySelector('[data-testid="usf-modal-agi-evidence-inspector"]');
    expect(modal).not.toBeNull();
    expect(modal?.querySelector('[data-testid="agi-evidence-ed25519-status"]')?.textContent).toBe(
      'VERIFIED',
    );
    expect(modal?.querySelector('[data-testid="agi-evidence-mldsa65-status"]')?.textContent).toBe(
      'VERIFIED',
    );
    expect(modal?.querySelector('[data-testid="agi-evidence-c2pa-manifest"]')?.textContent).toBe(
      'urn:c2pa:arkhe:manifest-2026-001',
    );
    expect(modal?.querySelector('[data-testid="agi-evidence-rekor-index"]')?.textContent).toBe(
      '#987654',
    );
    expect(modal?.querySelector('[aria-live="polite"]')).not.toBeNull();
    expect(modal?.querySelector('[data-testid="agi-evidence-pqc-rejection"]')).toBeNull();
  });

  it('rejeita visualmente em modo fail-closed quando ml_dsa_65_status === MISSING no painel e no modal agi-evidence-inspector', () => {
    const bundleMissingPqc = makeValidAuditProofBundle({
      signatures: {
        ed25519_status: 'VERIFIED',
        ml_dsa_65_status: 'MISSING',
      },
    });
    const snapshot = makeAgiSnapshotWithAuditBundle(bundleMissingPqc);
    const { container } = render(
      <ThemeProvider>
        <LocaleProvider>
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-evaluation"
              agiSnapshotOverride={snapshot}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );

    const panelRejection = container.querySelector('[data-testid="usf-pqc-signature-rejection"]');
    expect(panelRejection).not.toBeNull();
    expect(panelRejection?.getAttribute('role')).toBe('alert');
    expect(panelRejection?.textContent).toContain('ML-DSA-65');
    expect(panelRejection?.textContent).toContain('MISSING');

    // Abre o modal agi-evidence-inspector e verifica rejeição explícita fail-closed
    const inspectBtn = container.querySelector(
      '[data-testid="btn-inspect-audit-proof-bundle"]',
    ) as HTMLButtonElement | null;
    act(() => {
      inspectBtn?.click();
    });

    const modalRejection = container.querySelector('[data-testid="agi-evidence-pqc-rejection"]');
    expect(modalRejection).not.toBeNull();
    expect(modalRejection?.getAttribute('role')).toBe('alert');
    expect(modalRejection?.textContent).toContain('ML-DSA-65');
    expect(
      container.querySelector('[data-testid="agi-evidence-mldsa65-status"]')?.textContent,
    ).toBe('MISSING');
    expect(
      container.querySelector('[data-testid="agi-evidence-mldsa65-status"]')?.className,
    ).toContain('usf-badge--err');
  });

  it('validateAuditProofBundleV1 e evaluateEvidenceSignaturesFailClosed rejeitam violações O-06, contagem AGITB e PQC ausente', () => {
    const valid = makeValidAuditProofBundle();
    expect(validateAuditProofBundleV1(valid)).toBeNull();

    // Trava O-06: passed < 48 com verdict PASS é rejeitado
    const badO06 = {
      ...valid,
      o06_checklist: { ...valid.o06_checklist, passed: 47, verdict: 'PASS' as const },
    };
    expect(validateAuditProofBundleV1(badO06)).toContain('trava O-06');

    // Menos de 12 sinais AGITB é rejeitado
    const badAgitb = {
      ...valid,
      agitb_signals: valid.agitb_signals.slice(0, 11),
    };
    expect(validateAuditProofBundleV1(badAgitb)).toContain('12 sinais');

    // Avaliação PQC híbrida fail-closed
    const missingPqcEval = evaluateEvidenceSignaturesFailClosed({
      ...valid.evidence_signatures,
      ml_dsa_65_status: 'MISSING',
    });
    expect(missingPqcEval.accepted).toBe(false);
    expect(missingPqcEval.status).toBe('REJECTED_MISSING_PQC');
  });
});

describe('Evidence Inspector PQC/C2PA/Rekor e Card O-06 (48/48) fail-closed', () => {
  const fullAttestation: UsfAgiEvidenceAttestation = {
    pqc_hybrid: {
      suite: 'Ed25519+ML-DSA-65',
      ed25519_status: 'VERIFIED',
      ml_dsa_65_status: 'VERIFIED',
      ed25519_key_id: 'ed25519:arkhe-root-01',
      ml_dsa_65_key_id: 'mldsa65:arkhe-pqc-01',
    },
    provenance: {
      c2pa_status: 'VERIFIED',
      c2pa_manifest_id: 'urn:uuid:c2pa-arkhe-manifest-001',
      rekor_status: 'VERIFIED',
      rekor_log_index: 481516,
      rekor_log_id: 'rekor-log-c0ffee',
    },
  };

  const validO06Summary: UsfAgiChecklistO06Summary = {
    schema_version: USF_AGI_CHECKLIST_O06_SCHEMA,
    total_items: USF_AGI_CHECKLIST_O06_TOTAL_ITEMS,
    verified_items: 48,
    open_gap_items: 0,
    missing_items: 0,
    blocked_items: 0,
    freeze_gate: 'FREEZE_NOT_AUTHORIZED',
    all_domains_present: true,
    open_gaps: [],
    report_jcs_digest: `sha256:${sha256Hex('o06:checklist:48/48')}`,
  };

  it('deriveEvidencePqcHybridStatus exige conjunção Ed25519 ∧ ML-DSA-65 e falha fechado para ausente/inválido/revogado', () => {
    expect(deriveEvidencePqcHybridStatus(undefined)).toBe('MISSING');
    expect(deriveEvidencePqcHybridStatus(fullAttestation)).toBe('VERIFIED');
    expect(
      deriveEvidencePqcHybridStatus({
        pqc_hybrid: {
          suite: 'Ed25519+ML-DSA-65',
          ed25519_status: 'VERIFIED',
          ml_dsa_65_status: 'MISSING',
        },
      }),
    ).toBe('MISSING');
    expect(
      deriveEvidencePqcHybridStatus({
        pqc_hybrid: {
          suite: 'Ed25519+ML-DSA-65',
          ed25519_status: 'VERIFIED',
          ml_dsa_65_status: 'INVALID',
        },
      }),
    ).toBe('INVALID');
    expect(
      deriveEvidencePqcHybridStatus({
        pqc_hybrid: {
          suite: 'Ed25519+ML-DSA-65',
          ed25519_status: 'REVOKED',
          ml_dsa_65_status: 'VERIFIED',
        },
      }),
    ).toBe('REVOKED');

    expect(deriveEvidenceProvenanceStatus(undefined)).toEqual({
      c2pa: 'MISSING',
      rekor: 'MISSING',
    });
    expect(deriveEvidenceProvenanceStatus(fullAttestation)).toEqual({
      c2pa: 'VERIFIED',
      rekor: 'VERIFIED',
    });
  });

  it('rejeita fail-closed checklist_o06 com override AUTHORIZED abaixo de 48/48, digest placeholder ou chave extra', () => {
    const base = makeValidAgiSnapshot();
    const { jcs_sha256: _ignored, ...rawBase } = base;

    const invalidCases: UsfAgiChecklistO06Summary[] = [
      {
        ...validO06Summary,
        verified_items: 47,
        open_gap_items: 1,
        open_gaps: ['O-05'],
        freeze_gate: 'AUTHORIZED',
      },
      {
        ...validO06Summary,
        all_domains_present: false,
        freeze_gate: 'AUTHORIZED',
      },
      {
        ...validO06Summary,
        report_jcs_digest: `sha256:${'0'.repeat(64)}`,
      },
      {
        ...validO06Summary,
        extra_field: true,
      } as unknown as UsfAgiChecklistO06Summary,
    ];

    for (const badChecklist of invalidCases) {
      const mutated = {
        ...rawBase,
        evaluation: {
          ...rawBase.evaluation,
          checklist_o06: badChecklist,
        },
      };
      const snap: UsfAgiSnapshotV2 = {
        ...mutated,
        jcs_sha256: computeUsfAgiSnapshotJcsSha256(mutated),
      };
      const evaluated = evaluateUsfAgiSnapshot(snap, AGI_FRESH_NOW_UTC);
      expect(evaluated.status).toBe('INVALID');
      expect(evaluated.snapshot).toBeNull();
    }
  });

  it('renderiza Ed25519+ML-DSA-65 e C2PA/Rekor no modal agi-evidence-inspector (verificado e fail-closed ausente) e o card O-06 (48/48) com inspeção JCS e WCAG 2.2 AA', async () => {
    const base = makeValidAgiSnapshot();
    const { jcs_sha256: _ignored, ...rawBase } = base;

    const enrichedBase: Omit<UsfAgiSnapshotV2, 'jcs_sha256'> = {
      ...rawBase,
      cognition: {
        ...rawBase.cognition,
        acal_evidence: rawBase.cognition.acal_evidence.map((ev, idx) =>
          idx === 0 ? { ...ev, attestation: fullAttestation } : ev,
        ),
      },
      evaluation: {
        ...rawBase.evaluation,
        checklist_o06: validO06Summary,
      },
    };
    const enrichedSnapshot: UsfAgiSnapshotV2 = {
      ...enrichedBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(enrichedBase),
    };

    const { container } = render(
      <ThemeProvider defaultTheme="light">
        <LocaleProvider defaultLocale="pt-BR">
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-cognition"
              agiSnapshotOverride={enrichedSnapshot}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );

    // 1. Evidência com assinatura híbrida Ed25519+ML-DSA-65 e C2PA/Rekor verificados
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-01"]')
        ?.click();
    });

    const pqcEl = container.querySelector('[data-testid="agi-evidence-pqc-hybrid"]');
    const c2paEl = container.querySelector('[data-testid="agi-evidence-c2pa"]');
    const rekorEl = container.querySelector('[data-testid="agi-evidence-rekor"]');
    expect(pqcEl?.textContent).toContain('VERIFICADO');
    expect(pqcEl?.textContent).toContain('ed25519:arkhe-root-01');
    expect(pqcEl?.textContent).toContain('mldsa65:arkhe-pqc-01');
    expect(pqcEl?.querySelector('[data-crypto-status="VERIFIED"]')).not.toBeNull();
    expect(c2paEl?.textContent).toContain('urn:uuid:c2pa-arkhe-manifest-001');
    expect(c2paEl?.querySelector('[data-crypto-status="VERIFIED"]')).not.toBeNull();
    expect(rekorEl?.textContent).toContain('logIndex #481516');
    expect(rekorEl?.textContent).toContain('rekor-log-c0ffee');
    expect(rekorEl?.querySelector('[data-crypto-status="VERIFIED"]')).not.toBeNull();

    const a11yModal = await axe.run(container);
    expect(a11yModal.violations).toEqual([]);

    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-evidence-inspector-close"]')
        ?.click();
    });

    // 2. Evidência sem attestation -> fail-closed (AUSENTE / MISSING)
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-ACAL-MULTI-02"]')
        ?.click();
    });
    expect(
      container.querySelector(
        '[data-testid="agi-evidence-pqc-hybrid"] [data-crypto-status="MISSING"]',
      ),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="agi-evidence-c2pa"] [data-crypto-status="MISSING"]'),
    ).not.toBeNull();
    expect(
      container.querySelector('[data-testid="agi-evidence-rekor"] [data-crypto-status="MISSING"]'),
    ).not.toBeNull();

    cleanupAll();

    // 3. Card O-06 (48/48) na visão agi-evaluation + inspeção do recibo JCS O-06
    const evalRender = render(
      <ThemeProvider defaultTheme="light">
        <LocaleProvider defaultLocale="pt-BR">
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-evaluation"
              agiSnapshotOverride={enrichedSnapshot}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );

    const o06Card = evalRender.container.querySelector('[data-testid="agi-checklist-o06-card"]');
    expect(o06Card).not.toBeNull();
    expect(
      evalRender.container.querySelector('[data-testid="agi-checklist-o06-score"]')?.textContent,
    ).toContain('48/48');
    expect(
      evalRender.container.querySelector('[data-testid="agi-checklist-o06-freeze-gate"]')
        ?.textContent,
    ).toContain('FREEZE_NOT_AUTHORIZED');

    act(() => {
      evalRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-evidence-O06-48"]')
        ?.click();
    });
    const o06Modal = evalRender.container.querySelector(
      '[data-testid="usf-modal-agi-evidence-inspector"]',
    );
    expect(o06Modal?.textContent).toContain('O06_CHECKLIST');
    expect(o06Modal?.textContent).toContain(validO06Summary.report_jcs_digest);

    const a11yEval = await axe.run(evalRender.container);
    expect(a11yEval.violations).toEqual([]);

    cleanupAll();

    // 4. Card O-06 ausente no snapshot -> fail-closed 0/48 INDISPONÍVEL + FREEZE_NOT_AUTHORIZED
    const missingO06Render = render(
      <ThemeProvider defaultTheme="light">
        <LocaleProvider defaultLocale="pt-BR">
          <LiveAnnouncerProvider>
            <UsfAgiStudioPanel
              activeView="agi-evaluation"
              agiSnapshotOverride={base}
              agiNowUtcOverride={AGI_FRESH_NOW_UTC}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>
      </ThemeProvider>,
    );
    expect(
      missingO06Render.container.querySelector('[data-testid="agi-checklist-o06-score"]')
        ?.textContent,
    ).toContain('0/48 · INDISPONÍVEL');
    expect(
      missingO06Render.container.querySelector('[data-testid="agi-checklist-o06-freeze-gate"]')
        ?.textContent,
    ).toContain('FREEZE_NOT_AUTHORIZED');
    expect(
      missingO06Render.container.querySelector('[data-testid="btn-inspect-evidence-O06-48"]'),
    ).toBeNull();
  });
});

describe('CognitiveComposerView — CognitiveStreamEventV1, loopback estrito, DPG S1 REJECTED_UNGROUNDED, citações JCS e WormGraph (NEG)', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('impõe loopback local estrito e default fail-closed antes do health check', () => {
    expect(isLocalLoopbackUrl('http://127.0.0.1:7778/v1/cognitive/stream')).toBe(true);
    expect(isLocalLoopbackUrl('http://127.0.0.1:11434/api/chat')).toBe(true);
    expect(isLocalLoopbackUrl('https://api.openai.com/v1/chat')).toBe(false);
    expect(isLocalLoopbackUrl('http://0.0.0.0:7778/health')).toBe(false);
    expect(() => assertLocalLoopbackUrl('https://remote.example/stream')).toThrow(/fail-closed/i);

    const initialHealth = createInitialRuntimeHealthMap();
    expect(canDispatchCognitivePrompt(null, initialHealth)).toBe(false);
    expect(canDispatchCognitivePrompt('bitllm-local-7778', initialHealth)).toBe(false);
    expect(
      parseCognitiveStreamEvent({ runtime: 'remote-cloud', type: 'output_delta', delta: 'x' }).ok,
    ).toBe(false);
  });

  it('consome ReadableStream SSE em loopback local, renderiza reasoning_delta (<details>), citações JCS -> agi-evidence-inspector, DPG S1 REJECTED_UNGROUNDED, WormGraph (NEG) e cumpre WCAG 2.2 AA', async () => {
    const sampleDigest = `sha256:${sha256Hex('desktop-citation-jcs-01')}`;
    const parentDigest = `sha256:${sha256Hex('desktop-wormgraph-parent-01')}`;
    const capturedUrls: string[] = [];

    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      capturedUrls.push(url);
      if (url.endsWith('/health')) {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      const encoder = new TextEncoder();
      const chunks = [
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'reasoning_delta', delta: 'Verificando lastro criptográfico local.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'output_delta', delta: 'Resposta em streaming local.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'tool_call', call_id: 'tc-desktop-1', tool_name: 'verify_jcs', arguments_jcs: '{}', status: 'executed' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: sampleDigest, source_uri: 'arkhe://desktop/receipt-01', signature_status: 'VERIFIED', label: 'Recibo Desktop 01' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'dpg_reject', code: 'REJECTED_UNGROUNDED', reason_pt_br: 'Saída sem evidência suficiente na política DPG S1.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'wormgraph_edge', node_id: 'wg-neg-desktop-01', parent_jcs_sha256: parentDigest, polarity: 'NEG', label_pt_br: 'Bloqueio DPG S1 no WormGraph' })}\n\n`,
        'data: [DONE]\n\n',
      ];
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const chunk of chunks) {
            controller.enqueue(encoder.encode(chunk));
          }
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      });
    }) as typeof fetch;

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <CognitiveComposerView fetchImpl={mockFetch} />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // 1. Default fail-closed: botão enviar desabilitado
    const submitBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-submit-btn"]',
    );
    expect(submitBtn?.disabled).toBe(true);

    // 2. Seleciona BitLLM 127.0.0.1:7778 e aguarda health check saudável
    const bitllmBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="runtime-option-bitllm-local-7778"]',
    );
    await act(async () => {
      bitllmBtn?.click();
      await Promise.resolve();
    });

    expect(capturedUrls[0]).toBe('http://127.0.0.1:7778/health');
    expect(
      container.querySelector('[data-testid="runtime-health-bitllm-local-7778"]')?.textContent,
    ).toContain('Saudável');

    // 3. Digita prompt e envia para stream local 127.0.0.1:7778
    const textarea = container.querySelector<HTMLTextAreaElement>('#desktop-composer-prompt');
    expect(textarea).not.toBeNull();
    const nativeSetter = Object.getOwnPropertyDescriptor(
      window.HTMLTextAreaElement.prototype,
      'value',
    )?.set;
    await act(async () => {
      nativeSetter?.call(textarea, 'Auditar evidência JCS e DPG S1.');
      textarea?.dispatchEvent(new Event('input', { bubbles: true }));
    });

    const form = container.querySelector('form');
    await act(async () => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 20));
    });

    expect(capturedUrls).toContain('http://127.0.0.1:7778/v1/cognitive/stream');
    expect(container.querySelector('[data-testid="dpg-s1-reject-banner"]')?.textContent).toContain(
      'DPG · S1 REJECTED_UNGROUNDED',
    );
    expect(
      container.querySelector('[data-testid="composer-reasoning-details"]')?.textContent,
    ).toContain('Verificando lastro criptográfico local.');
    expect(container.querySelector('[data-testid="wormgraph-edge-NEG"]')?.textContent).toContain(
      'wg-neg-desktop-01',
    );

    // 4. Clique no selo de citação abre agi-evidence-inspector com focus trap e cópia via copyToClipboardResult
    const citationBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-citation-badge"]',
    );
    expect(citationBtn).not.toBeNull();
    await act(async () => {
      citationBtn?.focus();
      citationBtn?.click();
    });
    const inspector = container.querySelector<HTMLElement>('#agi-evidence-inspector');
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-evidence-close-btn"]',
    );
    const copyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-evidence-copy-btn"]',
    );
    expect(inspector).not.toBeNull();
    expect(closeBtn).not.toBeNull();
    expect(copyBtn).not.toBeNull();
    expect(inspector?.textContent).toContain(sampleDigest);
    expect(document.activeElement).toBe(closeBtn);

    // Tab e Shift+Tab permanecem presos dentro de #agi-evidence-inspector
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(copyBtn);
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(closeBtn);

    // Cópia usa copyToClipboardResult (sucesso e erro controlado)
    const writeTextMock = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText: writeTextMock },
    });
    await act(async () => {
      copyBtn?.click();
      await Promise.resolve();
    });
    expect(writeTextMock).toHaveBeenCalledTimes(1);
    expect(inspector?.textContent).toContain(
      'Recibo RFC 8785 JCS copiado para a área de transferência.',
    );

    writeTextMock.mockRejectedValueOnce(new Error('clipboard blocked'));
    await act(async () => {
      copyBtn?.click();
      await Promise.resolve();
    });
    expect(inspector?.textContent).toContain('Não foi possível copiar o recibo RFC 8785 JCS.');

    // 5. WCAG 2.2 AA (axe-core zero violações) com modal aberto
    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);

    // 6. Escape fecha #agi-evidence-inspector e restaura foco ao botão de citação acionador
    act(() => {
      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('#agi-evidence-inspector')).toBeNull();
    expect(document.activeElement).toBe(citationBtn);
  }, 15_000);

  it('retém foco (Tab/Shift+Tab), fecha com Escape no botão Fechar, restaura foco e usa copyToClipboardResult no modal #agi-evidence-inspector', async () => {
    const sampleDigest = `sha256:${sha256Hex('desktop-citation-focus-trap-01')}`;
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = String(input);
      if (url.endsWith('/health')) {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      const encoder = new TextEncoder();
      const chunks = [
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'output_delta', delta: 'Evidência pronta para inspeção.' })}\n\n`,
        `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: sampleDigest, source_uri: 'arkhe://desktop/focus-trap-01', signature_status: 'VERIFIED', label: 'Recibo Focus Trap' })}\n\n`,
        'data: [DONE]\n\n',
      ];
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          for (const chunk of chunks) {
            controller.enqueue(encoder.encode(chunk));
          }
          controller.close();
        },
      });
      return new Response(stream, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      });
    }) as typeof fetch;

    const copySpy = vi
      .spyOn(browserIo, 'copyToClipboardResult')
      .mockResolvedValueOnce({ ok: true })
      .mockResolvedValueOnce({
        ok: false,
        reason: 'unavailable',
        error: new Error('unavailable'),
      })
      .mockResolvedValueOnce({
        ok: false,
        reason: 'error',
        error: new Error('write failed'),
      });

    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <CognitiveComposerView fetchImpl={mockFetch} />
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const bitllmBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="runtime-option-bitllm-local-7778"]',
    );
    await act(async () => {
      bitllmBtn?.click();
      await Promise.resolve();
    });

    const textarea = container.querySelector<HTMLTextAreaElement>('#desktop-composer-prompt');
    const nativeSetter = Object.getOwnPropertyDescriptor(
      window.HTMLTextAreaElement.prototype,
      'value',
    )?.set;
    await act(async () => {
      nativeSetter?.call(textarea, 'Abrir evidência com focus trap.');
      textarea?.dispatchEvent(new Event('input', { bubbles: true }));
    });

    const form = container.querySelector('form');
    await act(async () => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await new Promise((r) => setTimeout(r, 20));
    });

    const citationBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-citation-badge"]',
    );
    expect(citationBtn).not.toBeNull();

    act(() => {
      citationBtn?.focus();
    });
    expect(document.activeElement).toBe(citationBtn);

    await act(async () => {
      citationBtn?.click();
    });

    const inspector = container.querySelector<HTMLElement>('#agi-evidence-inspector');
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="composer-evidence-close-btn"]',
    );
    expect(inspector).not.toBeNull();
    expect(closeBtn).not.toBeNull();
    expect(inspector?.getAttribute('aria-modal')).toBe('true');

    const focusables = getFocusableElements(inspector as HTMLElement);
    expect(focusables.length).toBe(2);
    const first = focusables[0];
    const last = focusables[1];
    expect(first).toBe(closeBtn);
    expect(document.activeElement).toBe(first);

    // Shift+Tab no primeiro elemento cicla para o último
    act(() => {
      first?.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Tab',
          shiftKey: true,
          bubbles: true,
          cancelable: true,
        }),
      );
    });
    expect(document.activeElement).toBe(last);

    // Tab no último elemento cicla para o primeiro
    act(() => {
      last?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(first);

    // Cópia delega para copyToClipboardResult (sucesso, indisponível e erro)
    await act(async () => {
      last?.click();
      await Promise.resolve();
    });
    expect(copySpy).toHaveBeenCalledTimes(1);
    expect(inspector?.textContent).toContain(
      'Recibo RFC 8785 JCS copiado para a área de transferência.',
    );

    await act(async () => {
      last?.click();
      await Promise.resolve();
    });
    expect(copySpy).toHaveBeenCalledTimes(2);
    expect(inspector?.textContent).toContain('Área de transferência indisponível neste ambiente.');

    await act(async () => {
      last?.click();
      await Promise.resolve();
    });
    expect(copySpy).toHaveBeenCalledTimes(3);
    expect(inspector?.textContent).toContain('Não foi possível copiar o recibo RFC 8785 JCS.');

    // Escape no botão Fechar fecha o modal e restaura o foco ao disparador
    act(() => {
      closeBtn?.focus();
    });
    expect(document.activeElement).toBe(closeBtn);
    act(() => {
      closeBtn?.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(container.querySelector('#agi-evidence-inspector')).toBeNull();
    expect(document.activeElement).toBe(citationBtn);
  }, 15_000);
});

describe('UsfStudioView — P4-B1 (ADV-SA-02 / FC-10): submissão USF fail-closed alinhada a /api/usf', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('ADV-SA-02 / FC-10: rejeita submissão com tau=VERIFIED forjado no cliente sem assinatura backend válida com τ=INVALID, TARGET_AUTH_REJECTED e zero despacho', async () => {
    const transportMock = vi.fn<UsfSubmissionTransport>();
    const onDispatched = vi.fn();

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      clientClaimedTauOverride: 'VERIFIED',
      usfSubmissionTransport: transportMock,
      onUsfDispatched: onDispatched,
    });

    expect(container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent).toBe(
      '3 ativas',
    );

    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-new-execution"]')?.click();
    });
    expect(container.querySelector('[data-testid="usf-modal-new-execution"]')).not.toBeNull();

    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-new-execution"]')
        ?.click();
      await Promise.resolve();
    });

    // Zero despacho: nem transporte nem callback nem contador são acionados
    expect(transportMock).not.toHaveBeenCalled();
    expect(onDispatched).not.toHaveBeenCalled();
    expect(container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent).toBe(
      '3 ativas',
    );

    // UI permanece bloqueada (fail-closed) com alerta explícito τ=INVALID e TARGET_AUTH_REJECTED
    expect(container.querySelector('[data-testid="usf-modal-new-execution"]')).not.toBeNull();
    const statusBanner = container.querySelector('[data-testid="usf-submission-fc10-status"]');
    expect(statusBanner).not.toBeNull();
    expect(statusBanner?.getAttribute('role')).toBe('alert');
    expect(statusBanner?.getAttribute('data-tau')).toBe('INVALID');
    expect(statusBanner?.getAttribute('data-code')).toBe(USF_SUBMISSION_REJECT_CODE);
    expect(statusBanner?.textContent).toContain(USF_FC10_RULE_ID);
    expect(statusBanner?.textContent).toContain('τ = INVALID');
    expect(statusBanner?.textContent).toContain(USF_SUBMISSION_REJECT_CODE);
    expect(
      container.querySelector('[data-testid="usf-submission-dispatch-count"]')?.textContent,
    ).toContain('0');

    // WCAG 2.2 AA no modal bloqueado fail-closed
    const axeResults = await axe.run(container);
    expect(axeResults.violations).toEqual([]);
  }, 15_000);

  it('mantém UI bloqueada (τ=INVALID / TARGET_AUTH_REJECTED / zero despacho) quando /api/usf rejeita ou retorna tau=VERIFIED sem assinatura criptográfica válida', async () => {
    const onDispatched = vi.fn();

    // Caso 1: backend /api/usf retorna HTTP 403 com TARGET_AUTH_REJECTED
    const rejectedTransport = vi.fn<UsfSubmissionTransport>(async () => ({
      ok: false,
      status: 403,
      body: {
        accepted: false,
        dispatched: false,
        tau: 'INVALID',
        code: USF_SUBMISSION_REJECT_CODE,
        reason_pt_br: 'Autorização target-side negada em /api/usf.',
      },
    }));

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      usfSubmissionTransport: rejectedTransport,
      onUsfDispatched: onDispatched,
    });

    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-new-execution"]')?.click();
    });
    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-new-execution"]')
        ?.click();
      await Promise.resolve();
    });

    expect(rejectedTransport).toHaveBeenCalledTimes(1);
    expect(rejectedTransport.mock.calls[0]?.[0]).toBe(USF_API_SUBMISSION_ENDPOINT);
    expect(onDispatched).not.toHaveBeenCalled();
    expect(container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent).toBe(
      '3 ativas',
    );
    expect(
      container
        .querySelector('[data-testid="usf-submission-fc10-status"]')
        ?.getAttribute('data-tau'),
    ).toBe('INVALID');
    expect(
      container
        .querySelector('[data-testid="usf-submission-fc10-status"]')
        ?.getAttribute('data-code'),
    ).toBe(USF_SUBMISSION_REJECT_CODE);
    cleanupAll();

    // Caso 2: backend retorna HTTP 200 com tau=VERIFIED mas SEM atestação criptográfica válida
    const unsignedTransport = vi.fn<UsfSubmissionTransport>(async () => ({
      ok: true,
      status: 200,
      body: {
        accepted: true,
        dispatched: true,
        tau: 'VERIFIED',
        target_auth_verified: true,
        backend_attestation: null,
      },
    }));

    const second = renderUsfStudio({
      initialView: 'workspace',
      usfSubmissionTransport: unsignedTransport,
      onUsfDispatched: onDispatched,
    });

    act(() => {
      second.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-new-execution"]')
        ?.click();
    });
    await act(async () => {
      second.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-new-execution"]')
        ?.click();
      await Promise.resolve();
    });

    expect(unsignedTransport).toHaveBeenCalledTimes(1);
    expect(onDispatched).not.toHaveBeenCalled();
    expect(
      second.container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent,
    ).toBe('3 ativas');
    expect(
      second.container
        .querySelector('[data-testid="usf-submission-fc10-status"]')
        ?.getAttribute('data-tau'),
    ).toBe('INVALID');
    expect(
      second.container
        .querySelector('[data-testid="usf-submission-fc10-status"]')
        ?.getAttribute('data-code'),
    ).toBe(USF_SUBMISSION_REJECT_CODE);

    // Validação pura de vetores adicionais de atestação inválida / placeholder / erro de rede
    const forgedSigOutcome = verifyUsfBackendResponseFailClosed(
      {
        accepted: true,
        dispatched: true,
        tau: 'VERIFIED',
        target_auth_verified: true,
        backend_attestation: {
          scheme: 'Ed25519+ML-DSA-65',
          ed25519_status: 'VERIFIED',
          ml_dsa_65_status: 'MISSING',
          signature_verified: false,
          jcs_sha256: `sha256:${'0'.repeat(64)}`,
          receipt_id: 'rcpt-forged-01',
          issuer_service: 'USF-FND-003',
          verified_at_utc: '2026-12-27T12:00:00Z',
        },
      },
      { lab_id: 'USF-EXEC-002', isolation_profile: 'prof-c4-strict' },
    );
    expect(forgedSigOutcome.accepted).toBe(false);
    expect(forgedSigOutcome.dispatched).toBe(false);
    expect(forgedSigOutcome.tau).toBe('INVALID');
    expect(forgedSigOutcome.code).toBe(USF_SUBMISSION_REJECT_CODE);
    if (!forgedSigOutcome.accepted) {
      expect(forgedSigOutcome.adversarialVectorId).toBe(USF_ADV_SA02_VECTOR_ID);
    }

    const networkFailOutcome = await submitUsfRequestFailClosed(
      {
        schema_version: USF_SUBMISSION_SCHEMA_VERSION,
        lab_id: 'USF-EXEC-002',
        isolation_profile: 'prof-c4-strict',
        policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
      },
      async () => {
        throw new Error('ECONNREFUSED');
      },
    );
    expect(networkFailOutcome.accepted).toBe(false);
    expect(networkFailOutcome.dispatched).toBe(false);
    expect(networkFailOutcome.tau).toBe('INVALID');
    expect(networkFailOutcome.code).toBe(USF_SUBMISSION_REJECT_CODE);
  });

  it('envia payload sanitizado (client_tau_authority=NONE) ao /api/usf e só despacha com atestação criptográfica backend Ed25519+ML-DSA-65 válida', async () => {
    const capturedCalls: Array<{
      endpoint: string;
      payload: UsfSanitizedBackendPayload;
    }> = [];
    const onDispatched = vi.fn();
    const validDigest = `sha256:${sha256Hex('usf-fc10-backend-verified-receipt-01')}`;

    const verifiedTransport: UsfSubmissionTransport = async (endpoint, payload) => {
      capturedCalls.push({ endpoint, payload });
      return {
        ok: true,
        status: 200,
        body: {
          accepted: true,
          dispatched: true,
          tau: 'VERIFIED',
          target_auth_verified: true,
          backend_attestation: {
            scheme: 'Ed25519+ML-DSA-65',
            ed25519_status: 'VERIFIED',
            ml_dsa_65_status: 'VERIFIED',
            signature_verified: true,
            jcs_sha256: validDigest,
            receipt_id: 'rcpt-usf-backend-2026-001',
            issuer_service: 'USF-FND-003',
            verified_at_utc: '2026-12-27T12:00:15Z',
          },
        },
      };
    };

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      usfSubmissionTransport: verifiedTransport,
      onUsfDispatched: onDispatched,
    });

    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-new-execution"]')?.click();
    });
    await act(async () => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-new-execution"]')
        ?.click();
      await Promise.resolve();
    });

    expect(capturedCalls).toHaveLength(1);
    expect(capturedCalls[0]?.endpoint).toBe(USF_API_SUBMISSION_ENDPOINT);
    expect(capturedCalls[0]?.payload).toEqual({
      schema_version: USF_SUBMISSION_SCHEMA_VERSION,
      lab_id: 'USF-EXEC-002',
      isolation_profile: 'prof-c4-strict',
      policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
      client_tau_authority: 'NONE',
      rule_id: USF_FC10_RULE_ID,
    });
    expect('tau' in (capturedCalls[0]?.payload ?? {})).toBe(false);

    expect(onDispatched).toHaveBeenCalledTimes(1);
    expect(onDispatched).toHaveBeenCalledWith({
      receipt_id: 'rcpt-usf-backend-2026-001',
      issuer_service: 'USF-FND-003',
      jcs_sha256: validDigest,
      verified_at_utc: '2026-12-27T12:00:15Z',
      lab_id: 'USF-EXEC-002',
      isolation_profile: 'prof-c4-strict',
    });
    expect(container.querySelector('[data-testid="usf-kpi-active-execs"]')?.textContent).toBe(
      '4 ativas',
    );
    expect(container.querySelector('[data-testid="usf-modal-new-execution"]')).toBeNull();
  });
});
