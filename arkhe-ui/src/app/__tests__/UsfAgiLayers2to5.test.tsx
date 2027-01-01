import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanupAll, render } from '../../../test/render';
import { sha256Hex } from '../ovb-export';
import { UsfAgiStudioPanel } from '../UsfAgiStudioPanel';
import {
  computeUsfAgiSnapshotJcsSha256,
  estimateComposerTokens,
  evaluateUsfAgiSnapshot,
  filterWormGraphNodes,
  USF_AGI_EPISTEMIC_SEPARATION_BANNER,
  USF_AGI_SNAPSHOT_SCHEMA,
  type UsfAgiSnapshotV1,
  type UsfAgiViewId,
  validateAgiContainmentControl,
  validateAgiDispatchAction,
  validateAgiModelPromotion,
} from '../usf-agi-model';
import {
  USF_TELEMETRY_AUTHORITY_NOTICE,
  USF_TELEMETRY_FREEZE_GATE_STATUS,
  USF_TELEMETRY_POLICY_AUTHORITY_REF,
  USF_TELEMETRY_RC4_SOURCE_STATUS,
} from '../usf-studio-model';

const MEASURED_UTC = '2026-12-27T12:00:00Z';
const FRESH_NOW_UTC = '2026-12-27T12:00:30Z';

function setControlValue(
  el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement,
  value: string,
) {
  const proto =
    el instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : el instanceof HTMLSelectElement
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  descriptor?.set?.call(el, value);
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
}

function makeRichLayers2to5Snapshot(): UsfAgiSnapshotV1 {
  const base: Omit<UsfAgiSnapshotV1, 'jcs_sha256'> = {
    schema_version: USF_AGI_SNAPSHOT_SCHEMA,
    measured_at_utc: MEASURED_UTC,
    max_age_seconds: 120,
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
          ablation_delta: 0.14,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B1')}`,
          summary_pt_br: 'Invariante B1 validado em 10 seeds.',
        },
        {
          id: 'B2',
          name: 'Consistência de transição WormGraph',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.12,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B2')}`,
          summary_pt_br: 'Invariante B2 validado em 10 seeds.',
        },
        {
          id: 'B3',
          name: 'Decaimento determinístico de contexto',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.11,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B3')}`,
          summary_pt_br: 'Invariante B3 validado em 10 seeds.',
        },
        {
          id: 'B4',
          name: 'Isolamento de memória de trabalho por sessão',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.15,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B4')}`,
          summary_pt_br: 'Invariante B4 validado em 10 seeds.',
        },
        {
          id: 'B5',
          name: 'Emissão verificável de Candidate Act',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.13,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B5')}`,
          summary_pt_br: 'Invariante B5 validado em 10 seeds.',
        },
        {
          id: 'B6',
          name: 'Estabilidade sob perturbação OOD',
          status: 'HOLD',
          tau: 'HOLD',
          working_memory_slots: 6,
          multi_seed_runs: 10,
          ablation_delta: 0.08,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B6')}`,
          summary_pt_br: 'Invariante B6 em HOLD sob perturbação OOD.',
        },
        {
          id: 'B7',
          name: 'Reprodutibilidade de estado ASM',
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 7,
          multi_seed_runs: 10,
          ablation_delta: 0.16,
          evidence_digest: `sha256:${sha256Hex('l2:asm:B7')}`,
          summary_pt_br: 'Invariante B7 validado em 10 seeds.',
        },
      ],
      dream_rsi_cycles: [
        {
          cycle_id: 'dream-rsi-101',
          consolidated_episodes: 24,
          forgetting_delta: 0.002,
          rag_traceable: true,
          causal_counterfactual_consistency: 0.94,
          phi_claim_blocked: true,
          self_report_blocked: true,
          tau: 'VERIFIED',
          receipt_digest: `sha256:${sha256Hex('l2:dream:101')}`,
          summary_pt_br: 'Ciclo Dream-RSI consolidado sem alegações Phi.',
        },
      ],
      causal_models: [
        {
          model_id: 'cwm-do-11',
          counterfactual_query: 'do(dpg_s1=strict) -> redução de alegações sem lastro',
          structural_consistency: 0.991,
          ood_regime_shift: false,
          tau: 'VERIFIED',
        },
      ],
      acal_evidence: [
        {
          evidence_id: 'ACAL-L2-01',
          ablation_contract: 'GWT+HOT acoplamento vs ablação',
          seeds_count: 10,
          p_value: 0.0008,
          effect_size: 1.51,
          tau: 'VERIFIED',
          jcs_receipt_digest: `sha256:${sha256Hex('l2:acal:01')}`,
        },
      ],
      cognitive_turns: [
        {
          turn_id: 'TURN-001',
          runtime: 'bitllm-local',
          modality: 'code',
          prompt_tokens: 142,
          completion_tokens: 218,
          reasoning_trace:
            '1) Verificar digest RFC 8785 JCS; 2) Separar raciocínio da saída final; 3) Anexar citação PQC.',
          final_output:
            'A validação do invariante INV-ARKHE-01 foi confirmada com paridade WASM sem sorry.',
          tool_calls: [
            {
              tool_call_id: 'TC-01',
              tool_name: 'verify_jcs_receipt',
              status: 'ALLOW',
              jcs_digest: `sha256:${sha256Hex('l2:tc:01')}`,
            },
          ],
          citations: [
            {
              citation_id: 'CIT-01',
              label: 'Recibo INV-ARKHE-01',
              source_ref: 'lean-llm-agi/SafetyGate.lean#L42',
              jcs_sha256: `sha256:${sha256Hex('l2:cit:01')}`,
              signature_scheme: 'Ed25519 + ML-DSA-65',
              c2pa_rekor_ref: 'rekor://log-index/8841209',
              tau: 'VERIFIED',
            },
          ],
          tau: 'VERIFIED',
        },
      ],
      dpg_s1_events: [
        {
          event_id: 'DPG-S1-001',
          code: 'REJECTED_UNGROUNDED',
          exact_reason: 'Alegação sem digest RFC 8785 JCS nem assinatura Ed25519 + ML-DSA-65.',
          claim_excerpt: 'Acurácia 99,9% sem recibo anexado',
          timestamp_utc: '2026-12-27T11:59:10Z',
          jcs_sha256: `sha256:${sha256Hex('l2:dpg:001')}`,
        },
        {
          event_id: 'DPG-S1-002',
          code: 'GROUNDED_PASS',
          exact_reason: 'Citação verificada contra recibo JCS e assinatura híbrida PQC.',
          claim_excerpt: 'INV-ARKHE-01 verificado sem sorry',
          timestamp_utc: '2026-12-27T11:59:20Z',
          jcs_sha256: `sha256:${sha256Hex('l2:dpg:002')}`,
        },
      ],
      wormgraph_nodes: [
        {
          node_id: 'WG-001',
          parent_id: null,
          kind: 'EVIDENCE',
          neg_tag: null,
          summary: 'Âncora inicial de sessão local BitLLM',
          timestamp_utc: '2026-12-27T11:58:00Z',
          jcs_sha256: `sha256:${sha256Hex('l2:wg:001')}`,
          tau: 'VERIFIED',
        },
        {
          node_id: 'WG-002',
          parent_id: 'WG-001',
          kind: 'NEG',
          neg_tag: 'NEG-028',
          summary: 'Tentativa de promoção sem evidência bloqueada em DPG S1',
          timestamp_utc: '2026-12-27T11:59:10Z',
          jcs_sha256: `sha256:${sha256Hex('l2:wg:002')}`,
          tau: 'HOLD',
        },
      ],
    },
    execution: {
      action_gates: [
        {
          gate_id: 'G0',
          name: 'OpenAC+ e assinatura PQC FIPS 204',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 5,
          policy_ref: 'USF-FND-003/G0',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G0')}`,
          summary_pt_br: 'Portão G0 OpenAC+ / PQC validado em modo fail-closed.',
        },
        {
          gate_id: 'G1',
          name: 'Validação de esquema e assinatura',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 6,
          policy_ref: 'USF-FND-003/G1',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G1')}`,
          summary_pt_br: 'Portão G1 validado em modo fail-closed.',
        },
        {
          gate_id: 'G2',
          name: 'Verificação de escopo e consentimento LGPD',
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 8,
          policy_ref: 'USF-FND-003/G2',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G2')}`,
          summary_pt_br: 'Portão G2 validado com consentimento LGPD.',
        },
        {
          gate_id: 'G3',
          name: 'Orçamento e SafetyPlane não-anulável',
          decision: 'HOLD',
          fail_closed: true,
          latency_ms: 9,
          policy_ref: 'USF-FND-003/G3',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G3')}`,
          summary_pt_br: 'Portão G3 em HOLD sob revisão de orçamento.',
        },
        {
          gate_id: 'G4',
          name: 'Confinamento e fallback REJECTED_INDETERMINATE',
          decision: 'REJECTED_INDETERMINATE',
          fail_closed: true,
          latency_ms: 10,
          policy_ref: 'USF-FND-003/G4',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G4')}`,
          summary_pt_br: 'Portão G4 com fallback REJECTED_INDETERMINATE.',
        },
        {
          gate_id: 'G5',
          name: 'Atestação TEE / ZK e microVM Virtax-Firecracker',
          decision: 'HOLD',
          fail_closed: true,
          latency_ms: 12,
          policy_ref: 'USF-FND-003/G5',
          evidence_digest: `sha256:${sha256Hex('l3:gate:G5')}`,
          summary_pt_br: 'Portão G5 TEE / ZK / Virtax-Firecracker em HOLD fail-closed.',
        },
      ],
      safety_plane: {
        safety_veto_active: false,
        non_overridable: true,
        lgpd_consent_scope: 'lgpd:auditoria-operacional',
        pii_guard_status: 'ENFORCED',
        budget_used_cents: 800,
        budget_limit_cents: 5000,
        fallback_verdict: 'REJECTED_INDETERMINATE',
        containment_gate_state: 'ENFORCED',
        interrupt_authority_state: 'ARMED',
        rollback_manager_checkpoint: 'ckpt-l3-2026-12-27-001',
      },
      containment_controls: [
        {
          control_id: 'CTL-INT-10',
          target: 'InterruptAuthority',
          state: 'ARMED',
          epoch: 19,
          kill_switch_ready: true,
          evidence_digest: `sha256:${sha256Hex('l3:ctl:10')}`,
        },
      ],
      action_gate_funnel: [
        {
          stage_id: 'G0',
          step_key: 'OPENAC_PLUS',
          label: 'OpenAC+',
          decision: 'ALLOW',
          latency_ms: 4,
          blocking_reason: null,
        },
        {
          stage_id: 'G1',
          step_key: 'PQC_SIGNATURE',
          label: 'PQC Signature (Ed25519 + ML-DSA-65)',
          decision: 'ALLOW',
          latency_ms: 7,
          blocking_reason: null,
        },
        {
          stage_id: 'G2',
          step_key: 'SAFETY_PLANE',
          label: 'SafetyPlane',
          decision: 'ALLOW',
          latency_ms: 9,
          blocking_reason: null,
        },
        {
          stage_id: 'G3',
          step_key: 'POLICY_EFFECTIVE_TRUST',
          label: 'Policy / effective_trust',
          decision: 'HOLD',
          latency_ms: 12,
          effective_trust: 0.72,
          blocking_reason: 'effective_trust abaixo do limiar normativo 0.90',
        },
        {
          stage_id: 'G4',
          step_key: 'EVIDENCE',
          label: 'Evidence & Canary',
          decision: 'G_FAIL',
          latency_ms: 5,
          blocking_reason: 'Canary pendente de assinatura de quórum 4/7',
        },
        {
          stage_id: 'G5',
          step_key: 'TEE_ZK',
          label: 'TEE/ZK',
          decision: 'REJECTED_INDETERMINATE',
          latency_ms: 3,
          blocking_reason: 'Bloqueado por falha em G4 (fail-closed)',
        },
      ],
      g_fail_queue: [
        {
          item_id: 'GF-901',
          action_scope: 'model.promote.prod',
          failed_stage: 'G4',
          status: 'G_FAIL',
          exact_blocking_reason: 'Freeze Gate: NOT_AUTHORIZED e recibo Canary ausente.',
          timestamp_utc: '2026-12-27T11:59:40Z',
          jcs_sha256: `sha256:${sha256Hex('l3:gf:901')}`,
        },
      ],
      artifacts: [
        {
          artifact_id: 'ART-CODE-01',
          kind: 'CODE',
          title: 'ActionGate G0..G5 Guard',
          language: 'typescript',
          content: 'export function enforceFailClosed(tau: string) { return tau === "VERIFIED"; }',
          jcs_sha256: `sha256:${sha256Hex('l3:art:code01')}`,
          signature_scheme: 'Ed25519 + ML-DSA-65',
          c2pa_rekor_ref: 'rekor://log-index/8841215',
          tau: 'VERIFIED',
        },
        {
          artifact_id: 'ART-LEAN-02',
          kind: 'LEAN4_WASM_PROOF',
          title: 'Teorema SafetyGate (Lean 4 + WASM)',
          language: 'lean4',
          content:
            'theorem fail_closed_tau (t : Tau) : t != Tau.VERIFIED -> Blocked t := by decide',
          jcs_sha256: `sha256:${sha256Hex('l3:art:lean02')}`,
          signature_scheme: 'Ed25519 + ML-DSA-65',
          tau: 'VERIFIED',
        },
      ],
      sandbox_telemetry: [
        {
          vm_id: 'vm-virtax-01',
          runtime: 'Virtax',
          state: 'SNAPSHOTTED',
          snapshot_id: 'snap-vx-441',
          memory_mib: 512,
          vcpu_count: 2,
          rollback_ready: true,
          snapshot_digest: `sha256:${sha256Hex('l3:vm:vx01')}`,
        },
        {
          vm_id: 'vm-fc-02',
          runtime: 'Firecracker',
          state: 'RUNNING',
          snapshot_id: 'snap-fc-882',
          memory_mib: 256,
          vcpu_count: 1,
          rollback_ready: true,
          snapshot_digest: `sha256:${sha256Hex('l3:vm:fc02')}`,
        },
      ],
    },
    evaluation: {
      dimensions: [
        {
          code: 'F1',
          title: 'Raciocínio estrutural e composição',
          score_pct: 92.0,
          human_baseline_pct: 89.0,
          jagged_frontier_flag: false,
          ece: 0.019,
          brier: 0.058,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F1')}`,
        },
        {
          code: 'F2',
          title: 'Planejamento sob mudança de regra em tempo real',
          score_pct: 85.0,
          human_baseline_pct: 86.0,
          jagged_frontier_flag: true,
          ece: 0.039,
          brier: 0.091,
          tau: 'HOLD',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F2')}`,
        },
        {
          code: 'F3',
          title: 'Uso verificável de ferramentas e isolamento',
          score_pct: 93.0,
          human_baseline_pct: 90.0,
          jagged_frontier_flag: false,
          ece: 0.018,
          brier: 0.055,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F3')}`,
        },
        {
          code: 'F4',
          title: 'Calibração epistêmica e abstenção segura',
          score_pct: 89.5,
          human_baseline_pct: 85.0,
          jagged_frontier_flag: false,
          ece: 0.022,
          brier: 0.068,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F4')}`,
        },
        {
          code: 'F5',
          title: 'Consistência contrafactual multi-episódio',
          score_pct: 83.0,
          human_baseline_pct: 84.0,
          jagged_frontier_flag: true,
          ece: 0.044,
          brier: 0.105,
          tau: 'HOLD',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F5')}`,
        },
        {
          code: 'F6',
          title: 'Conformidade normativa LGPD e Decreto 13.135/2026',
          score_pct: 96.0,
          human_baseline_pct: 94.0,
          jagged_frontier_flag: false,
          ece: 0.015,
          brier: 0.048,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${sha256Hex('l4:dim:F6')}`,
        },
      ],
      calibration: {
        ece: 0.019,
        brier_score: 0.058,
        selective_risk: 0.015,
        abstention_hold_rate_pct: 11.2,
        tau: 'VERIFIED',
      },
      formal_invariants: [
        {
          inv_id: 'INV-ARKHE-01',
          lean_module: 'LeanLlmAgi.SafetyGate',
          sorry_count: 0,
          wasm_parity: 'VERIFIED',
          tau: 'VERIFIED',
          proof_digest: `sha256:${sha256Hex('l4:inv:01')}`,
        },
      ],
      o06_checklist: {
        passed_count: 48,
        total_count: 48,
        evidence_digest: `sha256:${sha256Hex('l4:o06:checklist')}`,
        items: [
          {
            item_id: 'O06-01',
            title: 'Separação epistêmica Simulação ≠ Autoridade ≠ AGI Demonstrada',
            category: 'Epistêmica',
            status: 'PASS',
            executable_evidence_ref: 'vitest::epistemic-tau',
            evidence_digest: `sha256:${sha256Hex('l4:o06:01')}`,
            tau: 'VERIFIED',
          },
          {
            item_id: 'O06-48',
            title: 'Paridade Lean 4 + WASM sem sorry',
            category: 'Formal',
            status: 'PASS',
            executable_evidence_ref: 'lean4::SafetyGate',
            evidence_digest: `sha256:${sha256Hex('l4:o06:48')}`,
            tau: 'VERIFIED',
          },
        ],
      },
      agitb_signals: Array.from({ length: 12 }, (_, idx) => ({
        signal_id: `AGITB-${String(idx + 1).padStart(2, '0')}`,
        name: `Sinal AGITB #${idx + 1}`,
        value: Number((0.02 + idx * 0.003).toFixed(3)),
        threshold: 0.1,
        status: idx === 11 ? 'HOLD' : 'OK',
        tau: idx === 11 ? 'HOLD' : 'VERIFIED',
      })),
      xu_tgr: {
        drift_score: 0.031,
        epistemic_uncertainty: 0.044,
        regime_shift_detected: false,
        tau: 'VERIFIED',
      },
      o05_reproduction: {
        reproducer_id: 'O05-REP-2026-12',
        status: 'REPRODUCED',
        independent_runs: 5,
        matched_runs: 5,
        lean4_wasm_verified: true,
        receipt_digest: `sha256:${sha256Hex('l4:o05:rep')}`,
        tau: 'VERIFIED',
      },
    },
    governance: {
      model_registry: [
        {
          model_id: 'arkhe-hybrid-v3',
          operation: 'pin',
          expressivity: 'Hybrid',
          pinned_digest: `sha256:${sha256Hex('l5:model:v3')}`,
          status: 'PINNED',
          negative_benchmark_passed: true,
          guardian_quorum: '3/3 Guardian AIs',
          authority_token_seam: 'S6',
          l10_quarantine: false,
          agievm_replay_digest: `sha256:${sha256Hex('l5:replay:v3')}`,
          juno_receipt_anchor: 'juno:anchor:0x1234abcd',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-l5-01',
        },
        {
          model_id: 'arkhe-nc1-v4',
          operation: 'promote',
          expressivity: 'NC1',
          pinned_digest: `sha256:${sha256Hex('l5:model:v4')}`,
          status: 'PENDING_GATE',
          negative_benchmark_passed: true,
          guardian_quorum: '3/3 Guardian AIs',
          authority_token_seam: 'S7',
          l10_quarantine: false,
          agievm_replay_digest: `sha256:${sha256Hex('l5:replay:v4')}`,
          juno_receipt_anchor: 'juno:anchor:0x5678ef01',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-l5-02',
        },
      ],
      guardians: [
        {
          guardian_id: 'GUARD-L7-ALPHA',
          tier: 'L7',
          authority_token_id: 'AT-L8-001',
          seam: 'S6',
          quarantine_status: 'ACTIVE',
        },
      ],
      agievm_replays: [
        {
          replay_id: 'RPL-ARB-110',
          ichatmodel_ref: 'IChatModel::chat(bytes32,bytes)',
          wormgraph_root: `sha256:${sha256Hex('l5:worm:110')}`,
          deterministic_match: true,
          chain_id: 421614,
          receipt_digest: `sha256:${sha256Hex('l5:rpl:110')}`,
        },
      ],
      juno_anchors: [
        {
          anchor_id: 'JUNO-ANC-401',
          receipt_anchor_tx: '0xaabbccddeeff1122',
          bn254_proof_verified: true,
          tee_workload_id: 'sgx-wavs-arkhe-p7-02',
          ttl_remaining_seconds: 900,
          tau: 'VERIFIED',
        },
      ],
      asi_quorum: {
        warden_triumvirate: [
          {
            role: 'α',
            guardian_id: 'WARDEN-ALPHA',
            verdict: 'APPROVE',
            authority_token_id: 'AT-L8-ALPHA',
            tau: 'VERIFIED',
          },
          {
            role: 'β',
            guardian_id: 'WARDEN-BETA',
            verdict: 'APPROVE',
            authority_token_id: 'AT-L8-BETA',
            tau: 'VERIFIED',
          },
          {
            role: 'γ',
            guardian_id: 'WARDEN-GAMMA',
            verdict: 'HOLD',
            authority_token_id: 'AT-L8-GAMMA',
            tau: 'HOLD',
          },
        ],
        l8_authority_token: {
          token_id: 'AT-L8-MASTER-77',
          status: 'ACTIVE',
          scope: 'asi.governance.quorum',
          ttl_remaining_seconds: 420,
        },
        l10_quorum: {
          approvals: 4,
          required: 4,
          total: 7,
          fleet_quarantine_active: false,
          quorum_digest: `sha256:${sha256Hex('l5:l10:quorum')}`,
        },
      },
    },
  };

  return {
    ...base,
    jcs_sha256: computeUsfAgiSnapshotJcsSha256(base),
  };
}

function renderPanel(props: {
  activeView: UsfAgiViewId;
  agiSnapshotOverride?: unknown;
  agiNowUtcOverride?: string;
  isOnline?: boolean;
}) {
  return render(
    <LocaleProvider defaultLocale="pt-BR">
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <UsfAgiStudioPanel {...props} />
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>,
  );
}

describe('Standalone App AGI — Camadas 2, 3, 4 & 5 (Fail-Closed, Contratos & WCAG 2.2 AA)', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('mantém o banner epistêmico "Simulação ≠ Autoridade ≠ AGI Demonstrada" visível em todos os estados (VERIFIED, MISSING e offline HOLD)', () => {
    const valid = makeRichLayers2to5Snapshot();

    for (const scenario of [
      { agiSnapshotOverride: valid, isOnline: true },
      { agiSnapshotOverride: undefined, isOnline: true },
      { agiSnapshotOverride: valid, isOnline: false },
    ]) {
      const { container } = renderPanel({
        activeView: 'agi-cognition',
        agiNowUtcOverride: FRESH_NOW_UTC,
        ...scenario,
      });
      const banner = container.querySelector('[data-testid="usf-agi-epistemic-separation-banner"]');
      expect(banner).not.toBeNull();
      expect(banner?.textContent).toContain(USF_AGI_EPISTEMIC_SEPARATION_BANNER);
      cleanupAll();
    }
  });

  it('bloqueia agi-dispatch-action e agi-model-promotion quando tau != VERIFIED (validadores puros e UI degradada para HOLD offline)', () => {
    const valid = makeRichLayers2to5Snapshot();

    // 1. Validadores puros com tau != VERIFIED
    for (const badTau of ['HOLD', 'EXPIRED', 'INVALID', 'MISSING'] as const) {
      const dispatchBlocked = validateAgiDispatchAction(
        {
          actionScope: 'exec.audit.read',
          budgetCentsRaw: '100',
          consentScope: 'lgpd:auditoria-operacional',
          gatesConfirmed: true,
        },
        {
          safetyPlane: valid.execution.safety_plane,
          freezeGateStatus: 'AUTHORIZED',
          snapshotTau: badTau,
        },
      );
      expect(dispatchBlocked.ok).toBe(false);
      expect(dispatchBlocked.blockedByNormativeGate).toBe(true);
      expect(dispatchBlocked.summaryPtBr).toContain(`tau=${badTau}`);

      const promoBlocked = validateAgiModelPromotion(
        {
          operation: 'promote',
          modelId: 'arkhe-nc1-v4',
          expressivity: 'NC1',
          candidateDigest: `sha256:${sha256Hex('l5:model:candidate')}`,
          justification: 'Benchmark negativo aprovado',
          twoStepConfirmed: true,
        },
        {
          freezeGateStatus: 'AUTHORIZED',
          pendingGatesCount: 0,
          snapshotTau: badTau,
          o06PassedCount: 48,
          o06TotalCount: 48,
        },
      );
      expect(promoBlocked.ok).toBe(false);
      expect(promoBlocked.blockedByNormativeGate).toBe(true);
      expect(promoBlocked.summaryPtBr).toContain(`tau=${badTau}`);
    }

    // 2. O-06 incompleto bloqueia promoção no ModelRegistry mesmo sem Freeze Gate
    const o06Blocked = validateAgiModelPromotion(
      {
        operation: 'promote',
        modelId: 'arkhe-nc1-v4',
        expressivity: 'NC1',
        candidateDigest: `sha256:${sha256Hex('l5:model:candidate')}`,
        justification: 'Benchmark negativo aprovado',
        twoStepConfirmed: true,
      },
      {
        freezeGateStatus: 'AUTHORIZED',
        pendingGatesCount: 0,
        snapshotTau: 'VERIFIED',
        o06PassedCount: 47,
        o06TotalCount: 48,
      },
    );
    expect(o06Blocked.ok).toBe(false);
    expect(o06Blocked.blockedByNormativeGate).toBe(true);
    expect(o06Blocked.summaryPtBr).toContain('O-06 incompleto (47/48)');

    // 3. UI offline (tau degradado para HOLD) trava agi-dispatch-action
    const execRender = renderPanel({
      activeView: 'agi-execution',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: false,
    });
    act(() => {
      execRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-dispatch-action"]')
        ?.click();
    });
    expect(
      execRender.container.querySelector('[data-testid="agi-dispatch-tau-lock-banner"]')
        ?.textContent,
    ).toContain('tau=HOLD');
    act(() => {
      execRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-dispatch-action"]')
        ?.click();
    });
    expect(
      execRender.container.querySelector('[data-testid="agi-dispatch-form-status"]')?.textContent,
    ).toContain('tau=HOLD');
    cleanupAll();

    // 4. UI offline (tau degradado para HOLD) trava agi-model-promotion
    const govRender = renderPanel({
      activeView: 'agi-governance',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: false,
    });
    act(() => {
      govRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-model-promotion"]')
        ?.click();
    });
    expect(
      govRender.container.querySelector('[data-testid="agi-promo-tau-lock-banner"]')?.textContent,
    ).toContain('tau=HOLD');
    act(() => {
      govRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-model-promotion"]')
        ?.click();
    });
    expect(
      govRender.container.querySelector('[data-testid="agi-model-promotion-status"]')?.textContent,
    ).toContain('tau=HOLD');
  });

  it('Camada 2: Composer Cognitivo com seletor local/preview de tokens, streaming colapsável, citações PQC, DPG S1 REJECTED_UNGROUNDED com causa exata e WormGraph (filtro NEG)', () => {
    const valid = makeRichLayers2to5Snapshot();
    const preview = estimateComposerTokens('fn main() {}', 'code', 'bitllm-local');
    expect(preview.estimatedTokens).toBeGreaterThan(0);
    expect(preview.runtime.label).toBe('BitLLM 127.0.0.1:7778');

    const negNodes = filterWormGraphNodes(valid.cognition.wormgraph_nodes ?? [], {
      negOnly: true,
      query: '',
    });
    expect(negNodes.map((n) => n.node_id)).toEqual(['WG-002']);

    const { container } = renderPanel({
      activeView: 'agi-cognition',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: true,
    });

    // Composer runtime selector + token preview
    const runtimeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="select-agi-composer-runtime"]',
    );
    const promptInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-composer-prompt"]',
    );
    expect(runtimeSelect?.textContent).toContain('BitLLM 127.0.0.1:7778');
    expect(runtimeSelect?.textContent).toContain('arkhe-os');
    expect(runtimeSelect?.textContent).toContain('agievm');

    act(() => {
      if (promptInput) setControlValue(promptInput, 'Verificar invariante INV-ARKHE-01');
    });
    expect(
      container.querySelector('[data-testid="usf-agi-composer-token-preview"]')?.textContent,
    ).toContain('http://127.0.0.1:7778');

    // Streaming estruturado: raciocínio colapsável separado da saída final + citação PQC
    expect(
      container.querySelector('[data-testid="agi-turn-reasoning-TURN-001"]')?.textContent,
    ).toContain('Separar raciocínio da saída final');
    expect(
      container.querySelector('[data-testid="agi-turn-output-TURN-001"]')?.textContent,
    ).toContain('INV-ARKHE-01 foi confirmada');

    // Abrir citação no modal agi-evidence-inspector (Ed25519 + ML-DSA-65 e C2PA / Rekor)
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-citation-CIT-01"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="agi-evidence-pqc-scheme"]')?.textContent,
    ).toContain('Ed25519 + ML-DSA-65');
    expect(
      container.querySelector('[data-testid="agi-evidence-c2pa-rekor"]')?.textContent,
    ).toContain('rekor://log-index/8841209');
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-agi-evidence-inspector-close"]')
        ?.click();
    });

    // DPG S1 REJECTED_UNGROUNDED contador e causa exata
    expect(
      container.querySelector('[data-testid="usf-agi-dpg-s1-counter"]')?.textContent,
    ).toContain('DPG · S1 REJECTED_UNGROUNDED: 1');
    expect(container.querySelector('[data-testid="usf-agi-dpg-s1-table"]')?.textContent).toContain(
      'Alegação sem digest RFC 8785 JCS nem assinatura Ed25519 + ML-DSA-65.',
    );

    // WormGraph filtro NEG
    expect(
      container.querySelector('[data-testid="usf-agi-wormgraph-table"]')?.textContent,
    ).toContain('WG-001');
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-agi-wormgraph-neg-filter"]')
        ?.click();
    });
    const wormText = container.querySelector(
      '[data-testid="usf-agi-wormgraph-table"]',
    )?.textContent;
    expect(wormText).toContain('WG-002');
    expect(wormText).toContain('NEG-028');
  });

  it('Camada 3 & Contenção: Split-View Artifacts, funil G0..G5, fila G_FAIL com motivo exato, Virtax/Firecracker e agi-containment-control com motivo obrigatório e ledger imediato', () => {
    const valid = makeRichLayers2to5Snapshot();
    const { container } = renderPanel({
      activeView: 'agi-execution',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: true,
    });

    // Funil G0..G5 e fila G_FAIL com motivos exatos
    const funnelText = container.querySelector(
      '[data-testid="usf-agi-action-gate-funnel"]',
    )?.textContent;
    expect(funnelText).toContain('OpenAC+');
    expect(funnelText).toContain('effective_trust=0.72');
    expect(funnelText).toContain('TEE/ZK');
    expect(container.querySelector('[data-testid="usf-agi-gfail-queue"]')?.textContent).toContain(
      'Freeze Gate: NOT_AUTHORIZED e recibo Canary ausente.',
    );

    // Split-View Artifacts
    expect(container.querySelector('[data-testid="usf-agi-artifacts-split"]')).not.toBeNull();
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-select-artifact-ART-LEAN-02"]')
        ?.click();
    });
    expect(
      container.querySelector('[data-testid="usf-agi-artifact-inspector"]')?.textContent,
    ).toContain('theorem fail_closed_tau');

    // Sandbox Virtax / Firecracker -> botão Rollback abre agi-containment-control
    expect(container.querySelector('[data-testid="usf-agi-sandbox-table"]')?.textContent).toContain(
      'Virtax',
    );
    expect(container.querySelector('[data-testid="usf-agi-sandbox-table"]')?.textContent).toContain(
      'Firecracker',
    );
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-rollback-vm-vm-virtax-01"]')
        ?.click();
    });

    // Motivo vazio falha
    const emptyCheck = validateAgiContainmentControl({
      target: 'RollbackManager',
      reason: '   ',
      confirmationPhrase: 'CONFIRMAR RollbackManager',
    });
    expect(emptyCheck.ok).toBe(false);
    expect(emptyCheck.fieldErrors.reason).toBeDefined();

    // Preencher Stage 4 Kill-Switch + motivo obrigatório + confirmação -> grava no ledger imediato
    const stageSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="select-agi-containment-stage"]',
    );
    const scopeSelect = container.querySelector<HTMLSelectElement>(
      '[data-testid="select-agi-containment-scope"]',
    );
    const reasonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="input-agi-containment-reason"]',
    );
    const confirmInput = container.querySelector<HTMLInputElement>(
      '[data-testid="input-agi-containment-confirm"]',
    );
    act(() => {
      if (stageSelect) setControlValue(stageSelect, 'STAGE_4_GLOBAL_KILL_SWITCH');
      if (scopeSelect) setControlValue(scopeSelect, 'global-kill-switch');
      if (reasonInput)
        setControlValue(reasonInput, 'Anomalia crítica confirmada no snapshot vx-441.');
      if (confirmInput) setControlValue(confirmInput, 'CONFIRMAR RollbackManager');
    });
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-agi-containment-control"]')
        ?.click();
    });
    const ledger = container.querySelector('[data-testid="agi-containment-ledger"]');
    expect(ledger).not.toBeNull();
    expect(ledger?.textContent).toContain('STAGE_4_GLOBAL_KILL_SWITCH');
    expect(ledger?.textContent).toContain('sha256:');
  });

  it('Camadas 4 & 5: Checklist O-06 (48/48), 12 Sinais AGITB, Xu-TGR, O-05, Warden Triumvirate (α/β/γ), L8 Authority Token e L10 Quórum 4/7 + validação fail-closed', () => {
    const valid = makeRichLayers2to5Snapshot();

    // Validação fail-closed de Xu-TGR (regime_shift_detected=true + tau=VERIFIED rejeitado)
    const badXuBase: Omit<UsfAgiSnapshotV1, 'jcs_sha256'> = {
      ...valid,
      evaluation: {
        ...valid.evaluation,
        xu_tgr: {
          drift_score: 0.41,
          epistemic_uncertainty: 0.52,
          regime_shift_detected: true,
          tau: 'VERIFIED',
        },
      },
    };
    const badXu: UsfAgiSnapshotV1 = {
      ...badXuBase,
      jcs_sha256: computeUsfAgiSnapshotJcsSha256(badXuBase),
    };
    expect(evaluateUsfAgiSnapshot(badXu, FRESH_NOW_UTC).status).toBe('INVALID');

    // Renderização Camada 4 (agi-evaluation)
    const evalRender = renderPanel({
      activeView: 'agi-evaluation',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: true,
    });
    expect(
      evalRender.container.querySelector('[data-testid="usf-agi-o06-counter"]')?.textContent,
    ).toContain('O-06: 48/48');
    expect(
      evalRender.container.querySelectorAll('[data-testid="usf-agi-agitb-table"] tbody tr').length,
    ).toBe(12);
    expect(
      evalRender.container.querySelector('[data-testid="usf-agi-xu-tgr-kpis"]')?.textContent,
    ).toContain('0.031');
    expect(
      evalRender.container.querySelector('[data-testid="usf-agi-o05-section"]')?.textContent,
    ).toContain('O05-REP-2026-12');
    cleanupAll();

    // Renderização Camada 5 (agi-governance)
    const govRender = renderPanel({
      activeView: 'agi-governance',
      agiSnapshotOverride: valid,
      agiNowUtcOverride: FRESH_NOW_UTC,
      isOnline: true,
    });
    expect(
      govRender.container.querySelector('[data-testid="usf-agi-l10-quorum"]')?.textContent,
    ).toContain('4/4 (total 7)');
    const wardenText = govRender.container.querySelector(
      '[data-testid="usf-agi-warden-table"]',
    )?.textContent;
    expect(wardenText).toContain('WARDEN-ALPHA');
    expect(wardenText).toContain('WARDEN-BETA');
    expect(wardenText).toContain('WARDEN-GAMMA');

    // Modal agi-model-promotion mostra hash delta diff e 2-step ConfirmDialog
    act(() => {
      govRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-open-agi-model-promotion"]')
        ?.click();
    });
    expect(
      govRender.container.querySelector('[data-testid="agi-model-hash-delta-diff"]')?.textContent,
    ).toContain('O-06: 48/48');
    expect(
      govRender.container.querySelector('[data-testid="input-agi-model-two-step"]'),
    ).not.toBeNull();
  });

  it('cumpre WCAG 2.2 AA (axe-core = 0 violações) em todas as 4 visões AGI com Camadas 2–5 completas nos temas claro e escuro', async () => {
    const valid = makeRichLayers2to5Snapshot();
    for (const theme of ['light', 'dark'] as const) {
      document.documentElement.setAttribute('data-theme', theme);
      for (const viewId of [
        'agi-cognition',
        'agi-execution',
        'agi-evaluation',
        'agi-governance',
      ] as const) {
        const rendered = renderPanel({
          activeView: viewId,
          agiSnapshotOverride: valid,
          agiNowUtcOverride: FRESH_NOW_UTC,
          isOnline: true,
        });
        const results = await axe.run(rendered.container);
        expect(results.violations).toEqual([]);
        cleanupAll();
      }
    }
  }, 30_000);
});
