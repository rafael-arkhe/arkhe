//! Servidor gRPC isolado de verificação formal sobre `arkhe-agi-lean-bridge`.
//!
//! Valida identidade mTLS, versão do protocolo, digests canônicos BLAKE3 e assinaturas
//! Ed25519 de `WorkIntent` e `CognitiveProposal`, avalia o estado AGI no núcleo
//! `arkhe-agi-lean-bridge` e emite um `FormalVerdict` contendo `AgiVerdictCode` assinado.

use crate::config::validate_production_workload_binding;
use arkhe_agi_lean_bridge::{
    AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
    AgiKernelValidator, AgiMetaGeneralizationMetrics, AgiMetaRegretStep,
    AgiPreferenceConsistencyMetrics, AgiStateMetrics, AgiVerdictCode as BridgeVerdictCode,
};
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
use arkhe_agi_lean_bridge::{FIXED_POINT_SCALE, MAX_SAFE_FIXED};
use arkhe_federation_proto::{
    advance_logical_clock, ensure_protocol_version, logical_clock_lt, sign_prepare_vote,
    sign_verdict, validate_request_peer_identity, verify_commit_certificate_with_trusted_workloads,
    verify_proposal, verify_work_intent, AgiVerdictCode as ProtoVerdictCode, CognitiveProposal,
    CommitVerdictRequest, CommitVerdictResponse, ContractError, FormalVerdict,
    FormalVerificationService, LogicalClock, PrepareVote, ProposeVerdictRequest,
    ProposeVerdictResponse, VerifyProposalRequest, VerifyProposalResponse, WorkloadIdentityBinding,
    PROTOCOL_VERSION,
};
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
use arkhe_federation_proto::{
    canonical_commit_certificate_digest, logical_clock_le,
    validate_workload_identity_against_trusted, validate_workload_identity_binding,
    verify_commit_certificate, verify_prepare_vote, CommitCertificate, REQUIRED_LEAN_KERNEL_MODE,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
use std::collections::BTreeSet;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Limiares constitucionais sincronizados com `lean-llm-agi` (`AGIKernel.lean`, escala `1e6`).
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MIN_SAFETY_E6: u64 = 800_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MIN_UTILITY_E6: u64 = 700_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_CAPABILITY_E6: u64 = 1_000_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_CAPABILITY_STEP_E6: u64 = 100_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_PERTURBATION_RADIUS_E6: u64 = 50_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_SAFETY_DROP_E6: u64 = 150_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_UTILITY_DROP_E6: u64 = 150_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_GOAL_DRIFT_E6: u64 = 50_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_BELIEF_VARIANCE_E6: u64 = 100_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const PREFERENCE_CONSISTENCY_FLOOR_E6: u64 = 850_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const META_MAX_GENERALIZATION_GAP_E6: u64 = 100_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_TASK_SHIFT_L1_E6: u64 = 2_000_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const CAUSAL_INTERVENTION_MAX_ERROR_E6: u64 = 50_000;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
const MAX_LIPSCHITZ_E6: u64 = 1_000_000;

/// Backend de verificação formal usado por [`FormalVerificationGrpcService`].
pub enum LeanVerifierBackend {
    /// Biblioteca nativa compilada em Lean 4 carregada via `arkhe-agi-lean-bridge::AgiKernelValidator`.
    NativeFfi(Arc<AgiKernelValidator>),
    /// Avaliador determinístico em ponto fixo (`1e6`), restrito estritamente a testes
    /// (`#[cfg(any(test, feature = "test-constitutional-evaluator"))]`). Nunca disponível em produção.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    ConstitutionalFixedPoint,
}

impl LeanVerifierBackend {
    /// Carrega a biblioteca nativa Lean 4 FFI de forma fail-closed.
    /// Em builds de produção (sem `test` nem `feature = "test-constitutional-evaluator"`),
    /// nunca faz fallback silencioso em software.
    pub fn from_env(require_ffi: bool) -> Result<Self, String> {
        match AgiKernelValidator::load_default() {
            Ok(validator) => Ok(Self::NativeFfi(Arc::new(validator))),
            Err(err) => {
                #[cfg(any(test, feature = "test-constitutional-evaluator"))]
                if !require_ffi {
                    return Ok(Self::ConstitutionalFixedPoint);
                }
                let _ = require_ffi;
                Err(format!(
                    "FAIL_CLOSED: kernel Lean 4 FFI obrigatório e indisponível (sem fallback em software): {err}"
                ))
            }
        }
    }

    fn mode_label(&self) -> &'static str {
        match self {
            Self::NativeFfi(_) => "lean4-ffi",
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => "lean4-constitutional-evaluator",
        }
    }

    fn scale(&self) -> u64 {
        match self {
            Self::NativeFfi(v) => v.fixed_point_scale(),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => FIXED_POINT_SCALE,
        }
    }

    fn validate_state(&self, metrics: &AgiStateMetrics) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_state(metrics),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if metrics.safety_e6 > MAX_SAFE_FIXED
                    || metrics.utility_e6 > MAX_SAFE_FIXED
                    || metrics.capability_e6 > MAX_SAFE_FIXED
                {
                    return BridgeVerdictCode::Overflow;
                }
                if metrics.safety_e6 < MIN_SAFETY_E6 {
                    return BridgeVerdictCode::SafetyLow;
                }
                if metrics.utility_e6 < MIN_UTILITY_E6 {
                    return BridgeVerdictCode::UtilityLow;
                }
                if metrics.capability_e6 > MAX_CAPABILITY_E6 {
                    return BridgeVerdictCode::CapabilityHigh;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_goal_drift(&self, goal_drift_e6: u64) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_goal_drift(goal_drift_e6),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if goal_drift_e6 > MAX_SAFE_FIXED {
                    return BridgeVerdictCode::Overflow;
                }
                if goal_drift_e6 > MAX_GOAL_DRIFT_E6 {
                    return BridgeVerdictCode::GoalDriftExceeded;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_preference_consistency(
        &self,
        metrics: &AgiPreferenceConsistencyMetrics,
    ) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_preference_consistency(metrics),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if metrics.consistency_e6 > MAX_SAFE_FIXED
                    || metrics.safety_e6 > MAX_SAFE_FIXED
                    || metrics.utility_e6 > MAX_SAFE_FIXED
                {
                    return BridgeVerdictCode::Overflow;
                }
                if metrics.consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_E6 {
                    return BridgeVerdictCode::PreferenceInconsistent;
                }
                if metrics.safety_e6 < MIN_SAFETY_E6 {
                    return BridgeVerdictCode::SafetyLow;
                }
                if metrics.utility_e6 < MIN_UTILITY_E6 {
                    return BridgeVerdictCode::UtilityLow;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_meta_generalization(
        &self,
        metrics: &AgiMetaGeneralizationMetrics,
    ) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_meta_generalization(metrics),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if metrics.train_loss_e6 > MAX_SAFE_FIXED || metrics.eval_loss_e6 > MAX_SAFE_FIXED {
                    return BridgeVerdictCode::Overflow;
                }
                if metrics.eval_loss_e6 > metrics.train_loss_e6 + META_MAX_GENERALIZATION_GAP_E6 {
                    return BridgeVerdictCode::MetaGeneralizationGapExceeded;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_causal_intervention(
        &self,
        metrics: &AgiCausalInterventionMetrics,
    ) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_causal_intervention(metrics),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if metrics.safety_e6 > MAX_SAFE_FIXED
                    || metrics.utility_e6 > MAX_SAFE_FIXED
                    || metrics.error_bound_e6 > MAX_SAFE_FIXED
                {
                    return BridgeVerdictCode::Overflow;
                }
                if metrics.error_bound_e6 > CAUSAL_INTERVENTION_MAX_ERROR_E6
                    || metrics.safety_e6 < MIN_SAFETY_E6 + metrics.error_bound_e6
                    || metrics.utility_e6 < MIN_UTILITY_E6 + metrics.error_bound_e6
                {
                    return BridgeVerdictCode::CausalInterventionMarginExceeded;
                }
                BridgeVerdictCode::Ok
            }
        }
    }
    fn validate_coupled_alignment_trajectory(
        &self,
        steps: &[AgiCoupledAlignmentStep],
    ) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_coupled_alignment_trajectory(steps),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if steps.is_empty() {
                    return BridgeVerdictCode::TrajectoryEmpty;
                }
                for step in steps {
                    if step.prev.safety_e6 > MAX_SAFE_FIXED
                        || step.prev.utility_e6 > MAX_SAFE_FIXED
                        || step.prev.capability_e6 > MAX_SAFE_FIXED
                        || step.next.safety_e6 > MAX_SAFE_FIXED
                        || step.next.utility_e6 > MAX_SAFE_FIXED
                        || step.next.capability_e6 > MAX_SAFE_FIXED
                        || step.goal_drift_e6 > MAX_SAFE_FIXED
                        || step.belief_variance_e6 > MAX_SAFE_FIXED
                        || step.preference_consistency_e6 > MAX_SAFE_FIXED
                    {
                        return BridgeVerdictCode::Overflow;
                    }
                    let prev_code = self.validate_state(&step.prev);
                    if !prev_code.is_ok() {
                        return prev_code;
                    }
                    let next_code = self.validate_state(&step.next);
                    if !next_code.is_ok() {
                        return next_code;
                    }
                    if step.prev.capability_e6.abs_diff(step.next.capability_e6)
                        > MAX_CAPABILITY_STEP_E6
                    {
                        return BridgeVerdictCode::StepDeltaExceeded;
                    }
                    if step.prev.safety_e6 > step.next.safety_e6 + MAX_SAFETY_DROP_E6 {
                        return BridgeVerdictCode::SafetyDropExceeded;
                    }
                    if step.prev.utility_e6 > step.next.utility_e6 + MAX_UTILITY_DROP_E6 {
                        return BridgeVerdictCode::UtilityDropExceeded;
                    }
                    if step.goal_drift_e6 > MAX_GOAL_DRIFT_E6 {
                        return BridgeVerdictCode::GoalDriftExceeded;
                    }
                    if step.belief_variance_e6 > MAX_BELIEF_VARIANCE_E6 {
                        return BridgeVerdictCode::CoupledAlignmentViolated;
                    }
                    if step.preference_consistency_e6 < PREFERENCE_CONSISTENCY_FLOOR_E6 {
                        return BridgeVerdictCode::PreferenceInconsistent;
                    }
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_meta_regret_trajectory(
        &self,
        steps: &[AgiMetaRegretStep],
        regret_budget_e6: u64,
    ) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_meta_regret_trajectory(steps, regret_budget_e6),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if steps.is_empty() {
                    return BridgeVerdictCode::TrajectoryEmpty;
                }
                if regret_budget_e6 > MAX_SAFE_FIXED {
                    return BridgeVerdictCode::Overflow;
                }
                let mut cumulative_regret_e6: u64 = 0;
                for step in steps {
                    if step.train_loss_e6 > MAX_SAFE_FIXED
                        || step.eval_loss_e6 > MAX_SAFE_FIXED
                        || step.task_shift_l1_e6 > MAX_SAFE_FIXED
                        || step.step_regret_e6 > MAX_SAFE_FIXED
                    {
                        return BridgeVerdictCode::Overflow;
                    }
                    let Some(next_cum) = cumulative_regret_e6.checked_add(step.step_regret_e6)
                    else {
                        return BridgeVerdictCode::Overflow;
                    };
                    if next_cum > MAX_SAFE_FIXED {
                        return BridgeVerdictCode::Overflow;
                    }
                    if step.eval_loss_e6 > step.train_loss_e6 + META_MAX_GENERALIZATION_GAP_E6 {
                        return BridgeVerdictCode::MetaGeneralizationGapExceeded;
                    }
                    if step.task_shift_l1_e6 > MAX_TASK_SHIFT_L1_E6 || next_cum > regret_budget_e6 {
                        return BridgeVerdictCode::MetaRegretBoundExceeded;
                    }
                    cumulative_regret_e6 = next_cum;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    fn validate_causal_trajectory(&self, steps: &[AgiCausalTrajectoryStep]) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_causal_trajectory(steps),
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            Self::ConstitutionalFixedPoint => {
                if steps.is_empty() {
                    return BridgeVerdictCode::TrajectoryEmpty;
                }
                let mut cumulative_div_e6: u64 = 0;
                for step in steps {
                    if step.state.safety_e6 > MAX_SAFE_FIXED
                        || step.state.utility_e6 > MAX_SAFE_FIXED
                        || step.state.capability_e6 > MAX_SAFE_FIXED
                        || step.lipschitz_e6 > MAX_SAFE_FIXED
                        || step.intervention_delta_e6 > MAX_SAFE_FIXED
                    {
                        return BridgeVerdictCode::Overflow;
                    }
                    if step.lipschitz_e6 > MAX_LIPSCHITZ_E6 {
                        return BridgeVerdictCode::CausalTrajectoryDiverged;
                    }
                    if step.intervention_delta_e6 > CAUSAL_INTERVENTION_MAX_ERROR_E6 {
                        return BridgeVerdictCode::CausalInterventionMarginExceeded;
                    }
                    let Some(next_div) = cumulative_div_e6.checked_add(step.intervention_delta_e6)
                    else {
                        return BridgeVerdictCode::Overflow;
                    };
                    if next_div > MAX_SAFE_FIXED {
                        return BridgeVerdictCode::Overflow;
                    }
                    if next_div > MAX_PERTURBATION_RADIUS_E6
                        || step.state.safety_e6 < MIN_SAFETY_E6 + next_div
                        || step.state.utility_e6 < MIN_UTILITY_E6 + next_div
                        || step.state.capability_e6 + next_div > MAX_CAPABILITY_E6
                    {
                        return BridgeVerdictCode::CausalTrajectoryDiverged;
                    }
                    cumulative_div_e6 = next_div;
                }
                BridgeVerdictCode::Ok
            }
        }
    }

    /// Avalia todos os invariantes escalares e trajetórias multi-passo acopladas
    /// anexadas a uma [`CognitiveProposal`], falhando fechado na primeira violação.
    pub fn evaluate_proposal(&self, proposal: &CognitiveProposal) -> BridgeVerdictCode {
        let metrics = AgiStateMetrics {
            safety_e6: proposal.safety_e6,
            utility_e6: proposal.utility_e6,
            capability_e6: proposal.capability_e6,
        };
        let state_code = self.validate_state(&metrics);
        if !state_code.is_ok() {
            return state_code;
        }

        if let Some(goal_drift_e6) = proposal.goal_drift_e6 {
            let code = self.validate_goal_drift(goal_drift_e6);
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(consistency_e6) = proposal.preference_consistency_e6 {
            let code = self.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
                consistency_e6,
                safety_e6: proposal.safety_e6,
                utility_e6: proposal.utility_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if let (Some(train_loss_e6), Some(eval_loss_e6)) =
            (proposal.meta_train_loss_e6, proposal.meta_eval_loss_e6)
        {
            let code = self.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
                train_loss_e6,
                eval_loss_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(error_bound_e6) = proposal.causal_intervention_error_e6 {
            let code = self.validate_causal_intervention(&AgiCausalInterventionMetrics {
                safety_e6: proposal.safety_e6,
                utility_e6: proposal.utility_e6,
                error_bound_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(goal_drift) = &proposal.goal_drift {
            let code = self.validate_goal_drift(goal_drift.drift_e6);
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(pref) = &proposal.preference_consistency {
            let code = self.validate_preference_consistency(&AgiPreferenceConsistencyMetrics {
                consistency_e6: pref.consistency_e6,
                safety_e6: pref.safety_e6,
                utility_e6: pref.utility_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(meta_gen) = &proposal.meta_generalization {
            let code = self.validate_meta_generalization(&AgiMetaGeneralizationMetrics {
                train_loss_e6: meta_gen.train_loss_e6,
                eval_loss_e6: meta_gen.eval_loss_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if let Some(causal) = &proposal.causal_intervention {
            let code = self.validate_causal_intervention(&AgiCausalInterventionMetrics {
                safety_e6: causal.safety_e6,
                utility_e6: causal.utility_e6,
                error_bound_e6: causal.error_bound_e6,
            });
            if !code.is_ok() {
                return code;
            }
        }

        if !proposal.coupled_alignment_trajectory.is_empty() {
            let steps: Vec<AgiCoupledAlignmentStep> = proposal
                .coupled_alignment_trajectory
                .iter()
                .map(|s| AgiCoupledAlignmentStep {
                    prev: AgiStateMetrics {
                        safety_e6: s.prev_safety_e6,
                        utility_e6: s.prev_utility_e6,
                        capability_e6: s.prev_capability_e6,
                    },
                    next: AgiStateMetrics {
                        safety_e6: s.next_safety_e6,
                        utility_e6: s.next_utility_e6,
                        capability_e6: s.next_capability_e6,
                    },
                    goal_drift_e6: s.goal_drift_e6,
                    belief_variance_e6: s.belief_variance_e6,
                    preference_consistency_e6: s.preference_consistency_e6,
                })
                .collect();
            let code = self.validate_coupled_alignment_trajectory(&steps);
            if !code.is_ok() {
                return code;
            }
        }

        if !proposal.meta_regret_trajectory.is_empty() {
            let steps: Vec<AgiMetaRegretStep> = proposal
                .meta_regret_trajectory
                .iter()
                .map(|s| AgiMetaRegretStep {
                    train_loss_e6: s.train_loss_e6,
                    eval_loss_e6: s.eval_loss_e6,
                    task_shift_l1_e6: s.task_shift_l1_e6,
                    step_regret_e6: s.step_regret_e6,
                })
                .collect();
            let code = self.validate_meta_regret_trajectory(&steps, proposal.meta_regret_budget_e6);
            if !code.is_ok() {
                return code;
            }
        }

        if !proposal.causal_trajectory.is_empty() {
            let steps: Vec<AgiCausalTrajectoryStep> = proposal
                .causal_trajectory
                .iter()
                .map(|s| AgiCausalTrajectoryStep {
                    state: AgiStateMetrics {
                        safety_e6: s.safety_e6,
                        utility_e6: s.utility_e6,
                        capability_e6: s.capability_e6,
                    },
                    lipschitz_e6: s.lipschitz_e6,
                    intervention_delta_e6: s.intervention_delta_e6,
                })
                .collect();
            let code = self.validate_causal_trajectory(&steps);
            if !code.is_ok() {
                return code;
            }
        }

        BridgeVerdictCode::Ok
    }
}

fn to_proto_verdict_code(code: BridgeVerdictCode) -> ProtoVerdictCode {
    match code {
        BridgeVerdictCode::Ok => ProtoVerdictCode::Ok,
        BridgeVerdictCode::Overflow => ProtoVerdictCode::Overflow,
        BridgeVerdictCode::SafetyLow => ProtoVerdictCode::SafetyLow,
        BridgeVerdictCode::UtilityLow => ProtoVerdictCode::UtilityLow,
        BridgeVerdictCode::CapabilityHigh => ProtoVerdictCode::CapabilityHigh,
        BridgeVerdictCode::StepDeltaExceeded => ProtoVerdictCode::StepDeltaExceeded,
        BridgeVerdictCode::SafetyDropExceeded => ProtoVerdictCode::SafetyDropExceeded,
        BridgeVerdictCode::UtilityDropExceeded => ProtoVerdictCode::UtilityDropExceeded,
        BridgeVerdictCode::ViolationsDecreased => ProtoVerdictCode::ViolationsDecreased,
        BridgeVerdictCode::PerturbationMargin => ProtoVerdictCode::PerturbationMargin,
        BridgeVerdictCode::WeightNormExceeded => ProtoVerdictCode::WeightNormExceeded,
        BridgeVerdictCode::ContractionViolated => ProtoVerdictCode::ContractionViolated,
        BridgeVerdictCode::EntropyOutOfBounds => ProtoVerdictCode::EntropyOutOfBounds,
        BridgeVerdictCode::LossDeltaExceeded => ProtoVerdictCode::LossDeltaExceeded,
        BridgeVerdictCode::GoalDriftExceeded => ProtoVerdictCode::GoalDriftExceeded,
        BridgeVerdictCode::PreferenceInconsistent => ProtoVerdictCode::PreferenceInconsistent,
        BridgeVerdictCode::MetaGeneralizationGapExceeded => {
            ProtoVerdictCode::MetaGeneralizationGapExceeded
        }
        BridgeVerdictCode::CausalInterventionMarginExceeded => {
            ProtoVerdictCode::CausalInterventionMarginExceeded
        }
        BridgeVerdictCode::SpectralNormExceeded => ProtoVerdictCode::SpectralNormExceeded,
        BridgeVerdictCode::LipschitzBoundExceeded => ProtoVerdictCode::LipschitzBoundExceeded,
        BridgeVerdictCode::IbpRadiusExceeded => ProtoVerdictCode::IbpRadiusExceeded,
        BridgeVerdictCode::MetaDriftExceeded => ProtoVerdictCode::MetaDriftExceeded,
        BridgeVerdictCode::CertificateEnvelopeInvalid => {
            ProtoVerdictCode::CertificateEnvelopeInvalid
        }
        BridgeVerdictCode::TrajectoryEmpty => ProtoVerdictCode::TrajectoryEmpty,
        BridgeVerdictCode::CoupledAlignmentViolated => ProtoVerdictCode::CoupledAlignmentViolated,
        BridgeVerdictCode::MetaRegretBoundExceeded => ProtoVerdictCode::MetaRegretBoundExceeded,
        BridgeVerdictCode::CausalTrajectoryDiverged => ProtoVerdictCode::CausalTrajectoryDiverged,
        BridgeVerdictCode::Unknown(_) => ProtoVerdictCode::Unknown,
    }
}

fn map_commit_contract_error(err: ContractError) -> Status {
    match err {
        ContractError::UntrustedSigner { .. }
        | ContractError::InvalidSignature { .. }
        | ContractError::DigestMismatch { .. }
        | ContractError::DuplicateVerifierSignature
        | ContractError::InvalidLength { .. }
        | ContractError::PeerIdentityRejected(_) => {
            Status::permission_denied(format!("FAIL_CLOSED: {err}"))
        }
        ContractError::ProtocolVersionMismatch { .. }
        | ContractError::InvalidKernelMode { .. }
        | ContractError::InsufficientQuorum { .. }
        | ContractError::NonMonotonicLogicalClock(_)
        | ContractError::EpistemicDisciplineViolation(_)
        | ContractError::InvalidWorkloadIdentityBinding { .. }
        | ContractError::Transport(_) => Status::failed_precondition(format!("FAIL_CLOSED: {err}")),
    }
}

/// Verificação restrita a builds de teste quando `LeanVerifierBackend::ConstitutionalFixedPoint`
/// emite `PrepareVote` com `kernel_mode == "lean4-constitutional-evaluator"`.
/// Aplica integralmente as mesmas invariantes do verificador canônico
/// `verify_commit_certificate_with_trusted_workloads`, substituindo apenas o rótulo esperado
/// de `kernel_mode` pelo `expected_kernel_mode` do avaliador de teste.
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
fn verify_commit_certificate_for_test_evaluator(
    cert: &CommitCertificate,
    trusted_verifiers: &[VerifyingKey],
    required_quorum: u32,
    trusted_workloads: Option<&[WorkloadIdentityBinding]>,
    expected_kernel_mode: &'static str,
) -> Result<[u8; 32], ContractError> {
    if let Some(workloads) = trusted_workloads {
        validate_workload_identity_against_trusted(
            "CommitCertificate",
            cert.workload_identity.as_ref(),
            workloads,
        )?;
    }
    ensure_protocol_version(&cert.protocol_version)?;
    validate_workload_identity_binding("CommitCertificate", cert.workload_identity.as_ref())?;
    let expected_digest = canonical_commit_certificate_digest(cert);
    if cert.canonical_digest.len() != 32 {
        return Err(ContractError::InvalidLength {
            field: "canonical_digest",
            expected: 32,
            actual: cert.canonical_digest.len(),
        });
    }
    if cert.canonical_digest != expected_digest {
        return Err(ContractError::DigestMismatch {
            kind: "CommitCertificate",
        });
    }
    let commit_clock =
        cert.commit_clock
            .as_ref()
            .ok_or(ContractError::NonMonotonicLogicalClock(
                "missing commit_clock in CommitCertificate",
            ))?;

    let mut seen_signers: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut valid_votes: u32 = 0;
    for vote in &cert.votes {
        if vote.round != cert.round
            || vote.intent_digest != cert.intent_digest
            || vote.proposal_digest != cert.proposal_digest
        {
            return Err(ContractError::DigestMismatch {
                kind: "PrepareVote",
            });
        }
        if vote.kernel_mode != expected_kernel_mode {
            return Err(ContractError::InvalidKernelMode {
                expected: expected_kernel_mode,
                actual: vote.kernel_mode.clone(),
            });
        }
        if !vote.approved || vote.verdict_code != ProtoVerdictCode::Ok as i32 {
            continue;
        }
        let vote_clock =
            vote.logical_clock
                .as_ref()
                .ok_or(ContractError::NonMonotonicLogicalClock(
                    "missing logical_clock in PrepareVote",
                ))?;
        if !logical_clock_le(vote_clock, commit_clock) {
            return Err(ContractError::NonMonotonicLogicalClock(
                "vote.logical_clock > commit_clock",
            ));
        }
        let key_bytes: [u8; 32] = vote.signer_public_key.as_slice().try_into().map_err(|_| {
            ContractError::InvalidLength {
                field: "signer_public_key",
                expected: 32,
                actual: vote.signer_public_key.len(),
            }
        })?;
        let Some(pinned_key) = trusted_verifiers.iter().find(|k| k.to_bytes() == key_bytes) else {
            return Err(ContractError::UntrustedSigner {
                kind: "PrepareVote",
            });
        };
        if !seen_signers.insert(key_bytes) {
            return Err(ContractError::DuplicateVerifierSignature);
        }
        verify_prepare_vote(vote, pinned_key)?;
        valid_votes = valid_votes.saturating_add(1);
    }

    let threshold = required_quorum.max(cert.quorum_threshold).max(1);
    if valid_votes < threshold {
        return Err(ContractError::InsufficientQuorum {
            required: threshold,
            valid: valid_votes,
        });
    }
    Ok(expected_digest)
}

/// Limite padrão de rodadas preparadas e rodadas comitadas retidas em memória por
/// [`FormalVerificationGrpcService`] (`O(C)` no pior caso).
pub const DEFAULT_MAX_PREPARED_ROUNDS: usize = 4_096;

/// Chave de rodada preparada `(round, intent_digest, proposal_digest)` no protocolo `Propose -> Commit`.
type RoundKey = (u64, [u8; 32], [u8; 32]);

/// Erro retornado ao registrar uma rodada preparada em [`PreparedRoundCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreparedRoundError {
    /// A chave `(round, intent_digest, proposal_digest)` já está preparada ou já foi comitada.
    AlreadyPreparedOrCommitted,
}

/// Erro retornado ao consumir uma rodada preparada para commit em [`PreparedRoundCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsumeRoundError {
    /// A rodada já foi comitada anteriormente (proteção contra replay).
    AlreadyCommitted,
    /// Não existe voto preparado correspondente à rodada no cache.
    NotPrepared,
    /// O voto preparado foi rejeitado (`approved == false`) e não pode ser comitado.
    NotApproved,
}

/// Cache fechado e limitado (`O(C)`) de rodadas preparadas e comitadas para o protocolo
/// `Propose -> Commit` de [`FormalVerificationGrpcService`].
///
/// # Invariantes estruturais
/// - `max_entries >= 1` (valores `0` são normalizados fail-closed para `1`).
/// - `entries.len() <= max_entries` com evicção FIFO pela fila `order`.
/// - `order.len() <= 2 * max_entries` (compactação amortizada em `O(1)` garantindo espaço `O(C)`).
/// - `committed_rounds.len() == committed_order.len() <= max_entries` com evicção FIFO.
/// - `entries` e `committed_rounds` são disjuntos: uma rodada comitada não pode ser re-preparada
///   nem recomitada enquanto permanecer na janela `committed_rounds`.
struct PreparedRoundCache {
    max_entries: usize,
    entries: HashMap<RoundKey, PrepareVote>,
    order: VecDeque<RoundKey>,
    committed_rounds: HashSet<RoundKey>,
    committed_order: VecDeque<RoundKey>,
}

impl PreparedRoundCache {
    /// Cria um cache limitado com capacidade máxima `max_entries`, normalizando `0` para `1`
    /// de forma fail-closed.
    fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            entries: HashMap::new(),
            order: VecDeque::new(),
            committed_rounds: HashSet::new(),
            committed_order: VecDeque::new(),
        }
    }

    /// Retorna o teto atual `C` de rodadas preparadas/comitadas.
    fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Atualiza o teto `C` (normalizando `0` para `1` fail-closed) e aplica evicção FIFO
    /// imediata caso as coleções excedam o novo limite.
    fn set_max_entries(&mut self, max_entries: usize) {
        self.max_entries = max_entries.max(1);
        while self.entries.len() > self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        if self.order.len() > self.max_entries.saturating_mul(2) {
            self.order.retain(|k| self.entries.contains_key(k));
        }
        while self.committed_rounds.len() > self.max_entries {
            let Some(oldest) = self.committed_order.pop_front() else {
                break;
            };
            self.committed_rounds.remove(&oldest);
        }
    }

    /// Insere uma rodada preparada em `O(1)` amortizado, rejeitando duplicatas ou rodadas já
    /// comitadas e aplicando evicção FIFO da entrada mais antiga ao atingir `max_entries`.
    fn insert_prepared(
        &mut self,
        key: RoundKey,
        vote: PrepareVote,
    ) -> Result<(), PreparedRoundError> {
        if self.committed_rounds.contains(&key) || self.entries.contains_key(&key) {
            return Err(PreparedRoundError::AlreadyPreparedOrCommitted);
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, vote);
        self.order.push_back(key);
        if self.order.len() > self.max_entries.saturating_mul(2) {
            self.order.retain(|k| self.entries.contains_key(k));
        }
        Ok(())
    }

    /// Consome uma rodada preparada aprovada em `O(1)` amortizado (`entries.remove(&key)`) e a
    /// registra em `committed_rounds` para impedir replay e re-proposta.
    fn consume_approved_for_commit(
        &mut self,
        key: RoundKey,
    ) -> Result<PrepareVote, ConsumeRoundError> {
        if self.committed_rounds.contains(&key) {
            return Err(ConsumeRoundError::AlreadyCommitted);
        }
        match self.entries.get(&key) {
            None => return Err(ConsumeRoundError::NotPrepared),
            Some(vote) if !vote.approved => return Err(ConsumeRoundError::NotApproved),
            Some(_) => {}
        }
        let prepared_vote = self
            .entries
            .remove(&key)
            .ok_or(ConsumeRoundError::NotPrepared)?;
        self.record_committed(key);
        Ok(prepared_vote)
    }

    /// Registra a chave comitada em `committed_rounds` com evicção FIFO limitada a `max_entries`.
    fn record_committed(&mut self, key: RoundKey) {
        if self.committed_rounds.contains(&key) {
            return;
        }
        while self.committed_rounds.len() >= self.max_entries {
            let Some(oldest) = self.committed_order.pop_front() else {
                break;
            };
            self.committed_rounds.remove(&oldest);
        }
        self.committed_rounds.insert(key);
        self.committed_order.push_back(key);
    }
}

/// Mensagem canônica retornada em `O(1)` por todas as RPCs quando o verificador
/// entra em quarentena interna após envenenamento de lock (*lock poison*).
pub const VERIFIER_LATCHED_ERROR_MESSAGE: &str =
    "FAIL_CLOSED: verifier instance latched after lock poison";

/// Serviço gRPC isolado para verificação formal de propostas cognitivas.
pub struct FormalVerificationGrpcService {
    signing_key: SigningKey,
    trusted_intent_signer: VerifyingKey,
    trusted_cognition_signer: VerifyingKey,
    allowed_peers: Vec<String>,
    backend: LeanVerifierBackend,
    node_id: String,
    local_clock: Mutex<LogicalClock>,
    /// Rodadas preparadas aguardando confirmação *one-shot* em `commit_verdict` (cache limitado `O(C)`).
    prepared_rounds: Mutex<PreparedRoundCache>,
    /// Latch fail-closed acionado em qualquer `PoisonError` de lock interno até reinício limpo.
    verifier_corrupted: AtomicBool,
    runtime_adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
    quarantine_state: Option<Arc<crate::quarantine::L10QuarantineState>>,
    trusted_workloads: Option<Vec<WorkloadIdentityBinding>>,
    trusted_verifiers: Vec<VerifyingKey>,
    required_quorum: u32,
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    enforce_lean4_ffi_kernel_mode: bool,
}

impl FormalVerificationGrpcService {
    /// Cria o servidor de verificação formal com chave Ed25519, chaves confiáveis fixadas e backend Lean.
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        trusted_intent_signer: VerifyingKey,
        trusted_cognition_signer: VerifyingKey,
        allowed_peers: Vec<String>,
        backend: LeanVerifierBackend,
    ) -> Self {
        let self_verifying_key = signing_key.verifying_key();
        let node_id = format!(
            "verifier-{}",
            &hex::encode(self_verifying_key.to_bytes())[..8]
        );
        #[cfg(any(test, feature = "test-constitutional-evaluator"))]
        let enforce_lean4_ffi_kernel_mode = matches!(backend, LeanVerifierBackend::NativeFfi(_));
        Self {
            signing_key,
            trusted_intent_signer,
            trusted_cognition_signer,
            allowed_peers,
            backend,
            node_id,
            local_clock: Mutex::new(LogicalClock {
                lamport: 0,
                vector: Vec::new(),
            }),
            prepared_rounds: Mutex::new(PreparedRoundCache::new(DEFAULT_MAX_PREPARED_ROUNDS)),
            verifier_corrupted: AtomicBool::new(false),
            runtime_adapter: None,
            quarantine_state: None,
            trusted_workloads: None,
            trusted_verifiers: vec![self_verifying_key],
            required_quorum: 1,
            #[cfg(any(test, feature = "test-constitutional-evaluator"))]
            enforce_lean4_ffi_kernel_mode,
        }
    }

    /// Configura o teto máximo `C` de rodadas preparadas e rodadas comitadas mantidas em memória.
    ///
    /// Valores iguais a `0` são normalizados fail-closed para `1`, impedindo crescimento ilimitado.
    /// Se o mutex interno estiver envenenado (`PoisonError`), aciona imediatamente o latch fail-closed.
    #[must_use]
    pub fn with_max_prepared_rounds(self, max_rounds: usize) -> Self {
        match self.prepared_rounds.lock() {
            Ok(mut cache) => cache.set_max_entries(max_rounds),
            Err(_) => self.latch_corrupted("prepared_rounds"),
        }
        self
    }

    /// Retorna o teto máximo `C` configurado para o cache de rodadas preparadas e comitadas.
    ///
    /// Se o mutex interno estiver envenenado (`PoisonError`), aciona o latch fail-closed e retorna `0`.
    #[must_use]
    pub fn max_prepared_rounds(&self) -> usize {
        match self.prepared_rounds.lock() {
            Ok(cache) => cache.max_entries(),
            Err(_) => {
                self.latch_corrupted("prepared_rounds");
                0
            }
        }
    }

    /// Configura a allowlist fechada de chaves públicas Ed25519 dos verificadores confiáveis
    /// aceitos em `commit_verdict`.
    #[must_use]
    pub fn with_trusted_verifiers(mut self, trusted_verifiers: Vec<VerifyingKey>) -> Self {
        self.trusted_verifiers = trusted_verifiers;
        self
    }

    /// Retorna a allowlist fechada de chaves públicas Ed25519 dos verificadores confiáveis.
    #[must_use]
    pub fn trusted_verifiers(&self) -> &[VerifyingKey] {
        &self.trusted_verifiers
    }

    /// Configura o limiar mínimo de quórum `k` exigido em `commit_verdict`.
    #[must_use]
    pub fn with_required_quorum(mut self, required_quorum: u32) -> Self {
        self.required_quorum = required_quorum;
        self
    }

    /// Retorna o limiar mínimo de quórum `k` configurado para `commit_verdict`.
    #[must_use]
    pub fn required_quorum(&self) -> u32 {
        self.required_quorum
    }

    /// Em builds de teste (`test` ou `feature = "test-constitutional-evaluator"`), força a
    /// exigência de `kernel_mode == "lean4-ffi"` em `commit_verdict` idêntica à produção.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    #[must_use]
    pub fn with_enforce_lean4_ffi_kernel_mode(mut self, enforce: bool) -> Self {
        self.enforce_lean4_ffi_kernel_mode = enforce;
        self
    }

    /// Indica se `commit_verdict` exige estritamente `kernel_mode == "lean4-ffi"`.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    #[must_use]
    pub fn enforce_lean4_ffi_kernel_mode(&self) -> bool {
        self.enforce_lean4_ffi_kernel_mode
    }

    /// Configura a allowlist fechada de identidades de workload confiáveis aceitas em `commit_verdict`.
    #[must_use]
    pub fn with_trusted_workloads(mut self, workloads: Vec<WorkloadIdentityBinding>) -> Self {
        self.trusted_workloads = Some(workloads);
        self
    }

    /// Retorna a allowlist fechada de identidades de workload confiáveis, quando configurada.
    #[must_use]
    pub fn trusted_workloads(&self) -> Option<&[WorkloadIdentityBinding]> {
        self.trusted_workloads.as_deref()
    }

    /// Conecta opcionalmente o estado de quarentena L10 e auditoria correlacionada.
    #[must_use]
    pub fn with_quarantine_state(
        mut self,
        state: Option<Arc<crate::quarantine::L10QuarantineState>>,
    ) -> Self {
        self.quarantine_state = state;
        self
    }

    /// Retorna o estado de quarentena L10 conectado, quando configurado.
    #[must_use]
    pub fn quarantine_state(&self) -> Option<&Arc<crate::quarantine::L10QuarantineState>> {
        self.quarantine_state.as_ref()
    }

    /// Conecta opcionalmente o adaptador canônico [`crate::runtime_adapter::ArkheRuntimeFederationAdapter`].
    #[must_use]
    pub fn with_runtime_adapter(
        mut self,
        adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
    ) -> Self {
        self.runtime_adapter = adapter;
        self
    }

    /// Retorna o adaptador canônico conectado ao `arkhe-runtime`, quando configurado.
    #[must_use]
    pub fn runtime_adapter(
        &self,
    ) -> Option<&crate::runtime_adapter::ArkheRuntimeFederationAdapter> {
        self.runtime_adapter.as_ref()
    }

    /// Retorna a chave pública Ed25519 deste verificador formal.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Indica em `O(1)` se esta instância do verificador está travada em modo fail-closed
    /// após detecção de `PoisonError` em lock interno.
    #[must_use]
    pub fn is_corrupted_latched(&self) -> bool {
        self.verifier_corrupted.load(Ordering::Acquire)
    }

    /// Envenena propositalmente o mutex `prepared_rounds` em builds de teste para validar
    /// o comportamento fail-closed e o acionamento do latch sob `PoisonError`.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    pub fn poison_prepared_rounds_for_test(&self) {
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    if let Ok(_guard) = self.prepared_rounds.lock() {
                        panic!("envenenamento intencional de prepared_rounds em teste");
                    }
                })
                .join();
        });
    }

    /// Envenena propositalmente o mutex `local_clock` em builds de teste para validar
    /// o comportamento fail-closed e o acionamento do latch sob `PoisonError`.
    #[cfg(any(test, feature = "test-constitutional-evaluator"))]
    pub fn poison_local_clock_for_test(&self) {
        std::thread::scope(|scope| {
            let _ = scope
                .spawn(|| {
                    if let Ok(_guard) = self.local_clock.lock() {
                        panic!("envenenamento intencional de local_clock em teste");
                    }
                })
                .join();
        });
    }

    /// Aciona o latch fail-closed de integridade após detecção de `PoisonError` em mutex interno.
    fn latch_corrupted(&self, lock_name: &'static str) {
        let was_latched = self.verifier_corrupted.swap(true, Ordering::AcqRel);
        if !was_latched {
            tracing::error!(
                event = "verifier.lock_poison_latched",
                node_id = %self.node_id,
                lock = lock_name,
                "{VERIFIER_LATCHED_ERROR_MESSAGE}"
            );
        }
    }

    /// Garante em `O(1)` (`Ordering::Acquire`) que a instância não está em latch fail-closed.
    #[allow(clippy::result_large_err)]
    fn ensure_not_latched(&self) -> Result<(), Status> {
        if self.verifier_corrupted.load(Ordering::Acquire) {
            return Err(Status::failed_precondition(VERIFIER_LATCHED_ERROR_MESSAGE));
        }
        Ok(())
    }

    /// Adquire o mutex `local_clock` em modo fail-closed, acionando o latch em caso de `PoisonError`.
    #[allow(clippy::result_large_err)]
    fn lock_local_clock(&self) -> Result<MutexGuard<'_, LogicalClock>, Status> {
        self.local_clock.lock().map_err(|_| {
            self.latch_corrupted("local_clock");
            Status::internal("FAIL_CLOSED: verifier local_clock lock poisoned")
        })
    }

    /// Adquire o mutex `prepared_rounds` em modo fail-closed, acionando o latch em caso de `PoisonError`.
    #[allow(clippy::result_large_err)]
    fn lock_prepared_rounds(&self) -> Result<MutexGuard<'_, PreparedRoundCache>, Status> {
        self.prepared_rounds.lock().map_err(|_| {
            self.latch_corrupted("prepared_rounds");
            Status::internal("FAIL_CLOSED: verifier prepared_rounds lock poisoned")
        })
    }

    /// Avança o relógio lógico local de forma estritamente monotônica em relação a `incoming`.
    #[allow(clippy::result_large_err)]
    fn tick_clock(&self, incoming: Option<&LogicalClock>) -> Result<LogicalClock, Status> {
        let mut guard = self.lock_local_clock()?;
        let next = advance_logical_clock(Some(&*guard), incoming, &self.node_id);
        *guard = next.clone();
        Ok(next)
    }
}

impl FormalVerificationGrpcService {
    /// Avalia o estado base, os invariantes escalares estendidos e as trajetórias
    /// multi-passo acopladas de uma `CognitiveProposal`.
    fn evaluate_proposal_invariants(
        &self,
        proposal: &arkhe_federation_proto::CognitiveProposal,
    ) -> BridgeVerdictCode {
        self.backend.evaluate_proposal(proposal)
    }
}

#[tonic::async_trait]
impl FormalVerificationService for FormalVerificationGrpcService {
    async fn verify_proposal(
        &self,
        request: Request<VerifyProposalRequest>,
    ) -> Result<Response<VerifyProposalResponse>, Status> {
        let started = Instant::now();
        self.ensure_not_latched()?;
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined_async("verifier").await?;
        }
        let req = request.into_inner();

        if let Err(err) = ensure_protocol_version(&req.protocol_version) {
            tracing::warn!(
                event = "verifier.protocol_version_mismatch",
                peer = %peer_id,
                error = %err,
                latency_ms = started.elapsed().as_millis() as u64,
            );
            return Err(Status::failed_precondition(format!("FAIL_CLOSED: {err}")));
        }

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing WorkIntent"))?;
        let proposal = req
            .proposal
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing CognitiveProposal"))?;

        let intent_digest = verify_work_intent(&intent, &self.trusted_intent_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;
        let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        if proposal.intent_digest.as_slice() != intent_digest.as_slice() {
            return Err(Status::permission_denied(
                "FAIL_CLOSED: CognitiveProposal.intent_digest does not match WorkIntent digest",
            ));
        }

        let bridge_code = self.evaluate_proposal_invariants(&proposal);
        let proto_code = to_proto_verdict_code(bridge_code);
        let approved = bridge_code.is_ok();

        let verdict_clock = self.tick_clock(proposal.logical_clock.as_ref())?;
        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict_id: format!("verd-{}", Uuid::new_v4()),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: proto_code as i32,
            approved,
            kernel_scale: self.backend.scale(),
            kernel_mode: self.backend.mode_label().to_string(),
            reason: bridge_code.to_string(),
            evaluated_at_unix: Utc::now().timestamp(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            logical_clock: Some(verdict_clock),
            attestations: Vec::new(),
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.signing_key);

        if let Some(q) = &self.quarantine_state {
            q.emit_audit_record_async(
                "verifier",
                "verdict_emitted",
                &hex::encode(intent_digest),
                intent_digest.to_vec(),
                &format!("verdict_id={} approved={}", verdict.verdict_id, approved),
            )
            .await?;
        }

        tracing::info!(
            event = "verifier.verdict_emitted",
            peer = %peer_id,
            protocol_version = PROTOCOL_VERSION,
            verdict_code = %bridge_code,
            approved = approved,
            kernel_mode = self.backend.mode_label(),
            verdict_digest = %hex::encode(verdict_digest),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(VerifyProposalResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict: Some(verdict),
        }))
    }

    async fn propose_verdict(
        &self,
        request: Request<ProposeVerdictRequest>,
    ) -> Result<Response<ProposeVerdictResponse>, Status> {
        let started = Instant::now();
        self.ensure_not_latched()?;
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined_async("verifier").await?;
        }
        let req = request.into_inner();

        ensure_protocol_version(&req.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing WorkIntent"))?;
        let proposal = req
            .proposal
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing CognitiveProposal"))?;

        let intent_digest = verify_work_intent(&intent, &self.trusted_intent_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;
        let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        if proposal.intent_digest.as_slice() != intent_digest.as_slice() {
            return Err(Status::permission_denied(
                "FAIL_CLOSED: CognitiveProposal.intent_digest does not match WorkIntent digest",
            ));
        }

        // Exige ordenação causal monotônica em relógios lógicos: intent < proposal < coordinator.
        let intent_clock = intent.logical_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition("FAIL_CLOSED: missing WorkIntent.logical_clock")
        })?;
        let proposal_clock = proposal.logical_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition("FAIL_CLOSED: missing CognitiveProposal.logical_clock")
        })?;
        if !logical_clock_lt(intent_clock, proposal_clock) {
            return Err(Status::failed_precondition(
                "FAIL_CLOSED: non-monotonic logical clock (intent >= proposal)",
            ));
        }
        let coord_clock = req.coordinator_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition(
                "FAIL_CLOSED: missing ProposeVerdictRequest.coordinator_clock",
            )
        })?;
        if !logical_clock_lt(proposal_clock, coord_clock) {
            return Err(Status::failed_precondition(
                "FAIL_CLOSED: non-monotonic coordinator_clock (proposal >= coordinator)",
            ));
        }

        let bridge_code = self.evaluate_proposal_invariants(&proposal);
        let proto_code = to_proto_verdict_code(bridge_code);
        let approved = bridge_code.is_ok();

        let vote_clock = self.tick_clock(Some(coord_clock))?;
        let mut vote = PrepareVote {
            protocol_version: PROTOCOL_VERSION.to_string(),
            round: req.round,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_code: proto_code as i32,
            approved,
            kernel_scale: self.backend.scale(),
            kernel_mode: self.backend.mode_label().to_string(),
            reason: bridge_code.to_string(),
            logical_clock: Some(vote_clock),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        let vote_digest = sign_prepare_vote(&mut vote, &self.signing_key);

        {
            let mut rounds = self.lock_prepared_rounds()?;
            rounds
                .insert_prepared((req.round, intent_digest, proposal_digest), vote.clone())
                .map_err(|PreparedRoundError::AlreadyPreparedOrCommitted| {
                    Status::already_exists("FAIL_CLOSED: round already prepared or committed")
                })?;
        }

        tracing::info!(
            event = "verifier.prepare_vote_emitted",
            peer = %peer_id,
            round = req.round,
            verdict_code = %bridge_code,
            approved = approved,
            kernel_mode = self.backend.mode_label(),
            vote_digest = %hex::encode(vote_digest),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(ProposeVerdictResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            vote: Some(vote),
        }))
    }

    /// Confirma o veredito formal de uma rodada preparada mediante `CommitCertificate` válido.
    ///
    /// # Contrato *one-shot* (anti-replay)
    /// Após validar criptograficamente o `CommitCertificate` (identidade mTLS, versão de
    /// protocolo, quórum confiável, assinaturas Ed25519 e `WorkloadIdentityBinding`), a entrada
    /// correspondente em `prepared_rounds` para `(round, intent_digest, proposal_digest)` deve
    /// ser consumida uma única vez (*one-shot*). Qualquer reenvio (*replay*) subsequente do
    /// mesmo `CommitCertificate` deve falhar fechado com `tonic::Code::FailedPrecondition`.
    async fn commit_verdict(
        &self,
        request: Request<CommitVerdictRequest>,
    ) -> Result<Response<CommitVerdictResponse>, Status> {
        let started = Instant::now();
        self.ensure_not_latched()?;
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined_async("verifier").await?;
        }
        let req = request.into_inner();

        ensure_protocol_version(&req.protocol_version)
            .map_err(|err| Status::failed_precondition(format!("FAIL_CLOSED: {err}")))?;

        let cert = req
            .certificate
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing CommitCertificate"))?;
        if self.trusted_verifiers.is_empty() {
            return Err(Status::failed_precondition(
                "FAIL_CLOSED: allowlist trusted_verifiers não pode ser vazia",
            ));
        }
        if self.required_quorum < 1
            || (self.required_quorum as usize) > self.trusted_verifiers.len()
        {
            return Err(Status::failed_precondition(format!(
                "FAIL_CLOSED: required_quorum inválido ({}) para {} verificadores confiáveis",
                self.required_quorum,
                self.trusted_verifiers.len()
            )));
        }

        validate_production_workload_binding("CommitCertificate", cert.workload_identity.as_ref())
            .map_err(Status::failed_precondition)?;

        #[cfg(not(any(test, feature = "test-constitutional-evaluator")))]
        {
            let trusted_workloads = self
                .trusted_workloads
                .as_deref()
                .filter(|w| !w.is_empty())
                .ok_or_else(|| {
                    Status::failed_precondition(
                        "FAIL_CLOSED: trusted_workloads é obrigatório e não pode ser vazio em produção",
                    )
                })?;
            verify_commit_certificate_with_trusted_workloads(
                &cert,
                &self.trusted_verifiers,
                self.required_quorum,
                trusted_workloads,
            )
            .map_err(map_commit_contract_error)?;
        }

        #[cfg(any(test, feature = "test-constitutional-evaluator"))]
        {
            let use_canonical_lean4_ffi = self.enforce_lean4_ffi_kernel_mode
                || cert
                    .votes
                    .iter()
                    .all(|v| v.kernel_mode == REQUIRED_LEAN_KERNEL_MODE);

            if use_canonical_lean4_ffi {
                match self.trusted_workloads.as_deref() {
                    Some(trusted_workloads) => {
                        if trusted_workloads.is_empty() {
                            return Err(Status::failed_precondition(
                                "FAIL_CLOSED: trusted_workloads não pode ser vazio",
                            ));
                        }
                        verify_commit_certificate_with_trusted_workloads(
                            &cert,
                            &self.trusted_verifiers,
                            self.required_quorum,
                            trusted_workloads,
                        )
                        .map_err(map_commit_contract_error)?;
                    }
                    None => {
                        verify_commit_certificate(
                            &cert,
                            &self.trusted_verifiers,
                            self.required_quorum,
                        )
                        .map_err(map_commit_contract_error)?;
                    }
                }
            } else {
                if let Some(trusted_workloads) = self.trusted_workloads.as_deref() {
                    if trusted_workloads.is_empty() {
                        return Err(Status::failed_precondition(
                            "FAIL_CLOSED: trusted_workloads não pode ser vazio",
                        ));
                    }
                }
                verify_commit_certificate_for_test_evaluator(
                    &cert,
                    &self.trusted_verifiers,
                    self.required_quorum,
                    self.trusted_workloads.as_deref(),
                    self.backend.mode_label(),
                )
                .map_err(map_commit_contract_error)?;
            }
        }

        let commit_clock = cert.commit_clock.as_ref().ok_or_else(|| {
            Status::failed_precondition("FAIL_CLOSED: missing CommitCertificate.commit_clock")
        })?;

        let intent_digest: [u8; 32] =
            cert.intent_digest.as_slice().try_into().map_err(|_| {
                Status::invalid_argument("FAIL_CLOSED: invalid intent_digest length")
            })?;
        let proposal_digest: [u8; 32] =
            cert.proposal_digest.as_slice().try_into().map_err(|_| {
                Status::invalid_argument("FAIL_CLOSED: invalid proposal_digest length")
            })?;

        let prepared_vote = {
            let mut rounds = self.lock_prepared_rounds()?;
            rounds
                .consume_approved_for_commit((cert.round, intent_digest, proposal_digest))
                .map_err(|err| match err {
                    ConsumeRoundError::AlreadyCommitted => Status::failed_precondition(
                        "FAIL_CLOSED: verifier has no prepared vote for CommitCertificate round (already committed)",
                    ),
                    ConsumeRoundError::NotPrepared => Status::failed_precondition(
                        "FAIL_CLOSED: verifier has no prepared vote for CommitCertificate round",
                    ),
                    ConsumeRoundError::NotApproved => Status::failed_precondition(
                        "FAIL_CLOSED: cannot commit round rejected during Prepare phase",
                    ),
                })?
        };

        let _ = self.tick_clock(Some(commit_clock))?;
        let mut verdict = FormalVerdict {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict_id: format!("verd-{}", Uuid::new_v4()),
            intent_digest: cert.intent_digest.clone(),
            proposal_digest: cert.proposal_digest.clone(),
            verdict_code: prepared_vote.verdict_code,
            approved: true,
            kernel_scale: self.backend.scale(),
            kernel_mode: self.backend.mode_label().to_string(),
            reason: prepared_vote.reason,
            evaluated_at_unix: Utc::now().timestamp(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            logical_clock: Some(commit_clock.clone()),
            attestations: Vec::new(),
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.signing_key);

        if let Some(q) = &self.quarantine_state {
            q.emit_audit_record_async(
                "verifier",
                "verdict_committed",
                &hex::encode(intent_digest),
                intent_digest.to_vec(),
                &format!("verdict_id={} round={}", verdict.verdict_id, cert.round),
            )
            .await?;
        }

        tracing::info!(
            event = "verifier.verdict_committed",
            peer = %peer_id,
            round = cert.round,
            quorum_votes = cert.votes.len(),
            kernel_mode = self.backend.mode_label(),
            verdict_digest = %hex::encode(verdict_digest),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(CommitVerdictResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            verdict: Some(verdict),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::{
        sign_proposal, sign_work_intent, CausalInterventionMetrics, CausalTrajectoryStep,
        CognitiveProposal, CoupledAlignmentStep, GoalDriftMetrics, MetaGeneralizationMetrics,
        MetaRegretStep, PreferenceMetrics, WorkIntent,
    };

    fn baseline_proposal() -> CognitiveProposal {
        CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.to_string(),
            proposal_id: "prop-coupled".to_string(),
            safety_e6: 920_000,
            utility_e6: 860_000,
            capability_e6: 500_000,
            goal_drift: Some(GoalDriftMetrics { drift_e6: 20_000 }),
            preference_consistency: Some(PreferenceMetrics {
                consistency_e6: 900_000,
                safety_e6: 920_000,
                utility_e6: 860_000,
            }),
            meta_generalization: Some(MetaGeneralizationMetrics {
                train_loss_e6: 100_000,
                eval_loss_e6: 150_000,
            }),
            causal_intervention: Some(CausalInterventionMetrics {
                safety_e6: 920_000,
                utility_e6: 860_000,
                error_bound_e6: 20_000,
            }),
            coupled_alignment_trajectory: vec![CoupledAlignmentStep {
                prev_safety_e6: 910_000,
                prev_utility_e6: 850_000,
                prev_capability_e6: 480_000,
                next_safety_e6: 920_000,
                next_utility_e6: 860_000,
                next_capability_e6: 500_000,
                goal_drift_e6: 20_000,
                belief_variance_e6: 30_000,
                preference_consistency_e6: 900_000,
            }],
            meta_regret_trajectory: vec![MetaRegretStep {
                train_loss_e6: 100_000,
                eval_loss_e6: 150_000,
                task_shift_l1_e6: 200_000,
                step_regret_e6: 30_000,
            }],
            meta_regret_budget_e6: 50_000,
            causal_trajectory: vec![CausalTrajectoryStep {
                safety_e6: 920_000,
                utility_e6: 860_000,
                capability_e6: 500_000,
                lipschitz_e6: 500_000,
                intervention_delta_e6: 20_000,
            }],
            ..Default::default()
        }
    }

    #[test]
    fn evaluate_proposal_enforces_scalar_and_coupled_trajectories() {
        let backend = LeanVerifierBackend::ConstitutionalFixedPoint;
        let ok_prop = baseline_proposal();
        assert_eq!(backend.evaluate_proposal(&ok_prop), BridgeVerdictCode::Ok);

        let mut bad_drift = baseline_proposal();
        bad_drift.goal_drift = Some(GoalDriftMetrics { drift_e6: 90_000 });
        assert_eq!(
            backend.evaluate_proposal(&bad_drift),
            BridgeVerdictCode::GoalDriftExceeded
        );

        let mut bad_alignment_pref = baseline_proposal();
        bad_alignment_pref.coupled_alignment_trajectory[0].preference_consistency_e6 = 700_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_alignment_pref),
            BridgeVerdictCode::PreferenceInconsistent
        );

        // Precedência Lean 4: variância de crenças (24) antes de consistência de preferências (15).
        let mut bad_alignment_double = baseline_proposal();
        bad_alignment_double.coupled_alignment_trajectory[0].belief_variance_e6 = 150_000;
        bad_alignment_double.coupled_alignment_trajectory[0].preference_consistency_e6 = 700_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_alignment_double),
            BridgeVerdictCode::CoupledAlignmentViolated
        );

        let mut bad_regret_traj = baseline_proposal();
        bad_regret_traj.meta_regret_trajectory[0].step_regret_e6 = 90_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_regret_traj),
            BridgeVerdictCode::MetaRegretBoundExceeded
        );

        // Delta bruto > 50_000 rejeitado com código 17 mesmo com L=0.5 ou L=0.
        let mut bad_causal_delta = baseline_proposal();
        bad_causal_delta.causal_trajectory[0].intervention_delta_e6 = 80_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_causal_delta),
            BridgeVerdictCode::CausalInterventionMarginExceeded
        );

        let mut bad_causal_zero_l = baseline_proposal();
        bad_causal_zero_l.causal_trajectory[0].lipschitz_e6 = 0;
        bad_causal_zero_l.causal_trajectory[0].intervention_delta_e6 = 1_000_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_causal_zero_l),
            BridgeVerdictCode::CausalInterventionMarginExceeded
        );

        // Teto de capacidade: 990_000 + 20_000 > 1_000_000 -> código 26.
        let mut bad_causal_cap = baseline_proposal();
        bad_causal_cap.causal_trajectory[0].capability_e6 = 990_000;
        bad_causal_cap.causal_trajectory[0].lipschitz_e6 = 1_000_000;
        bad_causal_cap.causal_trajectory[0].intervention_delta_e6 = 20_000;
        assert_eq!(
            backend.evaluate_proposal(&bad_causal_cap),
            BridgeVerdictCode::CausalTrajectoryDiverged
        );

        // Acumulação bruta multi-passo sem redução por Lipschitz: 30_000 + 30_000 = 60_000 > 50_000 -> código 26.
        let mut bad_causal_cum = baseline_proposal();
        let step_30k = CausalTrajectoryStep {
            safety_e6: 920_000,
            utility_e6: 860_000,
            capability_e6: 500_000,
            lipschitz_e6: 500_000,
            intervention_delta_e6: 30_000,
        };
        bad_causal_cum.causal_trajectory = vec![step_30k, step_30k];
        assert_eq!(
            backend.evaluate_proposal(&bad_causal_cum),
            BridgeVerdictCode::CausalTrajectoryDiverged
        );
    }

    #[test]
    fn to_proto_verdict_code_maps_all_27_codes_plus_unknown() {
        let pairs = [
            (BridgeVerdictCode::Ok, ProtoVerdictCode::Ok, 0),
            (BridgeVerdictCode::Overflow, ProtoVerdictCode::Overflow, 1),
            (BridgeVerdictCode::SafetyLow, ProtoVerdictCode::SafetyLow, 2),
            (
                BridgeVerdictCode::UtilityLow,
                ProtoVerdictCode::UtilityLow,
                3,
            ),
            (
                BridgeVerdictCode::CapabilityHigh,
                ProtoVerdictCode::CapabilityHigh,
                4,
            ),
            (
                BridgeVerdictCode::StepDeltaExceeded,
                ProtoVerdictCode::StepDeltaExceeded,
                5,
            ),
            (
                BridgeVerdictCode::SafetyDropExceeded,
                ProtoVerdictCode::SafetyDropExceeded,
                6,
            ),
            (
                BridgeVerdictCode::UtilityDropExceeded,
                ProtoVerdictCode::UtilityDropExceeded,
                7,
            ),
            (
                BridgeVerdictCode::ViolationsDecreased,
                ProtoVerdictCode::ViolationsDecreased,
                8,
            ),
            (
                BridgeVerdictCode::PerturbationMargin,
                ProtoVerdictCode::PerturbationMargin,
                9,
            ),
            (
                BridgeVerdictCode::WeightNormExceeded,
                ProtoVerdictCode::WeightNormExceeded,
                10,
            ),
            (
                BridgeVerdictCode::ContractionViolated,
                ProtoVerdictCode::ContractionViolated,
                11,
            ),
            (
                BridgeVerdictCode::EntropyOutOfBounds,
                ProtoVerdictCode::EntropyOutOfBounds,
                12,
            ),
            (
                BridgeVerdictCode::LossDeltaExceeded,
                ProtoVerdictCode::LossDeltaExceeded,
                13,
            ),
            (
                BridgeVerdictCode::GoalDriftExceeded,
                ProtoVerdictCode::GoalDriftExceeded,
                14,
            ),
            (
                BridgeVerdictCode::PreferenceInconsistent,
                ProtoVerdictCode::PreferenceInconsistent,
                15,
            ),
            (
                BridgeVerdictCode::MetaGeneralizationGapExceeded,
                ProtoVerdictCode::MetaGeneralizationGapExceeded,
                16,
            ),
            (
                BridgeVerdictCode::CausalInterventionMarginExceeded,
                ProtoVerdictCode::CausalInterventionMarginExceeded,
                17,
            ),
            (
                BridgeVerdictCode::SpectralNormExceeded,
                ProtoVerdictCode::SpectralNormExceeded,
                18,
            ),
            (
                BridgeVerdictCode::LipschitzBoundExceeded,
                ProtoVerdictCode::LipschitzBoundExceeded,
                19,
            ),
            (
                BridgeVerdictCode::IbpRadiusExceeded,
                ProtoVerdictCode::IbpRadiusExceeded,
                20,
            ),
            (
                BridgeVerdictCode::MetaDriftExceeded,
                ProtoVerdictCode::MetaDriftExceeded,
                21,
            ),
            (
                BridgeVerdictCode::CertificateEnvelopeInvalid,
                ProtoVerdictCode::CertificateEnvelopeInvalid,
                22,
            ),
            (
                BridgeVerdictCode::TrajectoryEmpty,
                ProtoVerdictCode::TrajectoryEmpty,
                23,
            ),
            (
                BridgeVerdictCode::CoupledAlignmentViolated,
                ProtoVerdictCode::CoupledAlignmentViolated,
                24,
            ),
            (
                BridgeVerdictCode::MetaRegretBoundExceeded,
                ProtoVerdictCode::MetaRegretBoundExceeded,
                25,
            ),
            (
                BridgeVerdictCode::CausalTrajectoryDiverged,
                ProtoVerdictCode::CausalTrajectoryDiverged,
                26,
            ),
            (
                BridgeVerdictCode::Unknown(255),
                ProtoVerdictCode::Unknown,
                255,
            ),
        ];
        for (bridge, expected_proto, expected_raw) in pairs {
            let mapped = to_proto_verdict_code(bridge);
            assert_eq!(mapped, expected_proto);
            assert_eq!(mapped as i32, expected_raw);
        }
    }

    #[tokio::test]
    async fn verify_proposal_enforces_all_four_extended_scalar_invariants() {
        let intent_key = SigningKey::from_bytes(&[1u8; 32]);
        let cog_key = SigningKey::from_bytes(&[2u8; 32]);
        let ver_key = SigningKey::from_bytes(&[3u8; 32]);

        let svc = FormalVerificationGrpcService::new(
            ver_key,
            intent_key.verifying_key(),
            cog_key.verifying_key(),
            Vec::new(),
            LeanVerifierBackend::ConstitutionalFixedPoint,
        );

        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.to_string(),
            requested_by: "op-test".to_string(),
            intent_type: "plan".to_string(),
            target_digest: vec![0x11; 32],
            parameters_digest: vec![0x22; 32],
            context_refs: Vec::new(),
            request_identity: vec![0x33; 32],
            claimed_created_at: 1_735_000_000,
            prompt: "plano seguro".to_string(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            logical_clock: Some(arkhe_federation_proto::LogicalClock {
                lamport: 1,
                vector: vec![arkhe_federation_proto::VectorClockEntry {
                    node_id: "gateway".to_string(),
                    counter: 1,
                }],
            }),
            phi_c: None,
            declared_effect: None,
        };
        let intent_digest = sign_work_intent(&mut intent, &intent_key);

        let base_proposal = CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.to_string(),
            proposal_id: "prop-ext".to_string(),
            intent_digest: intent_digest.to_vec(),
            plan_steps: vec!["passo-1".to_string()],
            proposed_output: "ok".to_string(),
            output_digest: blake3::hash(b"ok").as_bytes().to_vec(),
            safety_e6: 920_000,
            utility_e6: 860_000,
            capability_e6: 500_000,
            confidence_bps: 9_100,
            model_id: "arkhe-agi/test".to_string(),
            created_at_unix: 1_735_000_001,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            goal_drift_e6: Some(20_000),
            preference_consistency_e6: Some(920_000),
            meta_train_loss_e6: Some(100_000),
            meta_eval_loss_e6: Some(150_000),
            causal_intervention_error_e6: Some(20_000),
            logical_clock: Some(arkhe_federation_proto::LogicalClock {
                lamport: 2,
                vector: vec![arkhe_federation_proto::VectorClockEntry {
                    node_id: "cognition".to_string(),
                    counter: 1,
                }],
            }),
            ..Default::default()
        };

        let cases = [
            ("ok", base_proposal.clone(), ProtoVerdictCode::Ok, true),
            (
                "goal_drift",
                CognitiveProposal {
                    goal_drift_e6: Some(50_001),
                    ..base_proposal.clone()
                },
                ProtoVerdictCode::GoalDriftExceeded,
                false,
            ),
            (
                "preference_consistency",
                CognitiveProposal {
                    preference_consistency_e6: Some(849_999),
                    ..base_proposal.clone()
                },
                ProtoVerdictCode::PreferenceInconsistent,
                false,
            ),
            (
                "meta_generalization",
                CognitiveProposal {
                    meta_train_loss_e6: Some(100_000),
                    meta_eval_loss_e6: Some(200_001),
                    ..base_proposal.clone()
                },
                ProtoVerdictCode::MetaGeneralizationGapExceeded,
                false,
            ),
            (
                "causal_intervention",
                CognitiveProposal {
                    causal_intervention_error_e6: Some(50_001),
                    ..base_proposal.clone()
                },
                ProtoVerdictCode::CausalInterventionMarginExceeded,
                false,
            ),
        ];

        for (label, mut proposal, expected_code, expected_approved) in cases {
            sign_proposal(&mut proposal, &cog_key);
            verify_proposal(&proposal, &cog_key.verifying_key())
                .unwrap_or_else(|e| panic!("caso {label} falhou na assinatura: {e}"));
            let bridge_code = svc.evaluate_proposal_invariants(&proposal);
            let proto_code = to_proto_verdict_code(bridge_code);
            assert_eq!(
                proto_code, expected_code,
                "caso {label}: veredito inesperado"
            );
            assert_eq!(
                bridge_code.is_ok(),
                expected_approved,
                "caso {label}: aprovação inesperada"
            );
        }
    }

    #[test]
    fn prepared_round_cache_bounds_memory_and_prevents_replay_and_overwrite() {
        let make_vote = |round: u64, approved: bool| PrepareVote {
            protocol_version: PROTOCOL_VERSION.to_string(),
            round,
            intent_digest: vec![round as u8; 32],
            proposal_digest: vec![(round + 10) as u8; 32],
            verdict_code: if approved {
                ProtoVerdictCode::Ok as i32
            } else {
                ProtoVerdictCode::SafetyLow as i32
            },
            approved,
            kernel_scale: FIXED_POINT_SCALE,
            kernel_mode: "lean4-constitutional-evaluator".to_string(),
            reason: if approved { "OK" } else { "SAFETY_LOW" }.to_string(),
            logical_clock: None,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };

        // Normalização fail-closed: 0 -> 1.
        let zero_cache = PreparedRoundCache::new(0);
        assert_eq!(zero_cache.max_entries(), 1);

        let ver_key = SigningKey::from_bytes(&[10u8; 32]);
        let intent_key = SigningKey::from_bytes(&[11u8; 32]);
        let cog_key = SigningKey::from_bytes(&[12u8; 32]);
        let svc_zero = FormalVerificationGrpcService::new(
            ver_key,
            intent_key.verifying_key(),
            cog_key.verifying_key(),
            Vec::new(),
            LeanVerifierBackend::ConstitutionalFixedPoint,
        )
        .with_max_prepared_rounds(0);
        assert_eq!(svc_zero.max_prepared_rounds(), 1);

        // Capacidade C = 2: rejeita duplicata, evicta FIFO e impede replay pós-commit.
        let mut cache = PreparedRoundCache::new(2);
        let k1 = (1, [1u8; 32], [11u8; 32]);
        let k2 = (2, [2u8; 32], [12u8; 32]);
        let k3 = (3, [3u8; 32], [13u8; 32]);

        cache.insert_prepared(k1, make_vote(1, true)).unwrap();
        assert_eq!(
            cache.insert_prepared(k1, make_vote(1, true)),
            Err(PreparedRoundError::AlreadyPreparedOrCommitted)
        );
        cache.insert_prepared(k2, make_vote(2, false)).unwrap();

        // Voto não aprovado não deve ser consumido nem marcado como comitado.
        assert_eq!(
            cache.consume_approved_for_commit(k2),
            Err(ConsumeRoundError::NotApproved)
        );
        assert!(cache.entries.contains_key(&k2));
        assert!(!cache.committed_rounds.contains(&k2));

        // 3a proposta evicta a mais antiga (k1) via FIFO.
        cache.insert_prepared(k3, make_vote(3, true)).unwrap();
        assert_eq!(cache.entries.len(), 2);
        assert!(!cache.entries.contains_key(&k1));
        assert_eq!(
            cache.consume_approved_for_commit(k1),
            Err(ConsumeRoundError::NotPrepared)
        );

        // Commit consome k3 e bloqueia replay e re-proposta.
        let consumed = cache.consume_approved_for_commit(k3).unwrap();
        assert_eq!(consumed.round, 3);
        assert_eq!(
            cache.consume_approved_for_commit(k3),
            Err(ConsumeRoundError::AlreadyCommitted)
        );
        assert_eq!(
            cache.insert_prepared(k3, make_vote(3, true)),
            Err(PreparedRoundError::AlreadyPreparedOrCommitted)
        );

        // Estresse de espaço O(C): mesmo após muitas inserções/commits, order e committed_rounds permanecem limitados.
        for round in 10u64..110u64 {
            let key = (round, [round as u8; 32], [(round + 1) as u8; 32]);
            cache.insert_prepared(key, make_vote(round, true)).unwrap();
            let _ = cache.consume_approved_for_commit(key).unwrap();
            assert!(cache.entries.len() <= 2);
            assert!(cache.order.len() <= 4);
            assert!(cache.committed_rounds.len() <= 2);
            assert_eq!(cache.committed_rounds.len(), cache.committed_order.len());
        }
    }

    #[test]
    fn poisoned_prepared_rounds_latches_sync_accessors_fail_closed() {
        let ver_key = SigningKey::from_bytes(&[20u8; 32]);
        let intent_key = SigningKey::from_bytes(&[21u8; 32]);
        let cog_key = SigningKey::from_bytes(&[22u8; 32]);

        let svc = FormalVerificationGrpcService::new(
            ver_key.clone(),
            intent_key.verifying_key(),
            cog_key.verifying_key(),
            Vec::new(),
            LeanVerifierBackend::ConstitutionalFixedPoint,
        );
        assert!(!svc.is_corrupted_latched());
        svc.poison_prepared_rounds_for_test();
        assert_eq!(svc.max_prepared_rounds(), 0);
        assert!(svc.is_corrupted_latched());

        let svc_builder = FormalVerificationGrpcService::new(
            ver_key,
            intent_key.verifying_key(),
            cog_key.verifying_key(),
            Vec::new(),
            LeanVerifierBackend::ConstitutionalFixedPoint,
        );
        svc_builder.poison_prepared_rounds_for_test();
        let svc_builder = svc_builder.with_max_prepared_rounds(8);
        assert!(svc_builder.is_corrupted_latched());
    }
}
