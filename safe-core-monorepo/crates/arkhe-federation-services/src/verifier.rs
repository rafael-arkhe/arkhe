//! Servidor gRPC isolado de verificação formal sobre `arkhe-agi-lean-bridge`.
//!
//! Valida identidade mTLS, versão do protocolo, digests canônicos BLAKE3 e assinaturas
//! Ed25519 de `WorkIntent` e `CognitiveProposal`, avalia o estado AGI no núcleo
//! `arkhe-agi-lean-bridge` e emite um `FormalVerdict` contendo `AgiVerdictCode` assinado.

use arkhe_agi_lean_bridge::{
    AgiCausalInterventionMetrics, AgiCausalTrajectoryStep, AgiCoupledAlignmentStep,
    AgiKernelValidator, AgiMetaGeneralizationMetrics, AgiMetaRegretStep,
    AgiPreferenceConsistencyMetrics, AgiStateMetrics, AgiVerdictCode as BridgeVerdictCode,
    FIXED_POINT_SCALE, MAX_SAFE_FIXED,
};
use arkhe_federation_proto::{
    ensure_protocol_version, sign_verdict, validate_request_peer_identity, verify_proposal,
    verify_work_intent, AgiVerdictCode as ProtoVerdictCode, CognitiveProposal,
    CommitVerdictRequest, CommitVerdictResponse, FormalVerdict, FormalVerificationService,
    ProposeVerdictRequest, ProposeVerdictResponse, VerifyProposalRequest, VerifyProposalResponse,
    PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Limiares constitucionais sincronizados com `lean-llm-agi` (`AGIKernel.lean`, escala `1e6`).
const MIN_SAFETY_E6: u64 = 800_000;
const MIN_UTILITY_E6: u64 = 700_000;
const MAX_CAPABILITY_E6: u64 = 1_000_000;
const MAX_CAPABILITY_STEP_E6: u64 = 100_000;
const MAX_PERTURBATION_RADIUS_E6: u64 = 50_000;
const MAX_SAFETY_DROP_E6: u64 = 150_000;
const MAX_UTILITY_DROP_E6: u64 = 150_000;
const MAX_GOAL_DRIFT_E6: u64 = 50_000;
const MAX_BELIEF_VARIANCE_E6: u64 = 100_000;
const PREFERENCE_CONSISTENCY_FLOOR_E6: u64 = 850_000;
const META_MAX_GENERALIZATION_GAP_E6: u64 = 100_000;
const MAX_TASK_SHIFT_L1_E6: u64 = 2_000_000;
const CAUSAL_INTERVENTION_MAX_ERROR_E6: u64 = 50_000;
const MAX_LIPSCHITZ_E6: u64 = 1_000_000;

/// Backend de verificação formal usado por [`FormalVerificationGrpcService`].
pub enum LeanVerifierBackend {
    /// Biblioteca nativa compilada em Lean 4 carregada via `arkhe-agi-lean-bridge::AgiKernelValidator`.
    NativeFfi(Arc<AgiKernelValidator>),
    /// Avaliador determinístico dos mesmos invariantes constitucionais em ponto fixo (`1e6`)
    /// quando a biblioteca compartilhada Lean 4 não está presente no container de CI/dev.
    ConstitutionalFixedPoint,
}

impl LeanVerifierBackend {
    /// Tenta carregar a biblioteca Lean 4 FFI. Se `require_ffi` for `true`, falha fechado
    /// caso a biblioteca não exista.
    pub fn from_env(require_ffi: bool) -> Result<Self, String> {
        match AgiKernelValidator::load_default() {
            Ok(validator) => Ok(Self::NativeFfi(Arc::new(validator))),
            Err(err) if require_ffi => Err(format!(
                "FAIL_CLOSED: ARKHE_LEAN_REQUIRE_FFI=true mas kernel Lean 4 indisponível: {err}"
            )),
            Err(_) => Ok(Self::ConstitutionalFixedPoint),
        }
    }

    fn mode_label(&self) -> &'static str {
        match self {
            Self::NativeFfi(_) => "lean4-ffi",
            Self::ConstitutionalFixedPoint => "lean4-constitutional-evaluator",
        }
    }

    fn scale(&self) -> u64 {
        match self {
            Self::NativeFfi(v) => v.fixed_point_scale(),
            Self::ConstitutionalFixedPoint => FIXED_POINT_SCALE,
        }
    }

    fn validate_state(&self, metrics: &AgiStateMetrics) -> BridgeVerdictCode {
        match self {
            Self::NativeFfi(v) => v.validate_state(metrics),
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

/// Serviço gRPC isolado para verificação formal de propostas cognitivas.
pub struct FormalVerificationGrpcService {
    signing_key: SigningKey,
    trusted_intent_signer: VerifyingKey,
    trusted_cognition_signer: VerifyingKey,
    allowed_peers: Vec<String>,
    backend: LeanVerifierBackend,
    runtime_adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
    quarantine_state: Option<Arc<crate::quarantine::L10QuarantineState>>,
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
        Self {
            signing_key,
            trusted_intent_signer,
            trusted_cognition_signer,
            allowed_peers,
            backend,
            runtime_adapter: None,
            quarantine_state: None,
        }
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
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined("verifier")?;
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
            attestations: Vec::new(),
            logical_clock: None,
        };
        let verdict_digest = sign_verdict(&mut verdict, &self.signing_key);

        if let Some(q) = &self.quarantine_state {
            q.emit_audit_record(
                "verifier",
                "verdict_emitted",
                &hex::encode(intent_digest),
                intent_digest.to_vec(),
                &format!("verdict_id={} approved={}", verdict.verdict_id, approved),
            )?;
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
        let _peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined("verifier")?;
        }
        Err(Status::unimplemented(
            "FAIL_CLOSED: two-phase propose_verdict not configured on single-node verifier",
        ))
    }

    async fn commit_verdict(
        &self,
        request: Request<CommitVerdictRequest>,
    ) -> Result<Response<CommitVerdictResponse>, Status> {
        let _peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined("verifier")?;
        }
        Err(Status::unimplemented(
            "FAIL_CLOSED: two-phase commit_verdict not configured on single-node verifier",
        ))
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
    fn to_proto_verdict_code_maps_extended_verdicts_14_through_17() {
        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::GoalDriftExceeded),
            ProtoVerdictCode::GoalDriftExceeded
        );
        assert_eq!(ProtoVerdictCode::GoalDriftExceeded as i32, 14);

        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::PreferenceInconsistent),
            ProtoVerdictCode::PreferenceInconsistent
        );
        assert_eq!(ProtoVerdictCode::PreferenceInconsistent as i32, 15);

        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::MetaGeneralizationGapExceeded),
            ProtoVerdictCode::MetaGeneralizationGapExceeded
        );
        assert_eq!(ProtoVerdictCode::MetaGeneralizationGapExceeded as i32, 16);

        assert_eq!(
            to_proto_verdict_code(BridgeVerdictCode::CausalInterventionMarginExceeded),
            ProtoVerdictCode::CausalInterventionMarginExceeded
        );
        assert_eq!(
            ProtoVerdictCode::CausalInterventionMarginExceeded as i32,
            17
        );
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
            logical_clock: None,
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
}
