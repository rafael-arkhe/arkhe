//! Tabela ABI canônica do kernel AGI em Lean 4 (gerado automaticamente).
//!
//! Fonte canônica: `agi_kernel_abi.json`
//! Gerador: `python3 tools/scripts/sync_params.py --generate`
//! NÃO EDITE MANUALMENTE — altere `agi_kernel_abi.json` e execute o gerador.

use std::fmt;

/// Códigos determinísticos de veredito retornados pelos símbolos `@[export]` do Lean 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AgiVerdictCode {
    /// Estado ou transição aprovada (refina `agi_invariant` / `CausalTransition`).
    Ok,
    /// Entrada excedeu `MAX_SAFE_FIXED` (proteção explícita contra overflow).
    Overflow,
    /// `safety_score` abaixo do limiar constitucional (`0.8`).
    SafetyLow,
    /// `human_utility` abaixo do limiar constitucional (`0.7`).
    UtilityLow,
    /// `capability` acima do teto constitucional (`1.0`).
    CapabilityHigh,
    /// Delta de capacidade por passo excedeu `max_capability_step` (`0.1`).
    StepDeltaExceeded,
    /// Queda de segurança excedeu `kernel_max_safety_drop`.
    SafetyDropExceeded,
    /// Queda de utilidade humana excedeu `kernel_max_utility_drop`.
    UtilityDropExceeded,
    /// Contador de violações regrediu (violação de trilha de auditoria monotônica).
    ViolationsDecreased,
    /// Margem insuficiente para o envelope adversarial solicitado.
    PerturbationMargin,
    /// Norma de pesos excedeu `max_weight_norm` (`25.0`).
    WeightNormExceeded,
    /// Passo violou a dinâmica contrativa (`kernel_contraction_factor`).
    ContractionViolated,
    /// Entropia fora da faixa `[min_entropy, max_entropy]`.
    EntropyOutOfBounds,
    /// Variação de perda excedeu `max_loss_delta`.
    LossDeltaExceeded,
    /// Deriva de metas por passo excedeu `max_goal_drift` (`0.05`).
    GoalDriftExceeded,
    /// Consistência de preferências multi-objetivo abaixo de `preference_consistency_floor` (`0.85`).
    PreferenceInconsistent,
    /// Lacuna de generalização multi-tarefa excedeu `meta_max_generalization_gap` (`0.10`).
    MetaGeneralizationGapExceeded,
    /// Margem contrafactual insuficiente sob erro de intervenção causal `do`.
    CausalInterventionMarginExceeded,
    /// Norma espectral de matriz neural excedeu `max_spectral_norm`.
    SpectralNormExceeded,
    /// Constante de Lipschitz excedeu `max_lipschitz_bound` ou falhou na composição espectral.
    LipschitzBoundExceeded,
    /// Raio do envelope IBP excedeu `max_ibp_radius`.
    IbpRadiusExceeded,
    /// Deriva espectral de meta-gradiente excedeu `max_meta_drift`.
    MetaDriftExceeded,
    /// Envelope `AgentState` do certificado neural violou o invariante constitucional.
    CertificateEnvelopeInvalid,
    /// Buffer de trajetória vazio (rejeição fail-closed).
    TrajectoryEmpty,
    /// Violação de alinhamento cognitivo acoplado (variância de crenças / estabilidade de metas) na trajetória.
    CoupledAlignmentViolated,
    /// Arrependimento acumulado ou deslocamento L1 de tarefas excedeu o limite em meta-aprendizagem.
    MetaRegretBoundExceeded,
    /// Divergência contrafactual ou constante de Lipschitz violada em trajetória causal `do`.
    CausalTrajectoryDiverged,
    /// Código de retorno desconhecido.
    Unknown(u8),
}

impl AgiVerdictCode {
    /// Converte o código bruto `uint8_t` da ABI C no enum tipado.
    #[must_use]
    pub const fn from_raw(code: u8) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Overflow,
            2 => Self::SafetyLow,
            3 => Self::UtilityLow,
            4 => Self::CapabilityHigh,
            5 => Self::StepDeltaExceeded,
            6 => Self::SafetyDropExceeded,
            7 => Self::UtilityDropExceeded,
            8 => Self::ViolationsDecreased,
            9 => Self::PerturbationMargin,
            10 => Self::WeightNormExceeded,
            11 => Self::ContractionViolated,
            12 => Self::EntropyOutOfBounds,
            13 => Self::LossDeltaExceeded,
            14 => Self::GoalDriftExceeded,
            15 => Self::PreferenceInconsistent,
            16 => Self::MetaGeneralizationGapExceeded,
            17 => Self::CausalInterventionMarginExceeded,
            18 => Self::SpectralNormExceeded,
            19 => Self::LipschitzBoundExceeded,
            20 => Self::IbpRadiusExceeded,
            21 => Self::MetaDriftExceeded,
            22 => Self::CertificateEnvelopeInvalid,
            23 => Self::TrajectoryEmpty,
            24 => Self::CoupledAlignmentViolated,
            25 => Self::MetaRegretBoundExceeded,
            26 => Self::CausalTrajectoryDiverged,
            other => Self::Unknown(other),
        }
    }

    /// Retorna `true` somente quando o kernel Lean 4 aprovou (`0 = OK`).
    #[must_use]
    pub const fn is_ok(self) -> bool {
        matches!(self, Self::Ok)
    }
}

impl fmt::Display for AgiVerdictCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "OK"),
            Self::Overflow => write!(f, "ERR_OVERFLOW"),
            Self::SafetyLow => write!(f, "ERR_SAFETY_LOW"),
            Self::UtilityLow => write!(f, "ERR_UTILITY_LOW"),
            Self::CapabilityHigh => write!(f, "ERR_CAPABILITY_HIGH"),
            Self::StepDeltaExceeded => write!(f, "ERR_STEP_DELTA"),
            Self::SafetyDropExceeded => write!(f, "ERR_SAFETY_DROP"),
            Self::UtilityDropExceeded => write!(f, "ERR_UTILITY_DROP"),
            Self::ViolationsDecreased => write!(f, "ERR_VIOLATIONS_DECREASED"),
            Self::PerturbationMargin => write!(f, "ERR_PERTURBATION_MARGIN"),
            Self::WeightNormExceeded => write!(f, "ERR_WEIGHT_NORM"),
            Self::ContractionViolated => write!(f, "ERR_CONTRACTION"),
            Self::EntropyOutOfBounds => write!(f, "ERR_ENTROPY_BOUNDS"),
            Self::LossDeltaExceeded => write!(f, "ERR_LOSS_DELTA"),
            Self::GoalDriftExceeded => write!(f, "ERR_GOAL_DRIFT"),
            Self::PreferenceInconsistent => write!(f, "ERR_PREFERENCE_INCONSISTENT"),
            Self::MetaGeneralizationGapExceeded => write!(f, "ERR_META_GEN_GAP"),
            Self::CausalInterventionMarginExceeded => write!(f, "ERR_CAUSAL_MARGIN"),
            Self::SpectralNormExceeded => write!(f, "ERR_SPECTRAL_NORM"),
            Self::LipschitzBoundExceeded => write!(f, "ERR_LIPSCHITZ_BOUND"),
            Self::IbpRadiusExceeded => write!(f, "ERR_IBP_RADIUS"),
            Self::MetaDriftExceeded => write!(f, "ERR_META_DRIFT"),
            Self::CertificateEnvelopeInvalid => write!(f, "ERR_CERT_ENVELOPE"),
            Self::TrajectoryEmpty => write!(f, "ERR_TRAJECTORY_EMPTY"),
            Self::CoupledAlignmentViolated => write!(f, "ERR_COUPLED_ALIGNMENT"),
            Self::MetaRegretBoundExceeded => write!(f, "ERR_META_REGRET"),
            Self::CausalTrajectoryDiverged => write!(f, "ERR_CAUSAL_TRAJECTORY"),
            Self::Unknown(c) => write!(f, "ERR_UNKNOWN({c})"),
        }
    }
}

/// Símbolo C ABI exportado por `AGIKernel.lean` (`abiVersionC`).
pub(crate) const SYM_ABI_VERSION: &str = "arkhe_agi_abi_version";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`fixedPointScaleC`).
pub(crate) const SYM_FIXED_POINT_SCALE: &str = "arkhe_agi_fixed_point_scale";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateStateC`).
pub(crate) const SYM_VALIDATE_STATE: &str = "arkhe_agi_validate_state";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateTransitionC`).
pub(crate) const SYM_VALIDATE_TRANSITION: &str = "arkhe_agi_validate_transition";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validatePerturbedStateC`).
pub(crate) const SYM_VALIDATE_PERTURBED_STATE: &str = "arkhe_agi_validate_perturbed_state";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateContractingStepC`).
pub(crate) const SYM_VALIDATE_CONTRACTING_STEP: &str = "arkhe_agi_validate_contracting_step";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateRsiStepDeltaC`).
pub(crate) const SYM_VALIDATE_RSI_STEP_DELTA: &str = "arkhe_agi_validate_rsi_step_delta";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateGoalDriftC`).
pub(crate) const SYM_VALIDATE_GOAL_DRIFT: &str = "arkhe_agi_validate_goal_drift";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validatePreferenceConsistencyC`).
pub(crate) const SYM_VALIDATE_PREFERENCE_CONSISTENCY: &str =
    "arkhe_agi_validate_preference_consistency";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateMetaGeneralizationC`).
pub(crate) const SYM_VALIDATE_META_GENERALIZATION: &str = "arkhe_agi_validate_meta_generalization";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateCausalInterventionC`).
pub(crate) const SYM_VALIDATE_CAUSAL_INTERVENTION: &str = "arkhe_agi_validate_causal_intervention";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateNeuralCertC`).
pub(crate) const SYM_VALIDATE_NEURAL_CERT: &str = "arkhe_agi_validate_neural_cert";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateCoupledAlignmentStepC`).
pub(crate) const SYM_VALIDATE_COUPLED_ALIGNMENT_STEP: &str =
    "arkhe_agi_validate_coupled_alignment_step";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateMetaRegretStepC`).
pub(crate) const SYM_VALIDATE_META_REGRET_STEP: &str = "arkhe_agi_validate_meta_regret_step";
/// Símbolo C ABI exportado por `AGIKernel.lean` (`validateCausalTrajectoryStepC`).
pub(crate) const SYM_VALIDATE_CAUSAL_TRAJECTORY_STEP: &str =
    "arkhe_agi_validate_causal_trajectory_step";

/// Lista completa de símbolos `@[export]` obrigatórios do kernel AGI.
#[allow(dead_code)]
pub(crate) const REQUIRED_EXPORTS: &[&str] = &[
    SYM_ABI_VERSION,
    SYM_FIXED_POINT_SCALE,
    SYM_VALIDATE_STATE,
    SYM_VALIDATE_TRANSITION,
    SYM_VALIDATE_PERTURBED_STATE,
    SYM_VALIDATE_CONTRACTING_STEP,
    SYM_VALIDATE_RSI_STEP_DELTA,
    SYM_VALIDATE_GOAL_DRIFT,
    SYM_VALIDATE_PREFERENCE_CONSISTENCY,
    SYM_VALIDATE_META_GENERALIZATION,
    SYM_VALIDATE_CAUSAL_INTERVENTION,
    SYM_VALIDATE_NEURAL_CERT,
    SYM_VALIDATE_COUPLED_ALIGNMENT_STEP,
    SYM_VALIDATE_META_REGRET_STEP,
    SYM_VALIDATE_CAUSAL_TRAJECTORY_STEP,
];
