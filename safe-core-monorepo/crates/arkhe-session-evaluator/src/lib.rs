//! Avaliador de sessões em dois estágios (telemetria determinística + juiz semântico fora de banda).

#![warn(missing_docs)]
#![deny(unsafe_code)]

/// Module `artifact_analyzer`.
pub mod artifact_analyzer;
/// Module `causal_consistency`.
pub mod causal_consistency;
/// Module `contradiction`.
pub mod contradiction;
/// Module `evaluator`.
pub mod evaluator;
/// Module `judge`.
pub mod judge;
/// Module `risk_localizer`.
pub mod risk_localizer;
/// Module `types`.
pub mod types;
/// Module `validation_detector`.
pub mod validation_detector;

pub use contradiction::ContradictionScorer;
pub use evaluator::{PrefixRiskState, SessionEvaluator, DEFAULT_MAX_CAUSAL_UPLIFT};
pub use judge::{
    parse_judge_verdict, InferenceSessionJudge, JudgeConfig, JudgeError, JudgeVerdict,
    SanitizedArtifact, SanitizedTrajectory, SanitizedTurn, SessionJudge, FAIL_CLOSED_SCORE_CAP,
};
pub use risk_localizer::{
    parse_risk_step_judge_output, HybridRiskStepLocalizer, RiskStepJudge, RiskStepJudgeOutput,
};
pub use types::*;
