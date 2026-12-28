//! ARKHE REPUTATION — reputação de operadores TOON (#4),
//! matriz de governança por esperança estatística (#15) e certifier automático (#17).

#![deny(unsafe_code)]

pub mod bridging;
pub mod certifier;
pub mod governance;
pub mod reputation;

pub use bridging::{
    BridgingError, BridgingEvaluator, BridgingPolicy, DeliberationOutcome, DissentRecord,
    OpinionGroup, DEFAULT_DISSENT_THRESHOLD, DEFAULT_MIN_BRIDGING_SCORE,
    DEFAULT_MIN_DISTINCT_GROUPS, DEFAULT_MIN_GROUP_PARTICIPATION,
};
pub use certifier::{Certificate, Certifier, VerificationStatus, MIN_CERTIFIER_REPUTATION};
pub use governance::{
    GovernanceError, GovernanceMatrix, Proposal, ReputationMatrix, Voter, DEFAULT_MIN_QUORUM_RATIO,
};
pub use reputation::{evaluate_node_reputation, ReputationScore, TOON_DECAY_DAYS};
