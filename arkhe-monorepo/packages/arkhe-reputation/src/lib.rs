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
    compute_dissent_log_hash, proposal_id_hash, BridgingMetrics, DissentEntry, GovernanceError,
    GovernanceMatrix, PluralDeliberationAttestation, PluralVote, Proposal, ReputationMatrix, Voter,
    BPS_SCALE, DEFAULT_MIN_BRIDGING_SCORE_BPS, DEFAULT_MIN_GROUP_COUNT,
    DEFAULT_MIN_GROUP_SUPPORT_BPS, DEFAULT_MIN_QUORUM_RATIO, DISSENT_LOG_DOMAIN_TAG,
    PLURAL_DELIBERATION_DOMAIN_TAG, PLURAL_DELIBERATION_SCHEMA_VERSION,
};
pub use reputation::{evaluate_node_reputation, ReputationScore, TOON_DECAY_DAYS};
