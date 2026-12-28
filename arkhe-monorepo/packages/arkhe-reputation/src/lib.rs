//! ARKHE REPUTATION — reputação de operadores TOON (#4),
//! matriz de governança por esperança estatística (#15) e certifier automático (#17).

#![deny(unsafe_code)]

pub mod certifier;
pub mod governance;
pub mod reputation;

pub use certifier::{Certificate, Certifier, VerificationStatus, MIN_CERTIFIER_REPUTATION};
pub use governance::{
    GovernanceError, GovernanceMatrix, Proposal, ReputationMatrix, Voter, DEFAULT_MIN_QUORUM_RATIO,
};
pub use reputation::{evaluate_node_reputation, ReputationScore, TOON_DECAY_DAYS};
