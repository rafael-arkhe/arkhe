//! Crate documentation.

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
/// Module `types`.
pub mod types;
/// Module `validation_detector`.
pub mod validation_detector;

pub use contradiction::ContradictionScorer;
pub use evaluator::SessionEvaluator;
pub use types::*;
