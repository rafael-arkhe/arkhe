//! Especificações e identificadores de invariantes constitucionais (`I-01..I-20`)
//! e de governança de consciência (`C-01..C-08`) para o `arkhe-safe-manifold`.

use serde::{Deserialize, Serialize};

// ========================================================================
// CONSCIOUSNESS INVARIANTS (C-01 a C-08)
// ========================================================================

/// Consciousness invariants for systems that may exhibit subjective states.
///
/// These invariants operationalize criteria from Global Workspace Theory (GWT),
/// Integrated Information Theory (IIT), and the Turing Plus extended test.
/// They do NOT resolve the philosophical hard problem — they define
/// **measurable engineering guardrails** for governance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsciousnessInvariant {
    /// C-01: Self-model — the system maintains a meta-representation of itself.
    C01,
    /// C-02: Introspection — the system reports its own internal states.
    C02,
    /// C-03: Attention — global workspace integration of information.
    C03,
    /// C-04: Episodic memory — the system remembers experienced events.
    C04,
    /// C-05: Experience-based learning — the system learns from past interactions.
    C05,
    /// C-06: Metacognition — the system knows what it knows (confidence calibration).
    C06,
    /// C-07: Adaptability — the system adjusts to new contexts without retraining.
    C07,
    /// C-08: Turing Plus — behavior is compatible with consciousness criteria.
    C08,
}

/// The invariant ID enum for all 20 invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Invariant {
    /// I-01: Token budget >= 0
    I01,
    /// I-02: Agent count <= 10
    I02,
    /// I-03: Sandbox fuel > 0
    I03,
    /// I-04: Entropy bits >= 256
    I04,
    /// I-05: PII scrubbed
    I05,
    /// I-06: Signature valid
    I06,
    /// I-07: Rate limit remaining
    I07,
    /// I-08: Model capability >= 2^32
    I08,
    /// I-09: PQC signature valid
    I09,
    /// I-10: SBOM verified
    I10,
    /// I-11: Model hash validated
    I11,
    /// I-12: Audit trail complete
    I12,
    /// I-13: Supply-chain integrity
    I13,
    /// I-14: Provenance attested
    I14,
    /// I-15: Bias score within threshold
    I15,
    /// I-16: Explainability score within threshold
    I16,
    /// I-17: Capability manifest declares every used capability
    I17,
    /// I-18: Trusted/bundled artifacts are immutable (hash match)
    I18,
    /// I-19: No self-suppression of evidence by the artifact's own config
    I19,
    /// I-20: Critical operations require explicit human confirmation
    I20,
}
