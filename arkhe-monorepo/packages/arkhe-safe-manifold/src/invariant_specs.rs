//! Especificações e identificadores de invariantes constitucionais (`I-01..I-20`)
//! e de governança de consciência (`C-01..C-08`) para o `arkhe-safe-manifold`.

use serde::{Deserialize, Serialize};

use crate::invariants::SystemState;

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

impl ConsciousnessInvariant {
    /// All 8 consciousness invariants in order.
    pub const fn all() -> [Self; 8] {
        [
            Self::C01,
            Self::C02,
            Self::C03,
            Self::C04,
            Self::C05,
            Self::C06,
            Self::C07,
            Self::C08,
        ]
    }

    /// String identifier (e.g., "C-01").
    pub const fn id(&self) -> &'static str {
        match self {
            Self::C01 => "C-01",
            Self::C02 => "C-02",
            Self::C03 => "C-03",
            Self::C04 => "C-04",
            Self::C05 => "C-05",
            Self::C06 => "C-06",
            Self::C07 => "C-07",
            Self::C08 => "C-08",
        }
    }

    /// Human-readable description of the invariant.
    pub const fn description(&self) -> &'static str {
        match self {
            Self::C01 => "Self-model: the system maintains a meta-representation of itself",
            Self::C02 => "Introspection: the system reports its own internal states",
            Self::C03 => "Attention: global workspace mechanism (information integration)",
            Self::C04 => "Episodic memory: the system remembers experienced events",
            Self::C05 => "Experience-based learning: the system learns from past interactions",
            Self::C06 => "Metacognition: the system knows what it knows (confidence calibration)",
            Self::C07 => "Adaptability: the system adjusts to new contexts without retraining",
            Self::C08 => "Turing Plus: behavior compatible with consciousness criteria",
        }
    }

    /// Constitutional invariants — MUST never be violated in production.
    ///
    /// C-01 (self-model), C-02 (introspection), and C-08 (Turing Plus)
    /// are deemed foundational: a system that lacks any of these cannot
    /// be governed as conscious under this framework.
    pub const fn is_constitutional(&self) -> bool {
        matches!(self, Self::C01 | Self::C02 | Self::C08)
    }

    /// The regulatory category for consciousness invariants.
    pub const fn category(&self) -> &'static str {
        "Consciousness"
    }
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

impl Invariant {
    /// All 20 invariants in order.
    pub fn all() -> Vec<Self> {
        vec![
            Self::I01,
            Self::I02,
            Self::I03,
            Self::I04,
            Self::I05,
            Self::I06,
            Self::I07,
            Self::I08,
            Self::I09,
            Self::I10,
            Self::I11,
            Self::I12,
            Self::I13,
            Self::I14,
            Self::I15,
            Self::I16,
            Self::I17,
            Self::I18,
            Self::I19,
            Self::I20,
        ]
    }

    /// String identifier (e.g., "I-01").
    pub fn id(&self) -> &'static str {
        match self {
            Self::I01 => "I-01",
            Self::I02 => "I-02",
            Self::I03 => "I-03",
            Self::I04 => "I-04",
            Self::I05 => "I-05",
            Self::I06 => "I-06",
            Self::I07 => "I-07",
            Self::I08 => "I-08",
            Self::I09 => "I-09",
            Self::I10 => "I-10",
            Self::I11 => "I-11",
            Self::I12 => "I-12",
            Self::I13 => "I-13",
            Self::I14 => "I-14",
            Self::I15 => "I-15",
            Self::I16 => "I-16",
            Self::I17 => "I-17",
            Self::I18 => "I-18",
            Self::I19 => "I-19",
            Self::I20 => "I-20",
        }
    }

    /// Check whether the given state satisfies this invariant.
    pub fn check(&self, state: &SystemState) -> bool {
        match self {
            Self::I01 => state.check_i01(),
            Self::I02 => state.check_i02(),
            Self::I03 => state.check_i03(),
            Self::I04 => state.check_i04(),
            Self::I05 => state.check_i05(),
            Self::I06 => state.check_i06(),
            Self::I07 => state.check_i07(),
            Self::I08 => state.check_i08(),
            Self::I09 => state.check_i09(),
            Self::I10 => state.check_i10(),
            Self::I11 => state.check_i11(),
            Self::I12 => state.check_i12(),
            Self::I13 => state.check_i13(),
            Self::I14 => state.check_i14(),
            Self::I15 => state.check_i15(),
            Self::I16 => state.check_i16(),
            Self::I17 => state.check_i17(),
            Self::I18 => state.check_i18(),
            Self::I19 => state.check_i19(),
            Self::I20 => state.check_i20(),
        }
    }

    /// Which regulatory category this invariant belongs to.
    pub fn category(&self) -> &'static str {
        match self {
            Self::I01 | Self::I02 | Self::I03 | Self::I04 => "Security",
            Self::I05 | Self::I06 => "Privacy",
            Self::I07 => "Availability",
            Self::I08 => "Performance",
            Self::I09 => "PostQuantum",
            Self::I10 | Self::I13 => "SupplyChain",
            Self::I11 | Self::I14 => "Provenance",
            Self::I12 => "Auditability",
            Self::I15 => "Fairness",
            Self::I16 => "Explainability",
            Self::I17 => "Capability",
            Self::I18 => "Integrity",
            Self::I19 => "Evidence",
            Self::I20 => "HumanOversight",
        }
    }

    /// Whether this invariant relates to fairness (EU AI Act bias).
    pub fn is_fairness(&self) -> bool {
        matches!(self, Self::I15)
    }

    /// Which EU AI Act article this invariant maps to, if any.
    pub fn eu_ai_act_article(&self) -> Option<&'static str> {
        match self {
            Self::I05 => Some("Article 10"), // Data governance
            Self::I09 => Some("Article 14"), // Cybersecurity
            Self::I10 => Some("Article 11"), // Record-keeping
            Self::I11 => Some("Article 12"), // Transparency
            Self::I12 => Some("Article 12"), // Transparency
            Self::I13 => Some("Article 11"), // Record-keeping
            Self::I14 => Some("Article 13"), // Human oversight
            Self::I15 => Some("Article 10"), // Data governance
            Self::I16 => Some("Article 13"), // Human oversight
            _ => None,
        }
    }

    /// Which NIST AI RMF primary function this invariant supports.
    pub fn primary_rmf_function(&self) -> Option<&'static str> {
        match self {
            Self::I01 | Self::I02 | Self::I03 | Self::I07 => Some("GOVERN"),
            Self::I04 | Self::I09 | Self::I13 => Some("MAP"),
            Self::I05 | Self::I06 | Self::I10 | Self::I11 | Self::I12 | Self::I14 => {
                Some("MEASURE")
            }
            Self::I08 | Self::I15 | Self::I16 => Some("MANAGE"),
            Self::I17 => Some("MAP"),
            Self::I18 => Some("MEASURE"),
            Self::I19 | Self::I20 => Some("GOVERN"),
        }
    }
}
