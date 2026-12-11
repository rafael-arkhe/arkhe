use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Struct `SessionTrajectory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTrajectory {
    /// Field `id`.
    pub id: String,
    /// Field `agent_did`.
    pub agent_did: String,
    /// Field `turns`.
    pub turns: Vec<Turn>,
    /// Field `artifacts`.
    pub artifacts: Vec<Artifact>,
    /// Field `start_time`.
    pub start_time: DateTime<Utc>,
    /// Field `end_time`.
    pub end_time: Option<DateTime<Utc>>,
    /// Field `metadata`.
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Struct `Turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Turn {
    /// Field `id`.
    pub id: String,
    /// Field `role`.
    pub role: TurnRole,
    /// Field `content`.
    pub content: String,
    /// Field `timestamp`.
    pub timestamp: DateTime<Utc>,
    /// Field `reasoning`.
    pub reasoning: Option<String>,
    /// Field `validation`.
    pub validation: Option<String>,
    /// Field `artifacts`.
    pub artifacts: Vec<String>,
    /// Field `confidence`.
    pub confidence: Option<f32>,
    /// Field `causal_links`.
    pub causal_links: Vec<CausalLink>,
}

/// Enum `TurnRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TurnRole {
    /// Variant `User`.
    User,
    /// Variant `Assistant`.
    Assistant,
    /// Variant `System`.
    System,
    /// Variant `Tool`.
    Tool,
}

impl std::fmt::Display for TurnRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User => write!(f, "user"),
            Self::Assistant => write!(f, "assistant"),
            Self::System => write!(f, "system"),
            Self::Tool => write!(f, "tool"),
        }
    }
}

/// Struct `CausalLink`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CausalLink {
    /// Field `from_turn`.
    pub from_turn: String,
    /// Field `to_turn`.
    pub to_turn: String,
    /// Field `relation`.
    pub relation: CausalRelation,
    /// Field `strength`.
    pub strength: f32,
}

/// Enum `CausalRelation`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CausalRelation {
    /// Variant `Premise`.
    Premise,
    /// Variant `Correction`.
    Correction,
    /// Variant `Refinement`.
    Refinement,
    /// Variant `Validation`.
    Validation,
}

/// Struct `Artifact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    /// Field `id`.
    pub id: String,
    /// Field `artifact_type`.
    pub artifact_type: ArtifactType,
    /// Field `content`.
    pub content: String,
    /// Field `metadata`.
    pub metadata: HashMap<String, serde_json::Value>,
    /// Field `compilable`.
    pub compilable: Option<bool>,
    /// Field `tests_passed`.
    pub tests_passed: Option<bool>,
    /// Field `errors`.
    pub errors: Vec<String>,
}

/// Enum `ArtifactType`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ArtifactType {
    /// Variant `Code`.
    Code,
    /// Variant `Test`.
    Test,
    /// Variant `Configuration`.
    Configuration,
    /// Variant `Architecture`.
    Architecture,
    /// Variant `Documentation`.
    Documentation,
    /// Variant `Other`.
    Other,
}

/// Struct `DimensionScore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionScore {
    /// Field `score`.
    pub score: f32,
    /// Field `details`.
    pub details: String,
    /// Field `evidence`.
    pub evidence: Vec<String>,
}

impl DimensionScore {
    /// Associated function `new`.
    pub fn new(score: f32, details: impl Into<String>) -> Self {
        Self {
            score: score.clamp(0.0, 1.0),
            details: details.into(),
            evidence: Vec::new(),
        }
    }
    /// Method `with_evidence`.
    pub fn with_evidence(mut self, evidence: Vec<String>) -> Self {
        self.evidence = evidence;
        self
    }
}

/// Struct `EvaluationResult`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationResult {
    /// Field `session_id`.
    pub session_id: String,
    /// Field `overall_score`.
    pub overall_score: f32,
    /// Field `dimensions`.
    pub dimensions: Vec<EvaluationDimension>,
    /// Field `summary`.
    pub summary: String,
    /// Field `highlights`.
    pub highlights: Vec<String>,
    /// Field `concerns`.
    pub concerns: Vec<String>,
    /// Field `suggestions`.
    pub suggestions: Vec<String>,
}

/// Struct `EvaluationDimension`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationDimension {
    /// Field `name`.
    pub name: String,
    /// Field `score`.
    pub score: f32,
    /// Field `weight`.
    pub weight: f32,
    /// Field `details`.
    pub details: String,
    /// Field `evidence`.
    pub evidence: Vec<String>,
}
