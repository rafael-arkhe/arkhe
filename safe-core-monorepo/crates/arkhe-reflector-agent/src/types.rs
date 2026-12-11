use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Struct `ReflectionReport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflectionReport {
    /// Field `session_id`.
    pub session_id: String,
    /// Field `timestamp`.
    pub timestamp: DateTime<Utc>,
    /// Field `causal_patterns`.
    pub causal_patterns: Vec<ExtractedPattern>,
    /// Field `procedural_skills`.
    pub procedural_skills: Vec<ExtractedPattern>,
    /// Field `self_corrections`.
    pub self_corrections: Vec<String>,
    /// Field `recommendations`.
    pub recommendations: Vec<String>,
    /// Field `quality_score`.
    pub quality_score: f32,
}

/// Struct `ExtractedPattern`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedPattern {
    /// Field `id`.
    pub id: String,
    /// Field `pattern_type`.
    pub pattern_type: PatternType,
    /// Field `description`.
    pub description: String,
    /// Field `trigger`.
    pub trigger: String,
    /// Field `confidence`.
    pub confidence: f32,
    /// Field `source_turns`.
    pub source_turns: Vec<String>,
}

/// Enum `PatternType`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PatternType {
    /// Variant `CausalRule`.
    CausalRule,
    /// Variant `ProceduralSkill`.
    ProceduralSkill,
    /// Variant `NegativeConstraint`.
    NegativeConstraint,
    /// Variant `SelfCorrection`.
    SelfCorrection,
}

/// Struct `ReflectorConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReflectorConfig {
    /// Field `min_confidence`.
    pub min_confidence: f32,
    /// Field `max_patterns_per_session`.
    pub max_patterns_per_session: usize,
}

impl Default for ReflectorConfig {
    fn default() -> Self {
        Self {
            min_confidence: 0.5,
            max_patterns_per_session: 20,
        }
    }
}
