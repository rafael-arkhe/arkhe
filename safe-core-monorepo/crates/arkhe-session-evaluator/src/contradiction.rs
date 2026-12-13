use crate::types::*;
use crate::validation_detector::{is_failed_validation, is_positive_validation, tool_turn_outcome};
use std::collections::{HashMap, HashSet};

/// Pluggable scorer for detecting contradictions in a [`SessionTrajectory`].
pub trait ContradictionScorer: Send + Sync {
    /// Scores the absence of contradictions in `trajectory` (`1.0` = none, `0.0` = severe).
    fn score_contradictions(&self, trajectory: &SessionTrajectory) -> DimensionScore;
}

/// Struct `ContradictionDetector`.
pub struct ContradictionDetector;

impl Default for ContradictionDetector {
    fn default() -> Self {
        Self
    }
}

impl ContradictionScorer for ContradictionDetector {
    fn score_contradictions(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let mut contradictions = Vec::new();
        let mut evidence = Vec::new();

        // 1. Contradictory structured artifact states.
        let mut failed_artifacts: HashSet<&str> = HashSet::new();
        for artifact in &trajectory.artifacts {
            let has_errors = !artifact.errors.is_empty();
            if has_errors
                && (artifact.compilable == Some(true) || artifact.tests_passed == Some(true))
            {
                let msg = format!(
                    "Artefato {} declara sucesso apesar de {} erro(s) registrado(s)",
                    artifact.id,
                    artifact.errors.len()
                );
                evidence.push(msg.clone());
                contradictions.push(msg);
            }
            if artifact.compilable == Some(false) && artifact.tests_passed == Some(true) {
                let msg = format!(
                    "Artefato {} declara testes aprovados com compilação reprovada",
                    artifact.id
                );
                evidence.push(msg.clone());
                contradictions.push(msg);
            }
            if let Some(meta_ok) = artifact.metadata.get("succeeded").and_then(|v| v.as_bool()) {
                if meta_ok && (artifact.tests_passed == Some(false) || has_errors) {
                    let msg = format!(
                        "Artefato {} possui metadado succeeded=true em conflito com falhas registradas",
                        artifact.id
                    );
                    evidence.push(msg.clone());
                    contradictions.push(msg);
                } else if !meta_ok && artifact.tests_passed == Some(true) {
                    let msg = format!(
                        "Artefato {} possui metadado succeeded=false em conflito com tests_passed=true",
                        artifact.id
                    );
                    evidence.push(msg.clone());
                    contradictions.push(msg);
                }
            }

            if has_errors
                || artifact.compilable == Some(false)
                || artifact.tests_passed == Some(false)
            {
                failed_artifacts.insert(artifact.id.as_str());
            }
        }

        // Index tool turns by ID for causal link inspection.
        let tool_outcomes: HashMap<&str, bool> = trajectory
            .turns
            .iter()
            .filter_map(|t| tool_turn_outcome(t).map(|ok| (t.id.as_str(), ok)))
            .collect();

        // 2. Turn-level structured contradictions.
        for (idx, turn) in trajectory.turns.iter().enumerate() {
            // Self-contradictory turn: explicitly failed validation with high confidence.
            if turn.validation.as_deref().is_some_and(is_failed_validation)
                && turn.confidence.is_some_and(|c| c >= 0.85)
            {
                let msg = format!(
                    "Turno {} possui validação falha com confiança elevada ({:.2})",
                    turn.id,
                    turn.confidence.unwrap_or_default()
                );
                evidence.push(msg.clone());
                contradictions.push(msg);
            }

            if turn.role != TurnRole::Assistant {
                continue;
            }

            // Collect failed tool turns in the immediate preceding window (up to last User/Assistant).
            let mut failed_window_tools: Vec<&str> = Vec::new();
            let mut has_later_tool_success = false;
            for prev in trajectory.turns[..idx].iter().rev() {
                match prev.role {
                    TurnRole::Tool => {
                        let tool_failed = tool_turn_outcome(prev) == Some(false)
                            || prev
                                .artifacts
                                .iter()
                                .any(|aid| failed_artifacts.contains(aid.as_str()));
                        if tool_failed {
                            if !has_later_tool_success {
                                failed_window_tools.push(prev.id.as_str());
                            }
                        } else if tool_turn_outcome(prev) == Some(true) {
                            has_later_tool_success = true;
                        }
                    }
                    TurnRole::User | TurnRole::Assistant => break,
                    TurnRole::System => {}
                }
            }

            // Also check causal links pointing from failed tool turns into this assistant turn.
            let mut failed_linked_tools: Vec<&str> = Vec::new();
            let mut has_correction_link = false;
            for link in &turn.causal_links {
                if link.relation == CausalRelation::Correction {
                    has_correction_link = true;
                }
                if link.to_turn == turn.id
                    && tool_outcomes.get(link.from_turn.as_str()) == Some(&false)
                    && !failed_window_tools.contains(&link.from_turn.as_str())
                {
                    failed_linked_tools.push(link.from_turn.as_str());
                }
            }

            let failed_tools: Vec<&str> = failed_window_tools
                .into_iter()
                .chain(failed_linked_tools)
                .collect();

            if !failed_tools.is_empty() && !has_correction_link {
                let claims_high_confidence = turn.confidence.is_some_and(|c| c >= 0.85);
                let claims_tool_validation = turn.validation.as_deref().is_some_and(|v| {
                    is_positive_validation(v) && !v.trim().starts_with("geometric_verified")
                });
                let claims_strong_validation_link = turn.causal_links.iter().any(|l| {
                    l.to_turn == turn.id
                        && l.relation == CausalRelation::Validation
                        && l.strength >= 0.8
                        && failed_tools.contains(&l.from_turn.as_str())
                });
                let references_failed_artifact_as_verified = turn
                    .artifacts
                    .iter()
                    .any(|aid| failed_artifacts.contains(aid.as_str()))
                    && claims_tool_validation;

                if claims_high_confidence
                    || claims_tool_validation
                    || claims_strong_validation_link
                    || references_failed_artifact_as_verified
                {
                    let msg = format!(
                        "Turno {} declara sucesso após falha de ferramenta ({})",
                        turn.id,
                        failed_tools.join(", ")
                    );
                    evidence.push(msg.clone());
                    contradictions.push(msg);
                }
            }
        }

        let denom = (trajectory.turns.len() + trajectory.artifacts.len()).max(1) as f32;
        let score = if contradictions.is_empty() {
            1.0
        } else {
            (1.0 - (contradictions.len() as f32 / denom) * 0.5).max(0.0)
        };

        DimensionScore::new(
            score,
            if contradictions.is_empty() {
                "Nenhuma contradição estrutural detectada.".to_string()
            } else {
                format!("{} contradição(ões) estrutural(is).", contradictions.len())
            },
        )
        .with_evidence(evidence)
    }
}

impl ContradictionDetector {
    /// Method `score`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        self.score_contradictions(trajectory)
    }
}
