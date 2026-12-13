use crate::types::*;

/// Struct `ValidationDetector`.
pub struct ValidationDetector;

impl Default for ValidationDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if a structured `Turn.validation` value explicitly matches an
/// allowlisted positive validation status and does not contain any failure marker.
pub(crate) fn is_positive_validation(validation: &str) -> bool {
    let normalized = validation.trim().to_ascii_lowercase();
    if normalized.is_empty() || is_failure_marker(&normalized) {
        return false;
    }

    const POSITIVE_PREFIXES: &[&str] = &["geometric_verified", "geometricverifier: ok"];
    if POSITIVE_PREFIXES
        .iter()
        .any(|prefix| has_prefix_with_boundary(&normalized, prefix))
    {
        return true;
    }

    const POSITIVE_TOKENS: &[&str] = &[
        "verified",
        "ok",
        "passed",
        "pass",
        "valid",
        "succeeded",
        "success",
        "true",
        "geometric_verified",
    ];
    normalized
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| POSITIVE_TOKENS.contains(&tok))
}

fn has_prefix_with_boundary(normalized: &str, prefix: &str) -> bool {
    match normalized.strip_prefix(prefix) {
        Some("") => true,
        Some(rest) => rest
            .chars()
            .next()
            .is_some_and(|c| !c.is_ascii_alphanumeric() && c != '_'),
        None => false,
    }
}

/// Returns `true` if a structured `Turn.validation` value explicitly indicates a failure.
pub(crate) fn is_failed_validation(validation: &str) -> bool {
    let normalized = validation.trim().to_ascii_lowercase();
    !normalized.is_empty() && is_failure_marker(&normalized)
}

fn is_failure_marker(normalized: &str) -> bool {
    const FAILURE_TOKENS: &[&str] = &[
        "failed", "fail", "error", "rejected", "reject", "invalid", "denied", "false",
    ];
    normalized
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|tok| FAILURE_TOKENS.contains(&tok))
}

/// Returns `Some(true)` if a `TurnRole::Tool` turn succeeded according to its
/// structured telemetry, `Some(false)` if it explicitly failed or timed out,
/// or `None` if no positive/failed outcome was recorded.
pub(crate) fn tool_turn_outcome(turn: &Turn) -> Option<bool> {
    if turn.role != TurnRole::Tool {
        return None;
    }
    match turn.validation {
        Some(ValidationOutcome::Verified) => Some(true),
        Some(ValidationOutcome::Failed | ValidationOutcome::TimedOut) => Some(false),
        Some(
            ValidationOutcome::Unverified | ValidationOutcome::Skipped | ValidationOutcome::Pending,
        ) => None,
        None => turn.confidence.map(|c| c >= 0.5),
    }
}

impl ValidationDetector {
    /// Cria um novo [`ValidationDetector`].
    pub fn new() -> Self {
        Self
    }

    /// Calcula a fração de turnos do assistente que possuem telemetria
    /// determinística positiva (`ValidationOutcome::Verified`) em `Turn.validation`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let mut assistant_count = 0usize;
        let mut validated_count = 0usize;
        let mut evidence = Vec::new();

        for (idx, turn) in trajectory.turns.iter().enumerate() {
            if turn.role != TurnRole::Assistant {
                continue;
            }
            assistant_count += 1;

            if let Some(outcome) = turn.validation {
                if outcome == ValidationOutcome::Verified {
                    validated_count += 1;
                    evidence.push(format!(
                        "Turno {} validado via telemetria estruturada ({})",
                        turn.id, outcome
                    ));
                }
                continue;
            }

            // No explicit Turn.validation on the assistant turn: check preceding
            // TurnRole::Tool turns within the same interaction window.
            let mut saw_tool = false;
            let mut all_tools_ok = true;
            for prev in trajectory.turns[..idx].iter().rev() {
                match prev.role {
                    TurnRole::Tool => {
                        saw_tool = true;
                        if tool_turn_outcome(prev) != Some(true) {
                            all_tools_ok = false;
                        }
                    }
                    TurnRole::User | TurnRole::Assistant => break,
                    TurnRole::System => {}
                }
            }

            if saw_tool && all_tools_ok {
                validated_count += 1;
                evidence.push(format!(
                    "Turno {} respaldado por execução bem-sucedida de ferramenta",
                    turn.id
                ));
            }
        }

        let score = if assistant_count == 0 {
            0.0
        } else {
            validated_count as f32 / assistant_count as f32
        };

        DimensionScore::new(
            score,
            format!(
                "{}/{} turnos do assistente com validação estruturada.",
                validated_count, assistant_count
            ),
        )
        .with_evidence(evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_accepts_explicit_positive_validations() {
        for label in [
            "verified",
            "ok",
            "passed",
            "pass",
            "valid",
            "succeeded",
            "success",
            "true",
            "geometric_verified",
            "geometric_verified:Coordinate(1, 2)",
            "GeometricVerifier: OK (deadbeef)",
            "GeometricVerifier: OK (coord=deadbeef)",
            "tool:check:ok",
        ] {
            assert!(
                is_positive_validation(label),
                "expected positive validation for {label:?}"
            );
        }
    }

    #[test]
    fn allowlist_rejects_non_verified_and_failed_labels() {
        for label in [
            "",
            "   ",
            "unverified",
            "skipped",
            "pending",
            "timeout",
            "failed",
            "error",
            "rejected",
            "invalid",
            "denied",
            "false",
            "tool:cargo_test:failed",
            "verified: failed",
            "GeometricVerifier: OK (failed)",
            "not_verified",
            "unknown",
        ] {
            assert!(
                !is_positive_validation(label),
                "expected non-positive validation for {label:?}"
            );
        }
    }
}
