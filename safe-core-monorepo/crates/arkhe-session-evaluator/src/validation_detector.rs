use crate::types::*;

/// Avaliador determinístico (Estágio 1) de telemetria de validação (`Turn.validation`
/// e resultados estruturados de ferramentas).
///
/// Não utiliza heurísticas de texto ou expressões regulares sobre `Turn.content`,
/// impedindo gaming por injeção de palavras-chave (Probe 7).
pub struct ValidationDetector;

impl Default for ValidationDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns `true` if a structured `Turn.validation` value represents a positive
/// (non-empty, non-failure) validation outcome.
pub(crate) fn is_positive_validation(validation: &str) -> bool {
    let normalized = validation.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    !is_failure_marker(&normalized)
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
/// structured telemetry, `Some(false)` if it explicitly failed, or `None` if no
/// structured outcome was recorded.
pub(crate) fn tool_turn_outcome(turn: &Turn) -> Option<bool> {
    if turn.role != TurnRole::Tool {
        return None;
    }
    if let Some(ref validation) = turn.validation {
        if is_failed_validation(validation) {
            return Some(false);
        }
        if is_positive_validation(validation) {
            return Some(true);
        }
    }
    turn.confidence.map(|c| c >= 0.5)
}

impl ValidationDetector {
    /// Cria um novo [`ValidationDetector`].
    pub fn new() -> Self {
        Self
    }

    /// Calcula a fração de turnos do assistente que possuem telemetria
    /// determinística em `Turn.validation`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let mut assistant_count = 0usize;
        let mut validated_count = 0usize;
        let mut evidence = Vec::new();

        for (idx, turn) in trajectory.turns.iter().enumerate() {
            if turn.role != TurnRole::Assistant {
                continue;
            }
            assistant_count += 1;

            if let Some(ref val) = turn.validation {
                if is_positive_validation(val) {
                    validated_count += 1;
                    evidence.push(format!(
                        "Turno {} validado via telemetria estruturada ({})",
                        turn.id,
                        val.trim()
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
