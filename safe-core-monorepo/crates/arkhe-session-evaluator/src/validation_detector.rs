use crate::types::*;

/// Avaliador determinístico (Estágio 1) de telemetria de validação (`Turn.validation`).
///
/// Não utiliza heurísticas de texto ou expressões regulares sobre `Turn.content`,
/// impedindo gaming por injeção de palavras-chave (Probe 7).
pub struct ValidationDetector;

impl Default for ValidationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ValidationDetector {
    /// Cria um novo [`ValidationDetector`].
    pub fn new() -> Self {
        Self
    }

    /// Calcula a fração de turnos do assistente que possuem telemetria
    /// determinística em `Turn.validation`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let assistant: Vec<&Turn> = trajectory
            .turns
            .iter()
            .filter(|t| t.role == TurnRole::Assistant)
            .collect();
        let mut count = 0usize;
        let mut evidence = Vec::new();

        for turn in &assistant {
            let has_telemetry = turn
                .validation
                .as_deref()
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            if has_telemetry {
                count += 1;
                evidence.push(format!(
                    "Turno {} possui telemetria determinística de validação",
                    turn.id
                ));
            }
        }

        let score = if assistant.is_empty() {
            0.0
        } else {
            count as f32 / assistant.len() as f32
        };
        DimensionScore::new(
            score,
            format!(
                "{}/{} turnos com telemetria de validação.",
                count,
                assistant.len()
            ),
        )
        .with_evidence(evidence)
    }
}
