use crate::types::*;
use std::collections::HashSet;
use tracing::debug;

/// Avaliador determinístico (Estágio 1) de elos causais estruturados (`Turn.causal_links`).
///
/// Não utiliza correspondência de substrings sobre `Turn.content` e retorna `0.0`
/// quando não existem elos causais válidos registrados na trajetória.
pub struct CausalConsistencyScorer;

impl Default for CausalConsistencyScorer {
    fn default() -> Self {
        Self
    }
}

impl CausalConsistencyScorer {
    /// Calcula a cobertura causal determinística a partir dos `Turn.causal_links`
    /// válidos registrados na trajetória.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let turn_ids: HashSet<&str> = trajectory.turns.iter().map(|t| t.id.as_str()).collect();

        let mut verified_links: Vec<&CausalLink> = Vec::new();
        for turn in &trajectory.turns {
            for link in &turn.causal_links {
                if link.from_turn != link.to_turn
                    && link.strength.is_finite()
                    && link.strength > 0.0
                    && turn_ids.contains(link.from_turn.as_str())
                    && turn_ids.contains(link.to_turn.as_str())
                {
                    verified_links.push(link);
                }
            }
        }

        if verified_links.is_empty() {
            return DimensionScore::new(0.0, "Nenhum link causal estruturado encontrado.");
        }

        let assistant_turns: Vec<&Turn> = trajectory
            .turns
            .iter()
            .filter(|t| t.role == TurnRole::Assistant)
            .collect();

        if assistant_turns.is_empty() {
            return DimensionScore::new(0.0, "Nenhum turno do assistente para cobertura causal.");
        }

        let linked_turns: HashSet<&str> = verified_links
            .iter()
            .flat_map(|l| [l.from_turn.as_str(), l.to_turn.as_str()])
            .collect();

        let covered_assistant = assistant_turns
            .iter()
            .filter(|t| linked_turns.contains(t.id.as_str()))
            .count();
        let coverage = covered_assistant as f32 / assistant_turns.len() as f32;

        let evidence: Vec<String> = verified_links
            .iter()
            .map(|l| {
                format!(
                    "Causal: {} → {} ({:?}, {:.2})",
                    l.from_turn, l.to_turn, l.relation, l.strength
                )
            })
            .collect();

        debug!(
            links = verified_links.len(),
            covered_assistant,
            coverage = %format!("{:.2}", coverage),
            "Stage 1 causal telemetry scored"
        );

        DimensionScore::new(
            coverage,
            format!(
                "{} vínculos estruturados cobrindo {}/{} turnos do assistente.",
                verified_links.len(),
                covered_assistant,
                assistant_turns.len()
            ),
        )
        .with_evidence(evidence)
    }
}
