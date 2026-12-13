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
        let known_turn_ids: HashSet<&str> =
            trajectory.turns.iter().map(|t| t.id.as_str()).collect();

        let assistant_turns: Vec<&Turn> = trajectory
            .turns
            .iter()
            .filter(|t| t.role == TurnRole::Assistant)
            .collect();

        if assistant_turns.is_empty() {
            return DimensionScore::new(0.0, "Nenhum turno do assistente para cobertura causal.");
        }

        let mut valid_links: Vec<&CausalLink> = Vec::new();
        let mut linked_assistants: HashSet<&str> = HashSet::new();

        for turn in &assistant_turns {
            for link in &turn.causal_links {
                let valid = link.strength.is_finite()
                    && link.strength > 0.0
                    && link.from_turn != link.to_turn
                    && known_turn_ids.contains(link.from_turn.as_str())
                    && known_turn_ids.contains(link.to_turn.as_str());
                if valid {
                    valid_links.push(link);
                    linked_assistants.insert(turn.id.as_str());
                }
            }
        }

        if valid_links.is_empty() {
            return DimensionScore::new(0.0, "Nenhum elo causal estruturado válido registrado.");
        }

        let coverage = linked_assistants.len() as f32 / assistant_turns.len() as f32;
        let evidence: Vec<String> = valid_links
            .iter()
            .map(|l| format!("Causal: {} → {} ({:?})", l.from_turn, l.to_turn, l.relation))
            .collect();

        debug!(
            links = valid_links.len(),
            coverage = %format!("{:.2}", coverage),
            "Stage 1 causal telemetry scored"
        );

        DimensionScore::new(
            coverage,
            format!(
                "{} elo(s) causal(is) válido(s) cobrindo {}/{} turnos.",
                valid_links.len(),
                linked_assistants.len(),
                assistant_turns.len()
            ),
        )
        .with_evidence(evidence)
    }
}
