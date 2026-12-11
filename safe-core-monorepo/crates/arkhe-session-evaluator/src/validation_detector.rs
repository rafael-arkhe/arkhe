use crate::types::*;
use regex::Regex;

/// Struct `ValidationDetector`.
pub struct ValidationDetector {
    patterns: Vec<Regex>,
}

impl Default for ValidationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl ValidationDetector {
    /// Associated function `new`.
    pub fn new() -> Self {
        Self {
            patterns: [
                r"(?i)verifi(?:quei|cado|ca(?:mos)?) que .+",
                r"(?i)confirm(?:ei|ado|e|amos) que .+",
                r"(?i)valid(?:ei|ado|e|amos) que .+",
                r"(?i)assegur(?:ei|ado|e|amos) que .+",
                r"(?i)test(?:ei|ado|amos) (?:que|e) .+",
            ]
            .iter()
            .filter_map(|p| Regex::new(p).ok())
            .collect(),
        }
    }

    /// Method `score`.
    pub async fn score(&self, trajectory: &SessionTrajectory) -> DimensionScore {
        let assistant: Vec<&Turn> = trajectory
            .turns
            .iter()
            .filter(|t| t.role == TurnRole::Assistant)
            .collect();
        let mut count = 0usize;
        let mut evidence = Vec::new();

        for turn in &assistant {
            for re in &self.patterns {
                if re.is_match(&turn.content) {
                    count += 1;
                    evidence.push(format!("Turno {} tem validação explícita", turn.id));
                    break;
                }
            }
        }

        let score = if assistant.is_empty() {
            0.0
        } else {
            count as f32 / assistant.len() as f32
        };
        DimensionScore::new(
            score,
            format!("{}/{} turns com validação.", count, assistant.len()),
        )
        .with_evidence(evidence)
    }
}
