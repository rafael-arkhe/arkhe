//! Reputação de nós TOON operando o transporte (módulo #4).
//!
//! Modelo: reputação exponencialmente decaída no tempo somada a indicadores de
//! qualidade de serviço (φ_C reportado, uptime, confiabilidade de entrega),
//! sempre dentro do orçamento de entropia (Gap-2) e minimizando dados (Ethics-2).

use serde::{Deserialize, Serialize};

/// Meia-vida de relevância de um evento de reputação (dias).
pub const TOON_DECAY_DAYS: f64 = 30.0;

/// Resultado agregado de reputação de um nó.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationScore {
    pub id: String,
    /// Uptime reportado [0,1].
    pub uptime: f64,
    /// Confiabilidade de entrega [0,1].
    pub reliability: f64,
    /// Fator de coerência reportado Φ_C ∈ (0,1].
    pub phi_c: f64,
    /// Pontos de base acumulados (integridade).
    pub integrity_points: f64,
    /// Idade (dias) desde o primeiro selo.
    pub age_days: f64,
    /// Reputação final estendida [0,∞).
    pub score: f64,
    /// Escala Logística [0,100].
    pub normalized: f64,
}

impl ReputationScore {
    /// Avalia a reputação com decaimento exponencial sobre a idade.
    ///
    /// Falha fechado (`score = 0.0`, `normalized = 0.0`) para entradas não-finitas
    /// ou `age_days < 0.0`, e restringe entradas válidas às faixas canônicas.
    pub fn evaluate(
        id: &str,
        uptime: f64,
        reliability: f64,
        phi_c: f64,
        integrity_points: f64,
        age_days: f64,
    ) -> Self {
        let invalid_input = !uptime.is_finite()
            || !reliability.is_finite()
            || !phi_c.is_finite()
            || !integrity_points.is_finite()
            || !age_days.is_finite()
            || age_days < 0.0;

        if invalid_input {
            return Self {
                id: id.to_string(),
                uptime: if uptime.is_finite() {
                    uptime.clamp(0.0, 1.0)
                } else {
                    0.0
                },
                reliability: if reliability.is_finite() {
                    reliability.clamp(0.0, 1.0)
                } else {
                    0.0
                },
                phi_c: 0.0,
                integrity_points: if integrity_points.is_finite() {
                    integrity_points.clamp(-1.0, 10.0)
                } else {
                    0.0
                },
                age_days: 0.0,
                score: 0.0,
                normalized: 0.0,
            };
        }

        let uptime = uptime.clamp(0.0, 1.0);
        let reliability = reliability.clamp(0.0, 1.0);
        let phi_c = phi_c.clamp(0.0, 1.0);
        let integrity_points = integrity_points.clamp(-1.0, 10.0);
        let age_days = age_days.clamp(0.0, f64::MAX);

        let decay = (-age_days / TOON_DECAY_DAYS).exp();
        let base = 0.6 * uptime + 0.3 * reliability + 0.1 * phi_c;
        let raw_score = base * (1.0 + integrity_points) * decay;
        let score = if raw_score.is_finite() {
            raw_score.max(0.0)
        } else {
            0.0
        };
        // Escala logística normalizada para [0,100].
        let raw_normalized = 100.0 / (1.0 + (-4.0 * (score - 0.5)).exp());
        let normalized = if raw_normalized.is_finite() {
            raw_normalized.clamp(0.0, 100.0)
        } else {
            0.0
        };
        Self {
            id: id.to_string(),
            uptime,
            reliability,
            phi_c,
            integrity_points,
            age_days,
            score,
            normalized,
        }
    }

    /// Limiar de reputação para melhoria de selo (Loopseal-3).
    pub fn is_trusted(&self) -> bool {
        self.normalized.is_finite() && self.normalized >= 70.0
    }
}

/// Avalia a reputação combinada dos nós de um subset; útil para auditoria.
pub fn evaluate_node_reputation(scores: &[ReputationScore]) -> f64 {
    if scores.is_empty() || scores.iter().any(|s| !s.score.is_finite()) {
        return 0.0;
    }
    let avg = scores.iter().map(|s| s.score).sum::<f64>() / scores.len() as f64;
    if avg.is_finite() {
        avg
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responsive_honest_node_is_trusted() {
        let s = ReputationScore::evaluate("n1", 0.99, 0.98, 0.971, 2.0, 10.0);
        assert!(
            s.is_trusted(),
            "nó honesto deve ser confiável ({})",
            s.normalized
        );
        assert!((0.0..=100.0).contains(&s.normalized));
    }

    #[test]
    fn dishonest_silent_node_is_blacklisted() {
        let s = ReputationScore::evaluate("n2", 0.10, 0.05, 0.3, -2.0, 90.0);
        assert!(!s.is_trusted());
    }

    #[test]
    fn fresh_scores_dominate_overage() {
        let fresh = ReputationScore::evaluate("a", 0.9, 0.9, 0.9, 0.0, 0.0);
        let old = ReputationScore::evaluate("b", 0.9, 0.9, 0.9, 0.0, 400.0);
        assert!(fresh.score > old.score, "reputação deve decair com o tempo");
    }

    #[test]
    fn average_is_sane() {
        let a = ReputationScore::evaluate("x", 0.5, 0.5, 0.5, 0.0, 0.0);
        let b = ReputationScore::evaluate("y", 0.5, 0.5, 0.5, 0.0, 0.0);
        let avg = evaluate_node_reputation(&[a, b]);
        assert!(avg > 0.0 && avg <= 1.0);
    }

    #[test]
    fn non_finite_and_negative_age_fail_closed() {
        let nan_score = ReputationScore::evaluate("nan", f64::NAN, 0.9, 0.9, 1.0, 5.0);
        assert_eq!(nan_score.score, 0.0);
        assert_eq!(nan_score.normalized, 0.0);
        assert!(!nan_score.is_trusted());

        let inf_score = ReputationScore::evaluate("inf", 0.9, f64::INFINITY, 0.9, 1.0, 5.0);
        assert_eq!(inf_score.score, 0.0);
        assert_eq!(inf_score.normalized, 0.0);
        assert!(!inf_score.is_trusted());

        let neg_age = ReputationScore::evaluate("neg-age", 0.99, 0.99, 0.99, 2.0, -1000.0);
        assert_eq!(neg_age.score, 0.0);
        assert_eq!(neg_age.normalized, 0.0);
        assert!(!neg_age.is_trusted());
    }

    #[test]
    fn out_of_range_inputs_are_clamped() {
        let inflated = ReputationScore::evaluate("inflated", 100.0, 100.0, 100.0, 1000.0, 0.0);
        assert_eq!(inflated.uptime, 1.0);
        assert_eq!(inflated.reliability, 1.0);
        assert_eq!(inflated.phi_c, 1.0);
        assert_eq!(inflated.integrity_points, 10.0);
        assert!(inflated.score.is_finite() && inflated.score <= 11.0);
        assert!((0.0..=100.0).contains(&inflated.normalized));
    }
}
