//! Matriz de governança por esperança estatística (#15).
//!
//! Cada voto carrega a expectativa do proponente (ganho esperado da melhoria) e a
//! reputação do votante. A decisão agrega `∑ (reputação × esperança)` normalizada
//! pela confiança total — governança ponderada por utilidade esperada, ancorada na
//! Cadeia Temporal (Loopseal-1).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::reputation::ReputationScore;

/// Proposta de governança a ser avaliada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Proposal {
    pub id: String,
    /// Descrição da melhoria constitucional.
    pub description: String,
    /// Ganho esperado (utilidade) da melhoria, em [0,1].
    pub expected_gain: f64,
}

/// Voto ponderado por reputação.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Voter {
    pub id: String,
    pub reputation: f64,
    pub support: bool,
    /// Confiança na própria avaliação [0,1].
    pub confidence: f64,
}

/// Razão mínima padrão de quórum para aprovação de uma proposta.
pub const DEFAULT_MIN_QUORUM_RATIO: f64 = 0.5;

fn default_min_quorum_ratio() -> f64 {
    DEFAULT_MIN_QUORUM_RATIO
}

/// Matriz de reputação ⟨votante, proposta⟩ com esperança agregada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReputationMatrix {
    pub voters: BTreeMap<String, ReputationScore>,
    pub proposals: Vec<Proposal>,
    /// Scores de apoio por proposta (linhas = proposta).
    pub support_scores: BTreeMap<String, f64>,
    /// Confiança total por proposta.
    pub total_confidence: BTreeMap<String, f64>,
    /// Votos registrados por proposta: `proposal_id -> (voter_id -> support)`.
    #[serde(default)]
    pub votes_cast: BTreeMap<String, BTreeMap<String, bool>>,
    /// Peso ponderado individual registrado por voto: `proposal_id -> (voter_id -> rep_norm × conf)`.
    #[serde(default)]
    pub vote_weights: BTreeMap<String, BTreeMap<String, f64>>,
    /// Peso reputacional total ponderado por confiança por proposta: `∑(rep_norm × conf)`.
    #[serde(default)]
    pub total_weighted_weight: BTreeMap<String, f64>,
    /// Fração mínima de participação da mesa exigida para aprovar uma proposta.
    #[serde(default = "default_min_quorum_ratio")]
    pub min_quorum_ratio: f64,
}

impl Default for ReputationMatrix {
    fn default() -> Self {
        Self::new()
    }
}

impl ReputationMatrix {
    pub fn new() -> Self {
        Self {
            voters: BTreeMap::new(),
            proposals: Vec::new(),
            support_scores: BTreeMap::new(),
            total_confidence: BTreeMap::new(),
            votes_cast: BTreeMap::new(),
            vote_weights: BTreeMap::new(),
            total_weighted_weight: BTreeMap::new(),
            min_quorum_ratio: DEFAULT_MIN_QUORUM_RATIO,
        }
    }

    /// Configura a fração mínima de quórum exigida em `[0.0, 1.0]`.
    pub fn with_min_quorum_ratio(mut self, ratio: f64) -> Self {
        self.min_quorum_ratio = ratio;
        self
    }

    pub fn add_voter(&mut self, score: ReputationScore) {
        self.voters.insert(score.id.clone(), score);
    }

    pub fn add_proposal(&mut self, proposal: Proposal) {
        self.proposals.push(proposal);
    }

    /// Vota em uma proposta; retorna erro se proposta/votante não existirem,
    /// se o voto for duplicado ou se a confiança/reputação for inválida.
    pub fn vote(&mut self, proposal_id: &str, voter: Voter) -> Result<(), GovernanceError> {
        if !self.proposals.iter().any(|p| p.id == proposal_id) {
            return Err(GovernanceError::UnknownProposal(proposal_id.to_string()));
        }
        let registered = self
            .voters
            .get(&voter.id)
            .ok_or_else(|| GovernanceError::UnknownVoter(voter.id.clone()))?;
        if self
            .votes_cast
            .get(proposal_id)
            .is_some_and(|votes| votes.contains_key(&voter.id))
        {
            return Err(GovernanceError::DuplicateVote {
                proposal_id: proposal_id.to_string(),
                voter_id: voter.id,
            });
        }
        if !voter.confidence.is_finite() || voter.confidence <= 0.0 || voter.confidence > 1.0 {
            return Err(GovernanceError::InvalidVoteInput(
                "confiança deve ser finita e estar em (0.0, 1.0]",
            ));
        }
        if !registered.normalized.is_finite() || !(0.0..=100.0).contains(&registered.normalized) {
            return Err(GovernanceError::InvalidVoteInput(
                "reputação registrada deve ser finita e estar em [0.0, 100.0]",
            ));
        }

        // Ignora voter.reputation auto-declarado; usa estritamente a reputação registrada.
        let rep_norm = (registered.normalized / 100.0).clamp(0.0, 1.0);
        let weight = rep_norm * voter.confidence;
        if !weight.is_finite() {
            return Err(GovernanceError::InvalidVoteInput(
                "peso ponderado do voto não é finito",
            ));
        }

        self.votes_cast
            .entry(proposal_id.to_string())
            .or_default()
            .insert(voter.id.clone(), voter.support);
        self.vote_weights
            .entry(proposal_id.to_string())
            .or_default()
            .insert(voter.id, weight);

        let score = self
            .support_scores
            .entry(proposal_id.to_string())
            .or_insert(0.0);
        if voter.support {
            *score += weight;
        }
        *self
            .total_weighted_weight
            .entry(proposal_id.to_string())
            .or_insert(0.0) += weight;
        *self
            .total_confidence
            .entry(proposal_id.to_string())
            .or_insert(0.0) += voter.confidence;
        Ok(())
    }

    /// Esperança normalizada de uma proposta: `∑(rep_norm×conf×support)/∑(rep_norm×conf)` em `[0.0, 1.0]`.
    pub fn expected_support(&self, proposal_id: &str) -> f64 {
        let s = self.support_scores.get(proposal_id).copied().unwrap_or(0.0);
        let w = self
            .total_weighted_weight
            .get(proposal_id)
            .copied()
            .unwrap_or(0.0);
        if !s.is_finite() || !w.is_finite() || w <= 0.0 || s < 0.0 {
            0.0
        } else {
            (s / w).clamp(0.0, 1.0)
        }
    }

    /// Governança aprovada ↔ esperança ≥ 0.5, φ_C médio da mesa > 0.577350 e quórum mínimo atingido.
    pub fn governance_matrix(&self) -> GovernanceMatrix {
        let props = &self.proposals;
        let mut resolutions = Vec::new();
        let mut passed = 0usize;
        let total_voters = self.voters.len();
        let mean_phi = if total_voters == 0 || self.voters.values().any(|v| !v.phi_c.is_finite()) {
            0.0
        } else {
            let avg = self.voters.values().map(|v| v.phi_c).sum::<f64>() / total_voters as f64;
            if avg.is_finite() {
                avg
            } else {
                0.0
            }
        };
        let table_live = mean_phi.is_finite() && mean_phi > 0.577350;
        let quorum_valid =
            self.min_quorum_ratio.is_finite() && (0.0..=1.0).contains(&self.min_quorum_ratio);

        for p in props {
            let exp = self.expected_support(&p.id);
            let voted_count = self.votes_cast.get(&p.id).map_or(0, BTreeMap::len);
            let participation = if total_voters == 0 {
                0.0
            } else {
                voted_count as f64 / total_voters as f64
            };
            let quorum_ok =
                total_voters > 0 && quorum_valid && participation >= self.min_quorum_ratio;
            let ok = exp.is_finite() && exp >= 0.5 && table_live && quorum_ok;
            if ok {
                passed += 1;
            }
            resolutions.push((p.id.clone(), exp, ok));
        }
        GovernanceMatrix {
            resolutions,
            passed,
            mean_phi_c: mean_phi,
            table_live,
        }
    }
}

/// Resultado da matriz de governança.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GovernanceMatrix {
    /// (id da proposta, esperança, aprovada?)
    pub resolutions: Vec<(String, f64, bool)>,
    pub passed: usize,
    pub mean_phi_c: f64,
    pub table_live: bool,
}

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum GovernanceError {
    #[error("proposta desconhecida: {0}")]
    UnknownProposal(String),
    #[error("votante desconhecido: {0}")]
    UnknownVoter(String),
    #[error("voto duplicado do votante '{voter_id}' na proposta '{proposal_id}'")]
    DuplicateVote {
        proposal_id: String,
        voter_id: String,
    },
    #[error("entrada de voto inválida: {0}")]
    InvalidVoteInput(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reputation::ReputationScore;

    #[test]
    fn majority_with_trusted_table_passes() {
        let mut m = ReputationMatrix::new();
        m.add_voter(ReputationScore::evaluate("v1", 0.9, 0.9, 0.9, 0.0, 0.0));
        m.add_voter(ReputationScore::evaluate("v2", 0.8, 0.8, 0.85, 0.0, 0.0));
        m.add_proposal(Proposal {
            id: "P1".into(),
            description: "adicionar invariante".into(),
            expected_gain: 0.8,
        });
        m.vote(
            "P1",
            Voter {
                id: "v1".into(),
                reputation: 90.0,
                support: true,
                confidence: 0.9,
            },
        )
        .unwrap();
        m.vote(
            "P1",
            Voter {
                id: "v2".into(),
                reputation: 80.0,
                support: false,
                confidence: 0.8,
            },
        )
        .unwrap();
        let g = m.governance_matrix();
        assert!(g.table_live);
        assert_eq!(g.passed, 1);
    }

    #[test]
    fn no_votes_fails() {
        let mut m = ReputationMatrix::new();
        m.add_proposal(Proposal {
            id: "P2".into(),
            description: "x".into(),
            expected_gain: 0.9,
        });
        let g = m.governance_matrix();
        assert_eq!(g.passed, 0, "proposta sem votos jamais passa");
    }

    #[test]
    fn unknown_proposal_rejected() {
        let mut m = ReputationMatrix::new();
        assert_eq!(
            m.vote(
                "NOPE",
                Voter {
                    id: "v".into(),
                    reputation: 1.0,
                    support: true,
                    confidence: 1.0
                }
            ),
            Err(GovernanceError::UnknownProposal("NOPE".into()))
        );
    }

    #[test]
    fn one_yes_cannot_beat_fifteen_no_votes() {
        let mut m = ReputationMatrix::new();
        m.add_voter(ReputationScore::evaluate("yes-1", 0.9, 0.9, 0.9, 1.0, 0.0));
        for i in 0..15 {
            m.add_voter(ReputationScore::evaluate(
                &format!("no-{i}"),
                1.0,
                1.0,
                0.95,
                2.0,
                0.0,
            ));
        }
        m.add_proposal(Proposal {
            id: "P-ATTACK".into(),
            description: "ataque minoritário".into(),
            expected_gain: 0.9,
        });
        m.vote(
            "P-ATTACK",
            Voter {
                id: "yes-1".into(),
                reputation: 90.0,
                support: true,
                confidence: 0.1,
            },
        )
        .unwrap();
        for i in 0..15 {
            m.vote(
                "P-ATTACK",
                Voter {
                    id: format!("no-{i}"),
                    reputation: 100.0,
                    support: false,
                    confidence: 1.0,
                },
            )
            .unwrap();
        }
        let exp = m.expected_support("P-ATTACK");
        assert!(
            (0.0..0.5).contains(&exp),
            "1 YES contra 15 NO deve ter exp < 0.5, obtido {exp}"
        );
        let g = m.governance_matrix();
        assert!(g.table_live);
        assert_eq!(g.passed, 0);
    }

    #[test]
    fn unknown_voter_and_duplicate_vote_rejected() {
        let mut m = ReputationMatrix::new();
        m.add_voter(ReputationScore::evaluate("v1", 0.9, 0.9, 0.9, 1.0, 0.0));
        m.add_proposal(Proposal {
            id: "P1".into(),
            description: "proposta".into(),
            expected_gain: 0.5,
        });

        // Votante não registrado deve retornar UnknownVoter.
        let err_unknown = m.vote(
            "P1",
            Voter {
                id: "intruso".into(),
                reputation: 100.0,
                support: true,
                confidence: 1.0,
            },
        );
        assert_eq!(
            err_unknown,
            Err(GovernanceError::UnknownVoter("intruso".into()))
        );

        // Primeiro voto válido passa.
        m.vote(
            "P1",
            Voter {
                id: "v1".into(),
                reputation: 9999.0, // auto-declarada deve ser ignorada
                support: true,
                confidence: 0.8,
            },
        )
        .unwrap();

        // Voto duplicado do mesmo votante na mesma proposta deve falhar.
        let err_dup = m.vote(
            "P1",
            Voter {
                id: "v1".into(),
                reputation: 90.0,
                support: true,
                confidence: 0.8,
            },
        );
        assert_eq!(
            err_dup,
            Err(GovernanceError::DuplicateVote {
                proposal_id: "P1".into(),
                voter_id: "v1".into(),
            })
        );
    }

    #[test]
    fn invalid_confidence_and_self_declared_reputation_ignored() {
        let mut m = ReputationMatrix::new();
        // v_low tem reputação registrada baixa; v_high tem reputação registrada alta.
        m.add_voter(ReputationScore::evaluate(
            "v_low", 0.05, 0.05, 0.9, -1.0, 100.0,
        ));
        m.add_voter(ReputationScore::evaluate(
            "v_high", 0.99, 0.99, 0.95, 3.0, 0.0,
        ));
        m.add_proposal(Proposal {
            id: "P1".into(),
            description: "teste de reputação auto-declarada".into(),
            expected_gain: 0.7,
        });

        for bad_conf in [0.0, -0.5, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                m.vote(
                    "P1",
                    Voter {
                        id: "v_low".into(),
                        reputation: 100.0,
                        support: true,
                        confidence: bad_conf,
                    }
                ),
                Err(GovernanceError::InvalidVoteInput(_))
            ));
        }

        // v_low tenta inflar voter.reputation para 1e9, mas deve usar a reputação registrada.
        m.vote(
            "P1",
            Voter {
                id: "v_low".into(),
                reputation: 1e9,
                support: true,
                confidence: 1.0,
            },
        )
        .unwrap();
        // v_high vota contra mesmo passando reputation = 0.0 auto-declarada.
        m.vote(
            "P1",
            Voter {
                id: "v_high".into(),
                reputation: 0.0,
                support: false,
                confidence: 1.0,
            },
        )
        .unwrap();

        let exp = m.expected_support("P1");
        assert!(
            exp < 0.5,
            "voto de v_low não pode vencer v_high via reputação auto-declarada (exp={exp})"
        );
        assert_eq!(m.governance_matrix().passed, 0);
    }

    #[test]
    fn insufficient_quorum_rejected() {
        let mut m = ReputationMatrix::new();
        for i in 0..4 {
            m.add_voter(ReputationScore::evaluate(
                &format!("v{i}"),
                0.95,
                0.95,
                0.9,
                2.0,
                0.0,
            ));
        }
        m.add_proposal(Proposal {
            id: "P-QUORUM".into(),
            description: "exige quórum de 50%".into(),
            expected_gain: 0.9,
        });
        // Apenas 1 de 4 votantes participa (25% < 50% padrão).
        m.vote(
            "P-QUORUM",
            Voter {
                id: "v0".into(),
                reputation: 95.0,
                support: true,
                confidence: 1.0,
            },
        )
        .unwrap();
        assert!((m.expected_support("P-QUORUM") - 1.0).abs() < 1e-12);
        let g = m.governance_matrix();
        assert!(g.table_live);
        assert_eq!(g.passed, 0, "quórum insuficiente (1/4 < 0.5) deve reprovar");
    }
}
