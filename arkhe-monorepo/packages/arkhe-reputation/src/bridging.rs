//! Deliberação plural por *bridging* (Domínio 7 — P-04).
//!
//! Define a interface canônica de partição em grupos/clusters de opinião,
//! cálculo determinístico de *bridging score* (`min_g support_g(statement)`
//! ponderado entre grupos distintos) e preservação explícita de dissenso
//! (`DeliberationOutcome::dissenting_groups`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::governance::ReputationMatrix;

/// Limiar padrão de *bridging score* mínimo para aprovação transversal.
pub const DEFAULT_MIN_BRIDGING_SCORE: f64 = 0.5;

/// Número mínimo padrão de grupos distintos exigidos (fail-closed contra monopólio).
pub const DEFAULT_MIN_DISTINCT_GROUPS: usize = 2;

/// Participação mínima padrão exigida dentro de cada grupo em `(0.0, 1.0]`.
pub const DEFAULT_MIN_GROUP_PARTICIPATION: f64 = 0.5;

/// Limiar padrão abaixo do qual o dissenso do grupo é registrado explicitamente.
pub const DEFAULT_DISSENT_THRESHOLD: f64 = 1.0;

/// Grupo ou cluster explícito de opinião na deliberação plural.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OpinionGroup {
    /// Identificador único do grupo/cluster.
    pub id: String,
    /// Rótulo descritivo do grupo em `pt-BR`.
    pub label: String,
    /// Identificadores dos votantes pertencentes a este grupo.
    pub member_ids: Vec<String>,
    /// Peso relativo positivo do grupo (padrão `1.0`).
    pub weight: f64,
}

impl OpinionGroup {
    /// Cria um grupo de opinião com peso padrão `1.0`.
    pub fn new(id: impl Into<String>, label: impl Into<String>, member_ids: Vec<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            member_ids,
            weight: 1.0,
        }
    }

    /// Define o peso relativo do grupo.
    pub fn with_weight(mut self, weight: f64) -> Self {
        self.weight = weight;
        self
    }
}

/// Política fail-closed para aprovação por *bridging* transversal entre grupos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BridgingPolicy {
    /// Pontuação mínima de *bridging* (`min_g support_g`) em `(0.0, 1.0]`.
    pub min_bridging_score: f64,
    /// Quantidade mínima de grupos distintos exigidos (`>= 2`).
    pub min_distinct_groups: usize,
    /// Fração mínima de participação de votantes em cada grupo em `(0.0, 1.0]`.
    pub min_group_participation: f64,
    /// Limiar de apoio abaixo do qual o grupo é registrado em `dissenting_groups`.
    pub dissent_threshold: f64,
}

impl Default for BridgingPolicy {
    fn default() -> Self {
        Self {
            min_bridging_score: DEFAULT_MIN_BRIDGING_SCORE,
            min_distinct_groups: DEFAULT_MIN_DISTINCT_GROUPS,
            min_group_participation: DEFAULT_MIN_GROUP_PARTICIPATION,
            dissent_threshold: DEFAULT_DISSENT_THRESHOLD,
        }
    }
}

/// Registro explícito de dissenso preservado após deliberação.
///
/// Consenso transversal não apaga o dissenso legítimo de minorias ou grupos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DissentRecord {
    /// Identificador do grupo onde houve oposição ou dissenso.
    pub group_id: String,
    /// Apoio ponderado dentro do grupo em `[0.0, 1.0]`.
    pub support_ratio: f64,
    /// Oposição ponderada dentro do grupo (`1.0 - support_ratio`) em `[0.0, 1.0]`.
    pub dissent_ratio: f64,
    /// Lista ordenada de votantes do grupo que votaram contra a proposta.
    pub dissenting_voter_ids: Vec<String>,
    /// Confirma que o dissenso foi preservado integralmente no resultado.
    pub minority_preserved: bool,
}

/// Resultado determinístico da deliberação plural por *bridging*.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeliberationOutcome {
    /// Identificador da proposta avaliada.
    pub proposal_id: String,
    /// Indica se a proposta passou pelo critério de *bridging* fail-closed.
    pub approved: bool,
    /// Pontuação de *bridging* (`min_g support_g(statement)`) em `[0.0, 1.0]`.
    pub bridging_score: f64,
    /// Apoio majoritário global ponderado por reputação × confiança em `[0.0, 1.0]`.
    pub overall_weighted_support: f64,
    /// Média ponderada entre grupos (`∑ w_g · support_g / ∑ w_g`) em `[0.0, 1.0]`.
    pub group_weighted_support: f64,
    /// Apoio ponderado individual de cada grupo (ordenado por `group_id`).
    pub group_supports: BTreeMap<String, f64>,
    /// Registros de dissenso preservados mesmo quando `approved == true`.
    pub dissenting_groups: Vec<DissentRecord>,
    /// Quantidade de grupos distintos avaliados.
    pub active_groups: usize,
    /// Indica se a mesa atende ao critério constitucional de `φ_C > 0.577350`.
    pub table_live: bool,
}

/// Erros fail-closed da avaliação de deliberação plural por *bridging*.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum BridgingError {
    #[error("proposta desconhecida: {0}")]
    UnknownProposal(String),
    #[error("política de bridging inválida: {0}")]
    InvalidPolicy(&'static str),
    #[error("grupos distintos insuficientes: exigido {required}, encontrado {found}")]
    InsufficientGroups { required: usize, found: usize },
    #[error("grupo de opinião duplicado: {0}")]
    DuplicateGroup(String),
    #[error("grupo de opinião vazio: {0}")]
    EmptyGroup(String),
    #[error("peso inválido para o grupo de opinião: {0}")]
    InvalidGroupWeight(String),
    #[error("votante '{voter_id}' duplicado entre grupos '{first_group}' e '{second_group}'")]
    OverlappingVoter {
        voter_id: String,
        first_group: String,
        second_group: String,
    },
    #[error("votante não registrado na matriz: {0}")]
    UnknownVoter(String),
}

/// Contrato de avaliação de deliberação plural por *bridging* (P-04).
pub trait BridgingEvaluator {
    /// Avalia uma proposta contra uma partição explícita de grupos de opinião,
    /// calculando o *bridging score* e preservando registros de dissenso.
    fn evaluate_bridging(
        &self,
        proposal_id: &str,
        groups: &[OpinionGroup],
        policy: &BridgingPolicy,
    ) -> Result<DeliberationOutcome, BridgingError>;
}

fn validate_policy(policy: &BridgingPolicy) -> Result<(), BridgingError> {
    if !policy.min_bridging_score.is_finite()
        || policy.min_bridging_score <= 0.0
        || policy.min_bridging_score > 1.0
    {
        return Err(BridgingError::InvalidPolicy(
            "min_bridging_score deve ser finito e estar em (0.0, 1.0]",
        ));
    }
    if policy.min_distinct_groups < DEFAULT_MIN_DISTINCT_GROUPS {
        return Err(BridgingError::InvalidPolicy(
            "min_distinct_groups deve ser >= 2 para deliberação plural",
        ));
    }
    if !policy.min_group_participation.is_finite()
        || policy.min_group_participation <= 0.0
        || policy.min_group_participation > 1.0
    {
        return Err(BridgingError::InvalidPolicy(
            "min_group_participation deve ser finito e estar em (0.0, 1.0]",
        ));
    }
    if !policy.dissent_threshold.is_finite() || !(0.0..=1.0).contains(&policy.dissent_threshold) {
        return Err(BridgingError::InvalidPolicy(
            "dissent_threshold deve ser finito e estar em [0.0, 1.0]",
        ));
    }
    Ok(())
}

impl BridgingEvaluator for ReputationMatrix {
    fn evaluate_bridging(
        &self,
        proposal_id: &str,
        groups: &[OpinionGroup],
        policy: &BridgingPolicy,
    ) -> Result<DeliberationOutcome, BridgingError> {
        validate_policy(policy)?;

        if !self.proposals.iter().any(|p| p.id == proposal_id) {
            return Err(BridgingError::UnknownProposal(proposal_id.to_string()));
        }
        if groups.len() < policy.min_distinct_groups {
            return Err(BridgingError::InsufficientGroups {
                required: policy.min_distinct_groups,
                found: groups.len(),
            });
        }

        // Valida partição disjunta de grupos e votantes registrados (fail-closed contra Sybil/sobreposição).
        let mut seen_groups = BTreeSet::new();
        let mut voter_group: BTreeMap<&str, &str> = BTreeMap::new();
        for group in groups {
            if group.id.trim().is_empty() || !seen_groups.insert(group.id.as_str()) {
                return Err(BridgingError::DuplicateGroup(group.id.clone()));
            }
            if group.member_ids.is_empty() {
                return Err(BridgingError::EmptyGroup(group.id.clone()));
            }
            if !group.weight.is_finite() || group.weight <= 0.0 {
                return Err(BridgingError::InvalidGroupWeight(group.id.clone()));
            }
            for member_id in &group.member_ids {
                if !self.voters.contains_key(member_id) {
                    return Err(BridgingError::UnknownVoter(member_id.clone()));
                }
                if let Some(prev_group) = voter_group.insert(member_id.as_str(), group.id.as_str())
                {
                    return Err(BridgingError::OverlappingVoter {
                        voter_id: member_id.clone(),
                        first_group: prev_group.to_string(),
                        second_group: group.id.clone(),
                    });
                }
            }
        }

        // Ordena grupos por `id` para garantir determinismo independente da ordem de entrada.
        let mut ordered_groups: Vec<&OpinionGroup> = groups.iter().collect();
        ordered_groups.sort_by(|a, b| a.id.cmp(&b.id));

        let proposal_votes = self.votes_cast.get(proposal_id);
        let proposal_weights = self.vote_weights.get(proposal_id);

        let mut group_supports = BTreeMap::new();
        let mut dissenting_groups = Vec::new();
        let mut bridging_score = 1.0_f64;
        let mut weighted_support_num = 0.0_f64;
        let mut weighted_support_den = 0.0_f64;
        let mut all_groups_met_participation = true;

        for group in &ordered_groups {
            let mut support_weight = 0.0_f64;
            let mut total_weight = 0.0_f64;
            let mut voted_count = 0usize;
            let mut dissenting_voter_ids = Vec::new();

            for member_id in &group.member_ids {
                if let Some(support) = proposal_votes.and_then(|v| v.get(member_id).copied()) {
                    voted_count += 1;
                    let w = proposal_weights
                        .and_then(|wm| wm.get(member_id).copied())
                        .unwrap_or_else(|| {
                            self.voters
                                .get(member_id)
                                .map_or(0.0, |r| (r.normalized / 100.0).clamp(0.0, 1.0))
                        });
                    if w.is_finite() && w > 0.0 {
                        total_weight += w;
                        if support {
                            support_weight += w;
                        }
                    }
                    if !support {
                        dissenting_voter_ids.push(member_id.clone());
                    }
                }
            }

            dissenting_voter_ids.sort();

            let participation = voted_count as f64 / group.member_ids.len() as f64;
            if participation < policy.min_group_participation {
                all_groups_met_participation = false;
            }

            let support_ratio = if total_weight > 0.0 && support_weight.is_finite() {
                (support_weight / total_weight).clamp(0.0, 1.0)
            } else {
                0.0
            };

            group_supports.insert(group.id.clone(), support_ratio);
            if support_ratio < bridging_score {
                bridging_score = support_ratio;
            }
            weighted_support_num += group.weight * support_ratio;
            weighted_support_den += group.weight;

            if !dissenting_voter_ids.is_empty() || support_ratio < policy.dissent_threshold {
                dissenting_groups.push(DissentRecord {
                    group_id: group.id.clone(),
                    support_ratio,
                    dissent_ratio: (1.0 - support_ratio).clamp(0.0, 1.0),
                    dissenting_voter_ids,
                    minority_preserved: true,
                });
            }
        }

        let group_weighted_support = if weighted_support_den > 0.0 {
            (weighted_support_num / weighted_support_den).clamp(0.0, 1.0)
        } else {
            0.0
        };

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

        let approved = table_live
            && all_groups_met_participation
            && bridging_score.is_finite()
            && bridging_score >= policy.min_bridging_score;

        Ok(DeliberationOutcome {
            proposal_id: proposal_id.to_string(),
            approved,
            bridging_score,
            overall_weighted_support: self.expected_support(proposal_id),
            group_weighted_support,
            group_supports,
            dissenting_groups,
            active_groups: ordered_groups.len(),
            table_live,
        })
    }
}
