//! Deliberação plural por *bridging* (Domínio 7 — P-04).
//!
//! Define a interface canônica de partição em grupos/clusters de opinião,
//! cálculo determinístico de *bridging score* (`min_g support_g(statement)`
//! ponderado entre grupos distintos) e preservação explícita de dissenso
//! (`DeliberationOutcome::dissenting_groups`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
