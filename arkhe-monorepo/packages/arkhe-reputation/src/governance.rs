//! Matriz de governança por esperança estatística (#15).
//!
//! Cada voto carrega a expectativa do proponente (ganho esperado da melhoria) e a
//! reputação do votante. A decisão agrega `∑ (reputação × esperança)` normalizada
//! pela confiança total — governança ponderada por utilidade esperada, ancorada na
//! Cadeia Temporal (Loopseal-1).

use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;

use crate::reputation::ReputationScore;

/// Versão canônica do schema de atestado de deliberação plural (`P-04`).
pub const PLURAL_DELIBERATION_SCHEMA_VERSION: &str = "arkhe.p04.plural_deliberation.v2";

/// Domínio de separação canônico compartilhado entre Rust (`arkhe-reputation`,
/// `arkhe-governance`) e Solidity (`DataCoalitionTreasury.sol`).
pub const PLURAL_DELIBERATION_DOMAIN_TAG: &[u8] = b"ARKHE:P04:PLURAL_DELIBERATION:v2";

/// Prefixo de separação de domínio para o hash canônico do registro de dissenso.
pub const DISSENT_LOG_DOMAIN_TAG: &[u8] = b"ARKHE:P04:DISSENT_LOG:v1:";

/// Escala em pontos-base inteiros (`10_000 bps = 100,00%`).
pub const BPS_SCALE: u16 = 10_000;

/// Bridging score mínimo padrão estilo Polis (`60,00%`) para aprovação plural.
pub const DEFAULT_MIN_BRIDGING_SCORE_BPS: u16 = 6_000;

/// Número mínimo padrão de grupos/clusters de opinião distintos (`>= 2`).
pub const DEFAULT_MIN_GROUP_COUNT: u16 = 2;

/// Apoio mínimo padrão no grupo mais resistente (`50,00%`) para impedir captura polarizada.
pub const DEFAULT_MIN_GROUP_SUPPORT_BPS: u16 = 5_000;

/// Registro explícito de dissenso preservado na deliberação plural (`P-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DissentEntry {
    pub voter_id: String,
    pub group_id: String,
    pub reason: String,
}

/// Voto plural com filiação de grupo/cluster e justificativa opcional de dissenso.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluralVote {
    pub voter: Voter,
    pub group_id: String,
    pub dissent_reason: Option<String>,
}

/// Métricas agregadas de *bridging* estilo Polis entre grupos divergentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgingMetrics {
    /// Score de *bridging* entre grupos em pontos-base `[0, 10_000]`.
    pub bridging_score_bps: u16,
    /// Quantidade de grupos/clusters distintos participantes.
    pub group_count: u16,
    /// Menor apoio ponderado observado entre os grupos participantes em pontos-base `[0, 10_000]`.
    pub min_group_support_bps: u16,
    /// Total de participantes com voto registrado.
    pub participant_count: u32,
    /// Total de vozes dissidentes explicitamente registradas.
    pub dissent_count: u32,
    /// Apoio ponderado por grupo em pontos-base (`group_id -> support_bps`).
    pub per_group_support_bps: BTreeMap<String, u16>,
}

/// Atestado criptográfico canônico de deliberação plural (`P-04`).
///
/// Seu `attestation_digest` corresponde exatamente a `keccak256(abi.encode(...))`
/// verificado por `arkhe-governance` e por `DataCoalitionTreasury.sol` (`P-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluralDeliberationAttestation {
    pub schema_version: String,
    pub proposal_id: [u8; 32],
    pub policy_digest: [u8; 32],
    pub execution_digest: [u8; 32],
    pub bridging_score_bps: u16,
    pub group_count: u16,
    pub min_group_support_bps: u16,
    pub participant_count: u32,
    pub dissent_count: u32,
    pub dissent_log_hash: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub attestation_digest: [u8; 32],
}

impl PluralDeliberationAttestation {
    /// Computa o digest `keccak256(abi.encode(...))` idêntico ao verificador Solidity.
    pub fn compute_digest(&self) -> [u8; 32] {
        let domain_hash: [u8; 32] = Keccak256::digest(PLURAL_DELIBERATION_DOMAIN_TAG).into();
        let mut encoded = Vec::with_capacity(12 * 32);
        encoded.extend_from_slice(&domain_hash);
        encoded.extend_from_slice(&self.proposal_id);
        encoded.extend_from_slice(&self.policy_digest);
        encoded.extend_from_slice(&self.execution_digest);
        push_abi_u64(&mut encoded, u64::from(self.bridging_score_bps));
        push_abi_u64(&mut encoded, u64::from(self.group_count));
        push_abi_u64(&mut encoded, u64::from(self.min_group_support_bps));
        push_abi_u64(&mut encoded, u64::from(self.participant_count));
        push_abi_u64(&mut encoded, u64::from(self.dissent_count));
        encoded.extend_from_slice(&self.dissent_log_hash);
        push_abi_u64(&mut encoded, self.issued_at);
        push_abi_u64(&mut encoded, self.expires_at);
        Keccak256::digest(&encoded).into()
    }
}

/// Deriva o identificador canônico `bytes32` de uma proposta textual via `keccak256`.
pub fn proposal_id_hash(proposal_id: &str) -> [u8; 32] {
    Keccak256::digest(proposal_id.as_bytes()).into()
}

/// Computa o hash determinístico do registro explícito de dissenso (`P-04`).
///
/// Mesmo quando não há votos contrários (`dissents.is_empty()`), retorna um
/// compromisso não-nulo vinculado ao `proposal_id`, jamais `[0u8; 32]`.
pub fn compute_dissent_log_hash(proposal_id: &str, dissents: &[DissentEntry]) -> [u8; 32] {
    let mut ordered: Vec<&DissentEntry> = dissents.iter().collect();
    ordered.sort_by(|a, b| {
        a.group_id
            .cmp(&b.group_id)
            .then_with(|| a.voter_id.cmp(&b.voter_id))
            .then_with(|| a.reason.cmp(&b.reason))
    });

    let mut hasher = Keccak256::new();
    hasher.update(DISSENT_LOG_DOMAIN_TAG);
    hasher.update((proposal_id.len() as u64).to_be_bytes());
    hasher.update(proposal_id.as_bytes());
    hasher.update((ordered.len() as u64).to_be_bytes());
    for entry in ordered {
        hasher.update((entry.group_id.len() as u64).to_be_bytes());
        hasher.update(entry.group_id.as_bytes());
        hasher.update((entry.voter_id.len() as u64).to_be_bytes());
        hasher.update(entry.voter_id.as_bytes());
        hasher.update((entry.reason.len() as u64).to_be_bytes());
        hasher.update(entry.reason.as_bytes());
    }
    hasher.finalize().into()
}

/// Calcula o *bridging score* estilo Polis em `[0.0, 1.0]` a partir dos apoios
/// ponderados por grupo usando média geométrica (`(∏ support_g)^(1/k)`).
///
/// Retorna `0.0` (fail-closed) se houver menos de `DEFAULT_MIN_GROUP_COUNT` grupos,
/// qualquer razão não-finita ou qualquer grupo com apoio `<= 0.0`.
pub(crate) fn geometric_bridging_score(ratios: &[f64]) -> f64 {
    if ratios.len() < usize::from(DEFAULT_MIN_GROUP_COUNT)
        || ratios.iter().any(|&r| !r.is_finite() || r <= 0.0)
    {
        return 0.0;
    }
    let prod = ratios
        .iter()
        .copied()
        .map(|r| r.clamp(0.0, 1.0))
        .product::<f64>();
    if !prod.is_finite() || prod <= 0.0 {
        0.0
    } else {
        prod.powf(1.0 / ratios.len() as f64).clamp(0.0, 1.0)
    }
}

fn push_abi_u64(buf: &mut Vec<u8>, value: u64) {
    buf.extend_from_slice(&[0u8; 24]);
    buf.extend_from_slice(&value.to_be_bytes());
}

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
    /// Filiação de grupo/cluster de opinião por votante: `voter_id -> group_id`.
    #[serde(default)]
    pub voter_groups: BTreeMap<String, String>,
    /// Registro explícito de dissenso por proposta (`P-04`).
    #[serde(default)]
    pub dissent_records: BTreeMap<String, Vec<DissentEntry>>,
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
            voter_groups: BTreeMap::new(),
            dissent_records: BTreeMap::new(),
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

    /// Associa um votante registrado a um grupo/cluster de opinião para deliberação plural (`P-04`).
    pub fn assign_voter_group(
        &mut self,
        voter_id: &str,
        group_id: &str,
    ) -> Result<(), GovernanceError> {
        if !self.voters.contains_key(voter_id) {
            return Err(GovernanceError::UnknownVoter(voter_id.to_string()));
        }
        let trimmed = group_id.trim();
        if trimmed.is_empty() {
            return Err(GovernanceError::InvalidGroupId);
        }
        self.voter_groups
            .insert(voter_id.to_string(), trimmed.to_string());
        Ok(())
    }

    /// Registra um voto plural com filiação de grupo e preservação explícita de dissenso (`P-04`).
    pub fn vote_plural(
        &mut self,
        proposal_id: &str,
        plural_vote: PluralVote,
    ) -> Result<(), GovernanceError> {
        let group = plural_vote.group_id.trim();
        if group.is_empty() {
            return Err(GovernanceError::InvalidGroupId);
        }
        let voter_id = plural_vote.voter.id.clone();
        let support = plural_vote.voter.support;
        self.vote(proposal_id, plural_vote.voter)?;
        self.voter_groups
            .insert(voter_id.clone(), group.to_string());

        if !support {
            let reason = plural_vote
                .dissent_reason
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "dissenso registrado sem justificativa textual".to_string());
            self.dissent_records
                .entry(proposal_id.to_string())
                .or_default()
                .push(DissentEntry {
                    voter_id,
                    group_id: group.to_string(),
                    reason,
                });
        }
        Ok(())
    }

    /// Retorna o registro explícito de dissenso associado a uma proposta (`P-04`).
    pub fn dissent_records(&self, proposal_id: &str) -> &[DissentEntry] {
        self.dissent_records
            .get(proposal_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Calcula métricas de *bridging* estilo Polis entre grupos divergentes para `proposal_id`.
    ///
    /// Se houver menos de 2 grupos participantes, `bridging_score_bps` é `0` (ausência de ponte
    /// inter-grupos). Para `k >= 2` grupos, usa a média geométrica dos apoios ponderados por grupo,
    /// garantindo que polarização extrema (qualquer grupo com apoio 0%) colapse o *bridging* para `0`.
    pub fn compute_bridging_metrics(
        &self,
        proposal_id: &str,
    ) -> Result<BridgingMetrics, GovernanceError> {
        if !self.proposals.iter().any(|p| p.id == proposal_id) {
            return Err(GovernanceError::UnknownProposal(proposal_id.to_string()));
        }
        let votes = match self.votes_cast.get(proposal_id) {
            Some(v) if !v.is_empty() => v,
            _ => {
                return Ok(BridgingMetrics {
                    bridging_score_bps: 0,
                    group_count: 0,
                    min_group_support_bps: 0,
                    participant_count: 0,
                    dissent_count: 0,
                    per_group_support_bps: BTreeMap::new(),
                });
            }
        };
        let weights = self.vote_weights.get(proposal_id);
        let mut group_totals: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        for (voter_id, &support) in votes {
            let group_id = self
                .voter_groups
                .get(voter_id)
                .ok_or_else(|| GovernanceError::MissingGroupAssignment(voter_id.clone()))?;
            let weight = weights
                .and_then(|m| m.get(voter_id).copied())
                .unwrap_or(1.0);
            let entry = group_totals.entry(group_id.clone()).or_insert((0.0, 0.0));
            if support {
                entry.0 += weight;
            }
            entry.1 += weight;
        }

        let mut per_group_support_bps = BTreeMap::new();
        let mut ratios = Vec::with_capacity(group_totals.len());
        let mut min_group_support_bps = BPS_SCALE;

        for (group_id, (sup_w, total_w)) in group_totals {
            let ratio = if !sup_w.is_finite() || !total_w.is_finite() || total_w <= 0.0 {
                0.0
            } else {
                (sup_w / total_w).clamp(0.0, 1.0)
            };
            let bps = ((ratio * f64::from(BPS_SCALE)).round() as u16).min(BPS_SCALE);
            min_group_support_bps = min_group_support_bps.min(bps);
            per_group_support_bps.insert(group_id, bps);
            ratios.push(ratio);
        }

        let group_count = u16::try_from(ratios.len()).unwrap_or(u16::MAX);
        let geom = geometric_bridging_score(&ratios);
        let bridging_score_bps = ((geom * f64::from(BPS_SCALE)).round() as u16).min(BPS_SCALE);

        let participant_count = u32::try_from(votes.len()).unwrap_or(u32::MAX);
        let dissent_count =
            u32::try_from(self.dissent_records(proposal_id).len()).unwrap_or(u32::MAX);

        Ok(BridgingMetrics {
            bridging_score_bps,
            group_count,
            min_group_support_bps,
            participant_count,
            dissent_count,
            per_group_support_bps,
        })
    }

    /// Emite o atestado criptográfico canônico `PluralDeliberationAttestation` (`P-04`),
    /// vinculando `proposal_id`, `policy_digest`, `execution_digest`, métricas de
    /// *bridging* e o hash do registro explícito de dissenso.
    pub fn issue_plural_deliberation_attestation(
        &self,
        proposal_id: &str,
        policy_digest: [u8; 32],
        execution_digest: [u8; 32],
        issued_at: u64,
        ttl_secs: u64,
    ) -> Result<PluralDeliberationAttestation, GovernanceError> {
        if !self.proposals.iter().any(|p| p.id == proposal_id) {
            return Err(GovernanceError::UnknownProposal(proposal_id.to_string()));
        }
        if execution_digest == [0u8; 32] {
            return Err(GovernanceError::ZeroExecutionDigest);
        }
        let expires_at = issued_at
            .checked_add(ttl_secs)
            .filter(|&exp| issued_at > 0 && ttl_secs > 0 && exp > issued_at)
            .ok_or(GovernanceError::InvalidAttestationWindow)?;

        let matrix = self.governance_matrix();
        if !matrix.table_live {
            return Err(GovernanceError::TableNotLive);
        }

        let total_voters = self.voters.len();
        let voted_count = self.votes_cast.get(proposal_id).map_or(0, BTreeMap::len);
        let participation = if total_voters == 0 {
            0.0
        } else {
            voted_count as f64 / total_voters as f64
        };
        if total_voters == 0
            || !self.min_quorum_ratio.is_finite()
            || participation < self.min_quorum_ratio
        {
            return Err(GovernanceError::InsufficientQuorum);
        }

        let metrics = self.compute_bridging_metrics(proposal_id)?;
        let dissent_log_hash =
            compute_dissent_log_hash(proposal_id, self.dissent_records(proposal_id));

        let mut attestation = PluralDeliberationAttestation {
            schema_version: PLURAL_DELIBERATION_SCHEMA_VERSION.to_string(),
            proposal_id: proposal_id_hash(proposal_id),
            policy_digest,
            execution_digest,
            bridging_score_bps: metrics.bridging_score_bps,
            group_count: metrics.group_count,
            min_group_support_bps: metrics.min_group_support_bps,
            participant_count: metrics.participant_count,
            dissent_count: metrics.dissent_count,
            dissent_log_hash,
            issued_at,
            expires_at,
            attestation_digest: [0u8; 32],
        };
        attestation.attestation_digest = attestation.compute_digest();
        Ok(attestation)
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
    #[error("identificador de grupo/cluster inválido ou vazio")]
    InvalidGroupId,
    #[error("votante '{0}' sem grupo/cluster atribuído para deliberação plural")]
    MissingGroupAssignment(String),
    #[error("mesa de governança inativa (φ_C médio abaixo do limiar constitucional)")]
    TableNotLive,
    #[error("quórum insuficiente para emissão do atestado P-04")]
    InsufficientQuorum,
    #[error("janela temporal inválida para emissão do atestado P-04")]
    InvalidAttestationWindow,
    #[error("execution_digest ausente (zero) na emissão do atestado P-04")]
    ZeroExecutionDigest,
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

    #[test]
    fn plural_deliberation_bridging_emits_attestation_with_explicit_dissent_hash() {
        let mut m = ReputationMatrix::new();
        for id in ["a1", "a2", "a3", "a4", "b1", "b2", "b3", "b4"] {
            m.add_voter(ReputationScore::evaluate(id, 0.9, 0.9, 0.9, 1.0, 0.0));
        }
        m.add_proposal(Proposal {
            id: "COALITION-LIC-001".into(),
            description: "Licenciamento comunitário de dataset clínico anonimizado".into(),
            expected_gain: 0.85,
        });

        // Grupo A: 3 apoios, 1 dissenso (75% apoio)
        for (id, sup, reason) in [
            ("a1", true, None),
            ("a2", true, None),
            ("a3", true, None),
            (
                "a4",
                false,
                Some("exigir auditoria trimestral de reidentificação"),
            ),
        ] {
            m.vote_plural(
                "COALITION-LIC-001",
                PluralVote {
                    voter: Voter {
                        id: id.into(),
                        reputation: 90.0,
                        support: sup,
                        confidence: 1.0,
                    },
                    group_id: "clinicas-publicas".into(),
                    dissent_reason: reason.map(String::from),
                },
            )
            .unwrap();
        }

        // Grupo B: 3 apoios, 1 dissenso (75% apoio)
        for (id, sup, reason) in [
            ("b1", true, None),
            ("b2", true, None),
            ("b3", true, None),
            (
                "b4",
                false,
                Some("ampliar repasse comunitário na tesouraria"),
            ),
        ] {
            m.vote_plural(
                "COALITION-LIC-001",
                PluralVote {
                    voter: Voter {
                        id: id.into(),
                        reputation: 90.0,
                        support: sup,
                        confidence: 1.0,
                    },
                    group_id: "associacao-pacientes".into(),
                    dissent_reason: reason.map(String::from),
                },
            )
            .unwrap();
        }

        let policy_digest = [0x42u8; 32];
        let execution_digest = [0x55u8; 32];
        let att = m
            .issue_plural_deliberation_attestation(
                "COALITION-LIC-001",
                policy_digest,
                execution_digest,
                1_700_000_000,
                86_400,
            )
            .unwrap();

        assert_eq!(att.schema_version, PLURAL_DELIBERATION_SCHEMA_VERSION);
        assert_eq!(att.execution_digest, execution_digest);
        assert_eq!(att.group_count, 2);
        assert_eq!(att.bridging_score_bps, 7_500);
        assert_eq!(att.min_group_support_bps, 7_500);
        assert_eq!(att.participant_count, 8);
        assert_eq!(att.dissent_count, 2);
        assert_ne!(att.dissent_log_hash, [0u8; 32]);
        assert_eq!(att.attestation_digest, att.compute_digest());
        assert!(att.bridging_score_bps >= DEFAULT_MIN_BRIDGING_SCORE_BPS);
        assert!(att.min_group_support_bps >= DEFAULT_MIN_GROUP_SUPPORT_BPS);
        assert_eq!(
            m.issue_plural_deliberation_attestation(
                "COALITION-LIC-001",
                policy_digest,
                [0u8; 32],
                1_700_000_000,
                86_400,
            ),
            Err(GovernanceError::ZeroExecutionDigest)
        );
    }

    #[test]
    fn polarized_majority_collapses_bridging_score_to_zero() {
        let mut m = ReputationMatrix::new();
        for id in ["a1", "a2", "a3", "b1"] {
            m.add_voter(ReputationScore::evaluate(id, 0.9, 0.9, 0.9, 1.0, 0.0));
        }
        m.add_proposal(Proposal {
            id: "COALITION-POLARIZED".into(),
            description: "Licenciamento sem ponte entre grupos".into(),
            expected_gain: 0.8,
        });

        // Grupo A (3/3 = 100%) impõe maioria ponderada de 75% sobre Grupo B (0/1 = 0%).
        for id in ["a1", "a2", "a3"] {
            m.vote_plural(
                "COALITION-POLARIZED",
                PluralVote {
                    voter: Voter {
                        id: id.into(),
                        reputation: 90.0,
                        support: true,
                        confidence: 1.0,
                    },
                    group_id: "grupo-a".into(),
                    dissent_reason: None,
                },
            )
            .unwrap();
        }
        m.vote_plural(
            "COALITION-POLARIZED",
            PluralVote {
                voter: Voter {
                    id: "b1".into(),
                    reputation: 90.0,
                    support: false,
                    confidence: 1.0,
                },
                group_id: "grupo-b".into(),
                dissent_reason: Some("grupo-b rejeita termos de exclusividade".into()),
            },
        )
        .unwrap();

        // Maioria simples passa (0.75 >= 0.5), mas bridging P-04 colapsa para 0 bps.
        assert!(m.expected_support("COALITION-POLARIZED") >= 0.7);
        let att = m
            .issue_plural_deliberation_attestation(
                "COALITION-POLARIZED",
                [0x11u8; 32],
                [0x44u8; 32],
                1_700_000_000,
                3_600,
            )
            .unwrap();
        assert_eq!(att.group_count, 2);
        assert_eq!(att.bridging_score_bps, 0);
        assert_eq!(att.min_group_support_bps, 0);
        assert_eq!(att.dissent_count, 1);
        assert_ne!(att.dissent_log_hash, [0u8; 32]);
    }

    #[test]
    fn single_group_echo_chamber_yields_zero_bridging_and_dissent_hash_is_order_invariant() {
        let mut m = ReputationMatrix::new();
        for id in ["u1", "u2"] {
            m.add_voter(ReputationScore::evaluate(id, 0.9, 0.9, 0.9, 1.0, 0.0));
        }
        m.add_proposal(Proposal {
            id: "COALITION-ECHO".into(),
            description: "Apenas um grupo vota".into(),
            expected_gain: 0.7,
        });
        for id in ["u1", "u2"] {
            m.vote_plural(
                "COALITION-ECHO",
                PluralVote {
                    voter: Voter {
                        id: id.into(),
                        reputation: 90.0,
                        support: true,
                        confidence: 1.0,
                    },
                    group_id: "unico-grupo".into(),
                    dissent_reason: None,
                },
            )
            .unwrap();
        }
        let att = m
            .issue_plural_deliberation_attestation(
                "COALITION-ECHO",
                [0x22u8; 32],
                [0x44u8; 32],
                1_700_000_000,
                3_600,
            )
            .unwrap();
        assert_eq!(att.group_count, 1);
        assert_eq!(att.bridging_score_bps, 0);
        assert_ne!(
            att.dissent_log_hash, [0u8; 32],
            "mesmo com 0 dissensos, hash de dissenso deve ser compromisso não-nulo"
        );

        let d1 = DissentEntry {
            voter_id: "v1".into(),
            group_id: "g2".into(),
            reason: "r1".into(),
        };
        let d2 = DissentEntry {
            voter_id: "v2".into(),
            group_id: "g1".into(),
            reason: "r2".into(),
        };
        assert_eq!(
            compute_dissent_log_hash("P", &[d1.clone(), d2.clone()]),
            compute_dissent_log_hash("P", &[d2, d1])
        );
    }

    #[test]
    fn canonical_golden_digest_vector_is_deterministic() {
        let att = PluralDeliberationAttestation {
            schema_version: PLURAL_DELIBERATION_SCHEMA_VERSION.to_string(),
            proposal_id: [0x11u8; 32],
            policy_digest: [0x22u8; 32],
            execution_digest: [0x44u8; 32],
            bridging_score_bps: 7_500,
            group_count: 3,
            min_group_support_bps: 6_500,
            participant_count: 12,
            dissent_count: 2,
            dissent_log_hash: [0x33u8; 32],
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            attestation_digest: [0u8; 32],
        };
        let digest = att.compute_digest();
        let mut tampered = att.clone();
        tampered.execution_digest = [0x99u8; 32];
        assert_ne!(
            digest,
            tampered.compute_digest(),
            "alterar execution_digest deve alterar o digest canônico"
        );
        let expected: [u8; 32] = [
            0x09, 0x29, 0xa2, 0xda, 0x8e, 0x95, 0x27, 0x18, 0x4d, 0x6b, 0xda, 0xb3, 0x1e, 0x46,
            0x34, 0x60, 0x09, 0xf0, 0xc9, 0x72, 0x0e, 0xf7, 0xf2, 0xf4, 0xbc, 0xcf, 0xe7, 0xf1,
            0x7c, 0x83, 0xe9, 0x09,
        ];
        assert_eq!(digest, expected);
    }

    #[test]
    fn asymmetric_cross_group_support_uses_geometric_mean_and_explicit_floor() {
        let mut m = ReputationMatrix::new();
        for i in 0..7 {
            m.add_voter(ReputationScore::evaluate(
                &format!("ga-{i}"),
                0.9,
                0.9,
                0.9,
                1.0,
                0.0,
            ));
        }
        for i in 0..3 {
            m.add_voter(ReputationScore::evaluate(
                &format!("gb-{i}"),
                0.9,
                0.9,
                0.9,
                1.0,
                0.0,
            ));
        }
        m.add_proposal(Proposal {
            id: "P-ASYM".into(),
            description: "Apoio transversal assimétrico entre grupos".into(),
            expected_gain: 0.85,
        });

        // Grupo A: 5/7 SIM (~7143 bps), 2 dissidentes.
        for i in 0..7 {
            m.vote_plural(
                "P-ASYM",
                PluralVote {
                    voter: Voter {
                        id: format!("ga-{i}"),
                        reputation: 90.0,
                        support: i < 5,
                        confidence: 1.0,
                    },
                    group_id: "cluster-a".into(),
                    dissent_reason: if i >= 5 {
                        Some("ressalva do grupo A".into())
                    } else {
                        None
                    },
                },
            )
            .unwrap();
        }
        // Grupo B: 2/3 SIM (~6667 bps), 1 dissidente.
        for i in 0..3 {
            m.vote_plural(
                "P-ASYM",
                PluralVote {
                    voter: Voter {
                        id: format!("gb-{i}"),
                        reputation: 90.0,
                        support: i < 2,
                        confidence: 1.0,
                    },
                    group_id: "cluster-b".into(),
                    dissent_reason: if i >= 2 {
                        Some("ressalva do grupo B".into())
                    } else {
                        None
                    },
                },
            )
            .unwrap();
        }

        let metrics = m.compute_bridging_metrics("P-ASYM").unwrap();
        assert_eq!(metrics.group_count, 2);
        assert_eq!(metrics.min_group_support_bps, 6_667);
        // Média geométrica de (5/7) e (2/3) = sqrt(10/21) ≈ 0.69006556 -> 6901 bps.
        assert_eq!(metrics.bridging_score_bps, 6_901);
        assert_eq!(metrics.dissent_count, 3);
        assert_eq!(metrics.per_group_support_bps.get("cluster-a"), Some(&7_143));
        assert_eq!(metrics.per_group_support_bps.get("cluster-b"), Some(&6_667));
    }

    #[test]
    fn low_phi_table_and_missing_group_assignment_fail_closed() {
        let mut low_phi = ReputationMatrix::new();
        low_phi.add_voter(ReputationScore::evaluate("v1", 0.1, 0.1, 0.1, 0.0, 0.0));
        low_phi.add_voter(ReputationScore::evaluate("v2", 0.1, 0.1, 0.1, 0.0, 0.0));
        low_phi.add_proposal(Proposal {
            id: "P-LOW-PHI".into(),
            description: "Mesa com coerência constitucional insuficiente".into(),
            expected_gain: 0.9,
        });
        for (id, grp) in [("v1", "g1"), ("v2", "g2")] {
            low_phi
                .vote_plural(
                    "P-LOW-PHI",
                    PluralVote {
                        voter: Voter {
                            id: id.into(),
                            reputation: 50.0,
                            support: true,
                            confidence: 1.0,
                        },
                        group_id: grp.into(),
                        dissent_reason: None,
                    },
                )
                .unwrap();
        }
        assert_eq!(
            low_phi.issue_plural_deliberation_attestation(
                "P-LOW-PHI",
                [0x55u8; 32],
                [0x66u8; 32],
                1_700_000_000,
                3_600
            ),
            Err(GovernanceError::TableNotLive)
        );

        let mut unassigned = ReputationMatrix::new();
        unassigned.add_voter(ReputationScore::evaluate("v1", 0.9, 0.9, 0.9, 1.0, 0.0));
        unassigned.add_proposal(Proposal {
            id: "P-UNASSIGNED".into(),
            description: "Votante sem grupo atribuído".into(),
            expected_gain: 0.5,
        });
        unassigned
            .vote(
                "P-UNASSIGNED",
                Voter {
                    id: "v1".into(),
                    reputation: 90.0,
                    support: true,
                    confidence: 1.0,
                },
            )
            .unwrap();
        assert_eq!(
            unassigned.compute_bridging_metrics("P-UNASSIGNED"),
            Err(GovernanceError::MissingGroupAssignment("v1".into()))
        );
    }
}
