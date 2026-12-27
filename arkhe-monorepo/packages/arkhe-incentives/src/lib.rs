//! Economia de incentivos de nós de transporte (#13).
//!
//! Aloca recompensas proporcionalmente à contribuição marginal verificada
//! (`data_bytes × quality_bps × role_multiplier_bps`) em aritmética inteira
//! determinística (`u128` em unidades menores e `u32` em basis points `0..=10_000`),
//! cobra sanções por violação de invariantes e impede colusão via teto de
//! concentração de recompensas (`HHI < 5_000 bps`).
//! Fluxo de incentivos é notarizado (Provenance-1).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Escala canônica de basis points (`10_000 bps = 100%`).
pub const BPS_SCALE: u32 = 10_000;

/// Teto de concentração de recompensas (antibius) — `HHI >= 5_000 bps` (0,5) é barrado.
pub const MAX_CONCENTRATION_BPS: u32 = 5_000;

/// Contribuição verificada de um nó em aritmética inteira determinística.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contribution {
    pub node_id: String,
    /// Bytes de dados úteis entregues.
    pub data_bytes: u128,
    /// Índice de qualidade de entrega em basis points (`0..=10_000`).
    pub quality_bps: u32,
    /// Multiplicador de papel em basis points (`0..=10_000`, ex.: relés multi-hop).
    pub role_multiplier_bps: u32,
}

/// Resultado de alocação de incentivos em unidades menores (`minor units`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncentiveAllocation {
    /// Pool total de recompensas em unidades menores.
    pub pool_minor: u128,
    /// Recompensa alocada por nó em unidades menores.
    pub per_node: BTreeMap<String, u128>,
    /// Resto inteiro não divisível ou retido por sanção (`Σ per_node + remainder_minor == pool_minor`).
    pub remainder_minor: u128,
    /// Índice de concentração Herfindahl-Hirschman em basis points (`0..=10_000`).
    pub hhi_bps: u32,
}

/// Sanções aplicadas por violação de invariantes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sanction {
    /// Zera a recompensa do nó, redirecionando o valor retido para `remainder_minor`.
    ZeroReward,
    /// Penaliza a recompensa proporcionalmente em basis points (`0..=10_000`).
    ReputationPenalty { penalty_bps: u32 },
    /// Expulsa o nó da alocação, redirecionando o valor retido para `remainder_minor`.
    Ejection,
}

/// Erros determinísticos e fail-closed da economia de incentivos.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum IncentivesError {
    #[error("pool de recompensas deve ser maior que zero")]
    ZeroPool,
    #[error("nenhuma contribuição verificada")]
    NoContributions,
    #[error("identificador de nó vazio")]
    EmptyNodeId,
    #[error("contribuição duplicada para o nó '{node_id}'")]
    DuplicateNode { node_id: String },
    #[error("valor em basis points fora do intervalo 0..=10000 para '{field}': {value}")]
    InvalidBasisPoints { field: &'static str, value: u32 },
    #[error("overflow aritmético na alocação de incentivos")]
    ArithmeticOverflow,
    #[error("concentração de recompensas excede o teto antibius: hhi_bps={hhi_bps} >= {max_bps}")]
    ConcentrationExceeded { hhi_bps: u32, max_bps: u32 },
    #[error("nó desconhecido para aplicação de sanção: '{node_id}'")]
    UnknownNode { node_id: String },
}

/// Calcula a alocação proporcional determinística em unidades menores (`u128`),
/// enforçando ausência de duplicatas, conservação exata com `remainder_minor` e
/// teto de concentração `hhi_bps < MAX_CONCENTRATION_BPS`.
pub fn allocate_rewards(
    _pool_minor: u128,
    _contributions: &[Contribution],
) -> Result<IncentiveAllocation, IncentivesError> {
    unimplemented!("contrato de interface — implementação entregue no commit seguinte")
}

/// Calcula a alocação proporcional e aplica sanções por nó de forma determinística,
/// preservando a conservação exata (`Σ per_node + remainder_minor == pool_minor`)
/// e revalidando o teto de concentração `hhi_bps < MAX_CONCENTRATION_BPS`.
pub fn allocate_rewards_with_sanctions(
    _pool_minor: u128,
    _contributions: &[Contribution],
    _sanctions: &BTreeMap<String, Sanction>,
) -> Result<IncentiveAllocation, IncentivesError> {
    unimplemented!("contrato de interface — implementação entregue no commit seguinte")
}

impl IncentiveAllocation {
    /// `true` se a concentração de recompensas estiver estritamente abaixo do teto antibius (`hhi_bps < 5_000`).
    pub fn is_concentration_safe(&self) -> bool {
        self.hhi_bps < MAX_CONCENTRATION_BPS
    }

    /// `true` se a soma das recompensas por nó mais `remainder_minor` for exatamente igual a `pool_minor`.
    pub fn is_conserved(&self) -> bool {
        self.per_node
            .values()
            .copied()
            .try_fold(self.remainder_minor, u128::checked_add)
            == Some(self.pool_minor)
    }

    /// Aplica uma sanção a `node_id`, movendo o montante retido para `remainder_minor`
    /// e recalculando `hhi_bps`. Retorna o valor retido em unidades menores.
    pub fn apply_sanction(
        &mut self,
        _node_id: &str,
        _sanction: Sanction,
    ) -> Result<u128, IncentivesError> {
        unimplemented!("contrato de interface — implementação entregue no commit seguinte")
    }
}
