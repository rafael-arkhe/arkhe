//! Economia de incentivos de nós de transporte (#13).
//!
//! Aloca recompensas proporcionalmente à contribuição marginal verificada
//! (`data_bytes × quality_bps × role_multiplier_bps`) em aritmética inteira
//! determinística (`u128` em unidades menores e `u32` em basis points `0..=10_000`),
//! cobra sanções por violação de invariantes e impede colusão via teto de
//! concentração de recompensas (`HHI < 5_000 bps`).
//! Fluxo de incentivos é notarizado (Provenance-1).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Escala canônica de basis points (`10_000 bps = 100%`).
pub const BPS_SCALE: u32 = 10_000;

/// Teto de concentração de recompensas (antibius) — `HHI >= 5_000 bps` (0,5) é barrado.
pub const MAX_CONCENTRATION_BPS: u32 = 5_000;

const BPS_SCALE_U128: u128 = BPS_SCALE as u128;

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

fn validate_bps(field: &'static str, value: u32) -> Result<(), IncentivesError> {
    if value > BPS_SCALE {
        return Err(IncentivesError::InvalidBasisPoints { field, value });
    }
    Ok(())
}

/// Calcula o índice HHI em basis points (`0..=10_000`) com arredondamento fail-closed (`div_ceil`).
fn compute_hhi_bps<I>(values: I, denom: u128) -> Result<u32, IncentivesError>
where
    I: IntoIterator<Item = u128>,
{
    if denom == 0 {
        return Ok(0);
    }
    let mut sum_sq: u128 = 0;
    for value in values {
        if value == 0 {
            continue;
        }
        let share_bps = value
            .checked_mul(BPS_SCALE_U128)
            .ok_or(IncentivesError::ArithmeticOverflow)?
            .div_ceil(denom);
        let sq = share_bps
            .checked_mul(share_bps)
            .ok_or(IncentivesError::ArithmeticOverflow)?;
        sum_sq = sum_sq
            .checked_add(sq)
            .ok_or(IncentivesError::ArithmeticOverflow)?;
    }
    let hhi = sum_sq.div_ceil(BPS_SCALE_U128).min(BPS_SCALE_U128);
    Ok(hhi as u32)
}

/// Calcula a alocação proporcional determinística em unidades menores (`u128`),
/// enforçando ausência de duplicatas, conservação exata com `remainder_minor` e
/// teto de concentração `hhi_bps < MAX_CONCENTRATION_BPS`.
pub fn allocate_rewards(
    pool_minor: u128,
    contributions: &[Contribution],
) -> Result<IncentiveAllocation, IncentivesError> {
    if pool_minor == 0 {
        return Err(IncentivesError::ZeroPool);
    }
    if contributions.is_empty() {
        return Err(IncentivesError::NoContributions);
    }

    let mut seen_nodes: BTreeSet<&str> = BTreeSet::new();
    let mut weighted: Vec<(&str, u128)> = Vec::with_capacity(contributions.len());
    let mut total_weight: u128 = 0;

    for c in contributions {
        if c.node_id.trim().is_empty() {
            return Err(IncentivesError::EmptyNodeId);
        }
        if !seen_nodes.insert(c.node_id.as_str()) {
            return Err(IncentivesError::DuplicateNode {
                node_id: c.node_id.clone(),
            });
        }
        validate_bps("quality_bps", c.quality_bps)?;
        validate_bps("role_multiplier_bps", c.role_multiplier_bps)?;

        let weight = c
            .data_bytes
            .checked_mul(u128::from(c.quality_bps))
            .ok_or(IncentivesError::ArithmeticOverflow)?
            .checked_mul(u128::from(c.role_multiplier_bps))
            .ok_or(IncentivesError::ArithmeticOverflow)?;

        total_weight = total_weight
            .checked_add(weight)
            .ok_or(IncentivesError::ArithmeticOverflow)?;
        weighted.push((c.node_id.as_str(), weight));
    }

    if total_weight == 0 {
        return Err(IncentivesError::NoContributions);
    }

    let mut per_node: BTreeMap<String, u128> = BTreeMap::new();
    let mut distributed_minor: u128 = 0;

    for (node_id, weight) in &weighted {
        let numerator = pool_minor
            .checked_mul(*weight)
            .ok_or(IncentivesError::ArithmeticOverflow)?;
        let reward = numerator / total_weight;
        distributed_minor = distributed_minor
            .checked_add(reward)
            .ok_or(IncentivesError::ArithmeticOverflow)?;
        per_node.insert((*node_id).to_owned(), reward);
    }

    let remainder_minor = pool_minor
        .checked_sub(distributed_minor)
        .ok_or(IncentivesError::ArithmeticOverflow)?;

    let hhi_bps = if distributed_minor > 0 {
        compute_hhi_bps(per_node.values().copied(), distributed_minor)?
    } else {
        compute_hhi_bps(weighted.iter().map(|(_, w)| *w), total_weight)?
    };

    if hhi_bps >= MAX_CONCENTRATION_BPS {
        return Err(IncentivesError::ConcentrationExceeded {
            hhi_bps,
            max_bps: MAX_CONCENTRATION_BPS,
        });
    }

    Ok(IncentiveAllocation {
        pool_minor,
        per_node,
        remainder_minor,
        hhi_bps,
    })
}

/// Calcula a alocação proporcional e aplica sanções por nó de forma determinística,
/// preservando a conservação exata (`Σ per_node + remainder_minor == pool_minor`)
/// e revalidando o teto de concentração `hhi_bps < MAX_CONCENTRATION_BPS`.
pub fn allocate_rewards_with_sanctions(
    pool_minor: u128,
    contributions: &[Contribution],
    sanctions: &BTreeMap<String, Sanction>,
) -> Result<IncentiveAllocation, IncentivesError> {
    let mut allocation = allocate_rewards(pool_minor, contributions)?;
    for (node_id, sanction) in sanctions {
        allocation.apply_sanction(node_id, *sanction)?;
    }
    if !allocation.is_concentration_safe() {
        return Err(IncentivesError::ConcentrationExceeded {
            hhi_bps: allocation.hhi_bps,
            max_bps: MAX_CONCENTRATION_BPS,
        });
    }
    Ok(allocation)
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
        node_id: &str,
        sanction: Sanction,
    ) -> Result<u128, IncentivesError> {
        if !self.per_node.contains_key(node_id) {
            return Err(IncentivesError::UnknownNode {
                node_id: node_id.to_owned(),
            });
        }

        let slashed =
            match sanction {
                Sanction::ZeroReward => {
                    let entry = self.per_node.get_mut(node_id).ok_or_else(|| {
                        IncentivesError::UnknownNode {
                            node_id: node_id.to_owned(),
                        }
                    })?;
                    std::mem::replace(entry, 0)
                }
                Sanction::ReputationPenalty { penalty_bps } => {
                    validate_bps("penalty_bps", penalty_bps)?;
                    let entry = self.per_node.get_mut(node_id).ok_or_else(|| {
                        IncentivesError::UnknownNode {
                            node_id: node_id.to_owned(),
                        }
                    })?;
                    let penalty = (*entry)
                        .checked_mul(u128::from(penalty_bps))
                        .ok_or(IncentivesError::ArithmeticOverflow)?
                        / BPS_SCALE_U128;
                    *entry = entry
                        .checked_sub(penalty)
                        .ok_or(IncentivesError::ArithmeticOverflow)?;
                    penalty
                }
                Sanction::Ejection => {
                    self.per_node
                        .remove(node_id)
                        .ok_or_else(|| IncentivesError::UnknownNode {
                            node_id: node_id.to_owned(),
                        })?
                }
            };

        self.remainder_minor = self
            .remainder_minor
            .checked_add(slashed)
            .ok_or(IncentivesError::ArithmeticOverflow)?;

        let distributed_minor = self
            .per_node
            .values()
            .copied()
            .try_fold(0u128, u128::checked_add)
            .ok_or(IncentivesError::ArithmeticOverflow)?;

        self.hhi_bps = compute_hhi_bps(self.per_node.values().copied(), distributed_minor)?;
        Ok(slashed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrib(
        node_id: &str,
        data_bytes: u128,
        quality_bps: u32,
        role_multiplier_bps: u32,
    ) -> Contribution {
        Contribution {
            node_id: node_id.into(),
            data_bytes,
            quality_bps,
            role_multiplier_bps,
        }
    }

    /// Teste de consumidor/integração (Guardrail #1): falha imediatamente se a
    /// conservação inteira exata com `remainder_minor`, o anti-duplicata, o teto
    /// `HHI < 5_000 bps` ou a aplicação de `Sanction` forem removidos ou enfraquecidos.
    #[test]
    fn exact_integer_conservation_with_remainder_and_hhi_enforcement() {
        // 1. Conservação inteira exata com resto não-nulo (1_000 / 3 = 333 cada + resto 1).
        let equal_three = vec![
            contrib("node-a", 1_000, BPS_SCALE, BPS_SCALE),
            contrib("node-b", 1_000, BPS_SCALE, BPS_SCALE),
            contrib("node-c", 1_000, BPS_SCALE, BPS_SCALE),
        ];
        let alloc = allocate_rewards(1_000, &equal_three).expect("3 nós equilibrados devem passar");
        assert_eq!(alloc.per_node["node-a"], 333);
        assert_eq!(alloc.per_node["node-b"], 333);
        assert_eq!(alloc.per_node["node-c"], 333);
        assert_eq!(alloc.remainder_minor, 1);
        assert!(alloc.is_conserved());
        assert!(alloc.is_concentration_safe());
        assert!(
            alloc.hhi_bps < MAX_CONCENTRATION_BPS,
            "HHI={} deve ser estritamente menor que {}",
            alloc.hhi_bps,
            MAX_CONCENTRATION_BPS
        );

        // 2. Enforcement fail-closed de HHI >= 5_000 bps (duopólio 50/50 atinge exatamente 5_000 bps).
        let duopoly = vec![
            contrib("node-a", 500, BPS_SCALE, BPS_SCALE),
            contrib("node-b", 500, BPS_SCALE, BPS_SCALE),
        ];
        let hhi_err = allocate_rewards(1_000, &duopoly).unwrap_err();
        assert_eq!(
            hhi_err,
            IncentivesError::ConcentrationExceeded {
                hhi_bps: 5_000,
                max_bps: MAX_CONCENTRATION_BPS,
            }
        );

        // 3. Rejeição fail-closed de node_id duplicado.
        let duplicated = vec![
            contrib("node-a", 100, BPS_SCALE, BPS_SCALE),
            contrib("node-a", 200, BPS_SCALE, BPS_SCALE),
            contrib("node-b", 300, BPS_SCALE, BPS_SCALE),
            contrib("node-c", 400, BPS_SCALE, BPS_SCALE),
        ];
        assert_eq!(
            allocate_rewards(1_000, &duplicated).unwrap_err(),
            IncentivesError::DuplicateNode {
                node_id: "node-a".into(),
            }
        );

        // 4. Aplicação de sanção preserva conservação exata e revalida HHI.
        let four_nodes = vec![
            contrib("n1", 100, BPS_SCALE, BPS_SCALE),
            contrib("n2", 100, BPS_SCALE, BPS_SCALE),
            contrib("n3", 100, BPS_SCALE, BPS_SCALE),
            contrib("n4", 100, BPS_SCALE, BPS_SCALE),
        ];
        let mut sanctions = BTreeMap::new();
        sanctions.insert(
            "n1".to_owned(),
            Sanction::ReputationPenalty { penalty_bps: 2_500 },
        );
        sanctions.insert("n4".to_owned(), Sanction::Ejection);
        let sanctioned = allocate_rewards_with_sanctions(1_001, &four_nodes, &sanctions)
            .expect("3 nós restantes após ejeção de n4 permanecem abaixo do teto HHI");
        assert!(!sanctioned.per_node.contains_key("n4"));
        assert_eq!(sanctioned.per_node["n1"], 188); // 250 - floor(250 * 2500 / 10000) = 250 - 62 = 188
        assert_eq!(sanctioned.per_node["n2"], 250);
        assert_eq!(sanctioned.per_node["n3"], 250);
        assert_eq!(sanctioned.remainder_minor, 1 + 62 + 250);
        assert!(sanctioned.is_conserved());
        assert!(sanctioned.is_concentration_safe());
    }

    #[test]
    fn rewards_proportional_to_contribution() {
        let contributions = vec![
            contrib("a", 100, BPS_SCALE, BPS_SCALE),
            contrib("b", 200, BPS_SCALE, BPS_SCALE),
            contrib("c", 300, BPS_SCALE, BPS_SCALE),
        ];
        let alloc = allocate_rewards(600, &contributions).unwrap();
        assert_eq!(alloc.per_node["a"], 100);
        assert_eq!(alloc.per_node["b"], 200);
        assert_eq!(alloc.per_node["c"], 300);
        assert_eq!(alloc.remainder_minor, 0);
        assert!(alloc.is_conserved());
        assert!(
            alloc.is_concentration_safe(),
            "hhi_bps={} com 3 faixas equilibradas deve ser seguro",
            alloc.hhi_bps
        );
    }

    #[test]
    fn empty_contributions_and_zero_pool_rejected() {
        assert_eq!(
            allocate_rewards(10, &[]),
            Err(IncentivesError::NoContributions)
        );
        assert_eq!(
            allocate_rewards(0, &[contrib("a", 10, BPS_SCALE, BPS_SCALE)]),
            Err(IncentivesError::ZeroPool)
        );
    }

    #[test]
    fn single_node_monopoly_barred() {
        let c = vec![contrib("m", 1, BPS_SCALE, BPS_SCALE)];
        assert_eq!(
            allocate_rewards(1_000, &c),
            Err(IncentivesError::ConcentrationExceeded {
                hhi_bps: BPS_SCALE,
                max_bps: MAX_CONCENTRATION_BPS,
            })
        );
    }

    #[test]
    fn empty_node_id_and_invalid_bps_rejected() {
        assert_eq!(
            allocate_rewards(100, &[contrib("   ", 10, BPS_SCALE, BPS_SCALE)]),
            Err(IncentivesError::EmptyNodeId)
        );
        assert_eq!(
            allocate_rewards(100, &[contrib("a", 10, BPS_SCALE + 1, BPS_SCALE)]),
            Err(IncentivesError::InvalidBasisPoints {
                field: "quality_bps",
                value: BPS_SCALE + 1,
            })
        );
        assert_eq!(
            allocate_rewards(100, &[contrib("a", 10, BPS_SCALE, BPS_SCALE + 5)]),
            Err(IncentivesError::InvalidBasisPoints {
                field: "role_multiplier_bps",
                value: BPS_SCALE + 5,
            })
        );
    }

    #[test]
    fn arithmetic_overflow_fails_closed() {
        let huge = vec![
            contrib("a", u128::MAX, BPS_SCALE, BPS_SCALE),
            contrib("b", 1, BPS_SCALE, BPS_SCALE),
            contrib("c", 1, BPS_SCALE, BPS_SCALE),
        ];
        assert_eq!(
            allocate_rewards(1_000, &huge),
            Err(IncentivesError::ArithmeticOverflow)
        );
    }

    #[test]
    fn sanction_zero_reward_and_post_sanction_hhi_enforcement() {
        let three_nodes = vec![
            contrib("a", 100, BPS_SCALE, BPS_SCALE),
            contrib("b", 100, BPS_SCALE, BPS_SCALE),
            contrib("c", 100, BPS_SCALE, BPS_SCALE),
        ];

        // Zerar um dos 3 nós deixa os 2 restantes em 50/50 (HHI = 5_000 >= MAX) -> bloqueado fail-closed.
        let mut sanctions = BTreeMap::new();
        sanctions.insert("a".to_owned(), Sanction::ZeroReward);
        assert_eq!(
            allocate_rewards_with_sanctions(900, &three_nodes, &sanctions),
            Err(IncentivesError::ConcentrationExceeded {
                hhi_bps: 5_000,
                max_bps: MAX_CONCENTRATION_BPS,
            })
        );

        // Nó desconhecido na sanção falha explicitamente.
        let mut alloc = allocate_rewards(900, &three_nodes).unwrap();
        assert_eq!(
            alloc.apply_sanction("inexistente", Sanction::ZeroReward),
            Err(IncentivesError::UnknownNode {
                node_id: "inexistente".into(),
            })
        );

        // Penalidade fora de 0..=10_000 falha explicitamente.
        assert_eq!(
            alloc.apply_sanction(
                "a",
                Sanction::ReputationPenalty {
                    penalty_bps: 10_001
                }
            ),
            Err(IncentivesError::InvalidBasisPoints {
                field: "penalty_bps",
                value: 10_001,
            })
        );

        // ZeroReward direto em alloc preserva conservação exata.
        let slashed = alloc.apply_sanction("a", Sanction::ZeroReward).unwrap();
        assert_eq!(slashed, 300);
        assert_eq!(alloc.per_node["a"], 0);
        assert_eq!(alloc.remainder_minor, 300);
        assert!(alloc.is_conserved());
        assert!(!alloc.is_concentration_safe());
    }

    #[test]
    fn concentration_boundary_at_max_is_barred() {
        let at_max = IncentiveAllocation {
            pool_minor: 1_000,
            per_node: BTreeMap::new(),
            remainder_minor: 1_000,
            hhi_bps: MAX_CONCENTRATION_BPS,
        };
        assert!(!at_max.is_concentration_safe());

        let just_below = IncentiveAllocation {
            pool_minor: 1_000,
            per_node: BTreeMap::new(),
            remainder_minor: 1_000,
            hhi_bps: MAX_CONCENTRATION_BPS - 1,
        };
        assert!(just_below.is_concentration_safe());
    }

    #[test]
    fn sanction_zero_reward_and_ejection_combined_preserve_conservation() {
        let five_nodes = vec![
            contrib("a", 100, BPS_SCALE, BPS_SCALE),
            contrib("b", 100, BPS_SCALE, BPS_SCALE),
            contrib("c", 100, BPS_SCALE, BPS_SCALE),
            contrib("z", 100, BPS_SCALE, BPS_SCALE),
            contrib("e", 100, BPS_SCALE, BPS_SCALE),
        ];
        let mut sanctions = BTreeMap::new();
        sanctions.insert("z".to_owned(), Sanction::ZeroReward);
        sanctions.insert("e".to_owned(), Sanction::Ejection);

        let alloc = allocate_rewards_with_sanctions(500, &five_nodes, &sanctions)
            .expect("3 nós ativos após sanções permanecem abaixo do teto HHI");
        assert_eq!(alloc.per_node["a"], 100);
        assert_eq!(alloc.per_node["b"], 100);
        assert_eq!(alloc.per_node["c"], 100);
        assert_eq!(alloc.per_node["z"], 0);
        assert!(!alloc.per_node.contains_key("e"));
        assert_eq!(alloc.remainder_minor, 200);
        assert!(alloc.is_conserved());
        assert!(alloc.is_concentration_safe());
    }

    #[test]
    fn zero_total_weight_and_empty_string_node_id_rejected() {
        assert_eq!(
            allocate_rewards(100, &[contrib("", 10, BPS_SCALE, BPS_SCALE)]),
            Err(IncentivesError::EmptyNodeId)
        );
        let zero_weight_cases = [
            vec![contrib("a", 0, BPS_SCALE, BPS_SCALE)],
            vec![contrib("a", 100, 0, BPS_SCALE)],
            vec![contrib("a", 100, BPS_SCALE, 0)],
        ];
        for case in zero_weight_cases {
            assert_eq!(
                allocate_rewards(100, &case),
                Err(IncentivesError::NoContributions)
            );
        }
    }
}
