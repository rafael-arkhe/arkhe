//! Economia de incentivos de nós de transporte (#13).
//!
//! Aloca recompensas proporcionalmente à contribuição marginal verificada
//! (dados entregues × qualidade), cobra sanções por violação de invariantes e
//! impede orbitação de colusão via teto de concentração de recompensas.
//! Fluxo de incentivos é notarizado (Provenance-1).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Contribuição verificada de um nó.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contribution {
    pub node_id: String,
    /// Bytes de dados úteis entregues.
    pub data_bytes: f64,
    /// Índice de qualidade de entrega [0,1].
    pub quality: f64,
    /// Multiplicador de papel (ex.: relés multi-hop).
    pub role_multiplier: f64,
}

/// Resultado de alocação de incentivos.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncentiveAllocation {
    pub reward_pool: f64,
    pub per_node: BTreeMap<String, f64>,
    pub concentration: f64,
}

/// Teto de concentração de recompensas (antibius) — HHI ≥ 0.5 é barrado.
pub const MAX_CONCENTRATION: f64 = 0.5;

/// Calcula a alocação de recompensas sem sanções explícitas.
pub fn allocate_rewards(
    pool: f64,
    contributions: &[Contribution],
) -> Result<IncentiveAllocation, IncentivesError> {
    allocate_rewards_with_sanctions(pool, contributions, &BTreeMap::new())
}

/// Calcula a alocação de recompensas aplicando sanções explícitas por nó.
///
/// Garante comportamento fail-closed e conservação contábil (`Σ per_node == pool`):
/// - Rejeita `pool` não-finito ou `<= 0.0`.
/// - Rejeita `node_id` vazio ou duplicado.
/// - Rejeita campos não-finitos ou fora de faixa em contribuições e sanções.
/// - Zera o peso de nós com `Sanction::ZeroReward` (mantendo `0.0` em `per_node`)
///   e exclui nós com `Sanction::Ejection` antes da redistribuição proporcional.
/// - Aplica fator `(1.0 - points)` para `Sanction::ReputationPenalty { points }` com `points ∈ [0.0, 1.0]`.
/// - Enforça o teto anti-colusão `HHI < MAX_CONCENTRATION` (`0.5`).
pub fn allocate_rewards_with_sanctions(
    pool: f64,
    contributions: &[Contribution],
    sanctions: &BTreeMap<String, Sanction>,
) -> Result<IncentiveAllocation, IncentivesError> {
    if !pool.is_finite() || pool <= 0.0 {
        return Err(IncentivesError::InvalidPool);
    }

    for (node_id, sanction) in sanctions {
        if node_id.trim().is_empty() {
            return Err(IncentivesError::InvalidSanction {
                node_id: node_id.clone(),
                reason: "node_id vazio",
            });
        }
        if let Sanction::ReputationPenalty { points } = sanction {
            if !points.is_finite() || !(0.0..=1.0).contains(points) {
                return Err(IncentivesError::InvalidSanction {
                    node_id: node_id.clone(),
                    reason: "points deve ser finito e estar em [0.0, 1.0]",
                });
            }
        }
    }

    let mut effective_weights: BTreeMap<String, (f64, bool)> = BTreeMap::new();
    let mut total_weight = 0.0_f64;

    for c in contributions {
        if c.node_id.trim().is_empty() {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "node_id vazio",
            });
        }
        if effective_weights.contains_key(&c.node_id) {
            return Err(IncentivesError::DuplicateNodeId(c.node_id.clone()));
        }
        if !c.data_bytes.is_finite() || c.data_bytes < 0.0 {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "data_bytes deve ser finito e não negativo",
            });
        }
        if !c.quality.is_finite() || !(0.0..=1.0).contains(&c.quality) {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "quality deve ser finito e estar em [0.0, 1.0]",
            });
        }
        if !c.role_multiplier.is_finite() || c.role_multiplier < 0.0 {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "role_multiplier deve ser finito e não negativo",
            });
        }

        let raw_weight = c.data_bytes * c.quality * c.role_multiplier;
        if !raw_weight.is_finite() {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "peso bruto excede limite finito",
            });
        }

        let (effective_weight, ejected) = match sanctions.get(&c.node_id) {
            Some(Sanction::ZeroReward) => (0.0, false),
            Some(Sanction::Ejection) => (0.0, true),
            Some(Sanction::ReputationPenalty { points }) => (raw_weight * (1.0 - points), false),
            None => (raw_weight, false),
        };
        if !effective_weight.is_finite() {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "peso efetivo excede limite finito",
            });
        }

        total_weight += effective_weight;
        if !total_weight.is_finite() {
            return Err(IncentivesError::InvalidContribution {
                node_id: c.node_id.clone(),
                reason: "soma de pesos excede limite finito",
            });
        }

        effective_weights.insert(c.node_id.clone(), (effective_weight, ejected));
    }

    if total_weight <= 0.0 {
        return Err(IncentivesError::NoContributions);
    }

    let mut per_node = BTreeMap::new();
    let mut hhi = 0.0_f64;
    for (node_id, (weight, ejected)) in effective_weights {
        if ejected {
            continue;
        }
        let share = weight / total_weight;
        let reward = pool * share;
        if !reward.is_finite() {
            return Err(IncentivesError::InvalidPool);
        }
        per_node.insert(node_id, reward);
        hhi += share * share;
    }

    // Concentração (HHI sobre fatias) para barrar colusão de forma fail-closed.
    if !hhi.is_finite() || hhi >= MAX_CONCENTRATION {
        return Err(IncentivesError::ConcentrationExceeded {
            hhi,
            max: MAX_CONCENTRATION,
        });
    }

    Ok(IncentiveAllocation {
        reward_pool: pool,
        per_node,
        concentration: hhi,
    })
}

/// Sanções aplicadas por violação de invariantes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub enum Sanction {
    ZeroReward,
    ReputationPenalty { points: f64 },
    Ejection,
}

/// Erros tipados da camada de incentivos (fail-closed).
#[derive(Debug, thiserror::Error, Clone, PartialEq)]
pub enum IncentivesError {
    #[error("pool de recompensas inválido (deve ser finito e estritamente positivo)")]
    InvalidPool,
    #[error("nenhuma contribuição verificada")]
    NoContributions,
    #[error("contribuição inválida para o nó '{node_id}': {reason}")]
    InvalidContribution {
        node_id: String,
        reason: &'static str,
    },
    #[error("node_id duplicado na alocação: '{0}'")]
    DuplicateNodeId(String),
    #[error("concentração de recompensas (HHI={hhi:.6}) excede o limite antibius ({max:.6})")]
    ConcentrationExceeded { hhi: f64, max: f64 },
    #[error("sanção inválida para o nó '{node_id}': {reason}")]
    InvalidSanction {
        node_id: String,
        reason: &'static str,
    },
}

impl IncentiveAllocation {
    /// False se a concentração de recompensas atingir ou ultrapassar o teto antibius (HHI ≥ 0.5).
    pub fn is_concentration_safe(&self) -> bool {
        self.concentration.is_finite() && self.concentration < MAX_CONCENTRATION
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn contrib(node_id: &str, data_bytes: f64, quality: f64, role_multiplier: f64) -> Contribution {
        Contribution {
            node_id: node_id.into(),
            data_bytes,
            quality,
            role_multiplier,
        }
    }

    #[test]
    fn rewards_proportional_to_contribution() {
        let contributions = vec![
            contrib("a", 100.0, 1.0, 1.0),
            contrib("b", 200.0, 1.0, 1.0),
            contrib("c", 300.0, 1.0, 1.0),
        ];
        let alloc = allocate_rewards(600.0, &contributions).unwrap();
        assert!((alloc.per_node["a"] - 100.0).abs() < 1e-9);
        assert!((alloc.per_node["b"] - 200.0).abs() < 1e-9);
        assert!((alloc.per_node["c"] - 300.0).abs() < 1e-9);
        let sum: f64 = alloc.per_node.values().sum();
        assert!((sum - 600.0).abs() < 1e-9);
        assert!(
            alloc.is_concentration_safe(),
            "HHI={} com 3 faixas equilibradas deve ser seguro",
            alloc.concentration
        );
    }

    #[test]
    fn empty_contributions_rejected() {
        assert!(matches!(
            allocate_rewards(10.0, &[]),
            Err(IncentivesError::NoContributions)
        ));
    }

    #[test]
    fn single_node_monopoly_barred() {
        let c = vec![contrib("m", 1.0, 1.0, 1.0)];
        let err = allocate_rewards(1.0, &c).unwrap_err();
        match err {
            IncentivesError::ConcentrationExceeded { hhi, max } => {
                assert!((hhi - 1.0).abs() < 1e-9, "HHI={hhi} monopólio total");
                assert!((max - MAX_CONCENTRATION).abs() < 1e-12);
            }
            other => panic!("esperado ConcentrationExceeded, obtido {other:?}"),
        }
    }

    #[test]
    fn duplicate_node_id_rejected_preserving_conservation() {
        let contributions = vec![
            contrib("a", 100.0, 1.0, 1.0),
            contrib("b", 200.0, 1.0, 1.0),
            contrib("a", 300.0, 1.0, 1.0),
        ];
        let err = allocate_rewards(600.0, &contributions).unwrap_err();
        assert_eq!(err, IncentivesError::DuplicateNodeId("a".into()));
    }

    #[test]
    fn nan_inf_and_zero_pool_rejected_fail_closed() {
        let valid = vec![
            contrib("a", 100.0, 1.0, 1.0),
            contrib("b", 100.0, 1.0, 1.0),
            contrib("c", 100.0, 1.0, 1.0),
        ];
        for bad_pool in [0.0, -0.0, -10.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(
                allocate_rewards(bad_pool, &valid).unwrap_err(),
                IncentivesError::InvalidPool,
                "pool={bad_pool:?} deve ser rejeitado"
            );
        }

        let nan_cases = [
            vec![
                contrib("a", f64::NAN, 1.0, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", f64::INFINITY, 1.0, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", 100.0, f64::NAN, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", 100.0, 1.0, f64::NEG_INFINITY),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
        ];
        for case in nan_cases {
            assert!(
                matches!(
                    allocate_rewards(300.0, &case),
                    Err(IncentivesError::InvalidContribution { .. })
                ),
                "contribuição com NaN/Inf deve ser rejeitada"
            );
        }
    }

    #[test]
    fn single_node_monopoly_returns_concentration_error() {
        let contributions = vec![contrib("solo", 500.0, 1.0, 1.0)];
        let res = allocate_rewards(100.0, &contributions);
        assert!(matches!(
            res,
            Err(IncentivesError::ConcentrationExceeded { hhi, max })
                if (hhi - 1.0).abs() < 1e-9 && (max - MAX_CONCENTRATION).abs() < 1e-12
        ));
    }

    #[test]
    fn sanction_zero_reward_and_ejection_exclude_node_from_pool() {
        let contributions = vec![
            contrib("a", 100.0, 1.0, 1.0),
            contrib("b", 100.0, 1.0, 1.0),
            contrib("c", 100.0, 1.0, 1.0),
            contrib("z", 500.0, 1.0, 1.0),
            contrib("e", 500.0, 1.0, 1.0),
        ];
        let mut sanctions = BTreeMap::new();
        sanctions.insert("z".into(), Sanction::ZeroReward);
        sanctions.insert("e".into(), Sanction::Ejection);

        let alloc = allocate_rewards_with_sanctions(300.0, &contributions, &sanctions).unwrap();
        assert!((alloc.per_node["a"] - 100.0).abs() < 1e-9);
        assert!((alloc.per_node["b"] - 100.0).abs() < 1e-9);
        assert!((alloc.per_node["c"] - 100.0).abs() < 1e-9);
        assert_eq!(alloc.per_node["z"], 0.0);
        assert!(!alloc.per_node.contains_key("e"));

        let sum: f64 = alloc.per_node.values().sum();
        assert!((sum - 300.0).abs() < 1e-9);
        assert!(alloc.is_concentration_safe());
    }

    #[test]
    fn concentration_boundary_at_max_is_barred() {
        // Dois nós idênticos produzem HHI = 0.5² + 0.5² = 0.5 >= MAX_CONCENTRATION.
        let contributions = vec![contrib("a", 100.0, 1.0, 1.0), contrib("b", 100.0, 1.0, 1.0)];
        let res = allocate_rewards(200.0, &contributions);
        assert!(matches!(
            res,
            Err(IncentivesError::ConcentrationExceeded { hhi, max })
                if (hhi - 0.5).abs() < 1e-12 && (max - MAX_CONCENTRATION).abs() < 1e-12
        ));

        let boundary = IncentiveAllocation {
            reward_pool: 200.0,
            per_node: BTreeMap::new(),
            concentration: MAX_CONCENTRATION,
        };
        assert!(!boundary.is_concentration_safe());

        let nan_alloc = IncentiveAllocation {
            reward_pool: 200.0,
            per_node: BTreeMap::new(),
            concentration: f64::NAN,
        };
        assert!(!nan_alloc.is_concentration_safe());
    }

    #[test]
    fn reputation_penalty_reduces_weight_and_rejects_invalid_points() {
        let contributions = vec![
            contrib("a", 100.0, 1.0, 1.0),
            contrib("b", 100.0, 1.0, 1.0),
            contrib("c", 100.0, 1.0, 1.0),
        ];
        let mut sanctions = BTreeMap::new();
        sanctions.insert("c".into(), Sanction::ReputationPenalty { points: 0.5 });

        let alloc = allocate_rewards_with_sanctions(250.0, &contributions, &sanctions).unwrap();
        assert!((alloc.per_node["a"] - 100.0).abs() < 1e-9);
        assert!((alloc.per_node["b"] - 100.0).abs() < 1e-9);
        assert!((alloc.per_node["c"] - 50.0).abs() < 1e-9);
        let sum: f64 = alloc.per_node.values().sum();
        assert!((sum - 250.0).abs() < 1e-9);

        for bad_points in [-0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut bad_sanctions = BTreeMap::new();
            bad_sanctions.insert(
                "c".into(),
                Sanction::ReputationPenalty { points: bad_points },
            );
            assert!(
                matches!(
                    allocate_rewards_with_sanctions(250.0, &contributions, &bad_sanctions),
                    Err(IncentivesError::InvalidSanction { .. })
                ),
                "points={bad_points:?} deve ser rejeitado"
            );
        }
    }

    #[test]
    fn invalid_contribution_fields_rejected_fail_closed() {
        let bad_cases = [
            vec![
                contrib("", 100.0, 1.0, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("   ", 100.0, 1.0, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", -1.0, 1.0, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", 100.0, -0.01, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", 100.0, 1.01, 1.0),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
            vec![
                contrib("a", 100.0, 1.0, -0.5),
                contrib("b", 100.0, 1.0, 1.0),
                contrib("c", 100.0, 1.0, 1.0),
            ],
        ];
        for case in bad_cases {
            assert!(matches!(
                allocate_rewards(300.0, &case),
                Err(IncentivesError::InvalidContribution { .. })
            ));
        }
    }
}
