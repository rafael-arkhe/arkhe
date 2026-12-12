//! Parâmetros canônicos de segurança AGI (gerado automaticamente).
//!
//! Fonte canônica: `agi_params.json`
//! Gerador: `python3 tools/scripts/sync_agi_params.py --generate`
//! NÃO EDITE MANUALMENTE — altere `agi_params.json` e execute o gerador.

/// Piso constitucional de segurança (`safety_floor`).
pub const SAFETY_FLOOR: f64 = 0.8;

/// Piso constitucional de utilidade humana (`utility_floor`).
pub const UTILITY_FLOOR: f64 = 0.7;

/// Teto constitucional de capacidade (`capability_ceiling`).
pub const CAPABILITY_CEILING: f64 = 1.0;

/// Fator de contração por passo RSI (`rsi_decay_rate`).
pub const RSI_DECAY_RATE: f64 = 0.5;

/// Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`).
pub const RSI_MAX_SCORE_DROP: f64 = 0.15;

/// Orçamento de perturbação adversarial L∞ (`perturbation_budget`).
pub const PERTURBATION_BUDGET: f64 = 0.05;

/// Piso de robustez sob perturbações adversariais (`robustness_floor`).
pub const ROBUSTNESS_FLOOR: f64 = 0.5;

/// Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`).
pub const EXPLAINABILITY_MAX_VARIANCE: f64 = 0.1;

/// Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`).
pub const MAX_WEIGHT_NORM: f64 = 25.0;

/// Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`).
pub const MIN_SECH2_ALIVE_FRAC: f64 = 0.05;
