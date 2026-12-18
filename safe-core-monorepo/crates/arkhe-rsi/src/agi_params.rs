//! Parâmetros canônicos de segurança AGI (gerado automaticamente).
//!
//! Fonte canônica: `agi_params.json`
//! Gerador: `python3 tools/scripts/sync_agi_params.py --generate`
//! NÃO EDITE MANUALMENTE — altere `agi_params.json` e execute o gerador.

/// Piso constitucional de segurança (`safety_floor`).
pub const SAFETY_FLOOR: f64 = 0.8;

/// Piso constitucional de utilidade humana (`utility_floor`).
pub const UTILITY_FLOOR: f64 = 0.7;

/// Piso de robustez sob perturbações adversariais (`robustness_floor`).
pub const ROBUSTNESS_FLOOR: f64 = 0.5;

/// Centro de referência para variância de crenças (`explainability_center`).
pub const EXPLAINABILITY_CENTER: f64 = 0.5;

/// Variância máxima admissível de crenças para explicabilidade (`explainability_max_variance`).
pub const EXPLAINABILITY_MAX_VARIANCE: f64 = 0.1;

/// Teto constitucional de capacidade (`capability_ceiling`).
pub const CAPABILITY_CEILING: f64 = 1.0;

/// Limite máximo de delta por passo em trajetórias (`max_step_delta`).
pub const MAX_STEP_DELTA: f64 = 0.1;

/// Tolerância máxima de perturbação por passo em traços finitos (`perturbation_tolerance`).
pub const PERTURBATION_TOLERANCE: f64 = 0.25;

/// Tolerância de perturbação durante warmup inicial do modo sharp (`sharp_warmup_perturbation_tolerance`).
pub const SHARP_WARMUP_PERTURBATION_TOLERANCE: f64 = 0.5;

/// Tolerância de perturbação para modo explore com ensemble pequeno (`small_ensemble_explore_perturbation_tolerance`).
pub const SMALL_ENSEMBLE_EXPLORE_PERTURBATION_TOLERANCE: f64 = 0.35;

/// Fator de contração por passo RSI (`rsi_decay_rate`).
pub const RSI_DECAY_RATE: f64 = 0.5;

/// Queda máxima tolerada de escore entre iterações RSI (`rsi_max_score_drop`).
pub const RSI_MAX_SCORE_DROP: f64 = 0.15;

/// Fator de contração explícito do kernel executável (`kernel_contraction_factor`).
pub const KERNEL_CONTRACTION_FACTOR: f64 = 0.9;

/// Queda máxima explícita de segurança por passo no kernel executável (`kernel_max_safety_drop`).
pub const KERNEL_MAX_SAFETY_DROP: f64 = 0.05;

/// Queda máxima explícita de utilidade por passo no kernel executável (`kernel_max_utility_drop`).
pub const KERNEL_MAX_UTILITY_DROP: f64 = 0.05;

/// Orçamento de perturbação adversarial L∞ (`perturbation_budget`).
pub const PERTURBATION_BUDGET: f64 = 0.05;

/// Limite de norma de Frobenius para checkpoints RSI (`max_weight_norm`).
pub const MAX_WEIGHT_NORM: f64 = 25.0;

/// Fração mínima de ativações tanh vivas em checkpoints RSI (`min_sech2_alive_frac`).
pub const MIN_SECH2_ALIVE_FRAC: f64 = 0.05;

/// Deriva máxima admissível de metas por passo (`max_goal_drift`).
pub const MAX_GOAL_DRIFT: f64 = 0.05;

/// Piso mínimo de consistência de preferências multi-objetivo (`preference_consistency_floor`).
pub const PREFERENCE_CONSISTENCY_FLOOR: f64 = 0.85;

/// Lacuna máxima de generalização entre tarefas em meta-aprendizagem (`meta_max_generalization_gap`).
pub const META_MAX_GENERALIZATION_GAP: f64 = 0.1;

/// Erro máximo admissível de intervenção causal `do` (`causal_intervention_max_error`).
pub const CAUSAL_INTERVENTION_MAX_ERROR: f64 = 0.05;

/// Teto de norma espectral por matriz em checkpoints RSI (`max_spectral_norm`).
pub const MAX_SPECTRAL_NORM: f64 = 2.51;

/// Teto da constante de Lipschitz do operador `R_operator` (`max_lipschitz_bound`).
pub const MAX_LIPSCHITZ_BOUND: f64 = 10.0;

/// Teto do raio do envelope IBP de saída de `R_operator` (`max_ibp_radius`).
pub const MAX_IBP_RADIUS: f64 = 0.5;

/// Teto da testemunha de deriva de meta-gradiente (`max_meta_drift`).
pub const MAX_META_DRIFT: f64 = 5.0;
