// zeno_params.rs — Parâmetros canônicos do Efeito Zeno (gerado automaticamente)
// Fonte canônica: zeno_params.json
// Gerador: python3 tools/scripts/sync_zeno_params.py --generate
// NÃO EDITE MANUALMENTE — altere zeno_params.json e execute o gerador.

/// Limiar alvo de coerência φ⁻¹ (`ZENO_TARGET_RATIO`).
pub const ZENO_TARGET_RATIO: f64 = 0.618;

/// Margem de histerese do veto Zeno (`ZENO_TOLERANCE`).
pub const ZENO_TOLERANCE: f64 = 0.01;

/// Coerência Φ_C restaurada pelo MemHarness (`ZENO_RESTORE_PHI_C`).
pub const ZENO_RESTORE_PHI_C: f64 = 0.70;

/// Razão de coerência restaurada pelo MemHarness (`ZENO_RESTORE_RATIO`).
pub const ZENO_RESTORE_RATIO: f64 = 0.70;

/// Entropia restaurada pelo MemHarness (`ZENO_RESTORE_ENTROPY`).
pub const ZENO_RESTORE_ENTROPY: f64 = 0.30;

/// Limiar efetivo de disparo de veto (`ZENO_TARGET_RATIO - ZENO_TOLERANCE`).
pub const ZENO_VETO_THRESHOLD: f64 = ZENO_TARGET_RATIO - ZENO_TOLERANCE;
