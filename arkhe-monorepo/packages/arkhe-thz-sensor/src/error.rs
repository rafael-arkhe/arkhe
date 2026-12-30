//! Errors of the THz sensor domain.

use crate::spectrum::EpistemicOrigin;

/// Errors raised by the THz sensor model and its engine integration.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum ThzSensorError {
    /// A frequency outside the valid simulation band was requested.
    #[error("frequency {0} THz is outside the valid 0.5–12.0 THz band")]
    FrequencyOutOfRange(f64),
    /// The substrate dimension of the `RecurrencyEngine` differs from the
    /// sensor feature dimension.
    #[error("engine substrate dimension {engine} != sensor feature dimension {sensor}")]
    DimensionMismatch {
        /// Dimension of the engine's `PerceptionLoop`.
        engine: usize,
        /// Sensor feature dimension ([`crate::FEATURE_DIM`]).
        sensor: usize,
    },
    /// A non-experimental (analytical surrogate or simulation) measurement was
    /// rejected from authority-eligible promotion (fail-closed).
    #[error("non-experimental THz measurement rejected for authority promotion")]
    NonExperimentalAuthorityRejected,
    /// Violação de passividade eletromagnética (`|S11|² + |S21|² > 1` ou `|r_xx|² + |r_xy|² > 1`).
    #[error(
        "FAIL_CLOSED: violação de passividade em {freq_thz:.4} THz (potência normalizada {total_power:.6} > 1.0)"
    )]
    PassivityViolation {
        /// Frequência da amostra que violou passividade (THz).
        freq_thz: f64,
        /// Soma de potência normalizada observada.
        total_power: f64,
    },
    /// Rejeição fail-closed de promoção de origem não verificada para autoridade operacional.
    #[error(
        "FAIL_CLOSED: origem epistêmica {origin:?} não é elegível para autoridade operacional"
    )]
    AuthorityPromotionRejected {
        /// Origem epistêmica rejeitada.
        origin: EpistemicOrigin,
    },
    /// Envelope espectral vazio (sem pontos de frequência).
    #[error("FAIL_CLOSED: espectro de parâmetros S vazio")]
    EmptySpectrum,
    /// Valor não finito (`NaN` ou `±inf`) encontrado em ponto de parâmetros S.
    #[error("FAIL_CLOSED: valor não finito no campo '{field}' em {freq_thz} THz")]
    NonFiniteValue {
        /// Frequência associada ao ponto inválido (THz).
        freq_thz: f64,
        /// Nome do campo inválido.
        field: &'static str,
    },
    /// Linha inválida ao ingerir tabela CST/FEM ou VNA/THz-TDS.
    #[error("FAIL_CLOSED: linha {line} inválida na tabela de parâmetros S: {detail}")]
    InvalidTableRow {
        /// Número da linha (1-indexado).
        line: usize,
        /// Descrição objetiva do erro de formato.
        detail: String,
    },
}

/// Canonical alias for [`ThzSensorError`].
pub type ThzError = ThzSensorError;
