//! Graphene metamaterial THz sensor — surrogate model of
//! *Amraoui et al.*, Materials Today Nano (2026),
//! DOI 10.1016/j.mtnano.2026.100911.
//!
//! The article reports a dual-band tunable absorber:
//!
//! | Parameter | Band 1 | Band 2 |
//! |-----------|--------|--------|
//! | Resonance | 2.9215 THz | 9.0199 THz |
//! | Q-factor  | 2.6 | 51.9 |
//! | Peak absorption | 0.9982 | 0.9988 |
//! | Sensitivity | — | 495 GHz/RIU (1 µm, RI 1.32–1.40) |
//!
//! Epistemic provenance is enforced by type: every [`AbsorptionSpectrum`] and
//! [`ThzMeasurement`] carries an [`EpistemicEnvelope`] distinguishing
//! [`EpistemicOrigin::AnalyticalSurrogate`] and
//! [`EpistemicOrigin::FullWaveSimulation`] outputs (`authority_eligible = false`)
//! from physical [`EpistemicOrigin::ExperimentalVna`] and
//! [`EpistemicOrigin::ExperimentalThzTds`] measurements. Attempting to promote
//! non-experimental outputs via
//! [`ThzMeasurement::require_experimental_for_authority`] fails closed with
//! [`ThzError::NonExperimentalAuthorityRejected`].
//!
//! Integration with [`arkhe_recurrency`] is explicit: a spectrum is reduced to
//! an 8-dimensional feature vector and fed through the real
//! [`arkhe_recurrency::RecurrencyEngine`], with its epistemic origin tagged on
//! the emitted [`arkhe_recurrency::RecurrencyTicket`]. The anomaly signal itself
//! lives in [`ThzMeasurement`].

pub mod analyte;
pub mod error;
pub mod geometry;
pub mod sensor;
pub mod spectrum;

pub use analyte::Analyte;
pub use error::{ThzError, ThzSensorError};
pub use geometry::UnitCellGeometry;
pub use sensor::{ThzDetectResult, ThzMeasurement, ThzMetamaterialSensor};
pub use spectrum::{
    AbsorptionSpectrum, ComplexAmp, EpistemicEnvelope, EpistemicOrigin, PolarizationMetrics,
    SParameterPoint,
};

/// Number of spectral features reduced from the measured spectrum. Must match
/// the `n` of the `PerceptionLoop` the sensor is driven through.
pub const FEATURE_DIM: usize = 8;
