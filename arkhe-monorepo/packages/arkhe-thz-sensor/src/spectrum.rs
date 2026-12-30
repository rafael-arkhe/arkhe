//! Absorption spectrum and epistemic provenance of the dual-band sensor.

/// Epistemic origin of a THz spectrum or measurement.
///
/// Mechanically separates analytical surrogates and full-wave simulations from
/// physical experimental observations (VNA or THz-TDS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EpistemicOrigin {
    /// Closed-form analytical surrogate (e.g., Lorentzian+Drude model).
    AnalyticalSurrogate,
    /// Numerical full-wave electromagnetic simulation (e.g., CST / FDTD / FEM).
    FullWaveSimulation,
    /// Physical vector network analyzer (VNA) measurement.
    ExperimentalVna,
    /// Physical terahertz time-domain spectroscopy (THz-TDS) measurement.
    ExperimentalThzTds,
}

impl EpistemicOrigin {
    /// Returns `true` only for physical experimental measurements (VNA or THz-TDS).
    pub const fn is_experimental(self) -> bool {
        matches!(self, Self::ExperimentalVna | Self::ExperimentalThzTds)
    }

    /// Stable machine-readable tag identifying this origin in downstream pipelines.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::AnalyticalSurrogate => "analytical_surrogate",
            Self::FullWaveSimulation => "full_wave_simulation",
            Self::ExperimentalVna => "experimental_vna",
            Self::ExperimentalThzTds => "experimental_thz_tds",
        }
    }
}

/// Mandatory epistemic provenance envelope attached to every spectrum and measurement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EpistemicEnvelope {
    /// Epistemic origin of the spectral data.
    pub origin: EpistemicOrigin,
    /// Whether this record is eligible for authority-bearing decisions.
    ///
    /// Non-experimental origins are never authority-eligible.
    pub authority_eligible: bool,
    /// Identifier of the analytical solver, simulator, or physical instrument.
    pub solver_or_instrument: String,
}

impl EpistemicEnvelope {
    /// Envelope for an analytical surrogate output (`authority_eligible = false`).
    pub fn analytical_surrogate(solver: impl Into<String>) -> Self {
        Self {
            origin: EpistemicOrigin::AnalyticalSurrogate,
            authority_eligible: false,
            solver_or_instrument: solver.into(),
        }
    }

    /// Envelope for a full-wave simulation output (`authority_eligible = false`).
    pub fn full_wave_simulation(solver: impl Into<String>) -> Self {
        Self {
            origin: EpistemicOrigin::FullWaveSimulation,
            authority_eligible: false,
            solver_or_instrument: solver.into(),
        }
    }

    /// Envelope for a physical VNA measurement (`authority_eligible = true`).
    pub fn experimental_vna(instrument: impl Into<String>) -> Self {
        Self {
            origin: EpistemicOrigin::ExperimentalVna,
            authority_eligible: true,
            solver_or_instrument: instrument.into(),
        }
    }

    /// Envelope for a physical THz-TDS measurement (`authority_eligible = true`).
    pub fn experimental_thz_tds(instrument: impl Into<String>) -> Self {
        Self {
            origin: EpistemicOrigin::ExperimentalThzTds,
            authority_eligible: true,
            solver_or_instrument: instrument.into(),
        }
    }

    /// Fail-closed check: true only when origin is experimental, explicitly
    /// marked authority-eligible, and tied to a non-empty instrument identifier.
    pub fn is_authority_eligible(&self) -> bool {
        self.origin.is_experimental()
            && self.authority_eligible
            && !self.solver_or_instrument.trim().is_empty()
    }
}

/// Absorption spectrum tagged with mandatory epistemic provenance.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AbsorptionSpectrum {
    /// Sampled frequencies (THz).
    pub frequencies: Vec<f64>,
    /// Absorptivity at each sample, `[0, 1]`.
    pub absorption: Vec<f64>,
    /// Interpolated peak of band 1.
    pub peak1_freq: f64,
    /// Interpolated peak absorption of band 1.
    pub peak1_abs: f64,
    /// Interpolated peak of band 2.
    pub peak2_freq: f64,
    /// Interpolated peak absorption of band 2.
    pub peak2_abs: f64,
    /// Epistemic provenance of this spectrum.
    pub provenance: EpistemicEnvelope,
}

impl AbsorptionSpectrum {
    /// Peak-frequency shift of the given band relative to `other`, in GHz.
    ///
    /// `band` is 1-indexed: `1` → band 1, `2` → band 2.
    pub fn peak_shift(&self, other: &Self, band: usize) -> f64 {
        let (a, b) = match band {
            1 => (self.peak1_freq, other.peak1_freq),
            2 => (self.peak2_freq, other.peak2_freq),
            _ => return 0.0,
        };
        (b - a) * 1000.0
    }

    /// Sensitivity of the given band, `GHz / ΔRI`.
    ///
    /// `delta_ri` is the refractive-index step between the two spectra.
    pub fn sensitivity(&self, other: &Self, delta_ri: f64, band: usize) -> f64 {
        let shift = self.peak_shift(other, band);
        if delta_ri.abs() < 1e-9 {
            0.0
        } else {
            shift / delta_ri
        }
    }
}

/// Locate a peak inside `[lo, hi]` and refine it with a three-point parabola.
///
/// The sweep is uniform with step `h`, so the classic vertex formula for an
/// equally spaced abscissa is used, giving sub-resolution peak locations.
pub(crate) fn find_peak(freqs: &[f64], abs: &[f64], lo: f64, hi: f64, h: f64) -> (f64, f64) {
    let mut best_i = 0usize;
    let mut best = f64::NEG_INFINITY;
    for (i, f) in freqs.iter().enumerate() {
        if *f >= lo && *f <= hi && abs[i] > best {
            best = abs[i];
            best_i = i;
        }
    }
    if best_i == 0 || best_i + 1 >= abs.len() {
        return (freqs[best_i], abs[best_i]);
    }
    let (y0, y1, y2) = (abs[best_i - 1], abs[best_i], abs[best_i + 1]);
    let denom = y0 - 2.0 * y1 + y2;
    if denom.abs() < 1e-12 {
        return (freqs[best_i], y1);
    }
    let x1 = freqs[best_i];
    let x_peak = x1 + h * (y0 - y2) / (2.0 * denom);
    let y_peak = y1 - (y0 - y2).powi(2) / (8.0 * denom);
    (x_peak, y_peak.clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parabola_refines_a_lorentzian_peak() {
        // Synthetic Lorentzian centred at 9.0199 THz, Q = 51.9.
        let h = 0.005;
        let f0 = 9.0199;
        let q = 51.9;
        let lorentz = |f: f64| 0.9988 / (1.0 + 4.0 * q * q * ((f - f0) / f0).powi(2));
        let freqs: Vec<f64> = (0..2000).map(|i| 1.0 + i as f64 * h).collect();
        let abs: Vec<f64> = freqs.iter().map(|f| lorentz(*f)).collect();
        let (f, a) = find_peak(&freqs, &abs, 8.0, 10.0, h);
        assert!((f - f0).abs() < 1e-3, "peak at {f}, expected ~{f0}");
        assert!((a - 0.9988).abs() < 1e-3, "peak abs {a}");
    }

    #[test]
    fn peak_shift_is_in_ghz() {
        let mut a = AbsorptionSpectrum {
            frequencies: vec![0.0],
            absorption: vec![0.0],
            peak1_freq: 2.9215,
            peak1_abs: 0.9982,
            peak2_freq: 9.0199,
            peak2_abs: 0.9988,
            provenance: EpistemicEnvelope::analytical_surrogate("unit-test"),
        };
        let mut b = a.clone();
        b.peak2_freq = 9.0599;
        assert!((a.peak_shift(&b, 2) - 40.0).abs() < 1e-9);
        a.peak1_freq = 2.9215;
        b.peak1_freq = 2.9215;
        assert_eq!(a.peak_shift(&b, 1), 0.0);
    }
}
