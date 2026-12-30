//! Envelope espectral de parâmetros S, métricas de polarização (PCR) e proveniência epistêmica.

/// Proveniência epistêmica dos dados espectrais THz.
///
/// Apenas medições físicas de hardware ([`EpistemicOrigin::HardwareMeasurement`]) são
/// elegíveis para autoridade operacional. Substitutos analíticos e simulações full-wave
/// permanecem permanentemente marcados como `authority_eligible = false` (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EpistemicOrigin {
    /// Substituto analítico determinístico (Lorentziana + Drude).
    AnalyticalSurrogate,
    /// Tabela de simulação eletromagnética full-wave (CST / FEM).
    FullWaveSimulation,
    /// Medição física em bancada (VNA / THz-TDS).
    HardwareMeasurement,
}

/// Amplitude complexa (`re + j·im`) para parâmetros de espalhamento S e coeficientes de reflexão.
#[derive(Debug, Clone, Copy, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct ComplexAmp {
    /// Parte real da amplitude complexa.
    pub re: f64,
    /// Parte imaginária da amplitude complexa.
    pub im: f64,
}

/// Ponto espectral com parâmetros de espalhamento (`S11`, `S21`) e reflexão polarizada (`r_xx`, `r_xy`).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SParameterPoint {
    /// Frequência da amostra em THz.
    pub freq_thz: f64,
    /// Coeficiente de reflexão complexo `S11`.
    pub s11: ComplexAmp,
    /// Coeficiente de transmissão complexo `S21`.
    pub s21: ComplexAmp,
    /// Coeficiente de reflexão co-polarizado `r_xx`.
    pub r_xx: ComplexAmp,
    /// Coeficiente de reflexão cross-polarizado `r_xy`.
    pub r_xy: ComplexAmp,
}

/// Métricas de conversão de polarização (PCR) derivadas de `r_xx` e `r_xy`.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct PolarizationMetrics {
    /// Razão de conversão de polarização `PCR(ω) = |r_xy|² / (|r_xx|² + |r_xy|²)` em cada frequência, `[0, 1]`.
    pub pcr: Vec<f64>,
    /// Frequência (THz) correspondente ao pico de PCR.
    pub peak_pcr_freq: f64,
    /// Valor máximo de PCR no espectro, `[0, 1]`.
    pub peak_pcr: f64,
    /// Largura de banda acumulada (THz) com `PCR >= 0.90`.
    pub high_pcr_bandwidth_thz: f64,
}

/// Envelope espectral completo com parâmetros S, métricas PCR e proveniência epistêmica.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AbsorptionSpectrum {
    /// Proveniência epistêmica dos dados espectrais.
    pub origin: EpistemicOrigin,
    /// Elegibilidade para autoridade operacional (`false` para simulações e substitutos analíticos).
    pub authority_eligible: bool,
    /// Pontos de parâmetros S e coeficientes de reflexão co-/cross-polarizados.
    pub s_parameters: Vec<SParameterPoint>,
    /// Métricas de conversão de polarização (PCR).
    pub polarization: PolarizationMetrics,
    /// Frequências amostradas (THz).
    pub frequencies: Vec<f64>,
    /// Absortividade determinística `A(ω) = 1 - |S11|² - |S21|²` em cada amostra, `[0, 1]`.
    pub absorption: Vec<f64>,
    /// Pico interpolado da banda 1.
    pub peak1_freq: f64,
    /// Absorção de pico interpolada da banda 1.
    pub peak1_abs: f64,
    /// Pico interpolado da banda 2.
    pub peak2_freq: f64,
    /// Absorção de pico interpolada da banda 2.
    pub peak2_abs: f64,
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
            origin: EpistemicOrigin::AnalyticalSurrogate,
            authority_eligible: false,
            s_parameters: Vec::new(),
            polarization: PolarizationMetrics::default(),
            frequencies: vec![0.0],
            absorption: vec![0.0],
            peak1_freq: 2.9215,
            peak1_abs: 0.9982,
            peak2_freq: 9.0199,
            peak2_abs: 0.9988,
        };
        let mut b = a.clone();
        b.peak2_freq = 9.0599;
        assert!((a.peak_shift(&b, 2) - 40.0).abs() < 1e-9);
        a.peak1_freq = 2.9215;
        b.peak1_freq = 2.9215;
        assert_eq!(a.peak_shift(&b, 1), 0.0);
    }
}
