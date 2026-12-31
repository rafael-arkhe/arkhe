//! Envelope espectral de parâmetros S, métricas de polarização (PCR) e proveniência epistêmica.

use crate::error::ThzSensorError;

/// Tolerância numérica para verificação de passividade (`|S11|² + |S21|² <= 1 + ε`).
pub const PASSIVITY_TOLERANCE: f64 = 1e-9;

/// Limiar padrão de alta conversão de polarização (`PCR >= 0.90`) para cálculo de largura de banda.
pub const HIGH_PCR_THRESHOLD: f64 = 0.90;

/// Proveniência epistêmica dos dados espectrais THz.
///
/// Separa mecanicamente substitutos analíticos e simulações full-wave
/// (`authority_eligible = false`, fail-closed) de medições físicas experimentais
/// em bancada ([`EpistemicOrigin::HardwareMeasurement`],
/// [`EpistemicOrigin::ExperimentalVna`] e [`EpistemicOrigin::ExperimentalThzTds`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum EpistemicOrigin {
    /// Substituto analítico determinístico (Lorentziana + Drude).
    AnalyticalSurrogate,
    /// Tabela de simulação eletromagnética full-wave (CST / FDTD / FEM).
    FullWaveSimulation,
    /// Medição física em bancada (VNA / THz-TDS).
    HardwareMeasurement,
    /// Medição física em analisador de rede vetorial (VNA).
    ExperimentalVna,
    /// Medição física por espectroscopia no domínio do tempo em terahertz (THz-TDS).
    ExperimentalThzTds,
}

/// Mandatory epistemic provenance envelope attached to every spectrum and measurement.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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

    /// Envelope for a physical hardware measurement (`authority_eligible = true`).
    pub fn hardware_measurement(instrument: impl Into<String>) -> Self {
        Self {
            origin: EpistemicOrigin::HardwareMeasurement,
            authority_eligible: true,
            solver_or_instrument: instrument.into(),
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

    /// Build an envelope from an [`EpistemicOrigin`] with fail-closed authority eligibility.
    pub fn for_origin(origin: EpistemicOrigin, solver_or_instrument: impl Into<String>) -> Self {
        Self {
            origin,
            authority_eligible: origin.is_authority_eligible(),
            solver_or_instrument: solver_or_instrument.into(),
        }
    }

    /// Fail-closed check: true only when origin is experimental, explicitly
    /// marked authority-eligible, and tied to a non-empty instrument identifier.
    pub fn is_authority_eligible(&self) -> bool {
        self.origin.is_experimental()
            && self.authority_eligible
            && !self.solver_or_instrument.trim().is_empty()
    }

    /// Valida consistência fail-closed entre os campos espelhados (`origin`, `authority_eligible`)
    /// e o envelope de proveniência canônico (`self`), exigindo concordância estrita e
    /// identificador de instrumento/solver não vazio.
    pub fn validate_consistency(
        &self,
        origin: EpistemicOrigin,
        authority_eligible: bool,
    ) -> Result<(), ThzSensorError> {
        if self.origin != origin || self.authority_eligible != authority_eligible {
            return Err(ThzSensorError::AuthorityPromotionRejected {
                origin: origin.combine(self.origin),
            });
        }
        if !self.origin.is_experimental() && self.authority_eligible {
            return Err(ThzSensorError::AuthorityPromotionRejected {
                origin: self.origin,
            });
        }
        if self.solver_or_instrument.trim().is_empty() {
            return Err(ThzSensorError::AuthorityPromotionRejected {
                origin: self.origin,
            });
        }
        Ok(())
    }

    /// Trava epistêmica fail-closed: exige consistência estrita com `(origin, authority_eligible)`
    /// e elegibilidade experimental completa (`is_authority_eligible()`).
    pub fn require_operational_authority(
        &self,
        origin: EpistemicOrigin,
        authority_eligible: bool,
    ) -> Result<(), ThzSensorError> {
        self.validate_consistency(origin, authority_eligible)?;
        if !self.is_authority_eligible() {
            return Err(ThzSensorError::AuthorityPromotionRejected {
                origin: self.origin,
            });
        }
        Ok(())
    }
}

/// Amplitude complexa (`re + j·im`) para parâmetros de espalhamento S e coeficientes de reflexão.
#[derive(Debug, Clone, Copy, PartialEq, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComplexAmp {
    /// Parte real da amplitude complexa.
    pub re: f64,
    /// Parte imaginária da amplitude complexa.
    pub im: f64,
}

/// Ponto espectral com parâmetros de espalhamento (`S11`, `S21`) e reflexão polarizada (`r_xx`, `r_xy`).
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct AbsorptionSpectrum {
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
    /// Envelope único de proveniência epistêmica deste espectro.
    pub provenance: EpistemicEnvelope,
}

impl EpistemicOrigin {
    /// Returns `true` only for physical experimental measurements (hardware, VNA, or THz-TDS).
    pub const fn is_experimental(self) -> bool {
        matches!(
            self,
            Self::HardwareMeasurement | Self::ExperimentalVna | Self::ExperimentalThzTds
        )
    }

    /// Stable machine-readable tag identifying this origin in downstream pipelines.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::AnalyticalSurrogate => "analytical_surrogate",
            Self::FullWaveSimulation => "full_wave_simulation",
            Self::HardwareMeasurement => "hardware_measurement",
            Self::ExperimentalVna => "experimental_vna",
            Self::ExperimentalThzTds => "experimental_thz_tds",
        }
    }

    /// Retorna `true` somente para medições físicas de hardware (VNA / THz-TDS).
    ///
    /// Substitutos analíticos (`AnalyticalSurrogate`) e simulações full-wave
    /// (`FullWaveSimulation`) nunca são elegíveis para autoridade operacional (fail-closed).
    pub const fn is_authority_eligible(self) -> bool {
        self.is_experimental()
    }

    /// Combina duas origens epistêmicas de forma fail-closed (prevalece a menor confiança).
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::AnalyticalSurrogate, _) | (_, Self::AnalyticalSurrogate) => {
                Self::AnalyticalSurrogate
            }
            (Self::FullWaveSimulation, _) | (_, Self::FullWaveSimulation) => {
                Self::FullWaveSimulation
            }
            (Self::ExperimentalVna, Self::ExperimentalVna) => Self::ExperimentalVna,
            (Self::ExperimentalThzTds, Self::ExperimentalThzTds) => Self::ExperimentalThzTds,
            _ => Self::HardwareMeasurement,
        }
    }
}

impl ComplexAmp {
    /// Cria uma amplitude complexa `re + j·im`.
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    /// Amplitude complexa nula (`0 + j·0`).
    pub const fn zero() -> Self {
        Self { re: 0.0, im: 0.0 }
    }

    /// Amplitude real positiva a partir de uma magnitude escalar (fase zero).
    pub const fn from_magnitude(magnitude: f64) -> Self {
        Self {
            re: magnitude,
            im: 0.0,
        }
    }

    /// Módulo ao quadrado `|z|² = re² + im²`.
    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }

    /// Módulo `|z| = sqrt(re² + im²)`.
    pub fn abs(self) -> f64 {
        self.norm_sq().sqrt()
    }

    /// Verifica se ambas as componentes são finitas.
    pub fn is_finite(self) -> bool {
        self.re.is_finite() && self.im.is_finite()
    }
}

impl SParameterPoint {
    /// Constrói um ponto de parâmetros S sem conversão cross-polarizada (`r_xx = s11`, `r_xy = 0`).
    pub const fn new(freq_thz: f64, s11: ComplexAmp, s21: ComplexAmp) -> Self {
        Self {
            freq_thz,
            s11,
            s21,
            r_xx: s11,
            r_xy: ComplexAmp::zero(),
        }
    }

    /// Constrói um ponto completo com parâmetros S e coeficientes de reflexão co-/cross-polarizados.
    pub const fn with_polarization(
        freq_thz: f64,
        s11: ComplexAmp,
        s21: ComplexAmp,
        r_xx: ComplexAmp,
        r_xy: ComplexAmp,
    ) -> Self {
        Self {
            freq_thz,
            s11,
            s21,
            r_xx,
            r_xy,
        }
    }

    /// Refletância `R(ω) = |S11|²`.
    pub fn reflectance(&self) -> f64 {
        self.s11.norm_sq()
    }

    /// Transmitância `T(ω) = |S21|²`.
    pub fn transmittance(&self) -> f64 {
        self.s21.norm_sq()
    }

    /// Potência espalhada total `|S11|² + |S21|²`.
    pub fn total_sparam_power(&self) -> f64 {
        self.reflectance() + self.transmittance()
    }

    /// Potência refletida polarizada total `|r_xx|² + |r_xy|²`.
    pub fn total_pol_reflection_power(&self) -> f64 {
        self.r_xx.norm_sq() + self.r_xy.norm_sq()
    }

    /// Valida finitude e passividade (`|S11|² + |S21|² <= 1` e `|r_xx|² + |r_xy|² <= 1`) em modo fail-closed.
    pub fn validate_passivity(&self) -> Result<(), ThzSensorError> {
        if !self.freq_thz.is_finite() {
            return Err(ThzSensorError::NonFiniteValue {
                freq_thz: self.freq_thz,
                field: "freq_thz",
            });
        }
        if !self.s11.is_finite() {
            return Err(ThzSensorError::NonFiniteValue {
                freq_thz: self.freq_thz,
                field: "s11",
            });
        }
        if !self.s21.is_finite() {
            return Err(ThzSensorError::NonFiniteValue {
                freq_thz: self.freq_thz,
                field: "s21",
            });
        }
        if !self.r_xx.is_finite() {
            return Err(ThzSensorError::NonFiniteValue {
                freq_thz: self.freq_thz,
                field: "r_xx",
            });
        }
        if !self.r_xy.is_finite() {
            return Err(ThzSensorError::NonFiniteValue {
                freq_thz: self.freq_thz,
                field: "r_xy",
            });
        }

        let sparam_power = self.total_sparam_power();
        if sparam_power > 1.0 + PASSIVITY_TOLERANCE {
            return Err(ThzSensorError::PassivityViolation {
                freq_thz: self.freq_thz,
                total_power: sparam_power,
            });
        }

        let pol_power = self.total_pol_reflection_power();
        if pol_power > 1.0 + PASSIVITY_TOLERANCE {
            return Err(ThzSensorError::PassivityViolation {
                freq_thz: self.freq_thz,
                total_power: pol_power,
            });
        }
        Ok(())
    }

    /// Calcula a absorção determinística `A(ω) = 1 - |S11|² - |S21|²` após verificar passividade.
    pub fn absorption(&self) -> Result<f64, ThzSensorError> {
        self.validate_passivity()?;
        Ok((1.0 - self.total_sparam_power()).clamp(0.0, 1.0))
    }

    /// Calcula a razão de conversão de polarização `PCR(ω) = |r_xy|² / (|r_xx|² + |r_xy|²)` após verificar passividade.
    pub fn pcr(&self) -> Result<f64, ThzSensorError> {
        self.validate_passivity()?;
        let denom = self.total_pol_reflection_power();
        if denom <= f64::EPSILON {
            Ok(0.0)
        } else {
            Ok((self.r_xy.norm_sq() / denom).clamp(0.0, 1.0))
        }
    }
}

impl AbsorptionSpectrum {
    /// Constrói um [`AbsorptionSpectrum`] determinístico a partir de pontos de parâmetros S.
    ///
    /// Valida passividade (`|S11|² + |S21|² <= 1` e `|r_xx|² + |r_xy|² <= 1`) em todos os pontos,
    /// calcula `A(ω)` e `PCR(ω)` e marca `authority_eligible = origin.is_authority_eligible()`.
    pub fn from_sparameters(
        origin: EpistemicOrigin,
        points: Vec<SParameterPoint>,
    ) -> Result<Self, ThzSensorError> {
        if points.is_empty() {
            return Err(ThzSensorError::EmptySpectrum);
        }

        let mut frequencies = Vec::with_capacity(points.len());
        let mut absorption = Vec::with_capacity(points.len());
        let mut pcr = Vec::with_capacity(points.len());

        let mut peak_pcr = -1.0_f64;
        let mut peak_pcr_freq = points[0].freq_thz;

        for pt in &points {
            let abs_val = pt.absorption()?;
            let pcr_val = pt.pcr()?;
            frequencies.push(pt.freq_thz);
            absorption.push(abs_val);
            pcr.push(pcr_val);
            if pcr_val > peak_pcr {
                peak_pcr = pcr_val;
                peak_pcr_freq = pt.freq_thz;
            }
        }

        let mut high_pcr_bandwidth_thz = 0.0;
        for window in frequencies.windows(2).zip(pcr.windows(2)) {
            let (f_pair, p_pair) = window;
            let df = (f_pair[1] - f_pair[0]).abs();
            if p_pair[0] >= HIGH_PCR_THRESHOLD && p_pair[1] >= HIGH_PCR_THRESHOLD {
                high_pcr_bandwidth_thz += df;
            }
        }

        let step = if frequencies.len() >= 2 {
            (frequencies[1] - frequencies[0]).abs()
        } else {
            0.0
        };
        let (peak1_freq, peak1_abs) = find_peak(&frequencies, &absorption, 2.0, 4.0, step);
        let (peak2_freq, peak2_abs) = find_peak(&frequencies, &absorption, 8.0, 10.0, step);

        let default_source = match origin {
            EpistemicOrigin::AnalyticalSurrogate => "arkhe-thz-sensor::analytical-surrogate",
            EpistemicOrigin::FullWaveSimulation => "arkhe-thz-sensor::full-wave-sparam-table",
            EpistemicOrigin::HardwareMeasurement => "arkhe-thz-sensor::hardware-vna-thz-tds",
            EpistemicOrigin::ExperimentalVna => "arkhe-thz-sensor::experimental-vna",
            EpistemicOrigin::ExperimentalThzTds => "arkhe-thz-sensor::experimental-thz-tds",
        };
        let provenance = EpistemicEnvelope::for_origin(origin, default_source);

        Ok(Self {
            s_parameters: points,
            polarization: PolarizationMetrics {
                pcr,
                peak_pcr_freq,
                peak_pcr: peak_pcr.max(0.0),
                high_pcr_bandwidth_thz,
            },
            frequencies,
            absorption,
            peak1_freq,
            peak1_abs,
            peak2_freq,
            peak2_abs,
            provenance,
        })
    }

    /// Ingere uma tabela textual (CSV ou delimitada por espaços) de simulação CST/FEM ou medição VNA/THz-TDS.
    ///
    /// Linhas vazias e comentários iniciados com `#` são ignorados. Cada linha de dados deve conter:
    /// - 5 colunas: `freq_thz, s11_re, s11_im, s21_re, s21_im` (assume `r_xx = s11`, `r_xy = 0`), ou
    /// - 9 colunas: `freq_thz, s11_re, s11_im, s21_re, s21_im, rxx_re, rxx_im, rxy_re, rxy_im`.
    pub fn from_sparam_table(origin: EpistemicOrigin, table: &str) -> Result<Self, ThzSensorError> {
        let mut points = Vec::new();
        for (idx, raw_line) in table.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = trimmed
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .filter(|tok| !tok.is_empty())
                .collect();

            let parse_col = |pos: usize, name: &str| -> Result<f64, ThzSensorError> {
                cols[pos]
                    .parse::<f64>()
                    .map_err(|_| ThzSensorError::InvalidTableRow {
                        line: line_no,
                        detail: format!("coluna '{name}' inválida: '{}'", cols[pos]),
                    })
            };

            let point = match cols.len() {
                5 => SParameterPoint::new(
                    parse_col(0, "freq_thz")?,
                    ComplexAmp::new(parse_col(1, "s11_re")?, parse_col(2, "s11_im")?),
                    ComplexAmp::new(parse_col(3, "s21_re")?, parse_col(4, "s21_im")?),
                ),
                9 => SParameterPoint::with_polarization(
                    parse_col(0, "freq_thz")?,
                    ComplexAmp::new(parse_col(1, "s11_re")?, parse_col(2, "s11_im")?),
                    ComplexAmp::new(parse_col(3, "s21_re")?, parse_col(4, "s21_im")?),
                    ComplexAmp::new(parse_col(5, "rxx_re")?, parse_col(6, "rxx_im")?),
                    ComplexAmp::new(parse_col(7, "rxy_re")?, parse_col(8, "rxy_im")?),
                ),
                n => {
                    return Err(ThzSensorError::InvalidTableRow {
                        line: line_no,
                        detail: format!("esperadas 5 ou 9 colunas, encontradas {n}"),
                    });
                }
            };
            points.push(point);
        }
        Self::from_sparameters(origin, points)
    }

    /// Retorna a origem epistêmica registrada no envelope `provenance`.
    pub const fn origin(&self) -> EpistemicOrigin {
        self.provenance.origin
    }

    /// Retorna `true` somente quando o envelope `provenance` é elegível para
    /// autoridade operacional em modo fail-closed (origem experimental,
    /// `authority_eligible == true` e `solver_or_instrument` não vazio).
    pub fn is_authority_eligible(&self) -> bool {
        self.provenance.is_authority_eligible()
    }

    /// Trava epistêmica fail-closed: rejeita promoção de simulações, substitutos
    /// analíticos ou envelopes sem instrumento identificado para autoridade
    /// operacional, mesmo em caso de tentativa de adulteração da flag.
    pub fn require_operational_authority(&self) -> Result<(), ThzSensorError> {
        if !self.is_authority_eligible() {
            return Err(ThzSensorError::AuthorityPromotionRejected {
                origin: self.origin(),
            });
        }
        Ok(())
    }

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
    if freqs.is_empty() || abs.is_empty() {
        return (0.0, 0.0);
    }
    let mut best_i: Option<usize> = None;
    let mut best = f64::NEG_INFINITY;
    for (i, f) in freqs.iter().enumerate() {
        if *f >= lo && *f <= hi && abs[i] > best {
            best = abs[i];
            best_i = Some(i);
        }
    }
    let best_i = match best_i {
        Some(i) => i,
        None => {
            // Fallback para tabelas fora das bandas nominais do grafeno (ex.: PCM/AIST).
            let mut global_i = 0usize;
            let mut global_best = f64::NEG_INFINITY;
            for (i, &val) in abs.iter().enumerate() {
                if val > global_best {
                    global_best = val;
                    global_i = i;
                }
            }
            global_i
        }
    };
    if best_i == 0 || best_i + 1 >= abs.len() || h <= 0.0 {
        return (freqs[best_i], abs[best_i]);
    }
    let dl = (freqs[best_i] - freqs[best_i - 1]).abs();
    let dr = (freqs[best_i + 1] - freqs[best_i]).abs();
    if (dl - h).abs() > h * 0.01 || (dr - h).abs() > h * 0.01 {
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
            s_parameters: Vec::new(),
            polarization: PolarizationMetrics::default(),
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

    #[test]
    fn sparam_absorption_and_pcr_are_deterministic_and_passive() {
        // Metamaterial PCM (AIST) com forte conversão cross-polarizada.
        let pts = vec![
            SParameterPoint::with_polarization(
                1.0,
                ComplexAmp::new(0.2, 0.0),
                ComplexAmp::new(0.1, 0.0),
                ComplexAmp::new(0.1, 0.0),
                ComplexAmp::new(0.95, 0.0),
            ),
            SParameterPoint::with_polarization(
                1.5,
                ComplexAmp::new(0.0, 0.3),
                ComplexAmp::new(0.0, 0.4),
                ComplexAmp::new(0.05, 0.0),
                ComplexAmp::new(0.98, 0.0),
            ),
        ];
        let spec = AbsorptionSpectrum::from_sparameters(EpistemicOrigin::FullWaveSimulation, pts)
            .expect("espectro passivo deve ser aceito");

        assert_eq!(spec.origin(), EpistemicOrigin::FullWaveSimulation);
        assert!(!spec.is_authority_eligible());
        // A(1.0) = 1 - 0.04 - 0.01 = 0.95; A(1.5) = 1 - 0.09 - 0.16 = 0.75
        assert!((spec.absorption[0] - 0.95).abs() < 1e-12);
        assert!((spec.absorption[1] - 0.75).abs() < 1e-12);
        // PCR(1.0) = 0.95^2 / (0.1^2 + 0.95^2) = 0.9025 / 0.9125
        let expected_pcr0 = (0.95_f64 * 0.95) / (0.1 * 0.1 + 0.95 * 0.95);
        assert!((spec.polarization.pcr[0] - expected_pcr0).abs() < 1e-12);
        assert!(spec.polarization.peak_pcr > 0.99);
        assert!((spec.polarization.high_pcr_bandwidth_thz - 0.5).abs() < 1e-12);
    }

    #[test]
    fn sparam_rejects_passivity_violation() {
        let non_passive = vec![SParameterPoint::new(
            2.5,
            ComplexAmp::new(0.8, 0.0),
            ComplexAmp::new(0.7, 0.0),
        )];
        let err =
            AbsorptionSpectrum::from_sparameters(EpistemicOrigin::HardwareMeasurement, non_passive)
                .expect_err("potência |S11|²+|S21|² = 1.13 deve falhar fechado");
        assert!(matches!(err, ThzSensorError::PassivityViolation { .. }));
    }

    #[test]
    fn sparam_table_ingestion_parses_cst_and_vna_formats() {
        let table = "\
# freq_thz, s11_re, s11_im, s21_re, s21_im, rxx_re, rxx_im, rxy_re, rxy_im
1.2, 0.1, 0.0, 0.0, 0.0, 0.1, 0.0, 0.9, 0.0
1.4, 0.2, 0.0, 0.0, 0.0, 0.2, 0.0, 0.85, 0.0
";
        let spec =
            AbsorptionSpectrum::from_sparam_table(EpistemicOrigin::HardwareMeasurement, table)
                .expect("tabela VNA válida");
        assert!(spec.is_authority_eligible());
        assert!(spec.require_operational_authority().is_ok());
        assert_eq!(spec.s_parameters.len(), 2);
        assert!((spec.absorption[0] - 0.99).abs() < 1e-12);
    }
}
