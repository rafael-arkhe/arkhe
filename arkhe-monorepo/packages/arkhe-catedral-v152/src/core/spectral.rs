//! Estrutura Espectral da Coerência — Invariantes I157–I160.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Erros de validação de domínio fail-closed para os invariantes v152.
#[derive(Debug, Clone, PartialEq)]
pub enum CatedralV152Error {
    /// O espectro contém valor não-finito (`NaN`, `+inf` ou `-inf`).
    NonFiniteSpectrumValue { index: usize, value: f64 },
    /// O espectro contém valor estritamente negativo.
    NegativeSpectrumValue { index: usize, value: f64 },
    /// A soma acumulada do espectro extrapolou para valor não-finito.
    NonFiniteTotal,
    /// O expoente `alpha` é não-finito ou não satisfaz `alpha > 1.0`.
    InvalidAlpha { alpha: f64 },
}

impl fmt::Display for CatedralV152Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFiniteSpectrumValue { index, value } => write!(
                f,
                "espectro inválido no índice {index}: valor não-finito ({value})"
            ),
            Self::NegativeSpectrumValue { index, value } => write!(
                f,
                "espectro inválido no índice {index}: valor negativo ({value})"
            ),
            Self::NonFiniteTotal => write!(
                f,
                "espectro inválido: soma total não-finita (overflow numérico)"
            ),
            Self::InvalidAlpha { alpha } => write!(
                f,
                "parâmetro alpha inválido ({alpha}): deve ser finito e estritamente maior que 1.0"
            ),
        }
    }
}

impl std::error::Error for CatedralV152Error {}

/// Valida todos os elementos do espectro (finitos e não-negativos) e retorna a soma total.
pub(crate) fn validate_spectrum(spectrum: &[f64]) -> Result<f64, CatedralV152Error> {
    let mut total = 0.0_f64;
    for (index, &value) in spectrum.iter().enumerate() {
        if !value.is_finite() {
            return Err(CatedralV152Error::NonFiniteSpectrumValue { index, value });
        }
        if value < 0.0 {
            return Err(CatedralV152Error::NegativeSpectrumValue { index, value });
        }
        total += value;
    }
    if !total.is_finite() {
        return Err(CatedralV152Error::NonFiniteTotal);
    }
    Ok(total)
}

/// Valida o expoente `alpha` (finito e estritamente maior que 1.0).
pub(crate) fn validate_alpha(alpha: f64) -> Result<(), CatedralV152Error> {
    if !alpha.is_finite() || alpha <= 1.0 {
        return Err(CatedralV152Error::InvalidAlpha { alpha });
    }
    Ok(())
}

/// Φ_irr = (3/2) log₂ ln N, saturando em 1.0  (I157).
#[must_use]
pub fn irreducible_coherence(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    let n_f64 = n as f64;
    (1.5 * (n_f64.ln()).log2()).clamp(0.0, 1.0)
}

/// Limiar de Gödel normalizado: Φ_crit = 1/log₂ N  (I158).
#[must_use]
pub fn godel_threshold(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    let n_f64 = n as f64;
    (1.0 / n_f64.log2()).min(1.0)
}

/// I157: entropia de Rényi-2 do espectro normalizado limitada por `irreducible_coherence(n)`
/// com validação de domínio fail-closed.
pub fn try_compute_phi_irr(spectrum: &[f64]) -> Result<f64, CatedralV152Error> {
    let total = validate_spectrum(spectrum)?;
    let n = spectrum.len();
    if n <= 2 || total <= 0.0 {
        return Ok(0.0);
    }
    let sum_sq: f64 = spectrum
        .iter()
        .map(|&x| {
            let p = x / total;
            p * p
        })
        .sum();
    if sum_sq <= 0.0 {
        return Ok(0.0);
    }
    let renyi_2 = (-sum_sq.log2()).max(0.0);
    Ok(renyi_2.min(irreducible_coherence(n)))
}

/// I158: verifica se o espectro cruzou o limiar de Gödel com validação fail-closed.
pub fn try_is_godel_threshold_reached(spectrum: &[f64]) -> Result<bool, CatedralV152Error> {
    let phi_irr = try_compute_phi_irr(spectrum)?;
    let n = spectrum.len();
    if n <= 2 {
        return Ok(false);
    }
    Ok(phi_irr >= godel_threshold(n))
}

/// Verifica se o espectro já cruzou o limiar de Gödel  (I158).
pub fn is_godel_threshold_reached(spectrum: &[f64]) -> bool {
    try_is_godel_threshold_reached(spectrum).unwrap_or(false)
}

/// I159: anti-flatness `𝒜_α` exata em O(n) sobre o espectro completo normalizado
/// com validação de domínio fail-closed.
///
/// Usa a identidade algébrica exata (para `Σ p_i = 1` e `q_i = p_i^(α - 1)`):
///
/// ```text
/// Σ_{i < j} p_i p_j (q_i - q_j)² = Σ_i p_i (q_i - μ_q)²,
///   onde μ_q = Σ_i p_i q_i
/// ```
///
/// A forma centrada em `μ_q` é O(n) em tempo, O(1) em memória auxiliar e
/// numericamente não-negativa sem cancelamento catastrófico em espectros planos.
pub fn try_compute_anti_flatness(spectrum: &[f64], alpha: f64) -> Result<f64, CatedralV152Error> {
    validate_alpha(alpha)?;
    let total = validate_spectrum(spectrum)?;
    if spectrum.len() < 2 || total <= 0.0 {
        return Ok(0.0);
    }
    let exponent = alpha - 1.0;

    // Passagem 1: média ponderada mu_q = sum_i p_i * q_i = sum_i p_i^alpha.
    let mut mu_q = 0.0_f64;
    for &x in spectrum {
        if x > 0.0 {
            let p = x / total;
            mu_q += p * p.powf(exponent);
        }
    }

    // Passagem 2: variância ponderada exata A_alpha = sum_i p_i * (q_i - mu_q)^2.
    let mut acc = 0.0_f64;
    for &x in spectrum {
        if x > 0.0 {
            let p = x / total;
            let diff = p.powf(exponent) - mu_q;
            acc += p * diff * diff;
        }
    }

    Ok(acc.max(0.0))
}

/// Anti‑flatness 𝒜_α exata do espectro em O(n) (I159).
///
/// Rejeita espectros com valores `NaN`, infinitos ou negativos (ou `alpha`
/// inválido) retornando `0.0` (fail-closed).
/// O parâmetro `_max_samples` é mantido apenas como legado por compatibilidade
/// de assinatura e não trunca o espectro.
pub fn compute_anti_flatness(phi: &[f64], alpha: f64, _max_samples: usize) -> f64 {
    try_compute_anti_flatness(phi, alpha).unwrap_or(0.0)
}

/// I160: distribui o espectro validado em cascas diádicas por nível `⌊log₂ i⌋`.
pub fn try_organize_in_shells(
    spectrum: &[f64],
) -> Result<BTreeMap<usize, Vec<f64>>, CatedralV152Error> {
    validate_spectrum(spectrum)?;
    Ok(organize_in_shells(spectrum))
}

/// Organiza o espectro em cascas diádicas: níveis ⌊log₂ i⌋  (I160).
pub fn organize_in_shells(spectrum: &[f64]) -> BTreeMap<usize, Vec<f64>> {
    let mut shells: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for (idx, &val) in spectrum.iter().enumerate() {
        shells.entry(handover_level(idx + 1)).or_default().push(val);
    }
    shells
}

/// Nível de casca diádica do i‑ésimo handover (1‑based) por aritmética exata de bits (I160).
#[must_use]
pub fn handover_level(idx: usize) -> usize {
    if idx == 0 {
        return 0;
    }
    (usize::BITS - 1 - idx.leading_zeros()) as usize
}

/// Casca diádica j: { i | 2^j ≤ i < 2^(j+1) }  (I160).
pub fn diadic_shell(j: usize, max: usize) -> Vec<usize> {
    let lo = 1usize << j;
    let hi = 1usize << (j + 1);
    (lo..hi.min(max + 1)).collect()
}

/// Um handover espectral pronto para ser encadeado.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpectralHandover {
    /// Φ_irr — coerência irreduzível (I157).
    pub phi_irr: f64,
    /// Φ_crit — limiar de Gödel (I158).
    pub phi_crit: f64,
    /// Anti‑flatness (I159).
    pub anti_flatness: f64,
    /// Distribuição por cascas diádicas (I160).
    pub shells: BTreeMap<usize, Vec<f64>>,
    /// Source label (ex.: "TCameraS3").
    pub source: String,
}

/// Extrai um handover espectral completo a partir de um espectro validado (I157–I160).
pub fn try_extract_spectral_handover(
    spectrum: &[f64],
    source: impl Into<String>,
) -> Result<SpectralHandover, CatedralV152Error> {
    Ok(SpectralHandover {
        phi_irr: try_compute_phi_irr(spectrum)?,
        phi_crit: godel_threshold(spectrum.len()),
        anti_flatness: try_compute_anti_flatness(spectrum, 1.5)?,
        shells: try_organize_in_shells(spectrum)?,
        source: source.into(),
    })
}

/// Extrai um handover espectral completo a partir de um espectro (I157–I160).
pub fn extract_spectral_handover(spectrum: &[f64], source: impl Into<String>) -> SpectralHandover {
    SpectralHandover {
        phi_irr: compute_phi_irr(spectrum),
        phi_crit: godel_threshold(spectrum.len()),
        anti_flatness: compute_anti_flatness(spectrum, 1.5, 100),
        shells: organize_in_shells(spectrum),
        source: source.into(),
    }
}

/// Rényi-2 do espectro normalizado, limitado por Φ_irr universal (I157).
///
/// Rejeita espectros com valores `NaN`, infinitos ou negativos retornando `0.0`
/// (fail-closed), garantindo retorno finito em `[0.0, 1.0]`.
fn compute_phi_irr(spectrum: &[f64]) -> f64 {
    try_compute_phi_irr(spectrum).unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_irreducible_scaling() {
        // N=10 satura em 1.0 (1.5·log₂(ln10) ≈ 1.81).
        assert_eq!(irreducible_coherence(10), 1.0);
        assert_eq!(irreducible_coherence(2), 0.0);
        assert!(irreducible_coherence(1_000_000) <= 1.0);
        // N=4: 1.5·log₂(ln4) ≈ 0.707 — não satura.
        let expected = 1.5 * (4.0f64.ln()).log2();
        assert!((irreducible_coherence(4) - expected).abs() < 1e-12);
    }

    #[test]
    fn test_godel_threshold() {
        let crit = godel_threshold(100);
        assert!((crit - 1.0 / (100.0f64.log2())).abs() < 1e-12);
        assert_eq!(godel_threshold(1), 0.0);
    }

    #[test]
    fn test_godel_threshold_reached() {
        let spectrum = vec![0.9, 0.9, 0.9, 0.9];
        assert!(is_godel_threshold_reached(&spectrum));
    }

    #[test]
    fn test_diadic_shells() {
        let spec = vec![0.1, 0.2, 0.3, 0.4];
        let shells = organize_in_shells(&spec);
        assert!(shells.contains_key(&0));
        assert!(shells.contains_key(&1));
        assert_eq!(handover_level(1), 0);
        assert_eq!(handover_level(2), 1);
        assert_eq!(handover_level(4), 2);
    }

    #[test]
    fn test_anti_flatness_nonneg() {
        let spec = vec![0.1, 0.2, 0.3, 0.4];
        assert!(compute_anti_flatness(&spec, 1.5, 100) >= 0.0);
    }

    #[test]
    fn test_extract_spectral_handover() {
        let spec = vec![0.2, 0.3, 0.5];
        let h = extract_spectral_handover(&spec, "TCameraS3");
        assert_eq!(h.source, "TCameraS3");
        assert!(h.phi_irr > 0.0);
        assert!(h.phi_crit > 0.0);
        assert!(!h.shells.is_empty());
    }

    #[test]
    fn test_anti_flatness_exact_on_500() {
        let mut spec = vec![1.0; 500];
        spec[105] = 100.0;
        let alpha = 1.5;

        // Referência exata par-a-par O(n^2) sem truncamento.
        let sum: f64 = spec.iter().sum();
        let p: Vec<f64> = spec.iter().map(|&x| x / sum).collect();
        let q: Vec<f64> = p
            .iter()
            .map(|&pi| {
                if pi > 1e-12 {
                    pi.powf(alpha - 1.0)
                } else {
                    0.0
                }
            })
            .collect();
        let mut expected = 0.0;
        for i in 0..p.len() {
            for j in (i + 1)..p.len() {
                let d = q[i] - q[j];
                expected += p[i] * p[j] * d * d;
            }
        }

        let got = compute_anti_flatness(&spec, alpha, 100);
        assert!(
            got > 0.0,
            "pico no índice 105 não pode ser truncado por max_samples=100"
        );
        assert!(
            (got - expected).abs() < 1e-12,
            "divergência numérica: got={got}, expected={expected}"
        );
        // max_samples é legado e não altera o resultado.
        assert!((compute_anti_flatness(&spec, alpha, 1) - expected).abs() < 1e-12);

        // Validação fail-closed para negativos, NaN e Inf.
        assert_eq!(compute_anti_flatness(&[1.0, 1.0, -1.5], alpha, 100), 0.0);
        assert_eq!(
            compute_anti_flatness(&[1.0, f64::NAN, 1.0], alpha, 100),
            0.0
        );
        assert_eq!(
            compute_anti_flatness(&[1.0, f64::INFINITY, 1.0], alpha, 100),
            0.0
        );
        assert_eq!(compute_anti_flatness(&[0.2, 0.8], f64::NAN, 100), 0.0);
        assert_eq!(compute_phi_irr(&[1.0, 1.0, -1.5]), 0.0);
        assert_eq!(compute_phi_irr(&[1.0, f64::NAN, 1.0]), 0.0);
        assert_eq!(compute_phi_irr(&[1.0, f64::INFINITY, 1.0]), 0.0);
    }

    #[test]
    fn test_try_anti_flatness_exact_o_n_matches_quadratic_and_flat_is_zero() {
        fn reference_quadratic(spectrum: &[f64], alpha: f64) -> f64 {
            let total: f64 = spectrum.iter().sum();
            let p: Vec<f64> = spectrum.iter().map(|&x| x / total).collect();
            let q: Vec<f64> = p
                .iter()
                .map(|&pi| if pi > 0.0 { pi.powf(alpha - 1.0) } else { 0.0 })
                .collect();
            let mut acc = 0.0;
            for i in 0..p.len() {
                for j in (i + 1)..p.len() {
                    let d = q[i] - q[j];
                    acc += p[i] * p[j] * d * d;
                }
            }
            acc
        }

        let small = vec![0.1, 0.2, 0.3, 0.4, 0.0];
        let large: Vec<f64> = (0..256)
            .map(|i| {
                if i < 100 {
                    1.0 / (i as f64 + 1.0)
                } else {
                    10.0 / (i as f64 - 98.0)
                }
            })
            .collect();

        for &alpha in &[1.25, 1.5, 2.0, 3.0] {
            let got_small = try_compute_anti_flatness(&small, alpha).unwrap();
            let ref_small = reference_quadratic(&small, alpha);
            assert!(
                (got_small - ref_small).abs() < 1e-12,
                "alpha={alpha}: got={got_small}, ref={ref_small}"
            );

            let got_large = try_compute_anti_flatness(&large, alpha).unwrap();
            let ref_large = reference_quadratic(&large, alpha);
            assert!(
                (got_large - ref_large).abs() < 1e-12,
                "alpha={alpha}: got={got_large}, ref={ref_large}"
            );
        }

        assert!(try_compute_anti_flatness(&[0.25; 4], 1.5).unwrap().abs() < 1e-15);
        assert!(
            try_compute_anti_flatness(&[0.5, 0.5, 0.0, 0.0], 1.5)
                .unwrap()
                .abs()
                < 1e-15
        );
    }

    #[test]
    fn test_try_spectral_domain_validation_fail_closed() {
        assert_eq!(
            try_compute_anti_flatness(&[-0.1, 0.5, 0.6], 1.5),
            Err(CatedralV152Error::NegativeSpectrumValue {
                index: 0,
                value: -0.1,
            })
        );
        assert!(matches!(
            try_compute_anti_flatness(&[0.5, f64::NAN], 1.5),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert!(matches!(
            try_compute_anti_flatness(&[0.5, f64::INFINITY], 1.5),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert_eq!(
            try_compute_anti_flatness(&[1e308, 1e308], 1.5),
            Err(CatedralV152Error::NonFiniteTotal)
        );
        for &bad_alpha in &[1.0, 0.5, 0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(matches!(
                try_compute_anti_flatness(&[0.2, 0.8], bad_alpha),
                Err(CatedralV152Error::InvalidAlpha { .. })
            ));
        }

        assert!(matches!(
            try_compute_phi_irr(&[-0.1, 0.5, 0.6]),
            Err(CatedralV152Error::NegativeSpectrumValue { index: 0, .. })
        ));
        assert!(matches!(
            try_is_godel_threshold_reached(&[0.5, f64::NAN, 0.5]),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert!(matches!(
            try_organize_in_shells(&[0.5, f64::NEG_INFINITY]),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));

        let h = try_extract_spectral_handover(&[0.4, 0.4, 0.2], "TCameraS3").unwrap();
        assert_eq!(h.source, "TCameraS3");
        assert!(h.phi_irr > 0.0 && h.phi_crit > 0.0);
        assert_eq!(h.shells.len(), 2);

        assert_eq!(handover_level(0), 0);
        assert_eq!(handover_level(1), 0);
        assert_eq!(handover_level(2), 1);
        assert_eq!(handover_level(3), 1);
        assert_eq!(handover_level(4), 2);
        assert_eq!(handover_level(8), 3);
    }
}
