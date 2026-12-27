//! Entropia Construtiva — I167.
//!
//! Ṽ = S̃ + 𝒜 − Φ_crit − custo
//! onde S̃ = −Σ p_i log₂ p_i + log₂ N (entropia espectral), 𝒜 = anti‑flatness
//! (I159), Φ_crit = limiar de Gödel (I158).

use crate::core::spectral::{
    compute_anti_flatness, godel_threshold, try_compute_anti_flatness, validate_spectrum,
    CatedralV152Error,
};

/// I167: entropia construtiva `Ṽ = S̃ + 𝒜_α − Φ_crit − ⌈log₂ n_handovers⌉`
/// com validação de domínio fail-closed.
pub fn try_constructive_entropy(
    spectrum: &[f64],
    n_total: usize,
    n_handovers: usize,
    alpha: f64,
) -> Result<f64, CatedralV152Error> {
    let s_tilde = try_spectral_entropy(spectrum, n_total)?;
    let a = try_compute_anti_flatness(spectrum, alpha)?;
    let phi_crit = godel_threshold(n_total);
    let cost = log2_ceil(n_handovers) as f64;
    Ok(s_tilde + a - phi_crit - cost)
}

/// Entropia construtiva do espectro (I167).
pub fn constructive_entropy(
    spectrum: &[f64],
    n_total: usize,
    n_handovers: usize,
    alpha: f64,
) -> f64 {
    let s_tilde = spectral_entropy(spectrum, n_total);
    let a = compute_anti_flatness(spectrum, alpha, 100);
    let phi_crit = godel_threshold(n_total);
    let cost = log2_ceil(n_handovers) as f64;
    s_tilde + a - phi_crit - cost
}

/// I167 (componente espectral): `S̃ = −Σ p_i log₂ p_i + log₂ N`
/// com validação de domínio fail-closed.
pub fn try_spectral_entropy(spectrum: &[f64], n_total: usize) -> Result<f64, CatedralV152Error> {
    let total = validate_spectrum(spectrum)?;
    if total <= 0.0 {
        return Ok(0.0);
    }
    let shannon: f64 = spectrum
        .iter()
        .filter(|&&x| x > 0.0)
        .map(|&x| {
            let p = x / total;
            -p * p.log2()
        })
        .sum::<f64>()
        .max(0.0);
    let log_n = if n_total > 0 {
        (n_total as f64).log2()
    } else {
        0.0
    };
    Ok(shannon + log_n)
}

/// S̃ = −Σ p_i log₂ p_i + log₂ N (entropia espectral do espectro).
///
/// Rejeita espectros com valores `NaN`, infinitos ou negativos retornando `0.0`
/// (fail-closed), garantindo `H(P) >= 0.0` e finitude.
pub fn spectral_entropy(spectrum: &[f64], n_total: usize) -> f64 {
    try_spectral_entropy(spectrum, n_total).unwrap_or(0.0)
}

/// Teto inteiro exato de `log₂(n)` por aritmética de bits, com `n <= 1 → 0`.
#[must_use]
pub fn log2_ceil(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    (usize::BITS - (n - 1).leading_zeros()) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_entropy_shannon() {
        let e = spectral_entropy(&[0.5, 0.5], 4);
        assert!((e - (1.0 + 2.0)).abs() < 1e-9);
    }

    #[test]
    fn test_entropy_nonneg() {
        let spec = vec![0.25, 0.25, 0.25, 0.25];
        assert!(spectral_entropy(&spec, 16) >= 0.0);
    }

    #[test]
    fn test_constructive_entropy_finite() {
        let spec = vec![0.2, 0.3, 0.5];
        let e = constructive_entropy(&spec, 8, 12, 1.5);
        assert!(e.is_finite());
    }

    #[test]
    fn test_log2_ceil() {
        assert_eq!(log2_ceil(0), 0);
        assert_eq!(log2_ceil(1), 0);
        assert_eq!(log2_ceil(2), 1);
        assert_eq!(log2_ceil(3), 2);
        assert_eq!(log2_ceil(4), 2);
        assert_eq!(log2_ceil(5), 3);
        assert_eq!(log2_ceil(8), 3);
        assert_eq!(log2_ceil(9), 4);
    }

    #[test]
    fn test_spectral_entropy_rejects_negative_and_nonfinite() {
        let neg = spectral_entropy(&[1.0, 1.0, -1.5], 3);
        assert!(neg.is_finite() && neg >= 0.0);
        assert_eq!(neg, 0.0);
        assert_eq!(spectral_entropy(&[1.0, f64::NAN, 1.0], 3), 0.0);
        assert_eq!(spectral_entropy(&[1.0, f64::INFINITY, 1.0], 3), 0.0);
    }

    #[test]
    fn test_try_entropy_fail_closed_and_invariants() {
        let s = try_spectral_entropy(&[0.25, 0.25, 0.25, 0.25], 16).unwrap();
        assert!((s - 6.0).abs() < 1e-12);
        let c = try_constructive_entropy(&[0.3, 0.3, 0.4], 8, 4, 1.5).unwrap();
        assert!(c.is_finite() && c > 0.0);

        assert_eq!(
            try_spectral_entropy(&[-0.1, 0.5], 4),
            Err(CatedralV152Error::NegativeSpectrumValue {
                index: 0,
                value: -0.1,
            })
        );
        assert!(matches!(
            try_spectral_entropy(&[0.5, f64::NAN], 4),
            Err(CatedralV152Error::NonFiniteSpectrumValue { index: 1, .. })
        ));
        assert_eq!(
            try_spectral_entropy(&[1e308, 1e308], 4),
            Err(CatedralV152Error::NonFiniteTotal)
        );
        assert!(matches!(
            try_constructive_entropy(&[0.2, 0.8], 8, 4, 1.0),
            Err(CatedralV152Error::InvalidAlpha { .. })
        ));
    }
}
