//! Estrutura Espectral da Coerência — Invariantes I157–I160.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Φ_irr = (3/2) log₂ ln N, saturando em 1.0  (I157).
pub fn irreducible_coherence(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    let n_f64 = n as f64;
    (1.5 * (n_f64.ln()).log2()).min(1.0)
}

/// Limiar de Gödel normalizado: Φ_crit = 1/log₂ N  (I158).
pub fn godel_threshold(n: usize) -> f64 {
    if n <= 2 {
        return 0.0;
    }
    let n_f64 = n as f64;
    (1.0 / n_f64.log2()).min(1.0)
}

/// Verifica se o espectro já cruzou o limiar de Gödel  (I158).
pub fn is_godel_threshold_reached(spectrum: &[f64]) -> bool {
    let n = spectrum.len();
    if n <= 2 {
        return false;
    }
    compute_phi_irr(spectrum) >= godel_threshold(n)
}

/// Valida se todos os elementos do espectro são finitos e não-negativos.
pub(crate) fn is_valid_spectrum(spectrum: &[f64]) -> bool {
    spectrum.iter().all(|&x| x.is_finite() && x >= 0.0)
}

/// Anti‑flatness 𝒜_α exata do espectro em O(n) (I159).
///
/// Usa a identidade algébrica exata sobre o espectro normalizado (`Σ p_i = 1`):
/// `𝒜_α = Σ_{i<j} p_i p_j (q_i - q_j)² = (Σ p_i q_i²) - (Σ p_i q_i)²`,
/// onde `q_i = p_i^(α - 1)` se `p_i > 1e-12`, senão `0.0`.
///
/// Rejeita espectros com valores `NaN`, infinitos ou negativos (ou `alpha`
/// não-finito) retornando `0.0` (fail-closed).
/// O parâmetro `_max_samples` é mantido apenas como legado por compatibilidade
/// de assinatura e não trunca o espectro.
pub fn compute_anti_flatness(phi: &[f64], alpha: f64, _max_samples: usize) -> f64 {
    if !alpha.is_finite() || !is_valid_spectrum(phi) {
        return 0.0;
    }
    if phi.len() < 2 {
        return 0.0;
    }

    let sum: f64 = phi.iter().sum();
    if !sum.is_finite() || sum <= 0.0 {
        return 0.0;
    }

    let exp = alpha - 1.0;
    let mut s1 = 0.0;
    let mut s2 = 0.0;
    for &x in phi {
        let pi = x / sum;
        let p_pow_i = if pi > 1e-12 { pi.powf(exp) } else { 0.0 };
        s1 += pi * p_pow_i * p_pow_i;
        s2 += pi * p_pow_i;
    }

    let val = s1 - s2 * s2;
    if val.is_finite() {
        val.max(0.0)
    } else {
        0.0
    }
}

/// Organiza o espectro em cascas diádicas: níveis ⌊log₂ i⌋  (I160).
pub fn organize_in_shells(spectrum: &[f64]) -> BTreeMap<usize, Vec<f64>> {
    let mut shells: BTreeMap<usize, Vec<f64>> = BTreeMap::new();
    for (idx, &val) in spectrum.iter().enumerate() {
        shells.entry(handover_level(idx + 1)).or_default().push(val);
    }
    shells
}

/// Nível de casca diádica do i‑ésimo handover (1‑based)  (I160).
pub fn handover_level(idx: usize) -> usize {
    if idx == 0 {
        0
    } else {
        (idx as f64).log2().floor() as usize
    }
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
    if !is_valid_spectrum(spectrum) {
        return 0.0;
    }
    let n = spectrum.len();
    if n <= 2 {
        return 0.0;
    }
    let sum: f64 = spectrum.iter().sum();
    if !sum.is_finite() || sum <= 0.0 {
        return 0.0;
    }
    // Normaliza antes de computar a Rényi-2.
    let p: Vec<f64> = spectrum.iter().map(|&x| x / sum).collect();
    let sum_sq: f64 = p.iter().map(|&x| x * x).sum();
    let renyi_2 = (-sum_sq.log2()).max(0.0);
    renyi_2.min(irreducible_coherence(n))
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
}
