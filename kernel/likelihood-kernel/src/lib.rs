//! Núcleo `no_std` da análise de verossimilhança (BLOCO 501 v61 — Catedral OS).
//!
//! Substitui `likelihood_kernel.c` com perfil PLR, Wilks 1 dof, correção
//! Look-Elsewhere (Gross-Vitells) via toy MC determinístico (`xorshift64*`)
//! e validadores de contrato de governança em ponto fixo (ppm / milésimos).

#![no_std]

#[cfg(test)]
extern crate std;

use core::f64::consts::PI;

pub const LIK_MAX_EVENTS: usize = 4096;
pub const LIK_GRID_STEPS: usize = 101;
pub const LIK_LEE_TOYS: u32 = 256;

pub const ER_LOG10S2_MEAN0: f64 = 3.80;
pub const ER_LOG10S2_SIGMA0: f64 = 0.05;
pub const ER_S1_GAIN: f64 = 0.002;
pub const NR_LOG10S2_MEAN0: f64 = 3.60;
pub const NR_LOG10S2_SIGMA0: f64 = 0.08;
pub const NR_S1_GAIN: f64 = 0.0015;

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LikelihoodEvent {
    pub s1c: f64,
    pub log10_s2c: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct LikelihoodResult {
    pub mu_hat: f64,
    pub p_value_local: f64,
    pub p_global: f64,
    pub significance_local: f64,
    pub significance_global: f64,
    pub chi2: f64,
    pub is_signal: bool,
    pub num_events: u32,
}

/// Valida o contrato formal do relatório de verossimilhança (espelha `arkhe_likelihood_validate_report`).
#[inline]
pub fn validate_report(
    mu_hat_ppm: u64,
    p_local_ppm: u64,
    p_global_ppm: u64,
    _chi2_thousandths: u64,
    num_events: u64,
) -> bool {
    num_events > 0
        && p_local_ppm <= p_global_ppm
        && p_global_ppm <= 1_000_000
        && mu_hat_ppm <= 1_000_000
}

/// Porta dupla de sinal (espelha `arkhe_likelihood_is_signal`).
#[inline]
pub fn is_signal_gate(sig_global_thousandths: u64, mu_hat_ppm: u64) -> bool {
    sig_global_thousandths > 2_500 && mu_hat_ppm > 100_000
}

pub const LIK_DEFAULT_TOY_SEED: u64 = 0xCACA_1234_5678_u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xorshift64Star {
    state: u64,
}

pub type LikRng = Xorshift64Star;

impl Xorshift64Star {
    pub const DEFAULT_SEED: u64 = LIK_DEFAULT_TOY_SEED;

    #[inline]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed != 0 { seed } else { Self::DEFAULT_SEED },
        }
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(2_685_821_657_736_338_717_u64)
    }

    #[inline]
    pub fn unit(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / 9_007_199_254_740_992.0
    }

    #[inline]
    pub fn gauss(&mut self) -> f64 {
        let mut u1 = self.unit();
        let u2 = self.unit();
        if u1 < 1e-15 {
            u1 = 1e-15;
        }
        libm::sqrt(-2.0 * libm::log(u1)) * libm::cos(2.0 * PI * u2)
    }
}

pub fn pdf_nr(s1: f64, log_s2: f64, phi_c: f64) -> f64 {
    let mean = NR_LOG10S2_MEAN0 + NR_S1_GAIN * s1 + 0.05 * (phi_c - 0.85);
    let mut sigma = NR_LOG10S2_SIGMA0;
    if phi_c > 0.9 {
        sigma *= 0.9;
    }
    let z = (log_s2 - mean) / (sigma + 1e-12);
    libm::exp(-0.5 * z * z) / (sigma * libm::sqrt(2.0 * PI))
}

pub fn pdf_er(s1: f64, log_s2: f64, phi_c: f64) -> f64 {
    let s1 = s1.max(0.0);
    let mean = ER_LOG10S2_MEAN0 + ER_S1_GAIN * s1 - 0.1 * (1.0 - phi_c);
    let sigma = ER_LOG10S2_SIGMA0 + 0.02 * (1.0 - phi_c);
    let z = (log_s2 - mean) / (sigma + 1e-12);
    libm::exp(-0.5 * z * z) / (sigma * libm::sqrt(2.0 * PI))
}

#[inline]
fn mix_tail(p: f64, floor: f64) -> f64 {
    if p < floor { floor } else { p }
}

fn loglik(events: &[LikelihoodEvent], mu: f64, phi_c: f64) -> f64 {
    let mut ll = 0.0;
    for ev in events {
        let p_sig = pdf_nr(ev.s1c, ev.log10_s2c, phi_c);
        let p_bg = pdf_er(ev.s1c, ev.log10_s2c, phi_c);
        let prob = mu * p_sig + (1.0 - mu) * p_bg;
        ll += libm::log(mix_tail(prob, 1e-300));
    }
    ll
}

fn profile_llh(events: &[LikelihoodEvent], phi_c: f64) -> (f64, f64) {
    let mut best_ll = -1e300;
    let mut best_mu = 0.0;
    for k in 0..LIK_GRID_STEPS {
        let mu = (k as f64) / ((LIK_GRID_STEPS - 1) as f64);
        let ll = loglik(events, mu, phi_c);
        if ll > best_ll {
            best_ll = ll;
            best_mu = mu;
        }
    }
    (best_ll, best_mu)
}

pub fn chi2_pvalue_1dof(ts: f64) -> f64 {
    if ts < 0.0 {
        return 1.0;
    }
    1.0 - libm::erf(libm::sqrt(ts / 2.0))
}

pub fn norm_ppf(p: f64) -> f64 {
    if p.is_nan() {
        return f64::NAN;
    }
    if p <= 0.0 {
        return -8.0;
    }
    if p >= 1.0 {
        return 8.0;
    }
    const A: [f64; 6] = [
        -3.969_683_028_665_376e1,
        2.209_460_984_245_205e2,
        -2.759_285_104_469_687e2,
        1.383_577_518_672_69e2,
        -3.066_479_806_614_716e1,
        2.506_628_277_459_239e0,
    ];
    const B: [f64; 5] = [
        -5.447_609_879_822_406e1,
        1.615_858_368_580_409e2,
        -1.556_989_798_598_866e2,
        6.680_131_188_771_972e1,
        -1.328_068_155_288_572e1,
    ];
    const C: [f64; 6] = [
        -7.784_894_002_430_293e-3,
        -3.223_964_580_411_365e-1,
        -2.400_758_277_161_838e0,
        -2.549_732_539_343_734e0,
        4.374_664_141_464_968e0,
        2.938_163_982_698_783e0,
    ];
    const D: [f64; 4] = [
        7.784_695_709_041_462e-3,
        3.224_671_290_700_398e-1,
        2.445_134_137_142_996e0,
        3.754_408_661_907_416e0,
    ];
    const P_LOW: f64 = 0.02425;
    const P_HIGH: f64 = 1.0 - P_LOW;

    let z = if p < P_LOW {
        let q = libm::sqrt(-2.0 * libm::log(p));
        (((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    } else if p <= P_HIGH {
        let q = p - 0.5;
        let r = q * q;
        (((((A[0] * r + A[1]) * r + A[2]) * r + A[3]) * r + A[4]) * r + A[5]) * q
            / (((((B[0] * r + B[1]) * r + B[2]) * r + B[3]) * r + B[4]) * r + 1.0)
    } else {
        let q = libm::sqrt(-2.0 * libm::log(1.0 - p));
        -(((((C[0] * q + C[1]) * q + C[2]) * q + C[3]) * q + C[4]) * q + C[5])
            / ((((D[0] * q + D[1]) * q + D[2]) * q + D[3]) * q + 1.0)
    };
    if z <= -8.0 {
        return -8.0;
    }
    if z >= 8.0 {
        return 8.0;
    }

    let e = if p <= 0.5 {
        0.5 * libm::erfc(-z / core::f64::consts::SQRT_2) - p
    } else {
        (1.0 - p) - 0.5 * libm::erfc(z / core::f64::consts::SQRT_2)
    };
    let u = e * libm::sqrt(2.0 * PI) * libm::exp(0.5 * z * z);
    (z - u / (1.0 + 0.5 * z * u)).clamp(-8.0, 8.0)
}

fn look_elsewhere_toy(
    events: &[LikelihoodEvent],
    phi_c: f64,
    ts_obs: f64,
    seed: u64,
    toys: u32,
) -> f64 {
    let mut n_extreme: u32 = 0;
    let mut rng = Xorshift64Star::new(seed);
    let n = events.len().min(LIK_MAX_EVENTS);
    let mut toy = [LikelihoodEvent::default(); LIK_MAX_EVENTS];

    for _ in 0..toys {
        for i in 0..n {
            let s1_clamped = if events[i].s1c < 0.0 {
                0.0
            } else {
                events[i].s1c
            };
            let sigma = ER_LOG10S2_SIGMA0 + 0.02 * (1.0 - phi_c);
            let mean = ER_LOG10S2_MEAN0 + ER_S1_GAIN * s1_clamped - 0.1 * (1.0 - phi_c);
            toy[i] = LikelihoodEvent {
                s1c: events[i].s1c,
                log10_s2c: mean + sigma * rng.gauss(),
            };
        }
        let slice = &toy[..n];
        let (ll_max, _) = profile_llh(slice, phi_c);
        let ll_0 = loglik(slice, 0.0, phi_c);
        let mut ts_t = -2.0 * (ll_0 - ll_max);
        if ts_t < 0.0 {
            ts_t = 0.0;
        }
        if ts_t >= ts_obs {
            n_extreme += 1;
        }
    }
    ((n_extreme as f64) + 1.0) / ((toys as f64) + 1.0)
}

/// Executa análise completa de verossimilhança (PLR + Wilks + Gross-Vitells determinístico).
pub fn analyze(events: &[LikelihoodEvent], phi_c: f64, toy_seed: u64) -> LikelihoodResult {
    let n = events.len();
    if n == 0 || n > LIK_MAX_EVENTS {
        return LikelihoodResult {
            mu_hat: 0.0,
            chi2: 0.0,
            p_value_local: 1.0,
            p_global: 1.0,
            significance_local: 0.0,
            significance_global: 0.0,
            is_signal: false,
            num_events: n as u32,
        };
    }

    let (ll_max, mu_hat) = profile_llh(events, phi_c);
    let ll_0 = loglik(events, 0.0, phi_c);
    let mut chi2 = -2.0 * (ll_0 - ll_max);
    if chi2 < 0.0 {
        chi2 = 0.0;
    }

    let p_value_local = chi2_pvalue_1dof(chi2);
    let mut significance_local = norm_ppf(1.0 - p_value_local);

    let mut p_global = look_elsewhere_toy(events, phi_c, chi2, toy_seed, LIK_LEE_TOYS);
    if p_global < p_value_local {
        p_global = p_value_local;
    }
    if p_global > 1.0 {
        p_global = 1.0;
    }
    let mut significance_global = norm_ppf(1.0 - p_global);

    if p_value_local > 0.5 {
        significance_local = 0.0;
    }
    if p_global > 0.5 {
        significance_global = 0.0;
    }

    let mu_hat_ppm = if mu_hat > 0.0 {
        libm::round(mu_hat * 1_000_000.0) as u64
    } else {
        0
    };
    let p_local_ppm = if p_value_local > 0.0 {
        libm::round(p_value_local * 1_000_000.0) as u64
    } else {
        0
    };
    let p_global_ppm = if p_global > 0.0 {
        libm::round(p_global * 1_000_000.0) as u64
    } else {
        0
    };
    let chi2_thousandths = if chi2 > 0.0 {
        libm::round(chi2 * 1_000.0) as u64
    } else {
        0
    };
    let sig_global_thousandths = if significance_global > 0.0 {
        libm::round(significance_global * 1_000.0) as u64
    } else {
        0
    };

    let report_valid = validate_report(
        mu_hat_ppm,
        p_local_ppm,
        p_global_ppm,
        chi2_thousandths,
        n as u64,
    );
    let is_signal = report_valid && is_signal_gate(sig_global_thousandths, mu_hat_ppm);

    LikelihoodResult {
        mu_hat,
        p_value_local,
        p_global,
        significance_local,
        significance_global,
        chi2,
        is_signal,
        num_events: n as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn fill_dataset(with_signal: bool) -> Vec<LikelihoodEvent> {
        let s1 = [12.0, 15.0, 18.0, 21.0, 24.0, 27.0, 30.0, 34.0];
        let phi_c = 0.85;
        let mut ev = Vec::new();
        for _ in 0..5 {
            for &s in &s1 {
                ev.push(LikelihoodEvent {
                    s1c: s,
                    log10_s2c: ER_LOG10S2_MEAN0 + ER_S1_GAIN * s - 0.1 * (1.0 - phi_c),
                });
            }
        }
        if with_signal {
            for &s in &s1 {
                ev.push(LikelihoodEvent {
                    s1c: s,
                    log10_s2c: NR_LOG10S2_MEAN0 + NR_S1_GAIN * s + 0.05 * (phi_c - 0.85),
                });
            }
        }
        ev
    }

    #[test]
    fn test_likelihood_background_and_signal() {
        let ev_bg = fill_dataset(false);
        let r_bg = analyze(&ev_bg, 0.85, 0xCACA);
        assert!((0.0..=1.0).contains(&r_bg.mu_hat));
        assert_eq!(r_bg.chi2, 0.0);
        assert!(!r_bg.is_signal);
        assert!(r_bg.p_value_local >= r_bg.p_global - 1e-12);
        assert!(r_bg.significance_global <= r_bg.significance_local + 1e-9);

        let ev_sig = fill_dataset(true);
        let r_sig = analyze(&ev_sig, 0.85, 0xCACA);
        assert!(r_sig.chi2 >= 0.0);
        assert!((0.0..=1.0).contains(&r_sig.mu_hat));
        assert!((0.0..=1.0).contains(&r_sig.p_value_local));
        assert!(r_sig.p_global >= 1.0 / ((LIK_LEE_TOYS + 1) as f64));
        assert!(r_sig.p_global >= r_sig.p_value_local - 1e-12);
        assert!(r_sig.chi2 > r_bg.chi2);

        let r2 = analyze(&ev_sig, 0.85, 0xCACA);
        assert_eq!(r_sig, r2);
    }

    #[test]
    fn test_likelihood_seeds_and_weak_signal() {
        let ev_sig = fill_dataset(true);
        let seeds = [0x1, 0x42, 0xCACA, 0xF00D, 0xDEAD, 0xBEEF, 0x1234_5678];
        for &seed in &seeds {
            let rs = analyze(&ev_sig, 0.85, seed);
            assert!(rs.p_global >= 1.0 / ((LIK_LEE_TOYS + 1) as f64));
            assert!(rs.p_global >= rs.p_value_local);
            assert!(rs.p_global <= 1.0);
            assert!(rs.significance_global <= rs.significance_local + 1e-9);
        }

        let mut ev_weak = fill_dataset(false);
        ev_weak[0].log10_s2c = NR_LOG10S2_MEAN0 + NR_S1_GAIN * ev_weak[0].s1c;
        for &seed in &seeds {
            let rw = analyze(&ev_weak, 0.85, seed);
            assert!(rw.p_global >= rw.p_value_local);
            assert!(rw.p_global <= 1.0);
            assert!(rw.significance_global <= rw.significance_local + 1e-9);
        }
    }

    #[test]
    fn test_likelihood_empty_and_contract_gates() {
        let r_empty = analyze(&[], 0.85, 0);
        assert!(!r_empty.is_signal);
        assert_eq!(r_empty.num_events, 0);

        assert!(validate_report(250_000, 1_000, 5_000, 6_250, 42));
        assert!(!validate_report(250_000, 9_000, 5_000, 6_250, 42));
        assert!(!validate_report(1_000_001, 1_000, 5_000, 6_250, 42));
        assert!(is_signal_gate(3_000, 200_000));
        assert!(!is_signal_gate(3_000, 50_000));
        assert!(!is_signal_gate(2_000, 200_000));
    }

    #[test]
    fn test_norm_ppf_clamps_symmetry_and_tail_accuracy() {
        assert_eq!(norm_ppf(0.0), -8.0);
        assert_eq!(norm_ppf(-0.5), -8.0);
        assert_eq!(norm_ppf(1.0), 8.0);
        assert_eq!(norm_ppf(1.5), 8.0);
        assert_eq!(norm_ppf(0.5), 0.0);
        assert!(norm_ppf(f64::NAN).is_nan());

        // Vetores de referência da distribuição normal padrão (erro < 1e-8)
        let refs = [
            (1e-6, -4.753_424_308_822_899),
            (0.001, -3.090_232_306_167_813),
            (0.01, -2.326_347_874_040_841),
            (0.05, -1.644_853_626_951_472_9),
            (0.08, -1.405_071_560_309_633),
            (0.1, -1.281_551_565_544_600_4),
            (0.25, -0.674_489_750_196_081_7),
            (0.75, 0.674_489_750_196_081_7),
            (0.9, 1.281_551_565_544_600_4),
            (0.92, 1.405_071_560_309_633),
            (0.95, 1.644_853_626_951_472_9),
            (0.99, 2.326_347_874_040_841),
            (0.999, 3.090_232_306_167_813),
            (1.0 - 1e-6, 4.753_424_308_822_899),
        ];
        for &(p, expected) in &refs {
            let got = norm_ppf(p);
            assert!(
                (got - expected).abs() < 1e-8,
                "norm_ppf({p})={got} != {expected}"
            );
        }
        for p in [1e-6, 0.001, 0.01, 0.05, 0.08, 0.25, 0.42] {
            assert!((norm_ppf(1.0 - p) + norm_ppf(p)).abs() < 1e-10);
        }

        // Sem falso positivo em p_global = 0.08 (z ≈ 1.405 <= 2.5)
        let z_p008 = norm_ppf(1.0 - 0.08);
        let z_p008_thousandths = libm::round(z_p008 * 1_000.0) as u64;
        assert!(!is_signal_gate(z_p008_thousandths, 200_000));
    }

    #[test]
    fn test_pdf_er_clamps_negative_s1_before_mean() {
        let phi_c = 0.85;
        let log_s2 = 3.785;
        assert_eq!(pdf_er(-10.0, log_s2, phi_c), pdf_er(0.0, log_s2, phi_c));
        assert_eq!(pdf_er(-0.001, log_s2, phi_c), pdf_er(0.0, log_s2, phi_c));
        assert_ne!(pdf_er(-10.0, log_s2, phi_c), pdf_er(10.0, log_s2, phi_c));

        let log_s2_er = ER_LOG10S2_MEAN0 - 0.1 * (1.0 - phi_c);
        let p_zero = pdf_er(0.0, log_s2_er, phi_c);
        let p_neg = pdf_er(-25.0, log_s2_er, phi_c);
        assert!(
            (p_neg - p_zero).abs() < 1e-12,
            "pdf_er não aplicou clamp em s1 < 0: p_neg={p_neg}, p_zero={p_zero}"
        );
    }

    #[test]
    fn test_xorshift64star_golden_vectors_and_53bit_unit() {
        let mut rng = Xorshift64Star::new(0xCACA);
        let got_caca = [
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
            rng.next_u64(),
        ];
        assert_eq!(
            got_caca,
            [
                0x371A_CC4A_3DCE_E07B_u64,
                0x3F97_ABE7_9131_9004_u64,
                0x8F9F_E6E4_1515_7832_u64,
                0xF432_4384_EEED_D01D_u64,
            ]
        );

        let mut rng_zero = LikRng::new(0);
        let seq_zero = [
            rng_zero.next_u64(),
            rng_zero.next_u64(),
            rng_zero.next_u64(),
            rng_zero.next_u64(),
        ];
        assert_eq!(
            seq_zero,
            [
                0xA721_7D2B_5A8C_33B1_u64,
                0xE5AF_D929_C235_94E7_u64,
                0x1048_0497_498A_7073_u64,
                0x5B33_DAEE_4309_ECAC_u64,
            ]
        );

        let mut rng_u = LikRng::new(0xCACA);
        let mut min_u = f64::INFINITY;
        let mut max_u = f64::NEG_INFINITY;
        let mut sum_u = 0.0;
        let samples = 2000;
        for _ in 0..samples {
            let u = rng_u.unit();
            assert!((0.0..1.0).contains(&u));
            min_u = min_u.min(u);
            max_u = max_u.max(u);
            sum_u += u;
        }
        let mean_u = sum_u / (samples as f64);
        assert!(min_u < 0.05, "min_u={min_u}");
        assert!(max_u > 0.95, "max_u={max_u}");
        assert!((0.45..0.55).contains(&mean_u), "mean_u={mean_u}");

        let mut rng_g = LikRng::new(0xCACA);
        let mut min_g = f64::INFINITY;
        let mut max_g = f64::NEG_INFINITY;
        let mut sum_g = 0.0;
        let mut sum_sq = 0.0;
        for _ in 0..samples {
            let g = rng_g.gauss();
            min_g = min_g.min(g);
            max_g = max_g.max(g);
            sum_g += g;
            sum_sq += g * g;
        }
        let mean_g = sum_g / (samples as f64);
        let std_g = libm::sqrt((sum_sq / (samples as f64)) - mean_g * mean_g);
        assert!(min_g < -2.0, "min_g={min_g}");
        assert!(max_g > 2.0, "max_g={max_g}");
        assert!(mean_g.abs() < 0.1, "mean_g={mean_g}");
        assert!((0.85..1.15).contains(&std_g), "std_g={std_g}");

        // Paridade determinística em look_elsewhere_toy (seed == 0 equivale a LIK_DEFAULT_TOY_SEED)
        let ev_bg = fill_dataset(false);
        let slice = &ev_bg[..8];
        let p_zero_seed = look_elsewhere_toy(slice, 0.85, 0.1, 0, LIK_LEE_TOYS);
        let p_default_seed =
            look_elsewhere_toy(slice, 0.85, 0.1, LIK_DEFAULT_TOY_SEED, LIK_LEE_TOYS);
        assert_eq!(p_zero_seed, p_default_seed);
        assert!(p_zero_seed >= 1.0 / ((LIK_LEE_TOYS + 1) as f64) && p_zero_seed <= 1.0);
    }
}
