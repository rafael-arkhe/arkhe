//! Alicerce Metatrônico `no_std` (BLOCO 507 — Protocolo SASC-METATRON-UNITARY-2026).
//!
//! Implementa a porta de Cayley sobre o grafo completo K13 (grau 12, 78 arestas)
//! com conservação unitária de norma, handover = `|psi[0]|^2` e integração direta
//! com `CoherenceState`, `PrimordialState` e `ZenoState`.

#![no_std]

#[cfg(test)]
extern crate std;

use arkhe_zeno_veto::CoherenceState;
use core::ops::{Add, AddAssign, Div, Mul, Sub, SubAssign};

/// Dimensão do Cubo de Metatron (grafo completo K13).
pub const METATRON_DIM: usize = 13;
/// Grau do grafo completo K13 (78 = C(13, 2) conexões).
pub const METATRON_DEGREE: f64 = 12.0;

/// Número complexo em precisão dupla (`no_std`, determinístico).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Complex64 {
    pub re: f64,
    pub im: f64,
}

impl Complex64 {
    pub const ZERO: Self = Self { re: 0.0, im: 0.0 };
    pub const ONE: Self = Self { re: 1.0, im: 0.0 };

    #[inline]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    #[inline]
    pub const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    #[inline]
    pub fn norm_sqr(self) -> f64 {
        self.re * self.re + self.im * self.im
    }

    #[inline]
    pub fn abs(self) -> f64 {
        libm::hypot(self.re, self.im)
    }
}

impl Add for Complex64 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re + rhs.re,
            im: self.im + rhs.im,
        }
    }
}

impl AddAssign for Complex64 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        self.re += rhs.re;
        self.im += rhs.im;
    }
}

impl Sub for Complex64 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re - rhs.re,
            im: self.im - rhs.im,
        }
    }
}

impl SubAssign for Complex64 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        self.re -= rhs.re;
        self.im -= rhs.im;
    }
}

impl Mul for Complex64 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self {
            re: self.re * rhs.re - self.im * rhs.im,
            im: self.re * rhs.im + self.im * rhs.re,
        }
    }
}

impl Div for Complex64 {
    type Output = Self;
    #[inline]
    fn div(self, rhs: Self) -> Self {
        let denom = rhs.re * rhs.re + rhs.im * rhs.im;
        Self {
            re: (self.re * rhs.re + self.im * rhs.im) / denom,
            im: (self.im * rhs.re - self.re * rhs.im) / denom,
        }
    }
}

pub type CMat13 = [[Complex64; METATRON_DIM]; METATRON_DIM];

fn cmat_mul(a: &CMat13, b: &CMat13) -> CMat13 {
    let mut out = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            let mut acc = Complex64::ZERO;
            for k in 0..METATRON_DIM {
                acc += a[i][k] * b[k][j];
            }
            out[i][j] = acc;
        }
    }
    out
}

/// Inversa por Gauss-Jordan com pivô parcial por módulo. Retorna `None` se singular.
fn cmat_inv(a: &CMat13) -> Option<CMat13> {
    let mut aug = [[Complex64::ZERO; 2 * METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            aug[i][j] = a[i][j];
            aug[i][METATRON_DIM + j] = if i == j {
                Complex64::ONE
            } else {
                Complex64::ZERO
            };
        }
    }

    for col in 0..METATRON_DIM {
        let mut piv = col;
        let mut best = -1.0;
        for (r, row) in aug.iter().enumerate().skip(col) {
            let mag = row[col].abs();
            if mag > best {
                best = mag;
                piv = r;
            }
        }
        if !best.is_finite() || best <= 1e-300 {
            return None;
        }

        if piv != col {
            aug.swap(col, piv);
        }

        let d = aug[col][col];
        for cell in &mut aug[col] {
            *cell = *cell / d;
        }

        let pivot_row = aug[col];
        for (r, row) in aug.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let f = row[col];
            if f != Complex64::ZERO {
                for c in 0..(2 * METATRON_DIM) {
                    row[c] -= f * pivot_row[c];
                }
            }
        }
    }

    let mut inv = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            inv[i][j] = aug[i][METATRON_DIM + j];
        }
    }
    Some(inv)
}

fn build_hamiltonian() -> CMat13 {
    let mut h = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
    for (i, row) in h.iter_mut().enumerate() {
        for (j, cell) in row.iter_mut().enumerate() {
            *cell = if i == j {
                Complex64::ONE
            } else {
                Complex64::new(1.0 / METATRON_DEGREE, 0.0)
            };
        }
    }
    h
}

/// Estado unitário 13-dimensional do Cubo de Metatron.
#[derive(Debug, Clone)]
pub struct MetatronCube {
    pub u: CMat13,
    pub psi: [Complex64; METATRON_DIM],
    pub dt: f64,
    pub gamma_b: f64,
    pub handover: f64,
    pub norm: f64,
    pub steps: u32,
    pub initialized: bool,
}

impl MetatronCube {
    /// Inicializa o Cubo de Metatron com a porta de Cayley `U = (I - i dt/2 H_eff)^{-1} (I + i dt/2 H_eff)`.
    pub fn init(dt: f64, gamma_b: f64) -> Option<Self> {
        if !dt.is_finite() || dt <= 0.0 || !gamma_b.is_finite() || gamma_b <= 0.0 {
            return None;
        }

        let mut h = build_hamiltonian();
        for (i, row) in h.iter_mut().enumerate() {
            row[i].re += gamma_b;
        }

        let half_step = Complex64::new(0.0, dt / 2.0);
        let mut temp_a = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
        let mut temp_b = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];

        for i in 0..METATRON_DIM {
            for j in 0..METATRON_DIM {
                let eye = if i == j {
                    Complex64::ONE
                } else {
                    Complex64::ZERO
                };
                let delta = half_step * h[i][j];
                temp_a[i][j] = eye - delta;
                temp_b[i][j] = eye + delta;
            }
        }

        let inv_a = cmat_inv(&temp_a)?;
        let u = cmat_mul(&inv_a, &temp_b);

        let mut psi = [Complex64::ZERO; METATRON_DIM];
        psi[0] = Complex64::ONE;

        let mut cube = Self {
            u,
            psi,
            dt,
            gamma_b,
            handover: 0.0,
            norm: 0.0,
            steps: 0,
            initialized: true,
        };
        cube.refresh();
        Some(cube)
    }

    fn refresh(&mut self) {
        let mut nrm = 0.0;
        for c in &self.psi {
            let a = c.abs();
            nrm += a * a;
        }
        self.norm = nrm;
        let a0 = self.psi[0].abs();
        self.handover = a0 * a0;
    }

    /// Posiciona um vetor unitário com `|psi[0]|^2 = first_mag` (cenários de colapso).
    pub fn place_unit_state(&mut self, first_mag: f64) -> bool {
        if !self.initialized || !first_mag.is_finite() || !(0.0..=1.0).contains(&first_mag) {
            return false;
        }
        self.psi = [Complex64::ZERO; METATRON_DIM];
        self.psi[0] = Complex64::new(libm::sqrt(first_mag), 0.0);
        self.psi[1] = Complex64::new(libm::sqrt(1.0 - first_mag), 0.0);
        self.steps = 0;
        self.refresh();
        true
    }

    /// Evolução in-place por passos: `psi <- U^k psi`.
    pub fn evolve(&mut self, steps: u32) {
        if !self.initialized {
            return;
        }
        for _ in 0..steps {
            let mut next = [Complex64::ZERO; METATRON_DIM];
            for (i, slot) in next.iter_mut().enumerate() {
                let mut acc = Complex64::ZERO;
                for j in 0..METATRON_DIM {
                    acc += self.u[i][j] * self.psi[j];
                }
                *slot = acc;
            }
            self.psi = next;
        }
        self.steps = self.steps.saturating_add(steps);
        self.refresh();
    }

    #[inline]
    pub fn handover(&self) -> f64 {
        self.handover
    }

    #[inline]
    pub fn norm(&self) -> f64 {
        self.norm
    }

    #[inline]
    pub fn steps(&self) -> u32 {
        self.steps
    }

    /// Costura canônica com o Observador e Zeno: produz `CoherenceState`.
    pub fn to_coherence(&self) -> CoherenceState {
        let mut hv = self.handover;
        if !hv.is_finite() || hv < 0.0 {
            hv = 0.0;
        }
        if hv > 1.0 {
            hv = 1.0;
        }
        CoherenceState {
            phi_c: hv,
            phi_delta: 1.0,
            ratio: hv,
            entropy: 1.0 - hv,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_observador_primordial::PrimordialState;
    use arkhe_zeno_veto::ZenoState;
    use arkhe_zeno_veto::zeno_params::{ZENO_TARGET_RATIO, ZENO_TOLERANCE};

    #[test]
    fn test_cayley_invert_roundtrip() {
        let cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        let mut h = build_hamiltonian();
        for (i, row) in h.iter_mut().enumerate() {
            row[i].re += cube.gamma_b;
        }
        let half_step = Complex64::new(0.0, cube.dt / 2.0);
        let mut temp_a = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
        for i in 0..METATRON_DIM {
            for j in 0..METATRON_DIM {
                let eye = if i == j {
                    Complex64::ONE
                } else {
                    Complex64::ZERO
                };
                temp_a[i][j] = eye - half_step * h[i][j];
            }
        }
        let inv_a = cmat_inv(&temp_a).expect("invert temp_a");
        let roundtrip = cmat_mul(&inv_a, &temp_a);

        let mut worst = 0.0_f64;
        for (i, row) in roundtrip.iter().enumerate() {
            for (j, val) in row.iter().enumerate() {
                let want = if i == j {
                    Complex64::ONE
                } else {
                    Complex64::ZERO
                };
                let err = (*val - want).abs();
                if err > worst {
                    worst = err;
                }
            }
        }
        assert!(worst < 1e-9, "roundtrip error {worst}");
    }

    #[test]
    fn test_unitarity() {
        let cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        let mut conjt = [[Complex64::ZERO; METATRON_DIM]; METATRON_DIM];
        for i in 0..METATRON_DIM {
            for j in 0..METATRON_DIM {
                conjt[i][j] = cube.u[j][i].conj();
            }
        }
        let u_dagger_u = cmat_mul(&conjt, &cube.u);
        let mut worst = 0.0_f64;
        for (i, row) in u_dagger_u.iter().enumerate() {
            for (j, val) in row.iter().enumerate() {
                let want = if i == j {
                    Complex64::ONE
                } else {
                    Complex64::ZERO
                };
                let err = (*val - want).abs();
                if err > worst {
                    worst = err;
                }
            }
        }
        assert!(worst < 1e-9, "unitarity error {worst}");
    }

    #[test]
    fn test_norm_conservation() {
        let mut cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        cube.evolve(1000);
        assert_eq!(cube.steps(), 1000);
        assert!((cube.norm() - 1.0).abs() < 1e-9);
        assert!((0.0..=1.0).contains(&cube.handover()));
    }

    #[test]
    fn test_determinism() {
        let mut a = MetatronCube::init(0.001, 255.0).expect("init a");
        let mut b = MetatronCube::init(0.001, 255.0).expect("init b");
        a.evolve(10);
        b.evolve(10);
        assert_eq!(a.psi, b.psi);
        assert_eq!(a.u, b.u);
        assert_eq!(a.handover, b.handover);
        assert_eq!(a.norm, b.norm);
    }

    #[test]
    fn test_placement_bounds() {
        let mut cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        assert!(cube.place_unit_state(0.2));
        assert!((cube.handover() - 0.2).abs() < 1e-12);
        assert!((cube.norm() - 1.0).abs() < 1e-12);
    }

    #[test]
    fn test_observador_integration() {
        let mut obs = PrimordialState::new();
        let mut cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        let coh = cube.to_coherence();
        assert_eq!(coh.phi_c, 1.0);
        assert_eq!(coh.ratio, 1.0);

        assert!(obs.observe(&coh, 0.0));
        assert_eq!(obs.observation_count, 1);
        assert_eq!(obs.awake_count, 1);
        assert!(obs.is_awake());

        assert!(cube.place_unit_state(0.2));
        let coh = cube.to_coherence();
        assert!(!obs.observe(&coh, 10.0));
        assert_eq!(obs.asleep_count, 1);
        assert_eq!(obs.observation_count, 2);
    }

    #[test]
    fn test_zeno_contract_handoff() {
        let mut cube = MetatronCube::init(0.001, 255.0).expect("init cube");
        let mut zeno = ZenoState::zeroed();
        let mut init_coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut init_coh);

        let mut coh_full = cube.to_coherence();
        assert_eq!(coh_full.phi_c, 1.0);
        assert_eq!(coh_full.phi_delta, 1.0);
        assert_eq!(coh_full.ratio, 1.0);
        assert_eq!(coh_full.entropy, 0.0);
        assert!(!zeno.measure(&mut coh_full, 0));
        assert_eq!(zeno.ratio, 1.0);

        assert!(cube.place_unit_state(0.50));
        let mut coh_half = cube.to_coherence();
        assert!((coh_half.phi_c - 0.50).abs() < 1e-12);
        assert_eq!(coh_half.phi_delta, 1.0);
        assert!((coh_half.ratio - 0.50).abs() < 1e-12);
        assert!(zeno.measure(&mut coh_half, 0));
        assert_eq!(zeno.veto_count, 1);

        cube.handover = f64::NAN;
        let mut coh_nan = cube.to_coherence();
        assert_eq!(coh_nan, CoherenceState::FAIL_CLOSED);
        assert!(zeno.measure(&mut coh_nan, 0));
    }
}
