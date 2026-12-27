//! P4 — pinned topological-charge centres (`phi` fixed at a subset of sites).
//!
//! In the Cathedral V8.6 mesh each skyrmion node carries `Q = 24`; treating
//! those nodes as *pinning centres* with a preferred phase is the P4
//! hypothesis: a mask of sites whose phase is restored after every step.
//!
//! AUDIT NOTE: P1/P3 already capture the essence of the interactions; P4 is a
//! refinement for when F1 produces real mesh phase measurements per node. The
//! mask is a boolean array; pinned sites are clamped to their set phase.

use serde::Serialize;

use crate::diagnostics::order_parameter;
use crate::lattice::Lattice;
use crate::rng::Rng;
use crate::wrap_pi;

/// P4 configuration.
#[derive(Clone, Debug, Serialize)]
pub struct PinnedConfig {
    /// Lattice side length.
    pub n: usize,
    /// Coupling strength.
    pub k: f64,
    /// Integration step.
    pub dt: f64,
    /// Seed for the unpinned initial phases.
    pub seed: u64,
    /// Pinning mask: `(site, phase_rad)` pairs.
    pub pin_sites: Vec<(usize, f64)>,
}

impl Default for PinnedConfig {
    fn default() -> Self {
        Self {
            n: 8,
            k: 0.6,
            dt: 0.02,
            seed: 7,
            pin_sites: Vec::new(),
        }
    }
}

/// XY dynamics with a pin mask (RK4 + clamp).
pub struct PinnedSim {
    cfg: PinnedConfig,
    lat: Lattice,
    phi: Vec<f64>,
    /// Per-site pinned phase, `None` when free.
    pin_map: Vec<Option<f64>>,
}

impl PinnedSim {
    pub fn new(cfg: &PinnedConfig) -> Self {
        let lat = Lattice::new(cfg.n);
        let size = lat.size();
        let mut rng = Rng::new(cfg.seed);
        let phi: Vec<f64> = (0..size).map(|_| rng.angle()).collect();
        let mut pin_map = vec![None; size];
        for &(s, p) in &cfg.pin_sites {
            assert!(s < size, "pin site out of range");
            pin_map[s] = Some(p);
        }
        Self {
            cfg: cfg.clone(),
            lat,
            phi,
            pin_map,
        }
    }

    fn force(&self, phi: &[f64]) -> Vec<f64> {
        let k = self.cfg.k;
        (0..phi.len())
            .map(|i| {
                let mut d = 0.0;
                for &j in &self.lat.nbr[i] {
                    d += (phi[j] - phi[i]).sin();
                }
                0.5 * k * d
            })
            .collect()
    }

    /// Debug: neighbour list for a site.
    pub fn debug_nbr(&self, i: usize) -> Vec<usize> {
        self.lat.nbr[i].to_vec()
    }

    /// Debug: current force on every site.
    pub fn debug_force(&self) -> Vec<f64> {
        self.force(&self.phi)
    }

    /// Advance `steps` RK4 steps, clamping pinned sites afterwards.
    pub fn integrate(&mut self, steps: usize) {
        let n = self.phi.len();
        let dt = self.cfg.dt;
        let mut k1 = vec![0.0; n];
        let mut k2 = vec![0.0; n];
        let mut k3 = vec![0.0; n];
        let mut k4 = vec![0.0; n];
        let mut tmp = vec![0.0; n];
        for _ in 0..steps {
            let f1 = self.force(&self.phi);
            for i in 0..n {
                tmp[i] = self.phi[i] + 0.5 * dt * f1[i];
            }
            let f2 = self.force(&tmp);
            for i in 0..n {
                tmp[i] = self.phi[i] + 0.5 * dt * f2[i];
            }
            let f3 = self.force(&tmp);
            for i in 0..n {
                tmp[i] = self.phi[i] + dt * f3[i];
            }
            let f4 = self.force(&tmp);
            k1.copy_from_slice(&f1);
            k2.copy_from_slice(&f2);
            k3.copy_from_slice(&f3);
            k4.copy_from_slice(&f4);
            for i in 0..n {
                self.phi[i] =
                    wrap_pi(self.phi[i] + dt / 6.0 * (k1[i] + 2.0 * k2[i] + 2.0 * k3[i] + k4[i]));
            }
            for (i, &phase) in self.pin_map.iter().enumerate() {
                if let Some(p) = phase {
                    self.phi[i] = p;
                }
            }
        }
    }

    /// Current phases.
    pub fn phi(&self) -> &[f64] {
        &self.phi
    }

    /// Final order parameter.
    pub fn order(&self) -> f64 {
        order_parameter(&self.phi)
    }

    /// Mean cosine to the nearest pinned phase — measures how strongly the
    /// lattice has been dragged into the pin's alignment (1.0 = fully locked
    /// to a pin; ~0 for random disorder).
    pub fn local_align(&self) -> f64 {
        let free: Vec<(usize, f64)> = self
            .phi
            .iter()
            .enumerate()
            .filter(|(i, _)| self.pin_map[*i].is_none())
            .map(|(i, &p)| (i, p))
            .collect();
        if free.is_empty() {
            return 1.0;
        }
        free.iter()
            .map(|&(i, ph)| {
                let target = self.nearest_pin_phase(i);
                (ph - target).cos()
            })
            .sum::<f64>()
            / free.len() as f64
    }

    /// Mean cosine to the nearest pinned phase within `max_dist` grid sites of
    /// a pin — isolates the halo the pin actually controls (vortices trap the
    /// bulk on a torus, so global order is not the right observable here).
    pub fn halo_align(&self, max_dist: usize) -> f64 {
        let halo: Vec<usize> = self
            .phi
            .iter()
            .enumerate()
            .filter(|(i, _)| self.pin_map[*i].is_none())
            .map(|(i, _)| i)
            .filter(|&i| {
                self.pin_map
                    .iter()
                    .enumerate()
                    .any(|(j, &p)| p.is_some() && self.lat.dist(i, j) <= max_dist)
            })
            .collect();
        if halo.is_empty() {
            return 0.0;
        }
        halo.iter()
            .map(|&i| (self.phi[i] - self.nearest_pin_phase(i)).cos())
            .sum::<f64>()
            / halo.len() as f64
    }

    fn nearest_pin_phase(&self, i: usize) -> f64 {
        self.pin_map
            .iter()
            .enumerate()
            .filter_map(|(j, &p)| p.map(|ph| (j, ph)))
            .map(|(j, ph)| (self.lat.dist(i, j), ph))
            .min_by(|a, b| a.0.partial_cmp(&b.0).unwrap())
            .map(|(_, ph)| ph)
            .unwrap_or(0.0)
    }
}

/// Mean shortest-path (Manhattan) distance to the nearest pin.
pub fn run_pinned(cfg: &PinnedConfig, steps: usize, seeds: &[u64]) -> (f64, f64) {
    let mut orders = Vec::with_capacity(seeds.len());
    for &seed in seeds {
        let c = PinnedConfig {
            seed,
            ..cfg.clone()
        };
        let mut sim = PinnedSim::new(&c);
        sim.integrate(steps);
        orders.push(sim.order());
    }
    let mean = orders.iter().sum::<f64>() / orders.len() as f64;
    let std = (orders.iter().map(|o| (o - mean).powi(2)).sum::<f64>() / orders.len() as f64).sqrt();
    (mean, std)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_pinned_gives_exact_order() {
        let n = 6;
        let pins: Vec<(usize, f64)> = (0..n * n).map(|s| (s, 1.0)).collect();
        let cfg = PinnedConfig {
            n,
            pin_sites: pins,
            ..PinnedConfig::default()
        };
        let (mean, std) = run_pinned(&cfg, 100, &[1, 2, 3]);
        assert!((mean - 1.0).abs() < 1e-9);
        assert!(std < 1e-9);
    }

    #[test]
    fn test_p4_halo_align_includes_wrapped_boundary_neighbour() {
        let n = 8;
        let cfg = PinnedConfig {
            n,
            pin_sites: vec![(0, 0.0)],
            ..PinnedConfig::default()
        };
        let mut sim = PinnedSim::new(&cfg);
        sim.phi.fill(std::f64::consts::FRAC_PI_2);
        sim.phi[0] = 0.0;
        // Interior neighbours of (0, 0): (0, 1) and (1, 0) -> cos(0) = +1.0.
        sim.phi[1] = 0.0;
        sim.phi[n] = 0.0;
        // Wrapped periodic boundary neighbours of (0, 0): (0, n-1) and (n-1, 0) -> cos(pi) = -1.0.
        sim.phi[n - 1] = std::f64::consts::PI;
        sim.phi[n * (n - 1)] = std::f64::consts::PI;

        let halo = sim.halo_align(1);
        assert!(
            halo.abs() < 1e-12,
            "halo_align(1) must average all 4 periodic neighbours (+1, +1, -1, -1 => 0.0), got {halo}"
        );
    }

    #[test]
    fn p4_translational_invariance_edge_vs_interior() {
        for n in [8, 9, 10] {
            let shift = n / 2;
            let shift_idx = |idx: usize| -> usize {
                let y = (idx / n + shift) % n;
                let x = (idx % n + shift) % n;
                y * n + x
            };

            // Two pins: one at boundary (0, 0) and a second at (0, 3) so that
            // both halo_align(1) and nearest_pin_phase across wrapped edges are exercised.
            // Relative index order is preserved after shifting by (n/2, n/2) for n >= 8
            // (since n/2 + 3 < n).
            let edge_pins = vec![(0, 0.35), (3, -1.25)];
            let interior_pins: Vec<(usize, f64)> = edge_pins
                .iter()
                .map(|&(idx, ph)| (shift_idx(idx), ph))
                .collect();

            let cfg_edge = PinnedConfig {
                n,
                pin_sites: edge_pins,
                seed: 42,
                ..PinnedConfig::default()
            };
            let cfg_interior = PinnedConfig {
                n,
                pin_sites: interior_pins,
                seed: 42,
                ..PinnedConfig::default()
            };

            let mut sim_edge = PinnedSim::new(&cfg_edge);
            let mut sim_interior = PinnedSim::new(&cfg_interior);

            // Construct exact translated phase configuration.
            let base_phi: Vec<f64> = (0..n * n)
                .map(|i| wrap_pi(0.17 * (i as f64) - 1.1))
                .collect();
            sim_edge.phi.clone_from(&base_phi);
            for (i, &ph) in base_phi.iter().enumerate() {
                sim_interior.phi[shift_idx(i)] = ph;
            }
            for &(s, p) in &cfg_edge.pin_sites {
                sim_edge.phi[s] = p;
            }
            for &(s, p) in &cfg_interior.pin_sites {
                sim_interior.phi[s] = p;
            }

            assert!(
                (sim_edge.halo_align(1) - sim_interior.halo_align(1)).abs() < 1e-12,
                "halo_align(1) must be translation-invariant on n={n}: edge={} vs interior={}",
                sim_edge.halo_align(1),
                sim_interior.halo_align(1)
            );

            for i in 0..n * n {
                let j = shift_idx(i);
                assert!(
                    (sim_edge.nearest_pin_phase(i) - sim_interior.nearest_pin_phase(j)).abs()
                        < 1e-12,
                    "nearest_pin_phase must be translation-invariant on n={n} for site {i} -> {j}: edge={} vs interior={}",
                    sim_edge.nearest_pin_phase(i),
                    sim_interior.nearest_pin_phase(j)
                );
            }

            // Also verify invariance persists after RK4 integration.
            sim_edge.integrate(20);
            sim_interior.integrate(20);
            assert!(
                (sim_edge.halo_align(1) - sim_interior.halo_align(1)).abs() < 1e-12,
                "halo_align(1) must remain translation-invariant after integration on n={n}"
            );
            assert!(
                (sim_edge.local_align() - sim_interior.local_align()).abs() < 1e-12,
                "local_align() must remain translation-invariant after integration on n={n}"
            );
        }
    }

    #[test]
    fn halo_align_includes_wrapped_boundary_neighbours() {
        // Pino no canto (0, 0) de uma grade 8x8 com fase 0.0.
        // Os 4 vizinhos periódicos diretos são: direita (1), cima (8), esquerda (7) e baixo (56).
        let cfg = PinnedConfig {
            n: 8,
            pin_sites: vec![(0, 0.0)],
            ..PinnedConfig::default()
        };
        let mut sim = PinnedSim::new(&cfg);
        sim.phi.fill(0.0);
        // Alinha (1, 0) e (0, 1) com o pino (cos = +1) e opõe (7, 0) e (0, 7) (cos = -1).
        // Sem correção de envolvimento periódico em Lattice::dist, 7 e 56 ficavam fora do halo
        // (dist == 4), produzindo halo_align(1) == 1.0 em vez da média exata 0.0.
        sim.phi[1] = 0.0;
        sim.phi[8] = 0.0;
        sim.phi[7] = std::f64::consts::PI;
        sim.phi[56] = std::f64::consts::PI;

        assert!(
            sim.halo_align(1).abs() < 1e-12,
            "halo_align(1) deve incluir os vizinhos de borda 7 e 56, obtido {}",
            sim.halo_align(1)
        );
    }

    #[test]
    fn nearest_pin_phase_wraps_across_boundary() {
        // Dois pinos na linha 0 de uma grade 8x8: (0, 0) com fase 0.0 e (4, 0) com fase PI.
        // O sítio (7, 0) está a distância periódica 1 de (0, 0) e a distância 3 de (4, 0).
        let cfg = PinnedConfig {
            n: 8,
            pin_sites: vec![(0, 0.0), (4, std::f64::consts::PI)],
            ..PinnedConfig::default()
        };
        let sim = PinnedSim::new(&cfg);
        assert!(
            (sim.nearest_pin_phase(7) - 0.0).abs() < 1e-12,
            "sítio de borda 7 deve escolher o pino 0 (distância periódica 1)"
        );

        // Mesmo cenário ao longo do eixo Y: pinos em (0, 0) e (0, 4) = índice 32.
        let cfg_y = PinnedConfig {
            n: 8,
            pin_sites: vec![(0, 0.0), (32, std::f64::consts::PI)],
            ..PinnedConfig::default()
        };
        let sim_y = PinnedSim::new(&cfg_y);
        assert!(
            (sim_y.nearest_pin_phase(56) - 0.0).abs() < 1e-12,
            "sítio de borda 56 deve escolher o pino 0 (distância periódica 1)"
        );
    }
}
