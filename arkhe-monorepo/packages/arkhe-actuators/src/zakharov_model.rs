//! Zakharov non-linear saturation model for laboratory plasmas.
//!
//! Couples Langmuir waves `E` with ion-acoustic density fluctuations `δn/n₀`:
//!
//! ```text
//! i ∂E/∂t + (3/2) ω_p λ_D² ∇²E = (ω_p/2) (δn/n₀) E
//! ∂²/∂t² (δn/n₀) - c_s² ∇² (δn/n₀) = (1/(4π n₀ m_i)) ∇² |E|²
//! ```
//!
//! When the Langmuir amplitude reaches the wave-breaking limit, the excess
//! energy cascades into higher-k ion-acoustic modes (DPDM saturation, see
//! arXiv:2510.13956). The model is deterministic and exposes the three
//! saturation observables consumed by the RF/ELF pipeline.

/// Razão de massa íon/elétron de referência para deutério (`m_D / m_e`).
const DEUTERIUM_MASS_RATIO: f64 = 1836.0 * 2.0;

/// Deterministic Zakharov saturation integrator.
#[derive(Debug, Clone, Copy)]
pub struct ZakharovSaturation {
    /// Electron temperature (eV).
    pub electron_temp_ev: f64,
    /// Ion temperature (eV).
    pub ion_temp_ev: f64,
    /// Razão de massa íon/elétron (`m_i / m_e`), usada para escalar a frequência
    /// iônico-acústica (`c_s ∝ 1 / sqrt(m_i / m_e)`, normalizada pelo deutério).
    pub mass_ratio: f64,
    /// Langmuir wave electric-field amplitude.
    pub langmuir_amplitude: f64,
    /// Ion-acoustic wave amplitude.
    pub ion_acoustic_amplitude: f64,
    /// Density cavity depth δn/n₀.
    pub density_cavity_depth: f64,
    /// Wave-breaking limit for the Langmuir amplitude.
    pub wave_breaking_limit: f64,
    /// Modulational-instability threshold for δn/n₀.
    pub modulational_instability_threshold: f64,
}

impl ZakharovSaturation {
    pub fn new(te_ev: f64, ti_ev: f64) -> Self {
        Self {
            electron_temp_ev: te_ev,
            ion_temp_ev: ti_ev,
            mass_ratio: DEUTERIUM_MASS_RATIO,
            langmuir_amplitude: 0.0,
            ion_acoustic_amplitude: 0.0,
            density_cavity_depth: 0.0,
            wave_breaking_limit: 1.0,
            modulational_instability_threshold: 0.1,
        }
    }

    /// Evolve the coupled system by `dt` under a pump of given amplitude.
    pub fn evolve(&mut self, pump_amplitude: f64, dt: f64) {
        let damping = 0.01; // Landau damping

        // A magnitude |δn/n₀| garante que a transferência para modos iônico-acústicos
        // sempre drene (nunca amplifique) o campo de Langmuir.
        let nonlinear_drain =
            self.density_cavity_depth.abs() * self.langmuir_amplitude * self.ion_acoustic_amplitude;

        // Langmuir equation driven by the pump (DPDM / retrocausal signal).
        let drive = pump_amplitude - damping * self.langmuir_amplitude - nonlinear_drain;
        self.langmuir_amplitude += drive * dt;

        // Equação iônico-acústica (densidade) dirigida pela força ponderomotiva,
        // com frequência de restauração escalada por `1 / sqrt(mass_ratio / DEUTERIUM_MASS_RATIO)`.
        let ponderomotive_force = -0.5 * self.langmuir_amplitude.powi(2);
        let mass_scale = (DEUTERIUM_MASS_RATIO / self.mass_ratio.max(1.0)).sqrt();
        let ion_oscillation = (self.electron_temp_ev / self.ion_temp_ev.max(1e-12)).sqrt()
            * mass_scale
            * self.density_cavity_depth;
        self.density_cavity_depth += (ponderomotive_force - ion_oscillation) * dt;

        // Saturation: clamp the Langmuir amplitude at wave breaking and
        // cascade the excess into higher-k ion-acoustic modes.
        let excess = self.langmuir_amplitude - self.wave_breaking_limit;
        if excess > 0.0 {
            self.langmuir_amplitude = self.wave_breaking_limit;
            self.ion_acoustic_amplitude += excess * 0.1;
        }

        // Instabilidade modulacional: cavidades negativas (δn/n₀ < 0) aprofundam quando
        // |δn/n₀| ultrapassa o limiar, com saturação em [-1.0, 0.0] (cavitação total)
        // para impedir divergência numérica ilimitada em simulações longas.
        if self.density_cavity_depth.abs() > self.modulational_instability_threshold {
            self.density_cavity_depth *= 1.0 + dt * 0.01;
        }
        self.density_cavity_depth = self.density_cavity_depth.clamp(-1.0, 0.0);
    }

    /// Saturation fraction (0..1) relative to the electron thermal energy.
    pub fn saturation_fraction(&self) -> f64 {
        let energy = self.langmuir_amplitude.powi(2);
        let thermal_limit = (self.electron_temp_ev / 1000.0).max(1e-12);
        (energy / thermal_limit).min(1.0)
    }

    /// Rate at which energy is transferred into higher-k modes (0..0.5).
    pub fn higher_k_generation_rate(&self) -> f64 {
        self.saturation_fraction() * 0.5
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pump_drives_amplitude_to_wave_breaking() {
        let mut z = ZakharovSaturation::new(100.0, 1.0);
        for _ in 0..400 {
            z.evolve(0.5, 0.01);
        }
        assert!(z.langmuir_amplitude > 0.9);
        assert!(z.langmuir_amplitude <= z.wave_breaking_limit + 1e-12);
        assert!(
            z.ion_acoustic_amplitude > 0.0,
            "excess cascades into k-modes"
        );
    }

    #[test]
    fn saturation_fraction_bounded() {
        let mut z = ZakharovSaturation::new(1.0, 1.0);
        for _ in 0..100 {
            z.evolve(1.0, 0.01);
        }
        let frac = z.saturation_fraction();
        assert!((0.0..=1.0).contains(&frac));
        assert!((0.0..=0.5).contains(&z.higher_k_generation_rate()));
    }

    #[test]
    fn generation_rate_is_monotonic_in_saturation() {
        let mut z = ZakharovSaturation::new(1.0, 1.0);
        let mut prev = 0.0;
        for _ in 0..200 {
            let rate = z.higher_k_generation_rate();
            assert!(rate + 1e-12 >= prev, "rate must not decrease");
            prev = rate;
            z.evolve(1.0, 0.01);
        }
    }

    #[test]
    fn modulational_instability_triggers_when_cavity_exceeds_threshold() {
        let mut z_triggered = ZakharovSaturation::new(1.0, 1.0);
        let mut z_disabled = ZakharovSaturation::new(1.0, 1.0);
        z_disabled.modulational_instability_threshold = f64::INFINITY;

        for _ in 0..500 {
            z_triggered.evolve(1.0, 0.01);
            z_disabled.evolve(1.0, 0.01);
        }

        assert!(
            z_triggered.density_cavity_depth < 0.0,
            "a força ponderomotiva deve escavar cavidades negativas"
        );
        assert!(
            z_triggered.density_cavity_depth.abs() > z_triggered.modulational_instability_threshold,
            "a magnitude da cavidade deve exceder o limiar de instabilidade modulacional"
        );
        assert!(
            z_triggered.density_cavity_depth < z_disabled.density_cavity_depth,
            "a instabilidade modulacional deve aprofundar a cavidade negativa em relação a threshold=INFINITY (triggered={}, disabled={})",
            z_triggered.density_cavity_depth,
            z_disabled.density_cavity_depth
        );
        assert!(
            (-1.0..=0.0).contains(&z_triggered.density_cavity_depth),
            "a profundidade da cavidade deve permanecer saturada em [-1.0, 0.0]"
        );

        // Simulação longa sob bombeio forte deve permanecer finita e saturada em [-1.0, 0.0].
        let mut z_long = ZakharovSaturation::new(1.0, 1.0);
        for _ in 0..20_000 {
            z_long.evolve(5.0, 0.05);
        }
        assert!(z_long.density_cavity_depth.is_finite());
        assert!(
            (-1.0..=0.0).contains(&z_long.density_cavity_depth),
            "cavidade divergiu fora de [-1.0, 0.0]: {}",
            z_long.density_cavity_depth
        );
    }

    #[test]
    fn nonlinear_coupling_drains_not_amplifies_langmuir() {
        let mut z_with_ion = ZakharovSaturation::new(10.0, 1.0);
        z_with_ion.langmuir_amplitude = 0.5;
        z_with_ion.density_cavity_depth = -0.3;
        z_with_ion.ion_acoustic_amplitude = 0.4;

        let mut z_without_ion = ZakharovSaturation::new(10.0, 1.0);
        z_without_ion.langmuir_amplitude = 0.5;
        z_without_ion.density_cavity_depth = -0.3;
        z_without_ion.ion_acoustic_amplitude = 0.0;

        z_with_ion.evolve(0.5, 0.01);
        z_without_ion.evolve(0.5, 0.01);

        assert!(
            z_with_ion.langmuir_amplitude < z_without_ion.langmuir_amplitude,
            "acoplamento não-linear com ion_acoustic_amplitude > 0 e cavidade negativa deve drenar (nunca amplificar) drive (with_ion={}, without_ion={})",
            z_with_ion.langmuir_amplitude,
            z_without_ion.langmuir_amplitude
        );
    }

    #[test]
    fn mass_ratio_scales_ion_acoustic_restoring_force() {
        let mut z_light = ZakharovSaturation::new(10.0, 1.0);
        z_light.mass_ratio = 1836.0; // hidrogênio

        let mut z_heavy = ZakharovSaturation::new(10.0, 1.0);
        z_heavy.mass_ratio = 1836.0 * 4.0; // hélio-4

        for _ in 0..200 {
            z_light.evolve(0.8, 0.01);
            z_heavy.evolve(0.8, 0.01);
        }

        assert!(
            z_heavy.density_cavity_depth < z_light.density_cavity_depth,
            "íons mais pesados têm menor frequência de restauração iônico-acústica e cavidade mais profunda (heavy={}, light={})",
            z_heavy.density_cavity_depth,
            z_light.density_cavity_depth
        );
    }
}
