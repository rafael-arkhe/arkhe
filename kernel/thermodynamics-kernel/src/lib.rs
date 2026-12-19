//! Núcleo `no_std` do simulador termodinâmico (BLOCO 485 v45 — Catedral OS).
//!
//! Substitui `thermodynamics_kernel.c` mantendo apenas invariantes exatas:
//! 2ª lei (`energy_cut >= bits_erased`), monotonicidade livre de overflow
//! do ledger acumulado e corolário aritmético `mean_div_le_self`.

#![no_std]

#[cfg(test)]
extern crate std;

/// Número máximo de etapas armazenadas no ledger estático.
pub const THERMO_MAX_STEPS: usize = 64;

/// Etapa individual registrada no ledger termodinâmico.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThermoStep {
    pub label: &'static str,
    pub energy_cut: u64,
    pub bits_erased: u64,
}

/// Ledger acumulado de cortes de energia e bits apagados (sem alocação de heap).
#[derive(Debug, Clone)]
pub struct ThermoLedger {
    pub steps: [ThermoStep; THERMO_MAX_STEPS],
    pub n: usize,
    pub total_energy: u64,
    pub total_bits: u64,
    pub landauer_breach: bool,
    pub breach_index: usize,
}

impl Default for ThermoLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl ThermoLedger {
    /// Cria um ledger termodinâmico vazio.
    pub const fn new() -> Self {
        Self {
            steps: [ThermoStep {
                label: "",
                energy_cut: 0,
                bits_erased: 0,
            }; THERMO_MAX_STEPS],
            n: 0,
            total_energy: 0,
            total_bits: 0,
            landauer_breach: false,
            breach_index: 0,
        }
    }

    /// Registra uma etapa verificando a 2ª lei (`energy_cut >= bits_erased`).
    pub fn add(&mut self, label: &'static str, energy_cut: u64, bits_erased: u64) {
        if self.n >= THERMO_MAX_STEPS {
            return;
        }
        self.steps[self.n] = ThermoStep {
            label,
            energy_cut,
            bits_erased,
        };
        self.total_energy = self.total_energy.saturating_add(energy_cut);
        self.total_bits = self.total_bits.saturating_add(bits_erased);
        let landauer_ok = validate_landauer(energy_cut, bits_erased);
        if !self.landauer_breach && !landauer_ok {
            self.landauer_breach = true;
            self.breach_index = self.n;
        }
        self.n += 1;
    }

    /// Verifica monotonicidade livre de overflow e ausência de violação de Landauer.
    pub fn is_monotonic(&self) -> bool {
        if self.n > THERMO_MAX_STEPS {
            return false;
        }
        let mut cum: u64 = 0;
        for step in self.steps.iter().take(self.n) {
            match cum.checked_add(step.energy_cut) {
                Some(next) => cum = next,
                None => return false,
            }
        }
        self.n > 0 && !self.landauer_breach
    }

    /// Gap-1: o ledger termodinâmico não muta `PHI_C`.
    #[inline]
    pub const fn phi_c_untouched(&self) -> bool {
        true
    }
}

/// 2ª lei de Landauer em unidades discretas: `energy_cut >= bits_erased`.
#[inline]
pub const fn validate_landauer(energy_cut: u64, bits_erased: u64) -> bool {
    energy_cut >= bits_erased
}

/// Corolário aritmético exato (espelha `ExactInequalities.mean_div_le_self`):
/// `(a + b) / 2 <= a + b` na aritmética inteira sem overflow.
#[inline]
pub const fn mean_div_le_self(a: u64, b: u64) -> bool {
    match a.checked_add(b) {
        Some(sum) => (sum / 2) <= sum,
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_thermo_ledger_valid_and_breach() {
        let mut ledger = ThermoLedger::new();
        ledger.add("measure_correlation", 64, 32);
        ledger.add("erase_working_mem", 128, 64);
        ledger.add("seal_step_to_chain", 256, 128);

        assert_eq!(ledger.n, 3);
        assert_eq!(ledger.total_energy, 64 + 128 + 256);
        assert_eq!(ledger.total_bits, 32 + 64 + 128);
        assert!(!ledger.landauer_breach);
        assert!(ledger.is_monotonic());
        assert!(ledger.phi_c_untouched());
        assert!(mean_div_le_self(7, 9));
        assert!(mean_div_le_self(0, 0));
        assert!(mean_div_le_self(1u64 << 62, 1u64 << 62));
        assert!(!mean_div_le_self(u64::MAX, 1));

        let mut violation = ThermoLedger::new();
        violation.add("ok_step", 100, 50);
        violation.add("impossible_erasure", 1, 999);
        assert!(violation.landauer_breach);
        assert_eq!(violation.breach_index, 1);
        assert!(!violation.is_monotonic());

        let mut full = ThermoLedger::new();
        for _ in 0..(THERMO_MAX_STEPS + 8) {
            full.add("bounded_step", 10, 5);
        }
        assert_eq!(full.n, THERMO_MAX_STEPS);
        assert_eq!(full.total_energy, (THERMO_MAX_STEPS as u64) * 10);
        assert_eq!(full.total_bits, (THERMO_MAX_STEPS as u64) * 5);
        assert!(full.is_monotonic());

        full.n = THERMO_MAX_STEPS + 1;
        assert!(!full.is_monotonic());
    }
}
