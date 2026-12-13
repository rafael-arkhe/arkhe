//! Implementação `no_std` do Efeito Zeno no Kernel AQ2 (Protocolo SASC-ZENO-VETO-2026).
//!
//! Substitui o kernel C legado (`zeno_veto.c` + `coherence.h` + `zeno_params.h`)
//! mantendo paridade estrita de invariantes numéricas, comportamento fail-closed
//! em NaN/Inf e watchdog determinístico sem alocação de heap.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod zeno_params;

use core::fmt::{self, Write};
use zeno_params::{
    ZENO_RESTORE_ENTROPY, ZENO_RESTORE_PHI_C, ZENO_RESTORE_RATIO, ZENO_TARGET_RATIO, ZENO_TOLERANCE,
};

/// Histórico circular de vetos.
pub const ZENO_MAX_VETO_HISTORY: usize = 1000;
/// Tempo de coerência em microssegundos (μs).
pub const ZENO_TAU_COHERENCE_US: f64 = 50.0;
/// Taxa natural de decaimento (~20.000/s).
pub const ZENO_DECAY_RATE: f64 = 1.0 / ZENO_TAU_COHERENCE_US;
/// Z2: saturação do argumento de `exp()` para evitar underflow.
pub const ZENO_EXP_SATURATION: f64 = 20.0;
/// Janela curta de avaliação do watchdog.
pub const ZENO_WATCHDOG_WINDOW_CYCLES: u32 = 100;
/// Limite de vetos por janela (>50%).
pub const ZENO_WATCHDOG_MAX_WINDOW_VETOS: u32 = 50;
/// Limite de vetos consecutivos.
pub const ZENO_WATCHDOG_MAX_CONSECUTIVE: u32 = 16;
/// Limite de janelas consecutivas em falha.
pub const ZENO_WATCHDOG_MAX_STRIKES: u32 = 3;

/// Contrato canônico de `CoherenceState` (Kernel AQ2):
/// - `phi_c`: coerência medida (finita, >= 0.0).
/// - `phi_delta`: denominador de referência da coerência (finito, > 0.0;
///   use 1.0 para entradas já normalizadas em [0.0, 1.0]).
/// - `ratio`: razão normalizada `phi_c / phi_delta` saturada em [0.0, 1.0] (finita).
/// - `entropy`: complemento entrópico `1.0 - ratio` em [0.0, 1.0] (finita).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoherenceState {
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub entropy: f64,
}

impl CoherenceState {
    /// Estado fail-closed canônico (decoerência total).
    pub const FAIL_CLOSED: Self = Self {
        phi_c: 0.0,
        phi_delta: 1.0,
        ratio: 0.0,
        entropy: 1.0,
    };
}

/// Estado local reentrante do mecanismo Zeno.
#[derive(Debug, Clone)]
pub struct ZenoState {
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub measurement_count: u64,
    pub veto_count: u64,
    pub target_ratio: f64,
    pub tolerance: f64,
    pub stabilization_rate: f64,
    pub watchdog_tripped: bool,
    pub ratio_history: [f64; ZENO_MAX_VETO_HISTORY],
    pub history_ptr: u32,
}

impl Default for ZenoState {
    fn default() -> Self {
        Self::zeroed()
    }
}

/// Avaliação fail-closed do limiar de veto (`NaN`/`Inf` sempre ativam veto).
#[inline]
pub fn zeno_should_veto(ratio: f64, target_ratio: f64, tolerance: f64) -> bool {
    if !ratio.is_finite() || !target_ratio.is_finite() || !tolerance.is_finite() {
        return true;
    }
    if target_ratio <= 0.0 || tolerance < 0.0 {
        return true;
    }
    let threshold = target_ratio - tolerance;
    if !threshold.is_finite() || threshold <= 0.0 {
        return true;
    }
    ratio < threshold
}

/// Calcula a razão de restauração relativa ao `target_ratio`, limitada a 1.0.
#[inline]
pub fn zeno_compute_restore_ratio(target_ratio: f64) -> f64 {
    if !target_ratio.is_finite() || target_ratio <= 0.0 || target_ratio > 1.0 {
        return ZENO_RESTORE_RATIO;
    }
    if target_ratio == ZENO_TARGET_RATIO {
        return ZENO_RESTORE_RATIO;
    }
    let margin = ZENO_RESTORE_RATIO - ZENO_TARGET_RATIO;
    let mut restore = target_ratio + margin;
    if !restore.is_finite() || restore > 1.0 {
        restore = 1.0;
    }
    restore
}

/// Reconstrução da memória (MemHarness): restaura o estado coerente acima de `target_ratio`.
pub fn mem_harness_reconstruct(coh: &mut CoherenceState, target_ratio: f64) {
    let restore_ratio = zeno_compute_restore_ratio(target_ratio);
    if restore_ratio == ZENO_RESTORE_RATIO {
        coh.phi_c = ZENO_RESTORE_PHI_C;
        coh.phi_delta = 1.0;
        coh.ratio = ZENO_RESTORE_RATIO;
        coh.entropy = ZENO_RESTORE_ENTROPY;
    } else {
        coh.phi_c = restore_ratio;
        coh.phi_delta = 1.0;
        coh.ratio = restore_ratio;
        coh.entropy = 1.0 - restore_ratio;
    }
}

/// Evolução natural do estado (decoerência exponencial).
pub fn coherence_evolve(coh: &mut CoherenceState, dt_us: u32) {
    if coh.phi_c.is_finite() && coh.phi_delta.is_finite() && coh.phi_delta > 0.0 {
        if coh.phi_c < 0.0 {
            coh.phi_c = 0.0;
        } else if coh.phi_c > coh.phi_delta {
            coh.phi_c = coh.phi_delta;
        }
    }

    if dt_us > 0 {
        let mut arg = -ZENO_DECAY_RATE * (dt_us as f64);
        if arg < -ZENO_EXP_SATURATION {
            arg = -ZENO_EXP_SATURATION;
        }
        let decay = libm::exp(arg);
        coh.phi_c *= decay;
    }

    if !coh.phi_c.is_finite() || !coh.phi_delta.is_finite() || coh.phi_delta <= 0.0 {
        coh.ratio = 0.0;
    } else if coh.phi_c <= 0.0 {
        coh.phi_c = 0.0;
        coh.ratio = 0.0;
    } else if coh.phi_c >= coh.phi_delta {
        coh.phi_c = coh.phi_delta;
        coh.ratio = 1.0;
    } else {
        let mut ratio = coh.phi_c / coh.phi_delta;
        if !ratio.is_finite() || ratio < 0.0 {
            ratio = 0.0;
        } else if ratio > 1.0 {
            ratio = 1.0;
        }
        coh.ratio = ratio;
    }
    coh.entropy = 1.0 - coh.ratio;
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self {
            buf,
            pos: 0,
            overflow: false,
        }
    }
}

impl Write for SliceWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.pos.saturating_add(bytes.len()) >= self.buf.len() {
            self.overflow = true;
            return Err(fmt::Error);
        }
        self.buf[self.pos..self.pos + bytes.len()].copy_from_slice(bytes);
        self.pos += bytes.len();
        Ok(())
    }
}

impl ZenoState {
    /// Cria um `ZenoState` zerado (não inicializado por `init`, falha fechado em `measure`).
    pub const fn zeroed() -> Self {
        Self {
            phi_c: 0.0,
            phi_delta: 0.0,
            ratio: 0.0,
            measurement_count: 0,
            veto_count: 0,
            target_ratio: 0.0,
            tolerance: 0.0,
            stabilization_rate: 0.0,
            watchdog_tripped: false,
            ratio_history: [0.0; ZENO_MAX_VETO_HISTORY],
            history_ptr: 0,
        }
    }

    /// Inicializa o mecanismo Zeno e reconstrói o estado inicial de coerência.
    pub fn init(&mut self, mut target_ratio: f64, mut tolerance: f64, coh: &mut CoherenceState) {
        if !target_ratio.is_finite() || target_ratio <= 0.0 || target_ratio > 1.0 {
            target_ratio = ZENO_TARGET_RATIO;
        }
        if !tolerance.is_finite() || tolerance < 0.0 || tolerance >= target_ratio {
            tolerance = if ZENO_TOLERANCE < target_ratio {
                ZENO_TOLERANCE
            } else {
                0.0
            };
        }

        mem_harness_reconstruct(coh, target_ratio);

        self.phi_c = coh.phi_c;
        self.phi_delta = coh.phi_delta;
        self.ratio = coh.ratio;
        self.target_ratio = target_ratio;
        self.tolerance = tolerance;
        self.measurement_count = 0;
        self.veto_count = 0;
        self.stabilization_rate = 1.0;
        self.watchdog_tripped = false;
        self.history_ptr = 0;
        self.ratio_history = [0.0; ZENO_MAX_VETO_HISTORY];
    }

    /// Executa uma medição Zeno. Retorna `true` se o veto foi ativado.
    pub fn measure(&mut self, coh: &mut CoherenceState, dt_us: u32) -> bool {
        let invalid_input = !coh.phi_c.is_finite() || !coh.phi_delta.is_finite();

        coherence_evolve(coh, dt_us);
        self.measurement_count = self.measurement_count.saturating_add(1);

        self.phi_c = coh.phi_c;
        self.phi_delta = coh.phi_delta;
        self.ratio = coh.ratio;

        let ptr = (self.history_ptr as usize) % ZENO_MAX_VETO_HISTORY;
        self.ratio_history[ptr] = self.ratio;
        self.history_ptr = ((ptr + 1) % ZENO_MAX_VETO_HISTORY) as u32;

        if self.measurement_count == 0 || self.veto_count >= self.measurement_count {
            self.stabilization_rate = 0.0;
        } else {
            self.stabilization_rate =
                1.0 - (self.veto_count as f64 / self.measurement_count as f64);
        }

        if invalid_input || zeno_should_veto(self.ratio, self.target_ratio, self.tolerance) {
            if self.veto_count < self.measurement_count {
                self.veto_count += 1;
            }
            if self.measurement_count == 0 || self.veto_count >= self.measurement_count {
                self.stabilization_rate = 0.0;
            } else {
                self.stabilization_rate =
                    1.0 - (self.veto_count as f64 / self.measurement_count as f64);
            }
            mem_harness_reconstruct(coh, self.target_ratio);
            self.phi_c = coh.phi_c;
            self.phi_delta = coh.phi_delta;
            self.ratio = coh.ratio;
            return true;
        }

        false
    }

    /// Calcula a taxa de estabilização em `[0.0, 1.0]`.
    pub fn get_stabilization_rate(&self) -> f64 {
        if self.measurement_count == 0 {
            return 1.0;
        }
        if self.veto_count >= self.measurement_count {
            return 0.0;
        }
        1.0 - (self.veto_count as f64 / self.measurement_count as f64)
    }

    /// Calcula a taxa média de vetos na última janela circular.
    pub fn get_veto_rate(&self, mut window_size: u32) -> f64 {
        let max_hist = ZENO_MAX_VETO_HISTORY as u32;
        if window_size > max_hist {
            window_size = max_hist;
        }
        if self.measurement_count < window_size as u64 {
            window_size = self.measurement_count as u32;
        }
        if window_size == 0 {
            return 0.0;
        }

        let mut vetos_in_window: u32 = 0;
        let base_ptr = (self.history_ptr as usize) % ZENO_MAX_VETO_HISTORY;
        for i in 0..(window_size as usize) {
            let idx = (base_ptr + ZENO_MAX_VETO_HISTORY - 1 - i) % ZENO_MAX_VETO_HISTORY;
            if zeno_should_veto(self.ratio_history[idx], self.target_ratio, self.tolerance) {
                vetos_in_window += 1;
            }
        }

        vetos_in_window as f64 / window_size as f64
    }

    /// Loop de medição Zeno com Watchdog (Z5).
    pub fn run_cycles(&mut self, coh: &mut CoherenceState, total_cycles: u32, dt_us: u32) -> bool {
        self.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, coh);

        let mut watchdog_counter: u32 = 0;
        let mut window_vetos: u32 = 0;
        let mut consecutive_vetos: u32 = 0;

        for i in 0..total_cycles {
            let vetoed = self.measure(coh, dt_us);
            if vetoed {
                window_vetos += 1;
                consecutive_vetos += 1;
                if consecutive_vetos >= ZENO_WATCHDOG_MAX_CONSECUTIVE {
                    self.watchdog_tripped = true;
                    return false;
                }
            } else {
                consecutive_vetos = 0;
            }

            if (i + 1) % ZENO_WATCHDOG_WINDOW_CYCLES == 0 {
                if !self.stabilization_rate.is_finite()
                    || self.stabilization_rate < 0.50
                    || window_vetos > ZENO_WATCHDOG_MAX_WINDOW_VETOS
                {
                    mem_harness_reconstruct(coh, self.target_ratio);
                    self.phi_c = coh.phi_c;
                    self.phi_delta = coh.phi_delta;
                    self.ratio = coh.ratio;
                    watchdog_counter += 1;
                    if watchdog_counter >= ZENO_WATCHDOG_MAX_STRIKES {
                        self.watchdog_tripped = true;
                        return false;
                    }
                } else {
                    watchdog_counter = 0;
                }
                window_vetos = 0;
            }
        }

        true
    }

    /// Serializa o estado Zeno em JSON para o Protocolo V3.0 (fail-closed em truncamento).
    pub fn export_to_protocol(&self, coh: &CoherenceState, buffer: &mut [u8]) -> usize {
        if buffer.is_empty() {
            return 0;
        }
        let mut writer = SliceWriter::new(buffer);
        let res = write!(
            writer,
            "{{\"gamma_B\": {:.4}, \"phi_c\": {:.6}, \"phi_delta\": {:.6}, \"ratio\": {:.6}, \"entropy\": {:.6}, \"measurements\": {}, \"vetos\": {}, \"stabilization_rate\": {:.4}}}",
            self.ratio,
            coh.phi_c,
            coh.phi_delta,
            coh.ratio,
            coh.entropy,
            self.measurement_count,
            self.veto_count,
            self.stabilization_rate,
        );
        if res.is_err() || writer.overflow {
            buffer[0] = 0;
            return 0;
        }
        let written = writer.pos;
        buffer[written] = 0;
        written
    }

    /// Verifica se o sistema está no regime Zeno (coerência sustentada).
    pub fn is_in_zeno_regime(&self, coh: &CoherenceState) -> bool {
        self.measurement_count > 100
            && self.stabilization_rate.is_finite()
            && self.stabilization_rate > 0.90
            && coh.ratio.is_finite()
            && coh.ratio > ZENO_TARGET_RATIO
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeno_params::ZENO_VETO_THRESHOLD;

    #[test]
    fn test_zeno_init() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        assert_eq!(zeno.target_ratio, ZENO_TARGET_RATIO);
        assert_eq!(zeno.tolerance, ZENO_TOLERANCE);
        assert_eq!(coh.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(coh.ratio, ZENO_RESTORE_RATIO);
        assert_eq!(coh.entropy, ZENO_RESTORE_ENTROPY);
        assert_eq!(zeno.measurement_count, 0);
        assert_eq!(zeno.veto_count, 0);
    }

    #[test]
    fn test_zeno_measure_no_veto() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        coh.phi_c = ZENO_RESTORE_PHI_C;
        coh.phi_delta = 1.00;

        let veto = zeno.measure(&mut coh, 1);
        assert!(!veto);
        assert_eq!(zeno.measurement_count, 1);
        assert_eq!(zeno.veto_count, 0);
    }

    #[test]
    fn test_zeno_measure_with_veto() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        coh.phi_c = 0.30;
        coh.phi_delta = 1.00;

        let veto = zeno.measure(&mut coh, 1);
        assert!(veto);
        assert_eq!(zeno.veto_count, 1);
        assert!(zeno.ratio_history[0] < ZENO_VETO_THRESHOLD);
        assert_eq!(coh.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(coh.ratio, ZENO_RESTORE_RATIO);
        assert_eq!(coh.entropy, ZENO_RESTORE_ENTROPY);
    }

    #[test]
    fn test_stabilization_rate() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(0.618, 0.01, &mut coh);
        coh.phi_c = 0.30;
        coh.phi_delta = 1.00;

        for _ in 0..10 {
            zeno.measure(&mut coh, 1);
        }

        let rate = zeno.get_stabilization_rate();
        assert!(rate < 1.0);
        assert!(rate > 0.0);
    }

    #[test]
    fn test_monotonic_decay_and_bounded_entropy() {
        let mut coh = CoherenceState {
            phi_c: 0.70,
            phi_delta: 1.00,
            ratio: 0.70,
            entropy: 0.30,
        };

        coherence_evolve(&mut coh, 0);
        assert_eq!(coh.phi_c, 0.70);
        assert_eq!(coh.phi_delta, 1.00);
        assert!((coh.ratio - 0.70).abs() < 1e-12);
        assert!((coh.entropy - 0.30).abs() < 1e-12);

        let mut prev_ratio = coh.ratio;
        let mut prev_entropy = coh.entropy;
        for _ in 0..20 {
            coherence_evolve(&mut coh, 5);
            assert_eq!(coh.phi_delta, 1.00);
            assert!(coh.ratio < prev_ratio);
            assert!(coh.ratio >= 0.0 && coh.ratio <= 1.0);
            assert!(coh.entropy > prev_entropy);
            assert!(coh.entropy >= 0.0 && coh.entropy <= 1.0);
            prev_ratio = coh.ratio;
            prev_entropy = coh.entropy;
        }

        coh.phi_c = 2.50;
        coh.phi_delta = 1.00;
        coherence_evolve(&mut coh, 0);
        assert_eq!(coh.ratio, 1.0);
        assert_eq!(coh.entropy, 0.0);
    }

    #[test]
    fn test_nan_fail_closed() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;

        zeno.init(f64::NAN, f64::INFINITY, &mut coh);
        assert_eq!(zeno.target_ratio, ZENO_TARGET_RATIO);
        assert_eq!(zeno.tolerance, ZENO_TOLERANCE);

        coh.phi_c = f64::NAN;
        coh.phi_delta = 1.00;
        assert!(zeno.measure(&mut coh, 1));
        assert_eq!(zeno.ratio_history[0], 0.0);
        assert_eq!(zeno.ratio, ZENO_RESTORE_RATIO);
        assert_eq!(zeno.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(zeno.phi_delta, 1.00);
        assert_eq!(coh.phi_c, ZENO_RESTORE_PHI_C);

        coh.phi_c = 0.70;
        coh.phi_delta = f64::NAN;
        assert!(zeno.measure(&mut coh, 1));
        assert_eq!(zeno.ratio_history[1], 0.0);
        assert_eq!(zeno.ratio, ZENO_RESTORE_RATIO);
        assert_eq!(zeno.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(zeno.phi_delta, 1.00);

        zeno.init(0.618, 0.01, &mut coh);
        zeno.target_ratio = f64::NAN;
        assert!(zeno.measure(&mut coh, 1));

        zeno.init(0.618, 0.01, &mut coh);
        zeno.tolerance = f64::NAN;
        assert!(zeno.measure(&mut coh, 1));

        zeno.init(0.618, 0.01, &mut coh);
        zeno.measure(&mut coh, 1);
        zeno.ratio_history[0] = f64::NAN;
        assert_eq!(zeno.get_veto_rate(1), 1.0);
    }

    #[test]
    fn test_watchdog_fault_reporting() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;

        assert!(zeno.run_cycles(&mut coh, 2000, 1));
        assert!(!zeno.watchdog_tripped);

        assert!(!zeno.run_cycles(&mut coh, 20000, 100));
        assert!(zeno.watchdog_tripped);
        assert!(zeno.measurement_count < 20000);
    }

    #[test]
    fn test_zero_init_and_threshold_fail_closed() {
        let mut zero_zeno = ZenoState::zeroed();
        let mut coh = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.00,
            ratio: 0.80,
            entropy: 0.20,
        };
        assert!(zeno_should_veto(0.80, 0.0, 0.0));
        assert!(zeno_should_veto(0.80, 0.50, 0.50));
        assert!(zeno_should_veto(0.80, 0.50, 0.60));
        assert!(zeno_should_veto(0.80, 0.618, -0.01));
        assert!(zero_zeno.measure(&mut coh, 1));
        assert_eq!(zero_zeno.veto_count, 1);

        let mut zeno = ZenoState::zeroed();
        zeno.init(0.0, 0.0, &mut coh);
        assert_eq!(zeno.target_ratio, ZENO_TARGET_RATIO);
        assert_eq!(zeno.tolerance, 0.0);

        zeno.init(-0.25, 0.01, &mut coh);
        assert_eq!(zeno.target_ratio, ZENO_TARGET_RATIO);
        assert_eq!(zeno.tolerance, 0.01);

        zeno.init(0.50, 0.50, &mut coh);
        assert_eq!(zeno.target_ratio, 0.50);
        assert_eq!(zeno.tolerance, ZENO_TOLERANCE);

        zeno.init(0.005, 0.01, &mut coh);
        assert_eq!(zeno.target_ratio, 0.005);
        assert_eq!(zeno.tolerance, 0.0);
        assert!(zeno.target_ratio - zeno.tolerance > 0.0);
    }

    #[test]
    fn test_oob_history_ptr_and_counter_saturation() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(0.618, 0.01, &mut coh);

        zeno.history_ptr = (ZENO_MAX_VETO_HISTORY as u32) + 12345;
        assert!(!zeno.measure(&mut coh, 1));
        assert!((zeno.history_ptr as usize) < ZENO_MAX_VETO_HISTORY);

        zeno.history_ptr = u32::MAX;
        let rate = zeno.get_veto_rate(5);
        assert!(rate.is_finite() && (0.0..=1.0).contains(&rate));

        zeno.init(0.618, 0.01, &mut coh);
        zeno.measurement_count = u64::MAX;
        zeno.veto_count = u64::MAX - 1;
        coh.phi_c = 0.20;
        coh.phi_delta = 1.00;
        assert!(zeno.measure(&mut coh, 1));
        assert_eq!(zeno.measurement_count, u64::MAX);
        assert_eq!(zeno.veto_count, u64::MAX);
        assert!(zeno.stabilization_rate.is_finite() && zeno.stabilization_rate == 0.0);
        assert_eq!(zeno.get_stabilization_rate(), 0.0);
    }

    #[test]
    fn test_export_truncation_fail_closed() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(0.618, 0.01, &mut coh);
        zeno.measure(&mut coh, 1);

        let mut empty_buf = [];
        assert_eq!(zeno.export_to_protocol(&coh, &mut empty_buf), 0);

        let mut small_buf = [b'X'; 16];
        let n = zeno.export_to_protocol(&coh, &mut small_buf);
        assert_eq!(n, 0);
        assert_eq!(small_buf[0], 0);

        let mut ok_buf = [0u8; 256];
        let ok_n = zeno.export_to_protocol(&coh, &mut ok_buf);
        assert!(ok_n > 0 && ok_n < ok_buf.len());
    }

    #[test]
    fn test_bounded_phi_c_decay_and_veto() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);

        coh.phi_c = 100.0;
        coh.phi_delta = 1.00;
        let veto = zeno.measure(&mut coh, 50);
        assert!(veto);
        assert_eq!(zeno.veto_count, 1);
        assert!(zeno.ratio_history[0] < ZENO_VETO_THRESHOLD);
        assert_eq!(zeno.get_veto_rate(1), 1.0);
        assert_eq!(zeno.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(coh.phi_c, ZENO_RESTORE_PHI_C);
        assert_eq!(zeno.ratio, ZENO_RESTORE_RATIO);
        assert_eq!(coh.ratio, ZENO_RESTORE_RATIO);

        coh.phi_c = -10.0;
        coh.phi_delta = 1.00;
        coherence_evolve(&mut coh, 1);
        assert_eq!(coh.phi_c, 0.0);
        assert_eq!(coh.ratio, 0.0);
        assert_eq!(coh.entropy, 1.0);
    }

    #[test]
    fn test_custom_target_ratio_recovery() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;

        zeno.init(0.85, 0.01, &mut coh);
        assert!(coh.ratio > 0.85 && coh.ratio <= 1.0);
        assert_eq!(zeno.ratio, coh.ratio);
        assert!(!zeno.measure(&mut coh, 1));

        coh.phi_c = 0.50;
        coh.phi_delta = 1.00;
        assert!(zeno.measure(&mut coh, 1));
        assert!(coh.ratio > 0.85 && coh.ratio <= 1.0);
        assert_eq!(zeno.ratio, coh.ratio);
        assert!(!zeno.measure(&mut coh, 1));

        zeno.init(0.98, 0.01, &mut coh);
        assert_eq!(coh.phi_c, 1.0);
        assert_eq!(coh.phi_delta, 1.0);
        assert_eq!(coh.ratio, 1.0);
        assert_eq!(coh.entropy, 0.0);
        assert_eq!(zeno.ratio, 1.0);
    }

    #[test]
    fn test_short_watchdog_trip() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;

        assert!(!zeno.run_cycles(&mut coh, 64, 100));
        assert!(zeno.watchdog_tripped);
        assert_eq!(zeno.measurement_count, ZENO_WATCHDOG_MAX_CONSECUTIVE as u64);
    }

    #[test]
    fn test_zeno_regime_check() {
        let mut zeno = ZenoState::zeroed();
        let mut coh = CoherenceState::FAIL_CLOSED;
        zeno.init(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        assert!(!zeno.is_in_zeno_regime(&coh));
        assert!(zeno.run_cycles(&mut coh, 200, 0));
        assert!(zeno.is_in_zeno_regime(&coh));
    }
}
