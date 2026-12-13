//! Observador Primordial `no_std` (Kernel AQ2 — Protocolo SASC-OBSERVADOR-PRIMORDIAL-2026).
//!
//! Substitui o kernel C legado (`observador_primordial.c`) usando `core::sync::atomic::AtomicBool`
//! para proteção lock-free contra reentrância, ISR e concorrência multicore.

#![no_std]

#[cfg(test)]
extern crate std;

use arkhe_zeno_veto::CoherenceState;
use arkhe_zeno_veto::zeno_params::ZENO_VETO_THRESHOLD;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

/// Capacidade do histórico circular do observador.
pub const OBSERVADOR_MAX_HISTORY: usize = 1024;
/// Tolerância de consistência numérica entre `phi_c / phi_delta`, `ratio` e `entropy`.
pub const OBSERVADOR_CONSISTENCY_EPS: f64 = 1e-9;

/// Registro de histórico de observação.
#[derive(Debug, Clone, Copy, Default)]
pub struct ObservationRecord {
    pub time: f64,
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub is_awake: bool,
}

/// Estatísticas agregadas do observador.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObserverStats {
    pub observation_count: u32,
    pub awake_count: u32,
    pub asleep_count: u32,
    pub total_awake_time: f64,
    pub last_coherence: f64,
    pub is_awake: bool,
}

/// Verifica estritamente se um `CoherenceState` é coerente e consistente.
pub fn is_state_coherent(state: &CoherenceState) -> bool {
    if !state.phi_c.is_finite()
        || !state.phi_delta.is_finite()
        || !state.ratio.is_finite()
        || !state.entropy.is_finite()
    {
        return false;
    }
    if state.phi_delta <= 0.0 || state.phi_c < 0.0 || state.phi_c > state.phi_delta {
        return false;
    }
    if state.ratio < ZENO_VETO_THRESHOLD || state.ratio > 1.0 {
        return false;
    }
    if state.entropy < 0.0 || state.entropy > 1.0 {
        return false;
    }
    let expected_ratio = state.phi_c / state.phi_delta;
    if !expected_ratio.is_finite()
        || (state.ratio - expected_ratio).abs() > OBSERVADOR_CONSISTENCY_EPS
    {
        return false;
    }
    if (state.entropy - (1.0 - state.ratio)).abs() > OBSERVADOR_CONSISTENCY_EPS {
        return false;
    }
    true
}

/// Estado local reentrante do Observador Primordial.
pub struct PrimordialState {
    pub observation_count: u32,
    pub awake_count: u32,
    pub asleep_count: u32,
    pub total_awake_time: f64,
    pub last_coherence: f64,
    pub last_awake_start: f64,
    pub is_awake: bool,
    pub was_awake: bool,
    /// O2: Flag atômica anti-reentrância.
    pub is_processing: AtomicBool,
    pub history: [ObservationRecord; OBSERVADOR_MAX_HISTORY],
    pub history_ptr: u32,
}

impl Default for PrimordialState {
    fn default() -> Self {
        Self::new()
    }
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

impl PrimordialState {
    /// Cria e inicializa um novo `PrimordialState`.
    pub const fn new() -> Self {
        Self {
            observation_count: 0,
            awake_count: 0,
            asleep_count: 0,
            total_awake_time: 0.0,
            last_coherence: 0.0,
            last_awake_start: f64::NAN,
            is_awake: false,
            was_awake: false,
            is_processing: AtomicBool::new(false),
            history: [ObservationRecord {
                time: 0.0,
                phi_c: 0.0,
                phi_delta: 0.0,
                ratio: 0.0,
                is_awake: false,
            }; OBSERVADOR_MAX_HISTORY],
            history_ptr: 0,
        }
    }

    /// Reinicializa o estado do observador (equivalente a `ObservadorPrimordial_Init`).
    pub fn init(&mut self) {
        self.observation_count = 0;
        self.awake_count = 0;
        self.asleep_count = 0;
        self.total_awake_time = 0.0;
        self.last_coherence = 0.0;
        self.last_awake_start = f64::NAN;
        self.is_awake = false;
        self.was_awake = false;
        self.history_ptr = 0;
        self.history = [ObservationRecord {
            time: 0.0,
            phi_c: 0.0,
            phi_delta: 0.0,
            ratio: 0.0,
            is_awake: false,
        }; OBSERVADOR_MAX_HISTORY];
        self.is_processing.store(false, Ordering::Release);
    }

    #[inline]
    pub fn try_acquire_processing(&self) -> bool {
        !self.is_processing.swap(true, Ordering::Acquire)
    }

    #[inline]
    pub fn release_processing(&self) {
        self.is_processing.store(false, Ordering::Release);
    }

    #[inline]
    pub fn is_processing_set(&self) -> bool {
        self.is_processing.load(Ordering::Acquire)
    }

    fn observe_unlocked(&mut self, state: &CoherenceState, time_ms: f64) -> bool {
        let coherent = is_state_coherent(state);
        let ratio = if state.ratio.is_finite() && state.ratio > 0.0 && state.ratio <= 1.0 {
            state.ratio
        } else {
            0.0
        };
        let phi_c = if state.phi_c.is_finite() {
            state.phi_c
        } else {
            0.0
        };
        let phi_delta = if state.phi_delta.is_finite() {
            state.phi_delta
        } else {
            0.0
        };
        let safe_time = if time_ms.is_finite() { time_ms } else { 0.0 };

        self.observation_count = self.observation_count.saturating_add(1);
        self.last_coherence = ratio;

        let was_awake = self.was_awake;
        self.is_awake = coherent;
        self.was_awake = self.is_awake;

        if self.is_awake && !was_awake {
            self.awake_count = self.awake_count.saturating_add(1);
            self.last_awake_start = if time_ms.is_finite() {
                time_ms
            } else {
                f64::NAN
            };
        } else if !self.is_awake && was_awake {
            self.asleep_count = self.asleep_count.saturating_add(1);
            if time_ms.is_finite()
                && self.last_awake_start.is_finite()
                && time_ms >= self.last_awake_start
            {
                let delta = time_ms - self.last_awake_start;
                if delta.is_finite() && delta >= 0.0 {
                    let next_total = self.total_awake_time + delta;
                    if next_total.is_finite() {
                        self.total_awake_time = next_total;
                    }
                }
            }
            self.last_awake_start = f64::NAN;
        }

        let ptr = (self.history_ptr as usize) % OBSERVADOR_MAX_HISTORY;
        self.history[ptr] = ObservationRecord {
            time: safe_time,
            phi_c,
            phi_delta,
            ratio,
            is_awake: self.is_awake,
        };
        self.history_ptr = ((ptr + 1) % OBSERVADOR_MAX_HISTORY) as u32;
        self.is_awake
    }

    /// Testemunha o estado de coerência (não o modifica). Fail-closed em contenção.
    pub fn observe(&mut self, state: &CoherenceState, time_ms: f64) -> bool {
        if !self.try_acquire_processing() {
            return false;
        }
        let awake = self.observe_unlocked(state, time_ms);
        self.release_processing();
        awake
    }

    /// Retorna se o observador está atualmente desperto.
    pub fn is_awake(&self) -> bool {
        self.is_awake
    }

    /// Retorna estatísticas consolidadas.
    pub fn get_stats(&self) -> ObserverStats {
        ObserverStats {
            observation_count: self.observation_count,
            awake_count: self.awake_count,
            asleep_count: self.asleep_count,
            total_awake_time: self.total_awake_time,
            last_coherence: self.last_coherence,
            is_awake: self.is_awake,
        }
    }

    /// Calcula a fração de tempo desperto. Rejeita `total_time_ms` não finito ou `<= 0`.
    pub fn get_awake_fraction(&self, total_time_ms: f64) -> f64 {
        if !total_time_ms.is_finite() || total_time_ms <= 0.0 {
            return 0.0;
        }
        self.total_awake_time / total_time_ms
    }

    /// Verifica se as últimas 100 observações mantiveram o observador desperto.
    pub fn is_sustained_awake(&self) -> bool {
        if self.observation_count < 100 {
            return false;
        }
        let base_ptr = (self.history_ptr as usize) % OBSERVADOR_MAX_HISTORY;
        for i in 0..100 {
            let idx = (base_ptr + OBSERVADOR_MAX_HISTORY - 1 - i) % OBSERVADOR_MAX_HISTORY;
            if !self.history[idx].is_awake {
                return false;
            }
        }
        true
    }

    /// Executa um ciclo completo de verificação, veto opcional e observação única.
    pub fn cycle<F>(
        &mut self,
        mut state: CoherenceState,
        time_ms: f64,
        zeno_veto_func: Option<F>,
    ) -> CoherenceState
    where
        F: FnOnce(&mut CoherenceState) -> bool,
    {
        if !self.try_acquire_processing() {
            return CoherenceState::FAIL_CLOSED;
        }

        if !is_state_coherent(&state) {
            let veto_ok = match zeno_veto_func {
                Some(f) => f(&mut state),
                None => false,
            };
            if !veto_ok || !is_state_coherent(&state) {
                state = CoherenceState::FAIL_CLOSED;
            }
        }

        self.observe_unlocked(&state, time_ms);
        self.release_processing();
        state
    }

    /// Serializa o estado do observador para JSON (fail-closed em NaN/Inf ou truncamento).
    pub fn export_to_protocol(&self, buffer: &mut [u8]) -> usize {
        if buffer.is_empty() {
            return 0;
        }
        let stats = self.get_stats();
        if !stats.total_awake_time.is_finite() || !stats.last_coherence.is_finite() {
            buffer[0] = 0;
            return 0;
        }
        let mut writer = SliceWriter::new(buffer);
        let res = write!(
            writer,
            "{{\"observation_count\": {}, \"awake_count\": {}, \"asleep_count\": {}, \"total_awake_time\": {:.6}, \"last_coherence\": {:.6}, \"is_awake\": {}, \"is_sustained\": {}}}",
            stats.observation_count,
            stats.awake_count,
            stats.asleep_count,
            stats.total_awake_time,
            stats.last_coherence,
            if stats.is_awake { "true" } else { "false" },
            if self.is_sustained_awake() {
                "true"
            } else {
                "false"
            },
        );
        if res.is_err() || writer.overflow {
            buffer[0] = 0;
            return 0;
        }
        let written = writer.pos;
        buffer[written] = 0;
        written
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_zeno_veto::zeno_params::ZENO_TARGET_RATIO;

    fn no_veto() -> Option<fn(&mut CoherenceState) -> bool> {
        None
    }

    #[test]
    fn test_obs_init() {
        let mut obs = PrimordialState::new();
        obs.init();
        assert_eq!(obs.observation_count, 0);
        assert_eq!(obs.awake_count, 0);
        assert_eq!(obs.asleep_count, 0);
        assert!(!obs.is_awake);
    }

    #[test]
    fn test_obs_observe_awake() {
        let mut obs = PrimordialState::new();
        let st = CoherenceState {
            phi_c: 0.70,
            phi_delta: 1.00,
            ratio: 0.70,
            entropy: 0.30,
        };
        assert!(obs.observe(&st, 0.0));
        assert_eq!(obs.observation_count, 1);
        assert_eq!(obs.awake_count, 1);
        assert!(obs.is_awake);
    }

    #[test]
    fn test_obs_transition() {
        let mut obs = PrimordialState::new();
        let mut st = CoherenceState {
            phi_c: 0.70,
            phi_delta: 1.00,
            ratio: 0.70,
            entropy: 0.30,
        };
        obs.observe(&st, 0.0);
        st.ratio = 0.40;
        obs.observe(&st, 10.0);
        assert_eq!(obs.asleep_count, 1);
        assert_eq!(obs.total_awake_time, 10.0);
    }

    #[test]
    fn test_obs_sustained_awake() {
        let mut obs = PrimordialState::new();
        let st = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.00,
            ratio: 0.80,
            entropy: 0.20,
        };
        for i in 0..150 {
            obs.observe(&st, i as f64);
        }
        assert!(obs.is_sustained_awake());
    }

    #[test]
    fn test_obs_cycle_fail_closed_and_veto() {
        let mut obs = PrimordialState::new();
        let decoh = CoherenceState {
            phi_c: 0.20,
            phi_delta: 1.00,
            ratio: 0.20,
            entropy: 0.80,
        };

        let out = obs.cycle(decoh, 1.0, no_veto());
        assert_eq!(out, CoherenceState::FAIL_CLOSED);
        assert_eq!(obs.observation_count, 1);
        assert!(!obs.is_awake);
        assert!(!obs.is_processing_set());

        let out = obs.cycle(
            decoh,
            2.0,
            Some(|st: &mut CoherenceState| {
                st.phi_c = 0.90;
                st.phi_delta = 1.00;
                st.ratio = 0.90;
                st.entropy = 0.10;
                false
            }),
        );
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
        assert_eq!(obs.observation_count, 2);
        assert!(!obs.is_awake);

        let out = obs.cycle(
            decoh,
            3.0,
            Some(|st: &mut CoherenceState| {
                st.ratio = 0.50;
                true
            }),
        );
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
        assert_eq!(obs.observation_count, 3);

        let out = obs.cycle(
            decoh,
            4.0,
            Some(|st: &mut CoherenceState| {
                st.ratio = f64::NAN;
                true
            }),
        );
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
        assert_eq!(obs.observation_count, 4);

        let out = obs.cycle(
            decoh,
            5.0,
            Some(|st: &mut CoherenceState| {
                st.phi_c = 0.75;
                st.phi_delta = 1.00;
                st.ratio = 0.75;
                st.entropy = 0.25;
                true
            }),
        );
        assert_eq!(out.ratio, 0.75);
        assert_eq!(obs.observation_count, 5);
        assert!(obs.is_awake);
        assert!(!obs.is_processing_set());
    }

    #[test]
    fn test_obs_cycle_reentrancy_guard() {
        let mut obs = PrimordialState::new();
        let coh = CoherenceState {
            phi_c: 0.85,
            phi_delta: 1.00,
            ratio: 0.85,
            entropy: 0.15,
        };
        assert!(obs.try_acquire_processing());
        let reentrant_out = obs.cycle(coh, 2.0, no_veto());
        assert_eq!(reentrant_out, CoherenceState::FAIL_CLOSED);
        assert_eq!(obs.observation_count, 0);
        obs.release_processing();
        assert!(!obs.is_processing_set());
    }

    #[test]
    fn test_obs_cycle_sustained_awake_100() {
        let mut obs = PrimordialState::new();
        let coh = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.00,
            ratio: 0.80,
            entropy: 0.20,
        };
        for i in 0..99 {
            obs.cycle(coh, i as f64, no_veto());
            assert!(!obs.is_sustained_awake());
        }
        assert_eq!(obs.observation_count, 99);

        obs.cycle(coh, 99.0, no_veto());
        assert_eq!(obs.observation_count, 100);
        assert!(obs.is_sustained_awake());
    }

    #[test]
    fn test_obs_nan_and_clock_rollback() {
        let mut obs = PrimordialState::new();
        let coh = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.00,
            ratio: 0.80,
            entropy: 0.20,
        };
        assert!(obs.observe(&coh, 100.0));

        let bad = CoherenceState {
            phi_c: f64::NAN,
            phi_delta: f64::INFINITY,
            ratio: f64::NAN,
            entropy: f64::NAN,
        };
        assert!(!obs.observe(&bad, 40.0));
        assert!(obs.last_coherence.is_finite() && obs.last_coherence == 0.0);
        assert_eq!(obs.asleep_count, 1);
        assert_eq!(obs.total_awake_time, 0.0);
        assert_eq!(obs.history[1].phi_c, 0.0);
        assert_eq!(obs.history[1].phi_delta, 0.0);
        assert_eq!(obs.history[1].ratio, 0.0);
        assert_eq!(obs.history[1].time, 40.0);

        assert!(obs.observe(&coh, 50.0));
        let neg = CoherenceState {
            phi_c: 0.10,
            phi_delta: 1.00,
            ratio: -0.50,
            entropy: 0.90,
        };
        assert!(!obs.observe(&neg, f64::NAN));
        assert_eq!(obs.last_coherence, 0.0);
        assert_eq!(obs.total_awake_time, 0.0);
        assert_eq!(obs.history[3].time, 0.0);

        assert_eq!(obs.get_awake_fraction(f64::NAN), 0.0);
        assert_eq!(obs.get_awake_fraction(f64::INFINITY), 0.0);
        assert_eq!(obs.get_awake_fraction(0.0), 0.0);
        assert_eq!(obs.get_awake_fraction(-10.0), 0.0);
    }

    #[test]
    fn test_obs_strict_coherence_oob_and_truncation() {
        let mut obs = PrimordialState::new();

        let nan_phi_c = CoherenceState {
            phi_c: f64::NAN,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let nan_phi_d = CoherenceState {
            phi_c: 0.80,
            phi_delta: f64::NAN,
            ratio: 0.80,
            entropy: 0.20,
        };
        let nan_ent = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: f64::NAN,
        };
        let zero_den = CoherenceState {
            phi_c: 0.80,
            phi_delta: 0.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let over_one = CoherenceState {
            phi_c: 1.50,
            phi_delta: 1.0,
            ratio: 1.50,
            entropy: 0.0,
        };

        assert!(!is_state_coherent(&nan_phi_c));
        assert!(!is_state_coherent(&nan_phi_d));
        assert!(!is_state_coherent(&nan_ent));
        assert!(!is_state_coherent(&zero_den));
        assert!(!is_state_coherent(&over_one));

        let out = obs.cycle(nan_phi_c, 1.0, no_veto());
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
        assert!(!obs.is_awake);

        let out = obs.cycle(over_one, 2.0, no_veto());
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
        assert!(!obs.is_awake);

        obs.history_ptr = (OBSERVADOR_MAX_HISTORY as u32) + 999;
        let valid = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        assert!(obs.observe(&valid, 3.0));
        assert!((obs.history_ptr as usize) < OBSERVADOR_MAX_HISTORY);

        obs.history_ptr = u32::MAX;
        assert!(!obs.is_sustained_awake());

        let mut tiny = [b'Z'; 16];
        assert_eq!(obs.export_to_protocol(&mut tiny), 0);
        assert_eq!(tiny[0], 0);
    }

    #[test]
    fn test_obs_threshold_parity_and_consistency() {
        let at_threshold = CoherenceState {
            phi_c: ZENO_VETO_THRESHOLD,
            phi_delta: 1.0,
            ratio: ZENO_VETO_THRESHOLD,
            entropy: 1.0 - ZENO_VETO_THRESHOLD,
        };
        let in_band = CoherenceState {
            phi_c: 0.613,
            phi_delta: 1.0,
            ratio: 0.613,
            entropy: 1.0 - 0.613,
        };
        let at_target = CoherenceState {
            phi_c: ZENO_TARGET_RATIO,
            phi_delta: 1.0,
            ratio: ZENO_TARGET_RATIO,
            entropy: 1.0 - ZENO_TARGET_RATIO,
        };
        let below_threshold = CoherenceState {
            phi_c: ZENO_VETO_THRESHOLD - 1e-4,
            phi_delta: 1.0,
            ratio: ZENO_VETO_THRESHOLD - 1e-4,
            entropy: 1.0 - (ZENO_VETO_THRESHOLD - 1e-4),
        };
        let scaled_valid = CoherenceState {
            phi_c: 1.5,
            phi_delta: 2.0,
            ratio: 0.75,
            entropy: 0.25,
        };

        assert!(is_state_coherent(&at_threshold));
        assert!(is_state_coherent(&in_band));
        assert!(is_state_coherent(&at_target));
        assert!(!is_state_coherent(&below_threshold));
        assert!(is_state_coherent(&scaled_valid));

        let bad_ratio = CoherenceState {
            phi_c: 0.70,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let bad_entropy = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.10,
        };
        let neg_phi_c = CoherenceState {
            phi_c: -0.80,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let phi_gt_delta = CoherenceState {
            phi_c: 1.20,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let neg_entropy = CoherenceState {
            phi_c: 1.0,
            phi_delta: 1.0,
            ratio: 1.0,
            entropy: -0.10,
        };

        assert!(!is_state_coherent(&bad_ratio));
        assert!(!is_state_coherent(&bad_entropy));
        assert!(!is_state_coherent(&neg_phi_c));
        assert!(!is_state_coherent(&phi_gt_delta));
        assert!(!is_state_coherent(&neg_entropy));
    }

    #[test]
    fn test_obs_lock_saturation_nan_and_export() {
        let mut obs = PrimordialState::new();
        let valid = CoherenceState {
            phi_c: 0.80,
            phi_delta: 1.0,
            ratio: 0.80,
            entropy: 0.20,
        };
        let decoh = CoherenceState {
            phi_c: 0.20,
            phi_delta: 1.0,
            ratio: 0.20,
            entropy: 0.80,
        };

        assert!(obs.try_acquire_processing());
        assert!(!obs.observe(&valid, 10.0));
        assert_eq!(obs.observation_count, 0);
        assert_eq!(obs.awake_count, 0);
        assert!(!obs.is_awake);
        obs.release_processing();

        assert!(obs.observe(&valid, f64::NAN));
        assert!(obs.last_awake_start.is_nan());
        assert!(!obs.observe(&decoh, 50.0));
        assert_eq!(obs.total_awake_time, 0.0);
        assert!(obs.last_awake_start.is_nan());

        obs.total_awake_time = f64::MAX;
        assert!(obs.observe(&valid, 0.0));
        assert!(!obs.observe(&decoh, f64::MAX));
        assert!(obs.total_awake_time.is_finite() && obs.total_awake_time == f64::MAX);

        obs.init();
        obs.observation_count = u32::MAX;
        obs.awake_count = u32::MAX;
        obs.asleep_count = u32::MAX;
        assert!(obs.observe(&valid, 1.0));
        assert_eq!(obs.observation_count, u32::MAX);
        assert_eq!(obs.awake_count, u32::MAX);
        assert!(!obs.observe(&decoh, 2.0));
        assert_eq!(obs.observation_count, u32::MAX);
        assert_eq!(obs.asleep_count, u32::MAX);

        let mut buf = [b'X'; 256];
        obs.total_awake_time = f64::NAN;
        assert_eq!(obs.export_to_protocol(&mut buf), 0);
        assert_eq!(buf[0], 0);

        buf[0] = b'Y';
        obs.total_awake_time = 1.0;
        obs.last_coherence = f64::INFINITY;
        assert_eq!(obs.export_to_protocol(&mut buf), 0);
        assert_eq!(buf[0], 0);

        obs.last_coherence = 0.80;
        assert!(obs.export_to_protocol(&mut buf) > 0);
    }
}
