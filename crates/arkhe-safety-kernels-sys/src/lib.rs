//! Bindings FFI seguros em Rust para os kernels de segurança em C do Arkhe:
//! - `zeno_veto.c` (Efeito Zeno como mecanismo de veto de coerência)
//! - `observador_primordial.c` (Observador Primordial reentrante)
//! - `safety_kernel_session.c` (Sessão unificada fail-closed Observador + Zeno)
//! - `metatron_unitary_kernel.c` (Evolução unitária 13-dimensional do Cubo de Metatron)

#![allow(unsafe_code)]

use std::ffi::{c_char, c_void};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Limiar alvo canônico de coerência (`ZENO_TARGET_RATIO`).
pub const ZENO_TARGET_RATIO: f64 = 0.618;
/// Margem de histerese canônica (`ZENO_TOLERANCE`).
pub const ZENO_TOLERANCE: f64 = 0.01;
/// Limiar efetivo de veto (`ZENO_TARGET_RATIO - ZENO_TOLERANCE`).
pub const ZENO_VETO_THRESHOLD: f64 = ZENO_TARGET_RATIO - ZENO_TOLERANCE;
/// Dimensão do espaço de estados do Cubo de Metatron (`METATRON_DIM`).
pub const METATRON_DIM: usize = 13;
/// Janela mínima de observações despertas sustentadas (`OBSERVADOR_SUSTAINED_AWAKE_WINDOW`).
pub const OBSERVADOR_SUSTAINED_AWAKE_WINDOW: u32 = 100;
/// Limite inferior inclusivo de `time_ms` no envelope operacional padrão.
pub const OBSERVADOR_ENVELOPE_MIN_TIME_MS: f64 = 0.0;
/// Limite superior inclusivo de `time_ms` no envelope operacional padrão (100 anos em ms).
pub const OBSERVADOR_ENVELOPE_MAX_TIME_MS: f64 = 3_153_600_000_000.0;
/// Cadência mínima inclusiva `dt_ms` no envelope operacional padrão (1 µs em ms).
pub const OBSERVADOR_ENVELOPE_MIN_DT_MS: f64 = 0.001;
/// Cadência máxima inclusiva `dt_ms` no envelope operacional padrão (60 s em ms).
pub const OBSERVADOR_ENVELOPE_MAX_DT_MS: f64 = 60_000.0;

/// Contrato numérico explícito de tolerância para convergência e conservação unitária
/// do kernel `metatron_unitary_kernel.c`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MetatronConvergenceTolerance {
    /// Erro máximo permitido para unitariedade (`||U†U - I||_max` e `||UU† - I||_max`).
    pub unitarity_max_err: f64,
    /// Erro máximo elemento a elemento contra o oráculo diferencial em precisão estendida (`||U_c - U_oracle||_max`).
    pub matrix_oracle_max_err: f64,
    /// Erro máximo permitido para conservação e aderência da norma quadrada `|psi|^2`.
    pub norm_max_err: f64,
    /// Erro máximo permitido para aderência do handover `|psi[0]|^2` contra o oráculo.
    pub handover_max_err: f64,
    /// Erro máximo permitido ao posicionar estado unitário via `place_unit_state`.
    pub placement_max_err: f64,
}

impl MetatronConvergenceTolerance {
    /// Valida que todos os limites de tolerância são finitos e estritamente positivos.
    pub const fn is_valid(&self) -> bool {
        self.unitarity_max_err.is_finite()
            && self.unitarity_max_err > 0.0
            && self.matrix_oracle_max_err.is_finite()
            && self.matrix_oracle_max_err > 0.0
            && self.norm_max_err.is_finite()
            && self.norm_max_err > 0.0
            && self.handover_max_err.is_finite()
            && self.handover_max_err > 0.0
            && self.placement_max_err.is_finite()
            && self.placement_max_err > 0.0
    }
}

/// Contrato canônico único de tolerância numérica do Cubo de Metatron.
pub const METATRON_UNITARY_TOLERANCE: MetatronConvergenceTolerance = MetatronConvergenceTolerance {
    unitarity_max_err: 1e-9,
    matrix_oracle_max_err: 1e-9,
    norm_max_err: 1e-9,
    handover_max_err: 1e-9,
    placement_max_err: 1e-12,
};

const ZENO_MAX_VETO_HISTORY: usize = 1000;
const OBSERVADOR_MAX_HISTORY: usize = 1024;

/// Contrato canônico `CoherenceState` compartilhado entre os kernels C (`coherence.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CoherenceState {
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub entropy: f64,
}

impl CoherenceState {
    /// Constrói um estado de coerência normalizado (`phi_delta = 1.0`).
    pub fn normalized(ratio: f64) -> Self {
        let clamped = ratio.clamp(0.0, 1.0);
        Self {
            phi_c: clamped,
            phi_delta: 1.0,
            ratio: clamped,
            entropy: 1.0 - clamped,
        }
    }
}

/// Estado C bruto do mecanismo Zeno (`zeno_veto.c`).
#[repr(C)]
pub struct ZenoState {
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub measurement_count: AtomicU64,
    pub veto_count: AtomicU64,
    pub target_ratio: f64,
    pub tolerance: f64,
    pub stabilization_rate: f64,
    pub watchdog_tripped: AtomicBool,
    pub consecutive_vetos: u32,
    pub window_cycles: u32,
    pub window_vetos: u32,
    pub watchdog_strikes: u32,
    pub is_processing: u8,
    pub seq: u32,
    pub ratio_history: [f64; ZENO_MAX_VETO_HISTORY],
    pub history_ptr: u32,
}

/// Entrada do histórico circular do Observador Primordial (`observador_primordial.c`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ObservadorHistoryEntry {
    pub time: f64,
    pub phi_c: f64,
    pub phi_delta: f64,
    pub ratio: f64,
    pub is_awake: bool,
}

/// Contrato compartilhado de retorno de veto (`safety_kernel_contract.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyVetoStatus {
    OkNoAction = 0,
    Recovered = 1,
    Failed = 2,
}

/// Contrato explícito do envelope operacional do Observador Primordial (`observador_primordial.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObservadorOperationalEnvelope {
    pub min_time_ms: f64,
    pub max_time_ms: f64,
    pub min_dt_ms: f64,
    pub max_dt_ms: f64,
    pub min_coherence_ratio: f64,
    pub max_coherence_ratio: f64,
}

impl ObservadorOperationalEnvelope {
    /// Retorna o envelope operacional padrão canônico definido no kernel C.
    pub fn canonical_default() -> Self {
        unsafe { ffi::ObservadorPrimordial_DefaultEnvelope() }
    }

    /// Valida se os limites do envelope são finitos, ordenados e respeitam o piso de coerência Zeno.
    pub fn is_valid(&self) -> bool {
        unsafe { ffi::ObservadorPrimordial_IsEnvelopeValid(self) }
    }

    /// Valida uma observação (`state`, `time_ms` e cadência `dt_ms`) contra este envelope (fail-closed).
    pub fn validate_input(
        &self,
        state: &CoherenceState,
        time_ms: f64,
        prev_time_ms: Option<f64>,
    ) -> bool {
        let (has_prev, prev) = match prev_time_ms {
            Some(t) => (true, t),
            None => (false, 0.0),
        };
        unsafe {
            ffi::ObservadorPrimordial_ValidateEnvelopeInput(self, state, time_ms, has_prev, prev)
        }
    }
}

/// Contrato V2 de retorno de veto (`ObsVetoStatus` em `observador_primordial.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObsVetoStatus {
    Failed = 0,
    Restored = 1,
    AlreadyCoherent = 2,
}

/// Contexto V2 para integração com `Zeno_VetoBridge` (`ZenoVetoContext` em `zeno_veto.h`).
#[repr(C)]
pub struct ZenoVetoContext {
    pub zeno: *mut ZenoState,
    pub dt_us: u32,
}

/// Status de retorno de um passo da sessão unificada (`SafetyStepStatus` em `safety_kernel_contract.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafetyStepStatus {
    Ok = 0,
    VetoRecovered = 1,
    VetoFailed = 2,
    InvalidInput = 3,
    WatchdogTripped = 4,
    Contended = 5,
    Uninitialized = 6,
}

/// Resultado de um passo da sessão unificada (`SafetyStepResult` em `safety_kernel_contract.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SafetyStepResult {
    pub state: CoherenceState,
    pub status: SafetyStepStatus,
    pub watchdog_tripped: bool,
    pub is_awake: bool,
    pub halted: bool,
    pub veto_count: u64,
    pub measurement_count: u64,
}

/// Callback C de veto compartilhado (`SafetyVetoCallback` em `safety_kernel_contract.h`).
pub type SafetyVetoCallback =
    unsafe extern "C" fn(ctx: *mut c_void, state: *mut CoherenceState) -> SafetyVetoStatus;

/// Estado C bruto do Observador Primordial (`observador_primordial.h`).
#[repr(C)]
pub struct PrimordialState {
    pub observation_count: u32,
    pub awake_count: u32,
    pub asleep_count: u32,
    pub total_awake_time: f64,
    pub last_coherence: f64,
    pub last_awake_start: f64,
    pub last_valid_time_ms: f64,
    pub is_awake: bool,
    pub was_awake: bool,
    pub has_valid_time: bool,
    pub is_processing: u8,
    pub seq: u32,
    pub envelope: ObservadorOperationalEnvelope,
    pub history: [ObservadorHistoryEntry; OBSERVADOR_MAX_HISTORY],
    pub history_ptr: u32,
}

/// Número complexo em precisão dupla (`double complex`, layout C11 `[re, im]`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CComplex64 {
    pub re: f64,
    pub im: f64,
}

/// Estado C bruto do Cubo de Metatron (`metatron_unitary_kernel.c`).
#[repr(C)]
pub struct MetatronCube {
    pub u: [[CComplex64; METATRON_DIM]; METATRON_DIM],
    pub psi: [CComplex64; METATRON_DIM],
    pub dt: f64,
    pub gamma_b: f64,
    pub handover: f64,
    pub norm: f64,
    pub steps: u32,
    pub initialized: bool,
}

/// Estado C bruto da sessão unificada (`SafetyKernelSession` em `safety_kernel_contract.h`).
#[repr(C)]
pub struct SafetyKernelSessionRaw {
    pub observer: PrimordialState,
    pub zeno: ZenoState,
    pub is_processing: AtomicBool,
    pub initialized: AtomicBool,
}

/// Declarações FFI brutas (`extern "C"`).
pub mod ffi {
    use super::*;

    extern "C" {
        // zeno_veto.c
        pub fn Zeno_Init(
            zeno: *mut ZenoState,
            target_ratio: f64,
            tolerance: f64,
            coh: *mut CoherenceState,
        );
        pub fn Zeno_Measure(zeno: *mut ZenoState, coh: *mut CoherenceState, dt_us: u32) -> bool;
        pub fn Zeno_EvaluateVeto(ctx: *mut c_void, coh: *mut CoherenceState) -> SafetyVetoStatus;
        pub fn Zeno_GetStabilizationRate(zeno: *const ZenoState) -> f64;
        pub fn Zeno_GetVetoRate(zeno: *const ZenoState, window_size: u32) -> f64;
        pub fn Zeno_RunCycles(
            zeno: *mut ZenoState,
            coh: *mut CoherenceState,
            total_cycles: u32,
            dt_us: u32,
        ) -> bool;
        pub fn Zeno_ContinueCycles(
            zeno: *mut ZenoState,
            coh: *mut CoherenceState,
            total_cycles: u32,
            dt_us: u32,
        ) -> bool;
        pub fn Zeno_ExportToProtocol(
            zeno: *const ZenoState,
            coh: *const CoherenceState,
            buffer: *mut c_char,
            size: u32,
        ) -> u32;
        pub fn Zeno_IsInZenoRegime(zeno: *const ZenoState, coh: *const CoherenceState) -> bool;
        pub fn Zeno_IsWatchdogTripped(zeno: *const ZenoState) -> bool;
        pub fn Zeno_GetMeasurementCount(zeno: *const ZenoState) -> u64;
        pub fn Zeno_GetVetoCount(zeno: *const ZenoState) -> u64;
        pub fn Zeno_VetoBridge(ctx: *mut c_void, state: *mut CoherenceState) -> ObsVetoStatus;

        // observador_primordial.c
        pub fn ObservadorPrimordial_DefaultEnvelope() -> ObservadorOperationalEnvelope;
        pub fn ObservadorPrimordial_IsEnvelopeValid(
            envelope: *const ObservadorOperationalEnvelope,
        ) -> bool;
        pub fn ObservadorPrimordial_ValidateEnvelopeInput(
            envelope: *const ObservadorOperationalEnvelope,
            state: *const CoherenceState,
            time_ms: f64,
            has_prev_time: bool,
            prev_time_ms: f64,
        ) -> bool;
        pub fn ObservadorPrimordial_Init(obs: *mut PrimordialState);
        pub fn ObservadorPrimordial_InitWithEnvelope(
            obs: *mut PrimordialState,
            envelope: *const ObservadorOperationalEnvelope,
        ) -> bool;
        pub fn ObservadorPrimordial_Observe(
            obs: *mut PrimordialState,
            state: *const CoherenceState,
            time_ms: f64,
        ) -> bool;
        pub fn ObservadorPrimordial_IsAwake(obs: *const PrimordialState) -> bool;
        pub fn ObservadorPrimordial_GetStats(
            obs: *const PrimordialState,
            obs_count: *mut u32,
            awake_count: *mut u32,
            asleep_count: *mut u32,
            total_awake_time: *mut f64,
            last_coherence: *mut f64,
            is_awake: *mut bool,
        );
        pub fn ObservadorPrimordial_GetAwakeFraction(
            obs: *const PrimordialState,
            total_time_ms: f64,
        ) -> f64;
        pub fn ObservadorPrimordial_IsSustainedAwake(obs: *const PrimordialState) -> bool;
        pub fn ObservadorPrimordial_Cycle(
            obs: *mut PrimordialState,
            state: CoherenceState,
            time_ms: f64,
            veto_cb: Option<SafetyVetoCallback>,
            veto_ctx: *mut c_void,
        ) -> CoherenceState;
        pub fn ObservadorPrimordial_ExportToProtocol(
            obs: *const PrimordialState,
            buffer: *mut c_char,
            size: u32,
        ) -> u32;

        // safety_kernel_session.c
        pub fn SafetyKernelSession_Size() -> usize;
        pub fn SafetyKernelSession_Init(
            session: *mut SafetyKernelSessionRaw,
            target_ratio: f64,
            tolerance: f64,
            init_coh: *mut CoherenceState,
        );
        pub fn SafetyKernelSession_Step(
            session: *mut SafetyKernelSessionRaw,
            state: CoherenceState,
            time_ms: f64,
            dt_us: u32,
        ) -> SafetyStepResult;
        pub fn SafetyKernelSession_IsWatchdogTripped(
            session: *const SafetyKernelSessionRaw,
        ) -> bool;
        pub fn SafetyKernelSession_IsAwake(session: *const SafetyKernelSessionRaw) -> bool;
        pub fn SafetyKernelSession_GetVetoCount(session: *const SafetyKernelSessionRaw) -> u64;
        pub fn SafetyKernelSession_GetMeasurementCount(
            session: *const SafetyKernelSessionRaw,
        ) -> u64;

        // metatron_unitary_kernel.c
        pub fn metatron_cube_init(cube: *mut MetatronCube, dt: f64, gamma_b: f64) -> bool;
        pub fn metatron_place_unit_state(cube: *mut MetatronCube, first_mag: f64) -> bool;
        pub fn metatron_cube_evolve(cube: *mut MetatronCube, steps: u32) -> bool;
        pub fn metatron_cube_handover(cube: *const MetatronCube) -> f64;
        pub fn metatron_cube_norm(cube: *const MetatronCube) -> f64;
        pub fn metatron_cube_steps(cube: *const MetatronCube) -> u32;
        pub fn metatron_cube_to_coherence(cube: *const MetatronCube) -> CoherenceState;
    }
}

/// Wrapper Rust seguro para o kernel `zeno_veto.c`.
pub struct ZenoKernel {
    state: Box<ZenoState>,
}

impl ZenoKernel {
    /// Inicializa o mecanismo Zeno sobre o estado de coerência informado.
    pub fn new(target_ratio: f64, tolerance: f64, coh: &mut CoherenceState) -> Self {
        let mut state = Box::new(ZenoState {
            phi_c: 0.0,
            phi_delta: 0.0,
            ratio: 0.0,
            measurement_count: AtomicU64::new(0),
            veto_count: AtomicU64::new(0),
            target_ratio: 0.0,
            tolerance: 0.0,
            stabilization_rate: 0.0,
            watchdog_tripped: AtomicBool::new(false),
            consecutive_vetos: 0,
            window_cycles: 0,
            window_vetos: 0,
            watchdog_strikes: 0,
            is_processing: 0,
            seq: 0,
            ratio_history: [0.0; ZENO_MAX_VETO_HISTORY],
            history_ptr: 0,
        });
        unsafe {
            ffi::Zeno_Init(state.as_mut(), target_ratio, tolerance, coh);
        }
        Self { state }
    }

    /// Executa uma medição Zeno com intervalo `dt_us` (em microssegundos).
    /// Retorna `true` se o veto foi acionado.
    pub fn measure(&mut self, coh: &mut CoherenceState, dt_us: u32) -> bool {
        unsafe { ffi::Zeno_Measure(self.state.as_mut(), coh, dt_us) }
    }

    /// Executa `total_cycles` ciclos consecutivos preservando limiares configurados e estado do watchdog.
    /// Retorna `true` se o watchdog não disparou.
    pub fn run_cycles(&mut self, coh: &mut CoherenceState, total_cycles: u32, dt_us: u32) -> bool {
        unsafe { ffi::Zeno_ContinueCycles(self.state.as_mut(), coh, total_cycles, dt_us) }
    }

    /// Retorna a taxa de estabilização atual.
    pub fn stabilization_rate(&self) -> f64 {
        unsafe { ffi::Zeno_GetStabilizationRate(self.state.as_ref()) }
    }

    /// Retorna a taxa de veto na janela informada.
    pub fn veto_rate(&self, window_size: u32) -> f64 {
        unsafe { ffi::Zeno_GetVetoRate(self.state.as_ref(), window_size) }
    }

    /// Indica se o sistema permanece no regime Zeno estável.
    pub fn is_in_zeno_regime(&self, coh: &CoherenceState) -> bool {
        unsafe { ffi::Zeno_IsInZenoRegime(self.state.as_ref(), coh) }
    }

    /// Total de medições realizadas.
    pub fn measurement_count(&self) -> u64 {
        self.state.measurement_count.load(Ordering::Relaxed)
    }

    /// Total de vetos acionados.
    pub fn veto_count(&self) -> u64 {
        self.state.veto_count.load(Ordering::Relaxed)
    }

    /// Indica se o watchdog persistente (Z5) foi disparado.
    pub fn watchdog_tripped(&self) -> bool {
        self.state.watchdog_tripped.load(Ordering::Relaxed)
    }
}

/// Wrapper Rust seguro para a sessão unificada fail-closed (`safety_kernel_session.c`).
pub struct SafetyKernelSession {
    raw: Box<SafetyKernelSessionRaw>,
}

impl SafetyKernelSession {
    /// Inicializa uma sessão unificada fail-closed (Observador + Zeno) com limiares configurados.
    pub fn new(target_ratio: f64, tolerance: f64) -> Self {
        let c_size = unsafe { ffi::SafetyKernelSession_Size() };
        assert_eq!(
            std::mem::size_of::<SafetyKernelSessionRaw>(),
            c_size,
            "divergência de ABI entre SafetyKernelSessionRaw e SafetyKernelSession C"
        );
        let mut raw = Box::new(SafetyKernelSessionRaw {
            observer: PrimordialState {
                observation_count: 0,
                awake_count: 0,
                asleep_count: 0,
                total_awake_time: 0.0,
                last_coherence: 0.0,
                last_awake_start: f64::NAN,
                last_valid_time_ms: f64::NAN,
                is_awake: false,
                was_awake: false,
                has_valid_time: false,
                is_processing: 0,
                seq: 0,
                envelope: ObservadorOperationalEnvelope::canonical_default(),
                history: [ObservadorHistoryEntry {
                    time: 0.0,
                    phi_c: 0.0,
                    phi_delta: 0.0,
                    ratio: 0.0,
                    is_awake: false,
                }; OBSERVADOR_MAX_HISTORY],
                history_ptr: 0,
            },
            zeno: ZenoState {
                phi_c: 0.0,
                phi_delta: 0.0,
                ratio: 0.0,
                measurement_count: AtomicU64::new(0),
                veto_count: AtomicU64::new(0),
                target_ratio: 0.0,
                tolerance: 0.0,
                stabilization_rate: 0.0,
                watchdog_tripped: AtomicBool::new(false),
                consecutive_vetos: 0,
                window_cycles: 0,
                window_vetos: 0,
                watchdog_strikes: 0,
                is_processing: 0,
                seq: 0,
                ratio_history: [0.0; ZENO_MAX_VETO_HISTORY],
                history_ptr: 0,
            },
            is_processing: AtomicBool::new(false),
            initialized: AtomicBool::new(false),
        });
        unsafe {
            ffi::SafetyKernelSession_Init(
                raw.as_mut(),
                target_ratio,
                tolerance,
                std::ptr::null_mut(),
            );
        }
        Self { raw }
    }

    /// Inicializa uma sessão unificada fail-closed com envelope operacional customizado
    /// para o Observador Primordial. Retorna `Err` se o envelope for inválido.
    pub fn with_observer_envelope(
        target_ratio: f64,
        tolerance: f64,
        envelope: ObservadorOperationalEnvelope,
    ) -> Result<Self, &'static str> {
        if !envelope.is_valid() {
            return Err("envelope operacional do Observador Primordial inválido");
        }
        let mut session = Self::new(target_ratio, tolerance);
        let ok = unsafe {
            ffi::ObservadorPrimordial_InitWithEnvelope(&mut session.raw.observer, &envelope)
        };
        if !ok {
            return Err("falha ao inicializar Observador Primordial com envelope customizado");
        }
        Ok(session)
    }

    /// Executa um passo unificado da sessão protegido por trava única e watchdog persistente.
    pub fn step(&mut self, state: CoherenceState, time_ms: f64, dt_us: u32) -> SafetyStepResult {
        unsafe { ffi::SafetyKernelSession_Step(self.raw.as_mut(), state, time_ms, dt_us) }
    }

    /// Indica se o watchdog persistente da sessão foi disparado.
    pub fn is_watchdog_tripped(&self) -> bool {
        unsafe { ffi::SafetyKernelSession_IsWatchdogTripped(self.raw.as_ref()) }
    }

    /// Indica se o observador da sessão está desperto.
    pub fn is_awake(&self) -> bool {
        unsafe { ffi::SafetyKernelSession_IsAwake(self.raw.as_ref()) }
    }

    /// Retorna o total de vetos registrados na sessão.
    pub fn veto_count(&self) -> u64 {
        unsafe { ffi::SafetyKernelSession_GetVetoCount(self.raw.as_ref()) }
    }

    /// Retorna o total de medições registradas na sessão.
    pub fn measurement_count(&self) -> u64 {
        unsafe { ffi::SafetyKernelSession_GetMeasurementCount(self.raw.as_ref()) }
    }
}

/// Estatísticas agregadas do Observador Primordial.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObservadorStats {
    pub observation_count: u32,
    pub awake_count: u32,
    pub asleep_count: u32,
    pub total_awake_time: f64,
    pub last_coherence: f64,
    pub is_awake: bool,
}

/// Wrapper Rust seguro para o kernel `observador_primordial.c`.
pub struct PrimordialObserver {
    state: Box<PrimordialState>,
}

impl Default for PrimordialObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl PrimordialObserver {
    /// Cria e inicializa uma instância reentrante do Observador Primordial.
    pub fn new() -> Self {
        let mut state = Box::new(PrimordialState {
            observation_count: 0,
            awake_count: 0,
            asleep_count: 0,
            total_awake_time: 0.0,
            last_coherence: 0.0,
            last_awake_start: f64::NAN,
            last_valid_time_ms: f64::NAN,
            is_awake: false,
            was_awake: false,
            has_valid_time: false,
            is_processing: 0,
            seq: 0,
            envelope: ObservadorOperationalEnvelope::canonical_default(),
            history: [ObservadorHistoryEntry {
                time: 0.0,
                phi_c: 0.0,
                phi_delta: 0.0,
                ratio: 0.0,
                is_awake: false,
            }; OBSERVADOR_MAX_HISTORY],
            history_ptr: 0,
        });
        unsafe {
            ffi::ObservadorPrimordial_Init(state.as_mut());
        }
        Self { state }
    }

    /// Cria e inicializa uma instância reentrante do Observador Primordial
    /// com envelope operacional customizado (fail-closed se inválido).
    pub fn with_envelope(envelope: ObservadorOperationalEnvelope) -> Result<Self, &'static str> {
        if !envelope.is_valid() {
            return Err("envelope operacional do Observador Primordial inválido");
        }
        let mut state = Box::new(PrimordialState {
            observation_count: 0,
            awake_count: 0,
            asleep_count: 0,
            total_awake_time: 0.0,
            last_coherence: 0.0,
            last_awake_start: f64::NAN,
            last_valid_time_ms: f64::NAN,
            is_awake: false,
            was_awake: false,
            has_valid_time: false,
            is_processing: 0,
            seq: 0,
            envelope,
            history: [ObservadorHistoryEntry {
                time: 0.0,
                phi_c: 0.0,
                phi_delta: 0.0,
                ratio: 0.0,
                is_awake: false,
            }; OBSERVADOR_MAX_HISTORY],
            history_ptr: 0,
        });
        let ok = unsafe { ffi::ObservadorPrimordial_InitWithEnvelope(state.as_mut(), &envelope) };
        if !ok {
            return Err("falha ao inicializar Observador Primordial com envelope customizado");
        }
        Ok(Self { state })
    }

    /// Observa o estado de coerência no instante `time_ms` e retorna `true` se desperto.
    pub fn observe(&mut self, state: &CoherenceState, time_ms: f64) -> bool {
        unsafe { ffi::ObservadorPrimordial_Observe(self.state.as_mut(), state, time_ms) }
    }

    /// Executa um ciclo completo de observação com política fail-closed (sem callback de veto).
    pub fn cycle(&mut self, state: CoherenceState, time_ms: f64) -> (CoherenceState, bool) {
        let out = unsafe {
            ffi::ObservadorPrimordial_Cycle(
                self.state.as_mut(),
                state,
                time_ms,
                None,
                std::ptr::null_mut(),
            )
        };
        (out, self.is_awake())
    }

    /// Indica se o observador está atualmente desperto.
    pub fn is_awake(&self) -> bool {
        unsafe { ffi::ObservadorPrimordial_IsAwake(self.state.as_ref()) }
    }

    /// Indica se o observador alcançou estado desperto sustentado.
    pub fn is_sustained_awake(&self) -> bool {
        unsafe { ffi::ObservadorPrimordial_IsSustainedAwake(self.state.as_ref()) }
    }

    /// Retorna estatísticas acumuladas de observação.
    pub fn stats(&self) -> ObservadorStats {
        let mut obs_count = 0u32;
        let mut awake_count = 0u32;
        let mut asleep_count = 0u32;
        let mut total_awake_time = 0.0f64;
        let mut last_coherence = 0.0f64;
        let mut is_awake = false;
        unsafe {
            ffi::ObservadorPrimordial_GetStats(
                self.state.as_ref(),
                &mut obs_count,
                &mut awake_count,
                &mut asleep_count,
                &mut total_awake_time,
                &mut last_coherence,
                &mut is_awake,
            );
        }
        ObservadorStats {
            observation_count: obs_count,
            awake_count,
            asleep_count,
            total_awake_time,
            last_coherence,
            is_awake,
        }
    }
}

/// Wrapper Rust seguro para o kernel `metatron_unitary_kernel.c`.
pub struct MetatronKernel {
    cube: Box<MetatronCube>,
}

impl MetatronKernel {
    /// Inicializa o Cubo de Metatron para passo temporal `dt > 0` e campo `gamma_b > 0`.
    pub fn new(dt: f64, gamma_b: f64) -> Result<Self, &'static str> {
        if !(dt.is_finite() && dt > 0.0) {
            return Err("dt deve ser finito e estritamente positivo");
        }
        if !(gamma_b.is_finite() && gamma_b > 0.0) {
            return Err("gamma_b deve ser finito e estritamente positivo");
        }
        let mut cube = Box::new(MetatronCube {
            u: [[CComplex64::default(); METATRON_DIM]; METATRON_DIM],
            psi: [CComplex64::default(); METATRON_DIM],
            dt: 0.0,
            gamma_b: 0.0,
            handover: 0.0,
            norm: 0.0,
            steps: 0,
            initialized: false,
        });
        let ok = unsafe { ffi::metatron_cube_init(cube.as_mut(), dt, gamma_b) };
        if !ok || !cube.initialized {
            return Err("falha na inicialização numérica do Cubo de Metatron");
        }
        Ok(Self { cube })
    }

    /// Posiciona um estado unitário com amplitude inicial `first_mag` em `[0.0, 1.0]`.
    pub fn place_unit_state(&mut self, first_mag: f64) -> Result<(), &'static str> {
        if !(first_mag.is_finite() && (0.0..=1.0).contains(&first_mag)) {
            return Err("first_mag deve ser finito e estar em [0.0, 1.0]");
        }
        let ok = unsafe { ffi::metatron_place_unit_state(self.cube.as_mut(), first_mag) };
        if !ok {
            return Err("falha ao posicionar estado unitário no Cubo de Metatron");
        }
        Ok(())
    }

    /// Evolui o estado unitário por `steps` passos discretos.
    pub fn evolve(&mut self, steps: u32) {
        let _ = unsafe { ffi::metatron_cube_evolve(self.cube.as_mut(), steps) };
    }

    /// Retorna o handover `|psi[0]|^2`.
    pub fn handover(&self) -> f64 {
        unsafe { ffi::metatron_cube_handover(self.cube.as_ref()) }
    }

    /// Retorna a norma quadrada `|psi|^2` (conservada em ~1.0 pela evolução unitária).
    pub fn norm(&self) -> f64 {
        unsafe { ffi::metatron_cube_norm(self.cube.as_ref()) }
    }

    /// Retorna o número acumulado de passos.
    pub fn steps(&self) -> u32 {
        unsafe { ffi::metatron_cube_steps(self.cube.as_ref()) }
    }

    /// Retorna a matriz unitária de Cayley `U` (`13x13`) calculada pelo kernel C.
    pub fn unitary_matrix(&self) -> &[[CComplex64; METATRON_DIM]; METATRON_DIM] {
        &self.cube.u
    }

    /// Retorna o vetor de estado complexo atual `psi` (`13` componentes).
    pub fn state_vector(&self) -> &[CComplex64; METATRON_DIM] {
        &self.cube.psi
    }

    /// Projeta o estado do Cubo de Metatron para o contrato `CoherenceState`.
    pub fn to_coherence(&self) -> CoherenceState {
        unsafe { ffi::metatron_cube_to_coherence(self.cube.as_ref()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_struct_sizes_match_abi() {
        assert_eq!(std::mem::size_of::<CoherenceState>(), 32);
        assert_eq!(std::mem::size_of::<ZenoState>(), 8104);
        assert_eq!(std::mem::size_of::<PrimordialState>(), 41072);
        assert_eq!(std::mem::align_of::<PrimordialState>(), 8);
        assert_eq!(std::mem::size_of::<MetatronCube>(), 2952);
        assert_eq!(std::mem::size_of::<SafetyKernelSessionRaw>(), unsafe {
            ffi::SafetyKernelSession_Size()
        });
    }

    #[test]
    fn zeno_veto_initializes_measures_and_triggers_veto_on_low_coherence() {
        let mut coh = CoherenceState::normalized(0.70);
        let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        assert!(!zeno.is_in_zeno_regime(&coh));

        // Medição rápida sem veto
        let vetoed = zeno.measure(&mut coh, 1);
        assert!(!vetoed);
        assert_eq!(zeno.measurement_count(), 1);

        // Queda abrupta de coerência deve disparar veto e restaurar estado
        coh = CoherenceState::normalized(0.30);
        let vetoed_low = zeno.measure(&mut coh, 1);
        assert!(vetoed_low);
        assert!(coh.ratio >= ZENO_TARGET_RATIO);
        assert_eq!(zeno.veto_count(), 1);

        // Ciclos estáveis suficientes sem decaimento excessivo colocam o kernel no regime Zeno
        let healthy = zeno.run_cycles(&mut coh, 120, 0);
        assert!(healthy);
        assert!(zeno.stabilization_rate() > 0.90);
        assert!(zeno.is_in_zeno_regime(&coh));
    }

    #[test]
    fn zeno_veto_fail_closed_on_nan() {
        let mut coh = CoherenceState::normalized(0.75);
        let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        coh.phi_c = f64::NAN;
        let vetoed = zeno.measure(&mut coh, 1);
        assert!(vetoed);
        assert!(coh.ratio.is_finite());
        assert!(coh.ratio >= ZENO_TARGET_RATIO);
    }

    #[test]
    fn observador_primordial_observes_and_enforces_fail_closed_cycle() {
        let mut obs = PrimordialObserver::new();
        assert!(!obs.is_awake());

        let high = CoherenceState::normalized(0.75);
        assert!(obs.observe(&high, 10.0));
        assert!(obs.is_awake());
        assert_eq!(obs.stats().awake_count, 1);

        let low = CoherenceState::normalized(0.20);
        let (out, awake) = obs.cycle(low, 20.0);
        assert!(!awake);
        assert_eq!(out.ratio, 0.0);
        assert_eq!(out.entropy, 1.0);
    }

    #[test]
    fn metatron_unitary_kernel_preserves_norm_and_bridges_to_observer() {
        assert!(METATRON_UNITARY_TOLERANCE.is_valid());
        let mut cube = MetatronKernel::new(0.05, 1.0).expect("parâmetros válidos");
        cube.place_unit_state(0.9).expect("magnitude válida");
        assert!((cube.norm() - 1.0).abs() <= METATRON_UNITARY_TOLERANCE.placement_max_err);
        assert!((cube.handover() - 0.9).abs() <= METATRON_UNITARY_TOLERANCE.placement_max_err);

        cube.evolve(25);
        assert_eq!(cube.steps(), 25);
        assert!((cube.norm() - 1.0).abs() <= METATRON_UNITARY_TOLERANCE.norm_max_err);
        assert!((0.0..=1.0).contains(&cube.handover()));

        let coh = cube.to_coherence();
        assert!(coh.ratio.is_finite());
        assert!((0.0..=1.0).contains(&coh.ratio));

        let mut obs = PrimordialObserver::new();
        let _ = obs.observe(&coh, 1.0);
        assert_eq!(obs.stats().observation_count, 1);
    }

    #[test]
    fn primordial_observer_enforces_custom_strict_envelope_in_observe_and_cycle() {
        let mut strict = ObservadorOperationalEnvelope::canonical_default();
        strict.max_dt_ms = 5.0;
        strict.min_coherence_ratio = 0.75;
        assert!(strict.is_valid());

        // Envelopes inválidos são rejeitados fail-closed na inicialização
        let mut invalid = strict;
        invalid.min_dt_ms = 0.0;
        assert!(PrimordialObserver::with_envelope(invalid).is_err());
        assert!(SafetyKernelSession::with_observer_envelope(
            ZENO_TARGET_RATIO,
            ZENO_TOLERANCE,
            invalid
        )
        .is_err());

        let mid = CoherenceState::normalized(0.70);
        let strong = CoherenceState::normalized(0.80);

        // 1. PrimordialObserver::observe aplica min_coherence_ratio = 0.75 e max_dt_ms = 5.0
        let mut obs = PrimordialObserver::with_envelope(strict).expect("envelope estrito válido");
        assert!(!obs.observe(&mid, 10.0));
        assert!(!obs.is_awake());
        assert_eq!(obs.stats().last_coherence, 0.0);

        assert!(obs.observe(&strong, 14.0));
        assert!(obs.is_awake());

        assert!(!obs.observe(&strong, 20.0));
        assert!(!obs.is_awake());
        assert_eq!(obs.stats().last_coherence, 0.0);

        // 2. PrimordialObserver::cycle falha fechado para ratio < 0.75 e dt_ms > 5.0
        let mut obs_cycle =
            PrimordialObserver::with_envelope(strict).expect("envelope estrito válido");
        let (out_mid, awake_mid) = obs_cycle.cycle(mid, 10.0);
        assert!(!awake_mid);
        assert_eq!(out_mid.ratio, 0.0);
        assert_eq!(out_mid.entropy, 1.0);

        let (out_ok, awake_ok) = obs_cycle.cycle(strong, 14.0);
        assert!(awake_ok);
        assert_eq!(out_ok.ratio, 0.80);

        let (out_stale, awake_stale) = obs_cycle.cycle(strong, 20.0);
        assert!(!awake_stale);
        assert_eq!(out_stale.ratio, 0.0);
        assert_eq!(out_stale.entropy, 1.0);

        // 3. SafetyKernelSession::step aplica o envelope estrito configurado na instância
        let mut session =
            SafetyKernelSession::with_observer_envelope(ZENO_TARGET_RATIO, ZENO_TOLERANCE, strict)
                .expect("sessão com envelope estrito válido");

        let step_mid = session.step(mid, 10.0, 0);
        assert_eq!(step_mid.status, SafetyStepStatus::VetoFailed);
        assert!(step_mid.halted);
        assert!(!step_mid.is_awake);
        assert_eq!(step_mid.state.ratio, 0.0);
        assert_eq!(step_mid.state.entropy, 1.0);

        let step_ok = session.step(strong, 14.0, 0);
        assert_eq!(step_ok.status, SafetyStepStatus::Ok);
        assert!(!step_ok.halted);
        assert!(step_ok.is_awake);
        assert_eq!(step_ok.state.ratio, 0.80);

        let step_stale = session.step(strong, 20.0, 0);
        assert_eq!(step_stale.status, SafetyStepStatus::VetoFailed);
        assert!(step_stale.halted);
        assert!(!step_stale.is_awake);
        assert_eq!(step_stale.state.ratio, 0.0);
        assert_eq!(step_stale.state.entropy, 1.0);
    }

    #[test]
    fn safety_kernel_session_rejects_two_step_clock_rewind_and_recovers_after_nan_in_custom_envelope(
    ) {
        let strong = CoherenceState::normalized(0.85);

        // 1. Tentativa de retrocesso do relógio em 2 passos não pode burlar monotonicidade
        let default_env = ObservadorOperationalEnvelope::canonical_default();
        let mut session = SafetyKernelSession::with_observer_envelope(
            ZENO_TARGET_RATIO,
            ZENO_TOLERANCE,
            default_env,
        )
        .expect("sessão com envelope padrão válido");

        let s1 = session.step(strong, 1000.0, 0);
        assert_eq!(s1.status, SafetyStepStatus::Ok);
        assert!(!s1.halted);
        assert!(s1.is_awake);

        let s2 = session.step(strong, 5.0, 0);
        assert_eq!(s2.status, SafetyStepStatus::VetoFailed);
        assert!(s2.halted);
        assert!(!s2.is_awake);
        assert_eq!(s2.state.ratio, 0.0);
        assert_eq!(s2.state.entropy, 1.0);

        let s3 = session.step(strong, 10.0, 0);
        assert_eq!(s3.status, SafetyStepStatus::VetoFailed);
        assert!(s3.halted);
        assert!(!s3.is_awake);
        assert_eq!(s3.state.ratio, 0.0);
        assert_eq!(s3.state.entropy, 1.0);

        let s4 = session.step(strong, 1010.0, 0);
        assert_eq!(s4.status, SafetyStepStatus::Ok);
        assert!(!s4.halted);
        assert!(s4.is_awake);
        assert_eq!(s4.state.ratio, 0.85);

        // 2. Envelope customizado com min_time_ms = 100.0 recupera após timestamp NaN
        let mut custom_env = ObservadorOperationalEnvelope::canonical_default();
        custom_env.min_time_ms = 100.0;
        let mut custom_session = SafetyKernelSession::with_observer_envelope(
            ZENO_TARGET_RATIO,
            ZENO_TOLERANCE,
            custom_env,
        )
        .expect("sessão com envelope customizado válido");

        let c1 = custom_session.step(strong, 500.0, 0);
        assert_eq!(c1.status, SafetyStepStatus::Ok);
        assert!(!c1.halted);
        assert!(c1.is_awake);

        let c2 = custom_session.step(strong, f64::NAN, 0);
        assert_eq!(c2.status, SafetyStepStatus::VetoFailed);
        assert!(c2.halted);
        assert!(!c2.is_awake);
        assert_eq!(c2.state.ratio, 0.0);
        assert_eq!(c2.state.entropy, 1.0);

        let c3 = custom_session.step(strong, 510.0, 0);
        assert_eq!(c3.status, SafetyStepStatus::Ok);
        assert!(!c3.halted);
        assert!(c3.is_awake);
        assert_eq!(c3.state.ratio, 0.85);
    }
}
