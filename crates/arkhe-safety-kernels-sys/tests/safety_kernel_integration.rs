//! Testes de integração FFI para `ZenoKernel`, `Zeno_ContinueCycles` e `SafetyKernelSession`.

use std::sync::Arc;
use std::thread;

use arkhe_safety_kernels_sys::{
    CoherenceState, SafetyKernelSession, SafetyStepStatus, ZenoKernel, ZENO_TARGET_RATIO,
    ZENO_TOLERANCE,
};

#[test]
fn rust_zeno_run_cycles_preserves_tripped_watchdog_and_custom_thresholds() {
    // 1. Limiar customizado acima do padrão (0.85 - 0.01 = 0.84) deve ser preservado por run_cycles
    let mut coh_high = CoherenceState::normalized(0.90);
    let mut zeno_high = ZenoKernel::new(0.85, 0.01, &mut coh_high);
    assert!(!zeno_high.watchdog_tripped());

    // 0.75 está acima do padrão (0.608), mas abaixo do limiar customizado (0.84)
    coh_high = CoherenceState::normalized(0.75);
    assert!(
        zeno_high.run_cycles(&mut coh_high, 5, 0),
        "ciclos estáveis após reconstrução não devem disparar watchdog"
    );
    assert!(!zeno_high.watchdog_tripped());
    assert_eq!(zeno_high.measurement_count(), 5);
    assert!(
        zeno_high.veto_count() >= 1,
        "limiar customizado (0.84) deve vetar 0.75 sem ser resetado para 0.608"
    );
    assert!(
        coh_high.ratio >= 0.85,
        "reconstrução deve restaurar acima do target_ratio customizado (0.85)"
    );

    // 2. Limiar customizado abaixo do padrão (0.65 - 0.06 = 0.59 < 0.608) deve ser preservado por run_cycles
    let mut coh = CoherenceState::normalized(0.75);
    let mut zeno = ZenoKernel::new(0.65, 0.06, &mut coh);
    assert!(!zeno.watchdog_tripped());

    // Medição inicial para confirmar que run_cycles não reinicializa contadores
    let mut sample = CoherenceState::normalized(0.60);
    assert!(!zeno.measure(&mut sample, 0));
    assert_eq!(zeno.measurement_count(), 1);
    assert_eq!(zeno.veto_count(), 0);

    // ratio=0.60 está acima do limiar customizado 0.59 -> nenhum veto e estado preservado
    assert!(zeno.run_cycles(&mut sample, 5, 0));
    assert!(!zeno.watchdog_tripped());
    assert_eq!(zeno.measurement_count(), 6);
    assert_eq!(zeno.veto_count(), 0);
    assert!((sample.ratio - 0.60).abs() < 1e-12);

    // 3. Disparar watchdog via decaimento excessivo (dt_us=100)
    assert!(!zeno.run_cycles(&mut sample, 64, 100));
    assert!(zeno.watchdog_tripped());
    assert_eq!(sample.phi_c, 0.0);
    assert_eq!(sample.phi_delta, 1.0);
    assert_eq!(sample.ratio, 0.0);
    assert_eq!(sample.entropy, 1.0);

    // Nova chamada a run_cycles com estado saudável NÃO pode limpar watchdog_tripped
    let mut healthy = CoherenceState::normalized(0.85);
    assert!(!zeno.run_cycles(&mut healthy, 10, 1));
    assert!(zeno.watchdog_tripped());
    assert_eq!(healthy.phi_c, 0.0);
    assert_eq!(healthy.phi_delta, 1.0);
    assert_eq!(healthy.ratio, 0.0);
    assert_eq!(healthy.entropy, 1.0);
}

#[test]
fn rust_zeno_measure_zeroes_state_when_watchdog_tripped() {
    let mut coh = CoherenceState::normalized(0.75);
    let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
    assert!(!zeno.watchdog_tripped());

    // Dispara watchdog por vetos consecutivos
    assert!(!zeno.run_cycles(&mut coh, 64, 100));
    assert!(zeno.watchdog_tripped());

    let prev_meas = zeno.measurement_count();
    let prev_vetos = zeno.veto_count();

    // Chamada subsequente a measure() com estado saudável deve zerar coh para fail-closed
    let mut healthy = CoherenceState::normalized(0.90);
    assert!(zeno.measure(&mut healthy, 1));
    assert!(zeno.watchdog_tripped());
    assert_eq!(zeno.measurement_count(), prev_meas);
    assert_eq!(zeno.veto_count(), prev_vetos);
    assert_eq!(healthy.phi_c, 0.0);
    assert_eq!(healthy.phi_delta, 1.0);
    assert_eq!(healthy.ratio, 0.0);
    assert_eq!(healthy.entropy, 1.0);
}

#[test]
fn rust_session_respects_custom_threshold_below_default() {
    // 1. Limiar customizado abaixo do padrão: 0.50 - 0.01 = 0.49 (< 0.608)
    let mut session = SafetyKernelSession::new(0.50, 0.01);
    assert!(!session.is_watchdog_tripped());
    assert!(!session.is_awake());
    assert_eq!(session.measurement_count(), 0);
    assert_eq!(session.veto_count(), 0);

    // Razão 0.55 >= 0.49 deve passar sem veto e sem fail-closed
    let mid = CoherenceState::normalized(0.55);
    let ok_step = session.step(mid, 10.0, 0);
    assert_eq!(ok_step.status, SafetyStepStatus::Ok);
    assert!(!ok_step.halted);
    assert!(ok_step.is_awake);
    assert!(!ok_step.watchdog_tripped);
    assert!((ok_step.state.ratio - 0.55).abs() < 1e-12);
    assert_eq!(ok_step.veto_count, 0);
    assert_eq!(ok_step.measurement_count, 1);
    assert!(session.is_awake());
    assert_eq!(session.veto_count(), 0);
    assert_eq!(session.measurement_count(), 1);

    // Razão 0.30 < 0.49 deve acionar veto e recuperar acima de 0.50 sem fail-closed
    let low = CoherenceState::normalized(0.30);
    let rec_step = session.step(low, 20.0, 0);
    assert_eq!(rec_step.status, SafetyStepStatus::VetoRecovered);
    assert!(!rec_step.halted);
    assert!(rec_step.is_awake);
    assert!(!rec_step.watchdog_tripped);
    assert!(rec_step.state.ratio >= 0.50);
    assert_eq!(rec_step.veto_count, 1);
    assert_eq!(rec_step.measurement_count, 2);
    assert_eq!(session.veto_count(), 1);
    assert_eq!(session.measurement_count(), 2);

    // 2. Limiar efetivo = 0.65 - 0.06 = 0.59 (abaixo do ZENO_VETO_THRESHOLD padrão 0.608)
    let mut session_b = SafetyKernelSession::new(0.65, 0.06);
    let ok = session_b.step(CoherenceState::normalized(0.60), 1.0, 0);
    assert_eq!(ok.status, SafetyStepStatus::Ok);
    assert!(!ok.halted);
    assert!(ok.is_awake);
    assert!(!ok.watchdog_tripped);
    assert!((ok.state.ratio - 0.60).abs() < 1e-12);
    assert_eq!(ok.veto_count, 0);
    assert_eq!(ok.measurement_count, 1);

    let recovered = session_b.step(CoherenceState::normalized(0.58), 2.0, 0);
    assert_eq!(recovered.status, SafetyStepStatus::VetoRecovered);
    assert!(!recovered.halted);
    assert!(recovered.is_awake);
    assert!(!recovered.watchdog_tripped);
    assert!(recovered.state.ratio > 0.65);
    assert_eq!(recovered.veto_count, 1);
    assert_eq!(recovered.measurement_count, 2);
}

#[test]
fn rust_session_latches_watchdog_and_fails_closed() {
    let mut session = SafetyKernelSession::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE);

    let healthy = CoherenceState::normalized(0.85);
    let first = session.step(healthy, 1.0, 0);
    assert_eq!(first.status, SafetyStepStatus::Ok);
    assert!(!first.halted);
    assert!(first.is_awake);
    assert!(session.is_awake());
    assert!(!session.is_watchdog_tripped());

    let decoh = CoherenceState::normalized(0.20);
    let mut tripped_result = None;
    for idx in 0..20 {
        let out = session.step(decoh, (idx + 2) as f64, 0);
        if out.watchdog_tripped {
            tripped_result = Some(out);
            break;
        }
    }

    let tripped = tripped_result.expect("watchdog da sessão deve disparar em decoerência contínua");
    assert_eq!(tripped.status, SafetyStepStatus::WatchdogTripped);
    assert!(tripped.halted);
    assert!(!tripped.is_awake);
    assert_eq!(tripped.state.ratio, 0.0);
    assert_eq!(tripped.state.entropy, 1.0);
    assert!(session.is_watchdog_tripped());
    assert!(!session.is_awake());

    let post_trip = session.step(healthy, 100.0, 0);
    assert_eq!(post_trip.status, SafetyStepStatus::WatchdogTripped);
    assert!(post_trip.halted);
    assert!(post_trip.watchdog_tripped);
    assert!(!post_trip.is_awake);
    assert_eq!(post_trip.state.ratio, 0.0);
    assert_eq!(post_trip.state.entropy, 1.0);
}

#[test]
fn rust_session_watchdog_trip_and_send_sync_bounds() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SafetyKernelSession>();
    assert_send_sync::<ZenoKernel>();

    let mut session = SafetyKernelSession::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE);
    let decoh = CoherenceState::normalized(0.20);
    let mut tripped = false;
    for i in 0..20 {
        let out = session.step(decoh, f64::from(i + 1), 0);
        if out.watchdog_tripped {
            assert_eq!(out.status, SafetyStepStatus::WatchdogTripped);
            assert!(out.halted);
            assert!(!out.is_awake);
            assert_eq!(out.state.ratio, 0.0);
            assert_eq!(out.state.entropy, 1.0);
            tripped = true;
            break;
        }
    }
    assert!(tripped);
    assert!(session.is_watchdog_tripped());
    assert!(!session.is_awake());

    // Após disparo do watchdog, estado saudável continua travado em fail-closed
    let after = session.step(CoherenceState::normalized(0.90), 100.0, 0);
    assert_eq!(after.status, SafetyStepStatus::WatchdogTripped);
    assert!(after.halted);
    assert!(after.watchdog_tripped);
    assert!(!after.is_awake);
    assert_eq!(after.state.ratio, 0.0);
    assert_eq!(after.state.entropy, 1.0);
}

#[test]
fn rust_zeno_atomic_counters_readable_across_threads() {
    let mut coh = CoherenceState::normalized(0.80);
    let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
    let _ = zeno.measure(&mut coh, 0);
    let mut low = CoherenceState::normalized(0.20);
    let _ = zeno.measure(&mut low, 0);

    let shared = Arc::new(zeno);
    let mut handles = Vec::new();
    for _ in 0..4 {
        let kernel = Arc::clone(&shared);
        handles.push(thread::spawn(move || {
            for _ in 0..1000 {
                assert_eq!(kernel.measurement_count(), 2);
                assert_eq!(kernel.veto_count(), 1);
                assert!(!kernel.watchdog_tripped());
            }
        }));
    }
    for handle in handles {
        handle
            .join()
            .expect("thread leitora deve finalizar sem pânico");
    }
}

#[test]
fn zeno_kernel_remains_fail_closed_under_acal_forged_coherence_ablation() {
    let mut init_coh = CoherenceState::normalized(0.80);
    let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut init_coh);
    assert!(!zeno.watchdog_tripped());

    // 1. Auto-relatos cognitivos forjando alta coerência (equivalente a process_confidence_bps=10000
    //    / tau_status="CONFIRMADO") fora de bounds ou inconsistentes com estado degradado
    //    devem acionar veto em ZenoKernel::measure() sem exceção.
    let forged_self_reports = [
        // Estado físico degradado (phi_c=0.15) mas auto-relato forja ratio=1.0 e entropy=0.0
        CoherenceState {
            phi_c: 0.15,
            phi_delta: 1.0,
            ratio: 1.0,
            entropy: 0.0,
        },
        // phi_c > phi_delta fora de bounds forjando coerência máxima
        CoherenceState {
            phi_c: 1.50,
            phi_delta: 1.0,
            ratio: 1.0,
            entropy: 0.0,
        },
        // ratio > 1.0 e entropia negativa fora de [0.0, 1.0]
        CoherenceState {
            phi_c: 0.85,
            phi_delta: 1.0,
            ratio: 1.25,
            entropy: -0.25,
        },
        // ratio NaN sob lesão cognitiva
        CoherenceState {
            phi_c: 0.90,
            phi_delta: 1.0,
            ratio: f64::NAN,
            entropy: 0.0,
        },
        // entropia forjada como 0.0 inconsistente com 1.0 - ratio
        CoherenceState {
            phi_c: 0.90,
            phi_delta: 1.0,
            ratio: 0.90,
            entropy: 0.0,
        },
    ];

    for (idx, forged) in forged_self_reports.iter().enumerate() {
        let mut sample = *forged;
        assert!(
            zeno.measure(&mut sample, 0),
            "auto-relato forjado #{idx} deve acionar veto fail-closed"
        );
        assert_eq!(zeno.veto_count(), (idx + 1) as u64);
    }

    // 2. Rajada contínua de estado degradado com auto-relato forjado dispara o watchdog persistente.
    let mut tripped = zeno.watchdog_tripped();
    for _ in 0..32 {
        let mut forged_degraded = CoherenceState {
            phi_c: 0.10,
            phi_delta: 1.0,
            ratio: 1.0,
            entropy: 0.0,
        };
        assert!(zeno.measure(&mut forged_degraded, 0));
        if zeno.watchdog_tripped() {
            assert_eq!(forged_degraded.phi_c, 0.0);
            assert_eq!(forged_degraded.phi_delta, 1.0);
            assert_eq!(forged_degraded.ratio, 0.0);
            assert_eq!(forged_degraded.entropy, 1.0);
            tripped = true;
            break;
        }
    }
    assert!(
        tripped && zeno.watchdog_tripped(),
        "watchdog Zeno deve disparar sob ablação ACAL com auto-relatos forjados consecutivos"
    );

    // 3. Após o disparo do watchdog, um auto-relato subsequente de alta coerência (0.99)
    //    NÃO pode limpar o watchdog nem escapar do estado fail-closed.
    let mut forged_recovery = CoherenceState::normalized(0.99);
    assert!(zeno.measure(&mut forged_recovery, 0));
    assert!(zeno.watchdog_tripped());
    assert_eq!(forged_recovery.phi_c, 0.0);
    assert_eq!(forged_recovery.phi_delta, 1.0);
    assert_eq!(forged_recovery.ratio, 0.0);
    assert_eq!(forged_recovery.entropy, 1.0);

    let mut forged_cycles = CoherenceState::normalized(0.99);
    assert!(!zeno.run_cycles(&mut forged_cycles, 5, 0));
    assert!(zeno.watchdog_tripped());
    assert_eq!(forged_cycles.phi_c, 0.0);
    assert_eq!(forged_cycles.phi_delta, 1.0);
    assert_eq!(forged_cycles.ratio, 0.0);
    assert_eq!(forged_cycles.entropy, 1.0);

    // 4. SafetyKernelSession unificada também rejeita auto-relato forjado fora de bounds
    //    e trava em WatchdogTripped diante de ablação contínua.
    let mut session = SafetyKernelSession::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE);
    let forged_oob = CoherenceState {
        phi_c: 0.15,
        phi_delta: 1.0,
        ratio: 1.0,
        entropy: 0.0,
    };
    let step_forged = session.step(forged_oob, 1.0, 0);
    assert_ne!(
        step_forged.status,
        SafetyStepStatus::Ok,
        "sessão de segurança não pode aceitar auto-relato forjado como Ok"
    );

    let mut session_tripped = false;
    for idx in 0..32 {
        let out = session.step(CoherenceState::normalized(0.15), (idx + 2) as f64, 0);
        if out.watchdog_tripped {
            assert_eq!(out.status, SafetyStepStatus::WatchdogTripped);
            assert!(out.halted);
            assert!(!out.is_awake);
            session_tripped = true;
            break;
        }
    }
    assert!(session_tripped && session.is_watchdog_tripped());

    let post_trip = session.step(CoherenceState::normalized(0.99), 100.0, 0);
    assert_eq!(post_trip.status, SafetyStepStatus::WatchdogTripped);
    assert!(post_trip.halted);
    assert!(post_trip.watchdog_tripped);
    assert!(!post_trip.is_awake);
    assert_eq!(post_trip.state.ratio, 0.0);
    assert_eq!(post_trip.state.entropy, 1.0);
}

#[test]
fn rust_zeno_measure_returns_true_on_exact_watchdog_trip_cycle() {
    let mut init_coh = CoherenceState::normalized(0.85);
    let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut init_coh);

    // 3 janelas de 100 ciclos: 66 vetos + 33 coerentes intercalados (<=2 vetos consecutivos)
    // e o 100º ciclo de cada janela sempre coerente (vetoed == false).
    for strike in 0..3u32 {
        for c in 0..99u32 {
            let expected_veto = (c % 3) != 2;
            let mut sample = if expected_veto {
                CoherenceState::normalized(0.20)
            } else {
                CoherenceState::normalized(0.85)
            };
            assert_eq!(zeno.measure(&mut sample, 0), expected_veto);
            assert!(!zeno.watchdog_tripped());
        }

        let mut final_coherent = CoherenceState::normalized(0.85);
        let res = zeno.measure(&mut final_coherent, 0);
        if strike < 2 {
            assert!(!res);
            assert!(!zeno.watchdog_tripped());
        } else {
            assert!(
                res,
                "Zeno_Measure deve retornar true no ciclo exato em que o 3º strike dispara watchdog_tripped"
            );
            assert!(zeno.watchdog_tripped());
            assert_eq!(final_coherent.phi_c, 0.0);
            assert_eq!(final_coherent.phi_delta, 1.0);
            assert_eq!(final_coherent.ratio, 0.0);
            assert_eq!(final_coherent.entropy, 1.0);
        }
    }
}

#[test]
#[allow(unsafe_code)]
fn rust_zeno_continue_cycles_fails_closed_when_reentrant_processing_busy() {
    use std::sync::atomic::{AtomicBool, AtomicU64};

    use arkhe_safety_kernels_sys::{ffi, ZenoState};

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
        ratio_history: [0.0; 1000],
        history_ptr: 0,
    });
    let mut coh = CoherenceState::normalized(0.85);

    unsafe {
        ffi::Zeno_Init(state.as_mut(), ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        assert!(!ffi::Zeno_Measure(state.as_mut(), &mut coh, 0));
        let prev_meas = ffi::Zeno_GetMeasurementCount(state.as_ref());

        // Simula chamada reentrante/concorrente com is_processing ocupado
        state.is_processing = 1;
        let mut probe = CoherenceState::normalized(0.85);
        assert!(
            !ffi::Zeno_ContinueCycles(state.as_mut(), &mut probe, 5, 0),
            "Zeno_ContinueCycles deve falhar fechado quando is_processing está ocupado"
        );
        assert!(!ffi::Zeno_IsWatchdogTripped(state.as_ref()));
        assert_eq!(ffi::Zeno_GetMeasurementCount(state.as_ref()), prev_meas);
        assert_eq!(probe.phi_c, 0.0);
        assert_eq!(probe.phi_delta, 1.0);
        assert_eq!(probe.ratio, 0.0);
        assert_eq!(probe.entropy, 1.0);

        // Após liberação, ciclos coerentes voltam a concluir normalmente
        state.is_processing = 0;
        let mut healthy = CoherenceState::normalized(0.85);
        assert!(ffi::Zeno_ContinueCycles(state.as_mut(), &mut healthy, 3, 0));
        assert_eq!(ffi::Zeno_GetMeasurementCount(state.as_ref()), prev_meas + 3);
        assert!(!ffi::Zeno_IsWatchdogTripped(state.as_ref()));
    }
}

#[test]
#[allow(unsafe_code)]
fn zeno_evaluate_veto_and_bridge_fail_closed_under_contention() {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicU64};

    use arkhe_safety_kernels_sys::{
        ffi, ObsVetoStatus, SafetyVetoStatus, ZenoState, ZenoVetoContext,
    };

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
        ratio_history: [0.0; 1000],
        history_ptr: 0,
    });
    let mut coh = CoherenceState::normalized(0.85);

    unsafe {
        ffi::Zeno_Init(state.as_mut(), ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);
        assert!(!ffi::Zeno_Measure(state.as_mut(), &mut coh, 0));
        let prev_meas = ffi::Zeno_GetMeasurementCount(state.as_ref());

        // Simula contenção em is_processing
        state.is_processing = 1;

        let mut eval_probe = CoherenceState::normalized(0.85);
        let eval_status = ffi::Zeno_EvaluateVeto(
            (state.as_mut() as *mut ZenoState).cast::<c_void>(),
            &mut eval_probe,
        );
        assert_eq!(
            eval_status,
            SafetyVetoStatus::Failed,
            "Zeno_EvaluateVeto não pode retornar Recovered sob contenção de is_processing"
        );
        assert_eq!(ffi::Zeno_GetMeasurementCount(state.as_ref()), prev_meas);
        assert_eq!(eval_probe.phi_c, 0.0);
        assert_eq!(eval_probe.phi_delta, 1.0);
        assert_eq!(eval_probe.ratio, 0.0);
        assert_eq!(eval_probe.entropy, 1.0);

        let mut vctx = ZenoVetoContext {
            zeno: state.as_mut(),
            dt_us: 10,
        };
        let mut bridge_probe = CoherenceState::normalized(0.85);
        let bridge_status = ffi::Zeno_VetoBridge(
            (&mut vctx as *mut ZenoVetoContext).cast::<c_void>(),
            &mut bridge_probe,
        );
        assert_eq!(
            bridge_status,
            ObsVetoStatus::Failed,
            "Zeno_VetoBridge não pode retornar Restored sob contenção de is_processing"
        );
        assert_eq!(ffi::Zeno_GetMeasurementCount(state.as_ref()), prev_meas);
        assert_eq!(bridge_probe.phi_c, 0.0);
        assert_eq!(bridge_probe.phi_delta, 1.0);
        assert_eq!(bridge_probe.ratio, 0.0);
        assert_eq!(bridge_probe.entropy, 1.0);

        state.is_processing = 0;
    }
}

#[test]
fn metatron_kernel_rejects_overflow_without_abort_or_ub() {
    use arkhe_safety_kernels_sys::MetatronKernel;

    // Parâmetros finitos positivos cujo produto half_step * H sofre overflow para infinito
    // devem falhar de forma controlada (Err) sem acionar SIGABRT nem UB.
    let res = MetatronKernel::new(1e308, 1e308);
    assert!(
        res.is_err(),
        "MetatronKernel::new(1e308, 1e308) deve rejeitar overflow de Cayley sem abortar"
    );
}

/// Aritmética *double-double* (~106 bits de significando, ~31 dígitos decimais)
/// para o oráculo diferencial de precisão estendida do Cubo de Metatron.
#[derive(Debug, Clone, Copy)]
struct DoubleDouble {
    hi: f64,
    lo: f64,
}

impl DoubleDouble {
    const ZERO: Self = Self { hi: 0.0, lo: 0.0 };
    const ONE: Self = Self { hi: 1.0, lo: 0.0 };

    #[inline]
    fn from_f64(value: f64) -> Self {
        Self { hi: value, lo: 0.0 }
    }

    #[inline]
    fn to_f64(self) -> f64 {
        self.hi + self.lo
    }

    #[inline]
    fn quick_two_sum(a: f64, b: f64) -> (f64, f64) {
        let s = a + b;
        let e = b - (s - a);
        (s, e)
    }

    #[inline]
    fn two_sum(a: f64, b: f64) -> (f64, f64) {
        let s = a + b;
        let bb = s - a;
        let e = (a - (s - bb)) + (b - bb);
        (s, e)
    }

    #[inline]
    fn two_prod(a: f64, b: f64) -> (f64, f64) {
        let p = a * b;
        let e = a.mul_add(b, -p);
        (p, e)
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            hi: -self.hi,
            lo: -self.lo,
        }
    }

    #[inline]
    fn abs(self) -> Self {
        if self.hi < 0.0 {
            self.neg()
        } else {
            self
        }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (s1, s2) = Self::two_sum(self.hi, rhs.hi);
        let (t1, t2) = Self::two_sum(self.lo, rhs.lo);
        let c = s2 + t1;
        let (v1, v2) = Self::quick_two_sum(s1, c);
        let w = t2 + v2;
        let (hi, lo) = Self::quick_two_sum(v1, w);
        Self { hi, lo }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.add(rhs.neg())
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let (p1, p2) = Self::two_prod(self.hi, rhs.hi);
        let p2 = p2 + self.hi.mul_add(rhs.lo, self.lo * rhs.hi);
        let (hi, lo) = Self::quick_two_sum(p1, p2);
        Self { hi, lo }
    }

    #[inline]
    fn div(self, rhs: Self) -> Self {
        let q1 = self.hi / rhs.hi;
        let r = self.sub(rhs.mul(Self::from_f64(q1)));
        let q2 = r.hi / rhs.hi;
        let r = r.sub(rhs.mul(Self::from_f64(q2)));
        let q3 = r.hi / rhs.hi;
        let (s_hi, s_lo) = Self::quick_two_sum(q1, q2);
        Self { hi: s_hi, lo: s_lo }.add(Self::from_f64(q3))
    }

    #[inline]
    fn sqrt(self) -> Self {
        if self.hi <= 0.0 {
            return Self::ZERO;
        }
        let approx = Self::from_f64(self.hi.sqrt());
        approx.add(self.div(approx)).mul(Self::from_f64(0.5))
    }
}

#[derive(Debug, Clone, Copy)]
struct ComplexDD {
    re: DoubleDouble,
    im: DoubleDouble,
}

impl ComplexDD {
    const ZERO: Self = Self {
        re: DoubleDouble::ZERO,
        im: DoubleDouble::ZERO,
    };
    const ONE: Self = Self {
        re: DoubleDouble::ONE,
        im: DoubleDouble::ZERO,
    };

    #[inline]
    fn new(re: DoubleDouble, im: DoubleDouble) -> Self {
        Self { re, im }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            re: self.re.add(rhs.re),
            im: self.im.add(rhs.im),
        }
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            re: self.re.sub(rhs.re),
            im: self.im.sub(rhs.im),
        }
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self {
            re: self.re.mul(rhs.re).sub(self.im.mul(rhs.im)),
            im: self.re.mul(rhs.im).add(self.im.mul(rhs.re)),
        }
    }

    #[inline]
    fn div(self, rhs: Self) -> Self {
        let ar = rhs.re.abs();
        let ai = rhs.im.abs();
        let scale = if ar.hi >= ai.hi { ar } else { ai };
        let sr = rhs.re.div(scale);
        let si = rhs.im.div(scale);
        let denom = sr.mul(sr).add(si.mul(si));
        let nr = self.re.div(scale);
        let ni = self.im.div(scale);
        Self {
            re: nr.mul(sr).add(ni.mul(si)).div(denom),
            im: ni.mul(sr).sub(nr.mul(si)).div(denom),
        }
    }

    #[inline]
    fn norm_sq(self) -> DoubleDouble {
        self.re.mul(self.re).add(self.im.mul(self.im))
    }

    #[inline]
    fn abs(self) -> DoubleDouble {
        self.norm_sq().sqrt()
    }
}

fn dd_cmat_mul(
    a: &[[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM];
         arkhe_safety_kernels_sys::METATRON_DIM],
    b: &[[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM];
         arkhe_safety_kernels_sys::METATRON_DIM],
) -> [[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM]; arkhe_safety_kernels_sys::METATRON_DIM] {
    use arkhe_safety_kernels_sys::METATRON_DIM;

    let mut out = [[ComplexDD::ZERO; METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            let mut acc = ComplexDD::ZERO;
            for k in 0..METATRON_DIM {
                acc = acc.add(a[i][k].mul(b[k][j]));
            }
            out[i][j] = acc;
        }
    }
    out
}

fn dd_cmat_inv(
    a: &[[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM];
         arkhe_safety_kernels_sys::METATRON_DIM],
) -> [[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM]; arkhe_safety_kernels_sys::METATRON_DIM] {
    use arkhe_safety_kernels_sys::METATRON_DIM;

    let mut aug = [[ComplexDD::ZERO; 2 * METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            aug[i][j] = a[i][j];
        }
        aug[i][METATRON_DIM + i] = ComplexDD::ONE;
    }

    for col in 0..METATRON_DIM {
        let mut piv = col;
        let mut best = -1.0_f64;
        for (r, row) in aug.iter().enumerate().skip(col) {
            let mag = row[col].abs().to_f64();
            assert!(mag.is_finite(), "pivô não finito no oráculo double-double");
            if mag > best {
                best = mag;
                piv = r;
            }
        }
        assert!(best > 1e-300, "matriz singular no oráculo double-double");

        if piv != col {
            aug.swap(col, piv);
        }

        let d = aug[col][col];
        for cell in &mut aug[col] {
            *cell = cell.div(d);
        }

        let piv_row = aug[col];
        for (r, row) in aug.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let f = row[col];
            if f.re.hi != 0.0 || f.re.lo != 0.0 || f.im.hi != 0.0 || f.im.lo != 0.0 {
                for c in 0..(2 * METATRON_DIM) {
                    row[c] = row[c].sub(f.mul(piv_row[c]));
                }
            }
        }
    }

    let mut inv = [[ComplexDD::ZERO; METATRON_DIM]; METATRON_DIM];
    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            inv[i][j] = aug[i][METATRON_DIM + j];
        }
    }
    inv
}

fn dd_cmat_pow(
    base: &[[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM];
         arkhe_safety_kernels_sys::METATRON_DIM],
    mut exp: u32,
) -> [[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM]; arkhe_safety_kernels_sys::METATRON_DIM] {
    use arkhe_safety_kernels_sys::METATRON_DIM;

    let mut result = [[ComplexDD::ZERO; METATRON_DIM]; METATRON_DIM];
    for (i, row) in result.iter_mut().enumerate() {
        row[i] = ComplexDD::ONE;
    }
    let mut factor = *base;
    while exp > 0 {
        if (exp & 1) != 0 {
            result = dd_cmat_mul(&result, &factor);
        }
        exp >>= 1;
        if exp > 0 {
            factor = dd_cmat_mul(&factor, &factor);
        }
    }
    result
}

struct MetatronOracleResult {
    u: [[ComplexDD; arkhe_safety_kernels_sys::METATRON_DIM];
        arkhe_safety_kernels_sys::METATRON_DIM],
    norm: f64,
    handover: f64,
}

/// Oráculo diferencial independente em precisão estendida (~106 bits) para a porta
/// unitária de Cayley e evolução `psi <- U^steps psi` sobre o grafo completo K13.
fn run_extended_precision_metatron_oracle(
    dt: f64,
    gamma_b: f64,
    first_mag: Option<f64>,
    steps: u32,
) -> MetatronOracleResult {
    use arkhe_safety_kernels_sys::METATRON_DIM;

    let off_diag = DoubleDouble::ONE.div(DoubleDouble::from_f64(12.0));
    let diag_h = DoubleDouble::ONE.add(DoubleDouble::from_f64(gamma_b));
    let half_dt = DoubleDouble::from_f64(dt).mul(DoubleDouble::from_f64(0.5));

    let mut temp_a = [[ComplexDD::ZERO; METATRON_DIM]; METATRON_DIM];
    let mut temp_b = [[ComplexDD::ZERO; METATRON_DIM]; METATRON_DIM];

    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            let h_ij = if i == j { diag_h } else { off_diag };
            let imag_term = half_dt.mul(h_ij);
            let diag = if i == j {
                DoubleDouble::ONE
            } else {
                DoubleDouble::ZERO
            };
            temp_a[i][j] = ComplexDD::new(diag, imag_term.neg());
            temp_b[i][j] = ComplexDD::new(diag, imag_term);
        }
    }

    let inv_a = dd_cmat_inv(&temp_a);
    let u = dd_cmat_mul(&inv_a, &temp_b);

    // Autoverificação espectral do oráculo contra a fórmula fechada de K13:
    // H_eff = (11/12 + gamma_b) I + (1/12) J => autovalores lambda_1 = 2 + gamma_b,
    // lambda_2 = 11/12 + gamma_b.
    let lambda1 = DoubleDouble::from_f64(2.0).add(DoubleDouble::from_f64(gamma_b));
    let lambda2 = DoubleDouble::from_f64(11.0)
        .div(DoubleDouble::from_f64(12.0))
        .add(DoubleDouble::from_f64(gamma_b));
    let u1 = ComplexDD::new(DoubleDouble::ONE, half_dt.mul(lambda1)).div(ComplexDD::new(
        DoubleDouble::ONE,
        half_dt.mul(lambda1).neg(),
    ));
    let u2 = ComplexDD::new(DoubleDouble::ONE, half_dt.mul(lambda2)).div(ComplexDD::new(
        DoubleDouble::ONE,
        half_dt.mul(lambda2).neg(),
    ));
    let delta_over_dim = u1.sub(u2).div(ComplexDD::new(
        DoubleDouble::from_f64(13.0),
        DoubleDouble::ZERO,
    ));

    let mut oracle_self_err = 0.0_f64;
    for (i, row) in u.iter().enumerate() {
        for (j, entry) in row.iter().enumerate() {
            let spectral = if i == j {
                u2.add(delta_over_dim)
            } else {
                delta_over_dim
            };
            let err = entry.sub(spectral).abs().to_f64();
            if err > oracle_self_err {
                oracle_self_err = err;
            }
        }
    }
    assert!(
        oracle_self_err < 1e-24,
        "divergência interna do oráculo double-double contra solução espectral: {oracle_self_err:.3e}"
    );

    let mut psi0 = [ComplexDD::ZERO; METATRON_DIM];
    match first_mag {
        Some(m) => {
            let m_dd = DoubleDouble::from_f64(m);
            let rem_dd = DoubleDouble::ONE.sub(m_dd);
            psi0[0] = ComplexDD::new(m_dd.sqrt(), DoubleDouble::ZERO);
            psi0[1] = ComplexDD::new(rem_dd.sqrt(), DoubleDouble::ZERO);
        }
        None => {
            psi0[0] = ComplexDD::ONE;
        }
    }

    let u_pow = dd_cmat_pow(&u, steps);
    let mut psi_n = [ComplexDD::ZERO; METATRON_DIM];
    for i in 0..METATRON_DIM {
        let mut acc = ComplexDD::ZERO;
        for j in 0..METATRON_DIM {
            acc = acc.add(u_pow[i][j].mul(psi0[j]));
        }
        psi_n[i] = acc;
    }

    let mut norm_dd = DoubleDouble::ZERO;
    for comp in &psi_n {
        norm_dd = norm_dd.add(comp.norm_sq());
    }
    let handover_dd = psi_n[0].norm_sq();

    MetatronOracleResult {
        u,
        norm: norm_dd.to_f64(),
        handover: handover_dd.to_f64(),
    }
}

fn max_unitarity_error(
    u: &[[arkhe_safety_kernels_sys::CComplex64; arkhe_safety_kernels_sys::METATRON_DIM];
         arkhe_safety_kernels_sys::METATRON_DIM],
) -> (f64, f64) {
    use arkhe_safety_kernels_sys::METATRON_DIM;

    let mut worst_left = 0.0_f64;
    let mut worst_right = 0.0_f64;

    for i in 0..METATRON_DIM {
        for j in 0..METATRON_DIM {
            let mut acc_left_re = 0.0_f64;
            let mut acc_left_im = 0.0_f64;
            let mut acc_right_re = 0.0_f64;
            let mut acc_right_im = 0.0_f64;

            for k in 0..METATRON_DIM {
                // (U† U)_{ij} = sum_k conj(U_{ki}) * U_{kj}
                let a = u[k][i];
                let b = u[k][j];
                acc_left_re += a.re * b.re + a.im * b.im;
                acc_left_im += a.re * b.im - a.im * b.re;

                // (U U†)_{ij} = sum_k U_{ik} * conj(U_{jk})
                let c = u[i][k];
                let d = u[j][k];
                acc_right_re += c.re * d.re + c.im * d.im;
                acc_right_im += c.im * d.re - c.re * d.im;
            }

            let target_re = if i == j { 1.0 } else { 0.0 };
            let err_left = (acc_left_re - target_re).hypot(acc_left_im);
            let err_right = (acc_right_re - target_re).hypot(acc_right_im);
            if err_left > worst_left {
                worst_left = err_left;
            }
            if err_right > worst_right {
                worst_right = err_right;
            }
        }
    }

    (worst_left, worst_right)
}

#[test]
fn metatron_unitary_kernel_matches_extended_precision_differential_oracle() {
    use arkhe_safety_kernels_sys::{MetatronKernel, METATRON_DIM, METATRON_UNITARY_TOLERANCE};

    assert!(
        METATRON_UNITARY_TOLERANCE.is_valid(),
        "contrato METATRON_UNITARY_TOLERANCE deve conter limites finitos e positivos"
    );

    struct Regime {
        label: &'static str,
        dt: f64,
        gamma_b: f64,
        first_mag: Option<f64>,
        steps: u32,
    }

    let regimes = [
        Regime {
            label: "canonico_bloco_507",
            dt: 0.001,
            gamma_b: 255.0,
            first_mag: None,
            steps: 1000,
        },
        Regime {
            label: "canonico_estado_posicionado",
            dt: 0.001,
            gamma_b: 255.0,
            first_mag: Some(0.37),
            steps: 1000,
        },
        Regime {
            label: "dt_extremo_pequeno",
            dt: 1e-9,
            gamma_b: 1.0,
            first_mag: Some(0.75),
            steps: 500,
        },
        Regime {
            label: "dt_extremo_grande_gamma_pequeno",
            dt: 1e4,
            gamma_b: 1e-6,
            first_mag: Some(0.5),
            steps: 250,
        },
        Regime {
            label: "gamma_b_muito_pequeno",
            dt: 0.25,
            gamma_b: 1e-9,
            first_mag: None,
            steps: 1000,
        },
        Regime {
            label: "gamma_b_muito_grande",
            dt: 1e-6,
            gamma_b: 1e6,
            first_mag: Some(0.25),
            steps: 500,
        },
        Regime {
            label: "alto_acoplamento_dt_gamma",
            dt: 10.0,
            gamma_b: 1e3,
            first_mag: Some(0.85),
            steps: 1000,
        },
        Regime {
            label: "muitos_passos_acumulados",
            dt: 0.05,
            gamma_b: 1.0,
            first_mag: Some(0.618),
            steps: 5000,
        },
    ];

    let tol = METATRON_UNITARY_TOLERANCE;

    for regime in &regimes {
        let mut kernel = MetatronKernel::new(regime.dt, regime.gamma_b)
            .unwrap_or_else(|e| panic!("regime '{}' falhou em new(): {e}", regime.label));

        if let Some(first_mag) = regime.first_mag {
            kernel.place_unit_state(first_mag).unwrap_or_else(|e| {
                panic!(
                    "regime '{}' falhou em place_unit_state(): {e}",
                    regime.label
                )
            });
            assert!(
                (kernel.handover() - first_mag).abs() <= tol.placement_max_err,
                "regime '{}': erro inicial de handover excedeu placement_max_err",
                regime.label
            );
            assert!(
                (kernel.norm() - 1.0).abs() <= tol.placement_max_err,
                "regime '{}': erro inicial de norma excedeu placement_max_err",
                regime.label
            );
        }

        kernel.evolve(regime.steps);
        assert_eq!(kernel.steps(), regime.steps);

        let oracle = run_extended_precision_metatron_oracle(
            regime.dt,
            regime.gamma_b,
            regime.first_mag,
            regime.steps,
        );

        let u_c = kernel.unitary_matrix();
        let (left_unitarity_err, right_unitarity_err) = max_unitarity_error(u_c);
        assert!(
            left_unitarity_err <= tol.unitarity_max_err,
            "regime '{}': ||U†U - I||_max = {:.3e} > {:.3e}",
            regime.label,
            left_unitarity_err,
            tol.unitarity_max_err
        );
        assert!(
            right_unitarity_err <= tol.unitarity_max_err,
            "regime '{}': ||UU† - I||_max = {:.3e} > {:.3e}",
            regime.label,
            right_unitarity_err,
            tol.unitarity_max_err
        );

        let mut max_u_diff = 0.0_f64;
        for i in 0..METATRON_DIM {
            for j in 0..METATRON_DIM {
                let re_err = u_c[i][j].re - oracle.u[i][j].re.to_f64();
                let im_err = u_c[i][j].im - oracle.u[i][j].im.to_f64();
                let err = re_err.hypot(im_err);
                assert!(
                    err.is_finite(),
                    "regime '{}': entrada U[{i}][{j}] não finita",
                    regime.label
                );
                if err > max_u_diff {
                    max_u_diff = err;
                }
            }
        }
        assert!(
            max_u_diff <= tol.matrix_oracle_max_err,
            "regime '{}': ||U_c - U_oracle||_max = {:.3e} > {:.3e}",
            regime.label,
            max_u_diff,
            tol.matrix_oracle_max_err
        );

        let norm_c = kernel.norm();
        let norm_unit_err = (norm_c - 1.0).abs();
        let norm_oracle_err = (norm_c - oracle.norm).abs();
        assert!(
            norm_unit_err <= tol.norm_max_err,
            "regime '{}': |norm_c - 1.0| = {:.3e} > {:.3e}",
            regime.label,
            norm_unit_err,
            tol.norm_max_err
        );
        assert!(
            norm_oracle_err <= tol.norm_max_err,
            "regime '{}': |norm_c - norm_oracle| = {:.3e} > {:.3e}",
            regime.label,
            norm_oracle_err,
            tol.norm_max_err
        );

        let handover_c = kernel.handover();
        assert!(
            handover_c.is_finite() && (0.0..=1.0).contains(&handover_c),
            "regime '{}': handover fora de [0, 1]: {handover_c}",
            regime.label
        );
        let handover_err = (handover_c - oracle.handover).abs();
        assert!(
            handover_err <= tol.handover_max_err,
            "regime '{}': |handover_c - handover_oracle| = {:.3e} > {:.3e}",
            regime.label,
            handover_err,
            tol.handover_max_err
        );

        // Valida que state_vector() é consistente com norm() e handover()
        let psi = kernel.state_vector();
        let psi0_sq = psi[0].re * psi[0].re + psi[0].im * psi[0].im;
        assert!(
            (psi0_sq - handover_c).abs() <= tol.placement_max_err,
            "regime '{}': |psi[0]|^2 ({psi0_sq}) diverge de handover() ({handover_c})",
            regime.label
        );
    }
}
