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
