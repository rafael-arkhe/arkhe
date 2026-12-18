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
    let mut coh = CoherenceState::normalized(0.90);
    let mut zeno = ZenoKernel::new(0.85, 0.01, &mut coh);
    assert!(!zeno.watchdog_tripped());

    // 0.75 está acima do padrão (0.608), mas abaixo do limiar customizado (0.84)
    coh = CoherenceState::normalized(0.75);
    let ok = zeno.run_cycles(&mut coh, 5, 0);
    assert!(
        ok,
        "ciclos estáveis após reconstrução não devem disparar watchdog"
    );
    assert!(!zeno.watchdog_tripped());
    assert_eq!(zeno.measurement_count(), 5);
    assert!(
        zeno.veto_count() >= 1,
        "limiar customizado (0.84) deve vetar 0.75 sem ser resetado para 0.608"
    );
    assert!(
        coh.ratio >= 0.85,
        "reconstrução deve restaurar acima do target_ratio customizado (0.85)"
    );

    // 2. Watchdog disparado deve permanecer travado ao chamar run_cycles e zerar *coh em fail-closed
    for _ in 0..16 {
        let mut low = CoherenceState::normalized(0.10);
        let _ = zeno.measure(&mut low, 0);
    }
    assert!(
        zeno.watchdog_tripped(),
        "16 vetos consecutivos devem disparar o watchdog Z5"
    );

    let mut healthy = CoherenceState::normalized(0.95);
    let continued = zeno.run_cycles(&mut healthy, 10, 0);
    assert!(
        !continued,
        "run_cycles deve retornar false quando o watchdog já está disparado"
    );
    assert!(
        zeno.watchdog_tripped(),
        "run_cycles não pode limpar watchdog_tripped"
    );
    assert_eq!(healthy.phi_c, 0.0);
    assert_eq!(healthy.phi_delta, 1.0);
    assert_eq!(healthy.ratio, 0.0);
    assert_eq!(healthy.entropy, 1.0);
}

#[test]
fn rust_zeno_measure_zeroes_state_when_watchdog_tripped() {
    let mut coh = CoherenceState::normalized(0.80);
    let mut zeno = ZenoKernel::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE, &mut coh);

    for _ in 0..16 {
        let mut low = CoherenceState::normalized(0.10);
        let _ = zeno.measure(&mut low, 0);
    }
    assert!(zeno.watchdog_tripped());

    let mut probe = CoherenceState::normalized(0.95);
    let vetoed = zeno.measure(&mut probe, 1);
    assert!(
        vetoed,
        "Zeno_Measure deve retornar true com watchdog disparado"
    );
    assert_eq!(probe.phi_c, 0.0);
    assert_eq!(probe.phi_delta, 1.0);
    assert_eq!(probe.ratio, 0.0);
    assert_eq!(probe.entropy, 1.0);
}

#[test]
fn rust_session_respects_custom_threshold_below_default() {
    // Limiar customizado abaixo do padrão: 0.50 - 0.01 = 0.49 (< 0.608)
    let mut session = SafetyKernelSession::new(0.50, 0.01);
    assert!(!session.is_watchdog_tripped());
    assert_eq!(session.measurement_count(), 0);
    assert_eq!(session.veto_count(), 0);

    // Razão 0.55 >= 0.49 deve passar sem veto e sem fail-closed
    let mid = CoherenceState::normalized(0.55);
    let ok_step = session.step(mid, 10.0, 0);
    assert_eq!(ok_step.status, SafetyStepStatus::Ok);
    assert!(!ok_step.halted);
    assert!(!ok_step.watchdog_tripped);
    assert!((ok_step.state.ratio - 0.55).abs() < 1e-12);
    assert_eq!(ok_step.veto_count, 0);
    assert_eq!(ok_step.measurement_count, 1);
    assert_eq!(session.veto_count(), 0);
    assert_eq!(session.measurement_count(), 1);

    // Razão 0.30 < 0.49 deve acionar veto e recuperar acima de 0.50 sem fail-closed
    let low = CoherenceState::normalized(0.30);
    let rec_step = session.step(low, 20.0, 0);
    assert_eq!(rec_step.status, SafetyStepStatus::VetoRecovered);
    assert!(!rec_step.halted);
    assert!(!rec_step.watchdog_tripped);
    assert!(rec_step.state.ratio >= 0.50);
    assert_eq!(rec_step.veto_count, 1);
    assert_eq!(rec_step.measurement_count, 2);
    assert_eq!(session.veto_count(), 1);
    assert_eq!(session.measurement_count(), 2);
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
