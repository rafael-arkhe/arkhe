use arkhe_safety_kernels_sys::{
    CoherenceState, SafetyKernelSession, SafetyStepStatus, ZenoKernel, ZENO_TARGET_RATIO,
    ZENO_TOLERANCE,
};

#[test]
fn rust_zeno_run_cycles_preserves_tripped_watchdog_and_custom_thresholds() {
    // Limiar customizado (0.65 - 0.06 = 0.59 < 0.608) deve ser preservado por run_cycles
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

    // Disparar watchdog via decaimento excessivo (dt_us=100)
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
    // Limiar efetivo = 0.65 - 0.06 = 0.59 (abaixo do ZENO_VETO_THRESHOLD padrão 0.608)
    let mut session = SafetyKernelSession::new(0.65, 0.06);
    assert!(!session.is_watchdog_tripped());
    assert!(!session.is_awake());
    assert_eq!(session.veto_count(), 0);
    assert_eq!(session.measurement_count(), 0);

    // Amostra com ratio=0.60 >= 0.59 deve passar sem falso halt nem veto
    let ok = session.step(CoherenceState::normalized(0.60), 1.0, 0);
    assert_eq!(ok.status, SafetyStepStatus::Ok);
    assert!(!ok.halted);
    assert!(ok.is_awake);
    assert!(!ok.watchdog_tripped);
    assert!((ok.state.ratio - 0.60).abs() < 1e-12);
    assert_eq!(ok.veto_count, 0);
    assert_eq!(ok.measurement_count, 1);
    assert!(session.is_awake());
    assert!(!session.is_watchdog_tripped());
    assert_eq!(session.veto_count(), 0);
    assert_eq!(session.measurement_count(), 1);

    // Amostra com ratio=0.58 < 0.59 deve acionar veto e recuperar acima de 0.65
    let recovered = session.step(CoherenceState::normalized(0.58), 2.0, 0);
    assert_eq!(recovered.status, SafetyStepStatus::VetoRecovered);
    assert!(!recovered.halted);
    assert!(recovered.is_awake);
    assert!(!recovered.watchdog_tripped);
    assert!(recovered.state.ratio > 0.65);
    assert_eq!(recovered.veto_count, 1);
    assert_eq!(recovered.measurement_count, 2);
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
