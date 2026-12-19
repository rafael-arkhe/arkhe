//! Testes FFI consumidores para o contrato `ObservadorOperationalEnvelope` (fail-closed).

use arkhe_safety_kernels_sys::{
    CoherenceState, ObservadorOperationalEnvelope, PrimordialObserver, SafetyKernelSession,
    SafetyStepStatus, OBSERVADOR_ENVELOPE_MAX_DT_MS, OBSERVADOR_ENVELOPE_MAX_TIME_MS,
    OBSERVADOR_ENVELOPE_MIN_DT_MS, OBSERVADOR_ENVELOPE_MIN_TIME_MS, ZENO_TARGET_RATIO,
    ZENO_TOLERANCE, ZENO_VETO_THRESHOLD,
};

#[test]
fn rejects_out_of_envelope_cadence_and_inputs() {
    // 1. Envelope padrão canônico deve ser válido e coincidir com as constantes simbólicas
    let env = ObservadorOperationalEnvelope::canonical_default();
    assert!(env.is_valid());
    assert_eq!(env.min_time_ms, OBSERVADOR_ENVELOPE_MIN_TIME_MS);
    assert_eq!(env.max_time_ms, OBSERVADOR_ENVELOPE_MAX_TIME_MS);
    assert_eq!(env.min_dt_ms, OBSERVADOR_ENVELOPE_MIN_DT_MS);
    assert_eq!(env.max_dt_ms, OBSERVADOR_ENVELOPE_MAX_DT_MS);
    assert!((env.min_coherence_ratio - ZENO_VETO_THRESHOLD).abs() < 1e-12);
    assert_eq!(env.max_coherence_ratio, 1.0);

    // Envelopes malformados devem falhar fechados
    let mut bad_floor = env;
    bad_floor.min_coherence_ratio = ZENO_VETO_THRESHOLD - 0.05;
    assert!(!bad_floor.is_valid());

    let mut bad_dt = env;
    bad_dt.min_dt_ms = 0.0;
    assert!(!bad_dt.is_valid());

    let mut bad_nan = env;
    bad_nan.max_time_ms = f64::NAN;
    assert!(!bad_nan.is_valid());

    // 2. Validação direta de domínio de tempo, cadência dt_ms e coerência
    let coherent = CoherenceState::normalized(0.80);
    let decoherent = CoherenceState::normalized(0.45);
    assert!(env.validate_input(&coherent, 10.0, None));
    assert!(env.validate_input(&coherent, 11.0, Some(10.0)));
    assert!(!env.validate_input(&coherent, -0.01, None));
    assert!(!env.validate_input(&coherent, f64::NAN, None));
    assert!(!env.validate_input(&coherent, f64::INFINITY, None));
    assert!(!env.validate_input(&coherent, OBSERVADOR_ENVELOPE_MAX_TIME_MS + 1.0, None));
    assert!(!env.validate_input(&coherent, 10.0, Some(10.0)));
    assert!(!env.validate_input(
        &coherent,
        10.0 + OBSERVADOR_ENVELOPE_MIN_DT_MS * 0.5,
        Some(10.0),
    ));
    assert!(!env.validate_input(
        &coherent,
        10.0 + OBSERVADOR_ENVELOPE_MAX_DT_MS + 1.0,
        Some(10.0),
    ));
    assert!(!env.validate_input(&coherent, 9.5, Some(10.0)));
    assert!(!env.validate_input(&decoherent, 11.0, Some(10.0)));

    // 3. Consumidor PrimordialObserver falha fechado em time_ms e dt_ms fora do envelope
    let mut obs = PrimordialObserver::new();
    assert!(!obs.observe(&coherent, -5.0));
    assert!(!obs.is_awake());
    assert!(!obs.observe(&coherent, f64::NAN));
    assert!(!obs.is_awake());
    assert!(!obs.observe(&coherent, OBSERVADOR_ENVELOPE_MAX_TIME_MS + 10.0));
    assert!(!obs.is_awake());

    // Desperta dentro do envelope e falha fechado em cadência congelada (dt_ms == 0)
    let mut obs = PrimordialObserver::new();
    assert!(obs.observe(&coherent, 100.0));
    assert!(obs.is_awake());
    assert!(!obs.observe(&coherent, 100.0));
    assert!(!obs.is_awake());
    assert_eq!(obs.stats().last_coherence, 0.0);
    assert_eq!(obs.stats().total_awake_time, 0.0);

    // Recupera em cadência válida e falha fechado em dt_ms > max_dt_ms sem acumular tempo falso
    assert!(obs.observe(&coherent, 105.0));
    assert!(obs.is_awake());
    let stale_t = 105.0 + OBSERVADOR_ENVELOPE_MAX_DT_MS + 1.0;
    assert!(!obs.observe(&coherent, stale_t));
    assert!(!obs.is_awake());
    assert_eq!(obs.stats().total_awake_time, 0.0);

    // Cycle() falha fechado (ratio=0.0, entropy=1.0) em rollback de relógio mesmo com entrada coerente
    let mut obs_cycle = PrimordialObserver::new();
    assert!(obs_cycle.observe(&coherent, 50.0));
    let (out, awake) = obs_cycle.cycle(coherent, 49.0);
    assert!(!awake);
    assert_eq!(out.phi_c, 0.0);
    assert_eq!(out.phi_delta, 1.0);
    assert_eq!(out.ratio, 0.0);
    assert_eq!(out.entropy, 1.0);

    // 4. Consumidor SafetyKernelSession propaga falha fechada quando cadência viola o envelope
    let mut session = SafetyKernelSession::new(ZENO_TARGET_RATIO, ZENO_TOLERANCE);
    let first = session.step(coherent, 10.0, 0);
    assert_eq!(first.status, SafetyStepStatus::Ok);
    assert!(first.is_awake && !first.halted);

    let frozen_clock = session.step(coherent, 10.0, 0);
    assert_eq!(frozen_clock.status, SafetyStepStatus::VetoFailed);
    assert!(frozen_clock.halted);
    assert!(!frozen_clock.is_awake);
    assert_eq!(frozen_clock.state.ratio, 0.0);
    assert_eq!(frozen_clock.state.entropy, 1.0);
}
