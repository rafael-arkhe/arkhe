//! Integration: THz sensor → real `arkhe_recurrency::RecurrencyEngine`.
//!
//! The sensor reduces a measured spectrum to an 8-dimensional feature vector
//! and feeds it through the engine's two-pass loop, so every measurement
//! advances the state daemon's tick and yields a genuine
//! [`arkhe_recurrency::RecurrencyTicket`].

use arkhe_recurrency::{
    ArousalRegime, GlobalWorkspace, PerceptionLoop, RecurrencyEngine, StateDaemon,
};
use arkhe_thz_sensor::{
    AbsorptionSpectrum, Analyte, ComplexAmp, EpistemicEnvelope, EpistemicOrigin, SParameterPoint,
    ThzError, ThzMetamaterialSensor, ThzSensorError,
};

fn engine(n: usize) -> RecurrencyEngine {
    RecurrencyEngine::new(
        PerceptionLoop {
            n,
            ..Default::default()
        },
        StateDaemon::new(ArousalRegime::Alert),
        GlobalWorkspace::new(0.3),
    )
}

#[test]
fn nominal_measurement_emits_a_ticket_with_a_closed_loop() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);
    let air = Analyte::air();

    let result = sensor
        .detect_anomaly(&mut eng, &air, &air, "thz_clean")
        .expect("clean measurement must not fail");
    assert!(!result.measurement.anomaly_detected);
    assert_eq!(result.measurement.shift_ghz, 0.0);
    assert!(result.ticket.local_loop_closed, "default loop must close");
    assert!(
        result.ticket.access_granted,
        "Alert must broadcast a clean frame"
    );
    assert!(result.ticket.local_depth > 0.0);
}

#[test]
fn strong_analyte_is_flagged_but_still_ticketed() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);
    let air = Analyte::air();
    let strong = Analyte::new(1.40, 5.0);

    let result = sensor
        .detect_anomaly(&mut eng, &air, &strong, "thz_exposure")
        .expect("measurement must not fail");
    assert!(result.measurement.anomaly_detected);
    assert!(result.measurement.integrity < 1.0);
    assert!(result.ticket.tick >= 1);
}

#[test]
fn every_measurement_advances_the_state_daemon_tick() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);
    let air = Analyte::air();

    let t1 = sensor
        .detect_anomaly(&mut eng, &air, &air, "thz_t1")
        .expect("first")
        .ticket;
    let t2 = sensor
        .detect_anomaly(&mut eng, &air, &air, "thz_t2")
        .expect("second")
        .ticket;
    let t3 = sensor
        .detect_anomaly(&mut eng, &air, &air, "thz_t3")
        .expect("third")
        .ticket;
    assert!(t1.tick < t2.tick);
    assert!(t2.tick < t3.tick);
}

#[test]
fn wrong_substrate_dimension_is_rejected() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(4); // must be 8
    let air = Analyte::air();
    match sensor.detect_anomaly(&mut eng, &air, &air, "thz_bad_dim") {
        Err(ThzSensorError::DimensionMismatch {
            engine: 4,
            sensor: 8,
        }) => {}
        other => panic!("expected DimensionMismatch(4, 8), got {other:?}"),
    }
}

#[test]
fn fermi_tracks_the_state_daemon_regime() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);

    // Force the substrate into Coma: the sensor still measures, but maps its
    // Fermi target to the lowest sensing sensitivity.
    eng.daemon.set_regime(ArousalRegime::Coma);
    let mut tuned = sensor;
    tuned.set_fermi_from_regime(eng.daemon.regime());
    assert!((tuned.fermi_level() - 0.6).abs() < 1e-9);
}

#[test]
fn test_surrogate_measurement_tags_origin_and_blocks_authority_promotion() {
    let sensor = ThzMetamaterialSensor::new();
    let air = Analyte::air();
    let analyte = Analyte::new(1.38, 2.0);

    let mut measurement = sensor.measure(&air, &analyte);
    assert_eq!(
        measurement.provenance.origin,
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!measurement.provenance.authority_eligible);
    assert!(!measurement.provenance.solver_or_instrument.is_empty());
    assert_eq!(
        measurement.spectrum.provenance.origin,
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!measurement.spectrum.provenance.authority_eligible);
    assert_eq!(
        measurement.baseline_spectrum.provenance.origin,
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!measurement.baseline_spectrum.provenance.authority_eligible);

    // Direct promotion of surrogate output fails closed.
    assert_eq!(
        measurement.require_experimental_for_authority(),
        Err(ThzError::NonExperimentalAuthorityRejected)
    );

    // Tampering with `authority_eligible = true` on a non-experimental origin
    // still fails closed.
    measurement.provenance.authority_eligible = true;
    assert_eq!(
        measurement.require_experimental_for_authority(),
        Err(ThzError::NonExperimentalAuthorityRejected)
    );

    // Promoting top-level provenance while underlying spectra remain surrogate
    // also fails closed.
    measurement.provenance = EpistemicEnvelope::experimental_vna("Keysight-PNA-X-N5247B");
    assert_eq!(
        measurement.require_experimental_for_authority(),
        Err(ThzError::NonExperimentalAuthorityRejected)
    );

    // Only when measurement and both spectra are experimentally grounded does
    // the authority gate succeed.
    measurement.spectrum.provenance = EpistemicEnvelope::experimental_vna("Keysight-PNA-X-N5247B");
    measurement.baseline_spectrum.provenance =
        EpistemicEnvelope::experimental_thz_tds("Menlo-TERA-K15");
    assert!(measurement.require_experimental_for_authority().is_ok());
}

#[test]
fn test_recurrency_stimulus_carries_non_experimental_provenance() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);
    let air = Analyte::air();
    let strong = Analyte::new(1.40, 5.0);

    let result = sensor
        .detect_anomaly(&mut eng, &air, &strong, "thz_probe")
        .expect("surrogate telemetry must succeed");

    assert_eq!(
        result.measurement.provenance.origin,
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!result.measurement.provenance.authority_eligible);
    assert_eq!(
        result.ticket.stimulus_id.0,
        "non_experimental:analytical_surrogate:thz_probe"
    );
    assert_eq!(
        result.measurement.require_experimental_for_authority(),
        Err(ThzError::NonExperimentalAuthorityRejected)
    );
}

#[test]
fn test_sparam_passivity_and_pcr_rejects_unverified_simulation_authority() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);

    // 1. Violação de passividade em S11/S21 e em r_xx/r_xy deve falhar fechado.
    let active_sparam = vec![SParameterPoint::new(
        2.92,
        ComplexAmp::new(0.8, 0.2),
        ComplexAmp::new(0.6, 0.1),
    )];
    let sparam_err =
        AbsorptionSpectrum::from_sparameters(EpistemicOrigin::HardwareMeasurement, active_sparam)
            .expect_err("potência |S11|²+|S21|² > 1 deve ser rejeitada");
    assert!(matches!(
        sparam_err,
        ThzSensorError::PassivityViolation { .. }
    ));

    let active_pol = vec![SParameterPoint::with_polarization(
        1.5,
        ComplexAmp::new(0.1, 0.0),
        ComplexAmp::new(0.0, 0.0),
        ComplexAmp::new(0.75, 0.0),
        ComplexAmp::new(0.75, 0.0),
    )];
    let pol_err =
        AbsorptionSpectrum::from_sparameters(EpistemicOrigin::FullWaveSimulation, active_pol)
            .expect_err("potência |r_xx|²+|r_xy|² > 1 deve ser rejeitada");
    assert!(matches!(pol_err, ThzSensorError::PassivityViolation { .. }));

    // 2. Ingestão CST/FEM de metamaterial PCM (AIST) com cálculo determinístico de A(ω) e PCR(ω).
    let cst_table = "\
# freq_thz, s11_re, s11_im, s21_re, s21_im, rxx_re, rxx_im, rxy_re, rxy_im
1.20, 0.10, 0.00, 0.10, 0.00, 0.08, 0.00, 0.96, 0.00
1.60, 0.20, 0.00, 0.10, 0.00, 0.05, 0.00, 0.98, 0.00
2.00, 0.15, 0.00, 0.05, 0.00, 0.10, 0.00, 0.95, 0.00
";
    let sim_baseline =
        AbsorptionSpectrum::from_sparam_table(EpistemicOrigin::FullWaveSimulation, cst_table)
            .expect("tabela CST passiva deve ser ingerida");
    let sim_current = sim_baseline.clone();

    assert_eq!(sim_baseline.origin, EpistemicOrigin::FullWaveSimulation);
    assert!(!sim_baseline.authority_eligible);
    // A(1.20 THz) = 1 - 0.10² - 0.10² = 0.98
    assert!((sim_baseline.absorption[0] - 0.98).abs() < 1e-12);
    // PCR(1.20 THz) = 0.96² / (0.08² + 0.96²)
    let expected_pcr = (0.96_f64 * 0.96) / (0.08 * 0.08 + 0.96 * 0.96);
    assert!((sim_baseline.polarization.pcr[0] - expected_pcr).abs() < 1e-12);
    assert!(sim_baseline.polarization.peak_pcr > 0.99);
    assert!((sim_baseline.polarization.high_pcr_bandwidth_thz - 0.80).abs() < 1e-12);

    // 3. Rejeição fail-closed de promoção de FullWaveSimulation para autoridade operacional.
    let sim_reject = sensor
        .detect_operational_anomaly(&mut eng, sim_baseline.clone(), sim_current, "cst_sim")
        .expect_err("FullWaveSimulation não pode ser promovida para autoridade operacional");
    assert!(matches!(
        sim_reject,
        ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::FullWaveSimulation
        }
    ));

    // Mesmo com adulteração manual de authority_eligible = true, a trava epistêmica bloqueia.
    let mut tampered_sim = sim_baseline;
    tampered_sim.authority_eligible = true;
    assert!(matches!(
        tampered_sim.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::FullWaveSimulation
        })
    ));

    // 4. Rejeição fail-closed de promoção de AnalyticalSurrogate para autoridade operacional.
    let air = Analyte::air();
    let surrogate_measurement = sensor.measure(&air, &air);
    assert_eq!(
        surrogate_measurement.origin,
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!surrogate_measurement.authority_eligible);
    assert!(matches!(
        surrogate_measurement.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::AnalyticalSurrogate
        })
    ));
    let surrogate_reject = sensor
        .detect_operational_anomaly(
            &mut eng,
            surrogate_measurement.baseline_spectrum,
            surrogate_measurement.spectrum,
            "surrogate_sim",
        )
        .expect_err("AnalyticalSurrogate não pode ser promovido para autoridade operacional");
    assert!(matches!(
        surrogate_reject,
        ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::AnalyticalSurrogate
        }
    ));

    // 5. Medição física VNA/THz-TDS (HardwareMeasurement) é aceita e emite ticket operacional.
    let vna_baseline =
        AbsorptionSpectrum::from_sparam_table(EpistemicOrigin::HardwareMeasurement, cst_table)
            .expect("tabela VNA passiva deve ser ingerida");
    let vna_current = vna_baseline.clone();
    let op_result = sensor
        .detect_operational_anomaly(&mut eng, vna_baseline, vna_current, "vna_hw_verified")
        .expect("medição física VNA/THz-TDS deve ser aceita");
    assert_eq!(
        op_result.measurement.origin,
        EpistemicOrigin::HardwareMeasurement
    );
    assert!(op_result.measurement.authority_eligible);
    assert!(op_result
        .measurement
        .require_experimental_for_authority()
        .is_ok());
    assert!(op_result.ticket.tick >= 1);
}

#[test]
fn test_analyte_air_preserves_zero_thickness() {
    let air = Analyte::air();
    assert_eq!(air.refractive_index, 1.0);
    assert_eq!(air.thickness_um, 0.0);
    assert_eq!(air.delta_ri(), 0.0);
    assert_eq!(air.thickness_factor(), 0.0);

    // Analito depositado via Analyte::new ainda aplica piso mínimo físico de 0.1 µm (> 0.0).
    let deposited = Analyte::new(1.35, 0.0);
    assert!(deposited.thickness_um > 0.0);
    assert_eq!(deposited.thickness_um, 0.1);

    // O espectro do substituto para ar puro preserva parâmetros S passivos e trava epistêmica.
    let sensor = ThzMetamaterialSensor::new();
    let spec = sensor.calculate_spectrum(&air);
    assert_eq!(spec.origin, EpistemicOrigin::AnalyticalSurrogate);
    assert!(!spec.authority_eligible);
    assert_eq!(spec.s_parameters.len(), spec.frequencies.len());
    for pt in &spec.s_parameters {
        pt.validate_passivity()
            .expect("todos os pontos S do substituto devem ser passivos");
    }
}
