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
    Analyte, EpistemicEnvelope, EpistemicOrigin, ThzError, ThzMetamaterialSensor, ThzSensorError,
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
fn test_analyte_air_preserves_zero_thickness() {
    let air = Analyte::air();
    assert_eq!(air.refractive_index, 1.0);
    assert_eq!(air.thickness_um, 0.0);
    assert_eq!(air.thickness_factor(), 0.0);
    assert_eq!(air.delta_ri(), 0.0);

    // Non-air physical analyte layers preserve strictly positive thickness (> 0.0).
    let physical = Analyte::new(1.35, 0.0);
    assert!(physical.thickness_um > 0.0);
    assert_eq!(physical.thickness_um, 0.1);
}
