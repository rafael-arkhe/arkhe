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
    AbsorptionSpectrum, Analyte, ComplexAmp, EpistemicEnvelope, EpistemicOrigin,
    PolarizationMetrics, SParameterPoint, ThzError, ThzMeasurement, ThzMetamaterialSensor,
    ThzSensorError, UnitCellGeometry,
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

    // Once measurement and both underlying spectra carry valid experimental
    // `provenance` envelopes, both authority gates succeed.
    measurement.spectrum.provenance = EpistemicEnvelope::experimental_vna("Keysight-PNA-X-N5247B");
    measurement.baseline_spectrum.provenance =
        EpistemicEnvelope::experimental_thz_tds("Menlo-TERA-K15");
    assert!(measurement.is_authority_eligible());
    assert!(measurement.require_experimental_for_authority().is_ok());
    assert!(measurement.require_operational_authority().is_ok());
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

    assert_eq!(sim_baseline.origin(), EpistemicOrigin::FullWaveSimulation);
    assert!(!sim_baseline.is_authority_eligible());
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

    // Mesmo com adulteração manual de provenance.authority_eligible = true, a trava epistêmica bloqueia.
    let mut tampered_sim = sim_baseline;
    tampered_sim.provenance.authority_eligible = true;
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
        surrogate_measurement.origin(),
        EpistemicOrigin::AnalyticalSurrogate
    );
    assert!(!surrogate_measurement.is_authority_eligible());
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
        op_result.measurement.origin(),
        EpistemicOrigin::HardwareMeasurement
    );
    assert!(op_result.measurement.is_authority_eligible());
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
    assert_eq!(spec.origin(), EpistemicOrigin::AnalyticalSurrogate);
    assert!(!spec.is_authority_eligible());
    assert_eq!(spec.s_parameters.len(), spec.frequencies.len());
    for pt in &spec.s_parameters {
        pt.validate_passivity()
            .expect("todos os pontos S do substituto devem ser passivos");
    }
}

#[test]
fn test_single_provenance_envelope_blocks_simulation_and_empty_instrument() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);
    let table = "\
# freq_thz, s11_re, s11_im, s21_re, s21_im
2.92, 0.10, 0.00, 0.00, 0.00
9.02, 0.10, 0.00, 0.00, 0.00
";
    let hw_spec =
        AbsorptionSpectrum::from_sparam_table(EpistemicOrigin::HardwareMeasurement, table)
            .expect("tabela VNA passiva deve ser ingerida");
    let hw_measurement = sensor.measure_from_spectra(hw_spec.clone(), hw_spec.clone());

    // 1. O schema JSON serializado não deve duplicar `origin` nem `authority_eligible` na raiz.
    let spec_json = serde_json::to_value(&hw_spec).expect("espectro deve serializar em JSON");
    let spec_obj = spec_json
        .as_object()
        .expect("espectro serializado deve ser objeto JSON");
    assert!(
        !spec_obj.contains_key("origin"),
        "AbsorptionSpectrum não deve serializar campo raiz duplicado `origin`"
    );
    assert!(
        !spec_obj.contains_key("authority_eligible"),
        "AbsorptionSpectrum não deve serializar campo raiz duplicado `authority_eligible`"
    );
    assert!(spec_obj.contains_key("provenance"));

    let meas_json = serde_json::to_value(&hw_measurement).expect("medição deve serializar em JSON");
    let meas_obj = meas_json
        .as_object()
        .expect("medição serializada deve ser objeto JSON");
    assert!(
        !meas_obj.contains_key("origin"),
        "ThzMeasurement não deve serializar campo raiz duplicado `origin`"
    );
    assert!(
        !meas_obj.contains_key("authority_eligible"),
        "ThzMeasurement não deve serializar campo raiz duplicado `authority_eligible`"
    );
    assert!(meas_obj.contains_key("provenance"));

    // 2. Campos legados na raiz (`origin` / `authority_eligible`) devem ser rejeitados por `deny_unknown_fields`.
    let mut split_brain_spec_json = spec_json.clone();
    split_brain_spec_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert(
            "origin".to_string(),
            serde_json::json!("HardwareMeasurement"),
        );
    split_brain_spec_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("authority_eligible".to_string(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<AbsorptionSpectrum>(split_brain_spec_json).is_err(),
        "campos raiz duplicados devem ser rejeitados na desserialização de AbsorptionSpectrum"
    );

    let mut split_brain_meas_json = meas_json.clone();
    split_brain_meas_json
        .as_object_mut()
        .expect("objeto JSON")
        .insert("authority_eligible".to_string(), serde_json::json!(true));
    assert!(
        serde_json::from_value::<ThzMeasurement>(split_brain_meas_json).is_err(),
        "campos raiz duplicados devem ser rejeitados na desserialização de ThzMeasurement"
    );

    // 3. Simulação full-wave adulterada via JSON (`authority_eligible: true`) falha fechado.
    let mut sim_json = spec_json.clone();
    sim_json["provenance"] = serde_json::json!({
        "origin": "FullWaveSimulation",
        "authority_eligible": true,
        "solver_or_instrument": "CST-MWS-2026"
    });
    let tampered_sim: AbsorptionSpectrum =
        serde_json::from_value(sim_json).expect("envelope JSON de simulação deve desserializar");
    assert_eq!(tampered_sim.origin(), EpistemicOrigin::FullWaveSimulation);
    assert!(!tampered_sim.is_authority_eligible());
    assert_eq!(
        tampered_sim.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::FullWaveSimulation,
        })
    );
    let sim_op_err = sensor
        .detect_operational_anomaly(&mut eng, hw_spec.clone(), tampered_sim, "json_sim_bypass")
        .expect_err("simulação adulterada via JSON deve ser bloqueada");
    assert_eq!(
        sim_op_err,
        ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::FullWaveSimulation,
        }
    );

    // 4. Medição experimental com `solver_or_instrument` vazio ou em branco falha fechado.
    let mut empty_inst_json = spec_json.clone();
    empty_inst_json["provenance"] = serde_json::json!({
        "origin": "HardwareMeasurement",
        "authority_eligible": true,
        "solver_or_instrument": "   "
    });
    let empty_inst_spec: AbsorptionSpectrum = serde_json::from_value(empty_inst_json)
        .expect("envelope JSON com instrumento vazio deve desserializar");
    assert_eq!(
        empty_inst_spec.origin(),
        EpistemicOrigin::HardwareMeasurement
    );
    assert!(!empty_inst_spec.is_authority_eligible());
    assert_eq!(
        empty_inst_spec.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::HardwareMeasurement,
        })
    );

    let empty_inst_meas = sensor.measure_from_spectra(hw_spec.clone(), empty_inst_spec.clone());
    assert!(!empty_inst_meas.is_authority_eligible());
    assert_eq!(
        empty_inst_meas.require_experimental_for_authority(),
        Err(ThzError::NonExperimentalAuthorityRejected)
    );
    assert_eq!(
        empty_inst_meas.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::HardwareMeasurement,
        })
    );
    let empty_inst_op_err = sensor
        .detect_operational_anomaly(
            &mut eng,
            hw_spec.clone(),
            empty_inst_spec,
            "json_empty_instrument",
        )
        .expect_err("instrumento vazio deve ser bloqueado na porta operacional");
    assert_eq!(
        empty_inst_op_err,
        ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::HardwareMeasurement,
        }
    );

    // 5. Medição experimental válida com instrumento identificado realiza round-trip JSON e passa.
    let roundtrip_meas: ThzMeasurement =
        serde_json::from_value(meas_json).expect("medição válida deve realizar round-trip JSON");
    assert_eq!(
        roundtrip_meas.origin(),
        EpistemicOrigin::HardwareMeasurement
    );
    assert!(roundtrip_meas.is_authority_eligible());
    assert!(roundtrip_meas.require_operational_authority().is_ok());
    assert!(roundtrip_meas.require_experimental_for_authority().is_ok());
}

#[test]
fn test_deserialized_split_brain_provenance_fails_closed() {
    let sensor = ThzMetamaterialSensor::new();
    let mut eng = engine(8);

    let vna_table = "\
# freq_thz, s11_re, s11_im, s21_re, s21_im, rxx_re, rxx_im, rxy_re, rxy_im
1.20, 0.10, 0.00, 0.10, 0.00, 0.08, 0.00, 0.96, 0.00
1.60, 0.20, 0.00, 0.10, 0.00, 0.05, 0.00, 0.98, 0.00
";
    let valid_vna =
        AbsorptionSpectrum::from_sparam_table(EpistemicOrigin::HardwareMeasurement, vna_table)
            .expect("tabela VNA válida");
    let base_json = serde_json::to_value(&valid_vna).expect("serialização JSON do espectro");

    // Caso 1: JSON com campos raiz legados (`origin`/`authority_eligible`) é rejeitado
    // na desserialização por `#[serde(deny_unknown_fields)]` (impede split-brain por construção).
    let mut legacy_root_json = base_json.clone();
    legacy_root_json["origin"] = serde_json::json!("HardwareMeasurement");
    legacy_root_json["authority_eligible"] = serde_json::json!(true);
    legacy_root_json["provenance"]["origin"] = serde_json::json!("FullWaveSimulation");
    legacy_root_json["provenance"]["authority_eligible"] = serde_json::json!(false);
    assert!(serde_json::from_value::<AbsorptionSpectrum>(legacy_root_json).is_err());

    // Caso 2: JSON com provenance.origin = FullWaveSimulation falha fechado em baseline e current.
    let mut sim_json = base_json.clone();
    sim_json["provenance"]["origin"] = serde_json::json!("FullWaveSimulation");
    sim_json["provenance"]["authority_eligible"] = serde_json::json!(true);
    let sim_spec: AbsorptionSpectrum =
        serde_json::from_value(sim_json).expect("desserialização de JSON de simulação");
    assert!(matches!(
        sim_spec.require_operational_authority(),
        Err(ThzSensorError::AuthorityPromotionRejected {
            origin: EpistemicOrigin::FullWaveSimulation
        })
    ));
    assert!(sensor
        .detect_operational_anomaly(&mut eng, valid_vna.clone(), sim_spec.clone(), "sim_current")
        .is_err());
    assert!(sensor
        .detect_operational_anomaly(&mut eng, sim_spec, valid_vna.clone(), "sim_baseline")
        .is_err());

    // Caso 3: JSON experimental com `provenance.solver_or_instrument` vazio ou só espaços falha fechado.
    for blank_instrument in ["", "   "] {
        let mut empty_instr_json = base_json.clone();
        empty_instr_json["provenance"]["origin"] = serde_json::json!("HardwareMeasurement");
        empty_instr_json["provenance"]["authority_eligible"] = serde_json::json!(true);
        empty_instr_json["provenance"]["solver_or_instrument"] =
            serde_json::json!(blank_instrument);

        let empty_instr_spec: AbsorptionSpectrum =
            serde_json::from_value(empty_instr_json).expect("desserialização sem instrumento");
        assert!(matches!(
            empty_instr_spec.require_operational_authority(),
            Err(ThzSensorError::AuthorityPromotionRejected {
                origin: EpistemicOrigin::HardwareMeasurement
            })
        ));

        let empty_instr_meas =
            sensor.measure_from_spectra(valid_vna.clone(), empty_instr_spec.clone());
        assert!(empty_instr_meas.require_operational_authority().is_err());
        assert_eq!(
            empty_instr_meas.require_experimental_for_authority(),
            Err(ThzError::NonExperimentalAuthorityRejected)
        );
        assert!(sensor
            .detect_operational_anomaly(
                &mut eng,
                valid_vna.clone(),
                empty_instr_spec,
                "empty_instrument"
            )
            .is_err());
    }

    // Nenhuma das chamadas rejeitadas acima pode ter acionado o motor: a primeira
    // chamada experimental consistente deve emitir tick == 1.
    let first_valid = sensor
        .detect_operational_anomaly(&mut eng, valid_vna.clone(), valid_vna.clone(), "vna_ok")
        .expect("medição experimental consistente deve ser aceita");
    assert_eq!(
        first_valid.ticket.tick, 1,
        "rejeições fail-closed anteriores não podem ter avançado o motor"
    );

    // Caso 4: #[serde(deny_unknown_fields)] rejeita campos desconhecidos em todos os tipos públicos.
    let valid_meas = sensor.measure_from_spectra(valid_vna.clone(), valid_vna.clone());
    assert!(valid_meas.require_operational_authority().is_ok());
    assert!(valid_meas.require_experimental_for_authority().is_ok());

    let mut env_json = serde_json::to_value(&valid_vna.provenance).unwrap();
    env_json["extra_field"] = serde_json::json!(true);
    assert!(serde_json::from_value::<EpistemicEnvelope>(env_json).is_err());

    let mut amp_json = serde_json::to_value(ComplexAmp::new(0.1, 0.2)).unwrap();
    amp_json["extra_field"] = serde_json::json!(1);
    assert!(serde_json::from_value::<ComplexAmp>(amp_json).is_err());

    let mut pt_json = serde_json::to_value(valid_vna.s_parameters[0]).unwrap();
    pt_json["extra_field"] = serde_json::json!("bypass");
    assert!(serde_json::from_value::<SParameterPoint>(pt_json).is_err());

    let mut pol_json = serde_json::to_value(&valid_vna.polarization).unwrap();
    pol_json["extra_field"] = serde_json::json!(0.99);
    assert!(serde_json::from_value::<PolarizationMetrics>(pol_json).is_err());

    let mut spec_unknown = base_json;
    spec_unknown["extra_field"] = serde_json::json!("smuggled");
    assert!(serde_json::from_value::<AbsorptionSpectrum>(spec_unknown).is_err());

    let mut analyte_json = serde_json::to_value(Analyte::air()).unwrap();
    analyte_json["extra_field"] = serde_json::json!(42);
    assert!(serde_json::from_value::<Analyte>(analyte_json).is_err());

    let mut geom_json = serde_json::to_value(UnitCellGeometry::default()).unwrap();
    geom_json["extra_field"] = serde_json::json!(true);
    assert!(serde_json::from_value::<UnitCellGeometry>(geom_json).is_err());

    let mut meas_unknown = serde_json::to_value(&valid_meas).unwrap();
    meas_unknown["extra_field"] = serde_json::json!("smuggled");
    assert!(serde_json::from_value::<ThzMeasurement>(meas_unknown).is_err());
}
