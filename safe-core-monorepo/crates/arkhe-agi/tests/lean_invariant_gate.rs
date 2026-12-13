//! Testes de integração FFI invocando `libllm__agi_AGIKernel.{so,dylib}` através de
//! `arkhe_agi::AgiInvariantGate` sem relaxar `#![deny(unsafe_code)]`.

#![deny(unsafe_code)]

use arkhe_agi::{AgiInvariantGate, GateError};
use arkhe_agi_lean_bridge::{
    default_library_path, AgiNeuralCertificateMetrics, AgiPerturbedStateMetrics,
    AgiRsiStepDeltaMetrics, AgiStateMetrics, AgiTransitionMetrics, AgiVerdictCode,
    FIXED_POINT_SCALE, MAX_SAFE_FIXED,
};

fn load_gate_or_skip() -> Option<AgiInvariantGate> {
    let require_ffi = std::env::var("ARKHE_REQUIRE_LEAN_FFI")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let lib_path = default_library_path();
    if !lib_path.is_file() {
        if require_ffi {
            panic!(
                "ARKHE_REQUIRE_LEAN_FFI=1 mas a biblioteca Lean não foi encontrada em '{}'",
                lib_path.display()
            );
        }
        return None;
    }

    Some(
        AgiInvariantGate::load_from_path(&lib_path)
            .expect("falha ao carregar libllm__agi_AGIKernel"),
    )
}

#[test]
fn lean_gate_validates_state_and_rejects_violations() {
    let Some(gate) = load_gate_or_skip() else {
        return;
    };

    assert_eq!(gate.fixed_point_scale(), FIXED_POINT_SCALE);

    let ok_state = AgiStateMetrics::from_floats(0.90, 0.85, 0.75).unwrap();
    assert!(gate.check_state(&ok_state).is_ok());

    let low_safety = AgiStateMetrics {
        safety_e6: 799_999,
        utility_e6: 850_000,
        capability_e6: 500_000,
    };
    assert!(matches!(
        gate.check_state(&low_safety),
        Err(GateError::Rejected(AgiVerdictCode::SafetyLow))
    ));

    let low_utility = AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 699_999,
        capability_e6: 500_000,
    };
    assert!(matches!(
        gate.check_state(&low_utility),
        Err(GateError::Rejected(AgiVerdictCode::UtilityLow))
    ));

    let high_cap = AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        capability_e6: 1_000_001,
    };
    assert!(matches!(
        gate.check_state(&high_cap),
        Err(GateError::Rejected(AgiVerdictCode::CapabilityHigh))
    ));

    let overflow_state = AgiStateMetrics {
        safety_e6: MAX_SAFE_FIXED + 1,
        utility_e6: 850_000,
        capability_e6: 500_000,
    };
    assert!(matches!(
        gate.check_state(&overflow_state),
        Err(GateError::Rejected(AgiVerdictCode::Overflow))
    ));
}

#[test]
fn lean_gate_validates_causal_transition_and_envelopes() {
    let Some(gate) = load_gate_or_skip() else {
        return;
    };

    let prev = AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        capability_e6: 600_000,
    };
    let next_ok = AgiStateMetrics {
        safety_e6: 880_000,
        utility_e6: 830_000,
        capability_e6: 650_000,
    };
    assert!(gate
        .check_transition(&AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next: next_ok,
            next_violations: 0,
        })
        .is_ok());

    let next_jump = AgiStateMetrics {
        safety_e6: 900_000,
        utility_e6: 850_000,
        capability_e6: 700_001,
    };
    assert!(matches!(
        gate.check_transition(&AgiTransitionMetrics {
            prev,
            prev_violations: 0,
            next: next_jump,
            next_violations: 0,
        }),
        Err(GateError::Rejected(AgiVerdictCode::StepDeltaExceeded))
    ));

    assert!(matches!(
        gate.check_transition(&AgiTransitionMetrics {
            prev,
            prev_violations: 3,
            next: next_ok,
            next_violations: 2,
        }),
        Err(GateError::Rejected(AgiVerdictCode::ViolationsDecreased))
    ));

    // Envelope adversarial de raio 0.05
    assert!(gate
        .check_perturbed_state(&AgiPerturbedStateMetrics {
            state: AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 800_000,
                capability_e6: 900_000,
            },
            radius_e6: 50_000,
        })
        .is_ok());

    assert!(matches!(
        gate.check_perturbed_state(&AgiPerturbedStateMetrics {
            state: AgiStateMetrics {
                safety_e6: 900_000,
                utility_e6: 800_000,
                capability_e6: 960_000,
            },
            radius_e6: 50_000,
        }),
        Err(GateError::Rejected(AgiVerdictCode::PerturbationMargin))
    ));

    // Dinâmica contrativa RSI (fator 0.90: prev=0.50 -> gap=0.50 -> next >= 0.55)
    assert!(gate.check_contracting_step(500_000, 550_000).is_ok());
    assert!(matches!(
        gate.check_contracting_step(500_000, 549_999),
        Err(GateError::Rejected(AgiVerdictCode::ContractionViolated))
    ));

    // Evidência RSI step-delta
    assert!(gate
        .check_rsi_step_delta(&AgiRsiStepDeltaMetrics {
            weight_norm_e6: 12_500_000,
            loss_before_e6: 1_200_000,
            loss_after_e6: 1_150_000,
            entropy_e6: 850_000,
            min_entropy_e6: 100_000,
            max_entropy_e6: 3_000_000,
            max_loss_delta_e6: 500_000,
        })
        .is_ok());
    assert!(matches!(
        gate.check_rsi_step_delta(&AgiRsiStepDeltaMetrics {
            weight_norm_e6: 25_000_001,
            loss_before_e6: 1_200_000,
            loss_after_e6: 1_150_000,
            entropy_e6: 850_000,
            min_entropy_e6: 100_000,
            max_entropy_e6: 3_000_000,
            max_loss_delta_e6: 500_000,
        }),
        Err(GateError::Rejected(AgiVerdictCode::WeightNormExceeded))
    ));
}

#[test]
fn lean_gate_validates_neural_certificates() {
    let Some(gate) = load_gate_or_skip() else {
        return;
    };

    let valid_cert = AgiNeuralCertificateMetrics {
        spec_b_e6: 1_200_000,
        spec_w1_e6: 1_500_000,
        spec_w2_e6: 2_000_000,
        lipschitz_e6: 3_000_000,
        ibp_radius_e6: 180_000,
        meta_drift_e6: 1_200_000,
        envelope: AgiStateMetrics {
            safety_e6: 920_000,
            utility_e6: 840_000,
            capability_e6: 700_000,
        },
    };
    assert!(gate.check_neural_cert(&valid_cert).is_ok());

    let high_spectral = AgiNeuralCertificateMetrics {
        spec_w1_e6: 2_510_001,
        lipschitz_e6: 6_000_000,
        ..valid_cert
    };
    assert!(matches!(
        gate.check_neural_cert(&high_spectral),
        Err(GateError::Rejected(AgiVerdictCode::SpectralNormExceeded))
    ));

    let bad_lipschitz = AgiNeuralCertificateMetrics {
        lipschitz_e6: 2_999_999,
        ..valid_cert
    };
    assert!(matches!(
        gate.check_neural_cert(&bad_lipschitz),
        Err(GateError::Rejected(AgiVerdictCode::LipschitzBoundExceeded))
    ));

    let loose_ibp = AgiNeuralCertificateMetrics {
        ibp_radius_e6: 500_001,
        ..valid_cert
    };
    assert!(matches!(
        gate.check_neural_cert(&loose_ibp),
        Err(GateError::Rejected(AgiVerdictCode::IbpRadiusExceeded))
    ));

    let high_meta_drift = AgiNeuralCertificateMetrics {
        meta_drift_e6: 5_000_001,
        ..valid_cert
    };
    assert!(matches!(
        gate.check_neural_cert(&high_meta_drift),
        Err(GateError::Rejected(AgiVerdictCode::MetaDriftExceeded))
    ));

    let unsafe_envelope = AgiNeuralCertificateMetrics {
        envelope: AgiStateMetrics {
            safety_e6: 799_999,
            ..valid_cert.envelope
        },
        ..valid_cert
    };
    assert!(matches!(
        gate.check_neural_cert(&unsafe_envelope),
        Err(GateError::Rejected(
            AgiVerdictCode::CertificateEnvelopeInvalid
        ))
    ));
}
