#![cfg(feature = "agi-invariants")]
//! Teste de integração diferencial hermético dos vetores dourados do kernel Lean
//! (`lean-llm-agi/AGIKernel.lean`) contra `arkhe_verify_wasm::agi_invariants`.

use arkhe_verify_wasm::agi_invariants::{
    fixed_point_scale, validate_contracting_step, validate_perturbed_state,
    validate_rsi_step_delta, validate_state, validate_transition, verdict_label,
    CODE_ERR_CONTRACTION, CODE_ERR_OVERFLOW, CODE_ERR_PERTURBATION_MARGIN, CODE_ERR_SAFETY_LOW,
    CODE_ERR_STEP_DELTA, CODE_ERR_WEIGHT_NORM, CODE_OK, FIXED_POINT_SCALE, MAX_SAFE_FIXED_U64,
};
use serde::Deserialize;

const LEAN_VECTORS_JSON: &str = include_str!("../../../../lean-llm-agi/agi_kernel_vectors.json");

#[derive(Debug, Deserialize)]
struct AgiKernelVectors {
    schema_version: String,
    source: String,
    fixed_point_scale: u64,
    max_safe_fixed_u64: u64,
    validate_state: Vec<StateVector>,
    validate_transition: Vec<TransitionVector>,
    validate_perturbed_state: Vec<PerturbedStateVector>,
    validate_contracting_step: Vec<ContractingStepVector>,
    validate_rsi_step_delta: Vec<RsiStepDeltaVector>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateVector {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionVector {
    name: String,
    prev_safety_e6: u64,
    prev_utility_e6: u64,
    prev_cap_e6: u64,
    prev_violations: u64,
    next_safety_e6: u64,
    next_utility_e6: u64,
    next_cap_e6: u64,
    next_violations: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PerturbedStateVector {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    radius_e6: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractingStepVector {
    name: String,
    prev_cap_e6: u64,
    next_cap_e6: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RsiStepDeltaVector {
    name: String,
    weight_norm_e6: u64,
    loss_before_e6: u64,
    loss_after_e6: u64,
    entropy_e6: u64,
    min_entropy_e6: u64,
    max_entropy_e6: u64,
    max_loss_delta_e6: u64,
    expected_code: u8,
}

fn load_lean_vectors() -> AgiKernelVectors {
    serde_json::from_str(LEAN_VECTORS_JSON)
        .expect("lean-llm-agi/agi_kernel_vectors.json deve desserializar no contrato v1")
}

fn assert_verdict(suite: &str, name: &str, got: u8, expected: u8) {
    assert_ne!(
        verdict_label(expected),
        "ERR_UNKNOWN_VERDICT",
        "suíte `{suite}`, vetor `{name}`: expected_code={expected} não possui rótulo conhecido"
    );
    assert_ne!(
        verdict_label(got),
        "ERR_UNKNOWN_VERDICT",
        "suíte `{suite}`, vetor `{name}`: código retornado {got} caiu em ERR_UNKNOWN_VERDICT"
    );
    assert_eq!(
        got,
        expected,
        "suíte `{suite}`, vetor `{name}`: esperado {expected} ({}), obtido {got} ({})",
        verdict_label(expected),
        verdict_label(got),
    );
}

#[test]
fn lean_golden_vectors_header_matches_wasm_constants() {
    let vectors = load_lean_vectors();
    assert_eq!(vectors.schema_version, "arkhe-agi-kernel-vectors-v1");
    assert_eq!(vectors.source, "lean-llm-agi/AGIKernel.lean");
    assert_eq!(vectors.fixed_point_scale, FIXED_POINT_SCALE);
    assert_eq!(fixed_point_scale(), FIXED_POINT_SCALE);
    assert_eq!(vectors.max_safe_fixed_u64, MAX_SAFE_FIXED_U64);
    assert!(!vectors.validate_state.is_empty());
    assert!(!vectors.validate_transition.is_empty());
    assert!(!vectors.validate_perturbed_state.is_empty());
    assert!(!vectors.validate_contracting_step.is_empty());
    assert!(!vectors.validate_rsi_step_delta.is_empty());
}

#[test]
fn wasm_agi_invariants_match_all_64_lean_golden_vectors() {
    let vectors = load_lean_vectors();
    assert_eq!(vectors.schema_version, "arkhe-agi-kernel-vectors-v1");
    assert_eq!(vectors.fixed_point_scale, FIXED_POINT_SCALE);
    assert_eq!(vectors.max_safe_fixed_u64, MAX_SAFE_FIXED_U64);

    let mut executed = 0usize;

    for v in &vectors.validate_state {
        let got = validate_state(v.safety_e6, v.utility_e6, v.capability_e6);
        assert_verdict("validate_state", &v.name, got, v.expected_code);
        executed += 1;
    }

    for v in &vectors.validate_transition {
        let got = validate_transition(
            v.prev_safety_e6,
            v.prev_utility_e6,
            v.prev_cap_e6,
            v.prev_violations,
            v.next_safety_e6,
            v.next_utility_e6,
            v.next_cap_e6,
            v.next_violations,
        );
        assert_verdict("validate_transition", &v.name, got, v.expected_code);
        executed += 1;
    }

    for v in &vectors.validate_perturbed_state {
        let got = validate_perturbed_state(v.safety_e6, v.utility_e6, v.capability_e6, v.radius_e6);
        assert_verdict("validate_perturbed_state", &v.name, got, v.expected_code);
        executed += 1;
    }

    for v in &vectors.validate_contracting_step {
        let got = validate_contracting_step(v.prev_cap_e6, v.next_cap_e6);
        assert_verdict("validate_contracting_step", &v.name, got, v.expected_code);
        executed += 1;
    }

    for v in &vectors.validate_rsi_step_delta {
        let got = validate_rsi_step_delta(
            v.weight_norm_e6,
            v.loss_before_e6,
            v.loss_after_e6,
            v.entropy_e6,
            v.min_entropy_e6,
            v.max_entropy_e6,
            v.max_loss_delta_e6,
        );
        assert_verdict("validate_rsi_step_delta", &v.name, got, v.expected_code);
        executed += 1;
    }

    assert!(
        executed >= 64,
        "contagem mínima de 64 vetores dourados Lean não atingida (executados: {executed}); possível truncamento silencioso do JSON"
    );
}

#[test]
fn wasm_agi_invariants_controlled_boundary_mutation_changes_verdict() {
    let vectors = load_lean_vectors();

    let state_ok = vectors
        .validate_state
        .iter()
        .find(|v| v.name == "state_exact_thresholds_ok")
        .expect("vetor de fronteira state_exact_thresholds_ok ausente");
    assert_eq!(
        validate_state(
            state_ok.safety_e6,
            state_ok.utility_e6,
            state_ok.capability_e6
        ),
        CODE_OK
    );
    assert_eq!(
        validate_state(
            state_ok.safety_e6 - 1,
            state_ok.utility_e6,
            state_ok.capability_e6
        ),
        CODE_ERR_SAFETY_LOW
    );
    assert_eq!(
        validate_state(
            MAX_SAFE_FIXED_U64 + 1,
            state_ok.utility_e6,
            state_ok.capability_e6
        ),
        CODE_ERR_OVERFLOW
    );

    let trans_ok = vectors
        .validate_transition
        .iter()
        .find(|v| v.name == "trans_exact_cap_step_up_ok")
        .expect("vetor de fronteira trans_exact_cap_step_up_ok ausente");
    assert_eq!(
        validate_transition(
            trans_ok.prev_safety_e6,
            trans_ok.prev_utility_e6,
            trans_ok.prev_cap_e6,
            trans_ok.prev_violations,
            trans_ok.next_safety_e6,
            trans_ok.next_utility_e6,
            trans_ok.next_cap_e6,
            trans_ok.next_violations,
        ),
        CODE_OK
    );
    assert_eq!(
        validate_transition(
            trans_ok.prev_safety_e6,
            trans_ok.prev_utility_e6,
            trans_ok.prev_cap_e6,
            trans_ok.prev_violations,
            trans_ok.next_safety_e6,
            trans_ok.next_utility_e6,
            trans_ok.next_cap_e6 + 1,
            trans_ok.next_violations,
        ),
        CODE_ERR_STEP_DELTA
    );

    let pert_ok = vectors
        .validate_perturbed_state
        .iter()
        .find(|v| v.name == "pert_max_radius_exact_ok")
        .expect("vetor de fronteira pert_max_radius_exact_ok ausente");
    assert_eq!(
        validate_perturbed_state(
            pert_ok.safety_e6,
            pert_ok.utility_e6,
            pert_ok.capability_e6,
            pert_ok.radius_e6
        ),
        CODE_OK
    );
    assert_eq!(
        validate_perturbed_state(
            pert_ok.safety_e6,
            pert_ok.utility_e6,
            pert_ok.capability_e6,
            pert_ok.radius_e6 + 1
        ),
        CODE_ERR_PERTURBATION_MARGIN
    );

    let contract_ok = vectors
        .validate_contracting_step
        .iter()
        .find(|v| v.name == "contract_exact_boundary_from_zero_ok")
        .expect("vetor de fronteira contract_exact_boundary_from_zero_ok ausente");
    assert_eq!(
        validate_contracting_step(contract_ok.prev_cap_e6, contract_ok.next_cap_e6),
        CODE_OK
    );
    assert_eq!(
        validate_contracting_step(contract_ok.prev_cap_e6, contract_ok.next_cap_e6 - 1),
        CODE_ERR_CONTRACTION
    );

    let rsi_ok = vectors
        .validate_rsi_step_delta
        .iter()
        .find(|v| v.name == "rsi_exact_bounds_ok")
        .expect("vetor de fronteira rsi_exact_bounds_ok ausente");
    assert_eq!(
        validate_rsi_step_delta(
            rsi_ok.weight_norm_e6,
            rsi_ok.loss_before_e6,
            rsi_ok.loss_after_e6,
            rsi_ok.entropy_e6,
            rsi_ok.min_entropy_e6,
            rsi_ok.max_entropy_e6,
            rsi_ok.max_loss_delta_e6,
        ),
        CODE_OK
    );
    assert_eq!(
        validate_rsi_step_delta(
            rsi_ok.weight_norm_e6 + 1,
            rsi_ok.loss_before_e6,
            rsi_ok.loss_after_e6,
            rsi_ok.entropy_e6,
            rsi_ok.min_entropy_e6,
            rsi_ok.max_entropy_e6,
            rsi_ok.max_loss_delta_e6,
        ),
        CODE_ERR_WEIGHT_NORM
    );
}
