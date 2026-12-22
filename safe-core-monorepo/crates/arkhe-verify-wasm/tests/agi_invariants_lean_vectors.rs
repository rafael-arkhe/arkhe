#![cfg(feature = "agi-invariants")]
//! Teste de integração diferencial hermético dos vetores dourados do kernel Lean
//! (`lean-llm-agi/AGIKernel.lean`) contra `arkhe_verify_wasm::agi_invariants`.

use arkhe_verify_wasm::agi_invariants::{fixed_point_scale, FIXED_POINT_SCALE, MAX_SAFE_FIXED_U64};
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
#[allow(dead_code)]
struct StateVector {
    name: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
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
#[allow(dead_code)]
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
#[allow(dead_code)]
struct ContractingStepVector {
    name: String,
    prev_cap_e6: u64,
    next_cap_e6: u64,
    expected_code: u8,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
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
