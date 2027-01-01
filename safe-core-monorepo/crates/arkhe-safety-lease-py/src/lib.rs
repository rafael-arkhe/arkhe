//! PyO3 bindings for `arkhe-safety-lease-core` v2.

use std::collections::HashMap;

use arkhe_safety_lease_core::{
    derive_evm_proof_hash_hex, encode_canonical_signing_bytes_v2,
    parse_and_verify_lease_json_with_hex_keys, parse_lease_json_strict, SafetyEpochLease,
    SafetyLeaseError, SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION,
};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyList};

fn lease_error_to_py(err: SafetyLeaseError) -> PyErr {
    PyValueError::new_err(format!("{}: {}", err.code(), err))
}

fn lease_to_py_dict<'py>(
    py: Python<'py>,
    lease: &SafetyEpochLease,
) -> PyResult<Bound<'py, PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("version", lease.version)?;
    dict.set_item("epoch_id", lease.epoch_id)?;
    dict.set_item("juno_block_height", lease.juno_block_height)?;
    dict.set_item("juno_block_time_secs", lease.juno_block_time_secs)?;
    dict.set_item("juno_block_hash", &lease.juno_block_hash)?;
    dict.set_item("evm_proof_hash", &lease.evm_proof_hash)?;
    dict.set_item("global_estop", lease.global_estop)?;
    dict.set_item("safety_veto_active", lease.safety_veto_active)?;
    dict.set_item("local_estop_revoked", lease.local_estop_revoked)?;
    dict.set_item("revocation_reason", lease.revocation_reason.as_deref())?;
    dict.set_item("issued_at_unix_secs", lease.issued_at_unix_secs)?;
    dict.set_item("ttl_secs", lease.ttl_secs)?;
    dict.set_item("max_clock_skew_secs", lease.max_clock_skew_secs)?;
    dict.set_item("threshold", lease.threshold)?;
    let sigs = PyList::empty(py);
    for sig in &lease.signatures {
        let sig_dict = PyDict::new(py);
        sig_dict.set_item("key_id", &sig.key_id)?;
        sig_dict.set_item("verifying_key_hex", &sig.verifying_key_hex)?;
        sig_dict.set_item("signature_hex", &sig.signature_hex)?;
        sigs.append(sig_dict)?;
    }
    dict.set_item("signatures", sigs)?;
    Ok(dict)
}

#[pyfunction]
#[pyo3(signature = (juno_block_height, juno_block_time_secs, juno_block_hash))]
fn derive_evm_proof_hash(
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> String {
    derive_evm_proof_hash_hex(juno_block_height, juno_block_time_secs, juno_block_hash)
}

#[pyfunction]
#[pyo3(signature = (raw_json))]
fn parse_lease_json<'py>(py: Python<'py>, raw_json: &str) -> PyResult<Bound<'py, PyDict>> {
    let lease = parse_lease_json_strict(raw_json.as_bytes()).map_err(lease_error_to_py)?;
    lease_to_py_dict(py, &lease)
}

#[pyfunction]
#[pyo3(signature = (raw_json, trusted_keys_hex, min_threshold, now_unix_secs))]
fn parse_and_verify_lease_json<'py>(
    py: Python<'py>,
    raw_json: &str,
    trusted_keys_hex: HashMap<String, String>,
    min_threshold: u32,
    now_unix_secs: u64,
) -> PyResult<Bound<'py, PyDict>> {
    let lease = parse_and_verify_lease_json_with_hex_keys(
        raw_json.as_bytes(),
        &trusted_keys_hex,
        min_threshold,
        now_unix_secs,
    )
    .map_err(lease_error_to_py)?;
    lease_to_py_dict(py, &lease)
}

#[pyfunction]
#[pyo3(signature = (
    version,
    epoch_id,
    juno_block_height,
    juno_block_time_secs,
    juno_block_hash,
    evm_proof_hash,
    global_estop,
    safety_veto_active,
    local_estop_revoked,
    revocation_reason,
    issued_at_unix_secs,
    ttl_secs,
    max_clock_skew_secs,
    threshold
))]
#[allow(clippy::too_many_arguments)]
fn canonical_signing_bytes<'py>(
    py: Python<'py>,
    version: u32,
    epoch_id: u64,
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
    evm_proof_hash: &str,
    global_estop: bool,
    safety_veto_active: bool,
    local_estop_revoked: bool,
    revocation_reason: Option<&str>,
    issued_at_unix_secs: u64,
    ttl_secs: u64,
    max_clock_skew_secs: u64,
    threshold: u32,
) -> Bound<'py, PyBytes> {
    let bytes = encode_canonical_signing_bytes_v2(
        version,
        epoch_id,
        juno_block_height,
        juno_block_time_secs,
        juno_block_hash,
        evm_proof_hash,
        global_estop,
        safety_veto_active,
        local_estop_revoked,
        revocation_reason,
        issued_at_unix_secs,
        ttl_secs,
        max_clock_skew_secs,
        threshold,
    );
    PyBytes::new(py, &bytes)
}

#[pymodule]
fn _arkhe_safety_lease_core(py: Python<'_>, m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add(
        "SAFETY_EPOCH_LEASE_DOMAIN",
        PyBytes::new(py, SAFETY_EPOCH_LEASE_DOMAIN),
    )?;
    m.add("SAFETY_EPOCH_LEASE_VERSION", SAFETY_EPOCH_LEASE_VERSION)?;
    m.add_function(wrap_pyfunction!(canonical_signing_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(derive_evm_proof_hash, m)?)?;
    m.add_function(wrap_pyfunction!(parse_lease_json, m)?)?;
    m.add_function(wrap_pyfunction!(parse_and_verify_lease_json, m)?)?;
    Ok(())
}
