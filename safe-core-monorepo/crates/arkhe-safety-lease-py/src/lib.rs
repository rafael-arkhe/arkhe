//! PyO3 bindings for `arkhe-safety-lease-core` v2.

use arkhe_safety_lease_core::{
    encode_canonical_signing_bytes_v2, SAFETY_EPOCH_LEASE_DOMAIN, SAFETY_EPOCH_LEASE_VERSION,
};
use pyo3::prelude::*;
use pyo3::types::PyBytes;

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
    Ok(())
}
