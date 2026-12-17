//! Canonical v2 `SafetyEpochLease` binary encoder, Ed25519 signer, and fail-closed
//! verifier shared across `arkhe` (via PyO3) and `quadratic-agi` (`arkhe-jules-safety-sidecar`).
//!
//! Version 2 (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`) cryptographically signs `local_estop_revoked`
//! and `revocation_reason` so revocation state cannot be stripped or forged without invalidating
//! the Ed25519 signature.

pub mod authority;

pub use authority::{
    AUTHORITY_TOKEN_DOMAIN, AuthorityError, AuthorityToken, DEFAULT_REVOCATION_TABLE_PATH,
    GraduatedResponse, GraduatedStage, LIVE_REVOCATION_TABLE_DOMAIN, LIVE_REVOCATION_TABLE_VERSION,
    LiveRevocationTable, PROVISIONAL_PERMISSION_DOMAIN, ProvisionalPermissionState,
    ProvisionalPermissionToken, REVOCATION_TABLE_PATH_ENV, SharedMemoryRevocationBus,
    StageTransitionReceipt,
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const SAFETY_EPOCH_LEASE_DOMAIN: &[u8] = b"ARKHE:SAFETY:EPOCH_LEASE:v2\0";
pub const SAFETY_EPOCH_LEASE_VERSION: u32 = 2;
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;
pub const DEFAULT_SAFETY_LEASE_BUS_PATH: &str = "/dev/shm/arkhe-safety-epoch-lease.json";
pub const SAFETY_LEASE_BUS_PATH_ENV: &str = "ARKHE_SAFETY_LEASE_PATH";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyLeaseError {
    #[error("safety epoch lease unavailable or unreadable: {0}")]
    Unavailable(String),
    #[error("safety epoch lease payload corrupted: {0}")]
    Corrupted(String),
    #[error("unsupported safety epoch lease version: {0}")]
    UnsupportedVersion(u32),
    #[error("local host E-stop revoked safety epoch lease: {0}")]
    LocalEStopRevoked(String),
    #[error("global E-stop active in safety epoch lease")]
    GlobalEStopActive,
    #[error("on-chain SAFETY_VETO active in safety epoch lease")]
    OnChainVetoActive,
    #[error("invalid on-chain anchor in safety epoch lease: {0}")]
    InvalidAnchor(String),
    #[error("invalid TTL configuration in safety epoch lease: {0}")]
    InvalidTtl(String),
    #[error("unknown lease signer key_id: {0}")]
    UnknownKey(String),
    #[error("invalid lease signature for key_id={key_id}: {reason}")]
    InvalidSignature { key_id: String, reason: String },
    #[error("insufficient valid lease signatures: got {got}, required {required}")]
    InsufficientThreshold { got: u32, required: u32 },
    #[error("safety epoch lease expired (wall clock)")]
    ExpiredWallClock,
    #[error("safety epoch lease expired (local monotonic clock)")]
    ExpiredMonotonic,
    #[error("safety epoch lease issued too far in the future beyond clock skew tolerance")]
    FutureIssued,
    #[error("block height replay detected: provided={provided}, last_seen={last_seen}")]
    BlockHeightReplay { provided: u64, last_seen: u64 },
    #[error("epoch replay detected at height {height}: provided={provided}, last_seen={last_seen}")]
    EpochReplay {
        height: u64,
        provided: u64,
        last_seen: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseSignature {
    pub key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyEpochLease {
    pub version: u32,
    pub epoch_id: u64,
    pub juno_block_height: u64,
    pub juno_block_time_secs: u64,
    pub juno_block_hash: String,
    pub evm_proof_hash: String,
    pub global_estop: bool,
    pub safety_veto_active: bool,
    #[serde(default)]
    pub local_estop_revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub issued_at_unix_secs: u64,
    pub ttl_secs: u64,
    #[serde(default = "default_clock_skew_secs")]
    pub max_clock_skew_secs: u64,
    #[serde(default = "default_threshold")]
    pub threshold: u32,
    pub signatures: Vec<LeaseSignature>,
}

fn default_clock_skew_secs() -> u64 {
    DEFAULT_MAX_CLOCK_SKEW_SECS
}

fn default_threshold() -> u32 {
    1
}

/// Canonical v2 binary payload encoder shared by Rust and Python PyO3 bindings.
#[allow(clippy::too_many_arguments)]
pub fn encode_canonical_signing_bytes_v2(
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
) -> Vec<u8> {
    let reason_extra = revocation_reason.map_or(1, |r| 1 + 4 + r.len());
    let mut buf = Vec::with_capacity(
        SAFETY_EPOCH_LEASE_DOMAIN.len()
            + 4
            + 8 * 6
            + 4 * 3
            + 3
            + juno_block_hash.len()
            + evm_proof_hash.len()
            + reason_extra,
    );
    buf.extend_from_slice(SAFETY_EPOCH_LEASE_DOMAIN);
    buf.extend_from_slice(&version.to_le_bytes());
    buf.extend_from_slice(&epoch_id.to_le_bytes());
    buf.extend_from_slice(&juno_block_height.to_le_bytes());
    buf.extend_from_slice(&juno_block_time_secs.to_le_bytes());
    buf.extend_from_slice(&(juno_block_hash.len() as u32).to_le_bytes());
    buf.extend_from_slice(juno_block_hash.as_bytes());
    buf.extend_from_slice(&(evm_proof_hash.len() as u32).to_le_bytes());
    buf.extend_from_slice(evm_proof_hash.as_bytes());
    buf.push(u8::from(global_estop));
    buf.push(u8::from(safety_veto_active));
    buf.push(u8::from(local_estop_revoked));
    match revocation_reason {
        Some(reason) => {
            buf.push(1u8);
            buf.extend_from_slice(&(reason.len() as u32).to_le_bytes());
            buf.extend_from_slice(reason.as_bytes());
        }
        None => {
            buf.push(0u8);
        }
    }
    buf.extend_from_slice(&issued_at_unix_secs.to_le_bytes());
    buf.extend_from_slice(&ttl_secs.to_le_bytes());
    buf.extend_from_slice(&max_clock_skew_secs.to_le_bytes());
    buf.extend_from_slice(&threshold.to_le_bytes());
    buf
}

impl SafetyEpochLease {
    /// Produces the exact canonical v2 binary signing payload shared across
    /// `arkhe`, `quadratic-agi`, and `arkhe-chain`.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        encode_canonical_signing_bytes_v2(
            self.version,
            self.epoch_id,
            self.juno_block_height,
            self.juno_block_time_secs,
            &self.juno_block_hash,
            &self.evm_proof_hash,
            self.global_estop,
            self.safety_veto_active,
            self.local_estop_revoked,
            self.revocation_reason.as_deref(),
            self.issued_at_unix_secs,
            self.ttl_secs,
            self.max_clock_skew_secs,
            self.threshold,
        )
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let payload = self.canonical_signing_bytes();
        let sig = signing_key.sign(&payload);
        self.signatures.push(LeaseSignature {
            key_id: key_id.into(),
            verifying_key_hex: hex::encode(signing_key.verifying_key().as_bytes()),
            signature_hex: hex::encode(sig.to_bytes()),
        });
    }
}

#[derive(Debug, Clone)]
pub struct SharedMemoryLeaseBus {
    path: PathBuf,
}

impl SharedMemoryLeaseBus {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_lease(&self, lease: &SafetyEpochLease) -> Result<(), SafetyLeaseError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| SafetyLeaseError::Unavailable(e.to_string()))?;
            }
        }
        let encoded = serde_json::to_vec(lease)
            .map_err(|e| SafetyLeaseError::Corrupted(format!("encode failed: {e}")))?;
        let tmp_path = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            current_unix_nanos()
        ));
        std::fs::write(&tmp_path, &encoded)
            .map_err(|e| SafetyLeaseError::Unavailable(e.to_string()))?;
        std::fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            SafetyLeaseError::Unavailable(e.to_string())
        })?;
        Ok(())
    }

    pub fn read_lease(&self) -> Result<SafetyEpochLease, SafetyLeaseError> {
        let raw = std::fs::read(&self.path)
            .map_err(|e| SafetyLeaseError::Unavailable(format!("{}: {e}", self.path.display())))?;
        serde_json::from_slice::<SafetyEpochLease>(&raw)
            .map_err(|e| SafetyLeaseError::Corrupted(e.to_string()))
    }
}

#[derive(Debug, Default)]
struct ReplayAndMonotonicState {
    max_seen_height: u64,
    max_seen_epoch: u64,
    current_lease_key: Option<(u64, u64)>,
    current_lease_observed_at: Option<Instant>,
    current_lease_monotonic_budget_secs: u64,
}

#[derive(Debug)]
pub struct SafetyEpochLeaseVerifier {
    trusted_keys: HashMap<String, VerifyingKey>,
    min_threshold: u32,
    bus: Option<SharedMemoryLeaseBus>,
    state: Mutex<ReplayAndMonotonicState>,
}

impl SafetyEpochLeaseVerifier {
    pub fn new(trusted_keys: HashMap<String, VerifyingKey>, min_threshold: u32) -> Self {
        Self {
            trusted_keys,
            min_threshold: min_threshold.max(1),
            bus: None,
            state: Mutex::new(ReplayAndMonotonicState::default()),
        }
    }

    pub fn with_single_key(key_id: impl Into<String>, verifying_key: VerifyingKey) -> Self {
        let mut keys = HashMap::new();
        keys.insert(key_id.into(), verifying_key);
        Self::new(keys, 1)
    }

    pub fn with_bus(mut self, bus: SharedMemoryLeaseBus) -> Self {
        self.bus = Some(bus);
        self
    }

    pub fn verify_from_bus(&self) -> Result<SafetyEpochLease, SafetyLeaseError> {
        let bus = self
            .bus
            .as_ref()
            .ok_or_else(|| SafetyLeaseError::Unavailable("lease bus not configured".into()))?;
        let lease = bus.read_lease()?;
        self.verify_lease_at(&lease, current_unix_secs(), Instant::now())?;
        Ok(lease)
    }

    pub fn verify_lease_at(
        &self,
        lease: &SafetyEpochLease,
        now_unix_secs: u64,
        now_monotonic: Instant,
    ) -> Result<(), SafetyLeaseError> {
        if lease.version != SAFETY_EPOCH_LEASE_VERSION {
            return Err(SafetyLeaseError::UnsupportedVersion(lease.version));
        }
        if lease.juno_block_height == 0 || lease.juno_block_time_secs == 0 {
            return Err(SafetyLeaseError::InvalidAnchor(
                "juno block height/time must be non-zero".into(),
            ));
        }
        if lease.juno_block_hash.trim().is_empty() {
            return Err(SafetyLeaseError::InvalidAnchor(
                "juno_block_hash must be non-empty".into(),
            ));
        }
        validate_evm_proof_hash(&lease.evm_proof_hash)?;
        if lease.ttl_secs == 0 {
            return Err(SafetyLeaseError::InvalidTtl(
                "ttl_secs must be greater than zero".into(),
            ));
        }

        let required_threshold = lease.threshold.max(self.min_threshold);
        let payload = lease.canonical_signing_bytes();
        let mut seen_key_ids = HashSet::new();
        let mut valid_sigs: u32 = 0;

        for sig_entry in &lease.signatures {
            if !seen_key_ids.insert(sig_entry.key_id.as_str()) {
                return Err(SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "duplicate_key_id".into(),
                });
            }
            let trusted_vk = self
                .trusted_keys
                .get(&sig_entry.key_id)
                .ok_or_else(|| SafetyLeaseError::UnknownKey(sig_entry.key_id.clone()))?;
            let expected_vk_hex = hex::encode(trusted_vk.as_bytes());
            if sig_entry.verifying_key_hex != expected_vk_hex {
                return Err(SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "verifying_key_mismatch".into(),
                });
            }
            let sig_bytes = hex::decode(sig_entry.signature_hex.trim()).map_err(|_| {
                SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: "invalid_signature_hex".into(),
                }
            })?;
            let sig_arr: [u8; 64] =
                sig_bytes
                    .try_into()
                    .map_err(|_| SafetyLeaseError::InvalidSignature {
                        key_id: sig_entry.key_id.clone(),
                        reason: "invalid_signature_length".into(),
                    })?;
            let signature = Signature::from_bytes(&sig_arr);
            trusted_vk
                .verify_strict(&payload, &signature)
                .map_err(|e| SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: e.to_string(),
                })?;
            valid_sigs = valid_sigs.saturating_add(1);
        }

        if valid_sigs < required_threshold {
            return Err(SafetyLeaseError::InsufficientThreshold {
                got: valid_sigs,
                required: required_threshold,
            });
        }

        if lease.local_estop_revoked {
            return Err(SafetyLeaseError::LocalEStopRevoked(
                lease
                    .revocation_reason
                    .clone()
                    .unwrap_or_else(|| "local_estop".into()),
            ));
        }
        if lease.global_estop {
            return Err(SafetyLeaseError::GlobalEStopActive);
        }
        if lease.safety_veto_active {
            return Err(SafetyLeaseError::OnChainVetoActive);
        }

        if now_unix_secs.saturating_add(lease.max_clock_skew_secs) < lease.issued_at_unix_secs {
            return Err(SafetyLeaseError::FutureIssued);
        }
        let max_valid_unix = lease
            .issued_at_unix_secs
            .saturating_add(lease.ttl_secs)
            .saturating_add(lease.max_clock_skew_secs);
        if now_unix_secs > max_valid_unix {
            return Err(SafetyLeaseError::ExpiredWallClock);
        }

        let mut state = self.state.lock().map_err(|_| {
            SafetyLeaseError::Unavailable("safety epoch lease verifier state lock poisoned".into())
        })?;
        if lease.juno_block_height < state.max_seen_height {
            return Err(SafetyLeaseError::BlockHeightReplay {
                provided: lease.juno_block_height,
                last_seen: state.max_seen_height,
            });
        }
        if lease.juno_block_height == state.max_seen_height && lease.epoch_id < state.max_seen_epoch
        {
            return Err(SafetyLeaseError::EpochReplay {
                height: lease.juno_block_height,
                provided: lease.epoch_id,
                last_seen: state.max_seen_epoch,
            });
        }

        let lease_key = (lease.juno_block_height, lease.epoch_id);
        if state.current_lease_key != Some(lease_key) {
            state.max_seen_height = lease.juno_block_height;
            state.max_seen_epoch = lease.epoch_id;
            state.current_lease_key = Some(lease_key);
            state.current_lease_observed_at = Some(now_monotonic);
            let remaining_wall = max_valid_unix.saturating_sub(now_unix_secs);
            state.current_lease_monotonic_budget_secs =
                remaining_wall.min(lease.ttl_secs.saturating_add(lease.max_clock_skew_secs));
        } else if let Some(observed_at) = state.current_lease_observed_at {
            let elapsed_secs = now_monotonic
                .saturating_duration_since(observed_at)
                .as_secs();
            if elapsed_secs > state.current_lease_monotonic_budget_secs {
                return Err(SafetyLeaseError::ExpiredMonotonic);
            }
        }

        Ok(())
    }
}

fn validate_evm_proof_hash(raw: &str) -> Result<(), SafetyLeaseError> {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let bytes = hex::decode(trimmed)
        .map_err(|_| SafetyLeaseError::InvalidAnchor("evm_proof_hash is not valid hex".into()))?;
    if bytes.len() != 32 {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash must be 32 bytes".into(),
        ));
    }
    if bytes.iter().all(|&b| b == 0) {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash must be non-zero".into(),
        ));
    }
    Ok(())
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_lease(
        sk: &SigningKey,
        local_revoked: bool,
        reason: Option<&str>,
    ) -> SafetyEpochLease {
        let mut lease = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 7,
            juno_block_height: 1000,
            juno_block_time_secs: 1_700_000_000,
            juno_block_hash: "juno_hash_v2".into(),
            evm_proof_hash: "ab".repeat(32),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: local_revoked,
            revocation_reason: reason.map(ToOwned::to_owned),
            issued_at_unix_secs: 1_700_000_000,
            ttl_secs: 30,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        lease.sign_with("dist-v1", sk);
        lease
    }

    #[test]
    fn canonical_v2_signs_local_estop_revoked_and_revocation_reason() {
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("dist-v1", sk.verifying_key());
        let now = 1_700_000_005;
        let mono = Instant::now();

        // Nominal v2 lease passes
        let nominal = sample_lease(&sk, false, None);
        assert!(
            nominal
                .canonical_signing_bytes()
                .starts_with(b"ARKHE:SAFETY:EPOCH_LEASE:v2\0")
        );
        assert!(verifier.verify_lease_at(&nominal, now, mono).is_ok());

        // Stripping local_estop_revoked from a signed revoked lease MUST fail signature verification
        let mut stripped = sample_lease(&sk, true, Some("hardware_estop"));
        stripped.local_estop_revoked = false;
        stripped.revocation_reason = None;
        assert!(matches!(
            verifier.verify_lease_at(&stripped, now, mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        // Altering revocation_reason on a signed lease MUST change canonical bytes and fail signature
        let mut altered_reason = sample_lease(&sk, false, Some("none"));
        altered_reason.revocation_reason = Some("tampered".into());
        assert!(matches!(
            verifier.verify_lease_at(&altered_reason, now, mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        // Version 1 leases are rejected fail-closed
        let mut v1 = sample_lease(&sk, false, None);
        v1.version = 1;
        assert_eq!(
            verifier.verify_lease_at(&v1, now, mono),
            Err(SafetyLeaseError::UnsupportedVersion(1))
        );
    }
}
