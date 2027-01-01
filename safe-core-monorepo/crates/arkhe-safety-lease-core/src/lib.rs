//! Canonical v2 `SafetyEpochLease` binary encoder, Ed25519 signer, and fail-closed
//! verifier shared across `arkhe` (via PyO3) and `quadratic-agi` (`arkhe-jules-safety-sidecar`).
//!
//! Version 2 (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`) cryptographically signs `local_estop_revoked`
//! and `revocation_reason` so revocation state cannot be stripped or forged without invalidating
//! the Ed25519 signature.

pub mod authority;

pub use authority::{
    AuthorityError, AuthorityPqcPolicy, AuthoritySignatureAlgorithm, AuthorityToken,
    AuthorityTrustedKey, GraduatedResponse, GraduatedStage, LiveRevocationTable,
    ProvisionalPermissionState, ProvisionalPermissionToken, SharedMemoryRevocationBus,
    StageTransitionReceipt, AUTHORITY_TOKEN_DOMAIN, AUTHORITY_TOKEN_FIPS204_CONTEXT,
    DEFAULT_REVOCATION_TABLE_MAX_AGE_SECS, DEFAULT_REVOCATION_TABLE_PATH,
    LIVE_REVOCATION_TABLE_DOMAIN, LIVE_REVOCATION_TABLE_VERSION, PROVISIONAL_PERMISSION_DOMAIN,
    REVOCATION_TABLE_PATH_ENV,
};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::de::{DeserializeSeed, Error as DeError, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const SAFETY_EPOCH_LEASE_DOMAIN: &[u8] = b"ARKHE:SAFETY:EPOCH_LEASE:v2\0";
pub const EVM_HEARTBEAT_PROOF_DOMAIN: &[u8] = b"ARKHE:SAFETY:EVM_HEARTBEAT_PROOF:v1\0";
pub const SAFETY_EPOCH_LEASE_VERSION: u32 = 2;
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;
pub const MAX_LEASE_JSON_DEPTH: usize = 32;
pub const DEFAULT_SAFETY_LEASE_BUS_PATH: &str = "/dev/shm/arkhe-safety-epoch-lease.json";
pub const SAFETY_LEASE_BUS_PATH_ENV: &str = "ARKHE_SAFETY_LEASE_PATH";
pub const GOLDEN_VECTORS_V2_JSON: &str =
    include_str!("../fixtures/safety_epoch_lease_v2_vectors.json");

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
    #[error(
        "epoch replay detected at height {height}: provided={provided}, last_seen={last_seen}"
    )]
    EpochReplay {
        height: u64,
        provided: u64,
        last_seen: u64,
    },
}

impl SafetyLeaseError {
    /// Returns the canonical machine-readable error code shared across Rust and Python.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable(_) => "UNAVAILABLE",
            Self::Corrupted(_) => "CORRUPTED",
            Self::UnsupportedVersion(_) => "UNSUPPORTED_VERSION",
            Self::LocalEStopRevoked(_) => "LOCAL_ESTOP_REVOKED",
            Self::GlobalEStopActive => "GLOBAL_ESTOP_ACTIVE",
            Self::OnChainVetoActive => "ON_CHAIN_VETO_ACTIVE",
            Self::InvalidAnchor(_) => "INVALID_ANCHOR",
            Self::InvalidTtl(_) => "INVALID_TTL",
            Self::UnknownKey(_) => "UNKNOWN_KEY",
            Self::InvalidSignature { .. } => "INVALID_SIGNATURE",
            Self::InsufficientThreshold { .. } => "INSUFFICIENT_THRESHOLD",
            Self::ExpiredWallClock => "EXPIRED_WALL_CLOCK",
            Self::ExpiredMonotonic => "EXPIRED_MONOTONIC",
            Self::FutureIssued => "FUTURE_ISSUED",
            Self::BlockHeightReplay { .. } => "BLOCK_HEIGHT_REPLAY",
            Self::EpochReplay { .. } => "EPOCH_REPLAY",
        }
    }
}

struct StrictJsonValueSeed<'a> {
    depth: usize,
    max_depth: usize,
    failure: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for StrictJsonValueSeed<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJsonValueSeed<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("strict F0.1 JSON value without duplicate keys")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: DeError,
    {
        if value.is_finite() {
            Ok(())
        } else {
            *self.failure = Some("non-finite floating point number in JSON".into());
            Err(DeError::custom("non-finite floating point number in JSON"))
        }
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            let msg = format!("JSON nesting depth exceeds limit {}", self.max_depth);
            *self.failure = Some(msg.clone());
            return Err(DeError::custom(msg));
        }
        while seq
            .next_element_seed(StrictJsonValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                failure: self.failure,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth.saturating_add(1);
        if next_depth > self.max_depth {
            let msg = format!("JSON nesting depth exceeds limit {}", self.max_depth);
            *self.failure = Some(msg.clone());
            return Err(DeError::custom(msg));
        }
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                let msg = format!("duplicate JSON key rejected under F0.1: '{key}'");
                *self.failure = Some(msg.clone());
                return Err(DeError::custom(msg));
            }
            map.next_value_seed(StrictJsonValueSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                failure: self.failure,
            })?;
        }
        Ok(())
    }
}

/// Parses a `SafetyEpochLease` JSON payload under strict F0.1 semantics
/// (rejecting duplicate keys, unknown fields, excessive nesting, and trailing tokens).
pub fn parse_lease_json_strict(raw: &[u8]) -> Result<SafetyEpochLease, SafetyLeaseError> {
    let mut failure: Option<String> = None;
    let mut deserializer = serde_json::Deserializer::from_slice(raw);
    let seed = StrictJsonValueSeed {
        depth: 0,
        max_depth: MAX_LEASE_JSON_DEPTH,
        failure: &mut failure,
    };
    let parsed = seed.deserialize(&mut deserializer);
    if let Some(reason) = failure {
        return Err(SafetyLeaseError::Corrupted(reason));
    }
    parsed.map_err(|e| SafetyLeaseError::Corrupted(e.to_string()))?;
    deserializer
        .end()
        .map_err(|e| SafetyLeaseError::Corrupted(format!("trailing JSON tokens: {e}")))?;

    serde_json::from_slice::<SafetyEpochLease>(raw)
        .map_err(|e| SafetyLeaseError::Corrupted(e.to_string()))
}

/// Parses a `SafetyEpochLease` JSON payload under strict F0.1 semantics and verifies
/// its cryptographic signatures, anchor derivation, safety flags, and wall-clock TTL.
pub fn parse_and_verify_lease_json(
    raw: &[u8],
    trusted_keys: &HashMap<String, VerifyingKey>,
    min_threshold: u32,
    now_unix_secs: u64,
) -> Result<SafetyEpochLease, SafetyLeaseError> {
    let lease = parse_lease_json_strict(raw)?;
    let _max_valid_unix =
        verify_lease_stateless(&lease, trusted_keys, min_threshold.max(1), now_unix_secs)?;
    Ok(lease)
}

fn decode_strict_lower_hex(
    raw: &str,
    expected_bytes: usize,
    allow_0x: bool,
) -> Result<Vec<u8>, &'static str> {
    let hex_str = if allow_0x {
        raw.strip_prefix("0x").unwrap_or(raw)
    } else {
        raw
    };
    if !hex_str
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("hex value must be strict lowercase ASCII [0-9a-f]");
    }
    if hex_str.len() != expected_bytes * 2 {
        return Err("invalid hex length");
    }
    hex::decode(hex_str).map_err(|_| "invalid hex encoding")
}

/// Hex-key adapter over [`parse_and_verify_lease_json`] for FFI/PyO3 callers.
pub fn parse_and_verify_lease_json_with_hex_keys(
    raw: &[u8],
    trusted_keys_hex: &HashMap<String, String>,
    min_threshold: u32,
    now_unix_secs: u64,
) -> Result<SafetyEpochLease, SafetyLeaseError> {
    let mut trusted_keys = HashMap::with_capacity(trusted_keys_hex.len());
    for (key_id, vk_hex) in trusted_keys_hex {
        let vk_bytes = decode_strict_lower_hex(vk_hex, 32, false).map_err(|_| {
            SafetyLeaseError::Corrupted(format!("invalid trusted verifying key hex for {key_id}"))
        })?;
        let vk_arr: [u8; 32] = vk_bytes.try_into().map_err(|_| {
            SafetyLeaseError::Corrupted(format!(
                "invalid trusted verifying key length for {key_id}"
            ))
        })?;
        let vk = VerifyingKey::from_bytes(&vk_arr).map_err(|_| {
            SafetyLeaseError::Corrupted(format!(
                "invalid trusted Ed25519 verifying key for {key_id}"
            ))
        })?;
        trusted_keys.insert(key_id.clone(), vk);
    }
    parse_and_verify_lease_json(raw, &trusted_keys, min_threshold, now_unix_secs)
}

/// Returns the lowercase hex-encoded deterministic 32-byte `evm_proof_hash`.
pub fn derive_evm_proof_hash_hex(
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> String {
    hex::encode(derive_evm_proof_hash(
        juno_block_height,
        juno_block_time_secs,
        juno_block_hash,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseSignature {
    pub key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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

/// Computes the deterministic 32-byte SHA-256 proof hash passed to
/// `SafetyPlane.sol::recordHeartbeat` and embedded in [`SafetyEpochLease::evm_proof_hash`].
pub fn derive_evm_proof_hash(
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(EVM_HEARTBEAT_PROOF_DOMAIN);
    hasher.update(juno_block_height.to_le_bytes());
    hasher.update(juno_block_time_secs.to_le_bytes());
    hasher.update((juno_block_hash.len() as u32).to_le_bytes());
    hasher.update(juno_block_hash.as_bytes());
    hasher.finalize().into()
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

    /// Constructs a host-local immediate revocation record for shared memory.
    pub fn local_revocation(reason: impl Into<String>, now_unix_secs: u64) -> Self {
        Self {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: u64::MAX,
            juno_block_height: 0,
            juno_block_time_secs: 0,
            juno_block_hash: String::new(),
            evm_proof_hash: String::new(),
            global_estop: true,
            safety_veto_active: false,
            local_estop_revoked: true,
            revocation_reason: Some(reason.into()),
            issued_at_unix_secs: now_unix_secs,
            ttl_secs: 0,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        }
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

    pub fn from_env() -> Option<Self> {
        std::env::var(SAFETY_LEASE_BUS_PATH_ENV)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(Self::new)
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
        parse_lease_json_strict(&raw)
    }

    /// Immediately invalidates the host-local lease in shared memory upon local E-stop
    /// so all other processes on the same host fail closed without waiting for the next block.
    pub fn invalidate_local(&self, reason: impl Into<String>) -> Result<(), SafetyLeaseError> {
        let reason_str = reason.into();
        let now_unix = current_unix_secs();
        let revoked = match self.read_lease() {
            Ok(mut existing) => {
                existing.local_estop_revoked = true;
                existing.global_estop = true;
                existing.revocation_reason = Some(reason_str);
                existing
            }
            Err(_) => SafetyEpochLease::local_revocation(reason_str, now_unix),
        };
        self.write_lease(&revoked)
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

    /// Returns the bound [`SharedMemoryLeaseBus`], if any.
    pub fn bus(&self) -> Option<&SharedMemoryLeaseBus> {
        self.bus.as_ref()
    }

    /// Intentionally poisons the internal state mutex for fail-closed consumer tests.
    #[cfg(feature = "test-support")]
    pub fn poison_state_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = self.state.lock().unwrap();
            panic!("intentional poison for fail-closed test");
        }));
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
        let max_valid_unix =
            verify_lease_stateless(lease, &self.trusted_keys, self.min_threshold, now_unix_secs)?;

        let mut state = self.state.lock().map_err(|_| {
            SafetyLeaseError::Unavailable("safety epoch lease verifier state lock poisoned".into())
        })?;
        if lease.juno_block_height < state.max_seen_height {
            return Err(SafetyLeaseError::BlockHeightReplay {
                provided: lease.juno_block_height,
                last_seen: state.max_seen_height,
            });
        }
        if lease.epoch_id < state.max_seen_epoch {
            return Err(SafetyLeaseError::EpochReplay {
                height: lease.juno_block_height,
                provided: lease.epoch_id,
                last_seen: state.max_seen_epoch,
            });
        }

        let lease_key = (lease.juno_block_height, lease.epoch_id);
        if state.current_lease_key != Some(lease_key) {
            state.max_seen_height = state.max_seen_height.max(lease.juno_block_height);
            state.max_seen_epoch = state.max_seen_epoch.max(lease.epoch_id);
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

fn verify_lease_stateless(
    lease: &SafetyEpochLease,
    trusted_keys: &HashMap<String, VerifyingKey>,
    min_threshold: u32,
    now_unix_secs: u64,
) -> Result<u64, SafetyLeaseError> {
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
    let proof_bytes = validate_evm_proof_hash_format(&lease.evm_proof_hash)?;
    if lease.ttl_secs == 0 {
        return Err(SafetyLeaseError::InvalidTtl(
            "ttl_secs must be greater than zero".into(),
        ));
    }

    let required_threshold = lease.threshold.max(min_threshold.max(1));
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
        let trusted_vk = trusted_keys
            .get(&sig_entry.key_id)
            .ok_or_else(|| SafetyLeaseError::UnknownKey(sig_entry.key_id.clone()))?;
        let expected_vk_hex = hex::encode(trusted_vk.as_bytes());
        if sig_entry.verifying_key_hex != expected_vk_hex {
            return Err(SafetyLeaseError::InvalidSignature {
                key_id: sig_entry.key_id.clone(),
                reason: "verifying_key_mismatch".into(),
            });
        }
        let sig_bytes =
            decode_strict_lower_hex(&sig_entry.signature_hex, 64, false).map_err(|reason| {
                SafetyLeaseError::InvalidSignature {
                    key_id: sig_entry.key_id.clone(),
                    reason: format!("invalid_signature_hex: {reason}"),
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

    validate_evm_proof_hash_derivation(
        &proof_bytes,
        lease.juno_block_height,
        lease.juno_block_time_secs,
        &lease.juno_block_hash,
    )?;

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

    Ok(max_valid_unix)
}

fn validate_evm_proof_hash_format(raw: &str) -> Result<[u8; 32], SafetyLeaseError> {
    let bytes = decode_strict_lower_hex(raw, 32, true)
        .map_err(|reason| SafetyLeaseError::InvalidAnchor(format!("evm_proof_hash: {reason}")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SafetyLeaseError::InvalidAnchor("evm_proof_hash must be 32 bytes".into()))?;
    if arr.iter().all(|&b| b == 0) {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash must be non-zero".into(),
        ));
    }
    Ok(arr)
}

fn validate_evm_proof_hash_derivation(
    proof_bytes: &[u8; 32],
    juno_block_height: u64,
    juno_block_time_secs: u64,
    juno_block_hash: &str,
) -> Result<(), SafetyLeaseError> {
    let expected = derive_evm_proof_hash(juno_block_height, juno_block_time_secs, juno_block_hash);
    if proof_bytes.as_slice() != expected.as_slice() {
        return Err(SafetyLeaseError::InvalidAnchor(
            "evm_proof_hash does not match expected derivation".into(),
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
            evm_proof_hash: hex::encode(derive_evm_proof_hash(1000, 1_700_000_000, "juno_hash_v2")),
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
        assert!(nominal
            .canonical_signing_bytes()
            .starts_with(b"ARKHE:SAFETY:EPOCH_LEASE:v2\0"));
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

    #[test]
    fn poisoned_state_mutex_fails_closed_with_unavailable() {
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key(
            "dist-poison-v1",
            signing_key.verifying_key(),
        );
        let now = 1_700_000_005;
        let lease = sample_lease(&signing_key, false, None);
        let mut lease = lease;
        lease.signatures.clear();
        lease.sign_with("dist-poison-v1", &signing_key);

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = verifier.state.lock().unwrap();
            panic!("intentional poison for fail-closed test");
        }));

        let err = verifier
            .verify_lease_at(&lease, now, Instant::now())
            .expect_err("poisoned mutex must fail closed");
        assert!(
            matches!(err, SafetyLeaseError::Unavailable(_)),
            "expected SafetyLeaseError::Unavailable on poisoned mutex, got: {err:?}"
        );
    }

    #[test]
    fn golden_vectors_v2_match_canonical_encoding_and_verification() {
        #[derive(Deserialize)]
        struct VectorEntry {
            now_unix_secs: u64,
            expected_evm_proof_hash: String,
            canonical_signing_bytes_hex: String,
            lease: SafetyEpochLease,
        }

        #[derive(Deserialize)]
        struct GoldenVectors {
            signer_key_id: String,
            signer_verifying_key_hex: String,
            nominal_none: VectorEntry,
            revoked_some: VectorEntry,
            legacy_v1: VectorEntry,
        }

        let vectors: GoldenVectors =
            serde_json::from_str(GOLDEN_VECTORS_V2_JSON).expect("parse golden v2 vectors");
        let vk_bytes: [u8; 32] = hex::decode(&vectors.signer_verifying_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let vk = VerifyingKey::from_bytes(&vk_bytes).unwrap();
        let verifier = SafetyEpochLeaseVerifier::with_single_key(&vectors.signer_key_id, vk);
        let mono = Instant::now();

        // 1. Nominal (revocation_reason = None, Option tag 0x00)
        let nominal = &vectors.nominal_none;
        assert_eq!(
            hex::encode(derive_evm_proof_hash(
                nominal.lease.juno_block_height,
                nominal.lease.juno_block_time_secs,
                &nominal.lease.juno_block_hash,
            )),
            nominal.expected_evm_proof_hash
        );
        assert_eq!(
            hex::encode(nominal.lease.canonical_signing_bytes()),
            nominal.canonical_signing_bytes_hex
        );
        verifier
            .verify_lease_at(&nominal.lease, nominal.now_unix_secs, mono)
            .expect("golden nominal v2 lease must verify");

        // 2. Revoked (revocation_reason = Some(...), Option tag 0x01 || len || utf8)
        let revoked = &vectors.revoked_some;
        assert_eq!(
            hex::encode(revoked.lease.canonical_signing_bytes()),
            revoked.canonical_signing_bytes_hex
        );
        assert_eq!(
            verifier.verify_lease_at(&revoked.lease, revoked.now_unix_secs, mono),
            Err(SafetyLeaseError::LocalEStopRevoked(
                "local_hardware_estop".into()
            ))
        );
        let mut stripped = revoked.lease.clone();
        stripped.local_estop_revoked = false;
        stripped.revocation_reason = None;
        assert!(matches!(
            verifier.verify_lease_at(&stripped, revoked.now_unix_secs, mono),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));

        // 3. Legacy v1 rejected fail-closed
        let legacy = &vectors.legacy_v1;
        assert_eq!(
            verifier.verify_lease_at(&legacy.lease, legacy.now_unix_secs, mono),
            Err(SafetyLeaseError::UnsupportedVersion(1))
        );
    }

    #[test]
    fn rejects_epoch_regression_even_when_block_height_advances() {
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("dist-v1", sk.verifying_key());
        let now = 1_700_000_005;
        let mono = Instant::now();

        let make_derived_lease = |epoch_id: u64, height: u64, block_time: u64, hash: &str| {
            let mut lease = SafetyEpochLease {
                version: SAFETY_EPOCH_LEASE_VERSION,
                epoch_id,
                juno_block_height: height,
                juno_block_time_secs: block_time,
                juno_block_hash: hash.to_string(),
                evm_proof_hash: hex::encode(derive_evm_proof_hash(height, block_time, hash)),
                global_estop: false,
                safety_veto_active: false,
                local_estop_revoked: false,
                revocation_reason: None,
                issued_at_unix_secs: 1_700_000_000,
                ttl_secs: 30,
                max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
                threshold: 1,
                signatures: Vec::new(),
            };
            lease.sign_with("dist-v1", &sk);
            lease
        };

        let lease_epoch_10 = make_derived_lease(10, 1000, 1_700_000_000, "juno_hash_1000");
        verifier
            .verify_lease_at(&lease_epoch_10, now, mono)
            .expect("initial lease at epoch 10, height 1000 must verify");

        // Same epoch with advancing height remains valid
        let lease_same_epoch_higher_height =
            make_derived_lease(10, 1001, 1_700_000_001, "juno_hash_1001");
        verifier
            .verify_lease_at(&lease_same_epoch_higher_height, now + 1, mono)
            .expect("same epoch with advancing height must verify");

        // Regressing epoch_id MUST fail closed even when juno_block_height advances
        let regressed_epoch = make_derived_lease(9, 1002, 1_700_000_002, "juno_hash_1002");
        assert_eq!(
            verifier.verify_lease_at(&regressed_epoch, now + 2, mono),
            Err(SafetyLeaseError::EpochReplay {
                height: 1002,
                provided: 9,
                last_seen: 10,
            })
        );
    }

    #[test]
    fn rejects_mismatched_evm_proof_hash_derivation() {
        let sk = SigningKey::from_bytes(&[0x45u8; 32]);
        let verifier = SafetyEpochLeaseVerifier::with_single_key("dist-v1", sk.verifying_key());
        let now = 1_700_000_005;
        let mono = Instant::now();

        let mut forged = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 1,
            juno_block_height: 1000,
            juno_block_time_secs: 1_700_000_000,
            juno_block_hash: "juno_hash_real".into(),
            evm_proof_hash: "de".repeat(32),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: 1_700_000_000,
            ttl_secs: 30,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        forged.sign_with("dist-v1", &sk);

        assert!(matches!(
            verifier.verify_lease_at(&forged, now, mono),
            Err(SafetyLeaseError::InvalidAnchor(_))
        ));
    }

    #[test]
    fn parse_and_verify_lease_json_enforces_f01_strict_json_and_crypto() {
        let sk = SigningKey::from_bytes(&[0x46u8; 32]);
        let lease = sample_lease(&sk, false, None);
        let valid_json = serde_json::to_string(&lease).expect("serialize sample lease");
        let now = 1_700_000_005;

        let mut trusted_keys = HashMap::new();
        trusted_keys.insert("dist-v1".to_string(), sk.verifying_key());

        let verified = parse_and_verify_lease_json(valid_json.as_bytes(), &trusted_keys, 1, now)
            .expect("valid lease JSON must parse and verify");
        assert_eq!(verified, lease);

        // Unknown top-level field rejected fail-closed
        let unknown_root = valid_json.replacen('}', r#","extra_field":1}"#, 1);
        assert!(matches!(
            parse_lease_json_strict(unknown_root.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));
        assert!(matches!(
            parse_and_verify_lease_json(unknown_root.as_bytes(), &trusted_keys, 1, now),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Unknown nested field in signatures rejected fail-closed
        let unknown_sig = valid_json.replacen(
            r#""key_id":"dist-v1""#,
            r#""key_id":"dist-v1","extra_sig":true"#,
            1,
        );
        assert!(matches!(
            parse_lease_json_strict(unknown_sig.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Duplicate top-level key rejected fail-closed
        let dup_root = valid_json.replacen(
            r#""local_estop_revoked":false"#,
            r#""local_estop_revoked":true,"local_estop_revoked":false"#,
            1,
        );
        assert!(matches!(
            parse_lease_json_strict(dup_root.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Duplicate key via Unicode escape rejected fail-closed
        let dup_unicode =
            valid_json.replacen(r#""version":2"#, r#""version":2,"\u0076ersion":2"#, 1);
        assert!(matches!(
            parse_lease_json_strict(dup_unicode.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Duplicate key inside nested signature rejected fail-closed
        let dup_nested = valid_json.replacen(
            r#""key_id":"dist-v1""#,
            r#""key_id":"rogue","key_id":"dist-v1""#,
            1,
        );
        assert!(matches!(
            parse_lease_json_strict(dup_nested.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Trailing tokens rejected fail-closed
        let trailing = format!("{valid_json}{{}}");
        assert!(matches!(
            parse_lease_json_strict(trailing.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Excessive nesting depth rejected fail-closed
        let deep = format!(
            "{}{}",
            "[".repeat(MAX_LEASE_JSON_DEPTH + 2),
            "]".repeat(MAX_LEASE_JSON_DEPTH + 2)
        );
        assert!(matches!(
            parse_lease_json_strict(deep.as_bytes()),
            Err(SafetyLeaseError::Corrupted(_))
        ));

        // Tampered signed lease fails with InvalidSignature
        let tampered = valid_json.replacen(
            r#""juno_block_height":1000"#,
            r#""juno_block_height":1001"#,
            1,
        );
        assert!(matches!(
            parse_and_verify_lease_json(tampered.as_bytes(), &trusted_keys, 1, now),
            Err(SafetyLeaseError::InvalidSignature { .. })
        ));
    }

    #[test]
    fn strict_lowercase_hex_rejects_uppercase_and_whitespace() {
        let sk = SigningKey::from_bytes(&[0x47u8; 32]);
        let now = 1_700_000_005;
        let mono = Instant::now();
        let verifier = SafetyEpochLeaseVerifier::with_single_key("dist-v1", sk.verifying_key());

        // Uppercase / whitespace / 0X in evm_proof_hash fail closed with InvalidAnchor
        let derived = derive_evm_proof_hash_hex(1000, 1_700_000_000, "juno_hash_v2");
        for bad_proof in [
            derived.to_uppercase(),
            format!("0X{derived}"),
            format!(" {derived}"),
            format!("{derived} "),
            format!("{derived}\n"),
            format!("0x {derived}"),
        ] {
            let mut lease = sample_lease(&sk, false, None);
            lease.evm_proof_hash = bad_proof;
            assert!(matches!(
                verifier.verify_lease_at(&lease, now, mono),
                Err(SafetyLeaseError::InvalidAnchor(_))
            ));
        }

        // Uppercase / whitespace / 0x in signature_hex fail closed with InvalidSignature
        let base = sample_lease(&sk, false, None);
        let valid_sig = base.signatures[0].signature_hex.clone();
        for bad_sig in [
            valid_sig.to_uppercase(),
            format!(" {valid_sig}"),
            format!("{valid_sig} "),
            format!("{valid_sig}\n"),
            format!("0x{valid_sig}"),
        ] {
            let mut lease = base.clone();
            lease.signatures[0].signature_hex = bad_sig;
            assert!(matches!(
                verifier.verify_lease_at(&lease, now, mono),
                Err(SafetyLeaseError::InvalidSignature { .. })
            ));
        }

        // Uppercase / whitespace / 0x in trusted_keys_hex fail closed with Corrupted
        let valid_json = serde_json::to_string(&base).expect("serialize base lease");
        let vk_hex = hex::encode(sk.verifying_key().as_bytes());
        for bad_vk in [
            vk_hex.to_uppercase(),
            format!(" {vk_hex}"),
            format!("{vk_hex} "),
            format!("0x{vk_hex}"),
        ] {
            let mut bad_keys = HashMap::new();
            bad_keys.insert("dist-v1".to_string(), bad_vk);
            assert!(matches!(
                parse_and_verify_lease_json_with_hex_keys(valid_json.as_bytes(), &bad_keys, 1, now),
                Err(SafetyLeaseError::Corrupted(_))
            ));
        }

        // Lowercase 0x-prefixed derived evm_proof_hash remains accepted
        let mut prefixed = SafetyEpochLease {
            version: SAFETY_EPOCH_LEASE_VERSION,
            epoch_id: 8,
            juno_block_height: 1001,
            juno_block_time_secs: 1_700_000_000,
            juno_block_hash: "juno_hash_v2_0x".into(),
            evm_proof_hash: format!(
                "0x{}",
                derive_evm_proof_hash_hex(1001, 1_700_000_000, "juno_hash_v2_0x")
            ),
            global_estop: false,
            safety_veto_active: false,
            local_estop_revoked: false,
            revocation_reason: None,
            issued_at_unix_secs: 1_700_000_000,
            ttl_secs: 30,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold: 1,
            signatures: Vec::new(),
        };
        prefixed.sign_with("dist-v1", &sk);
        assert!(verifier.verify_lease_at(&prefixed, now, mono).is_ok());
    }
}
