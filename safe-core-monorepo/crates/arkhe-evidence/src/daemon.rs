//! Isolated Evidential Daemon (Constitutional Invariant `I-WG-01`).
//!
//! Enforces strict operational vs. evidential separation:
//! - Operational processes (`AgiCoordinator`, `EvidenceBus`, etc.) hold ONLY an
//!   append-only [`EvidentialClient`] handle (e.g., [`UnixEvidentialClient`]) and
//!   never possess the `ML-DSA-65` signing key or direct write access to the
//!   underlying WAL / BLAKE3 MMR storage.
//! - [`EvidentialDaemon`] owns the persistent append-only WAL, the [`Blake3Mmr`]
//!   accumulator, and the isolated `ML-DSA-65` (`fips204`) keypair.
//! - Checkpoints are signed with `ML-DSA-65` inside the daemon boundary and
//!   anchored to an external [`EvidentialAnchor`] on a configurable cadence
//!   (`anchor_every`), so any rewrite of local operational state from
//!   [`GENESIS_HASH`] fails checkpoint consistency verification.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arkhe_core::ArkheHash;
use arkhe_verify_primitives::ml_dsa_65::{
    parse_ml_dsa_65_public_key, verify_ml_dsa_65, verify_ml_dsa_65_with_public_key, MlDsa65Error,
    ML_DSA_65_PUBLIC_KEY_LEN,
};
use async_trait::async_trait;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{oneshot, Mutex, RwLock};

use crate::chain::{ChainError, EvidenceRecord, GENESIS_HASH};
use crate::mmr::{
    empty_root, verify_consistency_proof_checked, InclusionProof, Mmr, MmrConsistencyProof,
    BLAKE3_LEN, LEGACY_MMR_V1_PROFILE_ID, PROFILE_ID,
};

pub const ARKHE_EVIDENTIAL_SOCKET_ENV: &str = "ARKHE_EVIDENTIAL_SOCKET";
const CHECKPOINT_DOMAIN: &[u8] = b"arkhe-evidential/checkpoint/v2-pqc";
const ML_DSA_65_CTX: &[u8] = b"arkhe-evidential-v2";
const KEY_FILE_ALGORITHM: &str = "ML-DSA-65";
const KEY_PROBE_MSG: &[u8] = b"arkhe-evidential/key-self-check/v1";

/// Errors returned by [`EvidentialClient`], [`EvidentialDaemon`], and anchor verification.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceClientError {
    #[error("daemon evidencial indisponível: {0}")]
    Unavailable(String),
    #[error("daemon evidencial rejeitou a requisição: {0}")]
    Rejected(String),
    #[error("erro de E/S no armazenamento evidencial: {0}")]
    Io(String),
    #[error("erro de serialização: {0}")]
    Serialization(String),
    #[error("erro criptográfico: {0}")]
    Crypto(String),
    #[error("falha na verificação da âncora: {0}")]
    AnchorMismatch(String),
    #[error("falha na verificação da cadeia de evidências: {0}")]
    Chain(#[from] ChainError),
}

/// Signed MMR checkpoint emitted by [`EvidentialDaemon`] using `ML-DSA-65`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCheckpoint {
    /// Explicit MMR profile identifier (always `"AKG-MMR-v2"` for newly emitted checkpoints).
    pub profile: String,
    pub tree_size: u64,
    pub mmr_root_hex: String,
    pub latest_record_hash_hex: String,
    pub timestamp: u64,
    pub public_key_hex: String,
    pub signature_hex: String,
}

impl SignedCheckpoint {
    /// Canonical `AKG-MMR-v2` message signed by `ML-DSA-65`, explicitly binding `profile`.
    pub fn signing_bytes(
        profile: &str,
        tree_size: u64,
        mmr_root: &[u8; BLAKE3_LEN],
        latest_record_hash: &ArkheHash,
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + profile.len() + 8 + 32 + 32 + 8);
        buf.extend_from_slice(CHECKPOINT_DOMAIN);
        buf.extend_from_slice(&(profile.len() as u64).to_be_bytes());
        buf.extend_from_slice(profile.as_bytes());
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(mmr_root);
        buf.extend_from_slice(latest_record_hash);
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    /// Legacy pre-migration signing payload for historical `arkhe-mmr/root/v1` checkpoints.
    #[cfg(feature = "legacy-mmr-v1")]
    #[deprecated(
        since = "0.2.0",
        note = "Legacy signing payload for historical arkhe-mmr/root/v1 checkpoints; scheduled for removal on 2027-06-30."
    )]
    pub fn legacy_v1_signing_bytes(
        tree_size: u64,
        mmr_root: &[u8; BLAKE3_LEN],
        latest_record_hash: &ArkheHash,
        timestamp: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(CHECKPOINT_DOMAIN.len() + 8 + 32 + 32 + 8);
        buf.extend_from_slice(CHECKPOINT_DOMAIN);
        buf.extend_from_slice(&tree_size.to_be_bytes());
        buf.extend_from_slice(mmr_root);
        buf.extend_from_slice(latest_record_hash);
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf
    }

    /// Verifies the `ML-DSA-65` signature over this checkpoint against the
    /// verifier's pinned public key (`pinned_public_key_hex`).
    ///
    /// Rejects missing, empty, or unsupported MMR profiles to prevent downgrade attacks.
    pub fn verify_signature(&self, pinned_public_key_hex: &str) -> Result<(), EvidenceClientError> {
        if pinned_public_key_hex.trim().is_empty() {
            return Err(EvidenceClientError::Crypto(
                "pinned ML-DSA-65 public key is required".to_string(),
            ));
        }

        let pinned_bytes = hex::decode(pinned_public_key_hex.trim()).map_err(|e| {
            EvidenceClientError::Crypto(format!("invalid pinned public key hex: {e}"))
        })?;
        if pinned_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(EvidenceClientError::Crypto(
                "invalid pinned ML-DSA-65 public key length".to_string(),
            ));
        }

        let pk_bytes = hex::decode(&self.public_key_hex)
            .map_err(|e| EvidenceClientError::Crypto(format!("invalid public key hex: {e}")))?;
        if pk_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(EvidenceClientError::Crypto(
                "invalid ML-DSA-65 public key length".to_string(),
            ));
        }
        if pk_bytes != pinned_bytes {
            return Err(EvidenceClientError::Crypto(
                "checkpoint public key does not match pinned ML-DSA-65 public key".to_string(),
            ));
        }

        let sig_bytes = hex::decode(&self.signature_hex)
            .map_err(|e| EvidenceClientError::Crypto(format!("invalid signature hex: {e}")))?;

        let mmr_root = decode_32(&self.mmr_root_hex)?;
        let latest_hash = decode_32(&self.latest_record_hash_hex)?;

        let msg = if self.profile == PROFILE_ID {
            Self::signing_bytes(
                &self.profile,
                self.tree_size,
                &mmr_root,
                &latest_hash,
                self.timestamp,
            )
        } else if self.profile == LEGACY_MMR_V1_PROFILE_ID {
            #[cfg(feature = "legacy-mmr-v1")]
            {
                #[allow(deprecated)]
                Self::legacy_v1_signing_bytes(
                    self.tree_size,
                    &mmr_root,
                    &latest_hash,
                    self.timestamp,
                )
            }
            #[cfg(not(feature = "legacy-mmr-v1"))]
            {
                return Err(EvidenceClientError::Rejected(format!(
                    "legacy MMR profile '{}' is rejected in strict mode; expected '{}'",
                    self.profile, PROFILE_ID
                )));
            }
        } else {
            return Err(EvidenceClientError::Rejected(format!(
                "unsupported MMR profile '{}'; expected '{}'",
                self.profile, PROFILE_ID
            )));
        };

        verify_ml_dsa_65(&msg, &sig_bytes, &pinned_bytes, ML_DSA_65_CTX).map_err(|err| match err {
            MlDsa65Error::WrongPublicKeyLength { .. } => {
                EvidenceClientError::Crypto("invalid ML-DSA-65 public key length".to_string())
            }
            MlDsa65Error::InvalidPublicKey => {
                EvidenceClientError::Crypto(format!("invalid ML-DSA-65 public key: {err}"))
            }
            MlDsa65Error::WrongSignatureLength { .. } => {
                EvidenceClientError::Crypto("invalid ML-DSA-65 signature length".to_string())
            }
            MlDsa65Error::InvalidSignature => EvidenceClientError::Crypto(
                "ML-DSA-65 checkpoint signature verification failed".to_string(),
            ),
        })
    }
}

/// Immutable receipt returned to operational callers after the daemon persists and
/// signs an appended record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidentialReceipt {
    /// Explicit MMR profile identifier (always `"AKG-MMR-v2"`).
    pub profile: String,
    pub record: EvidenceRecord,
    pub tree_size: u64,
    pub mmr_root_hex: String,
    pub inclusion_proof: InclusionProof,
    pub inclusion_proof_hex: String,
    pub checkpoint: SignedCheckpoint,
}

/// External transparency log / witness quorum anchor for signed checkpoints.
#[async_trait]
pub trait EvidentialAnchor: Send + Sync {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceClientError>;
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError>;
    async fn all_checkpoints(&self) -> Result<Vec<SignedCheckpoint>, EvidenceClientError>;
}

/// In-memory witness anchor enforcing monotonic checkpoint growth and pinned ML-DSA-65 signatures.
pub struct MemoryWitnessAnchor {
    pinned_public_key_hex: String,
    checkpoints: Mutex<Vec<SignedCheckpoint>>,
}

impl MemoryWitnessAnchor {
    pub fn new(pinned_public_key_hex: impl Into<String>) -> Self {
        Self {
            pinned_public_key_hex: pinned_public_key_hex.into(),
            checkpoints: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl EvidentialAnchor for MemoryWitnessAnchor {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceClientError> {
        if checkpoint.profile != PROFILE_ID {
            return Err(EvidenceClientError::Rejected(format!(
                "refusing to anchor non-{} checkpoint (got '{}')",
                PROFILE_ID, checkpoint.profile
            )));
        }
        checkpoint.verify_signature(&self.pinned_public_key_hex)?;
        let mut guard = self.checkpoints.lock().await;
        if let Some(prev) = guard.last() {
            if checkpoint.tree_size < prev.tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "checkpoint tree_size regressed ({} < {})",
                    checkpoint.tree_size, prev.tree_size
                )));
            }
            if checkpoint.tree_size == prev.tree_size
                && checkpoint.mmr_root_hex != prev.mmr_root_hex
            {
                return Err(EvidenceClientError::AnchorMismatch(
                    "equivocation detected: different MMR root for same tree_size".to_string(),
                ));
            }
        }
        guard.push(checkpoint.clone());
        Ok(())
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.last().cloned())
    }

    async fn all_checkpoints(&self) -> Result<Vec<SignedCheckpoint>, EvidenceClientError> {
        Ok(self.checkpoints.lock().await.clone())
    }
}

struct FileAnchorState {
    initialized: bool,
    latest: Option<SignedCheckpoint>,
    file: Option<File>,
}

/// Persistent file-backed external witness anchor (append-only JSON-lines).
pub struct FileWitnessAnchor {
    path: PathBuf,
    pinned_public_key_hex: String,
    state: Mutex<FileAnchorState>,
}

impl FileWitnessAnchor {
    pub fn new(path: impl Into<PathBuf>, pinned_public_key_hex: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            pinned_public_key_hex: pinned_public_key_hex.into(),
            state: Mutex::new(FileAnchorState {
                initialized: false,
                latest: None,
                file: None,
            }),
        }
    }

    async fn ensure_initialized(
        &self,
        state: &mut FileAnchorState,
    ) -> Result<(), EvidenceClientError> {
        if state.initialized {
            return Ok(());
        }
        let path = self.path.clone();
        let mut existing = tokio::task::spawn_blocking(move || read_all_checkpoints_sync(&path))
            .await
            .map_err(|e| EvidenceClientError::Io(format!("anchor init task failed: {e}")))??;
        state.latest = existing.pop();
        state.initialized = true;
        Ok(())
    }
}

fn read_all_checkpoints_sync(path: &Path) -> Result<Vec<SignedCheckpoint>, EvidenceClientError> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let file = File::open(path).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    let reader = BufReader::new(file);
    let mut out = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(|e| EvidenceClientError::Io(e.to_string()))?;
        if line.trim().is_empty() {
            continue;
        }
        let cp: SignedCheckpoint = serde_json::from_str(&line)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        out.push(cp);
    }
    Ok(out)
}

#[async_trait]
impl EvidentialAnchor for FileWitnessAnchor {
    async fn anchor_checkpoint(
        &self,
        checkpoint: &SignedCheckpoint,
    ) -> Result<(), EvidenceClientError> {
        if checkpoint.profile != PROFILE_ID {
            return Err(EvidenceClientError::Rejected(format!(
                "refusing to anchor non-{} checkpoint (got '{}')",
                PROFILE_ID, checkpoint.profile
            )));
        }
        let cp_for_verify = checkpoint.clone();
        let pinned_pk = self.pinned_public_key_hex.clone();
        tokio::task::spawn_blocking(move || cp_for_verify.verify_signature(&pinned_pk))
            .await
            .map_err(|e| {
                EvidenceClientError::Io(format!("signature verification task failed: {e}"))
            })??;

        let mut state = self.state.lock().await;
        self.ensure_initialized(&mut state).await?;

        if let Some(prev) = state.latest.as_ref() {
            if checkpoint.tree_size < prev.tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "checkpoint tree_size regressed ({} < {})",
                    checkpoint.tree_size, prev.tree_size
                )));
            }
            if checkpoint.tree_size == prev.tree_size
                && checkpoint.mmr_root_hex != prev.mmr_root_hex
            {
                return Err(EvidenceClientError::AnchorMismatch(
                    "equivocation detected in external anchor".to_string(),
                ));
            }
        }
        let line = serde_json::to_string(checkpoint)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        let path = self.path.clone();
        let existing_file = state.file.take();
        let (file_opt, write_res) = tokio::task::spawn_blocking(move || {
            append_line_with_handle(&path, existing_file, &line)
        })
        .await
        .map_err(|e| EvidenceClientError::Io(format!("anchor write task failed: {e}")))?;
        state.file = file_opt;
        write_res.map_err(|e| EvidenceClientError::Io(e.to_string()))?;

        state.latest = Some(checkpoint.clone());
        Ok(())
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        let mut state = self.state.lock().await;
        self.ensure_initialized(&mut state).await?;
        Ok(state.latest.clone())
    }

    async fn all_checkpoints(&self) -> Result<Vec<SignedCheckpoint>, EvidenceClientError> {
        let _state = self.state.lock().await;
        let path = self.path.clone();
        tokio::task::spawn_blocking(move || read_all_checkpoints_sync(&path))
            .await
            .map_err(|e| EvidenceClientError::Io(format!("anchor read task failed: {e}")))?
    }
}

/// Append-only client interface used by operational runtimes (`I-WG-01`).
#[allow(clippy::len_without_is_empty)]
#[async_trait]
pub trait EvidentialClient: Send + Sync {
    async fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidenceClientError>;
    async fn len(&self) -> Result<usize, EvidenceClientError>;
    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError>;
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError>;
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError>;
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError>;
    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError>;
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError>;
}

/// Test helper client that always fails closed.
#[derive(Debug, Clone)]
pub struct FailClosedClient {
    reason: String,
}

impl FailClosedClient {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl EvidentialClient for FailClosedClient {
    async fn append(
        &self,
        _payload: Vec<u8>,
        _timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn len(&self) -> Result<usize, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn record_at(&self, _index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn consistency_proof(
        &self,
        _first_size: u64,
        _second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        Err(EvidenceClientError::Unavailable(self.reason.clone()))
    }
}

/// `SO_PEERCRED` peer UID authorization policy (fail-closed when empty).
#[derive(Debug, Clone)]
pub struct PeerCredPolicy {
    allowed_uids: Vec<u32>,
}

impl PeerCredPolicy {
    pub fn allow_uids(uids: impl IntoIterator<Item = u32>) -> Self {
        Self {
            allowed_uids: uids.into_iter().collect(),
        }
    }

    pub fn current_uid() -> Result<Self, EvidenceClientError> {
        let uid = std::fs::metadata("/proc/self")
            .map_err(|e| EvidenceClientError::Io(format!("stat /proc/self: {e}")))?
            .uid();
        Ok(Self::allow_uids([uid]))
    }

    pub fn allows(&self, uid: u32) -> bool {
        self.allowed_uids.contains(&uid)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistentSigningKey {
    algorithm: String,
    public_key_hex: String,
    private_key_hex: String,
}

/// Generates a persistent `ML-DSA-65` keypair at `key_path` with `0600` POSIX
/// permissions and returns the pinned public key in hex.
pub fn generate_and_save_keypair(key_path: &Path) -> Result<String, EvidenceClientError> {
    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EvidenceClientError::Io(format!("create key dir: {e}")))?;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| EvidenceClientError::Io(format!("chmod key dir 0700: {e}")))?;
        }
    }

    let (pk, sk) = ml_dsa_65::try_keygen()
        .map_err(|e| EvidenceClientError::Crypto(format!("ML-DSA-65 keygen failed: {e}")))?;
    let public_key_hex = hex::encode(pk.into_bytes());
    let private_key_hex = hex::encode(sk.into_bytes());

    let encoded = serde_json::to_string_pretty(&PersistentSigningKey {
        algorithm: KEY_FILE_ALGORITHM.to_string(),
        public_key_hex: public_key_hex.clone(),
        private_key_hex,
    })
    .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;

    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(key_path)
        .map_err(|e| EvidenceClientError::Io(format!("create key {}: {e}", key_path.display())))?;
    file.write_all(encoded.as_bytes())
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    file.sync_all()
        .map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    std::fs::set_permissions(key_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| EvidenceClientError::Io(format!("chmod key 0600: {e}")))?;

    Ok(public_key_hex)
}

/// Loads a persistent `ML-DSA-65` keypair from `key_path`, enforcing `0600`
/// POSIX permissions in fail-closed mode.
pub fn load_signing_keypair(
    key_path: &Path,
) -> Result<(String, ml_dsa_65::PrivateKey), EvidenceClientError> {
    let meta = std::fs::metadata(key_path)
        .map_err(|e| EvidenceClientError::Io(format!("stat key {}: {e}", key_path.display())))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(EvidenceClientError::Crypto(format!(
            "signing key {} must have mode 0600, found {:04o}",
            key_path.display(),
            mode
        )));
    }

    let raw = std::fs::read_to_string(key_path)
        .map_err(|e| EvidenceClientError::Io(format!("read key {}: {e}", key_path.display())))?;
    let parsed: PersistentSigningKey = serde_json::from_str(&raw)
        .map_err(|e| EvidenceClientError::Serialization(format!("parse key file: {e}")))?;
    if parsed.algorithm != KEY_FILE_ALGORITHM {
        return Err(EvidenceClientError::Crypto(format!(
            "unsupported signing key algorithm: {}",
            parsed.algorithm
        )));
    }

    let pk_bytes = hex::decode(&parsed.public_key_hex)
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid public key hex: {e}")))?;
    let pk = parse_ml_dsa_65_public_key(&pk_bytes).map_err(|err| match err {
        MlDsa65Error::WrongPublicKeyLength { .. } => {
            EvidenceClientError::Crypto("invalid ML-DSA-65 public key length".to_string())
        }
        _ => EvidenceClientError::Crypto(format!("invalid ML-DSA-65 public key: {err}")),
    })?;

    let sk_bytes = hex::decode(&parsed.private_key_hex)
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid private key hex: {e}")))?;
    let sk_arr: [u8; ml_dsa_65::SK_LEN] = sk_bytes.try_into().map_err(|_| {
        EvidenceClientError::Crypto("invalid ML-DSA-65 private key length".to_string())
    })?;
    let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid ML-DSA-65 private key: {e}")))?;

    let probe_sig = sk
        .try_sign(KEY_PROBE_MSG, ML_DSA_65_CTX)
        .map_err(|e| EvidenceClientError::Crypto(format!("key self-check sign failed: {e}")))?;
    verify_ml_dsa_65_with_public_key(&pk, KEY_PROBE_MSG, &probe_sig, ML_DSA_65_CTX).map_err(
        |_| {
            EvidenceClientError::Crypto(
                "ML-DSA-65 keypair mismatch between public and private keys".to_string(),
            )
        },
    )?;

    Ok((parsed.public_key_hex, sk))
}

fn prepare_socket_dir(socket_path: &Path) -> Result<(), EvidenceClientError> {
    let parent = socket_path.parent().ok_or_else(|| {
        EvidenceClientError::Io(format!(
            "socket path {} must have a parent directory",
            socket_path.display()
        ))
    })?;
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent).map_err(|e| {
            EvidenceClientError::Io(format!("create socket dir {}: {e}", parent.display()))
        })?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750)).map_err(|e| {
            EvidenceClientError::Io(format!("chmod socket dir {} 0750: {e}", parent.display()))
        })?;
    }
    Ok(())
}

struct DaemonReadState {
    records: Vec<EvidenceRecord>,
    mmr: Mmr,
    public_key_hex: String,
    latest_checkpoint: Option<SignedCheckpoint>,
    anchor_every: u64,
}

struct WalWriter {
    wal_path: PathBuf,
    file: Option<File>,
}

/// Isolated evidential daemon owning the persistent WAL, `AKG-MMR-v2` MMR, and
/// `ML-DSA-65` signing key.
pub struct EvidentialDaemon {
    state: Arc<RwLock<DaemonReadState>>,
    write_lock: Arc<Mutex<WalWriter>>,
    signing_key: Arc<ml_dsa_65::PrivateKey>,
    anchor: Arc<dyn EvidentialAnchor>,
}

impl EvidentialDaemon {
    /// Opens or creates an append-only WAL at `wal_path` and loads the persistent
    /// `0600`-protected `ML-DSA-65` keypair from `key_path`.
    pub fn open(
        wal_path: impl Into<PathBuf>,
        key_path: impl AsRef<Path>,
        anchor: Arc<dyn EvidentialAnchor>,
        anchor_every: u64,
    ) -> Result<Self, EvidenceClientError> {
        let wal_path = wal_path.into();
        let mut records = Vec::new();
        let mut mmr = Mmr::new();

        if wal_path.exists() {
            let file = File::open(&wal_path).map_err(|e| EvidenceClientError::Io(e.to_string()))?;
            let reader = BufReader::new(file);
            for line in reader.lines() {
                let line = line.map_err(|e| EvidenceClientError::Io(e.to_string()))?;
                if line.trim().is_empty() {
                    continue;
                }
                let rec: EvidenceRecord = serde_json::from_str(&line)
                    .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
                mmr.append_bytes(&rec.mmr_leaf_bytes());
                records.push(rec);
            }
            EvidenceRecord::verify_slice(&records)?;
        }

        let (public_key_hex, sk) = load_signing_keypair(key_path.as_ref())?;

        Ok(Self {
            state: Arc::new(RwLock::new(DaemonReadState {
                records,
                mmr,
                public_key_hex,
                latest_checkpoint: None,
                anchor_every: anchor_every.max(1),
            })),
            write_lock: Arc::new(Mutex::new(WalWriter {
                wal_path,
                file: None,
            })),
            signing_key: Arc::new(sk),
            anchor,
        })
    }

    async fn hydrate_latest_checkpoint(&self) -> Result<(), EvidenceClientError> {
        if let Some(cp) = self.anchor.latest_checkpoint().await? {
            let mut state = self.state.write().await;
            cp.verify_signature(&state.public_key_hex)?;
            state.latest_checkpoint = Some(cp);
        }
        Ok(())
    }

    async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Append { payload, timestamp } => {
                // Serialize writes and anchoring without blocking concurrent read RPCs.
                let mut writer = self.write_lock.lock().await;

                let (index, prev_hash, mut next_mmr, public_key_hex, anchor_every) = {
                    let state = self.state.read().await;
                    let idx = state.records.len() as u64;
                    let prev = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                    (
                        idx,
                        prev,
                        state.mmr.clone(),
                        state.public_key_hex.clone(),
                        state.anchor_every,
                    )
                };

                let record = EvidenceRecord::build(index, payload, timestamp, prev_hash);

                let line = match serde_json::to_string(&record) {
                    Ok(l) => l,
                    Err(e) => return DaemonResponse::Err(format!("serialize error: {e}")),
                };

                next_mmr.append_bytes(&record.mmr_leaf_bytes());
                let tree_size = next_mmr.leaf_count();
                let mmr_root = next_mmr.root();
                let inclusion_proof = match next_mmr.generate_proof(index as usize) {
                    Ok(p) => p,
                    Err(e) => {
                        return DaemonResponse::Err(format!(
                            "failed to compute AKG-MMR-v2 inclusion proof: {e}"
                        ))
                    }
                };
                let inclusion_proof_bytes = match serde_json::to_vec(&inclusion_proof) {
                    Ok(b) => b,
                    Err(e) => {
                        return DaemonResponse::Err(format!(
                            "failed to serialize AKG-MMR-v2 inclusion proof: {e}"
                        ))
                    }
                };

                let profile = PROFILE_ID.to_string();
                let msg = SignedCheckpoint::signing_bytes(
                    &profile,
                    tree_size,
                    &mmr_root,
                    &record.hash,
                    timestamp,
                );
                let signing_key = Arc::clone(&self.signing_key);
                let sig = match tokio::task::spawn_blocking(move || {
                    signing_key.try_sign(&msg, ML_DSA_65_CTX)
                })
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        return DaemonResponse::Err(format!("ML-DSA-65 sign failed: {e}"));
                    }
                    Err(e) => {
                        return DaemonResponse::Err(format!("ML-DSA-65 sign task failed: {e}"));
                    }
                };

                let checkpoint = SignedCheckpoint {
                    profile: profile.clone(),
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    latest_record_hash_hex: hex::encode(record.hash),
                    timestamp,
                    public_key_hex,
                    signature_hex: hex::encode(sig),
                };

                let (prev_mmr, prev_checkpoint) = {
                    let mut state = self.state.write().await;
                    let prev_mmr = std::mem::replace(&mut state.mmr, next_mmr);
                    state.records.push(record.clone());
                    let prev_checkpoint = state.latest_checkpoint.replace(checkpoint.clone());
                    (prev_mmr, prev_checkpoint)
                };

                let should_anchor = tree_size % anchor_every == 0;
                if should_anchor {
                    if let Err(e) = self.anchor.anchor_checkpoint(&checkpoint).await {
                        let mut state = self.state.write().await;
                        state.mmr = prev_mmr;
                        state.records.pop();
                        state.latest_checkpoint = prev_checkpoint;
                        return DaemonResponse::Err(format!("anchor failed: {e}"));
                    }
                }

                let wal_path = writer.wal_path.clone();
                let existing_file = writer.file.take();
                let wal_res = tokio::task::spawn_blocking(move || {
                    append_line_with_handle(&wal_path, existing_file, &line)
                })
                .await;
                match wal_res {
                    Ok((file_opt, Ok(()))) => {
                        writer.file = file_opt;
                    }
                    Ok((file_opt, Err(e))) => {
                        writer.file = file_opt;
                        let mut state = self.state.write().await;
                        state.mmr = prev_mmr;
                        state.records.pop();
                        state.latest_checkpoint = prev_checkpoint;
                        return DaemonResponse::Err(format!("wal write failed: {e}"));
                    }
                    Err(e) => {
                        let mut state = self.state.write().await;
                        state.mmr = prev_mmr;
                        state.records.pop();
                        state.latest_checkpoint = prev_checkpoint;
                        return DaemonResponse::Err(format!("wal write task failed: {e}"));
                    }
                }

                DaemonResponse::Receipt(Box::new(EvidentialReceipt {
                    profile,
                    record,
                    tree_size,
                    mmr_root_hex: hex::encode(mmr_root),
                    inclusion_proof,
                    inclusion_proof_hex: hex::encode(inclusion_proof_bytes),
                    checkpoint,
                }))
            }
            DaemonRequest::Len => {
                let state = self.state.read().await;
                DaemonResponse::Len(state.records.len())
            }
            DaemonRequest::RecordAt { index } => {
                let state = self.state.read().await;
                DaemonResponse::Record(state.records.get(index as usize).cloned())
            }
            DaemonRequest::AllRecords => {
                let state = self.state.read().await;
                DaemonResponse::Records(state.records.clone())
            }
            DaemonRequest::LatestHash => {
                let state = self.state.read().await;
                let h = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                DaemonResponse::Hash(hex::encode(h))
            }
            DaemonRequest::LatestCheckpoint => {
                let state = self.state.read().await;
                DaemonResponse::Checkpoint(state.latest_checkpoint.clone())
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let state = self.state.read().await;
                let total = state.mmr.leaf_count();
                if first_size > second_size || second_size > total {
                    return DaemonResponse::Err(format!(
                        "cannot build consistency proof for {first_size} -> {second_size}"
                    ));
                }
                let proof_res = if second_size == total {
                    state.mmr.generate_consistency_proof(first_size as usize)
                } else {
                    let mut prefix_mmr = Mmr::new();
                    for rec in &state.records[..second_size as usize] {
                        prefix_mmr.append_bytes(&rec.mmr_leaf_bytes());
                    }
                    prefix_mmr.generate_consistency_proof(first_size as usize)
                };
                match proof_res {
                    Ok(proof) => DaemonResponse::ConsistencyProof(proof),
                    Err(e) => DaemonResponse::Err(format!(
                        "cannot build consistency proof for {first_size} -> {second_size}: {e}"
                    )),
                }
            }
            DaemonRequest::PublicKeyHex => {
                let state = self.state.read().await;
                DaemonResponse::PublicKeyHex(state.public_key_hex.clone())
            }
        }
    }

    /// Serves JSON-lines RPC on `socket_path` with `0750` directory, `0660`
    /// socket permissions, and `SO_PEERCRED` enforcement until `shutdown_rx` resolves.
    pub async fn serve_unix(
        self: Arc<Self>,
        socket_path: PathBuf,
        policy: PeerCredPolicy,
        mut shutdown_rx: oneshot::Receiver<()>,
    ) -> Result<(), EvidenceClientError> {
        self.hydrate_latest_checkpoint().await?;
        prepare_socket_dir(&socket_path)?;
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }
        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| EvidenceClientError::Io(format!("bind {}: {e}", socket_path.display())))?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)).map_err(
            |e| {
                EvidenceClientError::Io(format!("chmod socket {} 0660: {e}", socket_path.display()))
            },
        )?;

        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let peer_uid = match stream.peer_cred() {
                                Ok(cred) => cred.uid(),
                                Err(_) => continue,
                            };
                            if !policy.allows(peer_uid) {
                                continue;
                            }
                            let daemon = Arc::clone(&self);
                            tokio::spawn(async move {
                                let _ = handle_connection(daemon, stream).await;
                            });
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }
}

fn append_line_with_handle(
    path: &Path,
    file: Option<File>,
    line: &str,
) -> (Option<File>, Result<(), std::io::Error>) {
    let mut file = match file {
        Some(f) => f,
        None => {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        return (None, Err(e));
                    }
                }
            }
            match OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
            {
                Ok(f) => f,
                Err(e) => return (None, Err(e)),
            }
        }
    };
    if let Err(e) = writeln!(file, "{line}") {
        return (Some(file), Err(e));
    }
    if let Err(e) = file.sync_all() {
        return (Some(file), Err(e));
    }
    (Some(file), Ok(()))
}

async fn handle_connection(
    daemon: Arc<EvidentialDaemon>,
    stream: UnixStream,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = TokioBufReader::new(read_half);
    let mut line = String::new();
    while reader.read_line(&mut line).await? > 0 {
        let resp = match serde_json::from_str::<DaemonRequest>(line.trim()) {
            Ok(req) => daemon.handle_request(req).await,
            Err(e) => DaemonResponse::Err(format!("invalid request: {e}")),
        };
        let mut encoded = serde_json::to_string(&resp)
            .unwrap_or_else(|e| format!("{{\"Err\":\"encode error: {e}\"}}"));
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await?;
        line.clear();
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
enum DaemonRequest {
    Append { payload: Vec<u8>, timestamp: u64 },
    Len,
    RecordAt { index: u64 },
    AllRecords,
    LatestHash,
    LatestCheckpoint,
    ConsistencyProof { first_size: u64, second_size: u64 },
    PublicKeyHex,
}

#[derive(Debug, Serialize, Deserialize)]
enum DaemonResponse {
    Receipt(Box<EvidentialReceipt>),
    Len(usize),
    Record(Option<EvidenceRecord>),
    Records(Vec<EvidenceRecord>),
    Hash(String),
    Checkpoint(Option<SignedCheckpoint>),
    ConsistencyProof(MmrConsistencyProof),
    PublicKeyHex(String),
    Err(String),
}

/// Out-of-process append-only client communicating with [`EvidentialDaemon`]
/// over a Unix domain socket. Holds NO signing keys and NO WAL file handles.
#[derive(Debug, Clone)]
pub struct UnixEvidentialClient {
    socket_path: PathBuf,
}

impl UnixEvidentialClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
        }
    }

    /// Connects to the out-of-process `arkhe-evidential-daemon` configured via
    /// `ARKHE_EVIDENTIAL_SOCKET`, returning a fail-closed client if unset.
    pub fn from_env() -> Arc<dyn EvidentialClient> {
        match std::env::var(ARKHE_EVIDENTIAL_SOCKET_ENV) {
            Ok(path) if !path.trim().is_empty() => Arc::new(Self::new(path)),
            _ => Arc::new(FailClosedClient::new(format!(
                "{ARKHE_EVIDENTIAL_SOCKET_ENV} not set; configure out-of-process arkhe-evidential-daemon or use ::with_evidential_client"
            ))),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn rpc(&self, req: DaemonRequest) -> Result<DaemonResponse, EvidenceClientError> {
        let stream = UnixStream::connect(&self.socket_path).await.map_err(|e| {
            EvidenceClientError::Unavailable(format!(
                "cannot connect to evidential daemon at {}: {e}",
                self.socket_path.display()
            ))
        })?;
        let (read_half, mut write_half) = stream.into_split();
        let mut payload = serde_json::to_string(&req)
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        payload.push('\n');
        write_half
            .write_all(payload.as_bytes())
            .await
            .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
        write_half
            .flush()
            .await
            .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;

        let mut reader = TokioBufReader::new(read_half);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .await
            .map_err(|e| EvidenceClientError::Unavailable(e.to_string()))?;
        if n == 0 {
            return Err(EvidenceClientError::Unavailable(
                "evidential daemon closed connection without response".to_string(),
            ));
        }
        let resp: DaemonResponse = serde_json::from_str(line.trim())
            .map_err(|e| EvidenceClientError::Serialization(e.to_string()))?;
        Ok(resp)
    }
}

#[async_trait]
impl EvidentialClient for UnixEvidentialClient {
    async fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        match self
            .rpc(DaemonRequest::Append { payload, timestamp })
            .await?
        {
            DaemonResponse::Receipt(r) => Ok(*r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to Append".to_string(),
            )),
        }
    }

    async fn len(&self) -> Result<usize, EvidenceClientError> {
        match self.rpc(DaemonRequest::Len).await? {
            DaemonResponse::Len(n) => Ok(n),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to Len".to_string(),
            )),
        }
    }

    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::RecordAt { index }).await? {
            DaemonResponse::Record(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to RecordAt".to_string(),
            )),
        }
    }

    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        match self.rpc(DaemonRequest::AllRecords).await? {
            DaemonResponse::Records(r) => Ok(r),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to AllRecords".to_string(),
            )),
        }
    }

    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        match self.rpc(DaemonRequest::LatestHash).await? {
            DaemonResponse::Hash(h) => decode_32(&h),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to LatestHash".to_string(),
            )),
        }
    }

    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        match self.rpc(DaemonRequest::LatestCheckpoint).await? {
            DaemonResponse::Checkpoint(c) => Ok(c),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to LatestCheckpoint".to_string(),
            )),
        }
    }

    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        match self
            .rpc(DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            })
            .await?
        {
            DaemonResponse::ConsistencyProof(p) => Ok(p),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to ConsistencyProof".to_string(),
            )),
        }
    }

    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        match self.rpc(DaemonRequest::PublicKeyHex).await? {
            DaemonResponse::PublicKeyHex(pk) => Ok(pk),
            DaemonResponse::Err(e) => Err(EvidenceClientError::Rejected(e)),
            _ => Err(EvidenceClientError::Rejected(
                "unexpected response to PublicKeyHex".to_string(),
            )),
        }
    }
}

/// Handle to a background isolated evidential daemon. Dropping this handle
/// signals the daemon to shut down cleanly.
pub struct IsolatedDaemonHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    #[cfg(any(test, feature = "ephemeral-dev"))]
    _temp_dir: Option<tempfile::TempDir>,
}

impl IsolatedDaemonHandle {
    pub fn client(&self) -> UnixEvidentialClient {
        UnixEvidentialClient::new(self.socket_path.clone())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for IsolatedDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Spawns an isolated [`EvidentialDaemon`] on a dedicated OS thread with its own
/// Tokio runtime and Unix domain socket. Works from both synchronous constructors
/// and async callers, ensuring operational structs hold only a socket client.
pub fn spawn_isolated_daemon(
    wal_path: PathBuf,
    key_path: PathBuf,
    socket_path: PathBuf,
    anchor: Arc<dyn EvidentialAnchor>,
    anchor_every: u64,
    policy: PeerCredPolicy,
) -> Result<IsolatedDaemonHandle, EvidenceClientError> {
    let daemon = Arc::new(EvidentialDaemon::open(
        wal_path,
        &key_path,
        anchor,
        anchor_every,
    )?);
    prepare_socket_dir(&socket_path)?;
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let sock_for_thread = socket_path.clone();

    std::thread::Builder::new()
        .name("arkhe-evidential-daemon".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
            };
            rt.block_on(async move {
                if let Err(e) = daemon.hydrate_latest_checkpoint().await {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
                if sock_for_thread.exists() {
                    let _ = std::fs::remove_file(&sock_for_thread);
                }
                let listener = match UnixListener::bind(&sock_for_thread) {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                if let Err(e) = std::fs::set_permissions(
                    &sock_for_thread,
                    std::fs::Permissions::from_mode(0o660),
                ) {
                    let _ = ready_tx.send(Err(e.to_string()));
                    return;
                }
                let _ = ready_tx.send(Ok(()));

                let mut shutdown_rx = shutdown_rx;
                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => break,
                        accept_res = listener.accept() => {
                            match accept_res {
                                Ok((stream, _)) => {
                                    let peer_uid = match stream.peer_cred() {
                                        Ok(cred) => cred.uid(),
                                        Err(_) => continue,
                                    };
                                    if !policy.allows(peer_uid) {
                                        continue;
                                    }
                                    let d = Arc::clone(&daemon);
                                    tokio::spawn(async move {
                                        let _ = handle_connection(d, stream).await;
                                    });
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                let _ = std::fs::remove_file(&sock_for_thread);
            });
        })
        .map_err(|e| EvidenceClientError::Io(format!("spawn daemon thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(IsolatedDaemonHandle {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            #[cfg(any(test, feature = "ephemeral-dev"))]
            _temp_dir: None,
        }),
        Ok(Err(e)) => Err(EvidenceClientError::Io(e)),
        Err(e) => Err(EvidenceClientError::Io(e.to_string())),
    }
}

/// Spawns an ephemeral isolated [`EvidentialDaemon`] backed by a temporary directory
/// and an external [`FileWitnessAnchor`], returning an [`Arc<dyn EvidentialClient>`]
/// that keeps the daemon alive for as long as the client is held.
#[cfg(any(test, feature = "ephemeral-dev"))]
pub fn spawn_ephemeral_isolated_client() -> Result<Arc<dyn EvidentialClient>, EvidenceClientError> {
    let dir = tempfile::tempdir().map_err(|e| EvidenceClientError::Io(e.to_string()))?;
    let wal_path = dir.path().join("evidential.wal.jsonl");
    let key_path = dir.path().join("ml-dsa-65.key.json");
    let anchor_path = dir.path().join("anchor.jsonl");
    let socket_path = dir.path().join("run").join("evidential.sock");
    let pinned_pk = generate_and_save_keypair(&key_path)?;
    let anchor: Arc<dyn EvidentialAnchor> =
        Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));
    let mut handle = spawn_isolated_daemon(
        wal_path,
        key_path,
        socket_path,
        anchor,
        1,
        PeerCredPolicy::current_uid()?,
    )?;
    handle._temp_dir = Some(dir);
    let inner = handle.client();
    Ok(Arc::new(ManagedUnixEvidentialClient {
        inner,
        _handle: handle,
    }))
}

#[cfg(any(test, feature = "ephemeral-dev"))]
struct ManagedUnixEvidentialClient {
    inner: UnixEvidentialClient,
    _handle: IsolatedDaemonHandle,
}

#[cfg(any(test, feature = "ephemeral-dev"))]
#[async_trait]
impl EvidentialClient for ManagedUnixEvidentialClient {
    async fn append(
        &self,
        payload: Vec<u8>,
        timestamp: u64,
    ) -> Result<EvidentialReceipt, EvidenceClientError> {
        self.inner.append(payload, timestamp).await
    }
    async fn len(&self) -> Result<usize, EvidenceClientError> {
        self.inner.len().await
    }
    async fn record_at(&self, index: u64) -> Result<Option<EvidenceRecord>, EvidenceClientError> {
        self.inner.record_at(index).await
    }
    async fn all_records(&self) -> Result<Vec<EvidenceRecord>, EvidenceClientError> {
        self.inner.all_records().await
    }
    async fn latest_hash(&self) -> Result<ArkheHash, EvidenceClientError> {
        self.inner.latest_hash().await
    }
    async fn latest_checkpoint(&self) -> Result<Option<SignedCheckpoint>, EvidenceClientError> {
        self.inner.latest_checkpoint().await
    }
    async fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<MmrConsistencyProof, EvidenceClientError> {
        self.inner.consistency_proof(first_size, second_size).await
    }
    async fn public_key_hex(&self) -> Result<String, EvidenceClientError> {
        self.inner.public_key_hex().await
    }
}

/// Verifies a local sequence of [`EvidenceRecord`]s against an externally anchored
/// [`SignedCheckpoint`]. Rejects any chain that was truncated, modified, or
/// rewritten from [`GENESIS_HASH`].
///
/// By default, only `AKG-MMR-v2` checkpoints and consistency proofs are accepted.
/// When compiled with the deprecated `legacy-mmr-v1` Cargo feature, historical
/// `arkhe-mmr/root/v1` checkpoints may be verified in read-only mode (without
/// mixing `v1` checkpoints with `v2` consistency proofs).
pub fn verify_records_against_anchor(
    records: &[EvidenceRecord],
    anchored: &SignedCheckpoint,
    consistency_proof: Option<&MmrConsistencyProof>,
    pinned_public_key_hex: &str,
) -> Result<(), EvidenceClientError> {
    if anchored.profile.is_empty() {
        return Err(EvidenceClientError::Rejected(
            "checkpoint missing required MMR profile".to_string(),
        ));
    }

    if anchored.profile == PROFILE_ID {
        anchored.verify_signature(pinned_public_key_hex)?;
        EvidenceRecord::verify_slice(records)?;

        let current_size = records.len() as u64;
        if current_size < anchored.tree_size {
            return Err(EvidenceClientError::AnchorMismatch(format!(
                "log truncated: current size {} < anchored tree_size {}",
                current_size, anchored.tree_size
            )));
        }

        let mut mmr = Mmr::new();
        let mut prefix_root = empty_root();
        for (idx, rec) in records.iter().enumerate() {
            mmr.append_bytes(&rec.mmr_leaf_bytes());
            if (idx as u64) + 1 == anchored.tree_size {
                prefix_root = mmr.root();
            }
        }

        let anchored_root = decode_32(&anchored.mmr_root_hex)?;
        if prefix_root != anchored_root {
            return Err(EvidenceClientError::AnchorMismatch(
                "prefix MMR root disagrees with externally anchored checkpoint (chain rewrite detected)"
                    .to_string(),
            ));
        }

        if anchored.tree_size > 0 {
            let anchored_record = &records[(anchored.tree_size - 1) as usize];
            let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
            if anchored_record.hash != expected_hash {
                return Err(EvidenceClientError::AnchorMismatch(
                    "record hash at anchored tree_size disagrees with checkpoint".to_string(),
                ));
            }
        }

        if let Some(proof) = consistency_proof {
            if proof.profile != PROFILE_ID {
                return Err(EvidenceClientError::Rejected(format!(
                    "consistency proof profile '{}' does not match checkpoint profile '{}'",
                    proof.profile, anchored.profile
                )));
            }
            if proof.old_size != anchored.tree_size || proof.new_size != current_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "consistency proof range ({} -> {}) does not match ({} -> {})",
                    proof.old_size, proof.new_size, anchored.tree_size, current_size
                )));
            }
            let current_root = mmr.root();
            verify_consistency_proof_checked(&anchored_root, &current_root, proof).map_err(
                |e| {
                    EvidenceClientError::AnchorMismatch(format!(
                        "MMR consistency proof from anchored checkpoint to current root failed: {e}"
                    ))
                },
            )?;
        }

        return Ok(());
    }

    if anchored.profile == LEGACY_MMR_V1_PROFILE_ID {
        #[cfg(feature = "legacy-mmr-v1")]
        {
            // Prevent mixing legacy v1 checkpoints with v2 consistency proofs.
            if consistency_proof.is_some() {
                return Err(EvidenceClientError::Rejected(
                    "cannot mix legacy arkhe-mmr/root/v1 checkpoint with AKG-MMR-v2 consistency proof"
                        .to_string(),
                ));
            }

            anchored.verify_signature(pinned_public_key_hex)?;
            EvidenceRecord::verify_slice(records)?;

            let current_size = records.len() as u64;
            if current_size < anchored.tree_size {
                return Err(EvidenceClientError::AnchorMismatch(format!(
                    "log truncated: current size {} < anchored tree_size {}",
                    current_size, anchored.tree_size
                )));
            }

            let leaves: Vec<Vec<u8>> = records.iter().map(|r| r.mmr_leaf_bytes()).collect();
            #[allow(deprecated)]
            let prefix_root = crate::mmr::legacy_v1::root_at_v1(&leaves, anchored.tree_size)
                .ok_or_else(|| {
                    EvidenceClientError::AnchorMismatch(
                        "failed to compute legacy arkhe-mmr/root/v1 prefix root".to_string(),
                    )
                })?;

            let anchored_root = decode_32(&anchored.mmr_root_hex)?;
            if prefix_root != anchored_root {
                return Err(EvidenceClientError::AnchorMismatch(
                    "prefix legacy MMR root disagrees with externally anchored checkpoint (chain rewrite detected)"
                        .to_string(),
                ));
            }

            if anchored.tree_size > 0 {
                let anchored_record = &records[(anchored.tree_size - 1) as usize];
                let expected_hash = decode_32(&anchored.latest_record_hash_hex)?;
                if anchored_record.hash != expected_hash {
                    return Err(EvidenceClientError::AnchorMismatch(
                        "record hash at anchored tree_size disagrees with checkpoint".to_string(),
                    ));
                }
            }

            return Ok(());
        }
        #[cfg(not(feature = "legacy-mmr-v1"))]
        {
            return Err(EvidenceClientError::Rejected(format!(
                "legacy MMR profile '{}' is rejected in strict mode; expected '{}'",
                anchored.profile, PROFILE_ID
            )));
        }
    }

    Err(EvidenceClientError::Rejected(format!(
        "unsupported MMR profile '{}'; expected '{}'",
        anchored.profile, PROFILE_ID
    )))
}

fn decode_32(hex_str: &str) -> Result<[u8; 32], EvidenceClientError> {
    let bytes = hex::decode(hex_str)
        .map_err(|e| EvidenceClientError::Crypto(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| EvidenceClientError::Crypto("expected 32-byte digest".to_string()))
}
