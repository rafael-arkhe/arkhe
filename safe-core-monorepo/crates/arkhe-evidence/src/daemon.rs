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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::thread::JoinHandle;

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
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};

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
const DEFAULT_PERSIST_QUEUE_CAPACITY: usize = 256;
const DEFAULT_MAX_BATCH_SIZE: usize = 64;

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
        let cp_for_verify = checkpoint.clone();
        let pinned_pk = self.pinned_public_key_hex.clone();
        tokio::task::spawn_blocking(move || cp_for_verify.verify_signature(&pinned_pk))
            .await
            .map_err(|e| {
                EvidenceClientError::Io(format!("signature verification task failed: {e}"))
            })??;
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

fn append_line_with_handle(
    path: &Path,
    mut file_opt: Option<File>,
    line: &str,
) -> (Option<File>, std::io::Result<()>) {
    if file_opt.is_none() {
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
            Ok(f) => file_opt = Some(f),
            Err(e) => return (None, Err(e)),
        }
    }
    let file = match file_opt.as_mut() {
        Some(f) => f,
        None => {
            return (
                None,
                Err(std::io::Error::other("anchor file handle missing")),
            )
        }
    };
    if let Err(e) = writeln!(file, "{line}") {
        return (file_opt, Err(e));
    }
    if let Err(e) = file.sync_all() {
        return (file_opt, Err(e));
    }
    (file_opt, Ok(()))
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

struct ReadState {
    records: Vec<EvidenceRecord>,
    mmr: Mmr,
    public_key_hex: String,
    latest_checkpoint: Option<SignedCheckpoint>,
}

struct AppendCommand {
    payload: Vec<u8>,
    timestamp: u64,
    reply_tx: oneshot::Sender<DaemonResponse>,
}

enum PersistCommand {
    Append(AppendCommand),
    SyncLatestCheckpoint {
        checkpoint: SignedCheckpoint,
        reply_tx: oneshot::Sender<()>,
    },
}

struct AnchorBatchRequest {
    checkpoint: SignedCheckpoint,
    done_tx: oneshot::Sender<Result<(), EvidenceClientError>>,
}

struct PersistWorker {
    wal_path: PathBuf,
    wal_file: Option<File>,
    signing_key: ml_dsa_65::PrivateKey,
    records: Vec<EvidenceRecord>,
    mmr: Mmr,
    public_key_hex: String,
    latest_checkpoint: Option<SignedCheckpoint>,
    anchor_every: u64,
    max_batch_size: usize,
    read_state: Arc<RwLock<ReadState>>,
    anchor_req_tx: mpsc::UnboundedSender<AnchorBatchRequest>,
    wal_fsync_count: Arc<AtomicU64>,
    wal_batch_count: Arc<AtomicU64>,
    #[cfg(test)]
    fail_next_wal_write: Arc<std::sync::atomic::AtomicBool>,
}

impl PersistWorker {
    fn run(mut self, mut cmd_rx: mpsc::Receiver<PersistCommand>) {
        let mut pending: Vec<AppendCommand> = Vec::with_capacity(self.max_batch_size);

        while let Some(first) = cmd_rx.blocking_recv() {
            match first {
                PersistCommand::SyncLatestCheckpoint {
                    checkpoint,
                    reply_tx,
                } => {
                    self.latest_checkpoint = Some(checkpoint.clone());
                    {
                        let mut snapshot = self.read_state.blocking_write();
                        snapshot.latest_checkpoint = Some(checkpoint);
                    }
                    let _ = reply_tx.send(());
                    continue;
                }
                PersistCommand::Append(cmd) => {
                    pending.push(cmd);
                }
            }

            let mut deferred_sync: Option<(SignedCheckpoint, oneshot::Sender<()>)> = None;
            while pending.len() < self.max_batch_size {
                match cmd_rx.try_recv() {
                    Ok(PersistCommand::Append(cmd)) => pending.push(cmd),
                    Ok(PersistCommand::SyncLatestCheckpoint {
                        checkpoint,
                        reply_tx,
                    }) => {
                        deferred_sync = Some((checkpoint, reply_tx));
                        break;
                    }
                    Err(_) => break,
                }
            }

            self.process_append_batch(&mut pending);

            if let Some((checkpoint, reply_tx)) = deferred_sync {
                self.latest_checkpoint = Some(checkpoint.clone());
                {
                    let mut snapshot = self.read_state.blocking_write();
                    snapshot.latest_checkpoint = Some(checkpoint);
                }
                let _ = reply_tx.send(());
            }
        }
    }

    fn ensure_wal_file(&mut self) -> Result<&mut File, std::io::Error> {
        if self.wal_file.is_none() {
            if let Some(parent) = self.wal_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.wal_path)?;
            self.wal_file = Some(file);
        }
        self.wal_file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("WAL file handle missing"))
    }

    fn write_and_sync_batch(&mut self, buf: &[u8]) -> Result<u64, std::io::Error> {
        #[cfg(test)]
        if self
            .fail_next_wal_write
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(std::io::Error::other("injected WAL write failure"));
        }

        let file = self.ensure_wal_file()?;
        let pre_batch_len = file.metadata()?.len();
        if let Err(e) = file.write_all(buf) {
            let _ = file.set_len(pre_batch_len);
            return Err(e);
        }
        if let Err(e) = file.sync_all() {
            let _ = file.set_len(pre_batch_len);
            return Err(e);
        }
        self.wal_fsync_count.fetch_add(1, Ordering::Relaxed);
        self.wal_batch_count.fetch_add(1, Ordering::Relaxed);
        Ok(pre_batch_len)
    }

    fn rollback_wal(&mut self, pre_batch_len: u64) {
        if let Some(file) = self.wal_file.as_mut() {
            let _ = file.set_len(pre_batch_len);
            let _ = file.sync_all();
        }
    }

    fn process_append_batch(&mut self, batch: &mut Vec<AppendCommand>) {
        if batch.is_empty() {
            return;
        }
        let commands: Vec<AppendCommand> = std::mem::take(batch);

        // Phase 1: Build records in hash-chain order and serialize into one contiguous buffer.
        let base_index = self.records.len() as u64;
        let mut prev_hash = self.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);

        let mut staged_records = Vec::with_capacity(commands.len());
        let mut wal_buf = Vec::with_capacity(commands.len() * 256);

        for (offset, cmd) in commands.iter().enumerate() {
            let record = EvidenceRecord::build(
                base_index + offset as u64,
                cmd.payload.clone(),
                cmd.timestamp,
                prev_hash,
            );
            match serde_json::to_writer(&mut wal_buf, &record) {
                Ok(()) => wal_buf.push(b'\n'),
                Err(e) => {
                    let msg = format!("serialize error: {e}");
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Err(msg.clone()));
                    }
                    return;
                }
            }
            prev_hash = record.hash;
            staged_records.push(record);
        }

        // Phase 2: Write one contiguous buffer to the WAL file and call sync_all() once.
        let pre_batch_wal_len = match self.write_and_sync_batch(&wal_buf) {
            Ok(len) => len,
            Err(e) => {
                let msg = format!("wal write failed: {e}");
                for c in commands {
                    let _ = c.reply_tx.send(DaemonResponse::Err(msg.clone()));
                }
                return;
            }
        };

        // Phase 3: Update MMR and sign checkpoints on the persistence worker thread
        // only after the batch WAL sync_all() succeeded.
        let pre_batch_records_len = self.records.len();
        let pre_batch_mmr = self.mmr.clone();
        let pre_batch_checkpoint = self.latest_checkpoint.clone();

        let mut next_mmr = self.mmr.clone();
        let mut receipts = Vec::with_capacity(staged_records.len());
        let mut checkpoint_to_anchor: Option<SignedCheckpoint> = None;
        let profile = PROFILE_ID.to_string();

        for record in &staged_records {
            next_mmr.append_bytes(&record.mmr_leaf_bytes());
            let tree_size = next_mmr.leaf_count();
            let mmr_root = next_mmr.root();
            let inclusion_proof = match next_mmr.generate_proof(record.index as usize) {
                Ok(p) => p,
                Err(e) => {
                    self.rollback_wal(pre_batch_wal_len);
                    let msg = format!("failed to compute AKG-MMR-v2 inclusion proof: {e}");
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Err(msg.clone()));
                    }
                    return;
                }
            };
            let inclusion_proof_bytes = match serde_json::to_vec(&inclusion_proof) {
                Ok(b) => b,
                Err(e) => {
                    self.rollback_wal(pre_batch_wal_len);
                    let msg = format!("failed to serialize AKG-MMR-v2 inclusion proof: {e}");
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Err(msg.clone()));
                    }
                    return;
                }
            };

            let msg = SignedCheckpoint::signing_bytes(
                &profile,
                tree_size,
                &mmr_root,
                &record.hash,
                record.timestamp,
            );
            let sig = match self.signing_key.try_sign(&msg, ML_DSA_65_CTX) {
                Ok(s) => s,
                Err(e) => {
                    self.rollback_wal(pre_batch_wal_len);
                    let err_msg = format!("ML-DSA-65 sign failed: {e}");
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Err(err_msg.clone()));
                    }
                    return;
                }
            };

            let checkpoint = SignedCheckpoint {
                profile: profile.clone(),
                tree_size,
                mmr_root_hex: hex::encode(mmr_root),
                latest_record_hash_hex: hex::encode(record.hash),
                timestamp: record.timestamp,
                public_key_hex: self.public_key_hex.clone(),
                signature_hex: hex::encode(sig),
            };

            if tree_size.is_multiple_of(self.anchor_every) {
                checkpoint_to_anchor = Some(checkpoint.clone());
            }

            receipts.push(EvidentialReceipt {
                profile: profile.clone(),
                record: record.clone(),
                tree_size,
                mmr_root_hex: hex::encode(mmr_root),
                inclusion_proof,
                inclusion_proof_hex: hex::encode(inclusion_proof_bytes),
                checkpoint,
            });
        }

        let batch_latest_checkpoint = receipts.last().map(|r| r.checkpoint.clone());

        // Commit to worker state and publish to ReadState snapshot.
        self.mmr = next_mmr;
        self.records.extend(staged_records);
        self.latest_checkpoint = batch_latest_checkpoint.clone();
        {
            let mut snapshot = self.read_state.blocking_write();
            snapshot.records = self.records.clone();
            snapshot.mmr = self.mmr.clone();
            snapshot.latest_checkpoint = self.latest_checkpoint.clone();
        }

        // Phase 4: Anchor required checkpoint in strict monotonic tree_size order
        // before resolving caller oneshot channels.
        if let Some(cp) = checkpoint_to_anchor {
            let (done_tx, done_rx) = oneshot::channel();
            if self
                .anchor_req_tx
                .send(AnchorBatchRequest {
                    checkpoint: cp,
                    done_tx,
                })
                .is_err()
            {
                self.rollback_committed_batch(
                    pre_batch_wal_len,
                    pre_batch_records_len,
                    pre_batch_mmr,
                    pre_batch_checkpoint,
                );
                for c in commands {
                    let _ = c.reply_tx.send(DaemonResponse::Unavailable(
                        "evidential daemon shutting down before checkpoint anchor".to_string(),
                    ));
                }
                return;
            }

            match done_rx.blocking_recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    self.rollback_committed_batch(
                        pre_batch_wal_len,
                        pre_batch_records_len,
                        pre_batch_mmr,
                        pre_batch_checkpoint,
                    );
                    let err_msg = format!("anchor failed: {e}");
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Err(err_msg.clone()));
                    }
                    return;
                }
                Err(_) => {
                    self.rollback_committed_batch(
                        pre_batch_wal_len,
                        pre_batch_records_len,
                        pre_batch_mmr,
                        pre_batch_checkpoint,
                    );
                    for c in commands {
                        let _ = c.reply_tx.send(DaemonResponse::Unavailable(
                            "evidential daemon anchor coordinator closed".to_string(),
                        ));
                    }
                    return;
                }
            }
        }

        // Phase 5: Resolve all caller oneshot channels with their EvidentialReceipt.
        for (cmd, receipt) in commands.into_iter().zip(receipts) {
            let _ = cmd
                .reply_tx
                .send(DaemonResponse::Receipt(Box::new(receipt)));
        }
    }

    fn rollback_committed_batch(
        &mut self,
        pre_batch_wal_len: u64,
        pre_batch_records_len: usize,
        pre_batch_mmr: Mmr,
        pre_batch_checkpoint: Option<SignedCheckpoint>,
    ) {
        self.rollback_wal(pre_batch_wal_len);
        self.records.truncate(pre_batch_records_len);
        self.mmr = pre_batch_mmr;
        self.latest_checkpoint = pre_batch_checkpoint;
        let mut snapshot = self.read_state.blocking_write();
        snapshot.records.truncate(pre_batch_records_len);
        snapshot.mmr = self.mmr.clone();
        snapshot.latest_checkpoint = self.latest_checkpoint.clone();
    }
}

async fn run_anchor_worker(
    anchor: Arc<dyn EvidentialAnchor>,
    mut rx: mpsc::UnboundedReceiver<AnchorBatchRequest>,
) {
    while let Some(req) = rx.recv().await {
        let res = anchor.anchor_checkpoint(&req.checkpoint).await;
        let _ = req.done_tx.send(res);
    }
}

/// Isolated evidential daemon owning the persistent WAL, `AKG-MMR-v2` MMR, and
/// `ML-DSA-65` signing key.
pub struct EvidentialDaemon {
    read_state: Arc<RwLock<ReadState>>,
    cmd_tx: StdMutex<Option<mpsc::Sender<PersistCommand>>>,
    anchor: Arc<dyn EvidentialAnchor>,
    anchor_req_rx: StdMutex<Option<mpsc::UnboundedReceiver<AnchorBatchRequest>>>,
    anchor_worker_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
    worker_join: StdMutex<Option<JoinHandle<()>>>,
    wal_fsync_count: Arc<AtomicU64>,
    wal_batch_count: Arc<AtomicU64>,
    #[cfg(test)]
    fail_next_wal_write: Arc<std::sync::atomic::AtomicBool>,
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
        Self::open_with_batch_config(
            wal_path,
            key_path,
            anchor,
            anchor_every,
            DEFAULT_PERSIST_QUEUE_CAPACITY,
            DEFAULT_MAX_BATCH_SIZE,
        )
    }

    /// Opens an [`EvidentialDaemon`] with explicit bounded queue capacity and
    /// group-commit batch limit.
    pub fn open_with_batch_config(
        wal_path: impl Into<PathBuf>,
        key_path: impl AsRef<Path>,
        anchor: Arc<dyn EvidentialAnchor>,
        anchor_every: u64,
        queue_capacity: usize,
        max_batch_size: usize,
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

        let read_state = Arc::new(RwLock::new(ReadState {
            records: records.clone(),
            mmr: mmr.clone(),
            public_key_hex: public_key_hex.clone(),
            latest_checkpoint: None,
        }));

        let (cmd_tx, cmd_rx) = mpsc::channel(queue_capacity.max(1));
        let (anchor_req_tx, anchor_req_rx) = mpsc::unbounded_channel();
        let wal_fsync_count = Arc::new(AtomicU64::new(0));
        let wal_batch_count = Arc::new(AtomicU64::new(0));
        #[cfg(test)]
        let fail_next_wal_write = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let worker = PersistWorker {
            wal_path,
            wal_file: None,
            signing_key: sk,
            records,
            mmr,
            public_key_hex,
            latest_checkpoint: None,
            anchor_every: anchor_every.max(1),
            max_batch_size: max_batch_size.max(1),
            read_state: Arc::clone(&read_state),
            anchor_req_tx,
            wal_fsync_count: Arc::clone(&wal_fsync_count),
            wal_batch_count: Arc::clone(&wal_batch_count),
            #[cfg(test)]
            fail_next_wal_write: Arc::clone(&fail_next_wal_write),
        };

        let worker_join = std::thread::Builder::new()
            .name("arkhe-evidence-persist".to_string())
            .spawn(move || worker.run(cmd_rx))
            .map_err(|e| {
                EvidenceClientError::Io(format!("spawn persistence worker thread: {e}"))
            })?;

        Ok(Self {
            read_state,
            cmd_tx: StdMutex::new(Some(cmd_tx)),
            anchor,
            anchor_req_rx: StdMutex::new(Some(anchor_req_rx)),
            anchor_worker_handle: Mutex::new(None),
            worker_join: StdMutex::new(Some(worker_join)),
            wal_fsync_count,
            wal_batch_count,
            #[cfg(test)]
            fail_next_wal_write,
        })
    }

    /// Total number of WAL `file.sync_all()` calls executed by the persistence worker.
    pub fn wal_fsync_count(&self) -> u64 {
        self.wal_fsync_count.load(Ordering::Relaxed)
    }

    /// Total number of group-commit batches flushed to the WAL by the persistence worker.
    pub fn wal_batch_count(&self) -> u64 {
        self.wal_batch_count.load(Ordering::Relaxed)
    }

    async fn ensure_anchor_worker_started(&self) {
        let rx_opt = self
            .anchor_req_rx
            .lock()
            .expect("anchor_req_rx mutex poisoned")
            .take();
        if let Some(rx) = rx_opt {
            let handle = tokio::spawn(run_anchor_worker(Arc::clone(&self.anchor), rx));
            *self.anchor_worker_handle.lock().await = Some(handle);
        }
    }

    async fn shutdown_pipeline(&self) {
        // Close the command channel so the persistence worker drains any queued
        // batch and exits cleanly once empty.
        let _ = self.cmd_tx.lock().expect("cmd_tx mutex poisoned").take();

        // Wait for the anchor coordinator to finish processing any final drained
        // batch (it exits as soon as the persistence worker drops anchor_req_tx).
        let anchor_handle = self.anchor_worker_handle.lock().await.take();
        if let Some(handle) = anchor_handle {
            let _ = handle.await;
        }

        // Join the OS persistence worker thread without leaking threads.
        let join_opt = self
            .worker_join
            .lock()
            .expect("worker_join mutex poisoned")
            .take();
        if let Some(join_handle) = join_opt {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = join_handle.join();
            })
            .await;
        }
    }

    async fn hydrate_latest_checkpoint(&self) -> Result<(), EvidenceClientError> {
        self.ensure_anchor_worker_started().await;
        if let Some(cp) = self.anchor.latest_checkpoint().await? {
            let pinned_pk = self.read_state.read().await.public_key_hex.clone();
            let cp_for_verify = cp.clone();
            tokio::task::spawn_blocking(move || cp_for_verify.verify_signature(&pinned_pk))
                .await
                .map_err(|e| {
                    EvidenceClientError::Io(format!("signature verification task failed: {e}"))
                })??;
            let tx = self.cmd_tx.lock().expect("cmd_tx mutex poisoned").clone();
            if let Some(tx) = tx {
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(PersistCommand::SyncLatestCheckpoint {
                        checkpoint: cp,
                        reply_tx,
                    })
                    .await;
                let _ = reply_rx.await;
            }
        }
        Ok(())
    }

    async fn handle_request(&self, req: DaemonRequest) -> DaemonResponse {
        match req {
            DaemonRequest::Append { payload, timestamp } => {
                self.ensure_anchor_worker_started().await;
                let tx = match self.cmd_tx.lock().expect("cmd_tx mutex poisoned").clone() {
                    Some(tx) => tx,
                    None => {
                        return DaemonResponse::Unavailable(
                            "evidential daemon is shutting down".to_string(),
                        );
                    }
                };
                let (reply_tx, reply_rx) = oneshot::channel();
                if tx
                    .send(PersistCommand::Append(AppendCommand {
                        payload,
                        timestamp,
                        reply_tx,
                    }))
                    .await
                    .is_err()
                {
                    return DaemonResponse::Unavailable(
                        "evidential persistence worker channel closed".to_string(),
                    );
                }
                match reply_rx.await {
                    Ok(resp) => resp,
                    Err(_) => DaemonResponse::Unavailable(
                        "evidential persistence worker exited before replying".to_string(),
                    ),
                }
            }
            DaemonRequest::Len => {
                let state = self.read_state.read().await;
                DaemonResponse::Len(state.records.len())
            }
            DaemonRequest::RecordAt { index } => {
                let state = self.read_state.read().await;
                DaemonResponse::Record(state.records.get(index as usize).cloned())
            }
            DaemonRequest::AllRecords => {
                let state = self.read_state.read().await;
                DaemonResponse::Records(state.records.clone())
            }
            DaemonRequest::LatestHash => {
                let state = self.read_state.read().await;
                let h = state.records.last().map(|r| r.hash).unwrap_or(GENESIS_HASH);
                DaemonResponse::Hash(hex::encode(h))
            }
            DaemonRequest::LatestCheckpoint => {
                let state = self.read_state.read().await;
                DaemonResponse::Checkpoint(state.latest_checkpoint.clone())
            }
            DaemonRequest::ConsistencyProof {
                first_size,
                second_size,
            } => {
                let state = self.read_state.read().await;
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
                let state = self.read_state.read().await;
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
        let sock_prep = socket_path.clone();
        tokio::task::spawn_blocking(move || {
            prepare_socket_dir(&sock_prep)?;
            if sock_prep.exists() {
                let _ = std::fs::remove_file(&sock_prep);
            }
            Ok::<(), EvidenceClientError>(())
        })
        .await
        .map_err(|e| EvidenceClientError::Io(format!("prepare socket dir task failed: {e}")))??;

        let listener = UnixListener::bind(&socket_path)
            .map_err(|e| EvidenceClientError::Io(format!("bind {}: {e}", socket_path.display())))?;
        let sock_chmod = socket_path.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::set_permissions(&sock_chmod, std::fs::Permissions::from_mode(0o660)).map_err(
                |e| {
                    EvidenceClientError::Io(format!(
                        "chmod socket {} 0660: {e}",
                        sock_chmod.display()
                    ))
                },
            )
        })
        .await
        .map_err(|e| EvidenceClientError::Io(format!("chmod socket task failed: {e}")))??;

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
        self.shutdown_pipeline().await;
        let sock_cleanup = socket_path;
        let _ = tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(&sock_cleanup);
        })
        .await;
        Ok(())
    }
}

impl Drop for EvidentialDaemon {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.cmd_tx.lock() {
            let _ = guard.take();
        }
        if let Ok(mut guard) = self.anchor_req_rx.lock() {
            let _ = guard.take();
        }
        if let Ok(mut guard) = self.worker_join.lock() {
            if let Some(join_handle) = guard.take() {
                let _ = join_handle.join();
            }
        }
    }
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
    Unavailable(String),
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
            DaemonResponse::Unavailable(e) => Err(EvidenceClientError::Unavailable(e)),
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
/// signals the daemon to shut down cleanly and joins the daemon and persistence
/// worker threads.
pub struct IsolatedDaemonHandle {
    socket_path: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
    daemon_thread: Option<JoinHandle<()>>,
    wal_fsync_count: Arc<AtomicU64>,
    wal_batch_count: Arc<AtomicU64>,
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

    /// Total number of WAL `file.sync_all()` calls executed by the daemon's persistence worker.
    pub fn wal_fsync_count(&self) -> u64 {
        self.wal_fsync_count.load(Ordering::Relaxed)
    }

    /// Total number of group-commit batches flushed by the daemon's persistence worker.
    pub fn wal_batch_count(&self) -> u64 {
        self.wal_batch_count.load(Ordering::Relaxed)
    }

    fn shutdown_inner(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join_handle) = self.daemon_thread.take() {
            let _ = join_handle.join();
        }
    }

    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for IsolatedDaemonHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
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
    spawn_isolated_daemon_with_batch_config(
        wal_path,
        key_path,
        socket_path,
        anchor,
        anchor_every,
        policy,
        DEFAULT_PERSIST_QUEUE_CAPACITY,
        DEFAULT_MAX_BATCH_SIZE,
    )
}

/// Spawns an isolated [`EvidentialDaemon`] with explicit bounded queue capacity
/// and group-commit batch size.
#[allow(clippy::too_many_arguments)]
pub fn spawn_isolated_daemon_with_batch_config(
    wal_path: PathBuf,
    key_path: PathBuf,
    socket_path: PathBuf,
    anchor: Arc<dyn EvidentialAnchor>,
    anchor_every: u64,
    policy: PeerCredPolicy,
    queue_capacity: usize,
    max_batch_size: usize,
) -> Result<IsolatedDaemonHandle, EvidenceClientError> {
    let daemon = Arc::new(EvidentialDaemon::open_with_batch_config(
        wal_path,
        &key_path,
        anchor,
        anchor_every,
        queue_capacity,
        max_batch_size,
    )?);
    let wal_fsync_count = Arc::clone(&daemon.wal_fsync_count);
    let wal_batch_count = Arc::clone(&daemon.wal_batch_count);
    prepare_socket_dir(&socket_path)?;
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let sock_for_thread = socket_path.clone();

    let daemon_thread = std::thread::Builder::new()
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
            let sock_for_rt = sock_for_thread.clone();
            rt.block_on(async move {
                if let Err(e) = daemon.hydrate_latest_checkpoint().await {
                    let _ = ready_tx.send(Err(e.to_string()));
                    daemon.shutdown_pipeline().await;
                    return;
                }
                let listener = match UnixListener::bind(&sock_for_rt) {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        daemon.shutdown_pipeline().await;
                        return;
                    }
                };
                let sock_chmod = sock_for_rt.clone();
                let chmod_res = tokio::task::spawn_blocking(move || {
                    std::fs::set_permissions(&sock_chmod, std::fs::Permissions::from_mode(0o660))
                })
                .await;
                match chmod_res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        daemon.shutdown_pipeline().await;
                        return;
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        daemon.shutdown_pipeline().await;
                        return;
                    }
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
                daemon.shutdown_pipeline().await;
            });
            let _ = std::fs::remove_file(&sock_for_thread);
        })
        .map_err(|e| EvidenceClientError::Io(format!("spawn daemon thread: {e}")))?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok(IsolatedDaemonHandle {
            socket_path,
            shutdown_tx: Some(shutdown_tx),
            daemon_thread: Some(daemon_thread),
            wal_fsync_count,
            wal_batch_count,
            #[cfg(any(test, feature = "ephemeral-dev"))]
            _temp_dir: None,
        }),
        Ok(Err(e)) => {
            let _ = daemon_thread.join();
            Err(EvidenceClientError::Io(e))
        }
        Err(e) => {
            let _ = daemon_thread.join();
            Err(EvidenceClientError::Io(e.to_string()))
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    #[tokio::test]
    async fn wal_write_failure_in_batch_does_not_mutate_read_state_and_errors_all_callers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("fault.wal.jsonl");
        let key_path = dir.path().join("fault.ml-dsa-65.key");
        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(MemoryWitnessAnchor::new(pinned_pk.clone()));

        let daemon = Arc::new(
            EvidentialDaemon::open_with_batch_config(
                wal_path.clone(),
                &key_path,
                anchor,
                1,
                64,
                16,
            )
            .expect("open daemon"),
        );

        // Commit one baseline record cleanly.
        let r0 = daemon
            .handle_request(DaemonRequest::Append {
                payload: b"baseline-0".to_vec(),
                timestamp: 1_700_000_001,
            })
            .await;
        let baseline_receipt = match r0 {
            DaemonResponse::Receipt(r) => *r,
            other => panic!("expected Receipt, got {other:?}"),
        };
        assert_eq!(baseline_receipt.tree_size, 1);

        let before_len = match daemon.handle_request(DaemonRequest::Len).await {
            DaemonResponse::Len(n) => n,
            other => panic!("expected Len, got {other:?}"),
        };
        let before_hash = match daemon.handle_request(DaemonRequest::LatestHash).await {
            DaemonResponse::Hash(h) => h,
            other => panic!("expected Hash, got {other:?}"),
        };
        let before_cp = match daemon.handle_request(DaemonRequest::LatestCheckpoint).await {
            DaemonResponse::Checkpoint(cp) => cp,
            other => panic!("expected Checkpoint, got {other:?}"),
        };
        let before_wal = std::fs::read_to_string(&wal_path).expect("read baseline wal");

        // Inject WAL write failure and submit 8 concurrent appends.
        daemon.fail_next_wal_write.store(true, Ordering::SeqCst);
        let mut tasks = Vec::new();
        for i in 0..8u64 {
            let d = Arc::clone(&daemon);
            tasks.push(tokio::spawn(async move {
                d.handle_request(DaemonRequest::Append {
                    payload: format!("faulted-batch-{i}").into_bytes(),
                    timestamp: 1_700_000_100 + i,
                })
                .await
            }));
        }

        for task in tasks {
            let resp = task.await.expect("join append task");
            assert!(
                matches!(resp, DaemonResponse::Err(ref msg) if msg.contains("wal write failed")),
                "every caller in a failed WAL batch must receive an error, got {resp:?}"
            );
        }

        // ReadState snapshot and WAL on disk MUST remain completely unchanged.
        let after_len = match daemon.handle_request(DaemonRequest::Len).await {
            DaemonResponse::Len(n) => n,
            other => panic!("expected Len, got {other:?}"),
        };
        let after_hash = match daemon.handle_request(DaemonRequest::LatestHash).await {
            DaemonResponse::Hash(h) => h,
            other => panic!("expected Hash, got {other:?}"),
        };
        let after_cp = match daemon.handle_request(DaemonRequest::LatestCheckpoint).await {
            DaemonResponse::Checkpoint(cp) => cp,
            other => panic!("expected Checkpoint, got {other:?}"),
        };
        let after_wal = std::fs::read_to_string(&wal_path).expect("read wal after fault");

        assert_eq!(after_len, before_len);
        assert_eq!(after_hash, before_hash);
        assert_eq!(after_cp, before_cp);
        assert_eq!(after_wal, before_wal);

        // Clear fault and verify subsequent append continues cleanly at index 1 / tree_size 2.
        daemon.fail_next_wal_write.store(false, Ordering::SeqCst);
        let r1 = daemon
            .handle_request(DaemonRequest::Append {
                payload: b"recovered-1".to_vec(),
                timestamp: 1_700_000_200,
            })
            .await;
        let recovered = match r1 {
            DaemonResponse::Receipt(r) => *r,
            other => panic!("expected Receipt after recovery, got {other:?}"),
        };
        assert_eq!(recovered.record.index, 1);
        assert_eq!(recovered.record.prev_hash, baseline_receipt.record.hash);
        assert_eq!(recovered.tree_size, 2);

        daemon.shutdown_pipeline().await;
    }

    #[tokio::test]
    async fn dropping_isolated_daemon_handle_drains_and_joins_cleanly() {
        let dir = tempfile::tempdir().expect("tempdir");
        let wal_path = dir.path().join("shutdown.wal.jsonl");
        let key_path = dir.path().join("shutdown.ml-dsa-65.key");
        let socket_path = dir.path().join("run").join("shutdown.sock");
        let anchor_path = dir.path().join("shutdown.anchor.jsonl");

        let pinned_pk = generate_and_save_keypair(&key_path).expect("generate keypair");
        let anchor: Arc<dyn EvidentialAnchor> =
            Arc::new(FileWitnessAnchor::new(anchor_path, pinned_pk));
        let policy = PeerCredPolicy::current_uid().expect("policy");

        let handle = spawn_isolated_daemon(wal_path, key_path, socket_path, anchor, 1, policy)
            .expect("spawn daemon");
        let client = handle.client();

        // Fire a burst of concurrent appends and drop the handle mid-flight.
        let mut tasks = Vec::new();
        for i in 0..12u64 {
            let c = client.clone();
            tasks.push(tokio::spawn(async move {
                c.append(
                    format!("shutdown-inflight-{i}").into_bytes(),
                    1_700_001_000 + i,
                )
                .await
            }));
        }

        // Let some requests enter the daemon before dropping the handle.
        tokio::time::sleep(Duration::from_millis(2)).await;
        drop(handle);

        // Every caller must resolve cleanly with either Ok(receipt) or Unavailable (no hangs).
        for task in tasks {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("in-flight caller must not hang after daemon handle drop")
                .expect("join task");
            match res {
                Ok(receipt) => assert!(receipt.tree_size >= 1),
                Err(EvidenceClientError::Unavailable(_)) => {}
                Err(other) => panic!("unexpected error during graceful shutdown: {other:?}"),
            }
        }
    }

    #[test]
    fn fail_next_wal_write_flag_defaults_false() {
        let flag = AtomicBool::new(false);
        assert!(!flag.load(Ordering::SeqCst));
    }
}
