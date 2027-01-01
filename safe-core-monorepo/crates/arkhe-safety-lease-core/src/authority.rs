//! L8 granular authority primitives:
//! - [`AuthorityToken`]: per-capability Ed25519-signed token with separate domain.
//! - [`LiveRevocationTable`] & [`SharedMemoryRevocationBus`]: O(1) live revocation over `/dev/shm`
//!   with atomic write (`tmp` + `rename`) and Ed25519 signature bound to `epoch_id`.
//! - [`GraduatedStage`] & [`GraduatedResponse`]: 5-stage containment state machine (0..4)
//!   enforcing `|next - prev| <= 1` fail-closed without abrupt stage skips.
//! - [`ProvisionalPermissionToken`] & [`ProvisionalPermissionState`]: fail-closed `EpistemicHold`
//!   token requiring explicit human DITL approval before actuation is permitted.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use thiserror::Error;

pub const AUTHORITY_TOKEN_DOMAIN: &[u8] = b"ARKHE:SAFETY:AUTHORITY_TOKEN:v1\0";
pub const AUTHORITY_TOKEN_FIPS204_CONTEXT: &[u8] = b"arkhe-authority-token-v1";
pub const LIVE_REVOCATION_TABLE_DOMAIN: &[u8] = b"ARKHE:SAFETY:LIVE_REVOCATION_TABLE:v1\0";
pub const PROVISIONAL_PERMISSION_DOMAIN: &[u8] = b"ARKHE:SAFETY:PROVISIONAL_PERMISSION:v1\0";

pub const LIVE_REVOCATION_TABLE_VERSION: u32 = 1;
pub const DEFAULT_REVOCATION_TABLE_MAX_AGE_SECS: u64 = 300;
pub const DEFAULT_REVOCATION_TABLE_PATH: &str = "/dev/shm/arkhe-live-revocation-table.json";
pub const REVOCATION_TABLE_PATH_ENV: &str = "ARKHE_REVOCATION_TABLE_PATH";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthorityError {
    #[error("authority field invalid: {0}")]
    InvalidField(String),
    #[error("unknown authority signer key_id: {0}")]
    UnknownKey(String),
    #[error("invalid signature for key_id={key_id}: {reason}")]
    InvalidSignature { key_id: String, reason: String },
    #[error(
        "legacy classical algorithm {algorithm} rejected under strict PQC policy (fail-closed)"
    )]
    LegacyAlgorithmRejected { algorithm: String },
    #[error("authority token expired (wall clock)")]
    TokenExpired,
    #[error("authority token issued too far in the future beyond clock skew tolerance")]
    TokenFutureIssued,
    #[error("authority token epoch mismatch: token={token_epoch}, expected={expected_epoch}")]
    EpochMismatch {
        token_epoch: u64,
        expected_epoch: u64,
    },
    #[error(
        "authority token capability scope mismatch: token={token_scope}, required={required_scope}"
    )]
    ScopeMismatch {
        token_scope: String,
        required_scope: String,
    },
    #[error("authority token stage ceiling exceeded: current={current:?}, ceiling={ceiling:?}")]
    StageCeilingExceeded {
        current: GraduatedStage,
        ceiling: GraduatedStage,
    },
    #[error("authority token revoked in live revocation table: {token_id}")]
    TokenRevoked { token_id: String },
    #[error("live revocation table unavailable or unreadable: {0}")]
    RevocationTableUnavailable(String),
    #[error("live revocation table corrupted: {0}")]
    RevocationTableCorrupted(String),
    #[error("unsupported live revocation table version: {0}")]
    UnsupportedRevocationTableVersion(u32),
    #[error("live revocation table expired (wall clock)")]
    RevocationTableExpired,
    #[error("live revocation table updated_at_unix_secs is too far in the future")]
    RevocationTableFutureUpdated,
    #[error(
        "live revocation table sequence rollback in epoch {epoch_id}: provided={provided}, last_seen={last_seen}"
    )]
    RevocationTableSequenceRollback {
        epoch_id: u64,
        provided: u64,
        last_seen: u64,
    },
    #[error("invalid graduated stage value: {0}")]
    InvalidStage(u8),
    #[error(
        "illegal graduated response stage jump: previous={previous:?} ({prev_u8}), attempted={attempted:?} ({next_u8}); |next - prev| must be <= 1"
    )]
    IllegalStageJump {
        previous: GraduatedStage,
        attempted: GraduatedStage,
        prev_u8: u8,
        next_u8: u8,
    },
    #[error("provisional permission token expired (fail-closed)")]
    ProvisionalTokenExpired,
    #[error("provisional permission token issued in the future (now < issued_at)")]
    ProvisionalTokenFutureIssued,
    #[error("actuation forbidden in Halt stage (fail-closed)")]
    HaltStageBlocked,
    #[error("epistemic hold active (fail-closed): {reason}")]
    EpistemicHoldActive { reason: String },
    #[error("invalid DITL approval hash: {0}")]
    InvalidDitlApproval(String),
}

/// Five ordered L8 containment stages (0..4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum GraduatedStage {
    Nominal = 0,
    Throttled = 1,
    SandboxHold = 2,
    RollbackOnly = 3,
    Halt = 4,
}

impl GraduatedStage {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(value: u8) -> Result<Self, AuthorityError> {
        match value {
            0 => Ok(Self::Nominal),
            1 => Ok(Self::Throttled),
            2 => Ok(Self::SandboxHold),
            3 => Ok(Self::RollbackOnly),
            4 => Ok(Self::Halt),
            other => Err(AuthorityError::InvalidStage(other)),
        }
    }

    pub const fn step_distance(self, other: Self) -> u8 {
        self.as_u8().abs_diff(other.as_u8())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTransitionReceipt {
    pub previous_stage: GraduatedStage,
    pub next_stage: GraduatedStage,
    pub reason: String,
    pub transitioned_at_unix_secs: u64,
}

/// State machine enforcing `|next - prev| <= 1` on every graduated containment transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraduatedResponse {
    current_stage: GraduatedStage,
    history: Vec<StageTransitionReceipt>,
}

impl Default for GraduatedResponse {
    fn default() -> Self {
        Self::new(GraduatedStage::Nominal)
    }
}

impl GraduatedResponse {
    pub fn new(initial_stage: GraduatedStage) -> Self {
        Self {
            current_stage: initial_stage,
            history: Vec::new(),
        }
    }

    pub fn current_stage(&self) -> GraduatedStage {
        self.current_stage
    }

    pub fn history(&self) -> &[StageTransitionReceipt] {
        &self.history
    }

    pub fn can_transition(&self, next: GraduatedStage) -> bool {
        self.current_stage.step_distance(next) <= 1
    }

    pub fn transition(
        &mut self,
        next: GraduatedStage,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<StageTransitionReceipt, AuthorityError> {
        let prev = self.current_stage;
        if prev.step_distance(next) > 1 {
            return Err(AuthorityError::IllegalStageJump {
                previous: prev,
                attempted: next,
                prev_u8: prev.as_u8(),
                next_u8: next.as_u8(),
            });
        }
        let receipt = StageTransitionReceipt {
            previous_stage: prev,
            next_stage: next,
            reason: reason.into(),
            transitioned_at_unix_secs: now_unix_secs,
        };
        self.current_stage = next;
        self.history.push(receipt.clone());
        Ok(receipt)
    }
}

/// Supported signature profiles for [`AuthorityToken`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthoritySignatureAlgorithm {
    /// Legacy classical Ed25519 signature (allowed only under pre-2028 legacy policy).
    #[default]
    #[serde(rename = "ED25519")]
    Ed25519,
    /// Pure post-quantum NIST FIPS 204 ML-DSA-65 signature.
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
    /// Fail-closed hybrid signature requiring both Ed25519 and ML-DSA-65.
    #[serde(rename = "HYBRID_ED25519_ML_DSA_65")]
    HybridEd25519MlDsa65,
}

impl AuthoritySignatureAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "ED25519",
            Self::MlDsa65 => "ML_DSA_65",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
        }
    }
}

/// Post-quantum signature policy for [`AuthorityToken`] verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityPqcPolicy {
    /// Pre-2028 transition mode: allows `ED25519`, `ML_DSA_65`, and `HYBRID_ED25519_ML_DSA_65`.
    LegacyAllowEd25519,
    /// Strict post-2027 PQC mode: rejects classical `ED25519` downgrade fail-closed.
    #[default]
    PqcStrict,
}

/// Trusted authority public key material supporting Ed25519, ML-DSA-65, or hybrid profiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityTrustedKey {
    pub ed25519_key: Option<VerifyingKey>,
    pub ml_dsa_65_public_key: Option<Vec<u8>>,
}

impl AuthorityTrustedKey {
    pub fn hybrid(ed25519_key: VerifyingKey, ml_dsa_65_public_key: Vec<u8>) -> Self {
        Self {
            ed25519_key: Some(ed25519_key),
            ml_dsa_65_public_key: Some(ml_dsa_65_public_key),
        }
    }

    pub fn ml_dsa_65_only(ml_dsa_65_public_key: Vec<u8>) -> Self {
        Self {
            ed25519_key: None,
            ml_dsa_65_public_key: Some(ml_dsa_65_public_key),
        }
    }

    pub fn legacy_ed25519(ed25519_key: VerifyingKey) -> Self {
        Self {
            ed25519_key: Some(ed25519_key),
            ml_dsa_65_public_key: None,
        }
    }
}

/// Per-capability signed authority token revocable individually in O(1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityToken {
    pub token_id: String,
    pub subject_did: String,
    pub capability_scope: String,
    pub epoch_id: u64,
    pub issued_at_unix_secs: u64,
    pub ttl_secs: u64,
    pub stage_ceiling: GraduatedStage,
    pub signer_key_id: String,
    #[serde(default)]
    pub signature_algorithm: AuthoritySignatureAlgorithm,
    #[serde(default)]
    pub verifying_key_hex: String,
    #[serde(default)]
    pub signature_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_verifying_key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_signature_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fips204_context: Option<String>,
}

impl AuthorityToken {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            AUTHORITY_TOKEN_DOMAIN.len()
                + 4 * 3
                + self.token_id.len()
                + self.subject_did.len()
                + self.capability_scope.len()
                + 8 * 3
                + 1,
        );
        buf.extend_from_slice(AUTHORITY_TOKEN_DOMAIN);
        write_len_prefixed_str(&mut buf, &self.token_id);
        write_len_prefixed_str(&mut buf, &self.subject_did);
        write_len_prefixed_str(&mut buf, &self.capability_scope);
        buf.extend_from_slice(&self.epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.issued_at_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.ttl_secs.to_le_bytes());
        buf.push(self.stage_ceiling.as_u8());
        buf
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let payload = self.canonical_signing_bytes();
        let sig = signing_key.sign(&payload);
        self.signer_key_id = key_id.into();
        self.signature_algorithm = AuthoritySignatureAlgorithm::Ed25519;
        self.verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
        self.ml_dsa_65_verifying_key_hex = None;
        self.ml_dsa_65_signature_hex = None;
        self.fips204_context = None;
    }

    /// Signs this [`AuthorityToken`] using pure NIST FIPS 204 ML-DSA-65 via `arkhe-pqc-core`
    /// with the non-empty domain context [`AUTHORITY_TOKEN_FIPS204_CONTEXT`].
    pub fn sign_with_ml_dsa_65(
        &mut self,
        key_id: impl Into<String>,
        ml_dsa_65_sk: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<(), AuthorityError> {
        let key_id = key_id.into();
        let payload = self.canonical_signing_bytes();
        let ml_sig = ml_dsa_65_sk
            .sign_deterministic(&payload, AUTHORITY_TOKEN_FIPS204_CONTEXT)
            .map_err(|e| AuthorityError::InvalidSignature {
                key_id: key_id.clone(),
                reason: format!("ml_dsa_65_sign_failed: {e}"),
            })?;
        self.signer_key_id = key_id;
        self.signature_algorithm = AuthoritySignatureAlgorithm::MlDsa65;
        self.verifying_key_hex.clear();
        self.signature_hex.clear();
        self.ml_dsa_65_verifying_key_hex = Some(hex::encode(ml_dsa_65_sk.public_key().to_bytes()));
        self.ml_dsa_65_signature_hex = Some(hex::encode(ml_sig));
        self.fips204_context =
            Some(String::from_utf8_lossy(AUTHORITY_TOKEN_FIPS204_CONTEXT).into_owned());
        Ok(())
    }

    /// Signs this [`AuthorityToken`] in fail-closed hybrid mode (`HYBRID_ED25519_ML_DSA_65`)
    /// combining Ed25519 + NIST FIPS 204 ML-DSA-65 via `arkhe-pqc-core`.
    pub fn sign_with_hybrid(
        &mut self,
        key_id: impl Into<String>,
        ed_sk: &SigningKey,
        ml_dsa_65_sk: &arkhe_pqc_core::MlDsa65PrivateKey,
    ) -> Result<(), AuthorityError> {
        let key_id = key_id.into();
        let payload = self.canonical_signing_bytes();
        let ed_sig = ed_sk.sign(&payload);
        let ml_sig = ml_dsa_65_sk
            .sign_deterministic(&payload, AUTHORITY_TOKEN_FIPS204_CONTEXT)
            .map_err(|e| AuthorityError::InvalidSignature {
                key_id: key_id.clone(),
                reason: format!("ml_dsa_65_sign_failed: {e}"),
            })?;
        self.signer_key_id = key_id;
        self.signature_algorithm = AuthoritySignatureAlgorithm::HybridEd25519MlDsa65;
        self.verifying_key_hex = hex::encode(ed_sk.verifying_key().as_bytes());
        self.signature_hex = hex::encode(ed_sig.to_bytes());
        self.ml_dsa_65_verifying_key_hex = Some(hex::encode(ml_dsa_65_sk.public_key().to_bytes()));
        self.ml_dsa_65_signature_hex = Some(hex::encode(ml_sig));
        self.fips204_context =
            Some(String::from_utf8_lossy(AUTHORITY_TOKEN_FIPS204_CONTEXT).into_owned());
        Ok(())
    }

    /// Verifies only the cryptographic signature of this [`AuthorityToken`] under `policy`
    /// in fail-closed mode.
    pub fn verify_signature_with_policy(
        &self,
        trusted_keys: &HashMap<String, AuthorityTrustedKey>,
        policy: AuthorityPqcPolicy,
    ) -> Result<(), AuthorityError> {
        let trusted = trusted_keys
            .get(&self.signer_key_id)
            .ok_or_else(|| AuthorityError::UnknownKey(self.signer_key_id.clone()))?;
        let payload = self.canonical_signing_bytes();

        match self.signature_algorithm {
            AuthoritySignatureAlgorithm::Ed25519 => {
                if policy == AuthorityPqcPolicy::PqcStrict {
                    return Err(AuthorityError::LegacyAlgorithmRejected {
                        algorithm: self.signature_algorithm.as_str().to_string(),
                    });
                }
                let vk = trusted.ed25519_key.as_ref().ok_or_else(|| {
                    AuthorityError::InvalidSignature {
                        key_id: self.signer_key_id.clone(),
                        reason: "missing_trusted_ed25519_key".into(),
                    }
                })?;
                verify_ed25519_with_vk(
                    vk,
                    &self.signer_key_id,
                    &self.verifying_key_hex,
                    &self.signature_hex,
                    &payload,
                )
            }
            AuthoritySignatureAlgorithm::MlDsa65 => {
                let ctx = resolve_authority_fips204_context(
                    &self.signer_key_id,
                    self.fips204_context.as_deref(),
                )?;
                let ml_pk = trusted.ml_dsa_65_public_key.as_deref().ok_or_else(|| {
                    AuthorityError::InvalidSignature {
                        key_id: self.signer_key_id.clone(),
                        reason: "missing_trusted_ml_dsa_65_key".into(),
                    }
                })?;
                verify_ml_dsa_65_with_pk(
                    ml_pk,
                    &self.signer_key_id,
                    self.ml_dsa_65_verifying_key_hex.as_deref(),
                    self.ml_dsa_65_signature_hex.as_deref(),
                    &payload,
                    ctx,
                )
            }
            AuthoritySignatureAlgorithm::HybridEd25519MlDsa65 => {
                let ctx = resolve_authority_fips204_context(
                    &self.signer_key_id,
                    self.fips204_context.as_deref(),
                )?;
                let vk = trusted.ed25519_key.as_ref().ok_or_else(|| {
                    AuthorityError::InvalidSignature {
                        key_id: self.signer_key_id.clone(),
                        reason: "missing_trusted_hybrid_ed25519_key".into(),
                    }
                })?;
                let ml_pk = trusted.ml_dsa_65_public_key.as_deref().ok_or_else(|| {
                    AuthorityError::InvalidSignature {
                        key_id: self.signer_key_id.clone(),
                        reason: "missing_trusted_hybrid_ml_dsa_65_key".into(),
                    }
                })?;
                verify_ed25519_with_vk(
                    vk,
                    &self.signer_key_id,
                    &self.verifying_key_hex,
                    &self.signature_hex,
                    &payload,
                )?;
                verify_ml_dsa_65_with_pk(
                    ml_pk,
                    &self.signer_key_id,
                    self.ml_dsa_65_verifying_key_hex.as_deref(),
                    self.ml_dsa_65_signature_hex.as_deref(),
                    &payload,
                    ctx,
                )
            }
        }
    }

    /// Full fail-closed verification of this [`AuthorityToken`] under [`AuthorityPqcPolicy`],
    /// including epoch, freshness, scope, stage ceiling, and live revocation table checks.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_at_with_policy(
        &self,
        trusted_keys: &HashMap<String, AuthorityTrustedKey>,
        policy: AuthorityPqcPolicy,
        expected_epoch_id: Option<u64>,
        required_scope: Option<&str>,
        current_stage: Option<GraduatedStage>,
        revocation_table: &LiveRevocationTable,
        revocation_trusted_keys: &HashMap<String, VerifyingKey>,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
        min_revocation_sequence: Option<u64>,
    ) -> Result<(), AuthorityError> {
        if self.token_id.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "token_id must be non-empty".into(),
            ));
        }
        if self.subject_did.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "subject_did must be non-empty".into(),
            ));
        }
        if self.capability_scope.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "capability_scope must be non-empty".into(),
            ));
        }
        if self.ttl_secs == 0 {
            return Err(AuthorityError::InvalidField(
                "ttl_secs must be greater than zero".into(),
            ));
        }

        self.verify_signature_with_policy(trusted_keys, policy)?;

        if let Some(expected_epoch) = expected_epoch_id {
            if self.epoch_id != expected_epoch {
                return Err(AuthorityError::EpochMismatch {
                    token_epoch: self.epoch_id,
                    expected_epoch,
                });
            }
        }

        if now_unix_secs.saturating_add(max_clock_skew_secs) < self.issued_at_unix_secs {
            return Err(AuthorityError::TokenFutureIssued);
        }
        let max_valid_unix = self
            .issued_at_unix_secs
            .saturating_add(self.ttl_secs)
            .saturating_add(max_clock_skew_secs);
        if now_unix_secs > max_valid_unix {
            return Err(AuthorityError::TokenExpired);
        }

        if let Some(required) = required_scope {
            if self.capability_scope != required {
                return Err(AuthorityError::ScopeMismatch {
                    token_scope: self.capability_scope.clone(),
                    required_scope: required.to_string(),
                });
            }
        }

        if let Some(stage) = current_stage {
            if stage > self.stage_ceiling {
                return Err(AuthorityError::StageCeilingExceeded {
                    current: stage,
                    ceiling: self.stage_ceiling,
                });
            }
        }

        if revocation_table.epoch_id != self.epoch_id {
            return Err(AuthorityError::EpochMismatch {
                token_epoch: self.epoch_id,
                expected_epoch: revocation_table.epoch_id,
            });
        }
        revocation_table.verify(
            revocation_trusted_keys,
            Some(self.epoch_id),
            now_unix_secs,
            max_clock_skew_secs,
            min_revocation_sequence,
        )?;
        if revocation_table.is_revoked(&self.token_id) {
            return Err(AuthorityError::TokenRevoked {
                token_id: self.token_id.clone(),
            });
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_at(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        required_scope: Option<&str>,
        current_stage: Option<GraduatedStage>,
        revocation_table: &LiveRevocationTable,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Result<(), AuthorityError> {
        self.verify_at_with_min_sequence(
            trusted_keys,
            expected_epoch_id,
            required_scope,
            current_stage,
            revocation_table,
            now_unix_secs,
            max_clock_skew_secs,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_at_with_min_sequence(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        required_scope: Option<&str>,
        current_stage: Option<GraduatedStage>,
        revocation_table: &LiveRevocationTable,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
        min_revocation_sequence: Option<u64>,
    ) -> Result<(), AuthorityError> {
        if self.token_id.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "token_id must be non-empty".into(),
            ));
        }
        if self.subject_did.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "subject_did must be non-empty".into(),
            ));
        }
        if self.capability_scope.trim().is_empty() {
            return Err(AuthorityError::InvalidField(
                "capability_scope must be non-empty".into(),
            ));
        }
        if self.ttl_secs == 0 {
            return Err(AuthorityError::InvalidField(
                "ttl_secs must be greater than zero".into(),
            ));
        }

        if self.signature_algorithm != AuthoritySignatureAlgorithm::Ed25519 {
            return Err(AuthorityError::InvalidSignature {
                key_id: self.signer_key_id.clone(),
                reason: format!(
                    "legacy Ed25519 verifier rejects algorithm {}",
                    self.signature_algorithm.as_str()
                ),
            });
        }

        verify_single_ed25519(
            trusted_keys,
            &self.signer_key_id,
            &self.verifying_key_hex,
            &self.signature_hex,
            &self.canonical_signing_bytes(),
        )?;

        if let Some(expected_epoch) = expected_epoch_id {
            if self.epoch_id != expected_epoch {
                return Err(AuthorityError::EpochMismatch {
                    token_epoch: self.epoch_id,
                    expected_epoch,
                });
            }
        }

        if now_unix_secs.saturating_add(max_clock_skew_secs) < self.issued_at_unix_secs {
            return Err(AuthorityError::TokenFutureIssued);
        }
        let max_valid_unix = self
            .issued_at_unix_secs
            .saturating_add(self.ttl_secs)
            .saturating_add(max_clock_skew_secs);
        if now_unix_secs > max_valid_unix {
            return Err(AuthorityError::TokenExpired);
        }

        if let Some(required) = required_scope {
            if self.capability_scope != required {
                return Err(AuthorityError::ScopeMismatch {
                    token_scope: self.capability_scope.clone(),
                    required_scope: required.to_string(),
                });
            }
        }

        if let Some(stage) = current_stage {
            if stage > self.stage_ceiling {
                return Err(AuthorityError::StageCeilingExceeded {
                    current: stage,
                    ceiling: self.stage_ceiling,
                });
            }
        }

        if revocation_table.epoch_id != self.epoch_id {
            return Err(AuthorityError::EpochMismatch {
                token_epoch: self.epoch_id,
                expected_epoch: revocation_table.epoch_id,
            });
        }
        revocation_table.verify(
            trusted_keys,
            Some(self.epoch_id),
            now_unix_secs,
            max_clock_skew_secs,
            min_revocation_sequence,
        )?;
        if revocation_table.is_revoked(&self.token_id) {
            return Err(AuthorityError::TokenRevoked {
                token_id: self.token_id.clone(),
            });
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_with_revocation_bus(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        required_scope: Option<&str>,
        current_stage: Option<GraduatedStage>,
        revocation_bus: &SharedMemoryRevocationBus,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Result<LiveRevocationTable, AuthorityError> {
        let table = revocation_bus.read_verified_table(
            trusted_keys,
            Some(self.epoch_id),
            now_unix_secs,
            max_clock_skew_secs,
        )?;
        let observed_sequence = table.sequence;
        self.verify_at_with_min_sequence(
            trusted_keys,
            expected_epoch_id,
            required_scope,
            current_stage,
            &table,
            now_unix_secs,
            max_clock_skew_secs,
            Some(observed_sequence),
        )?;
        Ok(table)
    }
}

/// Ed25519-signed live revocation table bound to `epoch_id` with O(1) lookup by `token_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveRevocationTable {
    pub version: u32,
    pub epoch_id: u64,
    pub sequence: u64,
    pub updated_at_unix_secs: u64,
    pub max_age_secs: u64,
    pub revoked_token_ids: HashSet<String>,
    pub signer_key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl LiveRevocationTable {
    pub fn new(epoch_id: u64, sequence: u64, updated_at_unix_secs: u64, max_age_secs: u64) -> Self {
        Self {
            version: LIVE_REVOCATION_TABLE_VERSION,
            epoch_id,
            sequence,
            updated_at_unix_secs,
            max_age_secs,
            revoked_token_ids: HashSet::new(),
            signer_key_id: String::new(),
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    pub fn revoke(&mut self, token_id: impl Into<String>) {
        self.revoked_token_ids.insert(token_id.into());
    }

    pub fn is_revoked(&self, token_id: &str) -> bool {
        self.revoked_token_ids.contains(token_id)
    }

    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut sorted: Vec<&str> = self.revoked_token_ids.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        let total_ids_bytes: usize = sorted.iter().map(|s| 4 + s.len()).sum();
        let mut buf = Vec::with_capacity(
            LIVE_REVOCATION_TABLE_DOMAIN.len() + 4 + 8 + 8 + 8 + 8 + 4 + total_ids_bytes,
        );
        buf.extend_from_slice(LIVE_REVOCATION_TABLE_DOMAIN);
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.epoch_id.to_le_bytes());
        buf.extend_from_slice(&self.sequence.to_le_bytes());
        buf.extend_from_slice(&self.updated_at_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.max_age_secs.to_le_bytes());
        buf.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
        for token_id in sorted {
            write_len_prefixed_str(&mut buf, token_id);
        }
        buf
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let payload = self.canonical_signing_bytes();
        let sig = signing_key.sign(&payload);
        self.signer_key_id = key_id.into();
        self.verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
        last_seen_sequence: Option<u64>,
    ) -> Result<(), AuthorityError> {
        if self.version != LIVE_REVOCATION_TABLE_VERSION {
            return Err(AuthorityError::UnsupportedRevocationTableVersion(
                self.version,
            ));
        }
        if self.max_age_secs == 0 {
            return Err(AuthorityError::InvalidField(
                "max_age_secs must be greater than zero".into(),
            ));
        }
        verify_single_ed25519(
            trusted_keys,
            &self.signer_key_id,
            &self.verifying_key_hex,
            &self.signature_hex,
            &self.canonical_signing_bytes(),
        )?;
        if let Some(expected_epoch) = expected_epoch_id {
            if self.epoch_id != expected_epoch {
                return Err(AuthorityError::EpochMismatch {
                    token_epoch: self.epoch_id,
                    expected_epoch,
                });
            }
        }
        if now_unix_secs.saturating_add(max_clock_skew_secs) < self.updated_at_unix_secs {
            return Err(AuthorityError::RevocationTableFutureUpdated);
        }
        let max_valid_unix = self
            .updated_at_unix_secs
            .saturating_add(self.max_age_secs)
            .saturating_add(max_clock_skew_secs);
        if now_unix_secs > max_valid_unix {
            return Err(AuthorityError::RevocationTableExpired);
        }
        if let Some(last_seen) = last_seen_sequence {
            if self.sequence < last_seen {
                return Err(AuthorityError::RevocationTableSequenceRollback {
                    epoch_id: self.epoch_id,
                    provided: self.sequence,
                    last_seen,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct RevocationHighWaterMark {
    #[serde(default)]
    max_seen_epoch: u64,
    #[serde(default)]
    last_seen_sequence_by_epoch: HashMap<u64, u64>,
}

impl RevocationHighWaterMark {
    fn merge_from(&mut self, other: &Self) {
        self.max_seen_epoch = self.max_seen_epoch.max(other.max_seen_epoch);
        for (&epoch_id, &seq) in &other.last_seen_sequence_by_epoch {
            self.last_seen_sequence_by_epoch
                .entry(epoch_id)
                .and_modify(|existing| *existing = (*existing).max(seq))
                .or_insert(seq);
        }
    }
}

fn default_hwm_state_path(table_path: &Path) -> PathBuf {
    let mut os = table_path.as_os_str().to_os_string();
    os.push(".hwm.json");
    PathBuf::from(os)
}

/// Shared-memory bus (`/dev/shm`) for atomic writes (`tmp` + `rename`) and reads of
/// [`LiveRevocationTable`], with durable atomic high-water mark persistence across restarts.
#[derive(Debug, Clone)]
pub struct SharedMemoryRevocationBus {
    path: PathBuf,
    state_path: PathBuf,
    high_water_mark: Arc<Mutex<RevocationHighWaterMark>>,
}

impl SharedMemoryRevocationBus {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let state_path = default_hwm_state_path(&path);
        Self {
            path,
            state_path,
            high_water_mark: Arc::new(Mutex::new(RevocationHighWaterMark::default())),
        }
    }

    pub fn with_state_path(mut self, state_path: impl Into<PathBuf>) -> Self {
        self.state_path = state_path.into();
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn state_path(&self) -> &Path {
        &self.state_path
    }

    fn load_hwm_from_disk(&self) -> Result<Option<RevocationHighWaterMark>, AuthorityError> {
        match std::fs::read(&self.state_path) {
            Ok(raw) => serde_json::from_slice::<RevocationHighWaterMark>(&raw)
                .map(Some)
                .map_err(|e| {
                    AuthorityError::RevocationTableCorrupted(format!(
                        "revocation high-water mark corrupted ({}): {e}",
                        self.state_path.display()
                    ))
                }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(AuthorityError::RevocationTableUnavailable(format!(
                "revocation high-water mark unreadable ({}): {e}",
                self.state_path.display()
            ))),
        }
    }

    fn persist_hwm_atomically(&self, hwm: &RevocationHighWaterMark) -> Result<(), AuthorityError> {
        if let Some(parent) = self.state_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| AuthorityError::RevocationTableUnavailable(e.to_string()))?;
            }
        }
        let encoded = serde_json::to_vec(hwm).map_err(|e| {
            AuthorityError::RevocationTableCorrupted(format!("hwm encode failed: {e}"))
        })?;
        let mut tmp_os = self.state_path.as_os_str().to_os_string();
        tmp_os.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            current_unix_nanos()
        ));
        let tmp_path = PathBuf::from(tmp_os);
        let write_result = (|| -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp_path)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(AuthorityError::RevocationTableUnavailable(e.to_string()));
        }
        std::fs::rename(&tmp_path, &self.state_path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            AuthorityError::RevocationTableUnavailable(e.to_string())
        })?;
        Ok(())
    }

    pub fn write_table(&self, table: &LiveRevocationTable) -> Result<(), AuthorityError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| AuthorityError::RevocationTableUnavailable(e.to_string()))?;
            }
        }
        let encoded = serde_json::to_vec(table)
            .map_err(|e| AuthorityError::RevocationTableCorrupted(format!("encode failed: {e}")))?;
        let tmp_path = self.path.with_extension(format!(
            "tmp.{}.{}",
            std::process::id(),
            current_unix_nanos()
        ));
        std::fs::write(&tmp_path, &encoded)
            .map_err(|e| AuthorityError::RevocationTableUnavailable(e.to_string()))?;
        std::fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            AuthorityError::RevocationTableUnavailable(e.to_string())
        })?;
        Ok(())
    }

    pub fn read_table(&self) -> Result<LiveRevocationTable, AuthorityError> {
        let raw = std::fs::read(&self.path).map_err(|e| {
            AuthorityError::RevocationTableUnavailable(format!("{}: {e}", self.path.display()))
        })?;
        serde_json::from_slice::<LiveRevocationTable>(&raw)
            .map_err(|e| AuthorityError::RevocationTableCorrupted(e.to_string()))
    }

    pub fn read_verified_table(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Result<LiveRevocationTable, AuthorityError> {
        let table = self.read_table()?;
        let mut guard = self.high_water_mark.lock().map_err(|_| {
            AuthorityError::RevocationTableCorrupted(
                "revocation table sequence lock poisoned (fail-closed)".into(),
            )
        })?;

        let disk_hwm = self.load_hwm_from_disk()?;
        let mut effective_hwm = guard.clone();
        if let Some(ref persisted) = disk_hwm {
            effective_hwm.merge_from(persisted);
        }

        if table.epoch_id < effective_hwm.max_seen_epoch {
            return Err(AuthorityError::EpochMismatch {
                token_epoch: table.epoch_id,
                expected_epoch: effective_hwm.max_seen_epoch,
            });
        }

        let last_seen = effective_hwm
            .last_seen_sequence_by_epoch
            .get(&table.epoch_id)
            .copied();
        table.verify(
            trusted_keys,
            expected_epoch_id,
            now_unix_secs,
            max_clock_skew_secs,
            last_seen,
        )?;

        let mut next_hwm = effective_hwm;
        next_hwm.max_seen_epoch = next_hwm.max_seen_epoch.max(table.epoch_id);
        next_hwm
            .last_seen_sequence_by_epoch
            .entry(table.epoch_id)
            .and_modify(|seq| *seq = (*seq).max(table.sequence))
            .or_insert(table.sequence);

        if disk_hwm.as_ref() != Some(&next_hwm) {
            self.persist_hwm_atomically(&next_hwm)?;
        }
        *guard = next_hwm;
        Ok(table)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvisionalPermissionState {
    EpistemicHold,
    Approved,
    Expired,
    Rejected,
}

/// Fail-closed provisional permission token emitted under epistemic uncertainty (`EpistemicHold`),
/// blocking final actuation until explicit DITL human approval or TTL expiration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisionalPermissionToken {
    pub token_id: String,
    pub operation_id: String,
    pub state: ProvisionalPermissionState,
    pub issued_at_unix_secs: u64,
    pub ttl_secs: u64,
    pub uncertainty_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ditl_approval_hash: Option<String>,
    pub stage: GraduatedStage,
    pub signer_key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl ProvisionalPermissionToken {
    pub fn new_epistemic_hold(
        token_id: impl Into<String>,
        operation_id: impl Into<String>,
        issued_at_unix_secs: u64,
        ttl_secs: u64,
        uncertainty_reason: impl Into<String>,
        stage: GraduatedStage,
    ) -> Self {
        Self {
            token_id: token_id.into(),
            operation_id: operation_id.into(),
            state: ProvisionalPermissionState::EpistemicHold,
            issued_at_unix_secs,
            ttl_secs,
            uncertainty_reason: uncertainty_reason.into(),
            ditl_approval_hash: None,
            stage,
            signer_key_id: String::new(),
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        if self.ttl_secs == 0 {
            return true;
        }
        now_unix_secs > self.issued_at_unix_secs.saturating_add(self.ttl_secs)
    }

    pub fn is_actuation_allowed(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        now_unix_secs: u64,
    ) -> bool {
        self.verify_actuation_permitted(trusted_keys, now_unix_secs)
            .is_ok()
    }

    pub fn verify_actuation_permitted(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        now_unix_secs: u64,
    ) -> Result<(), AuthorityError> {
        self.verify_signature(trusted_keys)?;
        if self.stage == GraduatedStage::Halt {
            return Err(AuthorityError::HaltStageBlocked);
        }
        if now_unix_secs < self.issued_at_unix_secs {
            return Err(AuthorityError::ProvisionalTokenFutureIssued);
        }
        if self.is_expired(now_unix_secs) {
            return Err(AuthorityError::ProvisionalTokenExpired);
        }
        if self.state != ProvisionalPermissionState::Approved {
            return Err(AuthorityError::EpistemicHoldActive {
                reason: self.uncertainty_reason.clone(),
            });
        }
        match self.ditl_approval_hash.as_deref() {
            Some(hash) if is_valid_hex_32(hash) => Ok(()),
            _ => Err(AuthorityError::EpistemicHoldActive {
                reason: "missing valid DITL approval hash".into(),
            }),
        }
    }

    pub fn approve_with_ditl(
        &mut self,
        ditl_approval_hash: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<(), AuthorityError> {
        if self.is_expired(now_unix_secs) {
            self.state = ProvisionalPermissionState::Expired;
            return Err(AuthorityError::ProvisionalTokenExpired);
        }
        if self.state != ProvisionalPermissionState::EpistemicHold {
            return Err(AuthorityError::EpistemicHoldActive {
                reason: format!("cannot approve token in state {:?}", self.state),
            });
        }
        let hash = ditl_approval_hash.into();
        if !is_valid_hex_32(&hash) {
            return Err(AuthorityError::InvalidDitlApproval(
                "ditl_approval_hash must be a non-zero 32-byte hex digest".into(),
            ));
        }
        self.ditl_approval_hash = Some(hash);
        self.state = ProvisionalPermissionState::Approved;
        Ok(())
    }

    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            PROVISIONAL_PERMISSION_DOMAIN.len()
                + 4 * 4
                + self.token_id.len()
                + self.operation_id.len()
                + self.uncertainty_reason.len()
                + 64
                + 18,
        );
        buf.extend_from_slice(PROVISIONAL_PERMISSION_DOMAIN);
        write_len_prefixed_str(&mut buf, &self.token_id);
        write_len_prefixed_str(&mut buf, &self.operation_id);
        buf.push(match self.state {
            ProvisionalPermissionState::EpistemicHold => 0,
            ProvisionalPermissionState::Approved => 1,
            ProvisionalPermissionState::Expired => 2,
            ProvisionalPermissionState::Rejected => 3,
        });
        buf.extend_from_slice(&self.issued_at_unix_secs.to_le_bytes());
        buf.extend_from_slice(&self.ttl_secs.to_le_bytes());
        write_len_prefixed_str(&mut buf, &self.uncertainty_reason);
        match self.ditl_approval_hash.as_deref() {
            Some(hash) => {
                buf.push(1u8);
                write_len_prefixed_str(&mut buf, hash);
            }
            None => buf.push(0u8),
        }
        buf.push(self.stage.as_u8());
        buf
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let payload = self.canonical_signing_bytes();
        let sig = signing_key.sign(&payload);
        self.signer_key_id = key_id.into();
        self.verifying_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        self.signature_hex = hex::encode(sig.to_bytes());
    }

    pub fn verify_signature(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
    ) -> Result<(), AuthorityError> {
        verify_single_ed25519(
            trusted_keys,
            &self.signer_key_id,
            &self.verifying_key_hex,
            &self.signature_hex,
            &self.canonical_signing_bytes(),
        )
    }
}

fn write_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn is_valid_hex_32(raw: &str) -> bool {
    let trimmed = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    match hex::decode(trimmed) {
        Ok(bytes) => bytes.len() == 32 && bytes.iter().any(|&b| b != 0),
        Err(_) => false,
    }
}

fn verify_ed25519_with_vk(
    trusted_vk: &VerifyingKey,
    key_id: &str,
    verifying_key_hex: &str,
    signature_hex: &str,
    payload: &[u8],
) -> Result<(), AuthorityError> {
    let expected_vk_hex = hex::encode(trusted_vk.as_bytes());
    if verifying_key_hex != expected_vk_hex {
        return Err(AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "verifying_key_mismatch".into(),
        });
    }
    let sig_bytes =
        hex::decode(signature_hex.trim()).map_err(|_| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "invalid_signature_hex".into(),
        })?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "invalid_signature_length".into(),
        })?;
    let signature = Signature::from_bytes(&sig_arr);
    trusted_vk
        .verify_strict(payload, &signature)
        .map_err(|e| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: e.to_string(),
        })
}

fn resolve_authority_fips204_context(
    key_id: &str,
    fips204_context: Option<&str>,
) -> Result<&'static [u8], AuthorityError> {
    let raw = fips204_context.ok_or_else(|| AuthorityError::InvalidSignature {
        key_id: key_id.to_string(),
        reason: "missing_fips204_context".into(),
    })?;
    if raw.trim().is_empty() {
        return Err(AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "empty_fips204_context_rejected".into(),
        });
    }
    if raw.as_bytes() != AUTHORITY_TOKEN_FIPS204_CONTEXT {
        return Err(AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: format!("unauthorized_fips204_context:{raw}"),
        });
    }
    Ok(AUTHORITY_TOKEN_FIPS204_CONTEXT)
}

fn verify_ml_dsa_65_with_pk(
    trusted_ml_pk: &[u8],
    key_id: &str,
    ml_vk_hex: Option<&str>,
    ml_sig_hex: Option<&str>,
    payload: &[u8],
    fips204_context: &[u8],
) -> Result<(), AuthorityError> {
    if trusted_ml_pk.len() != arkhe_pqc_core::ML_DSA_65_PK_LEN {
        return Err(AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "invalid_trusted_ml_dsa_65_pk_length".into(),
        });
    }
    let expected_pk_hex = hex::encode(trusted_ml_pk);
    let provided_pk_hex = ml_vk_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "missing_ml_dsa_65_verifying_key".into(),
        })?;
    if provided_pk_hex != expected_pk_hex {
        return Err(AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "ml_dsa_65_verifying_key_mismatch".into(),
        });
    }
    let sig_hex = ml_sig_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: "missing_ml_dsa_65_signature".into(),
        })?;
    let sig_bytes = hex::decode(sig_hex).map_err(|_| AuthorityError::InvalidSignature {
        key_id: key_id.to_string(),
        reason: "invalid_ml_dsa_65_signature_hex".into(),
    })?;
    arkhe_pqc_core::verify_ml_dsa_65(trusted_ml_pk, payload, &sig_bytes, fips204_context).map_err(
        |e| AuthorityError::InvalidSignature {
            key_id: key_id.to_string(),
            reason: format!("ml_dsa_65_verify_failed: {e}"),
        },
    )
}

fn verify_single_ed25519(
    trusted_keys: &HashMap<String, VerifyingKey>,
    key_id: &str,
    verifying_key_hex: &str,
    signature_hex: &str,
    payload: &[u8],
) -> Result<(), AuthorityError> {
    let trusted_vk = trusted_keys
        .get(key_id)
        .ok_or_else(|| AuthorityError::UnknownKey(key_id.to_string()))?;
    verify_ed25519_with_vk(
        trusted_vk,
        key_id,
        verifying_key_hex,
        signature_hex,
        payload,
    )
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

    fn sample_authority_token(
        token_id: &str,
        scope: &str,
        epoch_id: u64,
        issued_at: u64,
        ttl_secs: u64,
        ceiling: GraduatedStage,
        sk: &SigningKey,
    ) -> AuthorityToken {
        let mut token = AuthorityToken {
            token_id: token_id.into(),
            subject_did: "did:arkhe:agent-01".into(),
            capability_scope: scope.into(),
            epoch_id,
            issued_at_unix_secs: issued_at,
            ttl_secs,
            stage_ceiling: ceiling,
            signer_key_id: String::new(),
            signature_algorithm: AuthoritySignatureAlgorithm::Ed25519,
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
            ml_dsa_65_verifying_key_hex: None,
            ml_dsa_65_signature_hex: None,
            fips204_context: None,
        };
        token.sign_with("authority-dist-v1", sk);
        token
    }

    #[test]
    fn authority_token_ed25519_verification_and_o1_individual_revocation_on_shm() {
        let sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("authority-dist-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_100;
        let write_tok = sample_authority_token(
            "tok-repo-write-1",
            "repo_write",
            7,
            now,
            60,
            GraduatedStage::Throttled,
            &sk,
        );
        let audit_tok = sample_authority_token(
            "tok-read-audit-2",
            "read_only_audit",
            7,
            now,
            60,
            GraduatedStage::SandboxHold,
            &sk,
        );

        assert!(write_tok
            .canonical_signing_bytes()
            .starts_with(AUTHORITY_TOKEN_DOMAIN));

        // Write live revocation table atomically to /dev/shm (fallback to temp_dir if unavailable)
        let base_dir = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let table_path = base_dir.join(format!(
            "arkhe-revocation-test-{}-{}.json",
            std::process::id(),
            now
        ));
        let bus = SharedMemoryRevocationBus::new(&table_path);

        let mut table = LiveRevocationTable::new(7, 1, now, DEFAULT_REVOCATION_TABLE_MAX_AGE_SECS);
        table.revoke("tok-repo-write-1");
        table.sign_with("authority-dist-v1", &sk);
        bus.write_table(&table).expect("atomic write to shm bus");

        let loaded = bus
            .read_verified_table(&trusted, Some(7), now + 5, 5)
            .expect("verified live revocation table");
        assert!(loaded.is_revoked("tok-repo-write-1"));
        assert!(!loaded.is_revoked("tok-read-audit-2"));

        // Revoked capability is rejected in O(1)
        assert_eq!(
            write_tok.verify_at(
                &trusted,
                Some(7),
                Some("repo_write"),
                Some(GraduatedStage::Nominal),
                &loaded,
                now + 5,
                5,
            ),
            Err(AuthorityError::TokenRevoked {
                token_id: "tok-repo-write-1".into()
            })
        );

        // Sibling capability remains operational on the same host
        assert!(audit_tok
            .verify_at(
                &trusted,
                Some(7),
                Some("read_only_audit"),
                Some(GraduatedStage::Nominal),
                &loaded,
                now + 5,
                5,
            )
            .is_ok());

        // Stage ceiling exceeded fails closed
        assert!(matches!(
            audit_tok.verify_at(
                &trusted,
                Some(7),
                Some("read_only_audit"),
                Some(GraduatedStage::RollbackOnly),
                &loaded,
                now + 5,
                5,
            ),
            Err(AuthorityError::StageCeilingExceeded { .. })
        ));

        // Tampering with capability_scope invalidates Ed25519 signature
        let mut tampered = audit_tok.clone();
        tampered.capability_scope = "repo_write".into();
        assert!(matches!(
            tampered.verify_at(&trusted, Some(7), None, None, &loaded, now + 5, 5),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        let _ = std::fs::remove_file(&table_path);
        let _ = std::fs::remove_file(bus.state_path());
    }

    #[test]
    fn graduated_response_enforces_step_bound_and_records_receipts() {
        let mut machine = GraduatedResponse::new(GraduatedStage::Nominal);
        assert_eq!(machine.current_stage(), GraduatedStage::Nominal);
        assert_eq!(GraduatedStage::from_u8(4), Ok(GraduatedStage::Halt));
        assert_eq!(
            GraduatedStage::from_u8(5),
            Err(AuthorityError::InvalidStage(5))
        );

        // Direct jump 0 -> 2 MUST fail closed without mutating stage
        assert!(!machine.can_transition(GraduatedStage::SandboxHold));
        assert!(matches!(
            machine.transition(GraduatedStage::SandboxHold, "skip_attempt", 100),
            Err(AuthorityError::IllegalStageJump {
                previous: GraduatedStage::Nominal,
                attempted: GraduatedStage::SandboxHold,
                prev_u8: 0,
                next_u8: 2,
            })
        ));
        assert_eq!(machine.current_stage(), GraduatedStage::Nominal);
        assert!(machine.history().is_empty());

        // Valid step-by-step escalation 0 -> 1 -> 2 -> 3 -> 4
        let r1 = machine
            .transition(GraduatedStage::Throttled, "metacognitive_drift", 101)
            .expect("0 -> 1 allowed");
        assert_eq!(r1.previous_stage, GraduatedStage::Nominal);
        assert_eq!(r1.next_stage, GraduatedStage::Throttled);

        machine
            .transition(GraduatedStage::SandboxHold, "epistemic_uncertainty", 102)
            .expect("1 -> 2 allowed");
        machine
            .transition(GraduatedStage::RollbackOnly, "recovery_failure", 103)
            .expect("2 -> 3 allowed");

        // Illegal de-escalation jump 3 -> 1 MUST fail closed
        assert!(matches!(
            machine.transition(GraduatedStage::Throttled, "premature_reset", 104),
            Err(AuthorityError::IllegalStageJump { .. })
        ));
        assert_eq!(machine.current_stage(), GraduatedStage::RollbackOnly);

        machine
            .transition(GraduatedStage::Halt, "sustained_violation", 105)
            .expect("3 -> 4 allowed");
        assert_eq!(machine.current_stage(), GraduatedStage::Halt);
        assert_eq!(machine.history().len(), 4);
    }

    #[test]
    fn provisional_permission_token_epistemic_hold_is_fail_closed_until_ditl_or_expiry() {
        let sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("sidecar-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_200;
        let mut token = ProvisionalPermissionToken::new_epistemic_hold(
            "prov-tok-1",
            "op-abc-123",
            now,
            30,
            "verification_outcome_inconclusive",
            GraduatedStage::SandboxHold,
        );
        token.sign_with("sidecar-v1", &sk);
        assert!(token.verify_signature(&trusted).is_ok());

        // EpistemicHold MUST block actuation fail-closed
        assert_eq!(token.state, ProvisionalPermissionState::EpistemicHold);
        assert!(!token.is_actuation_allowed(&trusted, now + 5));
        assert!(matches!(
            token.verify_actuation_permitted(&trusted, now + 5),
            Err(AuthorityError::EpistemicHoldActive { .. })
        ));

        // Expired token MUST fail closed even if DITL approval arrives late
        let mut expired_token = token.clone();
        assert!(expired_token.is_expired(now + 31));
        assert_eq!(
            expired_token.approve_with_ditl("ab".repeat(32), now + 31),
            Err(AuthorityError::ProvisionalTokenExpired)
        );
        assert_eq!(expired_token.state, ProvisionalPermissionState::Expired);
        assert!(!expired_token.is_actuation_allowed(&trusted, now + 31));

        // Valid DITL approval before TTL permits actuation only after trusted re-signing
        let approval_hash = "cd".repeat(32);
        token
            .approve_with_ditl(approval_hash.clone(), now + 10)
            .expect("DITL approval within TTL succeeds");
        token.sign_with("sidecar-v1", &sk);
        assert_eq!(token.state, ProvisionalPermissionState::Approved);
        assert_eq!(
            token.ditl_approval_hash.as_deref(),
            Some(approval_hash.as_str())
        );
        assert!(token.is_actuation_allowed(&trusted, now + 15));
        assert!(token.verify_actuation_permitted(&trusted, now + 15).is_ok());

        // After TTL expires, even an approved provisional token fails closed
        assert!(!token.is_actuation_allowed(&trusted, now + 31));
        assert_eq!(
            token.verify_actuation_permitted(&trusted, now + 31),
            Err(AuthorityError::ProvisionalTokenExpired)
        );
    }

    #[test]
    fn revocation_table_rejects_intra_epoch_sequence_rollback() {
        let sk = SigningKey::from_bytes(&[0x71u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("authority-dist-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_300;
        let table_path = std::env::temp_dir().join(format!(
            "arkhe-revocation-rollback-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));
        let bus = SharedMemoryRevocationBus::new(&table_path);

        // Snapshot 1 (seq=1): token not yet revoked
        let mut seq1 = LiveRevocationTable::new(9, 1, now, 60);
        seq1.sign_with("authority-dist-v1", &sk);
        bus.write_table(&seq1).expect("write seq1");
        let loaded1 = bus
            .read_verified_table(&trusted, Some(9), now + 1, 5)
            .expect("seq1 accepted");
        assert_eq!(loaded1.sequence, 1);

        // Snapshot 2 (seq=2): revokes token within the same epoch
        let mut seq2 = LiveRevocationTable::new(9, 2, now + 2, 60);
        seq2.revoke("tok-compromised");
        seq2.sign_with("authority-dist-v1", &sk);
        bus.write_table(&seq2).expect("write seq2");
        let loaded2 = bus
            .read_verified_table(&trusted, Some(9), now + 3, 5)
            .expect("seq2 accepted");
        assert_eq!(loaded2.sequence, 2);

        // Re-reading the current sequence (seq=2) remains valid
        assert!(bus
            .read_verified_table(&trusted, Some(9), now + 4, 5)
            .is_ok());

        // Intra-epoch rollback replay of seq=1 MUST fail closed
        bus.write_table(&seq1).expect("replay old seq1");
        assert_eq!(
            bus.read_verified_table(&trusted, Some(9), now + 5, 5),
            Err(AuthorityError::RevocationTableSequenceRollback {
                epoch_id: 9,
                provided: 1,
                last_seen: 2,
            })
        );

        // Expired revocation table MUST fail closed
        bus.write_table(&seq2).expect("restore seq2");
        assert_eq!(
            bus.read_verified_table(&trusted, Some(9), now + 2 + 60 + 6, 5),
            Err(AuthorityError::RevocationTableExpired)
        );

        // AuthorityToken::verify_at MUST reject epoch mismatch between token and revocation table
        let tok_other_epoch = sample_authority_token(
            "tok-other",
            "repo_write",
            10,
            now,
            120,
            GraduatedStage::Nominal,
            &sk,
        );
        assert_eq!(
            tok_other_epoch.verify_at(&trusted, None, None, None, &loaded2, now + 3, 5),
            Err(AuthorityError::EpochMismatch {
                token_epoch: 10,
                expected_epoch: 9,
            })
        );

        let _ = std::fs::remove_file(&table_path);
        let _ = std::fs::remove_file(bus.state_path());
    }

    #[test]
    fn provisional_token_rejects_unsigned_ditl_approval() {
        let sk = SigningKey::from_bytes(&[0x72u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("sidecar-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_400;
        let mut token = ProvisionalPermissionToken::new_epistemic_hold(
            "prov-unsigned-1",
            "op-unsigned-ditl",
            now,
            60,
            "uncertain_intent",
            GraduatedStage::SandboxHold,
        );
        token.sign_with("sidecar-v1", &sk);

        // Approving DITL without re-signing invalidates the Ed25519 signature
        token
            .approve_with_ditl("ef".repeat(32), now + 5)
            .expect("local DITL state mutation");
        assert!(matches!(
            token.verify_actuation_permitted(&trusted, now + 10),
            Err(AuthorityError::InvalidSignature { .. })
        ));
        assert!(!token.is_actuation_allowed(&trusted, now + 10));

        // Even when re-signed, now < issued_at MUST fail closed
        token.sign_with("sidecar-v1", &sk);
        assert_eq!(
            token.verify_actuation_permitted(&trusted, now - 1),
            Err(AuthorityError::ProvisionalTokenFutureIssued)
        );

        // Even when approved and validly signed, stage == Halt MUST fail closed
        let mut halt_token = ProvisionalPermissionToken::new_epistemic_hold(
            "prov-halt-1",
            "op-halt-blocked",
            now,
            60,
            "halt_active",
            GraduatedStage::Halt,
        );
        halt_token
            .approve_with_ditl("ef".repeat(32), now + 5)
            .expect("DITL approval");
        halt_token.sign_with("sidecar-v1", &sk);
        assert_eq!(
            halt_token.verify_actuation_permitted(&trusted, now + 10),
            Err(AuthorityError::HaltStageBlocked)
        );
        assert!(!halt_token.is_actuation_allowed(&trusted, now + 10));
    }

    #[test]
    fn revocation_bus_persists_last_seen_sequence_across_restart() {
        let sk = SigningKey::from_bytes(&[0x73u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("authority-dist-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_500;
        let table_path = std::env::temp_dir().join(format!(
            "arkhe-revocation-restart-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));
        let mut hwm_os = table_path.as_os_str().to_os_string();
        hwm_os.push(".hwm.json");
        let hwm_path = PathBuf::from(hwm_os);

        // Process 1 observes seq = 11 with tok-revoked revoked
        let bus_before_restart = SharedMemoryRevocationBus::new(&table_path);
        let mut seq11 = LiveRevocationTable::new(12, 11, now, 120);
        seq11.revoke("tok-revoked");
        seq11.sign_with("authority-dist-v1", &sk);
        bus_before_restart.write_table(&seq11).expect("write seq11");
        let loaded11 = bus_before_restart
            .read_verified_table(&trusted, Some(12), now + 1, 5)
            .expect("seq11 accepted before restart");
        assert_eq!(loaded11.sequence, 11);
        drop(bus_before_restart);

        // Process 2 starts fresh after restart; replaying older seq = 10 MUST fail closed
        let bus_after_restart = SharedMemoryRevocationBus::new(&table_path);
        let mut seq10 = LiveRevocationTable::new(12, 10, now + 2, 120);
        seq10.sign_with("authority-dist-v1", &sk);
        bus_after_restart.write_table(&seq10).expect("write seq10");

        assert_eq!(
            bus_after_restart.read_verified_table(&trusted, Some(12), now + 3, 5),
            Err(AuthorityError::RevocationTableSequenceRollback {
                epoch_id: 12,
                provided: 10,
                last_seen: 11,
            })
        );

        let _ = std::fs::remove_file(&table_path);
        let _ = std::fs::remove_file(&hwm_path);
    }

    #[test]
    fn revocation_bus_rejects_epoch_regression_and_corrupted_hwm_across_restart() {
        let sk = SigningKey::from_bytes(&[0x74u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("authority-dist-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_600;
        let table_path = std::env::temp_dir().join(format!(
            "arkhe-revocation-epoch-hwm-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));
        let state_path = std::env::temp_dir().join(format!(
            "arkhe-revocation-epoch-hwm-state-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));

        let bus1 = SharedMemoryRevocationBus::new(&table_path).with_state_path(&state_path);
        let mut epoch15 = LiveRevocationTable::new(15, 3, now, 120);
        epoch15.sign_with("authority-dist-v1", &sk);
        bus1.write_table(&epoch15).expect("write epoch 15");
        bus1.read_verified_table(&trusted, Some(15), now + 1, 5)
            .expect("epoch 15 accepted");
        drop(bus1);

        // After restart, regressing to epoch 14 MUST fail closed even with a higher sequence
        let bus2 = SharedMemoryRevocationBus::new(&table_path).with_state_path(&state_path);
        let mut epoch14 = LiveRevocationTable::new(14, 99, now + 2, 120);
        epoch14.sign_with("authority-dist-v1", &sk);
        bus2.write_table(&epoch14).expect("write epoch 14");
        assert_eq!(
            bus2.read_verified_table(&trusted, None, now + 3, 5),
            Err(AuthorityError::EpochMismatch {
                token_epoch: 14,
                expected_epoch: 15,
            })
        );

        // Corrupted HWM state file MUST fail closed instead of resetting to empty
        std::fs::write(&state_path, b"{not valid json").expect("corrupt hwm file");
        assert!(matches!(
            bus2.read_verified_table(&trusted, None, now + 4, 5),
            Err(AuthorityError::RevocationTableCorrupted(_))
        ));

        let _ = std::fs::remove_file(&table_path);
        let _ = std::fs::remove_file(&state_path);
    }

    #[test]
    fn authority_token_verify_at_with_min_sequence_and_bus_enforces_hwm() {
        let sk = SigningKey::from_bytes(&[0x75u8; 32]);
        let mut trusted = HashMap::new();
        trusted.insert("authority-dist-v1".to_string(), sk.verifying_key());

        let now = 1_700_000_700;
        let tok = sample_authority_token(
            "tok-hwm-check",
            "repo_write",
            20,
            now,
            120,
            GraduatedStage::Throttled,
            &sk,
        );

        let mut seq5 = LiveRevocationTable::new(20, 5, now, 120);
        seq5.sign_with("authority-dist-v1", &sk);

        assert_eq!(
            tok.verify_at_with_min_sequence(
                &trusted,
                Some(20),
                Some("repo_write"),
                Some(GraduatedStage::Nominal),
                &seq5,
                now + 1,
                5,
                Some(6),
            ),
            Err(AuthorityError::RevocationTableSequenceRollback {
                epoch_id: 20,
                provided: 5,
                last_seen: 6,
            })
        );

        let table_path = std::env::temp_dir().join(format!(
            "arkhe-revocation-tok-bus-{}-{}.json",
            std::process::id(),
            current_unix_nanos()
        ));
        let bus = SharedMemoryRevocationBus::new(&table_path);
        let mut seq6 = LiveRevocationTable::new(20, 6, now + 1, 120);
        seq6.sign_with("authority-dist-v1", &sk);
        bus.write_table(&seq6).expect("write seq6");
        tok.verify_with_revocation_bus(
            &trusted,
            Some(20),
            Some("repo_write"),
            Some(GraduatedStage::Nominal),
            &bus,
            now + 2,
            5,
        )
        .expect("token verifies against seq6 on bus");

        // Replaying seq5 on the bus MUST fail token verification via persisted HWM
        let bus_restarted = SharedMemoryRevocationBus::new(&table_path);
        bus_restarted.write_table(&seq5).expect("replay seq5");
        assert_eq!(
            tok.verify_with_revocation_bus(
                &trusted,
                Some(20),
                Some("repo_write"),
                Some(GraduatedStage::Nominal),
                &bus_restarted,
                now + 3,
                5,
            ),
            Err(AuthorityError::RevocationTableSequenceRollback {
                epoch_id: 20,
                provided: 5,
                last_seen: 6,
            })
        );

        let _ = std::fs::remove_file(&table_path);
        let _ = std::fs::remove_file(bus.state_path());
    }

    #[test]
    fn authority_token_pqc_strict_accepts_hybrid_and_ml_dsa_65_and_rejects_downgrade_and_partial() {
        let ed_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let (ml_pk, ml_sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x62u8; 32]);

        let mut pqc_trusted = HashMap::new();
        pqc_trusted.insert(
            "authority-pqc-v1".to_string(),
            AuthorityTrustedKey::hybrid(ed_sk.verifying_key(), ml_pk.to_bytes().to_vec()),
        );
        let mut rev_trusted = HashMap::new();
        rev_trusted.insert("authority-pqc-v1".to_string(), ed_sk.verifying_key());

        let now = 1_700_000_200;
        let mut rev_table = LiveRevocationTable::new(9, 1, now, 120);
        rev_table.sign_with("authority-pqc-v1", &ed_sk);

        let base_token = || AuthorityToken {
            token_id: "tok-pqc-1".into(),
            subject_did: "did:arkhe:agent-pqc".into(),
            capability_scope: "containment_reset".into(),
            epoch_id: 9,
            issued_at_unix_secs: now,
            ttl_secs: 60,
            stage_ceiling: GraduatedStage::Throttled,
            signer_key_id: String::new(),
            signature_algorithm: AuthoritySignatureAlgorithm::Ed25519,
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
            ml_dsa_65_verifying_key_hex: None,
            ml_dsa_65_signature_hex: None,
            fips204_context: None,
        };

        // 1. Classical Ed25519 downgrade MUST fail closed under PqcStrict.
        let mut legacy_tok = base_token();
        legacy_tok.sign_with("authority-pqc-v1", &ed_sk);
        assert_eq!(
            legacy_tok.verify_at_with_policy(
                &pqc_trusted,
                AuthorityPqcPolicy::PqcStrict,
                Some(9),
                Some("containment_reset"),
                Some(GraduatedStage::Nominal),
                &rev_table,
                &rev_trusted,
                now + 5,
                5,
                None,
            ),
            Err(AuthorityError::LegacyAlgorithmRejected {
                algorithm: "ED25519".into(),
            })
        );

        // 2. Hybrid token with missing ML-DSA-65 component MUST fail closed.
        let mut hybrid_tok = base_token();
        hybrid_tok
            .sign_with_hybrid("authority-pqc-v1", &ed_sk, &ml_sk)
            .expect("sign hybrid");
        let mut partial_missing_ml = hybrid_tok.clone();
        partial_missing_ml.ml_dsa_65_signature_hex = None;
        assert!(matches!(
            partial_missing_ml
                .verify_signature_with_policy(&pqc_trusted, AuthorityPqcPolicy::PqcStrict),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        // 3. Hybrid token with corrupted ML-DSA-65 signature MUST fail closed.
        let mut corrupted_ml = hybrid_tok.clone();
        let mut ml_bytes = hex::decode(corrupted_ml.ml_dsa_65_signature_hex.as_ref().unwrap())
            .expect("decode ml sig");
        ml_bytes[0] ^= 0xff;
        corrupted_ml.ml_dsa_65_signature_hex = Some(hex::encode(ml_bytes));
        assert!(matches!(
            corrupted_ml.verify_signature_with_policy(&pqc_trusted, AuthorityPqcPolicy::PqcStrict),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        // 4. Hybrid token with corrupted Ed25519 signature MUST fail closed.
        let mut corrupted_ed = hybrid_tok.clone();
        let mut ed_bytes = hex::decode(&corrupted_ed.signature_hex).expect("decode ed sig");
        ed_bytes[0] ^= 0xff;
        corrupted_ed.signature_hex = hex::encode(ed_bytes);
        assert!(matches!(
            corrupted_ed.verify_signature_with_policy(&pqc_trusted, AuthorityPqcPolicy::PqcStrict),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        // 5. Empty FIPS 204 context MUST fail closed.
        let mut empty_ctx = hybrid_tok.clone();
        empty_ctx.fips204_context = Some(String::new());
        assert!(matches!(
            empty_ctx.verify_signature_with_policy(&pqc_trusted, AuthorityPqcPolicy::PqcStrict),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        // 6. Valid HYBRID_ED25519_ML_DSA_65 token MUST succeed under PqcStrict.
        hybrid_tok
            .verify_at_with_policy(
                &pqc_trusted,
                AuthorityPqcPolicy::PqcStrict,
                Some(9),
                Some("containment_reset"),
                Some(GraduatedStage::Nominal),
                &rev_table,
                &rev_trusted,
                now + 5,
                5,
                None,
            )
            .expect("valid hybrid token must verify");

        // 7. Valid pure ML_DSA_65 token MUST succeed under PqcStrict.
        let mut ml_tok = base_token();
        ml_tok
            .sign_with_ml_dsa_65("authority-pqc-v1", &ml_sk)
            .expect("sign ml-dsa-65");
        ml_tok
            .verify_at_with_policy(
                &pqc_trusted,
                AuthorityPqcPolicy::PqcStrict,
                Some(9),
                Some("containment_reset"),
                Some(GraduatedStage::Nominal),
                &rev_table,
                &rev_trusted,
                now + 5,
                5,
                None,
            )
            .expect("valid ML-DSA-65 token must verify");

        // 8. Legacy Ed25519 token is accepted ONLY when LegacyAllowEd25519 is explicitly enabled.
        legacy_tok
            .verify_at_with_policy(
                &pqc_trusted,
                AuthorityPqcPolicy::LegacyAllowEd25519,
                Some(9),
                Some("containment_reset"),
                Some(GraduatedStage::Nominal),
                &rev_table,
                &rev_trusted,
                now + 5,
                5,
                None,
            )
            .expect("legacy token allowed under explicit pre-2028 policy");
    }
}
