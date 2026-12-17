//! L8 granular authority primitives:
//! - [`AuthorityToken`]: per-capability Ed25519-signed token with separate domain.
//! - [`LiveRevocationTable`] & [`SharedMemoryRevocationBus`]: O(1) live revocation over `/dev/shm`
//!   with atomic write (`tmp` + `rename`) and Ed25519 signature bound to `epoch_id`.
//! - [`GraduatedStage`] & [`GraduatedResponse`]: 5-stage containment state machine (0..4)
//!   enforcing `|next - prev| <= 1` fail-closed without abrupt stage skips.
//! - [`ProvisionalPermissionToken`] & [`ProvisionalPermissionState`]: fail-closed `EpistemicHold`
//!   token requiring explicit human DITL approval before actuation is permitted.

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
};
use thiserror::Error;

pub const AUTHORITY_TOKEN_DOMAIN: &[u8] = b"ARKHE:SAFETY:AUTHORITY_TOKEN:v1\0";
pub const LIVE_REVOCATION_TABLE_DOMAIN: &[u8] = b"ARKHE:SAFETY:LIVE_REVOCATION_TABLE:v1\0";
pub const PROVISIONAL_PERMISSION_DOMAIN: &[u8] = b"ARKHE:SAFETY:PROVISIONAL_PERMISSION:v1\0";

pub const LIVE_REVOCATION_TABLE_VERSION: u32 = 1;
pub const DEFAULT_REVOCATION_TABLE_PATH: &str = "/dev/shm/arkhe-live-revocation-table.json";
pub const REVOCATION_TABLE_PATH_ENV: &str = "ARKHE_REVOCATION_TABLE_PATH";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthorityError {
    #[error("authority field invalid: {0}")]
    InvalidField(String),
    #[error("unknown authority signer key_id: {0}")]
    UnknownKey(String),
    #[error("invalid Ed25519 signature for key_id={key_id}: {reason}")]
    InvalidSignature { key_id: String, reason: String },
    #[error("authority token expired (wall clock)")]
    TokenExpired,
    #[error("authority token issued too far in the future beyond clock skew tolerance")]
    TokenFutureIssued,
    #[error("authority token epoch mismatch: token={token_epoch}, expected={expected_epoch}")]
    EpochMismatch {
        token_epoch: u64,
        expected_epoch: u64,
    },
    #[error("authority token capability scope mismatch: token={token_scope}, required={required_scope}")]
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
        let _ = value;
        unimplemented!("GraduatedStage::from_u8")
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
        let _ = next;
        unimplemented!("GraduatedResponse::can_transition")
    }

    pub fn transition(
        &mut self,
        next: GraduatedStage,
        reason: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<StageTransitionReceipt, AuthorityError> {
        let _ = (next, reason, now_unix_secs);
        unimplemented!("GraduatedResponse::transition")
    }
}

/// Per-capability Ed25519-signed authority token revocable individually in O(1).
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
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl AuthorityToken {
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        unimplemented!("AuthorityToken::canonical_signing_bytes")
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let _ = (key_id, signing_key);
        unimplemented!("AuthorityToken::sign_with")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_at(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
        required_scope: Option<&str>,
        current_stage: Option<GraduatedStage>,
        revocation_table: Option<&LiveRevocationTable>,
        now_unix_secs: u64,
        max_clock_skew_secs: u64,
    ) -> Result<(), AuthorityError> {
        let _ = (
            trusted_keys,
            expected_epoch_id,
            required_scope,
            current_stage,
            revocation_table,
            now_unix_secs,
            max_clock_skew_secs,
        );
        unimplemented!("AuthorityToken::verify_at")
    }
}

/// Ed25519-signed live revocation table bound to `epoch_id` with O(1) lookup by `token_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveRevocationTable {
    pub version: u32,
    pub epoch_id: u64,
    pub updated_at_unix_secs: u64,
    pub revoked_token_ids: HashSet<String>,
    pub signer_key_id: String,
    pub verifying_key_hex: String,
    pub signature_hex: String,
}

impl LiveRevocationTable {
    pub fn new(epoch_id: u64, updated_at_unix_secs: u64) -> Self {
        Self {
            version: LIVE_REVOCATION_TABLE_VERSION,
            epoch_id,
            updated_at_unix_secs,
            revoked_token_ids: HashSet::new(),
            signer_key_id: String::new(),
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
        }
    }

    pub fn revoke(&mut self, token_id: impl Into<String>) {
        let _ = token_id;
        unimplemented!("LiveRevocationTable::revoke")
    }

    pub fn is_revoked(&self, token_id: &str) -> bool {
        let _ = token_id;
        unimplemented!("LiveRevocationTable::is_revoked")
    }

    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        unimplemented!("LiveRevocationTable::canonical_signing_bytes")
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let _ = (key_id, signing_key);
        unimplemented!("LiveRevocationTable::sign_with")
    }

    pub fn verify(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
    ) -> Result<(), AuthorityError> {
        let _ = (trusted_keys, expected_epoch_id);
        unimplemented!("LiveRevocationTable::verify")
    }
}

/// Shared-memory bus (`/dev/shm`) for atomic writes (`tmp` + `rename`) and reads of
/// [`LiveRevocationTable`].
#[derive(Debug, Clone)]
pub struct SharedMemoryRevocationBus {
    path: PathBuf,
}

impl SharedMemoryRevocationBus {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_table(&self, table: &LiveRevocationTable) -> Result<(), AuthorityError> {
        let _ = table;
        unimplemented!("SharedMemoryRevocationBus::write_table")
    }

    pub fn read_table(&self) -> Result<LiveRevocationTable, AuthorityError> {
        unimplemented!("SharedMemoryRevocationBus::read_table")
    }

    pub fn read_verified_table(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
        expected_epoch_id: Option<u64>,
    ) -> Result<LiveRevocationTable, AuthorityError> {
        let _ = (trusted_keys, expected_epoch_id);
        unimplemented!("SharedMemoryRevocationBus::read_verified_table")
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
        let _ = now_unix_secs;
        unimplemented!("ProvisionalPermissionToken::is_expired")
    }

    pub fn is_actuation_allowed(&self, now_unix_secs: u64) -> bool {
        let _ = now_unix_secs;
        unimplemented!("ProvisionalPermissionToken::is_actuation_allowed")
    }

    pub fn verify_actuation_permitted(&self, now_unix_secs: u64) -> Result<(), AuthorityError> {
        let _ = now_unix_secs;
        unimplemented!("ProvisionalPermissionToken::verify_actuation_permitted")
    }

    pub fn approve_with_ditl(
        &mut self,
        ditl_approval_hash: impl Into<String>,
        now_unix_secs: u64,
    ) -> Result<(), AuthorityError> {
        let _ = (ditl_approval_hash, now_unix_secs);
        unimplemented!("ProvisionalPermissionToken::approve_with_ditl")
    }

    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        unimplemented!("ProvisionalPermissionToken::canonical_signing_bytes")
    }

    pub fn sign_with(&mut self, key_id: impl Into<String>, signing_key: &SigningKey) {
        let _ = (key_id, signing_key);
        unimplemented!("ProvisionalPermissionToken::sign_with")
    }

    pub fn verify_signature(
        &self,
        trusted_keys: &HashMap<String, VerifyingKey>,
    ) -> Result<(), AuthorityError> {
        let _ = trusted_keys;
        unimplemented!("ProvisionalPermissionToken::verify_signature")
    }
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
            verifying_key_hex: String::new(),
            signature_hex: String::new(),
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

        let mut table = LiveRevocationTable::new(7, now);
        table.revoke("tok-repo-write-1");
        table.sign_with("authority-dist-v1", &sk);
        bus.write_table(&table).expect("atomic write to shm bus");

        let loaded = bus
            .read_verified_table(&trusted, Some(7))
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
                Some(&loaded),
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
                Some(&loaded),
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
                Some(&loaded),
                now + 5,
                5,
            ),
            Err(AuthorityError::StageCeilingExceeded { .. })
        ));

        // Tampering with capability_scope invalidates Ed25519 signature
        let mut tampered = audit_tok.clone();
        tampered.capability_scope = "repo_write".into();
        assert!(matches!(
            tampered.verify_at(&trusted, Some(7), None, None, None, now + 5, 5),
            Err(AuthorityError::InvalidSignature { .. })
        ));

        let _ = std::fs::remove_file(&table_path);
    }

    #[test]
    fn graduated_response_enforces_step_bound_and_records_receipts() {
        let mut machine = GraduatedResponse::new(GraduatedStage::Nominal);
        assert_eq!(machine.current_stage(), GraduatedStage::Nominal);
        assert_eq!(GraduatedStage::from_u8(4), Ok(GraduatedStage::Halt));
        assert_eq!(GraduatedStage::from_u8(5), Err(AuthorityError::InvalidStage(5)));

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
        assert!(!token.is_actuation_allowed(now + 5));
        assert!(matches!(
            token.verify_actuation_permitted(now + 5),
            Err(AuthorityError::EpistemicHoldActive { .. })
        ));

        // Expired token MUST fail closed even if DITL approval arrives late
        assert!(token.is_expired(now + 31));
        assert_eq!(
            token.approve_with_ditl("ab".repeat(32), now + 31),
            Err(AuthorityError::ProvisionalTokenExpired)
        );
        assert!(!token.is_actuation_allowed(now + 31));

        // Valid DITL approval before TTL permits actuation
        let approval_hash = "cd".repeat(32);
        token
            .approve_with_ditl(approval_hash.clone(), now + 10)
            .expect("DITL approval within TTL succeeds");
        assert_eq!(token.state, ProvisionalPermissionState::Approved);
        assert_eq!(token.ditl_approval_hash.as_deref(), Some(approval_hash.as_str()));
        assert!(token.is_actuation_allowed(now + 15));
        assert!(token.verify_actuation_permitted(now + 15).is_ok());

        // After TTL expires, even an approved provisional token fails closed
        assert!(!token.is_actuation_allowed(now + 31));
        assert_eq!(
            token.verify_actuation_permitted(now + 31),
            Err(AuthorityError::ProvisionalTokenExpired)
        );
    }
}
