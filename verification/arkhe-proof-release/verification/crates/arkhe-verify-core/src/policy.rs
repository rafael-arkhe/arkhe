//! Authenticated policy profile, shared by native tests and the production WASM.
//! Host-owned trust/context is mandatory. Pure admission does not consume a nonce;
//! replay/dispatch atomicity remains the responsibility of the operation journal.
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Hash = [u8; 32];

const LEGACY_PARAMETERS_DOMAIN: &[u8] = b"AKG:LEGACY:POLICY:PARAMETERS:v1\0";
const ACTION_DOMAIN: &[u8] = b"AKG:POLICY:ACTION:v1\0";
const POLICY_DOMAIN: &[u8] = b"AKG:POLICY:RULES:v1\0";
const INTENT_DOMAIN: &[u8] = b"AKG:POLICY:INTENT:v1\0";
const WORKER_DOMAIN: &[u8] = b"AKG:POLICY:WORKER:v1\0";

trait ByteSink {
    fn write(&mut self, bytes: &[u8]);
}
impl ByteSink for Vec<u8> {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}
impl ByteSink for Sha256 {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}
impl ByteSink for blake3::Hasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.update(bytes);
    }
}

/// Migrated executors receive this exact typed action, not independent parameters.
pub fn legacy_parameters_digest(action: &Action) -> arkhe_core::Digest32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LEGACY_PARAMETERS_DOMAIN);
    action.write_canonical(&mut hasher);
    arkhe_core::Digest32(*hasher.finalize().as_bytes())
}
pub fn verify_legacy(
    request: &Request,
    ctx: &Context,
    intent: &arkhe_core::work::WorkIntent,
    worker: &arkhe_core::worker::WorkerExecutionRecord,
    binding: arkhe_core::Digest32,
) -> Result<(), String> {
    let policy_digest = evaluate_with_policy_digest(request, ctx).map_err(|e| e.to_string())?;
    if request.signed_intent.intent.principal_id != intent.requested_by
        || request.action.operation_id != intent.operation_id().to_hex()
        || request.action.module_id != worker.module_id
        || request.action.module_version != worker.module_version
        || binding.0 != policy_digest
        || legacy_parameters_digest(&request.action) != intent.parameters_digest
    {
        return Err("authenticated action does not bind legacy intent/worker/policy".into());
    }
    Ok(())
}
fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}
fn write_field(sink: &mut impl ByteSink, bytes: &[u8]) {
    sink.write(&(bytes.len() as u64).to_be_bytes());
    sink.write(bytes);
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub operation_id: String,
    pub amount_cents: u64,
    pub module_id: String,
    pub module_version: String,
    pub payload: Vec<u8>,
}
impl Action {
    fn canonical_len(&self) -> usize {
        ACTION_DOMAIN.len()
            + 8
            + self.operation_id.len()
            + 8
            + 8
            + self.module_id.len()
            + 8
            + self.module_version.len()
            + 8
            + self.payload.len()
    }
    fn write_canonical(&self, sink: &mut impl ByteSink) {
        sink.write(ACTION_DOMAIN);
        write_field(sink, self.operation_id.as_bytes());
        sink.write(&self.amount_cents.to_be_bytes());
        write_field(sink, self.module_id.as_bytes());
        write_field(sink, self.module_version.as_bytes());
        write_field(sink, &self.payload);
    }
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.canonical_len());
        self.write_canonical(&mut out);
        out
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub policy_id: String,
    pub max_amount_cents: u64,
    /// Module/version pairs, not independent lists allowing a cross product.
    pub allowed: BTreeSet<(String, String)>,
}
impl Policy {
    pub fn digest(&self) -> Hash {
        let mut hasher = Sha256::new();
        hasher.write(POLICY_DOMAIN);
        write_field(&mut hasher, self.policy_id.as_bytes());
        hasher.write(&self.max_amount_cents.to_be_bytes());
        hasher.write(&(self.allowed.len() as u64).to_be_bytes());
        for (module, version) in &self.allowed {
            write_field(&mut hasher, module.as_bytes());
            write_field(&mut hasher, version.as_bytes());
        }
        hasher.finalize().into()
    }
    pub fn permits_action(&self, action: &Action) -> bool {
        action.amount_cents <= self.max_amount_cents
            && self
                .allowed
                .iter()
                .any(|(m, v)| m == &action.module_id && v == &action.module_version)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub principal_id: String,
    pub audience: String,
    pub policy_digest: Hash,
    pub not_before: i64,
    pub expires_at: i64,
    pub action: Action,
}
impl Intent {
    fn signed_message_len(&self) -> usize {
        INTENT_DOMAIN.len()
            + 8
            + self.principal_id.len()
            + 8
            + self.audience.len()
            + 32
            + 8
            + 8
            + 8
            + self.action.canonical_len()
    }
    fn write_signed_message(&self, sink: &mut impl ByteSink) {
        sink.write(INTENT_DOMAIN);
        write_field(sink, self.principal_id.as_bytes());
        write_field(sink, self.audience.as_bytes());
        sink.write(&self.policy_digest);
        sink.write(&self.not_before.to_be_bytes());
        sink.write(&self.expires_at.to_be_bytes());
        sink.write(&(self.action.canonical_len() as u64).to_be_bytes());
        self.action.write_canonical(sink);
    }
    pub fn signed_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.signed_message_len());
        self.write_signed_message(&mut out);
        out
    }
    pub fn digest(&self) -> Hash {
        let mut hasher = Sha256::new();
        self.write_signed_message(&mut hasher);
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedIntent {
    pub intent: Intent,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRecord {
    pub worker_id: String,
    pub action: Action,
    pub intent_digest: Hash,
    pub signature: Vec<u8>,
}
impl WorkerRecord {
    fn signed_message_len(&self) -> usize {
        WORKER_DOMAIN.len() + 8 + self.worker_id.len() + 8 + self.action.canonical_len() + 32
    }
    fn write_signed_message(&self, sink: &mut impl ByteSink) {
        sink.write(WORKER_DOMAIN);
        write_field(sink, self.worker_id.as_bytes());
        sink.write(&(self.action.canonical_len() as u64).to_be_bytes());
        self.action.write_canonical(sink);
        sink.write(&self.intent_digest);
    }
    pub fn signed_message(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.signed_message_len());
        self.write_signed_message(&mut out);
        out
    }
    pub fn digest(&self) -> Hash {
        let mut hasher = Sha256::new();
        self.write_signed_message(&mut hasher);
        hasher.finalize().into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub action: Action,
    pub parameters_digest: Hash,
    pub record_hash: Hash,
    pub worker_record: WorkerRecord,
    pub signed_intent: SignedIntent,
}

/// Trusted input from the host, never accepted as authority from an agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub policy: Policy,
    pub principal_keys: BTreeMap<String, Hash>,
    pub worker_keys: BTreeMap<String, Hash>,
    pub audience: String,
    pub now: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum Rejection {
    #[error("principal not authorized")]
    Principal,
    #[error("invalid principal signature")]
    IntentSignature,
    #[error("wrong audience or policy")]
    Context,
    #[error("intent not currently valid")]
    Time,
    #[error("request differs from authenticated intent")]
    IntentBinding,
    #[error("worker not authorized")]
    Worker,
    #[error("invalid worker signature")]
    WorkerSignature,
    #[error("worker record differs from request or intent")]
    RecordBinding,
    #[error("record hash mismatch")]
    RecordHash,
    #[error("action outside policy")]
    Policy,
}

fn signature_ok(key: &Hash, message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(key) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &sig).is_ok()
}

fn evaluate_with_policy_digest(request: &Request, ctx: &Context) -> Result<Hash, Rejection> {
    let signed = &request.signed_intent;
    let intent = &signed.intent;
    let key = ctx
        .principal_keys
        .get(&intent.principal_id)
        .ok_or(Rejection::Principal)?;
    let intent_msg = intent.signed_message();
    if !signature_ok(key, &intent_msg, &signed.signature) {
        return Err(Rejection::IntentSignature);
    }
    if intent.audience != ctx.audience {
        return Err(Rejection::Context);
    }
    let policy_digest = ctx.policy.digest();
    if intent.policy_digest != policy_digest {
        return Err(Rejection::Context);
    }
    if intent.not_before > ctx.now
        || intent.expires_at <= ctx.now
        || intent.expires_at <= intent.not_before
    {
        return Err(Rejection::Time);
    }
    if request.action != intent.action {
        return Err(Rejection::IntentBinding);
    }
    let intent_digest = hash(&intent_msg);
    if request.parameters_digest != intent_digest {
        return Err(Rejection::IntentBinding);
    }
    let record = &request.worker_record;
    let worker_key = ctx
        .worker_keys
        .get(&record.worker_id)
        .ok_or(Rejection::Worker)?;
    let record_msg = record.signed_message();
    if !signature_ok(worker_key, &record_msg, &record.signature) {
        return Err(Rejection::WorkerSignature);
    }
    if record.action != request.action || record.intent_digest != intent_digest {
        return Err(Rejection::RecordBinding);
    }
    if request.record_hash != hash(&record_msg) {
        return Err(Rejection::RecordHash);
    }
    if !ctx.policy.permits_action(&request.action) {
        return Err(Rejection::Policy);
    }
    Ok(policy_digest)
}

pub fn evaluate(request: &Request, ctx: &Context) -> Result<(), Rejection> {
    evaluate_with_policy_digest(request, ctx).map(|_| ())
}

/// Migration evidence is separate from runtime permissions. Reasons grant no access.
#[derive(Debug, Clone)]
pub struct VersionRestriction {
    pub old_policy: Hash,
    pub new_policy: Hash,
    pub module_id: String,
    pub removed_version: String,
    pub reason: String,
}
pub fn compatible_for(
    old: &Policy,
    new: &Policy,
    action: &Action,
    reasons: &[VersionRestriction],
) -> bool {
    if !old.permits_action(action) || new.permits_action(action) {
        return true;
    }
    // Only a version removal is explained; lowered spending limits are not.
    if new.max_amount_cents < action.amount_cents || reasons.is_empty() {
        return false;
    }
    let old_digest = old.digest();
    let new_digest = new.digest();
    reasons.iter().any(|r| {
        !r.reason.trim().is_empty()
            && r.old_policy == old_digest
            && r.new_policy == new_digest
            && r.module_id == action.module_id
            && r.removed_version == action.module_version
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn push_ref_field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(bytes);
    }

    fn sample_action() -> Action {
        Action {
            operation_id: "op-42".into(),
            amount_cents: 12_345,
            module_id: "mod-alpha".into(),
            module_version: "1.2.3".into(),
            payload: b"canonical payload bytes \x00\xff".to_vec(),
        }
    }

    fn sample_policy() -> Policy {
        Policy {
            policy_id: "policy-v1".into(),
            max_amount_cents: 50_000,
            allowed: BTreeSet::from([
                ("mod-alpha".into(), "1.2.3".into()),
                ("mod-beta".into(), "2.0.0".into()),
            ]),
        }
    }

    #[test]
    fn streamed_digests_and_preallocated_messages_match_canonical_byte_hashes() {
        let action = sample_action();
        let mut expected_action = b"AKG:POLICY:ACTION:v1\0".to_vec();
        push_ref_field(&mut expected_action, action.operation_id.as_bytes());
        expected_action.extend_from_slice(&action.amount_cents.to_be_bytes());
        push_ref_field(&mut expected_action, action.module_id.as_bytes());
        push_ref_field(&mut expected_action, action.module_version.as_bytes());
        push_ref_field(&mut expected_action, &action.payload);

        let actual_action = action.canonical_bytes();
        assert_eq!(actual_action, expected_action);
        assert_eq!(actual_action.len(), action.canonical_len());
        assert_eq!(
            legacy_parameters_digest(&action),
            arkhe_core::Digest32::blake3(b"AKG:LEGACY:POLICY:PARAMETERS:v1\0", &expected_action)
        );

        let policy = sample_policy();
        let mut expected_policy = b"AKG:POLICY:RULES:v1\0".to_vec();
        push_ref_field(&mut expected_policy, policy.policy_id.as_bytes());
        expected_policy.extend_from_slice(&policy.max_amount_cents.to_be_bytes());
        expected_policy.extend_from_slice(&(policy.allowed.len() as u64).to_be_bytes());
        for (m, v) in &policy.allowed {
            push_ref_field(&mut expected_policy, m.as_bytes());
            push_ref_field(&mut expected_policy, v.as_bytes());
        }
        assert_eq!(policy.digest(), hash(&expected_policy));

        let intent = Intent {
            principal_id: "principal-1".into(),
            audience: "arkhe:test".into(),
            policy_digest: policy.digest(),
            not_before: 100,
            expires_at: 200,
            action: action.clone(),
        };
        let mut expected_intent = b"AKG:POLICY:INTENT:v1\0".to_vec();
        push_ref_field(&mut expected_intent, intent.principal_id.as_bytes());
        push_ref_field(&mut expected_intent, intent.audience.as_bytes());
        expected_intent.extend_from_slice(&intent.policy_digest);
        expected_intent.extend_from_slice(&intent.not_before.to_be_bytes());
        expected_intent.extend_from_slice(&intent.expires_at.to_be_bytes());
        push_ref_field(&mut expected_intent, &expected_action);

        let actual_intent = intent.signed_message();
        assert_eq!(actual_intent, expected_intent);
        assert_eq!(actual_intent.len(), intent.signed_message_len());
        assert_eq!(intent.digest(), hash(&expected_intent));

        let record = WorkerRecord {
            worker_id: "worker-1".into(),
            action,
            intent_digest: intent.digest(),
            signature: vec![],
        };
        let mut expected_record = b"AKG:POLICY:WORKER:v1\0".to_vec();
        push_ref_field(&mut expected_record, record.worker_id.as_bytes());
        push_ref_field(&mut expected_record, &expected_action);
        expected_record.extend_from_slice(&record.intent_digest);

        let actual_record = record.signed_message();
        assert_eq!(actual_record, expected_record);
        assert_eq!(actual_record.len(), record.signed_message_len());
        assert_eq!(record.digest(), hash(&expected_record));
    }

    #[test]
    fn compatible_for_preserves_edge_case_verdicts() {
        let old = sample_policy();
        let mut new = old.clone();
        new.policy_id = "policy-v2".into();
        new.allowed.remove(&("mod-alpha".into(), "1.2.3".into()));

        let removed_action = sample_action();
        let valid_reason = VersionRestriction {
            old_policy: old.digest(),
            new_policy: new.digest(),
            module_id: "mod-alpha".into(),
            removed_version: "1.2.3".into(),
            reason: "retire vulnerable version".into(),
        };

        // Action not permitted by old policy is trivially compatible even with no reasons.
        let mut disallowed_in_old = removed_action.clone();
        disallowed_in_old.module_id = "mod-unknown".into();
        assert!(compatible_for(&old, &new, &disallowed_in_old, &[]));

        // Action still permitted by new policy is compatible even with no reasons.
        let still_allowed = Action {
            module_id: "mod-beta".into(),
            module_version: "2.0.0".into(),
            ..removed_action.clone()
        };
        assert!(compatible_for(&old, &new, &still_allowed, &[]));

        // Empty reasons list rejects removed version.
        assert!(!compatible_for(&old, &new, &removed_action, &[]));

        // Whitespace-only reason is rejected.
        let mut blank_reason = valid_reason.clone();
        blank_reason.reason = "   \t\n ".into();
        assert!(!compatible_for(
            &old,
            &new,
            &removed_action,
            &[blank_reason]
        ));

        // Wrong old or new policy digest is rejected.
        let mut wrong_old = valid_reason.clone();
        wrong_old.old_policy[0] ^= 1;
        assert!(!compatible_for(&old, &new, &removed_action, &[wrong_old]));

        let mut wrong_new = valid_reason.clone();
        wrong_new.new_policy[0] ^= 1;
        assert!(!compatible_for(&old, &new, &removed_action, &[wrong_new]));

        // Wrong module or version is rejected, but valid reason later in slice succeeds.
        let mut wrong_module = valid_reason.clone();
        wrong_module.module_id = "mod-other".into();
        let mut wrong_version = valid_reason.clone();
        wrong_version.removed_version = "9.9.9".into();
        assert!(!compatible_for(
            &old,
            &new,
            &removed_action,
            &[wrong_module.clone(), wrong_version.clone()]
        ));
        assert!(compatible_for(
            &old,
            &new,
            &removed_action,
            &[wrong_module, wrong_version, valid_reason.clone()]
        ));

        // Lowered spending limit is never explained by a version restriction.
        let mut lower_cap = new.clone();
        lower_cap.max_amount_cents = removed_action.amount_cents - 1;
        let lower_cap_reason = VersionRestriction {
            old_policy: old.digest(),
            new_policy: lower_cap.digest(),
            ..valid_reason
        };
        assert!(!compatible_for(
            &old,
            &lower_cap,
            &removed_action,
            &[lower_cap_reason]
        ));
    }

    #[test]
    fn evaluate_checks_worker_signature_before_record_binding() {
        let pkey = SigningKey::from_bytes(&[7; 32]);
        let wkey = SigningKey::from_bytes(&[8; 32]);
        let policy = sample_policy();
        let ctx = Context {
            policy: policy.clone(),
            audience: "arkhe:test".into(),
            now: 150,
            principal_keys: BTreeMap::from([("p".into(), pkey.verifying_key().to_bytes())]),
            worker_keys: BTreeMap::from([("w".into(), wkey.verifying_key().to_bytes())]),
        };
        let action = sample_action();
        let intent = Intent {
            principal_id: "p".into(),
            audience: ctx.audience.clone(),
            policy_digest: policy.digest(),
            not_before: 100,
            expires_at: 200,
            action: action.clone(),
        };
        let intent_sig = pkey.sign(&intent.signed_message()).to_bytes().to_vec();
        let intent_digest = intent.digest();
        let mut mismatched_action = action.clone();
        mismatched_action.operation_id = "other-op".into();
        let record = WorkerRecord {
            worker_id: "w".into(),
            action: mismatched_action,
            intent_digest,
            signature: vec![0; 64],
        };
        let request = Request {
            action,
            parameters_digest: intent_digest,
            record_hash: record.digest(),
            worker_record: record,
            signed_intent: SignedIntent {
                intent,
                signature: intent_sig,
            },
        };
        assert_eq!(evaluate(&request, &ctx), Err(Rejection::WorkerSignature));
    }
}
