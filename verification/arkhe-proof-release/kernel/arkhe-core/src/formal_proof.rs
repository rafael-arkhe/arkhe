//! Data for opt-in transparent license and role-validated AP2 payment predicates.
//! Neither the data nor the producer grants authority. No ZK backend is implied.
use crate::{canonical, Digest32};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub fn commitment(domain: &[u8], value: &impl Serialize) -> Digest32 {
    canonical::digest(domain, value).expect("typed proof data")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicensePolicy {
    pub version: u16,
    /// Governance-authored semantics, not an obligation table supplied by SPDX.
    pub obligations: BTreeMap<String, BTreeSet<String>>,
    pub permitted_obligations: BTreeSet<String>,
    pub require_zk: bool,
}
impl LicensePolicy {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:LICENSE:POLICY:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseInput {
    pub spdx_json: String,
    pub artifact: Vec<u8>,
}
impl LicenseInput {
    fn write_cbor_prefix(&self, hasher: &mut blake3::Hasher) {
        // RFC 8949 encoded-key order: "artifact" (len 8) before "spdx_json" (len 9).
        let mut h = canonical::CanonicalHasher::new(hasher);
        h.write_map_header(2);
        h.write_str("artifact");
        h.write_array_header(self.artifact.len() as u64);
        h.finish();
    }

    fn write_cbor_suffix(&self, hasher: &mut blake3::Hasher) {
        let mut h = canonical::CanonicalHasher::new(hasher);
        h.write_str("spdx_json");
        h.write_str(&self.spdx_json);
        h.finish();
    }

    pub fn digest(&self) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:LICENSE:INPUT:v1\0");
        self.write_cbor_prefix(&mut hasher);
        canonical::hash_u8_slice_elements_into(&self.artifact, &mut [&mut hasher]);
        self.write_cbor_suffix(&mut hasher);
        Digest32(*hasher.finalize().as_bytes())
    }
    pub fn sbom_digest(&self) -> Digest32 {
        Digest32::blake3(b"AKG:LICENSE:SPDX:v1\0", self.spdx_json.as_bytes())
    }
    pub fn artifact_digest(&self) -> Digest32 {
        Digest32::blake3(b"AKG:LICENSE:ARTIFACT:v1\0", &self.artifact)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseOutput {
    pub compatible: bool,
    pub sbom_digest: Digest32,
    pub artifact_digest: Digest32,
}
impl LicenseOutput {
    fn write_cbor(&self, h: &mut canonical::CanonicalHasher<'_>) {
        // RFC 8949 encoded-key order: "compatible" (10), "sbom_digest" (11), "artifact_digest" (15).
        h.write_map_header(3);
        h.write_field("compatible", &self.compatible)
            .expect("typed proof data");
        h.write_field("sbom_digest", &self.sbom_digest)
            .expect("typed proof data");
        h.write_field("artifact_digest", &self.artifact_digest)
            .expect("typed proof data");
    }

    pub fn digest(&self) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:LICENSE:OUTPUT:v1\0");
        let mut h = canonical::CanonicalHasher::new(&mut hasher);
        self.write_cbor(&mut h);
        h.finish();
        Digest32(*hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseProof {
    pub checker: String,
    pub policy_digest: Digest32,
    pub spec_digest: Digest32,
    pub intent_digest: Digest32,
    pub worker_digest: Digest32,
    pub input: LicenseInput,
    pub output: LicenseOutput,
}
impl LicenseProof {
    fn write_pco_cbor_prefix(&self, hasher: &mut blake3::Hasher) {
        // ProofCarryingOutput::License RFC 8949 encoded-key order: "kind" (4), "proof" (5).
        // LicenseProof RFC 8949 encoded-key order:
        // "input" (5), "output" (6), "checker" (7), "spec_digest" (11),
        // "intent_digest" (13), "policy_digest" (13), "worker_digest" (13).
        let mut h = canonical::CanonicalHasher::new(hasher);
        h.write_map_header(2);
        h.write_str("kind");
        h.write_str("License");
        h.write_str("proof");
        h.write_map_header(7);
        h.write_str("input");
        h.finish();
        self.input.write_cbor_prefix(hasher);
    }

    fn write_pco_cbor_suffix(&self, hasher: &mut blake3::Hasher) {
        self.input.write_cbor_suffix(hasher);
        let mut h = canonical::CanonicalHasher::new(hasher);
        h.write_str("output");
        self.output.write_cbor(&mut h);
        h.write_field("checker", &self.checker)
            .expect("typed proof data");
        h.write_field("spec_digest", &self.spec_digest)
            .expect("typed proof data");
        h.write_field("intent_digest", &self.intent_digest)
            .expect("typed proof data");
        h.write_field("policy_digest", &self.policy_digest)
            .expect("typed proof data");
        h.write_field("worker_digest", &self.worker_digest)
            .expect("typed proof data");
        h.finish();
    }

    /// Stream canonical CBOR for both `LicenseInput::digest` and
    /// `ProofCarryingOutput::License::digest` in a single chunked pass over
    /// `self.input.artifact`, invoking `on_artifact_chunk` once per raw chunk.
    pub fn stream_digests_with_artifact_chunks(
        &self,
        mut on_artifact_chunk: impl FnMut(&[u8]),
    ) -> (Digest32, Digest32) {
        let mut input_hasher = blake3::Hasher::new();
        input_hasher.update(b"AKG:LICENSE:INPUT:v1\0");
        self.input.write_cbor_prefix(&mut input_hasher);

        let mut proof_hasher = blake3::Hasher::new();
        proof_hasher.update(b"AKG:FORMAL:PROOF:v1\0");
        self.write_pco_cbor_prefix(&mut proof_hasher);

        const IN_CHUNK: usize = 4096;
        let mut cbor_buf = [0u8; IN_CHUNK * 2];
        for chunk in self.input.artifact.chunks(IN_CHUNK) {
            on_artifact_chunk(chunk);
            let encoded_len = canonical::encode_u8_elements_into_buf(chunk, &mut cbor_buf);
            let encoded = &cbor_buf[..encoded_len];
            input_hasher.update(encoded);
            proof_hasher.update(encoded);
        }

        self.input.write_cbor_suffix(&mut input_hasher);
        self.write_pco_cbor_suffix(&mut proof_hasher);

        (
            Digest32(*input_hasher.finalize().as_bytes()),
            Digest32(*proof_hasher.finalize().as_bytes()),
        )
    }

    pub(crate) fn pco_digest(&self) -> Digest32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"AKG:FORMAL:PROOF:v1\0");
        self.write_pco_cbor_prefix(&mut hasher);
        canonical::hash_u8_slice_elements_into(&self.input.artifact, &mut [&mut hasher]);
        self.write_pco_cbor_suffix(&mut hasher);
        Digest32(*hasher.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "spec", deny_unknown_fields)]
pub enum FormalPredicate {
    License(LicensePolicy),
    PaymentMandate(PaymentPolicy),
}
impl FormalPredicate {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:FORMAL:SPEC:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", content = "proof", deny_unknown_fields)]
pub enum ProofCarryingOutput {
    License(Box<LicenseProof>),
    PaymentMandate(Box<PaymentProof>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", deny_unknown_fields)]
pub enum Ap2Flow {
    Direct,
    Autonomous,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentExecution {
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: Digest32,
    pub checkout_sha256: [u8; 32],
}
impl PaymentExecution {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:EXECUTION:v1\0", self)
    }
}

/// Signed by a trusted AP2 role AFTER its protocol verifier has validated
/// credentials, disclosures, signatures, vct, checkout binding and constraints.
/// This is an Arkhe bridge attestation, not an AP2 Payment Receipt or JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ap2RoleAttestation {
    pub bridge_profile: String,
    pub ap2_version: String,
    pub role_id: String,
    pub flow: Ap2Flow,
    pub principal: String,
    pub operation_id: Digest32,
    pub policy_digest: Digest32,
    pub closed_sha256: [u8; 32],
    /// Role-authenticated credential identity, stable across SD-JWT presentations
    /// and disclosure/key-binding variants. Used for single-use consumption.
    pub closed_mandate_id: Digest32,
    pub open_sha256: Option<[u8; 32]>,
    pub execution: PaymentExecution,
    pub signatures_validated: bool,
    pub constraints_validated: bool,
    pub checkout_binding_validated: bool,
    pub open_issued_at: Option<i64>,
    pub closed_issued_at: i64,
    pub validated_at: i64,
    pub expires_at: i64,
}
impl Ap2RoleAttestation {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:ROLE:v1\0", self)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentCheckpoint {
    pub profile_digest: String,
    pub root: [u8; 32],
    pub leaf_count: u32,
    pub issued_at: i64,
}
impl PaymentCheckpoint {
    pub fn digest(&self) -> Digest32 {
        commitment(b"AKG:AP2:CHECKPOINT:v1\0", self)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentPolicy {
    pub version: u16,
    pub role_id: String,
    pub role_public_key: [u8; 32],
    pub log_public_key: [u8; 32],
    pub retained_checkpoint: PaymentCheckpoint,
    pub now: i64,
    pub max_role_age: i64,
    pub max_checkpoint_age: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentStep {
    pub kind: String,
    pub direction: String,
    pub hash: [u8; 32],
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaymentProof {
    pub role: Ap2RoleAttestation,
    pub role_signature: Vec<u8>,
    pub closed_sd_jwt: String,
    pub open_sd_jwt: Option<String>,
    pub checkout_jwt: String,
    pub checkpoint_signature: Vec<u8>,
    pub leaf_index: u32,
    pub steps: Vec<PaymentStep>,
}
impl ProofCarryingOutput {
    pub fn digest(&self) -> Digest32 {
        match self {
            ProofCarryingOutput::License(proof) => proof.pco_digest(),
            ProofCarryingOutput::PaymentMandate(_) => commitment(b"AKG:FORMAL:PROOF:v1\0", self),
        }
    }
}
