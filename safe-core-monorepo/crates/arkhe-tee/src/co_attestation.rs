//! Multi-scheme ZK/PQ proof envelopes and domain-bound WAVS/SGX/TDX TEE
//! co-attestation binding.
//!
//! Bridges `arkhe-tee`'s `report_data` derivation into multi-scheme proof
//! pipelines (`BN254`, `BLS12-381`, and post-quantum hash-based `STARK`) so
//! every high-value action carries both a scheme-tagged proof envelope and a
//! domain-bound TEE attestation.

use serde::{Deserialize, Serialize};

use crate::report_data::{derive_report_data_with_domain, REPORT_DATA_LEN};
use crate::types::{Digest32, ReportData64};

/// Domain separation prefix shared across `arkhe-tee`, `arkhe-chain` CosmWasm,
/// and `quadratic-agi` off-chain prover/relayer pipelines.
pub const CO_ATTESTATION_DOMAIN: &[u8] = b"ARKHE-TEE-COATTEST-V1";

/// Canonical proof scheme identifiers for staged cryptographic migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProofSchemeId {
    /// Transitional Juno v30/v31 BN254 Groth16 (~68-bit security margin).
    /// Immutably requires simultaneous WAVS/SGX TEE co-attestation.
    Bn254Groth16,
    /// Target ~128-bit pairing curve (EIP-2537 / CosmWasm arkworks).
    Bls12381Groth16,
    /// Post-quantum hash-based FRI/Merkle STARK.
    PqHashStark,
}

impl ProofSchemeId {
    /// Canonical wire/domain string tag matching on-chain scheme identifiers.
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::Bn254Groth16 => "PROOF_SCHEME_BN254_GROTH16",
            Self::Bls12381Groth16 => "PROOF_SCHEME_BLS12_381_GROTH16",
            Self::PqHashStark => "PROOF_SCHEME_PQ_STARK_HASH",
        }
    }

    /// True if this scheme immutably mandates simultaneous WAVS/SGX TEE
    /// co-attestation (always `true` for BN254 due to its ~68-bit margin).
    pub const fn requires_tee_co_attestation_immutable(self) -> bool {
        matches!(self, Self::Bn254Groth16)
    }
}

/// Lifecycle status of a proof scheme policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofSchemeStatus {
    /// Active and eligible for execution.
    Active,
    /// Governance-deprecated; must fail closed with `REJECTED_DEPRECATED_PROOF_SCHEME`.
    Deprecated,
    /// Emergency-revoked; must fail closed with `REJECTED_DEPRECATED_PROOF_SCHEME`.
    Revoked,
}

/// Scheme-tagged ZK/PQ proof envelope emitted by off-chain provers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemeProofEnvelope {
    /// Canonical proof scheme identifier.
    pub proof_scheme_id: ProofSchemeId,
    /// Non-null circuit / guest image identifier.
    pub image_id: Digest32,
    /// Raw scheme-specific proof bytes.
    pub proof_bytes: Vec<u8>,
    /// Canonical 32-byte public inputs.
    pub public_inputs: Vec<Digest32>,
}

impl SchemeProofEnvelope {
    /// Compute the deterministic BLAKE3 digest over `proof_bytes`.
    pub fn proof_digest(&self) -> Digest32 {
        Digest32::from(*blake3::hash(&self.proof_bytes).as_bytes())
    }
}

/// Dual-factor bundle pairing a scheme-tagged proof envelope with a
/// domain-bound WAVS/SGX/TDX TEE `report_data` commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeeCoAttestationBundle {
    /// Scheme-tagged ZK or post-quantum proof envelope.
    pub envelope: SchemeProofEnvelope,
    /// Action or settlement digest bound to the TEE attestation.
    pub action_digest: Digest32,
    /// Derived 64-byte TEE `report_data` commitment.
    pub report_data: ReportData64,
    /// Enclave measurement (`MRTD` or `MRENCLAVE`) hex digest.
    pub enclave_measurement_hex: String,
    /// UNIX timestamp (seconds) when the TEE attestation was issued.
    pub issued_at_secs: u64,
}

/// Derive the 64-byte TEE `report_data` binding `scheme`, `action_digest`, and
/// `proof_digest`:
/// `BLAKE3("ARKHE-TEE-COATTEST-V1" || scheme.as_tag() || action_digest || proof_digest)`
/// zero-padded to 64 bytes.
pub fn derive_co_attestation_report_data(
    scheme: ProofSchemeId,
    action_digest: &Digest32,
    proof_digest: &Digest32,
) -> [u8; REPORT_DATA_LEN] {
    let tag = scheme.as_tag().as_bytes();
    let mut payload = Vec::with_capacity(tag.len() + 64);
    payload.extend_from_slice(tag);
    payload.extend_from_slice(action_digest.as_bytes());
    payload.extend_from_slice(proof_digest.as_bytes());
    derive_report_data_with_domain(CO_ATTESTATION_DOMAIN, &payload)
}

/// Build a [`TeeCoAttestationBundle`] with domain-bound `report_data`.
pub fn build_co_attestation_bundle(
    envelope: SchemeProofEnvelope,
    action_digest: Digest32,
    enclave_measurement_hex: String,
    issued_at_secs: u64,
) -> TeeCoAttestationBundle {
    let proof_digest = envelope.proof_digest();
    let rd = derive_co_attestation_report_data(
        envelope.proof_scheme_id,
        &action_digest,
        &proof_digest,
    );
    TeeCoAttestationBundle {
        envelope,
        action_digest,
        report_data: ReportData64::from(rd),
        enclave_measurement_hex,
        issued_at_secs,
    }
}

/// Verify that a [`TeeCoAttestationBundle`]'s `report_data` matches its
/// `proof_scheme_id`, `action_digest`, and `envelope.proof_bytes`.
pub fn verify_co_attestation_binding(bundle: &TeeCoAttestationBundle) -> bool {
    if bundle.envelope.proof_bytes.is_empty()
        || bundle.envelope.image_id == Digest32::from([0u8; 32])
        || bundle.enclave_measurement_hex.trim().is_empty()
        || bundle.issued_at_secs == 0
    {
        return false;
    }
    let expected = derive_co_attestation_report_data(
        bundle.envelope.proof_scheme_id,
        &bundle.action_digest,
        &bundle.envelope.proof_digest(),
    );
    bundle.report_data.as_bytes() == &expected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bn254_immutably_requires_tee_co_attestation() {
        assert!(ProofSchemeId::Bn254Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::Bls12381Groth16.requires_tee_co_attestation_immutable());
        assert!(!ProofSchemeId::PqHashStark.requires_tee_co_attestation_immutable());
    }

    #[test]
    fn report_data_is_domain_and_scheme_separated() {
        let action = Digest32::from([0x55u8; 32]);
        let proof = Digest32::from([0x77u8; 32]);

        let bn = derive_co_attestation_report_data(ProofSchemeId::Bn254Groth16, &action, &proof);
        let bls = derive_co_attestation_report_data(ProofSchemeId::Bls12381Groth16, &action, &proof);
        let pq = derive_co_attestation_report_data(ProofSchemeId::PqHashStark, &action, &proof);

        assert_ne!(bn, bls);
        assert_ne!(bls, pq);
        assert_ne!(bn, pq);
        assert!(bn[32..].iter().all(|&b| b == 0));
    }

    #[test]
    fn bundle_verification_accepts_valid_and_rejects_tampered() {
        let env = SchemeProofEnvelope {
            proof_scheme_id: ProofSchemeId::Bls12381Groth16,
            image_id: Digest32::from([0x11u8; 32]),
            proof_bytes: vec![0xab; 192],
            public_inputs: vec![Digest32::from([0x01u8; 32]), Digest32::from([0x02u8; 32])],
        };
        let bundle = build_co_attestation_bundle(
            env,
            Digest32::from([0x55u8; 32]),
            "aa".repeat(48),
            1_800_000_000,
        );
        assert!(verify_co_attestation_binding(&bundle));

        let mut tampered_scheme = bundle.clone();
        tampered_scheme.envelope.proof_scheme_id = ProofSchemeId::Bn254Groth16;
        assert!(!verify_co_attestation_binding(&tampered_scheme));

        let mut tampered_proof = bundle.clone();
        tampered_proof.envelope.proof_bytes[0] ^= 0x01;
        assert!(!verify_co_attestation_binding(&tampered_proof));
    }
}
