//! Shared lightweight cryptographic and parsing primitives for Arkhe
//! verification crates.
//!
//! This crate intentionally carries zero runtime dependencies beyond `sha2`,
//! `ed25519-dalek`, and `hex` so it can be shared by both the browser
//! `arkhe-verify-wasm` stack and the size-constrained `arkhe-policy-verify-wasm`
//! release binary without pulling in `serde`, `wasm-bindgen`, `base64`, or RNG
//! dependencies.

#![deny(unsafe_code)]
#![warn(missing_docs)]

/// Canonical Layer-1 verification hierarchy contract identifier shared across
/// Arkhe repositories (`arkhe-verify-primitives` + `arkhe-mmr`).
pub const VERIFY_HIERARCHY_CONTRACT_VERSION: &str = "verify-v0.1.0";

pub mod envelope;
pub mod gguf;
pub mod hash;
pub mod hex;
pub mod merkle;
#[cfg(feature = "ml-dsa-44")]
pub mod ml_dsa_44;
#[cfg(feature = "ml-dsa-65")]
pub mod ml_dsa_65;
pub mod mmr_profile;
pub mod signature;

pub use envelope::{
    decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError, MmrProofRef,
    ReceiptEnvelope, SuiteId, SuitePolicy, AKG_CBOR_V1_DOMAIN, RECEIPT_ENVELOPE_VERSION_V1,
};
pub use gguf::{
    parse_gguf_header, GgufHeader, GgufHeaderError, GGUF_HEADER_LEN, GGUF_MAGIC,
    GGUF_SUPPORTED_VERSIONS,
};
pub use hash::{
    blake3_bytes, blake3_hex, sha256_bytes, sha256_hex, Sha256Hasher, BLAKE3_LEN, SHA256_LEN,
};
pub use hex::{
    decode_fixed_hex, decode_fixed_hex_prefixed, decode_hex, decode_hex_prefixed, encode_hex,
    HexError,
};
pub use merkle::{
    inclusion_proof, leaf_hash, merkle_root_from_leaves, node_hash, verify_inclusion,
    verify_inclusion_bytes, MerkleError,
};
#[cfg(feature = "ml-dsa-44")]
pub use ml_dsa_44::{verify_ml_dsa_44_with_public_key, MlDsa44Error, MlDsa44PublicKey};
#[cfg(feature = "ml-dsa-65")]
pub use ml_dsa_65::{verify_ml_dsa_65_with_public_key, MlDsa65Error, MlDsa65PublicKey};
pub use mmr_profile::{MmrProfile, MmrProfileError, MmrProfilePolicy};
#[cfg(feature = "ml-dsa-44")]
pub use signature::{
    parse_ml_dsa_44_public_key, verify_ml_dsa_44, verify_ml_dsa_44_with_context_bytes,
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN,
};
#[cfg(feature = "ml-dsa-65")]
pub use signature::{
    parse_ml_dsa_65_public_key, verify_ml_dsa_65, verify_ml_dsa_65_with_context_bytes,
    ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
pub use signature::{
    parse_verifying_key, verify_ed25519_strict, Fips204Context, SignatureError,
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, FIPS204_CTX_AFIR_V2, FIPS204_CTX_ARKHE_PQC_V1,
    FIPS204_CTX_C2PA_CLAIM_V1, FIPS204_CTX_CHAIN_MLDSA65_V1, FIPS204_CTX_EVIDENTIAL_V2,
    FIPS204_CTX_EVIDENTIAL_V3, FIPS204_CTX_HYBRID_PQC_V1, FIPS204_CTX_IDENTITY_V1,
    FIPS204_CTX_PQC_MLDSA87_V1, FIPS204_CTX_RBB_ATTEST_V1, FIPS204_CTX_RBB_EVIDENCE_V3,
    FIPS204_CTX_RECEIPT_ENVELOPE_V1, FIPS204_CTX_RFC0002_V1, FIPS204_CTX_WORMGRAPH_V1,
};

#[cfg(test)]
mod layer1_contract_tests {
    use super::*;

    #[test]
    fn layer1_contract_version_matches_arkhe_mmr() {
        assert_eq!(
            VERIFY_HIERARCHY_CONTRACT_VERSION,
            arkhe_mmr::MMR_HIERARCHY_CONTRACT_VERSION
        );
        assert_eq!(arkhe_mmr::PROFILE_ID, "AKG-MMR-v2");
        assert!(!Fips204Context::is_registered(b""));
        assert!(Fips204Context::is_registered(FIPS204_CTX_RFC0002_V1));
    }
}
