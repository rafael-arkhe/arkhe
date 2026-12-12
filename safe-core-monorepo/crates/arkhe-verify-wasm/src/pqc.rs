//! Deterministic ML-DSA-65 (FIPS 204) demo keypair and signing helpers
//! compatible with `wasm32-unknown-unknown`.
//!
//! Signature verification and public key parsing live in
//! `arkhe_verify_primitives::ml_dsa_65` and are exposed via [`crate::signature`].

use arkhe_verify_primitives::ml_dsa_65::{ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN};
use arkhe_verify_primitives::signature::FIPS204_CTX_LEGACY_EMPTY;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};

use crate::error::VerifyError;
use crate::hash::blake3_domain;

/// Empty domain-separation context imported from the canonical FIPS 204
/// registry in `arkhe-verify-primitives`, matching
/// `arkhe-crypto-pqc::signature::ML_DSA_CONTEXT`.
pub const ML_DSA_CONTEXT: &[u8] = FIPS204_CTX_LEGACY_EMPTY;
/// Deterministically derives an ML-DSA-65 keypair `(pk_bytes, sk)` from a
/// 64-bit seed. Useful for reproducible demo `.ovb` bundles and tests.
pub fn deterministic_mldsa65_keypair(
    seed: u64,
) -> ([u8; ML_DSA_65_PUBLIC_KEY_LEN], ml_dsa_65::PrivateKey) {
    let xi = blake3_domain(b"arkhe-mldsa65-keygen/v2", &seed.to_le_bytes());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    (pk.into_bytes(), sk)
}

/// Deterministically signs `message` with an ML-DSA-65 private key using
/// hedged-free FIPS 204 signing (`rnd = [0u8; 32]`).
pub fn deterministic_mldsa65_sign(
    sk: &ml_dsa_65::PrivateKey,
    message: &[u8],
) -> Result<[u8; ML_DSA_65_SIGNATURE_LEN], VerifyError> {
    sk.try_sign_with_seed(&[0u8; 32], message, ML_DSA_CONTEXT)
        .map_err(|_| VerifyError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signature::verify_ml_dsa_65_with_key;

    #[test]
    fn mldsa65_roundtrip_and_tamper_rejection() {
        assert_eq!(ML_DSA_65_PUBLIC_KEY_LEN, 1952);
        assert_eq!(ML_DSA_65_SIGNATURE_LEN, 3309);

        let (pk, sk) = deterministic_mldsa65_keypair(42);
        let msg = b"arkhe-ovb-manifest/v2";
        let sig = deterministic_mldsa65_sign(&sk, msg).expect("sign");

        assert!(verify_ml_dsa_65_with_key(msg, &sig, &pk).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_ml_dsa_65_with_key(msg, &bad_sig, &pk).is_err());
        assert!(verify_ml_dsa_65_with_key(b"tampered", &sig, &pk).is_err());
    }
}
