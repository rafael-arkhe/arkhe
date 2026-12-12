//! Post-quantum ML-DSA-65 (FIPS 204) signature verification and deterministic
//! keypair/signing helpers compatible with `wasm32-unknown-unknown`.
//!
//! Follows the same `fips204::ml_dsa_65` verification pattern as
//! `arkhe-crypto-pqc::signature`.

use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};

use crate::blake3_hash::blake3_domain;
use crate::error::VerifyError;

/// ML-DSA-65 public key length in bytes (FIPS 204).
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN;

/// ML-DSA-65 private key length in bytes (FIPS 204).
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN;

/// ML-DSA-65 signature length in bytes (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Empty domain-separation context passed to FIPS 204 verify/sign, matching
/// `arkhe-crypto-pqc::signature::ML_DSA_CONTEXT`.
pub const ML_DSA_CONTEXT: &[u8] = &[];

/// Decodes and validates an ML-DSA-65 public key from raw bytes.
pub fn parse_mldsa65_public_key(bytes: &[u8]) -> Result<ml_dsa_65::PublicKey, VerifyError> {
    let arr: [u8; ML_DSA_65_PK_LEN] = bytes.try_into().map_err(|_| VerifyError::WrongLength {
        expected: ML_DSA_65_PK_LEN,
        actual: bytes.len(),
    })?;
    ml_dsa_65::PublicKey::try_from_bytes(arr).map_err(|_| VerifyError::InvalidPublicKey)
}

/// Decodes and validates an ML-DSA-65 private key from raw bytes (FIPS 204).
pub fn parse_mldsa65_private_key(bytes: &[u8]) -> Result<ml_dsa_65::PrivateKey, VerifyError> {
    let arr: [u8; ML_DSA_65_SK_LEN] = bytes.try_into().map_err(|_| VerifyError::WrongLength {
        expected: ML_DSA_65_SK_LEN,
        actual: bytes.len(),
    })?;
    ml_dsa_65::PrivateKey::try_from_bytes(arr)
        .map_err(|_| VerifyError::InvalidOvb("chave privada ML-DSA-65 inválida".to_string()))
}

/// Derives the raw ML-DSA-65 public key bytes from a parsed private key.
#[must_use]
pub fn mldsa65_public_key_bytes(sk: &ml_dsa_65::PrivateKey) -> [u8; ML_DSA_65_PK_LEN] {
    sk.get_public_key().into_bytes()
}

/// Verifies an ML-DSA-65 signature over `message` against `public_key_bytes`.
pub fn verify_mldsa65_inner(
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), VerifyError> {
    let pk = parse_mldsa65_public_key(public_key_bytes)?;
    let sig: [u8; ML_DSA_65_SIG_LEN] =
        signature_bytes
            .try_into()
            .map_err(|_| VerifyError::WrongLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: signature_bytes.len(),
            })?;

    if pk.verify(message, &sig, ML_DSA_CONTEXT) {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}

/// Deterministically derives an ML-DSA-65 keypair `(pk_bytes, sk)` from a
/// 64-bit seed. Useful for reproducible demo `.ovb` bundles and tests.
pub fn deterministic_mldsa65_keypair(seed: u64) -> ([u8; ML_DSA_65_PK_LEN], ml_dsa_65::PrivateKey) {
    let xi = blake3_domain(b"arkhe-mldsa65-keygen/v2", &seed.to_le_bytes());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    (pk.into_bytes(), sk)
}

/// Deterministically derives raw ML-DSA-65 private key bytes from a 64-bit seed.
#[must_use]
pub fn deterministic_mldsa65_secret_key_bytes(seed: u64) -> [u8; ML_DSA_65_SK_LEN] {
    let (_, sk) = deterministic_mldsa65_keypair(seed);
    sk.into_bytes()
}

/// Deterministically signs `message` with an ML-DSA-65 private key using
/// hedged-free FIPS 204 signing (`rnd = [0u8; 32]`).
pub fn deterministic_mldsa65_sign(
    sk: &ml_dsa_65::PrivateKey,
    message: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    sk.try_sign_with_seed(&[0u8; 32], message, ML_DSA_CONTEXT)
        .map_err(|_| VerifyError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mldsa65_roundtrip_and_tamper_rejection() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);

        let (pk, sk) = deterministic_mldsa65_keypair(42);
        let msg = b"arkhe-ovb-manifest/v2";
        let sig = deterministic_mldsa65_sign(&sk, msg).expect("sign");

        assert!(verify_mldsa65_inner(msg, &sig, &pk).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_mldsa65_inner(msg, &bad_sig, &pk).is_err());
        assert!(verify_mldsa65_inner(b"tampered", &sig, &pk).is_err());
    }
}
