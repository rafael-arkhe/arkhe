//! RNG-free ML-DSA-65 (NIST FIPS 204) public key parsing and context-aware
//! signature verification.
//!
//! Enabled via the `ml-dsa-65` Cargo feature so size-constrained WASM
//! consumers that only need Ed25519/SHA-256 do not pay for FIPS 204 code size.

use std::fmt;

use arkhe_pqc_core::{
    MlDsa65PublicKey as CoreMlDsa65PublicKey, PqcError, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
};

use crate::signature::Fips204Context;

/// Length of an ML-DSA-65 (NIST FIPS 204) public key in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ML_DSA_65_PK_LEN;

/// Length of an ML-DSA-65 (NIST FIPS 204) signature in bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = ML_DSA_65_SIG_LEN;

/// Validated ML-DSA-65 (NIST FIPS 204) public key.
pub type MlDsa65PublicKey = CoreMlDsa65PublicKey;

/// Error returned when parsing ML-DSA-65 public keys or verifying signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlDsa65Error {
    /// The public key slice does not have the required 1952-byte length.
    WrongPublicKeyLength {
        /// Expected byte length (1952).
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The bytes do not form a valid ML-DSA-65 public key.
    InvalidPublicKey,
    /// The signature slice does not have the required 3309-byte length.
    WrongSignatureLength {
        /// Expected byte length (3309).
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The supplied FIPS 204 context is empty or not registered in [`Fips204Context`].
    UnregisteredContext,
    /// The signature failed ML-DSA-65 verification.
    InvalidSignature,
}

impl fmt::Display for MlDsa65Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPublicKeyLength { expected, actual } => {
                write!(
                    f,
                    "expected {expected} ML-DSA-65 public key bytes, got {actual}"
                )
            }
            Self::InvalidPublicKey => write!(f, "invalid ML-DSA-65 public key"),
            Self::WrongSignatureLength { expected, actual } => {
                write!(
                    f,
                    "expected {expected} ML-DSA-65 signature bytes, got {actual}"
                )
            }
            Self::UnregisteredContext => write!(f, "unregistered or empty FIPS 204 domain context"),
            Self::InvalidSignature => write!(f, "invalid ML-DSA-65 signature"),
        }
    }
}

impl std::error::Error for MlDsa65Error {}

/// Parses and validates an ML-DSA-65 public key from raw bytes.
pub fn parse_ml_dsa_65_public_key(key_bytes: &[u8]) -> Result<MlDsa65PublicKey, MlDsa65Error> {
    MlDsa65PublicKey::from_bytes(key_bytes).map_err(|err| match err {
        PqcError::InvalidPublicKeyLength { expected, actual } => {
            MlDsa65Error::WrongPublicKeyLength { expected, actual }
        }
        _ => MlDsa65Error::InvalidPublicKey,
    })
}

/// Verifies an ML-DSA-65 signature over `message` with a registered FIPS 204
/// `context` slice using an already-parsed [`MlDsa65PublicKey`].
///
/// Fails closed with [`MlDsa65Error::UnregisteredContext`] if `context` is
/// empty or not present in [`Fips204Context::ALL`].
pub fn verify_ml_dsa_65_with_public_key(
    public_key: &MlDsa65PublicKey,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsa65Error> {
    let registered =
        Fips204Context::from_bytes(context).ok_or(MlDsa65Error::UnregisteredContext)?;
    public_key
        .verify(message, signature, registered.as_bytes())
        .map_err(|err| match err {
            PqcError::InvalidSignatureLength { expected, actual } => {
                MlDsa65Error::WrongSignatureLength { expected, actual }
            }
            _ => MlDsa65Error::InvalidSignature,
        })
}

/// Parses `public_key_bytes` and verifies an ML-DSA-65 signature over
/// `message` with a registered FIPS 204 `context` slice.
///
/// Fails closed with [`MlDsa65Error::UnregisteredContext`] before key parsing
/// if `context` is empty or not present in [`Fips204Context::ALL`].
pub fn verify_ml_dsa_65(
    message: &[u8],
    signature: &[u8],
    public_key_bytes: &[u8],
    context: &[u8],
) -> Result<(), MlDsa65Error> {
    let registered =
        Fips204Context::from_bytes(context).ok_or(MlDsa65Error::UnregisteredContext)?;
    let public_key = parse_ml_dsa_65_public_key(public_key_bytes)?;
    verify_ml_dsa_65_with_public_key(&public_key, message, signature, registered.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey};

    fn deterministic_keypair(seed: u8) -> ([u8; ML_DSA_65_PUBLIC_KEY_LEN], MlDsa65PrivateKey) {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[seed; 32]);
        (pk.to_bytes(), sk)
    }

    fn deterministic_sign(
        sk: &MlDsa65PrivateKey,
        message: &[u8],
        context: &[u8],
    ) -> [u8; ML_DSA_65_SIGNATURE_LEN] {
        sk.sign_deterministic(message, context)
            .expect("deterministic ML-DSA-65 signing")
    }

    #[test]
    fn constants_match_fips204_ml_dsa_65() {
        assert_eq!(ML_DSA_65_PUBLIC_KEY_LEN, 1952);
        assert_eq!(ML_DSA_65_SIGNATURE_LEN, 3309);
    }

    #[test]
    fn accepts_valid_signature_across_registered_contexts_and_rejects_unregistered() {
        let (pk, sk) = deterministic_keypair(7);
        let msg = b"arkhe-verify-primitives-mldsa65";

        for ctx in [
            Fips204Context::WormgraphV1.as_bytes(),
            Fips204Context::EvidentialV2.as_bytes(),
            Fips204Context::ArkhePqcV1.as_bytes(),
        ] {
            let sig = deterministic_sign(&sk, msg, ctx);
            assert_eq!(verify_ml_dsa_65(msg, &sig, &pk, ctx), Ok(()));
        }

        // Empty and unregistered contexts must fail closed with UnregisteredContext.
        assert_eq!(sk.sign_deterministic(msg, &[]), Err(PqcError::EmptyContext));
        let valid_sig = deterministic_sign(&sk, msg, Fips204Context::WormgraphV1.as_bytes());
        assert_eq!(
            verify_ml_dsa_65(msg, &valid_sig, &pk, &[]),
            Err(MlDsa65Error::UnregisteredContext)
        );
        let unknown_ctx = b"unregistered-fips204-context";
        let unknown_sig = deterministic_sign(&sk, msg, unknown_ctx);
        assert_eq!(
            verify_ml_dsa_65(msg, &unknown_sig, &pk, unknown_ctx),
            Err(MlDsa65Error::UnregisteredContext)
        );
    }

    #[test]
    fn rejects_tampered_signature_and_message() {
        let (pk, sk) = deterministic_keypair(11);
        let msg = b"original-message";
        let ctx = b"arkhe-evidential-v2";
        let sig = deterministic_sign(&sk, msg, ctx);

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert_eq!(
            verify_ml_dsa_65(msg, &bad_sig, &pk, ctx),
            Err(MlDsa65Error::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_65(b"tampered-message", &sig, &pk, ctx),
            Err(MlDsa65Error::InvalidSignature)
        );
    }

    #[test]
    fn rejects_mismatched_signing_context() {
        let (pk, sk) = deterministic_keypair(13);
        let msg = b"context-bound-message";
        let sig = deterministic_sign(&sk, msg, b"arkhe-wormgraph-v1");

        assert_eq!(
            verify_ml_dsa_65(msg, &sig, &pk, b"arkhe-evidential-v2"),
            Err(MlDsa65Error::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_65(msg, &sig, &pk, &[]),
            Err(MlDsa65Error::UnregisteredContext)
        );
        // Context > 255 bytes is rejected cleanly as unregistered without panicking.
        assert_eq!(
            verify_ml_dsa_65(msg, &sig, &pk, &[0x41u8; 256]),
            Err(MlDsa65Error::UnregisteredContext)
        );
    }

    #[test]
    fn rejects_wrong_key_and_signature_lengths() {
        let (pk, sk) = deterministic_keypair(17);
        let msg = b"length-check";
        let ctx = Fips204Context::ArkhePqcV1.as_bytes();
        let sig = deterministic_sign(&sk, msg, ctx);

        assert_eq!(
            parse_ml_dsa_65_public_key(&pk[..ML_DSA_65_PUBLIC_KEY_LEN - 1]).err(),
            Some(MlDsa65Error::WrongPublicKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: ML_DSA_65_PUBLIC_KEY_LEN - 1,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(msg, &sig, &pk[..10], ctx),
            Err(MlDsa65Error::WrongPublicKeyLength {
                expected: ML_DSA_65_PUBLIC_KEY_LEN,
                actual: 10,
            })
        );
        assert_eq!(
            verify_ml_dsa_65(msg, &sig[..ML_DSA_65_SIGNATURE_LEN - 1], &pk, ctx),
            Err(MlDsa65Error::WrongSignatureLength {
                expected: ML_DSA_65_SIGNATURE_LEN,
                actual: ML_DSA_65_SIGNATURE_LEN - 1,
            })
        );
    }

    #[test]
    fn rejects_wrong_or_corrupted_public_key_bytes() {
        let (pk, sk) = deterministic_keypair(19);
        let msg = b"key-corruption";
        let ctx = Fips204Context::ArkhePqcV1.as_bytes();
        let sig = deterministic_sign(&sk, msg, ctx);

        let mut corrupted_pk = pk;
        corrupted_pk[0] ^= 0xFF;
        let res = verify_ml_dsa_65(msg, &sig, &corrupted_pk, ctx);
        assert!(matches!(
            res,
            Err(MlDsa65Error::InvalidPublicKey | MlDsa65Error::InvalidSignature)
        ));

        let all_ff = [0xFFu8; ML_DSA_65_PUBLIC_KEY_LEN];
        let res_ff = verify_ml_dsa_65(msg, &sig, &all_ff, ctx);
        assert!(matches!(
            res_ff,
            Err(MlDsa65Error::InvalidPublicKey | MlDsa65Error::InvalidSignature)
        ));
    }
}
