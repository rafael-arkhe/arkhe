//! RNG-free ML-DSA-44 (NIST FIPS 204) public key parsing and context-aware
//! signature verification for legacy RBB checkpoint compatibility.
//!
//! Enabled via the optional `ml-dsa-44` Cargo feature. New receipt emitters
//! MUST NOT enable this feature and MUST emit `SuiteId::MlDsa65`.

use std::fmt;

use arkhe_pqc_core::{
    MlDsa44PublicKey as CoreMlDsa44PublicKey, PqcError, ML_DSA_44_PK_LEN, ML_DSA_44_SIG_LEN,
};

/// Length of an ML-DSA-44 (NIST FIPS 204) public key in bytes.
pub const ML_DSA_44_PUBLIC_KEY_LEN: usize = ML_DSA_44_PK_LEN;

/// Length of an ML-DSA-44 (NIST FIPS 204) signature in bytes.
pub const ML_DSA_44_SIGNATURE_LEN: usize = ML_DSA_44_SIG_LEN;

/// Validated ML-DSA-44 (NIST FIPS 204) public key.
pub type MlDsa44PublicKey = CoreMlDsa44PublicKey;

/// Error returned when parsing ML-DSA-44 public keys or verifying signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MlDsa44Error {
    /// The public key slice does not have the required 1312-byte length.
    WrongPublicKeyLength {
        /// Expected byte length (1312).
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The bytes do not form a valid ML-DSA-44 public key.
    InvalidPublicKey,
    /// The signature slice does not have the required 2420-byte length.
    WrongSignatureLength {
        /// Expected byte length (2420).
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The signature failed ML-DSA-44 verification.
    InvalidSignature,
}

impl fmt::Display for MlDsa44Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongPublicKeyLength { expected, actual } => {
                write!(
                    f,
                    "expected {expected} ML-DSA-44 public key bytes, got {actual}"
                )
            }
            Self::InvalidPublicKey => write!(f, "invalid ML-DSA-44 public key"),
            Self::WrongSignatureLength { expected, actual } => {
                write!(
                    f,
                    "expected {expected} ML-DSA-44 signature bytes, got {actual}"
                )
            }
            Self::InvalidSignature => write!(f, "invalid ML-DSA-44 signature"),
        }
    }
}

impl std::error::Error for MlDsa44Error {}

/// Parses and validates an ML-DSA-44 public key from raw bytes.
pub fn parse_ml_dsa_44_public_key(key_bytes: &[u8]) -> Result<MlDsa44PublicKey, MlDsa44Error> {
    MlDsa44PublicKey::from_bytes(key_bytes).map_err(|err| match err {
        PqcError::InvalidPublicKeyLength { expected, actual } => {
            MlDsa44Error::WrongPublicKeyLength { expected, actual }
        }
        _ => MlDsa44Error::InvalidPublicKey,
    })
}

/// Verifies an ML-DSA-44 signature over `message` with an explicit FIPS 204
/// `context` slice using an already-parsed [`MlDsa44PublicKey`].
pub fn verify_ml_dsa_44_with_public_key(
    public_key: &MlDsa44PublicKey,
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), MlDsa44Error> {
    public_key
        .verify(message, signature, context)
        .map_err(|err| match err {
            PqcError::InvalidSignatureLength { expected, actual } => {
                MlDsa44Error::WrongSignatureLength { expected, actual }
            }
            _ => MlDsa44Error::InvalidSignature,
        })
}

/// Parses `public_key_bytes` and verifies an ML-DSA-44 signature over
/// `message` with an explicit FIPS 204 `context` slice.
pub fn verify_ml_dsa_44(
    message: &[u8],
    signature: &[u8],
    public_key_bytes: &[u8],
    context: &[u8],
) -> Result<(), MlDsa44Error> {
    let public_key = parse_ml_dsa_44_public_key(public_key_bytes)?;
    verify_ml_dsa_44_with_public_key(&public_key, message, signature, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_44_from_seed;

    #[test]
    fn accepts_valid_and_rejects_tampered_ml_dsa_44() {
        assert_eq!(ML_DSA_44_PUBLIC_KEY_LEN, 1312);
        assert_eq!(ML_DSA_44_SIGNATURE_LEN, 2420);

        let (pk, sk) = keygen_ml_dsa_44_from_seed(&[0x24u8; 32]);
        let pk_bytes = pk.to_bytes();
        let msg = b"rbb-legacy-checkpoint";
        let ctx = b"ARKHE_RBB_EVIDENCE_V3";
        let sig = sk.sign_deterministic(msg, ctx).expect("sign");

        assert_eq!(verify_ml_dsa_44(msg, &sig, &pk_bytes, ctx), Ok(()));
        assert_eq!(
            verify_ml_dsa_44(b"other", &sig, &pk_bytes, ctx),
            Err(MlDsa44Error::InvalidSignature)
        );
        assert_eq!(
            verify_ml_dsa_44(msg, &sig, &pk_bytes, b"wrong-ctx"),
            Err(MlDsa44Error::InvalidSignature)
        );
    }
}
