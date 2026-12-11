//! Strict Ed25519 key parsing and signature verification.

use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};

/// Length of an Ed25519 public key in bytes.
pub const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Error returned when parsing Ed25519 keys or verifying signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    /// The bytes do not form a valid Ed25519 public key.
    InvalidPublicKey,
    /// The Ed25519 public key is a small-order (weak) point.
    WeakPublicKey,
    /// The signature slice does not have the required 64-byte length.
    WrongSignatureLength {
        /// Expected byte length (64).
        expected: usize,
        /// Actual byte length received.
        actual: usize,
    },
    /// The signature failed strict Ed25519 verification.
    InvalidSignature,
}

impl fmt::Display for SignatureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPublicKey => write!(f, "invalid Ed25519 public key"),
            Self::WeakPublicKey => write!(f, "weak Ed25519 public key"),
            Self::WrongSignatureLength { expected, actual } => {
                write!(f, "expected {expected} signature bytes, got {actual}")
            }
            Self::InvalidSignature => write!(f, "invalid Ed25519 signature"),
        }
    }
}

impl std::error::Error for SignatureError {}

/// Parses an Ed25519 verifying key and rejects small-order weak keys.
pub fn parse_verifying_key(
    key_bytes: &[u8; ED25519_PUBLIC_KEY_LEN],
) -> Result<VerifyingKey, SignatureError> {
    let key = VerifyingKey::from_bytes(key_bytes).map_err(|_| SignatureError::InvalidPublicKey)?;
    if key.is_weak() {
        return Err(SignatureError::WeakPublicKey);
    }
    Ok(key)
}

/// Verifies an Ed25519 signature strictly (`verify_strict`), rejecting
/// malformed keys, weak (small-order) keys, wrong-length signatures, and
/// non-canonical or invalid signatures.
pub fn verify_ed25519_strict(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8; ED25519_PUBLIC_KEY_LEN],
) -> Result<(), SignatureError> {
    let verifying_key = parse_verifying_key(key_bytes)?;
    let actual = signature.len();
    if actual != ED25519_SIGNATURE_LEN {
        return Err(SignatureError::WrongSignatureLength {
            expected: ED25519_SIGNATURE_LEN,
            actual,
        });
    }
    let signature =
        Signature::from_slice(signature).map_err(|_| SignatureError::InvalidSignature)?;
    verifying_key
        .verify_strict(message, &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn accepts_valid_signature_and_rejects_tampering() {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = signing.verifying_key().to_bytes();
        let message = b"arkhe-primitives-test";
        let sig = signing.sign(message).to_bytes();

        assert_eq!(verify_ed25519_strict(message, &sig, &pub_bytes), Ok(()));
        assert_eq!(
            verify_ed25519_strict(b"other", &sig, &pub_bytes),
            Err(SignatureError::InvalidSignature)
        );
        assert_eq!(
            verify_ed25519_strict(message, &sig[..63], &pub_bytes),
            Err(SignatureError::WrongSignatureLength {
                expected: 64,
                actual: 63
            })
        );
    }

    #[test]
    fn rejects_weak_public_key() {
        // Identity point (compressed Edwards Y = 1, all other bytes 0) is weak.
        let mut weak_key = [0u8; 32];
        weak_key[0] = 1;
        assert_eq!(
            parse_verifying_key(&weak_key),
            Err(SignatureError::WeakPublicKey)
        );
        assert_eq!(
            verify_ed25519_strict(b"msg", &[0u8; 64], &weak_key),
            Err(SignatureError::WeakPublicKey)
        );
    }
}
