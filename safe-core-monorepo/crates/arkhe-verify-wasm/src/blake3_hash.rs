//! Canonical BLAKE3 hashing primitives for Arkhe offline verification.

use subtle::ConstantTimeEq;

use crate::encoding::{decode_fixed_hex, encode_hex};
use crate::error::VerifyError;

/// Length of a BLAKE3 digest in bytes.
pub const BLAKE3_LEN: usize = 32;

/// Computes the 32-byte BLAKE3 digest of `data`.
#[must_use]
pub fn blake3_bytes(data: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(data).as_bytes()
}

/// Computes the lowercase hex-encoded BLAKE3 digest of `data`.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    encode_hex(&blake3_bytes(data))
}

/// Computes a domain-separated BLAKE3 digest over `domain || data`.
#[must_use]
pub fn blake3_domain(domain: &[u8], data: &[u8]) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

/// Compares two 32-byte digests in constant time.
#[must_use]
pub fn ct_eq_digest(a: &[u8; BLAKE3_LEN], b: &[u8; BLAKE3_LEN]) -> bool {
    bool::from(a.ct_eq(b))
}

/// Verifies that a precomputed 32-byte BLAKE3 `digest` matches `expected_hex` in constant time.
pub fn verify_blake3_digest(
    digest: &[u8; BLAKE3_LEN],
    expected_hex: &str,
) -> Result<(), VerifyError> {
    let expected = decode_fixed_hex::<BLAKE3_LEN>(expected_hex)?;
    if ct_eq_digest(digest, &expected) {
        Ok(())
    } else {
        Err(VerifyError::DigestMismatch)
    }
}

/// Verifies that `BLAKE3(data)` matches `expected_hex` in constant time.
pub fn verify_blake3_inner(data: &[u8], expected_hex: &str) -> Result<(), VerifyError> {
    let actual = blake3_bytes(data);
    verify_blake3_digest(&actual, expected_hex)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_empty_known_answer() {
        assert_eq!(
            blake3_hex(b""),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn blake3_verify_accepts_matching_and_rejects_mismatch() {
        let digest = blake3_hex(b"arkhe-ovb-v2");
        assert!(verify_blake3_inner(b"arkhe-ovb-v2", &digest).is_ok());
        assert!(verify_blake3_inner(b"arkhe-ovb-v3", &digest).is_err());
    }
}
