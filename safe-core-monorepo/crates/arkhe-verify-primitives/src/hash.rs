//! SHA-256 and BLAKE3 one-shot and streaming hashing primitives.

use sha2::{Digest, Sha256};

/// Length of a SHA-256 digest in bytes.
pub const SHA256_LEN: usize = 32;

/// Length of a BLAKE3 digest in bytes.
pub const BLAKE3_LEN: usize = 32;

/// Computes the BLAKE3 digest of `data` as raw bytes.
#[must_use]
pub fn blake3_bytes(data: &[u8]) -> [u8; BLAKE3_LEN] {
    *blake3::hash(data).as_bytes()
}

/// Computes the BLAKE3 digest of `data` as lowercase hex.
#[must_use]
pub fn blake3_hex(data: &[u8]) -> String {
    crate::hex::encode_hex(&blake3_bytes(data))
}

/// Computes the SHA-256 digest of `data` as raw bytes.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; SHA256_LEN] {
    let digest = Sha256::digest(data);
    let mut out = [0u8; SHA256_LEN];
    out.copy_from_slice(digest.as_slice());
    out
}

/// Computes the SHA-256 digest of `data` as lowercase hex.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    crate::hex::encode_hex(&sha256_bytes(data))
}

/// Incremental (streaming) SHA-256 hasher with constant memory overhead.
#[derive(Debug, Clone, Default)]
pub struct Sha256Hasher {
    inner: Sha256,
}

impl Sha256Hasher {
    /// Creates a new empty SHA-256 hasher.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
        }
    }

    /// Feeds the next chunk of bytes into the hasher.
    pub fn update(&mut self, chunk: &[u8]) {
        self.inner.update(chunk);
    }

    /// Finalizes the hash and returns the 32-byte digest.
    #[must_use]
    pub fn finalize_bytes(self) -> [u8; SHA256_LEN] {
        let digest = self.inner.finalize();
        let mut out = [0u8; SHA256_LEN];
        out.copy_from_slice(digest.as_slice());
        out
    }

    /// Finalizes the hash and returns the digest as lowercase hex.
    #[must_use]
    pub fn finalize_hex(self) -> String {
        crate::hex::encode_hex(&self.finalize_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const SHA256_EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn matches_nist_vectors() {
        assert_eq!(sha256_hex(b"abc"), SHA256_ABC);
        assert_eq!(sha256_hex(b""), SHA256_EMPTY);
    }

    #[test]
    fn streaming_matches_one_shot() {
        let mut hasher = Sha256Hasher::new();
        hasher.update(b"a");
        hasher.update(b"b");
        hasher.update(b"c");
        assert_eq!(hasher.finalize_hex(), SHA256_ABC);
        assert_eq!(Sha256Hasher::new().finalize_hex(), SHA256_EMPTY);
    }
}
