//! FI-W02 — ML-KEM-1024 (FIPS 203) key encapsulation, with HKDF-SHA256
//! derivation of a usable symmetric key from the raw shared secret.
//!
//! The original (fabricated) implementation report stopped at the raw KEM
//! shared secret and never derived a symmetric key from it — this module
//! closes that gap explicitly.

use arkhe_pqc_core::MlKem1024KeyPair;
pub use arkhe_pqc_core::{MlKem1024EncapsKey, ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN};
use hkdf::Hkdf;
use sha2::Sha256;

pub const SYMMETRIC_KEY_LEN: usize = 32;
pub type SymmetricKey = [u8; SYMMETRIC_KEY_LEN];

#[derive(Debug, thiserror::Error)]
pub enum KemError {
    #[error("falha na geração de chaves ML-KEM-1024")]
    Keygen,
    #[error("falha no encapsulamento ML-KEM-1024")]
    Encapsulate,
    #[error("falha no desencapsulamento ML-KEM-1024")]
    Decapsulate,
    #[error("bytes de texto cifrado ou chave malformados")]
    Malformed,
}

/// ML-KEM-1024 keypair delegating to `arkhe-pqc-core`.
pub struct KemKeypair {
    inner: MlKem1024KeyPair,
}

impl KemKeypair {
    pub fn encaps_key(&self) -> &MlKem1024EncapsKey {
        self.inner.encaps_key()
    }

    pub fn encaps_key_bytes(&self) -> [u8; ML_KEM_1024_EK_LEN] {
        self.inner.encaps_key_bytes()
    }
}

/// Generates a fresh ML-KEM-1024 keypair.
pub fn generate_kem_keypair() -> Result<KemKeypair, KemError> {
    let inner = MlKem1024KeyPair::generate().map_err(|_| KemError::Keygen)?;
    Ok(KemKeypair { inner })
}

/// Reconstructs a recipient's ML-KEM-1024 public (encapsulation) key from
/// bytes received over the wire — the counterpart to
/// [`KemKeypair::encaps_key_bytes`].
pub fn encaps_key_from_bytes(
    bytes: [u8; ML_KEM_1024_EK_LEN],
) -> Result<MlKem1024EncapsKey, KemError> {
    MlKem1024EncapsKey::from_array(bytes).map_err(|_| KemError::Malformed)
}

/// Encapsulates against `encaps_key` (the recipient's public key), returning
/// a derived symmetric key and the ciphertext to send to the recipient.
pub fn kem_encapsulate(
    encaps_key: &MlKem1024EncapsKey,
) -> Result<(SymmetricKey, [u8; ML_KEM_1024_CT_LEN]), KemError> {
    let (shared_secret, ciphertext) = encaps_key
        .encapsulate()
        .map_err(|_| KemError::Encapsulate)?;
    let symmetric_key = derive_symmetric_key(&shared_secret);
    Ok((symmetric_key, ciphertext))
}

/// Decapsulates `ciphertext` using the recipient's own keypair, returning
/// the same derived symmetric key [`kem_encapsulate`] produced.
pub fn kem_decapsulate(
    keypair: &KemKeypair,
    ciphertext: &[u8; ML_KEM_1024_CT_LEN],
) -> Result<SymmetricKey, KemError> {
    let shared_secret = keypair
        .inner
        .decapsulate(ciphertext)
        .map_err(|err| match err {
            arkhe_pqc_core::PqcError::InvalidCiphertext
            | arkhe_pqc_core::PqcError::InvalidCiphertextLength { .. } => KemError::Malformed,
            _ => KemError::Decapsulate,
        })?;
    Ok(derive_symmetric_key(&shared_secret))
}

/// HKDF-SHA256 over the raw ML-KEM shared secret — the shared secret itself
/// must not be used directly as a symmetric key without this step.
fn derive_symmetric_key(shared_secret: &[u8]) -> SymmetricKey {
    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut okm = [0u8; SYMMETRIC_KEY_LEN];
    hk.expand(b"arkhe-crypto-pqc/ml-kem-1024/v1", &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encaps_decaps_shared_secret_matches() {
        let keypair = generate_kem_keypair().unwrap();
        let (sender_key, ciphertext) = kem_encapsulate(keypair.encaps_key()).unwrap();
        let receiver_key = kem_decapsulate(&keypair, &ciphertext).unwrap();
        assert_eq!(sender_key, receiver_key);
    }

    #[test]
    fn tampered_ciphertext_yields_different_key() {
        let keypair = generate_kem_keypair().unwrap();
        let (sender_key, mut ciphertext) = kem_encapsulate(keypair.encaps_key()).unwrap();
        ciphertext[0] ^= 0xFF;
        // ML-KEM decapsulation is implicit-rejection: it never errors on a
        // tampered ciphertext, it just derives a different (useless) key.
        let receiver_key = kem_decapsulate(&keypair, &ciphertext).unwrap();
        assert_ne!(sender_key, receiver_key);
    }

    #[test]
    fn encaps_key_survives_a_bytes_roundtrip() {
        let keypair = generate_kem_keypair().unwrap();
        let bytes = keypair.encaps_key_bytes();
        let reconstructed = encaps_key_from_bytes(bytes).unwrap();
        let (sender_key, ciphertext) = kem_encapsulate(&reconstructed).unwrap();
        let receiver_key = kem_decapsulate(&keypair, &ciphertext).unwrap();
        assert_eq!(sender_key, receiver_key);
    }

    #[test]
    fn different_keypairs_derive_different_keys() {
        let keypair_a = generate_kem_keypair().unwrap();
        let keypair_b = generate_kem_keypair().unwrap();
        let (key_a, _) = kem_encapsulate(keypair_a.encaps_key()).unwrap();
        let (key_b, _) = kem_encapsulate(keypair_b.encaps_key()).unwrap();
        assert_ne!(key_a, key_b);
    }
}
