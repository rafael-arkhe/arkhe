//! FIPS 203 ML-KEM lattice key encapsulation (formerly CRYSTALS-Kyber).

use arkhe_pqc_core::{ml_kem_768_decapsulate, ml_kem_768_encapsulate, MlKem768KeyPair};

#[derive(Debug)]
pub enum KemError {
    InvalidEncoding,
}

impl std::fmt::Display for KemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "quantum kem error")
    }
}

impl std::error::Error for KemError {}

/// A serialized ML-KEM-768 keypair.
pub struct QuantumKem {
    pub decapsulation: Vec<u8>,
    pub encapsulation: Vec<u8>,
}

/// Generate a fresh ML-KEM-768 (decapsulation, encapsulation) keypair.
pub fn generate_kem_keypair() -> QuantumKem {
    let kp = MlKem768KeyPair::generate().expect("ML-KEM-768 keygen with OS CSPRNG");
    QuantumKem {
        decapsulation: kp.decaps_key_bytes().to_vec(),
        encapsulation: kp.encaps_key_bytes().to_vec(),
    }
}

/// Encapsulate a shared secret to the holder of `encapsulation_key`.
/// Returns (ciphertext, shared_secret).
pub fn quantum_encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, Vec<u8>), KemError> {
    let (ct, ss) =
        ml_kem_768_encapsulate(encapsulation_key).map_err(|_| KemError::InvalidEncoding)?;
    Ok((ct.to_vec(), ss.to_vec()))
}

/// Decapsulate the shared secret from `ciphertext` using `decapsulation_key`.
pub fn quantum_decapsulate(
    decapsulation_key: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, KemError> {
    let ss = ml_kem_768_decapsulate(decapsulation_key, ciphertext)
        .map_err(|_| KemError::InvalidEncoding)?;
    Ok(ss.to_vec())
}
