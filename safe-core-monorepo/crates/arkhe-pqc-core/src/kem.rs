//! Encapsulamento de chaves pós-quânticas FIPS 203 (**ML-KEM-768** e **ML-KEM-1024**).

use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use fips203::{ml_kem_1024, ml_kem_768};

use crate::error::PqcError;

// ---------------------------------------------------------------------------
// ML-KEM-768 (consumido por arkhe-monorepo/packages/arkhe-pqc)
// ---------------------------------------------------------------------------

/// Tamanho da chave de encapsulamento ML-KEM-768 em bytes (1184).
pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;

/// Tamanho da chave de desencapsulamento ML-KEM-768 em bytes (2400).
pub const ML_KEM_768_DK_LEN: usize = ml_kem_768::DK_LEN;

/// Tamanho do texto cifrado ML-KEM-768 em bytes (1088).
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;

/// Tamanho do segredo compartilhado ML-KEM-768 em bytes (32).
pub const ML_KEM_768_SS_LEN: usize = 32;

/// Par de chaves FIPS 203 ML-KEM-768.
pub struct MlKem768KeyPair {
    encaps_key: ml_kem_768::EncapsKey,
    decaps_key: ml_kem_768::DecapsKey,
}

impl MlKem768KeyPair {
    /// Gera um novo par de chaves ML-KEM-768 com o CSPRNG do sistema.
    pub fn generate() -> Result<Self, PqcError> {
        let (encaps_key, decaps_key) =
            ml_kem_768::KG::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
        Ok(Self {
            encaps_key,
            decaps_key,
        })
    }

    /// Serializa a chave pública de encapsulamento.
    pub fn encaps_key_bytes(&self) -> [u8; ML_KEM_768_EK_LEN] {
        self.encaps_key.clone().into_bytes()
    }

    /// Serializa a chave privada de desencapsulamento.
    pub fn decaps_key_bytes(&self) -> [u8; ML_KEM_768_DK_LEN] {
        self.decaps_key.clone().into_bytes()
    }
}

/// Encapsula um segredo compartilhado contra a chave pública `encaps_key_bytes` (ML-KEM-768).
///
/// Retorna `(ciphertext, shared_secret)`.
pub fn ml_kem_768_encapsulate(
    encaps_key_bytes: &[u8],
) -> Result<([u8; ML_KEM_768_CT_LEN], [u8; ML_KEM_768_SS_LEN]), PqcError> {
    let ek_arr: [u8; ML_KEM_768_EK_LEN] =
        encaps_key_bytes
            .try_into()
            .map_err(|_| PqcError::InvalidPublicKeyLength {
                expected: ML_KEM_768_EK_LEN,
                actual: encaps_key_bytes.len(),
            })?;
    let ek =
        ml_kem_768::EncapsKey::try_from_bytes(ek_arr).map_err(|_| PqcError::InvalidPublicKey)?;
    let (ss, ct) = ek.try_encaps().map_err(|_| PqcError::EncapsulationFailed)?;
    Ok((ct.into_bytes(), ss.into_bytes()))
}

/// Desencapsula `ciphertext_bytes` usando `decaps_key_bytes` (ML-KEM-768).
pub fn ml_kem_768_decapsulate(
    decaps_key_bytes: &[u8],
    ciphertext_bytes: &[u8],
) -> Result<[u8; ML_KEM_768_SS_LEN], PqcError> {
    let dk_arr: [u8; ML_KEM_768_DK_LEN] =
        decaps_key_bytes
            .try_into()
            .map_err(|_| PqcError::InvalidSecretKeyLength {
                expected: ML_KEM_768_DK_LEN,
                actual: decaps_key_bytes.len(),
            })?;
    let ct_arr: [u8; ML_KEM_768_CT_LEN] =
        ciphertext_bytes
            .try_into()
            .map_err(|_| PqcError::InvalidCiphertextLength {
                expected: ML_KEM_768_CT_LEN,
                actual: ciphertext_bytes.len(),
            })?;
    let dk =
        ml_kem_768::DecapsKey::try_from_bytes(dk_arr).map_err(|_| PqcError::InvalidSecretKey)?;
    let ct =
        ml_kem_768::CipherText::try_from_bytes(ct_arr).map_err(|_| PqcError::InvalidCiphertext)?;
    let ss = dk
        .try_decaps(&ct)
        .map_err(|_| PqcError::DecapsulationFailed)?;
    Ok(ss.into_bytes())
}

// ---------------------------------------------------------------------------
// ML-KEM-1024 (consumido por safe-core-monorepo/crates/arkhe-crypto-pqc)
// ---------------------------------------------------------------------------

/// Tamanho da chave de encapsulamento ML-KEM-1024 em bytes (1568).
pub const ML_KEM_1024_EK_LEN: usize = ml_kem_1024::EK_LEN;

/// Tamanho da chave de desencapsulamento ML-KEM-1024 em bytes (3168).
pub const ML_KEM_1024_DK_LEN: usize = ml_kem_1024::DK_LEN;

/// Tamanho do texto cifrado ML-KEM-1024 em bytes (1568).
pub const ML_KEM_1024_CT_LEN: usize = ml_kem_1024::CT_LEN;

/// Tamanho do segredo compartilhado ML-KEM-1024 em bytes (32).
pub const ML_KEM_1024_SS_LEN: usize = 32;

/// Chave pública de encapsulamento FIPS 203 ML-KEM-1024 validada.
#[derive(Clone)]
pub struct MlKem1024EncapsKey {
    inner: ml_kem_1024::EncapsKey,
}

impl MlKem1024EncapsKey {
    /// Decodifica e valida uma chave de encapsulamento ML-KEM-1024.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_KEM_1024_EK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidPublicKeyLength {
                    expected: ML_KEM_1024_EK_LEN,
                    actual: bytes.len(),
                })?;
        Self::from_array(arr)
    }

    /// Decodifica a partir de um array de tamanho fixo.
    pub fn from_array(bytes: [u8; ML_KEM_1024_EK_LEN]) -> Result<Self, PqcError> {
        let inner = ml_kem_1024::EncapsKey::try_from_bytes(bytes)
            .map_err(|_| PqcError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave de encapsulamento para bytes FIPS 203.
    pub fn to_bytes(&self) -> [u8; ML_KEM_1024_EK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Encapsula um segredo compartilhado contra esta chave pública.
    ///
    /// Retorna `(shared_secret, ciphertext)`.
    pub fn encapsulate(
        &self,
    ) -> Result<([u8; ML_KEM_1024_SS_LEN], [u8; ML_KEM_1024_CT_LEN]), PqcError> {
        let (ss, ct) = self
            .inner
            .try_encaps()
            .map_err(|_| PqcError::EncapsulationFailed)?;
        Ok((ss.into_bytes(), ct.into_bytes()))
    }
}

/// Par de chaves FIPS 203 ML-KEM-1024.
///
/// Herda `ZeroizeOnDrop` diretamente de `fips203::ml_kem_1024::DecapsKey`.
pub struct MlKem1024KeyPair {
    encaps_key: MlKem1024EncapsKey,
    decaps_key: ml_kem_1024::DecapsKey,
}

impl MlKem1024KeyPair {
    /// Gera um novo par de chaves ML-KEM-1024 com o CSPRNG do sistema.
    pub fn generate() -> Result<Self, PqcError> {
        let (encaps_key, decaps_key) =
            ml_kem_1024::KG::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
        Ok(Self {
            encaps_key: MlKem1024EncapsKey { inner: encaps_key },
            decaps_key,
        })
    }

    /// Retorna a chave pública de encapsulamento.
    pub fn encaps_key(&self) -> &MlKem1024EncapsKey {
        &self.encaps_key
    }

    /// Serializa a chave pública de encapsulamento.
    pub fn encaps_key_bytes(&self) -> [u8; ML_KEM_1024_EK_LEN] {
        self.encaps_key.to_bytes()
    }

    /// Desencapsula `ciphertext` usando a chave privada deste par.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; ML_KEM_1024_SS_LEN], PqcError> {
        let ct_arr: [u8; ML_KEM_1024_CT_LEN] =
            ciphertext
                .try_into()
                .map_err(|_| PqcError::InvalidCiphertextLength {
                    expected: ML_KEM_1024_CT_LEN,
                    actual: ciphertext.len(),
                })?;
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
            .map_err(|_| PqcError::InvalidCiphertext)?;
        let ss = self
            .decaps_key
            .try_decaps(&ct)
            .map_err(|_| PqcError::DecapsulationFailed)?;
        Ok(ss.into_bytes())
    }
}
