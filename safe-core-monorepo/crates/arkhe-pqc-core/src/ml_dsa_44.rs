//! Assinaturas digitais pós-quânticas FIPS 204 **ML-DSA-44** (compatibilidade legada RBB).

use fips204::ml_dsa_44 as inner;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

use crate::error::{validate_context, PqcError};

/// Tamanho da chave pública ML-DSA-44 em bytes (1312).
pub const ML_DSA_44_PK_LEN: usize = inner::PK_LEN;

/// Tamanho da chave privada ML-DSA-44 em bytes (2560).
pub const ML_DSA_44_SK_LEN: usize = inner::SK_LEN;

/// Tamanho da assinatura ML-DSA-44 em bytes (2420).
pub const ML_DSA_44_SIG_LEN: usize = inner::SIG_LEN;

/// Chave pública FIPS 204 ML-DSA-44 validada.
#[derive(Clone)]
pub struct MlDsa44PublicKey {
    inner: inner::PublicKey,
}

impl core::fmt::Debug for MlDsa44PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa44PublicKey")
            .field("len", &ML_DSA_44_PK_LEN)
            .finish()
    }
}

impl MlDsa44PublicKey {
    /// Decodifica e valida uma chave pública ML-DSA-44 a partir de bytes brutos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_DSA_44_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidPublicKeyLength {
                    expected: ML_DSA_44_PK_LEN,
                    actual: bytes.len(),
                })?;
        let inner =
            inner::PublicKey::try_from_bytes(arr).map_err(|_| PqcError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave pública para o formato de bytes FIPS 204.
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_PK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Verifica `signature` sobre `message` com o contexto FIPS 204 `context`.
    pub fn verify(&self, message: &[u8], signature: &[u8], context: &[u8]) -> Result<(), PqcError> {
        validate_context(context)?;
        let sig_arr: [u8; ML_DSA_44_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: ML_DSA_44_SIG_LEN,
                    actual: signature.len(),
                })?;
        if self.inner.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqcError::InvalidSignature)
        }
    }
}

/// Chave privada FIPS 204 ML-DSA-44.
///
/// Herda `ZeroizeOnDrop` diretamente de `fips204::ml_dsa_44::PrivateKey`.
pub struct MlDsa44PrivateKey {
    inner: inner::PrivateKey,
}

impl MlDsa44PrivateKey {
    /// Decodifica e valida uma chave privada ML-DSA-44 a partir de bytes brutos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_DSA_44_SK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidSecretKeyLength {
                    expected: ML_DSA_44_SK_LEN,
                    actual: bytes.len(),
                })?;
        let inner =
            inner::PrivateKey::try_from_bytes(arr).map_err(|_| PqcError::InvalidSecretKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave privada para o formato de bytes FIPS 204.
    pub fn to_bytes(&self) -> [u8; ML_DSA_44_SK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Deriva a chave pública correspondente a esta chave privada.
    pub fn public_key(&self) -> MlDsa44PublicKey {
        MlDsa44PublicKey {
            inner: self.inner.get_public_key(),
        }
    }

    /// Assina `message` de forma determinística (FIPS 204 sem aleatoriedade
    /// adicional, `rnd = [0u8; 32]`) sob `context`. Disponível sem RNG do SO.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_44_SIG_LEN], PqcError> {
        self.sign_with_seed(&[0u8; 32], message, context)
    }

    /// Assina `message` usando a entropia explícita `rnd` (32 bytes) sob `context`.
    /// Disponível sem RNG do SO; rejeita contexto vazio (fail-closed).
    pub fn sign_with_seed(
        &self,
        rnd: &[u8; 32],
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_44_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign_with_seed(rnd, message, context)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// Assina `message` com aleatoriedade do CSPRNG do sistema sob `context`.
    #[cfg(feature = "sign")]
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_44_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign(message, context)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// Deriva deterministicamente um par de chaves ML-DSA-44 a partir de uma semente
/// de 32 bytes (`xi`). Compatível com `wasm32-unknown-unknown` sem RNG do SO.
pub fn keygen_ml_dsa_44_from_seed(seed: &[u8; 32]) -> (MlDsa44PublicKey, MlDsa44PrivateKey) {
    let (pk, sk) = inner::KG::keygen_from_seed(seed);
    (
        MlDsa44PublicKey { inner: pk },
        MlDsa44PrivateKey { inner: sk },
    )
}

/// Gera um novo par de chaves ML-DSA-44 usando o CSPRNG do sistema operacional.
#[cfg(feature = "sign")]
pub fn generate_ml_dsa_44_keypair() -> Result<(MlDsa44PublicKey, MlDsa44PrivateKey), PqcError> {
    let (pk, sk) = inner::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
    Ok((
        MlDsa44PublicKey { inner: pk },
        MlDsa44PrivateKey { inner: sk },
    ))
}

/// Verifica uma assinatura FIPS 204 ML-DSA-44 a partir de bytes brutos de chave
/// pública e assinatura, com separação explícita de contexto `context`.
pub fn verify_ml_dsa_44(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    let pk = MlDsa44PublicKey::from_bytes(public_key)?;
    pk.verify(message, signature, context)
}
