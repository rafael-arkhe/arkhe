//! Assinaturas digitais pós-quânticas FIPS 204 **ML-DSA-87**.

use fips204::ml_dsa_87 as inner;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

use crate::error::PqcError;

fn validate_legacy_context(context: &[u8]) -> Result<(), PqcError> {
    if context.len() > 255 {
        return Err(PqcError::ContextTooLong {
            max: 255,
            actual: context.len(),
        });
    }
    Ok(())
}

/// Tamanho da chave pública ML-DSA-87 em bytes (2592).
pub const ML_DSA_87_PK_LEN: usize = inner::PK_LEN;

/// Tamanho da chave privada ML-DSA-87 em bytes (4896).
pub const ML_DSA_87_SK_LEN: usize = inner::SK_LEN;

/// Tamanho da assinatura ML-DSA-87 em bytes (4627).
pub const ML_DSA_87_SIG_LEN: usize = inner::SIG_LEN;

/// Chave pública FIPS 204 ML-DSA-87 validada.
#[derive(Clone)]
pub struct MlDsa87PublicKey {
    inner: inner::PublicKey,
}

impl core::fmt::Debug for MlDsa87PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa87PublicKey")
            .field("len", &ML_DSA_87_PK_LEN)
            .finish()
    }
}

impl MlDsa87PublicKey {
    /// Decodifica e valida uma chave pública ML-DSA-87 a partir de bytes brutos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_DSA_87_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidPublicKeyLength {
                    expected: ML_DSA_87_PK_LEN,
                    actual: bytes.len(),
                })?;
        let inner =
            inner::PublicKey::try_from_bytes(arr).map_err(|_| PqcError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave pública para o formato de bytes FIPS 204.
    pub fn to_bytes(&self) -> [u8; ML_DSA_87_PK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Verifica `signature` sobre `message` com o contexto FIPS 204 `context`.
    pub fn verify(&self, message: &[u8], signature: &[u8], context: &[u8]) -> Result<(), PqcError> {
        validate_legacy_context(context)?;
        let sig_arr: [u8; ML_DSA_87_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: ML_DSA_87_SIG_LEN,
                    actual: signature.len(),
                })?;
        if self.inner.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqcError::InvalidSignature)
        }
    }
}

/// Chave privada FIPS 204 ML-DSA-87.
///
/// Herda `ZeroizeOnDrop` diretamente de `fips204::ml_dsa_87::PrivateKey`.
pub struct MlDsa87PrivateKey {
    inner: inner::PrivateKey,
}

impl MlDsa87PrivateKey {
    /// Deriva a chave pública correspondente a esta chave privada.
    pub fn public_key(&self) -> MlDsa87PublicKey {
        MlDsa87PublicKey {
            inner: self.inner.get_public_key(),
        }
    }

    /// Assina `message` de forma determinística (`rnd = [0u8; 32]`) sob `context`.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_87_SIG_LEN], PqcError> {
        validate_legacy_context(context)?;
        self.inner
            .try_sign_with_seed(&[0u8; 32], message, context)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// Assina `message` com aleatoriedade do CSPRNG do sistema sob `context`.
    #[cfg(feature = "sign")]
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_87_SIG_LEN], PqcError> {
        validate_legacy_context(context)?;
        self.inner
            .try_sign(message, context)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// Deriva deterministicamente um par de chaves ML-DSA-87 a partir de uma semente
/// de 32 bytes (`xi`).
pub fn keygen_ml_dsa_87_from_seed(seed: &[u8; 32]) -> (MlDsa87PublicKey, MlDsa87PrivateKey) {
    let (pk, sk) = inner::KG::keygen_from_seed(seed);
    (
        MlDsa87PublicKey { inner: pk },
        MlDsa87PrivateKey { inner: sk },
    )
}

/// Gera um novo par de chaves ML-DSA-87 usando o CSPRNG do sistema operacional.
#[cfg(feature = "sign")]
pub fn generate_ml_dsa_87_keypair() -> Result<(MlDsa87PublicKey, MlDsa87PrivateKey), PqcError> {
    let (pk, sk) = inner::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
    Ok((
        MlDsa87PublicKey { inner: pk },
        MlDsa87PrivateKey { inner: sk },
    ))
}

/// Verifica uma assinatura FIPS 204 ML-DSA-87 a partir de bytes brutos de chave
/// pública e assinatura, com separação explícita de contexto `context`.
pub fn verify_ml_dsa_87(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    let pk = MlDsa87PublicKey::from_bytes(public_key)?;
    pk.verify(message, signature, context)
}
