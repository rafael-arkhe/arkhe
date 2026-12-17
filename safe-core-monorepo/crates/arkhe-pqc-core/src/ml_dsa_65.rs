//! Assinaturas digitais pós-quânticas FIPS 204 **ML-DSA-65**.

use fips204::ml_dsa_65 as inner;
use fips204::traits::{KeyGen, SerDes, Signer, Verifier};

use crate::error::{validate_context, PqcError};

/// Tamanho da chave pública ML-DSA-65 em bytes (1952).
pub const ML_DSA_65_PK_LEN: usize = inner::PK_LEN;

/// Tamanho da chave privada ML-DSA-65 em bytes (4032).
pub const ML_DSA_65_SK_LEN: usize = inner::SK_LEN;

/// Tamanho da assinatura ML-DSA-65 em bytes (3309).
pub const ML_DSA_65_SIG_LEN: usize = inner::SIG_LEN;

/// Chave pública FIPS 204 ML-DSA-65 validada.
#[derive(Clone)]
pub struct MlDsa65PublicKey {
    inner: inner::PublicKey,
}

impl core::fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsa65PublicKey")
            .field("len", &ML_DSA_65_PK_LEN)
            .finish()
    }
}

impl MlDsa65PublicKey {
    /// Decodifica e valida uma chave pública ML-DSA-65 a partir de bytes brutos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_DSA_65_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidPublicKeyLength {
                    expected: ML_DSA_65_PK_LEN,
                    actual: bytes.len(),
                })?;
        let inner =
            inner::PublicKey::try_from_bytes(arr).map_err(|_| PqcError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave pública para o formato de bytes FIPS 204.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Verifica `signature` sobre `message` com o contexto FIPS 204 `context`.
    pub fn verify(&self, message: &[u8], signature: &[u8], context: &[u8]) -> Result<(), PqcError> {
        validate_context(context)?;
        let sig_arr: [u8; ML_DSA_65_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: ML_DSA_65_SIG_LEN,
                    actual: signature.len(),
                })?;
        if self.inner.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqcError::InvalidSignature)
        }
    }

    /// Verifica `signature` sobre `message` usando contexto FIPS 204 vazio (`&[]`)
    /// exclusivamente para auditoria de artefatos pré-migração (opt-in via
    /// `legacy-fips204-context-audit`; encerramento em `2027-06-30`,
    /// ticket `ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    pub fn verify_legacy_empty_context(
        &self,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), PqcError> {
        let sig_arr: [u8; ML_DSA_65_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: ML_DSA_65_SIG_LEN,
                    actual: signature.len(),
                })?;
        if self.inner.verify(message, &sig_arr, &[]) {
            Ok(())
        } else {
            Err(PqcError::InvalidSignature)
        }
    }
}

/// Chave privada FIPS 204 ML-DSA-65.
///
/// Herda `ZeroizeOnDrop` diretamente de `fips204::ml_dsa_65::PrivateKey`.
pub struct MlDsa65PrivateKey {
    inner: inner::PrivateKey,
}

impl MlDsa65PrivateKey {
    /// Decodifica e valida uma chave privada ML-DSA-65 a partir de bytes brutos.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; ML_DSA_65_SK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidSecretKeyLength {
                    expected: ML_DSA_65_SK_LEN,
                    actual: bytes.len(),
                })?;
        let inner =
            inner::PrivateKey::try_from_bytes(arr).map_err(|_| PqcError::InvalidSecretKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave privada para o formato de bytes FIPS 204.
    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Deriva a chave pública correspondente a esta chave privada.
    pub fn public_key(&self) -> MlDsa65PublicKey {
        MlDsa65PublicKey {
            inner: self.inner.get_public_key(),
        }
    }

    /// Assina `message` de forma determinística (FIPS 204 sem aleatoriedade
    /// adicional, `rnd = [0u8; 32]`) sob `context`. Disponível sem RNG do SO.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], PqcError> {
        self.sign_with_seed(&[0u8; 32], message, context)
    }

    /// Assina `message` usando a entropia explícita `rnd` (32 bytes) sob `context`.
    /// Disponível sem RNG do SO; rejeita contexto vazio (fail-closed).
    pub fn sign_with_seed(
        &self,
        rnd: &[u8; 32],
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign_with_seed(rnd, message, context)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// Assina `message` de forma determinística sob contexto FIPS 204 vazio (`&[]`)
    /// exclusivamente para fixtures e testes de auditoria legada (opt-in via
    /// `legacy-fips204-context-audit`; encerramento em `2027-06-30`,
    /// ticket `ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    pub fn sign_deterministic_legacy_empty_context(
        &self,
        message: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], PqcError> {
        self.inner
            .try_sign_with_seed(&[0u8; 32], message, &[])
            .map_err(|_| PqcError::SigningFailed)
    }

    /// Assina `message` com aleatoriedade do CSPRNG do sistema sob `context`.
    #[cfg(feature = "sign")]
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; ML_DSA_65_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign(message, context)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// Deriva deterministicamente um par de chaves ML-DSA-65 a partir de uma semente
/// de 32 bytes (`xi`). Compatível com `wasm32-unknown-unknown` sem RNG do SO.
pub fn keygen_ml_dsa_65_from_seed(seed: &[u8; 32]) -> (MlDsa65PublicKey, MlDsa65PrivateKey) {
    let (pk, sk) = inner::KG::keygen_from_seed(seed);
    (
        MlDsa65PublicKey { inner: pk },
        MlDsa65PrivateKey { inner: sk },
    )
}

/// Gera um novo par de chaves ML-DSA-65 usando o CSPRNG do sistema operacional.
#[cfg(feature = "sign")]
pub fn generate_ml_dsa_65_keypair() -> Result<(MlDsa65PublicKey, MlDsa65PrivateKey), PqcError> {
    let (pk, sk) = inner::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
    Ok((
        MlDsa65PublicKey { inner: pk },
        MlDsa65PrivateKey { inner: sk },
    ))
}

/// Verifica uma assinatura FIPS 204 ML-DSA-65 a partir de bytes brutos de chave
/// pública e assinatura, com separação explícita de contexto `context`.
pub fn verify_ml_dsa_65(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    let pk = MlDsa65PublicKey::from_bytes(public_key)?;
    pk.verify(message, signature, context)
}

/// Verifica uma assinatura FIPS 204 ML-DSA-65 legada gerada sob contexto vazio (`&[]`).
///
/// Disponível apenas com a feature opt-in não padrão `legacy-fips204-context-audit`
/// (encerramento em `2027-06-30`, ticket `ARKHE-FIPS204-LEGACY-SUNSET`).
#[cfg(feature = "legacy-fips204-context-audit")]
pub fn verify_ml_dsa_65_legacy_empty_context(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqcError> {
    let pk = MlDsa65PublicKey::from_bytes(public_key)?;
    pk.verify_legacy_empty_context(message, signature)
}
