//! Interface/contrato de assinaturas digitais pós-quânticas NIST FIPS 205
//! **SLH-DSA-SHA2-128s** (baseadas em hash sem estado).
//!
//! Etapa 3a: define constantes normativas FIPS 205, tipos de chave e assinaturas
//! de funções com validação prévia de comprimentos e contexto de domínio
//! (`1..=255` bytes). As operações criptográficas retornam
//! [`PqcError::UnsupportedAlgorithm`] de forma *fail-closed* até a Etapa 3b
//! (integração com `fips205`).

use crate::error::{validate_context, PqcError};

/// Tamanho da chave pública SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (32).
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;

/// Tamanho da chave privada SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (64).
pub const SLH_DSA_SHA2_128S_SK_LEN: usize = 64;

/// Tamanho da assinatura SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (7856).
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = 7856;

/// Tamanho da semente determinística SLH-DSA-SHA2-128s em bytes (`3 * n = 48`:
/// `SK.seed || SK.prf || PK.seed`, conforme FIPS 205 com `n = 16`).
pub const SLH_DSA_SHA2_128S_SEED_LEN: usize = 48;

/// Chave pública NIST FIPS 205 SLH-DSA-SHA2-128s validada por comprimento.
#[derive(Clone, PartialEq, Eq)]
pub struct SlhDsaSha2_128sPublicKey {
    bytes: [u8; SLH_DSA_SHA2_128S_PK_LEN],
}

impl core::fmt::Debug for SlhDsaSha2_128sPublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SlhDsaSha2_128sPublicKey")
            .field("len", &SLH_DSA_SHA2_128S_PK_LEN)
            .finish()
    }
}

impl SlhDsaSha2_128sPublicKey {
    /// Decodifica uma chave pública SLH-DSA-SHA2-128s a partir de bytes brutos,
    /// validando o comprimento normativo de 32 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; SLH_DSA_SHA2_128S_PK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidPublicKeyLength {
                    expected: SLH_DSA_SHA2_128S_PK_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self { bytes: arr })
    }

    /// Serializa a chave pública para o formato de bytes FIPS 205.
    pub fn to_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_PK_LEN] {
        self.bytes
    }

    /// Verifica `signature` sobre `message` com o contexto FIPS 205 `context`.
    ///
    /// Valida contexto não vazio (`1..=255` bytes) e comprimento de assinatura
    /// (7856 bytes). Na Etapa 3a, falha fechado com [`PqcError::UnsupportedAlgorithm`].
    pub fn verify(&self, message: &[u8], signature: &[u8], context: &[u8]) -> Result<(), PqcError> {
        validate_context(context)?;
        let _sig_arr: [u8; SLH_DSA_SHA2_128S_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: SLH_DSA_SHA2_128S_SIG_LEN,
                    actual: signature.len(),
                })?;
        let _ = message;
        Err(PqcError::UnsupportedAlgorithm)
    }
}

/// Chave privada NIST FIPS 205 SLH-DSA-SHA2-128s.
///
/// Na Etapa 3b, a representação interna será vinculada ao tipo `PrivateKey`
/// de `fips205` com zeragem automática na queda (`ZeroizeOnDrop`).
pub struct SlhDsaSha2_128sPrivateKey {
    bytes: [u8; SLH_DSA_SHA2_128S_SK_LEN],
}

impl SlhDsaSha2_128sPrivateKey {
    /// Decodifica uma chave privada SLH-DSA-SHA2-128s a partir de bytes brutos,
    /// validando o comprimento normativo de 64 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, PqcError> {
        let arr: [u8; SLH_DSA_SHA2_128S_SK_LEN] =
            bytes
                .try_into()
                .map_err(|_| PqcError::InvalidSecretKeyLength {
                    expected: SLH_DSA_SHA2_128S_SK_LEN,
                    actual: bytes.len(),
                })?;
        Ok(Self { bytes: arr })
    }

    /// Serializa a chave privada para o formato de bytes FIPS 205.
    pub fn to_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_SK_LEN] {
        self.bytes
    }

    /// Deriva a chave pública correspondente a esta chave privada.
    ///
    /// Na Etapa 3a, falha fechado com [`PqcError::UnsupportedAlgorithm`].
    pub fn public_key(&self) -> Result<SlhDsaSha2_128sPublicKey, PqcError> {
        Err(PqcError::UnsupportedAlgorithm)
    }

    /// Assina `message` de forma determinística sob `context` (sem RNG do SO).
    ///
    /// Valida contexto não vazio (`1..=255` bytes). Na Etapa 3a, falha fechado
    /// com [`PqcError::UnsupportedAlgorithm`].
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIG_LEN], PqcError> {
        validate_context(context)?;
        let _ = message;
        Err(PqcError::UnsupportedAlgorithm)
    }

    /// Assina `message` com aleatoriedade do CSPRNG do sistema sob `context`.
    ///
    /// Valida contexto não vazio (`1..=255` bytes). Na Etapa 3a, falha fechado
    /// com [`PqcError::UnsupportedAlgorithm`].
    #[cfg(feature = "sign")]
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIG_LEN], PqcError> {
        validate_context(context)?;
        let _ = message;
        Err(PqcError::UnsupportedAlgorithm)
    }
}

/// Deriva deterministicamente um par de chaves SLH-DSA-SHA2-128s a partir de
/// uma semente de 48 bytes (`SK.seed || SK.prf || PK.seed`).
///
/// Na Etapa 3a, falha fechado com [`PqcError::UnsupportedAlgorithm`].
pub fn keygen_slh_dsa_sha2_128s_from_seed(
    seed: &[u8; SLH_DSA_SHA2_128S_SEED_LEN],
) -> Result<(SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sPrivateKey), PqcError> {
    let _ = seed;
    Err(PqcError::UnsupportedAlgorithm)
}

/// Gera um novo par de chaves SLH-DSA-SHA2-128s usando o CSPRNG do sistema operacional.
///
/// Na Etapa 3a, falha fechado com [`PqcError::UnsupportedAlgorithm`].
#[cfg(feature = "sign")]
pub fn generate_slh_dsa_sha2_128s_keypair(
) -> Result<(SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sPrivateKey), PqcError> {
    Err(PqcError::UnsupportedAlgorithm)
}

/// Verifica uma assinatura NIST FIPS 205 SLH-DSA-SHA2-128s a partir de bytes
/// brutos de chave pública e assinatura, com separação explícita de contexto `context`.
///
/// Valida comprimentos normativos de chave pública (32 bytes) e assinatura
/// (7856 bytes) e contexto não vazio (`1..=255` bytes). Na Etapa 3a, falha
/// fechado com [`PqcError::UnsupportedAlgorithm`].
pub fn verify_slh_dsa_sha2_128s(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    let pk = SlhDsaSha2_128sPublicKey::from_bytes(public_key)?;
    pk.verify(message, signature, context)
}
