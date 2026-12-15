//! Assinaturas digitais pós-quânticas NIST FIPS 205 **SLH-DSA-SHA2-128s**
//! (baseadas em hash sem estado) sobre `fips205`.
//!
//! Todas as operações de assinatura e verificação exigem contexto de domínio
//! não vazio (`1..=255` bytes, via [`validate_context`]). A derivação
//! determinística de chaves, a assinatura determinística (`hedged = false`) e
//! a verificação compilam em `#![no_std]` / `wasm32-unknown-unknown` sem RNG
//! do sistema operacional.

use core::num::NonZeroU32;

use fips205::slh_dsa_sha2_128s as inner;
use fips205::traits::{KeyGen, SerDes, Signer, Verifier};
use rand_core::{CryptoRng, Error as RngError, RngCore};

use crate::error::{validate_context, PqcError};

/// Tamanho da chave pública SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (32).
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = inner::PK_LEN;

/// Tamanho da chave privada SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (64).
pub const SLH_DSA_SHA2_128S_SK_LEN: usize = inner::SK_LEN;

/// Tamanho da assinatura SLH-DSA-SHA2-128s em bytes conforme NIST FIPS 205 (7856).
pub const SLH_DSA_SHA2_128S_SIG_LEN: usize = inner::SIG_LEN;

/// Tamanho da semente determinística SLH-DSA-SHA2-128s em bytes (`3 * n = 48`:
/// `SK.seed || SK.prf || PK.seed`, conforme FIPS 205 com `n = 16`).
pub const SLH_DSA_SHA2_128S_SEED_LEN: usize = 3 * inner::N;

/// RNG fail-closed usado exclusivamente na assinatura determinística (`hedged = false`),
/// em que `fips205` nunca consulta o gerador (usa `opt_rand = PK.seed` conforme FIPS 205).
struct DeterministicNoopRng;

impl RngCore for DeterministicNoopRng {
    fn next_u32(&mut self) -> u32 {
        0
    }

    fn next_u64(&mut self) -> u64 {
        0
    }

    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        unreachable!("DeterministicNoopRng não deve ser consultado em assinatura determinística")
    }

    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), RngError> {
        Err(RngError::from(NonZeroU32::MIN))
    }
}

impl CryptoRng for DeterministicNoopRng {}

/// Chave pública NIST FIPS 205 SLH-DSA-SHA2-128s validada.
#[derive(Clone)]
pub struct SlhDsaSha2_128sPublicKey {
    inner: inner::PublicKey,
}

impl PartialEq for SlhDsaSha2_128sPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for SlhDsaSha2_128sPublicKey {}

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
        let inner =
            inner::PublicKey::try_from_bytes(&arr).map_err(|_| PqcError::InvalidPublicKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave pública para o formato de bytes FIPS 205.
    pub fn to_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_PK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Verifica `signature` sobre `message` com o contexto FIPS 205 `context`.
    ///
    /// Exige contexto não vazio (`1..=255` bytes) e assinatura de 7856 bytes.
    pub fn verify(&self, message: &[u8], signature: &[u8], context: &[u8]) -> Result<(), PqcError> {
        validate_context(context)?;
        let sig_arr: [u8; SLH_DSA_SHA2_128S_SIG_LEN] =
            signature
                .try_into()
                .map_err(|_| PqcError::InvalidSignatureLength {
                    expected: SLH_DSA_SHA2_128S_SIG_LEN,
                    actual: signature.len(),
                })?;
        if self.inner.verify(message, &sig_arr, context) {
            Ok(())
        } else {
            Err(PqcError::InvalidSignature)
        }
    }
}

/// Chave privada NIST FIPS 205 SLH-DSA-SHA2-128s.
///
/// Herda `ZeroizeOnDrop` diretamente de `fips205::slh_dsa_sha2_128s::PrivateKey`.
pub struct SlhDsaSha2_128sPrivateKey {
    inner: inner::PrivateKey,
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
        let inner =
            inner::PrivateKey::try_from_bytes(&arr).map_err(|_| PqcError::InvalidSecretKey)?;
        Ok(Self { inner })
    }

    /// Serializa a chave privada para o formato de bytes FIPS 205.
    pub fn to_bytes(&self) -> [u8; SLH_DSA_SHA2_128S_SK_LEN] {
        self.inner.clone().into_bytes()
    }

    /// Deriva a chave pública correspondente a esta chave privada.
    pub fn public_key(&self) -> Result<SlhDsaSha2_128sPublicKey, PqcError> {
        Ok(SlhDsaSha2_128sPublicKey {
            inner: self.inner.get_public_key(),
        })
    }

    /// Assina `message` de forma determinística sob `context` (`hedged = false`,
    /// FIPS 205 sem aleatoriedade adicional). Disponível sem RNG do SO.
    pub fn sign_deterministic(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign_with_rng(&mut DeterministicNoopRng, message, context, false)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// Assina `message` com aleatoriedade do CSPRNG do sistema (`hedged = true`)
    /// sob `context`.
    #[cfg(feature = "sign")]
    pub fn sign(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<[u8; SLH_DSA_SHA2_128S_SIG_LEN], PqcError> {
        validate_context(context)?;
        self.inner
            .try_sign(message, context, true)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// Deriva deterministicamente um par de chaves SLH-DSA-SHA2-128s a partir de
/// uma semente de 48 bytes (`SK.seed || SK.prf || PK.seed`, `n = 16`).
///
/// Compatível com `#![no_std]` / `wasm32-unknown-unknown` sem RNG do SO.
pub fn keygen_slh_dsa_sha2_128s_from_seed(
    seed: &[u8; SLH_DSA_SHA2_128S_SEED_LEN],
) -> Result<(SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sPrivateKey), PqcError> {
    let sk_seed: &[u8; inner::N] = seed[..inner::N]
        .try_into()
        .map_err(|_| PqcError::KeygenFailed)?;
    let sk_prf: &[u8; inner::N] = seed[inner::N..2 * inner::N]
        .try_into()
        .map_err(|_| PqcError::KeygenFailed)?;
    let pk_seed: &[u8; inner::N] = seed[2 * inner::N..3 * inner::N]
        .try_into()
        .map_err(|_| PqcError::KeygenFailed)?;

    let (pk, sk) = inner::KG::keygen_with_seeds::<{ inner::N }>(sk_seed, sk_prf, pk_seed);
    Ok((
        SlhDsaSha2_128sPublicKey { inner: pk },
        SlhDsaSha2_128sPrivateKey { inner: sk },
    ))
}

/// Gera um novo par de chaves SLH-DSA-SHA2-128s usando o CSPRNG do sistema operacional.
#[cfg(feature = "sign")]
pub fn generate_slh_dsa_sha2_128s_keypair(
) -> Result<(SlhDsaSha2_128sPublicKey, SlhDsaSha2_128sPrivateKey), PqcError> {
    let (pk, sk) = inner::try_keygen().map_err(|_| PqcError::KeygenFailed)?;
    Ok((
        SlhDsaSha2_128sPublicKey { inner: pk },
        SlhDsaSha2_128sPrivateKey { inner: sk },
    ))
}

/// Verifica uma assinatura NIST FIPS 205 SLH-DSA-SHA2-128s a partir de bytes
/// brutos de chave pública e assinatura, com separação explícita de contexto `context`.
///
/// Valida comprimentos normativos de chave pública (32 bytes) e assinatura
/// (7856 bytes) e contexto não vazio (`1..=255` bytes).
pub fn verify_slh_dsa_sha2_128s(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    let pk = SlhDsaSha2_128sPublicKey::from_bytes(public_key)?;
    pk.verify(message, signature, context)
}
