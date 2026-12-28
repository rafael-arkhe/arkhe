//! Deterministic ML-DSA-65 (FIPS 204) demo keypair and signing helpers
//! compatible with `wasm32-unknown-unknown`, backed by `arkhe-pqc-core`.
//!
//! Signature verification and public key parsing live in
//! `arkhe_verify_primitives::signature` (delegating to `arkhe-pqc-core`) and
//! are exposed via [`crate::signature`].

use arkhe_pqc_core::{
    keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey, MlDsa65PublicKey, PqcError,
    ML_DSA_65_PK_LEN as CORE_ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN as CORE_ML_DSA_65_SIG_LEN,
    ML_DSA_65_SK_LEN as CORE_ML_DSA_65_SK_LEN,
};
use arkhe_verify_primitives::signature::{
    Fips204Context, FIPS204_CTX_AFIR_V2, FIPS204_CTX_HYBRID_PQC_V1,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::encoding::{decode_fixed_hex, decode_hex, encode_hex, TrustRoot};
use crate::error::VerifyError;
use crate::hash::{blake3_domain, ct_eq_digest, sha256_hex, BLAKE3_LEN, SHA256_LEN};

/// Separador de domínio canônico para o digest determinístico do [`FormalToolchainManifest`].
pub const FORMAL_TOOLCHAIN_MANIFEST_DOMAIN: &[u8] = b"arkhe-formal-toolchain-manifest/v1";

/// Erros fail-closed de validação do manifesto da toolchain formal
/// (`lean-toolchain` + `lake-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FormalToolchainError {
    /// Campo `lean_toolchain` ausente, não-UTF-8 ou vazio após normalização.
    #[error("campo `lean_toolchain` ausente ou vazio no manifesto da toolchain formal")]
    MissingLeanToolchain,

    /// Campo `lean_toolchain_sha256` ausente ou vazio.
    #[error("campo `lean_toolchain_sha256` ausente ou vazio no manifesto da toolchain formal")]
    MissingLeanToolchainSha256,

    /// Campo `lake_manifest_sha256` ausente ou vazio.
    #[error("campo `lake_manifest_sha256` ausente ou vazio no manifesto da toolchain formal")]
    MissingLakeManifestSha256,

    /// Digest hexadecimal malformado (não é hex válido de 32 bytes / 64 caracteres).
    #[error("digest inválido no campo `{field}`: {detail}")]
    InvalidDigest {
        /// Nome do campo com digest inválido.
        field: &'static str,
        /// Detalhe do erro de decodificação hexadecimal.
        detail: String,
    },

    /// O identificador `lean_toolchain` do manifesto diverge do esperado.
    #[error("divergência em `lean_toolchain`: esperado `{expected}`, recebido `{actual}`")]
    LeanToolchainMismatch {
        /// Identificador esperado.
        expected: String,
        /// Identificador recebido.
        actual: String,
    },

    /// O digest `lean_toolchain_sha256` do manifesto diverge do esperado.
    #[error("divergência em `lean_toolchain_sha256`: esperado `{expected}`, recebido `{actual}`")]
    LeanToolchainDigestMismatch {
        /// Digest SHA-256 esperado (hex minúsculo).
        expected: String,
        /// Digest SHA-256 recebido (hex minúsculo).
        actual: String,
    },

    /// O digest `lake_manifest_sha256` do manifesto diverge do esperado.
    #[error("divergência em `lake_manifest_sha256`: esperado `{expected}`, recebido `{actual}`")]
    LakeManifestDigestMismatch {
        /// Digest SHA-256 esperado (hex minúsculo).
        expected: String,
        /// Digest SHA-256 recebido (hex minúsculo).
        actual: String,
    },

    /// O digest canônico declarado no recibo diverge do digest recalculado.
    #[error(
        "divergência no digest canônico da toolchain formal: esperado `{expected}`, recebido `{actual}`"
    )]
    CanonicalDigestMismatch {
        /// Digest canônico esperado (hex minúsculo).
        expected: String,
        /// Digest canônico recebido (hex minúsculo).
        actual: String,
    },

    /// Falha na verificação criptográfica ML-DSA-65 (FIPS 204) ou chave fora do trust root.
    #[error("falha na verificação criptográfica ML-DSA-65 do recibo formal: {0}")]
    InvalidSignature(VerifyError),
}

impl FormalToolchainError {
    /// Retorna o código estruturado e estável deste erro de validação.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            FormalToolchainError::MissingLeanToolchain => "FORMAL_TOOLCHAIN_MISSING_LEAN_TOOLCHAIN",
            FormalToolchainError::MissingLeanToolchainSha256 => {
                "FORMAL_TOOLCHAIN_MISSING_LEAN_TOOLCHAIN_SHA256"
            }
            FormalToolchainError::MissingLakeManifestSha256 => {
                "FORMAL_TOOLCHAIN_MISSING_LAKE_MANIFEST_SHA256"
            }
            FormalToolchainError::InvalidDigest { .. } => "FORMAL_TOOLCHAIN_INVALID_DIGEST",
            FormalToolchainError::LeanToolchainMismatch { .. } => {
                "FORMAL_TOOLCHAIN_VERSION_MISMATCH"
            }
            FormalToolchainError::LeanToolchainDigestMismatch { .. } => {
                "FORMAL_TOOLCHAIN_LEAN_DIGEST_MISMATCH"
            }
            FormalToolchainError::LakeManifestDigestMismatch { .. } => {
                "FORMAL_TOOLCHAIN_LAKE_MANIFEST_DIGEST_MISMATCH"
            }
            FormalToolchainError::CanonicalDigestMismatch { .. } => {
                "FORMAL_TOOLCHAIN_CANONICAL_DIGEST_MISMATCH"
            }
            FormalToolchainError::InvalidSignature(_) => "FORMAL_TOOLCHAIN_INVALID_SIGNATURE",
        }
    }
}

/// Manifesto determinístico da toolchain formal (`lean-toolchain` + `lake-manifest.json`)
/// exposto e validado em modo fail-closed pelo verificador `arkhe-verify-wasm` para
/// replicação independente por terceiros.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalToolchainManifest {
    /// Identificador da versão Lean declarada em `lean-toolchain` (ex.: `"leanprover/lean4:v4.32.0"`).
    pub lean_toolchain: String,
    /// Digest SHA-256 em hex (64 caracteres) dos bytes canônicos de `lean-toolchain`.
    pub lean_toolchain_sha256: String,
    /// Digest SHA-256 em hex (64 caracteres) dos bytes canônicos de `lake-manifest.json`.
    pub lake_manifest_sha256: String,
}

fn decode_manifest_digest(
    raw: &str,
    field: &'static str,
    missing_err: FormalToolchainError,
) -> Result<[u8; SHA256_LEN], FormalToolchainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(missing_err);
    }
    decode_fixed_hex::<SHA256_LEN>(trimmed).map_err(|err| FormalToolchainError::InvalidDigest {
        field,
        detail: err.to_string(),
    })
}

impl FormalToolchainManifest {
    /// Constrói um [`FormalToolchainManifest`] diretamente a partir dos bytes brutos
    /// de `lean-toolchain` e `lake-manifest.json`, calculando os digests SHA-256.
    pub fn from_artifacts(
        lean_toolchain_bytes: &[u8],
        lake_manifest_bytes: &[u8],
    ) -> Result<Self, FormalToolchainError> {
        let lean_toolchain = std::str::from_utf8(lean_toolchain_bytes)
            .map_err(|_| FormalToolchainError::MissingLeanToolchain)?
            .trim()
            .to_string();
        if lean_toolchain.is_empty() {
            return Err(FormalToolchainError::MissingLeanToolchain);
        }
        if lake_manifest_bytes.is_empty() {
            return Err(FormalToolchainError::MissingLakeManifestSha256);
        }

        Ok(Self {
            lean_toolchain,
            lean_toolchain_sha256: sha256_hex(lean_toolchain_bytes),
            lake_manifest_sha256: sha256_hex(lake_manifest_bytes),
        })
    }

    fn validated_parts(
        &self,
    ) -> Result<(&str, [u8; SHA256_LEN], [u8; SHA256_LEN]), FormalToolchainError> {
        let lean_toolchain = self.lean_toolchain.trim();
        if lean_toolchain.is_empty() {
            return Err(FormalToolchainError::MissingLeanToolchain);
        }
        let lean_sha = decode_manifest_digest(
            &self.lean_toolchain_sha256,
            "lean_toolchain_sha256",
            FormalToolchainError::MissingLeanToolchainSha256,
        )?;
        let lake_sha = decode_manifest_digest(
            &self.lake_manifest_sha256,
            "lake_manifest_sha256",
            FormalToolchainError::MissingLakeManifestSha256,
        )?;
        Ok((lean_toolchain, lean_sha, lake_sha))
    }

    /// Valida em modo fail-closed que todos os campos obrigatórios do manifesto estão
    /// presentes e bem formados (digests SHA-256 de 32 bytes em hex).
    pub fn validate(&self) -> Result<(), FormalToolchainError> {
        let _ = self.validated_parts()?;
        Ok(())
    }

    /// Calcula o digest canônico determinístico (BLAKE3, 32 bytes) compatível com
    /// `wasm32-unknown-unknown` a partir dos campos validados do manifesto.
    pub fn canonical_digest(&self) -> Result<[u8; BLAKE3_LEN], FormalToolchainError> {
        let (lean_toolchain, lean_sha, lake_sha) = self.validated_parts()?;
        let lean_bytes = lean_toolchain.as_bytes();
        let mut hasher = blake3::Hasher::new();
        hasher.update(FORMAL_TOOLCHAIN_MANIFEST_DOMAIN);
        hasher.update(&(lean_bytes.len() as u64).to_be_bytes());
        hasher.update(lean_bytes);
        hasher.update(&lean_sha);
        hasher.update(&lake_sha);
        Ok(*hasher.finalize().as_bytes())
    }

    /// Calcula o digest canônico determinístico em hexadecimal minúsculo (64 caracteres).
    pub fn canonical_digest_hex(&self) -> Result<String, FormalToolchainError> {
        Ok(encode_hex(&self.canonical_digest()?))
    }

    /// Valida em modo fail-closed que este manifesto confere integralmente com `expected`
    /// (`lean_toolchain`, `lean_toolchain_sha256`, `lake_manifest_sha256` e `canonical_digest`).
    pub fn verify_against(
        &self,
        expected: &Self,
    ) -> Result<[u8; BLAKE3_LEN], FormalToolchainError> {
        let (actual_lean, actual_lean_sha, actual_lake_sha) = self.validated_parts()?;
        let (expected_lean, expected_lean_sha, expected_lake_sha) = expected.validated_parts()?;

        if actual_lean != expected_lean {
            return Err(FormalToolchainError::LeanToolchainMismatch {
                expected: expected_lean.to_string(),
                actual: actual_lean.to_string(),
            });
        }
        if !ct_eq_digest(&actual_lean_sha, &expected_lean_sha) {
            return Err(FormalToolchainError::LeanToolchainDigestMismatch {
                expected: encode_hex(&expected_lean_sha),
                actual: encode_hex(&actual_lean_sha),
            });
        }
        if !ct_eq_digest(&actual_lake_sha, &expected_lake_sha) {
            return Err(FormalToolchainError::LakeManifestDigestMismatch {
                expected: encode_hex(&expected_lake_sha),
                actual: encode_hex(&actual_lake_sha),
            });
        }

        let actual_digest = self.canonical_digest()?;
        let expected_digest = expected.canonical_digest()?;
        if !ct_eq_digest(&actual_digest, &expected_digest) {
            return Err(FormalToolchainError::CanonicalDigestMismatch {
                expected: encode_hex(&expected_digest),
                actual: encode_hex(&actual_digest),
            });
        }

        Ok(actual_digest)
    }

    /// Valida em modo fail-closed este manifesto contra os bytes brutos de
    /// `lean-toolchain` e `lake-manifest.json`.
    pub fn verify_against_artifacts(
        &self,
        lean_toolchain_bytes: &[u8],
        lake_manifest_bytes: &[u8],
    ) -> Result<[u8; BLAKE3_LEN], FormalToolchainError> {
        let expected = Self::from_artifacts(lean_toolchain_bytes, lake_manifest_bytes)?;
        self.verify_against(&expected)
    }
}

/// Recibo verificável de assinatura ML-DSA-65 (FIPS 204) vinculado em modo fail-closed
/// ao manifesto determinístico da toolchain formal ([`FormalToolchainManifest`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormalToolchainReceipt {
    /// Mensagem (ou digest de prova/artefato) coberta pela assinatura, em hex.
    pub message_hex: String,
    /// Manifesto determinístico da toolchain formal (`lean-toolchain` + `lake-manifest.json`).
    pub formal_toolchain: FormalToolchainManifest,
    /// Digest canônico declarado (BLAKE3 em hex, 64 caracteres) de `formal_toolchain`.
    pub toolchain_digest_hex: String,
    /// Chave pública ML-DSA-65 do signatário (1952 bytes em hex).
    pub signer_public_key_hex: String,
    /// Assinatura ML-DSA-65 (FIPS 204, 3309 bytes em hex) sobre o payload canônico vinculado.
    pub signature_hex: String,
}

impl FormalToolchainReceipt {
    /// Verifica em modo fail-closed o manifesto formal contra `expected`, o digest canônico
    /// declarado, a autorização do signatário em `trust_root` e a assinatura ML-DSA-65 (FIPS 204).
    pub fn verify(
        &self,
        expected: &FormalToolchainManifest,
        trust_root: &TrustRoot,
    ) -> Result<[u8; BLAKE3_LEN], FormalToolchainError> {
        let computed_digest = self.formal_toolchain.verify_against(expected)?;
        let declared_digest = decode_fixed_hex::<BLAKE3_LEN>(self.toolchain_digest_hex.trim())
            .map_err(|err| FormalToolchainError::InvalidDigest {
                field: "toolchain_digest_hex",
                detail: err.to_string(),
            })?;

        if !ct_eq_digest(&computed_digest, &declared_digest) {
            return Err(FormalToolchainError::CanonicalDigestMismatch {
                expected: encode_hex(&computed_digest),
                actual: encode_hex(&declared_digest),
            });
        }

        let message =
            decode_hex(self.message_hex.trim()).map_err(FormalToolchainError::InvalidSignature)?;
        let pk_bytes = decode_fixed_hex::<ML_DSA_65_PK_LEN>(self.signer_public_key_hex.trim())
            .map_err(FormalToolchainError::InvalidSignature)?;
        if !trust_root.contains_ml_dsa_65(&pk_bytes) {
            return Err(FormalToolchainError::InvalidSignature(
                VerifyError::UntrustedKey,
            ));
        }

        let signature = decode_fixed_hex::<ML_DSA_65_SIG_LEN>(self.signature_hex.trim())
            .map_err(FormalToolchainError::InvalidSignature)?;
        let signing_payload = formal_toolchain_signing_payload(&message, &self.formal_toolchain)?;
        verify_mldsa65_inner_with_context(
            &signing_payload,
            &signature,
            &pk_bytes,
            AFIR_RECEIPT_CONTEXT,
        )
        .map_err(FormalToolchainError::InvalidSignature)?;

        Ok(computed_digest)
    }
}

/// Constrói o payload canônico com separação de domínio vinculando `message` ao
/// `canonical_digest()` de `manifest` para assinatura e verificação ML-DSA-65 (FIPS 204).
pub fn formal_toolchain_signing_payload(
    message: &[u8],
    manifest: &FormalToolchainManifest,
) -> Result<Vec<u8>, FormalToolchainError> {
    let digest = manifest.canonical_digest()?;
    let mut payload =
        Vec::with_capacity(FORMAL_TOOLCHAIN_MANIFEST_DOMAIN.len() + BLAKE3_LEN + 8 + message.len());
    payload.extend_from_slice(FORMAL_TOOLCHAIN_MANIFEST_DOMAIN);
    payload.extend_from_slice(&digest);
    payload.extend_from_slice(&(message.len() as u64).to_be_bytes());
    payload.extend_from_slice(message);
    Ok(payload)
}

/// Verifica um [`FormalToolchainReceipt`] contra o manifesto esperado e o `trust_root`
/// em modo fail-closed.
pub fn verify_mldsa65_formal_toolchain_receipt(
    receipt: &FormalToolchainReceipt,
    expected: &FormalToolchainManifest,
    trust_root: &TrustRoot,
) -> Result<[u8; BLAKE3_LEN], FormalToolchainError> {
    receipt.verify(expected, trust_root)
}

/// ML-DSA-65 public key length in bytes (FIPS 204).
pub const ML_DSA_65_PK_LEN: usize = CORE_ML_DSA_65_PK_LEN;

/// ML-DSA-65 private key length in bytes (FIPS 204).
pub const ML_DSA_65_SK_LEN: usize = CORE_ML_DSA_65_SK_LEN;

/// ML-DSA-65 signature length in bytes (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = CORE_ML_DSA_65_SIG_LEN;

/// Contexto canônico não vazio de separação de domínio FIPS 204 importado
/// do registro em `arkhe-verify-primitives` para assinaturas híbridas/manifesto.
pub const ML_DSA_CONTEXT: &[u8] = FIPS204_CTX_HYBRID_PQC_V1;

/// Contexto canônico não vazio FIPS 204 para recibos AFiR v2.
pub const AFIR_RECEIPT_CONTEXT: &[u8] = FIPS204_CTX_AFIR_V2;

/// Política de verificação de contexto FIPS 204.
///
/// O padrão é [`ContextPolicy::Strict`], que exige exclusivamente o contexto
/// canônico registrado sem qualquer fallback legado.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContextPolicy {
    /// Modo estrito fail-closed (padrão): aceita apenas o contexto canônico esperado.
    #[default]
    Strict,
    /// Modo de auditoria legada (opt-in via feature `legacy-fips204-context-audit`).
    /// Permite fallback controlado para recibos AFiR pré-migração assinados sob
    /// `FIPS204_CTX_HYBRID_PQC_V1`, emitindo diagnóstico estruturado de descontinuação.
    /// Sunset: 2027-06-30 (ticket: `ARKHE-FIPS204-LEGACY-SUNSET`).
    #[cfg(feature = "legacy-fips204-context-audit")]
    LegacyAudit,
}

/// Decodes and validates an ML-DSA-65 public key from raw bytes.
pub fn parse_mldsa65_public_key(bytes: &[u8]) -> Result<MlDsa65PublicKey, VerifyError> {
    MlDsa65PublicKey::from_bytes(bytes).map_err(|err| match err {
        PqcError::InvalidPublicKeyLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
        _ => VerifyError::InvalidPublicKey,
    })
}

/// Decodes and validates an ML-DSA-65 private key from raw bytes (FIPS 204).
pub fn parse_mldsa65_private_key(bytes: &[u8]) -> Result<MlDsa65PrivateKey, VerifyError> {
    MlDsa65PrivateKey::from_bytes(bytes).map_err(|err| match err {
        PqcError::InvalidSecretKeyLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
        _ => VerifyError::InvalidOvb("chave privada ML-DSA-65 inválida".to_string()),
    })
}

/// Decodes an ML-DSA-65 private key from either raw FIPS 204 bytes (`4032` bytes)
/// or a UTF-8 hex string (with optional leading/trailing whitespace and `0x` prefix),
/// returning `(pk_bytes, sk)`.
pub fn parse_mldsa65_private_key_bytes_or_hex(
    input: &[u8],
) -> Result<([u8; ML_DSA_65_PK_LEN], MlDsa65PrivateKey), VerifyError> {
    if input.len() == ML_DSA_65_SK_LEN {
        let sk = parse_mldsa65_private_key(input)?;
        return Ok((mldsa65_public_key_bytes(&sk), sk));
    }

    let as_str = std::str::from_utf8(input).map_err(|_| VerifyError::WrongLength {
        expected: ML_DSA_65_SK_LEN,
        actual: input.len(),
    })?;
    let trimmed = as_str.trim();
    let decoded = decode_fixed_hex::<ML_DSA_65_SK_LEN>(trimmed)?;
    let sk = parse_mldsa65_private_key(&decoded)?;
    Ok((mldsa65_public_key_bytes(&sk), sk))
}

/// Generates a fresh random ML-DSA-65 keypair `(pk_bytes, sk_bytes)` using the
/// platform CSPRNG.
#[cfg(not(target_arch = "wasm32"))]
pub fn generate_mldsa65_keypair(
) -> Result<([u8; ML_DSA_65_PK_LEN], [u8; ML_DSA_65_SK_LEN]), VerifyError> {
    let (pk, sk) = arkhe_pqc_core::generate_ml_dsa_65_keypair().map_err(|_| {
        VerifyError::InvalidOvb("falha ao gerar par de chaves ML-DSA-65".to_string())
    })?;
    Ok((pk.to_bytes(), sk.to_bytes()))
}

/// Derives the raw ML-DSA-65 public key bytes from a parsed private key.
#[must_use]
pub fn mldsa65_public_key_bytes(sk: &MlDsa65PrivateKey) -> [u8; ML_DSA_65_PK_LEN] {
    sk.public_key().to_bytes()
}

/// Verifies an ML-DSA-65 signature over `message` against an already-parsed
/// public key using an explicit non-empty FIPS 204 `context`.
pub fn verify_mldsa65_with_parsed_key_and_context(
    message: &[u8],
    signature_bytes: &[u8],
    pk: &MlDsa65PublicKey,
    context: &[u8],
) -> Result<(), VerifyError> {
    if context.is_empty() {
        return Err(VerifyError::InvalidSignature);
    }
    pk.verify(message, signature_bytes, context)
        .map_err(|err| match err {
            PqcError::InvalidSignatureLength { expected, actual } => {
                VerifyError::WrongLength { expected, actual }
            }
            _ => VerifyError::InvalidSignature,
        })
}

/// Verifies an ML-DSA-65 signature over `message` against an already-parsed
/// public key, avoiding repeated key deserialization across receipts.
pub fn verify_mldsa65_with_parsed_key(
    message: &[u8],
    signature_bytes: &[u8],
    pk: &MlDsa65PublicKey,
) -> Result<(), VerifyError> {
    verify_mldsa65_with_parsed_key_and_context(message, signature_bytes, pk, ML_DSA_CONTEXT)
}

/// Verifies an ML-DSA-65 signature over `message` against `public_key_bytes`
/// using an explicit non-empty FIPS 204 `context`.
pub fn verify_mldsa65_inner_with_context(
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    let pk = parse_mldsa65_public_key(public_key_bytes)?;
    verify_mldsa65_with_parsed_key_and_context(message, signature_bytes, &pk, context)
}

/// Verifies an ML-DSA-65 signature over `message` against `public_key_bytes`.
pub fn verify_mldsa65_inner(
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), VerifyError> {
    verify_mldsa65_inner_with_context(message, signature_bytes, public_key_bytes, ML_DSA_CONTEXT)
}

/// Deterministically derives an ML-DSA-65 keypair `(pk_bytes, sk)` from a
/// 64-bit seed. Useful for reproducible demo `.ovb` bundles and tests.
pub fn deterministic_mldsa65_keypair(seed: u64) -> ([u8; ML_DSA_65_PK_LEN], MlDsa65PrivateKey) {
    let xi = blake3_domain(b"arkhe-mldsa65-keygen/v2", &seed.to_le_bytes());
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&xi);
    (pk.to_bytes(), sk)
}

/// Deterministically derives raw ML-DSA-65 private key bytes from a 64-bit seed.
#[must_use]
pub fn deterministic_mldsa65_secret_key_bytes(seed: u64) -> [u8; ML_DSA_65_SK_LEN] {
    let (_, sk) = deterministic_mldsa65_keypair(seed);
    sk.to_bytes()
}

/// Signs `message` with an ML-DSA-65 private key using deterministic FIPS 204
/// signing (`rnd = [0u8; 32]`) and an explicit non-empty `context`.
pub fn sign_mldsa65_with_private_key_and_context(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    if context.is_empty() {
        return Err(VerifyError::InvalidSignature);
    }
    sk.sign_deterministic(message, context)
        .map_err(|_| VerifyError::InvalidSignature)
}

/// Signs `message` with an ML-DSA-65 private key using deterministic FIPS 204
/// signing (`rnd = [0u8; 32]`) under an explicit registered [`Fips204Context`].
pub fn sign_mldsa65_with_private_key(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: Fips204Context,
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    sign_mldsa65_with_private_key_and_context(sk, message, context.as_bytes())
}

/// Deterministically signs `message` with an ML-DSA-65 private key using
/// hedged-free FIPS 204 signing (`rnd = [0u8; 32]`) and an explicit non-empty `context`.
pub fn deterministic_mldsa65_sign_with_context(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    sign_mldsa65_with_private_key_and_context(sk, message, context)
}

/// Deterministically signs `message` with an ML-DSA-65 private key using
/// hedged-free FIPS 204 signing (`rnd = [0u8; 32]`) under an explicit
/// registered [`Fips204Context`].
pub fn deterministic_mldsa65_sign(
    sk: &MlDsa65PrivateKey,
    message: &[u8],
    context: Fips204Context,
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    sign_mldsa65_with_private_key(sk, message, context)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_arch = "wasm32"))]
    use crate::encoding::encode_hex;
    use crate::signature::verify_ml_dsa_65_with_key;

    #[test]
    fn mldsa65_roundtrip_and_tamper_rejection() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SK_LEN, 4032);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);

        let (pk, sk) = deterministic_mldsa65_keypair(42);
        let msg = b"arkhe-ovb-manifest/v2";
        let sig = deterministic_mldsa65_sign(&sk, msg, Fips204Context::HybridPqcV1).expect("sign");

        assert!(verify_ml_dsa_65_with_key(msg, &sig, &pk).is_ok());
        assert!(verify_mldsa65_inner(msg, &sig, &pk).is_ok());
        assert_eq!(
            verify_mldsa65_inner_with_context(msg, &sig, &pk, FIPS204_CTX_AFIR_V2),
            Err(VerifyError::InvalidSignature)
        );

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_ml_dsa_65_with_key(msg, &bad_sig, &pk).is_err());
        assert!(verify_ml_dsa_65_with_key(b"tampered", &sig, &pk).is_err());
        assert_eq!(
            verify_mldsa65_inner(msg, &bad_sig, &pk),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_mldsa65_inner(msg, &sig, &pk[..10]),
            Err(VerifyError::WrongLength {
                expected: ML_DSA_65_PK_LEN,
                actual: 10,
            })
        );
    }

    #[test]
    fn verify_mldsa65_with_parsed_key_accepts_valid_and_rejects_invalid() {
        let (pk_bytes, sk) = deterministic_mldsa65_keypair(99);
        let pk = parse_mldsa65_public_key(&pk_bytes).expect("parse public key");
        let msg = b"arkhe-afirm-receipt/v2";
        let sig = deterministic_mldsa65_sign(&sk, msg, Fips204Context::AfirV2).expect("sign");

        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &sig, &pk, FIPS204_CTX_AFIR_V2),
            Ok(())
        );
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &sig, &pk, FIPS204_CTX_HYBRID_PQC_V1),
            Err(VerifyError::InvalidSignature)
        );

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x80;
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &bad_sig, &pk, FIPS204_CTX_AFIR_V2),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(
                b"different-message",
                &sig,
                &pk,
                FIPS204_CTX_AFIR_V2
            ),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(
                msg,
                &sig[..ML_DSA_65_SIG_LEN - 1],
                &pk,
                FIPS204_CTX_AFIR_V2
            ),
            Err(VerifyError::WrongLength {
                expected: ML_DSA_65_SIG_LEN,
                actual: ML_DSA_65_SIG_LEN - 1,
            })
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn mldsa65_keygen_and_private_key_parsing_raw_and_hex() {
        let (pk_bytes, sk_bytes) = generate_mldsa65_keypair().expect("keygen");

        // Raw bytes
        let (derived_pk, sk) =
            parse_mldsa65_private_key_bytes_or_hex(&sk_bytes).expect("parse raw sk");
        assert_eq!(derived_pk, pk_bytes);

        let msg = b"arkhe-real-artifact-sign/v2";
        let sig =
            sign_mldsa65_with_private_key(&sk, msg, Fips204Context::HybridPqcV1).expect("sign");
        assert!(verify_mldsa65_inner(msg, &sig, &derived_pk).is_ok());

        // Hex string with 0x prefix and trailing newline
        let hex_input = format!("  0x{}\n", encode_hex(&sk_bytes));
        let (derived_pk_hex, sk_hex) =
            parse_mldsa65_private_key_bytes_or_hex(hex_input.as_bytes()).expect("parse hex sk");
        assert_eq!(derived_pk_hex, pk_bytes);
        let sig_hex = sign_mldsa65_with_private_key(&sk_hex, msg, Fips204Context::HybridPqcV1)
            .expect("sign hex");
        assert_eq!(sig_hex, sig);

        // Reject invalid lengths and non-hex garbage
        assert!(parse_mldsa65_private_key(&[0u8; 32]).is_err());
        assert!(parse_mldsa65_private_key_bytes_or_hex(b"not-a-valid-key").is_err());
    }

    #[test]
    fn afir_v2_context_roundtrip_and_cross_context_rejection() {
        let (pk_bytes, sk) = deterministic_mldsa65_keypair(77);
        let pk = parse_mldsa65_public_key(&pk_bytes).expect("parse public key");
        let msg = b"arkhe-afir-receipt-payload/v2";

        let afir_sig =
            deterministic_mldsa65_sign_with_context(&sk, msg, FIPS204_CTX_AFIR_V2).expect("sign");
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &afir_sig, &pk, FIPS204_CTX_AFIR_V2),
            Ok(())
        );
        // Must reject when verified with hybrid PQC context or empty context.
        assert_eq!(
            verify_mldsa65_with_parsed_key(msg, &afir_sig, &pk),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &afir_sig, &pk, &[]),
            Err(VerifyError::InvalidSignature)
        );
        assert_eq!(
            deterministic_mldsa65_sign_with_context(&sk, msg, &[]),
            Err(VerifyError::InvalidSignature)
        );

        // Signature created under hybrid PQC context must be rejected under AFiR v2 context.
        let hybrid_sig =
            deterministic_mldsa65_sign(&sk, msg, Fips204Context::HybridPqcV1).expect("sign hybrid");
        assert_eq!(
            verify_mldsa65_with_parsed_key_and_context(msg, &hybrid_sig, &pk, FIPS204_CTX_AFIR_V2),
            Err(VerifyError::InvalidSignature)
        );
    }
}
