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

use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;
use crate::hash::blake3_domain;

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
