//! Deterministic ML-DSA-65 (FIPS 204) demo keypair and signing helpers
//! compatible with `wasm32-unknown-unknown`.
//!
//! Signature verification and public key parsing live in
//! `arkhe_verify_primitives::ml_dsa_65` and are exposed via [`crate::signature`].

use arkhe_verify_primitives::signature::{
    parse_ml_dsa_65_public_key, verify_ml_dsa_65, Fips204Context, SignatureError,
    FIPS204_CTX_LEGACY_EMPTY, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner};

use crate::encoding::decode_fixed_hex;
use crate::error::VerifyError;
use crate::hash::blake3_domain;

/// ML-DSA-65 public key length in bytes (FIPS 204).
pub const ML_DSA_65_PK_LEN: usize = ML_DSA_65_PUBLIC_KEY_LEN;

/// ML-DSA-65 private key length in bytes (FIPS 204).
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN;

/// ML-DSA-65 signature length in bytes (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = ML_DSA_65_SIGNATURE_LEN;

/// Empty domain-separation context imported from the canonical FIPS 204
/// registry in `arkhe-verify-primitives`.
pub const ML_DSA_CONTEXT: &[u8] = FIPS204_CTX_LEGACY_EMPTY;

/// Decodes and validates an ML-DSA-65 public key from raw bytes.
pub fn parse_mldsa65_public_key(bytes: &[u8]) -> Result<ml_dsa_65::PublicKey, VerifyError> {
    parse_ml_dsa_65_public_key(bytes).map_err(|err| match err {
        SignatureError::WrongPublicKeyLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
        _ => VerifyError::InvalidPublicKey,
    })
}

/// Decodes and validates an ML-DSA-65 private key from raw bytes (FIPS 204).
pub fn parse_mldsa65_private_key(bytes: &[u8]) -> Result<ml_dsa_65::PrivateKey, VerifyError> {
    let arr: [u8; ML_DSA_65_SK_LEN] = bytes.try_into().map_err(|_| VerifyError::WrongLength {
        expected: ML_DSA_65_SK_LEN,
        actual: bytes.len(),
    })?;
    ml_dsa_65::PrivateKey::try_from_bytes(arr)
        .map_err(|_| VerifyError::InvalidOvb("chave privada ML-DSA-65 inválida".to_string()))
}

/// Derives the raw ML-DSA-65 public key bytes from a parsed private key.
#[must_use]
pub fn mldsa65_public_key_bytes(sk: &ml_dsa_65::PrivateKey) -> [u8; ML_DSA_65_PK_LEN] {
    sk.get_public_key().into_bytes()
}

/// Decodes an ML-DSA-65 private key from either raw FIPS 204 bytes (`4032` bytes)
/// or a UTF-8 hex string (with optional leading/trailing whitespace and `0x` prefix).
pub fn parse_mldsa65_private_key_bytes_or_hex(
    input: &[u8],
) -> Result<([u8; ML_DSA_65_PK_LEN], ml_dsa_65::PrivateKey), VerifyError> {
    let sk = if input.len() == ML_DSA_65_SK_LEN {
        parse_mldsa65_private_key(input)?
    } else {
        let as_str = std::str::from_utf8(input).map_err(|_| VerifyError::WrongLength {
            expected: ML_DSA_65_SK_LEN,
            actual: input.len(),
        })?;
        let trimmed = as_str.trim();
        let decoded = decode_fixed_hex::<ML_DSA_65_SK_LEN>(trimmed)?;
        parse_mldsa65_private_key(&decoded)?
    };
    let pk_bytes = mldsa65_public_key_bytes(&sk);
    Ok((pk_bytes, sk))
}

/// Generates a fresh random ML-DSA-65 keypair `(pk_bytes, sk_bytes)` using the
/// platform CSPRNG.
pub fn generate_mldsa65_keypair(
) -> Result<([u8; ML_DSA_65_PK_LEN], [u8; ML_DSA_65_SK_LEN]), VerifyError> {
    let (pk, sk) = ml_dsa_65::KG::try_keygen().map_err(|_| {
        VerifyError::InvalidOvb("falha ao gerar par de chaves ML-DSA-65".to_string())
    })?;
    Ok((pk.into_bytes(), sk.into_bytes()))
}

/// Verifies an ML-DSA-65 signature over `message` against `public_key_bytes`.
pub fn verify_mldsa65_inner(
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), VerifyError> {
    verify_ml_dsa_65(
        message,
        signature_bytes,
        public_key_bytes,
        Fips204Context::LegacyEmpty,
    )
    .map_err(|err| match err {
        SignatureError::WrongPublicKeyLength { expected, actual }
        | SignatureError::WrongSignatureLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
        SignatureError::InvalidPublicKey => VerifyError::InvalidPublicKey,
        SignatureError::WeakPublicKey
        | SignatureError::UnregisteredContext
        | SignatureError::InvalidSignature => VerifyError::InvalidSignature,
    })
}

/// Deterministically derives an ML-DSA-65 keypair `(pk_bytes, sk)` from a
/// 64-bit seed. Useful for reproducible demo `.ovb` bundles and tests.
pub fn deterministic_mldsa65_keypair(
    seed: u64,
) -> ([u8; ML_DSA_65_PUBLIC_KEY_LEN], ml_dsa_65::PrivateKey) {
    let xi = blake3_domain(b"arkhe-mldsa65-keygen/v2", &seed.to_le_bytes());
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&xi);
    (pk.into_bytes(), sk)
}

/// Deterministically derives raw ML-DSA-65 private key bytes from a 64-bit seed.
#[must_use]
pub fn deterministic_mldsa65_secret_key_bytes(seed: u64) -> [u8; ML_DSA_65_SK_LEN] {
    let (_, sk) = deterministic_mldsa65_keypair(seed);
    sk.into_bytes()
}

/// Signs `message` with an ML-DSA-65 private key using deterministic FIPS 204
/// signing (`rnd = [0u8; 32]`).
pub fn sign_mldsa65_with_private_key(
    sk: &ml_dsa_65::PrivateKey,
    message: &[u8],
) -> Result<[u8; ML_DSA_65_SIGNATURE_LEN], VerifyError> {
    sk.try_sign_with_seed(&[0u8; 32], message, ML_DSA_CONTEXT)
        .map_err(|_| VerifyError::InvalidSignature)
}

/// Deterministically signs `message` with an ML-DSA-65 private key using
/// hedged-free FIPS 204 signing (`rnd = [0u8; 32]`).
pub fn deterministic_mldsa65_sign(
    sk: &ml_dsa_65::PrivateKey,
    message: &[u8],
) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError> {
    sign_mldsa65_with_private_key(sk, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::encode_hex;
    use crate::signature::verify_ml_dsa_65_with_key;

    #[test]
    fn mldsa65_roundtrip_and_tamper_rejection() {
        assert_eq!(ML_DSA_65_PK_LEN, 1952);
        assert_eq!(ML_DSA_65_SK_LEN, 4032);
        assert_eq!(ML_DSA_65_SIG_LEN, 3309);

        let (pk, sk) = deterministic_mldsa65_keypair(42);
        let msg = b"arkhe-ovb-manifest/v2";
        let sig = deterministic_mldsa65_sign(&sk, msg).expect("sign");

        assert!(verify_ml_dsa_65_with_key(msg, &sig, &pk).is_ok());

        let mut bad_sig = sig;
        bad_sig[0] ^= 0x01;
        assert!(verify_ml_dsa_65_with_key(msg, &bad_sig, &pk).is_err());
        assert!(verify_ml_dsa_65_with_key(b"tampered", &sig, &pk).is_err());
    }

    #[test]
    fn mldsa65_keygen_and_private_key_parsing_raw_and_hex() {
        let (pk_bytes, sk_bytes) = generate_mldsa65_keypair().expect("keygen");

        // Raw bytes
        let (derived_pk, sk) =
            parse_mldsa65_private_key_bytes_or_hex(&sk_bytes).expect("parse raw sk");
        assert_eq!(derived_pk, pk_bytes);

        let msg = b"arkhe-real-artifact-sign/v2";
        let sig = sign_mldsa65_with_private_key(&sk, msg).expect("sign");
        assert!(verify_mldsa65_inner(msg, &sig, &derived_pk).is_ok());

        // Hex string with 0x prefix and trailing newline
        let hex_input = format!("  0x{}\n", encode_hex(&sk_bytes));
        let (derived_pk_hex, sk_hex) =
            parse_mldsa65_private_key_bytes_or_hex(hex_input.as_bytes()).expect("parse hex sk");
        assert_eq!(derived_pk_hex, pk_bytes);
        let sig_hex = sign_mldsa65_with_private_key(&sk_hex, msg).expect("sign hex");
        assert_eq!(sig_hex, sig);

        // Reject invalid lengths and non-hex garbage
        assert!(parse_mldsa65_private_key(&[0u8; 32]).is_err());
        assert!(parse_mldsa65_private_key_bytes_or_hex(b"not-a-valid-key").is_err());
    }
}
