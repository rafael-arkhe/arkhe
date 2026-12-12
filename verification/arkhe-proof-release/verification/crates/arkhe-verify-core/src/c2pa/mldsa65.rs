use crate::error::VerifyError;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};

/// Tamanho da chave pública ML-DSA-65 (NIST FIPS 204), em bytes.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;

/// Tamanho da assinatura ML-DSA-65 (NIST FIPS 204), em bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;

/// Contexto FIPS 204 padrão (vazio) para verificação C2PA/AFiR local.
pub const DEFAULT_FIPS204_CONTEXT: &[u8] = &[];

/// Decodifica e valida uma chave pública ML-DSA-65 (1952 bytes) a partir de hex.
pub fn parse_public_key_hex(text: &str) -> Result<ml_dsa_65::PublicKey, VerifyError> {
    let trimmed = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let bytes = hex::decode(trimmed).map_err(|_| {
        VerifyError::InvalidInput("trust root ML-DSA-65 public key is not hex".into())
    })?;
    let key_arr: [u8; ML_DSA_65_PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| {
        VerifyError::InvalidInput(format!(
            "trust root ML-DSA-65 public key must be {ML_DSA_65_PUBLIC_KEY_LEN} bytes"
        ))
    })?;
    ml_dsa_65::PublicKey::try_from_bytes(key_arr)
        .map_err(|_| VerifyError::InvalidInput("trust root ML-DSA-65 public key is invalid".into()))
}

/// Decodifica uma assinatura ML-DSA-65 (3309 bytes) a partir de hex.
pub fn parse_signature_hex(text: &str) -> Result<[u8; ML_DSA_65_SIGNATURE_LEN], VerifyError> {
    let trimmed = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let bytes = hex::decode(trimmed)
        .map_err(|_| VerifyError::InvalidInput("ML-DSA-65 signature is not hex".into()))?;
    bytes.try_into().map_err(|_| {
        VerifyError::InvalidInput(format!(
            "ML-DSA-65 signature must be {ML_DSA_65_SIGNATURE_LEN} bytes"
        ))
    })
}

/// Verifica uma assinatura ML-DSA-65 (FIPS 204) sobre `message` com `context`
/// explícito usando o adaptador local de `arkhe-verify-core`.
pub fn verify_with_context(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
    context: &[u8],
) -> Result<bool, VerifyError> {
    let pk = parse_public_key_hex(public_key_hex)?;
    let sig = parse_signature_hex(signature_hex)?;
    Ok(pk.verify(message, &sig, context))
}

/// Verifica uma assinatura ML-DSA-65 (FIPS 204) usando o contexto vazio padrão (`&[]`).
pub fn verify_default(
    message: &[u8],
    signature_hex: &str,
    public_key_hex: &str,
) -> Result<bool, VerifyError> {
    verify_with_context(
        message,
        signature_hex,
        public_key_hex,
        DEFAULT_FIPS204_CONTEXT,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::{KeyGen, Signer};

    #[test]
    fn local_adapter_verifies_valid_and_rejects_wrong_context_or_tamper() {
        let seed = [0x42u8; 32];
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&seed);
        let pk_hex = hex::encode(pk.into_bytes());
        let msg = b"arkhe-proof-release-mldsa65-adapter";
        let ctx = b"arkhe-wormgraph-v1";
        let sig = sk.try_sign_with_seed(&[0u8; 32], msg, ctx).expect("sign");
        let sig_hex = hex::encode(sig);

        assert!(verify_with_context(msg, &sig_hex, &pk_hex, ctx).unwrap());
        assert!(!verify_with_context(msg, &sig_hex, &pk_hex, &[]).unwrap());
        assert!(!verify_with_context(b"tampered", &sig_hex, &pk_hex, ctx).unwrap());
    }
}
