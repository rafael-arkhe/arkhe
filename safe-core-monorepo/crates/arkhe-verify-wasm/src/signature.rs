//! §2.1 — `verify_signature`: Ed25519 e ML-DSA-65 conferidos contra um trust root.

use arkhe_verify_primitives::signature::{
    verify_ed25519_strict, verify_ml_dsa_65_with_context_bytes, SignatureError,
    ED25519_SIGNATURE_LEN as PRIMITIVE_SIGNATURE_LEN, FIPS204_CTX_HYBRID_PQC_V1,
    ML_DSA_65_SIGNATURE_LEN as PRIMITIVE_ML_DSA_65_SIGNATURE_LEN,
};
use serde::{Deserialize, Serialize};

use crate::encoding::{decode_fixed_hex, decode_hex, ML_DSA_65_PK_LEN, PUBLIC_KEY_HEX_LEN};
use crate::error::VerifyError;

/// Tamanho de uma assinatura Ed25519, em bytes.
pub const ED25519_SIGNATURE_LEN: usize = PRIMITIVE_SIGNATURE_LEN;

/// Tamanho de uma assinatura ML-DSA-65 (NIST FIPS 204), em bytes.
pub const ML_DSA_65_SIGNATURE_LEN: usize = PRIMITIVE_ML_DSA_65_SIGNATURE_LEN;

/// Discriminador de suíte criptográfica versionada.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoSuite {
    /// Suíte clássica legada: SHA-256 + Ed25519 + Merkle RFC 6962.
    #[default]
    #[serde(rename = "v1-classic")]
    V1Classic,
    /// Suíte canônica pós-quântica: BLAKE3 + ML-DSA-65 (FIPS 204) + MMR.
    #[serde(rename = "v2-pqc")]
    V2Pqc,
}

impl CryptoSuite {
    /// Nome canônico da suíte (`"v1-classic"` ou `"v2-pqc"`).
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::V1Classic => "v1-classic",
            Self::V2Pqc => "v2-pqc",
        }
    }
}

fn map_signature_error(err: SignatureError) -> VerifyError {
    match err {
        SignatureError::InvalidPublicKey => VerifyError::InvalidPublicKey,
        SignatureError::UnregisteredContext => VerifyError::UnregisteredContext,
        SignatureError::WeakPublicKey | SignatureError::InvalidSignature => {
            VerifyError::InvalidSignature
        }
        SignatureError::WrongPublicKeyLength { expected, actual }
        | SignatureError::WrongSignatureLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
    }
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) com chave pública já decodificada
/// e contexto FIPS 204 explícito.
pub fn verify_ml_dsa_65_with_context(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
    context: &[u8],
) -> Result<(), VerifyError> {
    verify_ml_dsa_65_with_context_bytes(message, signature, key_bytes, context)
        .map_err(map_signature_error)
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) com chave pública já decodificada
/// usando o contexto canônico não vazio [`FIPS204_CTX_HYBRID_PQC_V1`].
pub fn verify_ml_dsa_65_with_key(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8],
) -> Result<(), VerifyError> {
    verify_ml_dsa_65_with_context(message, signature, key_bytes, FIPS204_CTX_HYBRID_PQC_V1)
}

/// Confere uma assinatura ML-DSA-65 com contexto FIPS 204 explícito **e** que a
/// chave está no trust root.
pub fn verify_ml_dsa_65_inner_with_context(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &crate::encoding::TrustRoot,
    context: &[u8],
) -> Result<(), VerifyError> {
    let key_bytes = decode_hex(public_key_hex)?;
    if key_bytes.len() != ML_DSA_65_PK_LEN {
        return Err(VerifyError::WrongLength {
            expected: ML_DSA_65_PK_LEN,
            actual: key_bytes.len(),
        });
    }
    if !trust_root.contains_ml_dsa_65(&key_bytes) {
        return Err(VerifyError::UntrustedKey);
    }
    verify_ml_dsa_65_with_context(message, signature, &key_bytes, context)
}

/// Confere uma assinatura ML-DSA-65 sob o contexto canônico não vazio
/// [`FIPS204_CTX_HYBRID_PQC_V1`] **e** que a chave está no trust root.
pub fn verify_ml_dsa_65_inner(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &crate::encoding::TrustRoot,
) -> Result<(), VerifyError> {
    verify_ml_dsa_65_inner_with_context(
        message,
        signature,
        public_key_hex,
        trust_root,
        FIPS204_CTX_HYBRID_PQC_V1,
    )
}

/// Confere uma assinatura despachando pela [`CryptoSuite`] declarada.
pub fn verify_signature_for_suite_inner(
    suite: CryptoSuite,
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &crate::encoding::TrustRoot,
) -> Result<(), VerifyError> {
    match suite {
        CryptoSuite::V1Classic => {
            verify_signature_inner(message, signature, public_key_hex, trust_root)
        }
        CryptoSuite::V2Pqc => {
            verify_ml_dsa_65_inner(message, signature, public_key_hex, trust_root)
        }
    }
}

/// Confere uma assinatura Ed25519 com uma chave pública já decodificada.
///
/// Usa `verify_strict`, e não `verify`: a variante estrita também rejeita
/// chaves públicas de ordem pequena, que de outro modo tornariam a assinatura
/// forjável para vários messages distintos com a mesma assinatura. Não há
/// razão para aceitar a variante permissiva num verificador client-side.
pub fn verify_with_key(
    message: &[u8],
    signature: &[u8],
    key_bytes: &[u8; PUBLIC_KEY_HEX_LEN],
) -> Result<(), VerifyError> {
    verify_ed25519_strict(message, signature, key_bytes).map_err(map_signature_error)
}

/// Confere uma assinatura Ed25519 **e** que a chave está no trust root.
///
/// A ordem importa: a chave é conferida contra o trust root *antes* de
/// qualquer trabalho criptográfico, de modo que uma chave não confiável nunca
/// chega a ser usada para verificar — e o erro devolvido é
/// [`VerifyError::UntrustedKey`], que diz exatamente por que falhou, em vez
/// de um genérico "assinatura inválida".
pub fn verify_signature_inner(
    message: &[u8],
    signature: &[u8],
    public_key_hex: &str,
    trust_root: &crate::encoding::TrustRoot,
) -> Result<(), VerifyError> {
    let key_bytes = decode_fixed_hex::<PUBLIC_KEY_HEX_LEN>(public_key_hex)?;
    if !trust_root.contains(&key_bytes) {
        return Err(VerifyError::UntrustedKey);
    }
    verify_with_key(message, signature, &key_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{encode_hex, TrustRoot};
    use ed25519_dalek::{Signer, SigningKey};

    /// Chaves determinísticas a partir de sementes fixas.
    ///
    /// Sementes fixas em vez de aleatoriedade: os testes ficam reprodutíveis
    /// e o crate não precisa de uma dependência de RNG (que no alvo
    /// `wasm32-unknown-unknown` exigiria configuração de `getrandom`).
    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    fn sign(seed: u8, message: &[u8]) -> Vec<u8> {
        signing_key(seed).sign(message).to_bytes().to_vec()
    }

    const MESSAGE: &[u8] = b"arkhe-os: attestation subject";

    #[test]
    fn accepts_a_valid_key_that_is_in_the_trust_root() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        assert_eq!(
            verify_signature_inner(MESSAGE, &sign(1, MESSAGE), &public_hex(1), &root),
            Ok(())
        );
    }

    #[test]
    fn rejects_a_valid_signature_from_a_key_outside_the_trust_root() {
        // Assinatura criptograficamente perfeita, chave (a do seed 2) ausente
        // do trust root: tem de ser rejeitada mesmo assim.
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        let signature = sign(2, MESSAGE);
        assert_eq!(
            verify_signature_inner(MESSAGE, &signature, &public_hex(2), &root),
            Err(VerifyError::UntrustedKey)
        );
        // Sanidade: a mesma assinatura é válida se a chave 2 for confiável.
        let root2 = TrustRoot::parse(&format!("[\"{}\"]", public_hex(2))).expect("parse");
        assert_eq!(
            verify_signature_inner(MESSAGE, &signature, &public_hex(2), &root2),
            Ok(())
        );
    }

    #[test]
    fn rejects_a_valid_key_signing_a_different_message() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        let signature = sign(1, b"outra mensagem");
        assert_eq!(
            verify_signature_inner(MESSAGE, &signature, &public_hex(1), &root),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_a_tampered_signature() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        let mut signature = sign(1, MESSAGE);
        signature[0] ^= 0x01;
        assert_eq!(
            verify_signature_inner(MESSAGE, &signature, &public_hex(1), &root),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_a_signature_with_the_wrong_length() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        let short = &sign(1, MESSAGE)[..63];
        assert_eq!(
            verify_signature_inner(MESSAGE, short, &public_hex(1), &root),
            Err(VerifyError::WrongLength {
                expected: 64,
                actual: 63
            })
        );
    }

    #[test]
    fn rejects_a_malformed_or_truncated_public_key() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        assert!(matches!(
            verify_signature_inner(MESSAGE, &sign(1, MESSAGE), "nao-hex", &root),
            Err(VerifyError::InvalidHex(_))
        ));
        assert!(matches!(
            verify_signature_inner(MESSAGE, &sign(1, MESSAGE), &public_hex(1)[..62], &root),
            Err(VerifyError::WrongLength { .. })
        ));
    }

    #[test]
    fn an_empty_trust_root_trusts_nothing() {
        let root = TrustRoot::parse("[]").expect("parse");
        assert_eq!(
            verify_signature_inner(MESSAGE, &sign(1, MESSAGE), &public_hex(1), &root),
            Err(VerifyError::UntrustedKey)
        );
    }

    #[test]
    fn accepts_an_empty_message() {
        let root = TrustRoot::parse(&format!("[\"{}\"]", public_hex(1))).expect("parse");
        assert_eq!(
            verify_signature_inner(b"", &sign(1, b""), &public_hex(1), &root),
            Ok(())
        );
        // Uma assinatura do vazio não vale para um message não-vazio.
        assert_eq!(
            verify_signature_inner(MESSAGE, &sign(1, b""), &public_hex(1), &root),
            Err(VerifyError::InvalidSignature)
        );
    }

    #[test]
    fn ml_dsa_65_verifies_evidential_v3_and_reports_unregistered_context_distinctly() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x33u8; 32]);
        let pk_bytes = pk.to_bytes();
        let pk_hex = encode_hex(&pk_bytes);
        let root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("parse");
        let checkpoint = b"arkhe-evidential/checkpoint/v3-tee-pqc";
        let sig = sk
            .sign_deterministic(checkpoint, b"arkhe-evidential-v3")
            .expect("sign");

        assert_eq!(
            verify_ml_dsa_65_with_context(checkpoint, &sig, &pk_bytes, b"arkhe-evidential-v3"),
            Ok(())
        );
        assert_eq!(
            verify_ml_dsa_65_inner_with_context(
                checkpoint,
                &sig,
                &pk_hex,
                &root,
                b"arkhe-evidential-v3"
            ),
            Ok(())
        );
        // Contexto registrado diferente continua falhando como InvalidSignature.
        assert_eq!(
            verify_ml_dsa_65_with_context(checkpoint, &sig, &pk_bytes, b"arkhe-evidential-v2"),
            Err(VerifyError::InvalidSignature)
        );
        // Contexto não registrado retorna erro distinto UnregisteredContext.
        let err = verify_ml_dsa_65_with_context(checkpoint, &sig, &pk_bytes, b"unregistered-ctx")
            .unwrap_err();
        assert_eq!(err, VerifyError::UnregisteredContext);
        assert_eq!(err.code(), "VERIFY_UNREGISTERED_CONTEXT");
        assert!(!err.localized_message(arkhe_l10n::Locale::PtBr).is_empty());
        assert!(!err.localized_message(arkhe_l10n::Locale::EnUs).is_empty());
    }
}
