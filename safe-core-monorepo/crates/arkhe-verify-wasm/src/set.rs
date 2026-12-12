//! Verificação de Rekor `signedEntryTimestamp` (SET).
//!
//! O Rekor assina o JSON canônico da entrada:
//! `{"body":"<b64>","integratedTime":<u64>,"logID":"<hex>","logIndex":<u64>}`
//! (chaves em ordem lexicográfica, sem espaços, conforme RFC 8785 / canonicaljson).
//!
//! Esta implementação vive no core (`arkhe-verify-wasm`) para que WASM, nativo
//! (`arkhe-verify`) e MCP (`arkhe-mcp`) executem exatamente o mesmo código.

use serde::{Deserialize, Serialize};

use crate::encoding::{decode_base64, TrustRoot};
use crate::error::VerifyError;
use crate::signature::{verify_signature_for_suite_inner, CryptoSuite};

/// Entrada necessária para verificar um Rekor `signedEntryTimestamp` (SET).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekorSetInput {
    /// Corpo da entrada em base64 (exatamente como publicado pelo Rekor).
    pub body: String,
    /// Timestamp de integração (segundos desde a época Unix).
    pub integrated_time: u64,
    /// Identificador do log em hex.
    pub log_id: String,
    /// Posição da entrada no log.
    pub log_index: u64,
    /// A assinatura `signedEntryTimestamp` em base64 standard.
    pub signed_entry_timestamp_b64: String,
    /// Chave pública do log (Ed25519 32B ou ML-DSA-65 1952B) em hex.
    pub log_public_key_hex: String,
    /// Suíte criptográfica da assinatura do log (default: `v1-classic`).
    #[serde(default)]
    pub suite: CryptoSuite,
}

/// Constrói o payload JSON canônico que o Rekor assina para produzir o SET.
///
/// Chaves em ordem lexicográfica estrita (`body`, `integratedTime`, `logID`, `logIndex`),
/// sem espaços em branco, com strings escapadas via `serde_json`.
pub fn canonical_rekor_set_payload(
    body: &str,
    integrated_time: u64,
    log_id: &str,
    log_index: u64,
) -> Result<Vec<u8>, VerifyError> {
    #[derive(Serialize)]
    struct CanonicalEntry<'a> {
        body: &'a str,
        #[serde(rename = "integratedTime")]
        integrated_time: u64,
        #[serde(rename = "logID")]
        log_id: &'a str,
        #[serde(rename = "logIndex")]
        log_index: u64,
    }

    let canonical = CanonicalEntry {
        body,
        integrated_time,
        log_id,
        log_index,
    };
    serde_json::to_vec(&canonical).map_err(|err| VerifyError::InvalidSet(err.to_string()))
}

/// Verifica um Rekor `signedEntryTimestamp` (SET) contra um [`TrustRoot`].
///
/// 1. Constrói o JSON canônico da entrada.
/// 2. Decodifica `signed_entry_timestamp_b64`.
/// 3. Verifica a assinatura da chave `log_public_key_hex` (Ed25519 em `v1-classic`
///    ou ML-DSA-65 em `v2-pqc`) garantindo que a chave do log está no `trust_root`.
pub fn verify_rekor_set_inner(
    input: &RekorSetInput,
    trust_root: &TrustRoot,
) -> Result<(), VerifyError> {
    let payload = canonical_rekor_set_payload(
        &input.body,
        input.integrated_time,
        &input.log_id,
        input.log_index,
    )?;
    let signature = decode_base64(&input.signed_entry_timestamp_b64)
        .map_err(|err| VerifyError::InvalidSet(format!("SET base64 inválido: {err}")))?;

    verify_signature_for_suite_inner(
        input.suite,
        &payload,
        &signature,
        &input.log_public_key_hex,
        trust_root,
    )
    .map_err(|err| VerifyError::InvalidSet(err.to_string()))
}

/// Verifica um Rekor `signedEntryTimestamp` (SET) vinculado a uma atestação.
///
/// Além de validar a assinatura do log contra o `trust_root` via
/// [`verify_rekor_set_inner`], garante que:
///
/// 1. Uma atestação `v2-pqc` não seja rebaixada para um SET `v1-classic`.
/// 2. `input.log_index` seja igual a `expected_log_index` (`merkle_leaf_index`).
/// 3. `input.body` decodifique em base64 standard exatamente para `expected_payload`.
pub fn verify_bound_rekor_set_inner(
    input: &RekorSetInput,
    expected_payload: &[u8],
    expected_log_index: u64,
    attestation_suite: CryptoSuite,
    trust_root: &TrustRoot,
) -> Result<(), VerifyError> {
    if attestation_suite == CryptoSuite::V2Pqc && input.suite != CryptoSuite::V2Pqc {
        return Err(VerifyError::InvalidSet(format!(
            "suíte do SET (`{}`) incompatível com atestação `v2-pqc`",
            input.suite.as_str()
        )));
    }
    if input.log_index != expected_log_index {
        return Err(VerifyError::InvalidSet(format!(
            "log_index do SET ({}) não confere com merkle_leaf_index da atestação ({expected_log_index})",
            input.log_index
        )));
    }
    let decoded_body = decode_base64(&input.body)
        .map_err(|err| VerifyError::InvalidSet(format!("body do SET em base64 inválido: {err}")))?;
    if decoded_body != expected_payload {
        return Err(VerifyError::InvalidSet(
            "body do SET não confere com o payload da atestação".to_string(),
        ));
    }
    verify_rekor_set_inner(input, trust_root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::encode_hex;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner};

    #[test]
    fn canonical_payload_has_exact_sorted_keys() {
        let bytes = canonical_rekor_set_payload("aGVsbG8=", 1_700_000_000, "c0d23d6a", 42)
            .expect("canonical");
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            r#"{"body":"aGVsbG8=","integratedTime":1700000000,"logID":"c0d23d6a","logIndex":42}"#
        );
    }

    #[test]
    fn verifies_valid_v1_classic_rekor_set_and_rejects_tampering() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = encode_hex(sk.verifying_key().as_bytes());
        let trust_root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("trust root");

        let payload = canonical_rekor_set_payload("aGVsbG8=", 1_700_000_000, "abcd", 5).expect("c");
        let sig = sk.sign(&payload).to_bytes();

        let input = RekorSetInput {
            body: "aGVsbG8=".to_string(),
            integrated_time: 1_700_000_000,
            log_id: "abcd".to_string(),
            log_index: 5,
            signed_entry_timestamp_b64: STANDARD.encode(sig),
            log_public_key_hex: pk_hex,
            suite: CryptoSuite::V1Classic,
        };
        assert_eq!(verify_rekor_set_inner(&input, &trust_root), Ok(()));

        let mut tampered = input.clone();
        tampered.integrated_time += 1;
        assert!(verify_rekor_set_inner(&tampered, &trust_root).is_err());
    }

    #[test]
    fn verifies_valid_v2_pqc_rekor_set() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[9u8; 32]);
        let pk_hex = encode_hex(&pk.into_bytes());
        let trust_root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("trust root");

        let payload = canonical_rekor_set_payload("aGVsbG8=", 1_700_000_001, "pqc1", 9).expect("c");
        let sig = sk
            .try_sign_with_seed(&[3u8; 32], &payload, &[])
            .expect("sign");

        let input = RekorSetInput {
            body: "aGVsbG8=".to_string(),
            integrated_time: 1_700_000_001,
            log_id: "pqc1".to_string(),
            log_index: 9,
            signed_entry_timestamp_b64: STANDARD.encode(sig),
            log_public_key_hex: pk_hex,
            suite: CryptoSuite::V2Pqc,
        };
        assert_eq!(verify_rekor_set_inner(&input, &trust_root), Ok(()));
    }

    #[test]
    fn bound_rekor_set_verifies_binding_and_rejects_mismatches() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pk_hex = encode_hex(sk.verifying_key().as_bytes());
        let trust_root = TrustRoot::parse(&format!("[\"{pk_hex}\"]")).expect("trust root");

        let sign_entry = |body: &str, log_index: u64| -> RekorSetInput {
            let payload =
                canonical_rekor_set_payload(body, 1_700_000_000, "abcd", log_index).expect("c");
            let sig = sk.sign(&payload).to_bytes();
            RekorSetInput {
                body: body.to_string(),
                integrated_time: 1_700_000_000,
                log_id: "abcd".to_string(),
                log_index,
                signed_entry_timestamp_b64: STANDARD.encode(sig),
                log_public_key_hex: pk_hex.clone(),
                suite: CryptoSuite::V1Classic,
            }
        };

        let expected_payload = b"hello";
        let valid = sign_entry(&STANDARD.encode(expected_payload), 5);
        assert_eq!(
            verify_bound_rekor_set_inner(
                &valid,
                expected_payload,
                5,
                CryptoSuite::V1Classic,
                &trust_root
            ),
            Ok(())
        );

        // Mismatched body payload
        let wrong_body = sign_entry(&STANDARD.encode(b"other"), 5);
        assert!(verify_bound_rekor_set_inner(
            &wrong_body,
            expected_payload,
            5,
            CryptoSuite::V1Classic,
            &trust_root
        )
        .is_err());

        // Invalid base64 in SET body
        let invalid_b64 = sign_entry("!!!", 5);
        assert!(verify_bound_rekor_set_inner(
            &invalid_b64,
            expected_payload,
            5,
            CryptoSuite::V1Classic,
            &trust_root
        )
        .is_err());

        // Mismatched log_index
        let wrong_index = sign_entry(&STANDARD.encode(expected_payload), 99);
        assert!(verify_bound_rekor_set_inner(
            &wrong_index,
            expected_payload,
            5,
            CryptoSuite::V1Classic,
            &trust_root
        )
        .is_err());

        // Suite downgrade: v2-pqc attestation with v1-classic SET
        assert!(verify_bound_rekor_set_inner(
            &valid,
            expected_payload,
            5,
            CryptoSuite::V2Pqc,
            &trust_root
        )
        .is_err());
    }
}
