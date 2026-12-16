//! Verificação unificada de envelopes de recibo (`ReceiptEnvelope`) delegada a
//! `arkhe-verify-primitives`, sem reimplementação local de Ed25519 ou ML-DSA-65.

use arkhe_verify_primitives::{
    decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError, ReceiptEnvelope,
    SuitePolicy,
};
use serde::{Deserialize, Serialize};

/// Relatório estruturado da verificação de um `ReceiptEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptEnvelopeReport {
    /// `true` apenas quando a assinatura e a política de suíte são válidas.
    pub ok: bool,
    /// Suíte criptográfica identificada no envelope (quando decodificado).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suite: Option<String>,
    /// Digest canônico `AKG-CBOR-v1` + `BLAKE3` do envelope em hex minúsculo.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest_hex: Option<String>,
    /// Causa estruturada quando `ok == false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Verifica um `ReceiptEnvelope` já desserializado sob a política estrita padrão (`SuitePolicy::mldsa65_only()`).
pub fn verify_receipt_envelope_strict(
    envelope: &ReceiptEnvelope,
    public_key: &[u8],
) -> Result<[u8; 32], EnvelopeError> {
    verify_receipt_envelope(envelope, public_key, &SuitePolicy::mldsa65_only())
}

/// Decodifica um `ReceiptEnvelope` binário e verifica assinatura e política de suíte
/// delegando integralmente a `arkhe-verify-primitives`.
pub fn verify_receipt_envelope_bytes(
    envelope_bytes: &[u8],
    public_key: &[u8],
    policy: &SuitePolicy,
) -> ReceiptEnvelopeReport {
    match decode_and_verify_receipt_envelope(envelope_bytes, public_key, policy) {
        Ok((envelope, digest)) => ReceiptEnvelopeReport {
            ok: true,
            suite: Some(envelope.suite.as_str().to_string()),
            digest_hex: Some(hex::encode(digest)),
            error: None,
        },
        Err(err) => ReceiptEnvelopeReport {
            ok: false,
            suite: None,
            digest_hex: None,
            error: Some(err.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_or_malformed_envelope_fail_closed() {
        let report = verify_receipt_envelope_bytes(&[], &[0u8; 32], &SuitePolicy::mldsa65_only());
        assert!(!report.ok);
        assert!(report.error.is_some());
    }
}
