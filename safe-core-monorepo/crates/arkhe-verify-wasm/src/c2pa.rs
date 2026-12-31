//! Verificação offline fail-closed de declarações C2PA (`arkhe-c2pa-claim-signature-v1`)
//! com suporte a `Ed25519` e `ML-DSA-65` sob o contexto canônico [`FIPS204_CTX_C2PA_CLAIM_V1`].
//!
//! Migrado de `arkhe-chain/verification/crates/arkhe-verify-wasm` para o pacote WASM canônico
//! único (`arkhe-verify-wasm`) sob a feature opcional `c2pa`.

use std::fmt;

use arkhe_verify_primitives::signature::{
    verify_ed25519_strict, verify_ml_dsa_65, Fips204Context, ED25519_PUBLIC_KEY_LEN,
};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Number, Value};

struct StrictJsonValue(Value);

impl<'de> Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictJsonVisitor;

        impl<'de> Visitor<'de> for StrictJsonVisitor {
            type Value = StrictJsonValue;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("qualquer valor JSON válido sem chaves duplicadas")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(Value::Number)
                    .map(StrictJsonValue)
                    .ok_or_else(|| E::custom("número JSON não finito"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(StrictJsonValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJsonValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJsonValue>()? {
                    items.push(elem.0);
                }
                Ok(StrictJsonValue(Value::Array(items)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut obj = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if obj.contains_key(&key) {
                        return Err(de::Error::custom(format!("chave JSON duplicada: '{key}'")));
                    }
                    let val = map.next_value::<StrictJsonValue>()?;
                    obj.insert(key, val.0);
                }
                Ok(StrictJsonValue(Value::Object(obj)))
            }
        }

        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

fn parse_json_no_duplicate_keys(input: &str) -> Result<Value, String> {
    serde_json::from_str::<StrictJsonValue>(input)
        .map(|strict| strict.0)
        .map_err(|e| e.to_string())
}

use crate::cbor::{encode_canonical, CborValue, MAX_CBOR_DEPTH};
use crate::hash::{blake3_hex, sha256_hex};

fn json_to_cbor(value: &Value, depth: usize) -> Result<CborValue, String> {
    if depth > MAX_CBOR_DEPTH {
        return Err("profundidade máxima de JSON/CBOR excedida".to_string());
    }
    match value {
        Value::Null => Ok(CborValue::Null),
        Value::Bool(b) => Ok(CborValue::Bool(*b)),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(CborValue::Uint(u))
            } else if let Some(i) = n.as_i64() {
                Ok(CborValue::NegInt((-1i64 - i) as u64))
            } else {
                Err(
                    "números de ponto flutuante não são permitidos em declarações C2PA canônicas"
                        .to_string(),
                )
            }
        }
        Value::String(s) => Ok(CborValue::Text(s.clone())),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(json_to_cbor(item, depth + 1)?);
            }
            Ok(CborValue::Array(out))
        }
        Value::Object(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (k, v) in map {
                entries.push((CborValue::Text(k.clone()), json_to_cbor(v, depth + 1)?));
            }
            Ok(CborValue::Map(entries))
        }
    }
}

fn canonical_cbor_encode_json(value: &Value) -> Result<Vec<u8>, String> {
    let cbor = json_to_cbor(value, 0)?;
    Ok(encode_canonical(&cbor))
}

/// Identificador canônico do perfil de assinatura de declaração C2PA Arkhe.
pub const C2PA_PROFILE: &str = "arkhe-c2pa-claim-signature-v1";

/// Prefixo de separação de domínio do payload de assinatura de declaração C2PA.
pub const C2PA_DOMAIN: &[u8] = b"AKG:C2PA-CLAIM-SIG:v1\0";

/// Limite máximo de bytes de entrada JSON aceitos pelo verificador C2PA.
pub const MAX_C2PA_INPUT_BYTES: usize = 256 * 1024;

/// Metadados do signatário em um envelope de declaração C2PA.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C2paSigner {
    /// Identificador da chave do signatário.
    pub kid: String,
    /// Emissor da declaração.
    pub issuer: String,
    /// Algoritmo de assinatura (`"Ed25519"` ou `"ML-DSA-65"`).
    pub alg: String,
}

/// Envelope assinado de declaração C2PA Arkhe.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C2paEnvelope {
    /// Versão do esquema (esperado `1`).
    pub schema: u32,
    /// Identificador do perfil (esperado [`C2PA_PROFILE`]).
    pub profile: String,
    /// Objeto JSON da declaração C2PA.
    pub claim: Value,
    /// Metadados do signatário.
    pub signer: C2paSigner,
    /// Assinatura codificada em hexadecimal.
    pub signature_hex: String,
}

/// Entrada individual de trust root C2PA.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C2paTrustRootEntry {
    /// Identificador da chave.
    pub kid: String,
    /// Emissor autorizado.
    pub issuer: String,
    /// Chave pública em hexadecimal (32 bytes Ed25519 ou 1952 bytes ML-DSA-65).
    pub public_key_hex: String,
    /// Estado da chave (`"active"`, `"revoked"`, etc.).
    pub status: String,
}

/// Conjunto de trust roots C2PA fornecidos pelo chamador.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C2paTrustRoots {
    /// Versão do esquema (esperado `1`).
    pub schema: u32,
    /// Identificador do perfil (esperado [`C2PA_PROFILE`]).
    pub profile: String,
    /// Lista de chaves raiz confiáveis.
    pub roots: Vec<C2paTrustRootEntry>,
}

/// Relatório JSON estruturado de verificação de declaração C2PA (fail-closed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2paVerificationReport {
    /// Indica se a assinatura e o trust root foram validados com sucesso.
    pub ok: bool,
    /// Versão do esquema do relatório.
    pub schema: u32,
    /// Perfil avaliado.
    pub profile: String,
    /// Estado resumido (`"VERIFIED"` ou `"REJECTED"`).
    pub status: String,
    /// Resultado booleano da verificação criptográfica.
    pub signature_verified: bool,
    /// `kid` do signatário, quando presente.
    pub signer_kid: Option<String>,
    /// `issuer` do signatário, quando presente.
    pub signer_issuer: Option<String>,
    /// Estado do trust root correspondente.
    pub trust_root_status: String,
    /// Resumo canônico da declaração.
    pub claim_canonical_sha256: Option<String>,
    /// Resumo SHA-256 do payload assinado.
    pub signed_payload_sha256: Option<String>,
    /// Verificação offline nunca concede autoridade de execução (`false` sempre).
    pub authority: bool,
    /// Achados diagnósticos em caso de rejeição.
    pub findings: Vec<String>,
}

fn rejected(
    status: &str,
    trust_root_status: &str,
    envelope: Option<&C2paEnvelope>,
    claim_digest: Option<String>,
    payload_digest: Option<String>,
    findings: Vec<String>,
) -> C2paVerificationReport {
    C2paVerificationReport {
        ok: false,
        schema: 1,
        profile: C2PA_PROFILE.to_string(),
        status: status.to_string(),
        signature_verified: false,
        signer_kid: envelope.map(|e| e.signer.kid.clone()),
        signer_issuer: envelope.map(|e| e.signer.issuer.clone()),
        trust_root_status: trust_root_status.to_string(),
        claim_canonical_sha256: claim_digest,
        signed_payload_sha256: payload_digest,
        authority: false,
        findings,
    }
}

/// Canonicaliza uma declaração C2PA em CBOR determinístico (RFC 8949).
pub fn canonicalize_c2pa_claim(claim: &Value) -> Result<Vec<u8>, String> {
    if !claim.is_object() {
        return Err("declaração C2PA deve ser um objeto JSON".to_string());
    }
    canonical_cbor_encode_json(claim).map_err(|e| format!("falha na canonicalização CBOR: {e}"))
}

/// Constrói os bytes exatos do payload assinado para uma declaração C2PA.
pub fn build_c2pa_signing_payload(
    claim: &Value,
    kid: &str,
    issuer: &str,
    alg: &str,
) -> Result<Vec<u8>, String> {
    if kid.is_empty() || issuer.is_empty() || kid.len() > 256 || issuer.len() > 256 {
        return Err("kid e issuer devem ser não vazios e ter no máximo 256 bytes".to_string());
    }
    if alg != "Ed25519" && alg != "ML-DSA-65" {
        return Err(format!("algoritmo C2PA não suportado: {alg}"));
    }
    let canonical = canonicalize_c2pa_claim(claim)?;
    let digest = blake3_hex(&canonical);
    let message = json!({
        "profile": C2PA_PROFILE,
        "kid": kid,
        "issuer": issuer,
        "alg": alg,
        "claim_sha256": digest,
    });
    let encoded = canonical_cbor_encode_json(&message)
        .map_err(|e| format!("falha ao codificar CBOR: {e}"))?;
    let mut payload = Vec::with_capacity(C2PA_DOMAIN.len() + encoded.len());
    payload.extend_from_slice(C2PA_DOMAIN);
    payload.extend_from_slice(&encoded);
    Ok(payload)
}

/// Verifica uma assinatura de declaração C2PA em modo fail-closed (nunca lança exceção).
pub fn verify_c2pa_claim_signature_inner(
    envelope_json: &str,
    trust_roots_json: &str,
) -> C2paVerificationReport {
    if envelope_json.len() > MAX_C2PA_INPUT_BYTES || trust_roots_json.len() > MAX_C2PA_INPUT_BYTES {
        return rejected(
            "REJECTED",
            "INPUT_TOO_LARGE",
            None,
            None,
            None,
            vec!["entrada JSON excede o limite de 256 KiB".to_string()],
        );
    }

    let envelope: C2paEnvelope = match parse_json_no_duplicate_keys(envelope_json)
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
    {
        Ok(e) => e,
        Err(e) => {
            return rejected(
                "REJECTED",
                "INVALID_ENVELOPE",
                None,
                None,
                None,
                vec![format!("envelope C2PA malformado: {e}")],
            );
        }
    };

    if envelope.schema != 1 || envelope.profile != C2PA_PROFILE {
        return rejected(
            "REJECTED",
            "INVALID_PROFILE",
            Some(&envelope),
            None,
            None,
            vec!["schema ou perfil C2PA incompatível".to_string()],
        );
    }

    let trust_roots: C2paTrustRoots = match parse_json_no_duplicate_keys(trust_roots_json)
        .and_then(|v| serde_json::from_value(v).map_err(|e| e.to_string()))
    {
        Ok(r) => r,
        Err(e) => {
            return rejected(
                "REJECTED",
                "INVALID_TRUST_ROOTS",
                Some(&envelope),
                None,
                None,
                vec![format!("trust roots C2PA malformados: {e}")],
            );
        }
    };

    if trust_roots.schema != 1 || trust_roots.profile != C2PA_PROFILE {
        return rejected(
            "REJECTED",
            "INVALID_TRUST_ROOTS",
            Some(&envelope),
            None,
            None,
            vec!["schema ou perfil dos trust roots incompatível".to_string()],
        );
    }

    let canonical_claim = match canonicalize_c2pa_claim(&envelope.claim) {
        Ok(c) => c,
        Err(e) => {
            return rejected(
                "REJECTED",
                "INVALID_CLAIM",
                Some(&envelope),
                None,
                None,
                vec![e],
            );
        }
    };
    let claim_digest = blake3_hex(&canonical_claim);

    let payload = match build_c2pa_signing_payload(
        &envelope.claim,
        &envelope.signer.kid,
        &envelope.signer.issuer,
        &envelope.signer.alg,
    ) {
        Ok(p) => p,
        Err(e) => {
            return rejected(
                "REJECTED",
                "INVALID_SIGNER",
                Some(&envelope),
                Some(claim_digest),
                None,
                vec![e],
            );
        }
    };
    let payload_digest = sha256_hex(&payload);

    let Some(root) = trust_roots
        .roots
        .iter()
        .find(|r| r.kid == envelope.signer.kid && r.issuer == envelope.signer.issuer)
    else {
        return rejected(
            "REJECTED",
            "UNTRUSTED_SIGNER",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["signatário ausente no conjunto de trust roots".to_string()],
        );
    };

    if root.status != "active" {
        return rejected(
            "REJECTED",
            &root.status,
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec![format!("trust root inativo: {}", root.status)],
        );
    }

    let Ok(pk_bytes) = hex::decode(root.public_key_hex.trim()) else {
        return rejected(
            "REJECTED",
            "INVALID_TRUST_ROOT_KEY",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["chave pública do trust root não é hexadecimal válido".to_string()],
        );
    };

    let Ok(sig_bytes) = hex::decode(envelope.signature_hex.trim()) else {
        return rejected(
            "REJECTED",
            "ACTIVE",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["assinatura C2PA não é hexadecimal válido".to_string()],
        );
    };

    let verified = match envelope.signer.alg.as_str() {
        "Ed25519" => {
            let Ok(pk_arr): Result<[u8; ED25519_PUBLIC_KEY_LEN], _> = pk_bytes.try_into() else {
                return rejected(
                    "REJECTED",
                    "INVALID_TRUST_ROOT_KEY",
                    Some(&envelope),
                    Some(claim_digest),
                    Some(payload_digest),
                    vec!["chave pública Ed25519 deve ter 32 bytes".to_string()],
                );
            };
            verify_ed25519_strict(&payload, &sig_bytes, &pk_arr).is_ok()
        }
        "ML-DSA-65" => {
            verify_ml_dsa_65(&payload, &sig_bytes, &pk_bytes, Fips204Context::C2paClaimV1).is_ok()
        }
        _ => false,
    };

    if !verified {
        return rejected(
            "REJECTED",
            "ACTIVE",
            Some(&envelope),
            Some(claim_digest),
            Some(payload_digest),
            vec!["assinatura criptográfica C2PA inválida".to_string()],
        );
    }

    C2paVerificationReport {
        ok: true,
        schema: 1,
        profile: C2PA_PROFILE.to_string(),
        status: "VERIFIED".to_string(),
        signature_verified: true,
        signer_kid: Some(envelope.signer.kid),
        signer_issuer: Some(envelope.signer.issuer),
        trust_root_status: "active".to_string(),
        claim_canonical_sha256: Some(claim_digest),
        signed_payload_sha256: Some(payload_digest),
        authority: false,
        findings: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;

    #[test]
    fn verifies_ml_dsa_65_c2pa_claim_with_canonical_context_and_rejects_tampering() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x31u8; 32]);
        let claim = json!({
            "asset_id": "arkhe-demo-01",
            "creator": "did:arkhe:alice"
        });
        let payload =
            build_c2pa_signing_payload(&claim, "k-pqc-1", "arkhe-issuer", "ML-DSA-65").unwrap();
        let sig = sk
            .sign_deterministic(&payload, Fips204Context::C2paClaimV1.as_bytes())
            .expect("sign c2pa");

        let envelope = json!({
            "schema": 1,
            "profile": C2PA_PROFILE,
            "claim": claim,
            "signer": {
                "kid": "k-pqc-1",
                "issuer": "arkhe-issuer",
                "alg": "ML-DSA-65"
            },
            "signature_hex": hex::encode(sig)
        });
        let roots = json!({
            "schema": 1,
            "profile": C2PA_PROFILE,
            "roots": [{
                "kid": "k-pqc-1",
                "issuer": "arkhe-issuer",
                "public_key_hex": hex::encode(pk.to_bytes()),
                "status": "active"
            }]
        });

        let report = verify_c2pa_claim_signature_inner(&envelope.to_string(), &roots.to_string());
        assert!(report.ok);
        assert!(report.signature_verified);
        assert!(!report.authority);

        // Declaração adulterada deve falhar fechado.
        let mut bad_env = envelope;
        bad_env["claim"]["asset_id"] = json!("tampered");
        let bad_report =
            verify_c2pa_claim_signature_inner(&bad_env.to_string(), &roots.to_string());
        assert!(!bad_report.ok);
        assert!(!bad_report.signature_verified);
    }

    #[test]
    fn rejects_duplicate_json_keys_in_c2pa_claim_and_trust_roots() {
        let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x42u8; 32]);
        let pk_hex = hex::encode(pk.to_bytes());

        // Assina o valor final {"a": 2} para garantir que um parser last-key-wins
        // aceitaria silenciosamente {"a": 1, "a": 2}.
        let claim = json!({ "a": 2 });
        let payload =
            build_c2pa_signing_payload(&claim, "k-pqc-dup", "arkhe-issuer", "ML-DSA-65").unwrap();
        let sig_hex = hex::encode(
            sk.sign_deterministic(&payload, Fips204Context::C2paClaimV1.as_bytes())
                .expect("sign c2pa"),
        );

        let valid_roots_json = json!({
            "schema": 1,
            "profile": C2PA_PROFILE,
            "roots": [{
                "kid": "k-pqc-dup",
                "issuer": "arkhe-issuer",
                "public_key_hex": pk_hex,
                "status": "active"
            }]
        })
        .to_string();

        // 1. Chave duplicada diretamente em `claim` ({"a":1,"a":2}) deve ser rejeitada.
        let dup_claim_envelope = format!(
            r#"{{"schema":1,"profile":"{C2PA_PROFILE}","claim":{{"a":1,"a":2}},"signer":{{"kid":"k-pqc-dup","issuer":"arkhe-issuer","alg":"ML-DSA-65"}},"signature_hex":"{sig_hex}"}}"#
        );
        let report_dup_claim =
            verify_c2pa_claim_signature_inner(&dup_claim_envelope, &valid_roots_json);
        assert!(!report_dup_claim.ok);
        assert!(!report_dup_claim.signature_verified);
        assert_eq!(report_dup_claim.trust_root_status, "INVALID_ENVELOPE");
        assert!(
            report_dup_claim
                .findings
                .iter()
                .any(|f| f.contains("chave JSON duplicada")),
            "esperava achado de chave duplicada, obteve: {:?}",
            report_dup_claim.findings
        );

        // 2. Chave duplicada em objeto aninhado dentro de array em `claim` deve ser rejeitada.
        let dup_nested_envelope = format!(
            r#"{{"schema":1,"profile":"{C2PA_PROFILE}","claim":{{"items":[{{"k":1,"k":2}}]}},"signer":{{"kid":"k-pqc-dup","issuer":"arkhe-issuer","alg":"ML-DSA-65"}},"signature_hex":"{sig_hex}"}}"#
        );
        let report_dup_nested =
            verify_c2pa_claim_signature_inner(&dup_nested_envelope, &valid_roots_json);
        assert!(!report_dup_nested.ok);
        assert_eq!(report_dup_nested.trust_root_status, "INVALID_ENVELOPE");
        assert!(report_dup_nested
            .findings
            .iter()
            .any(|f| f.contains("chave JSON duplicada")));

        // 3. Envelope válido com `trust_roots_json` contendo chaves repetidas deve ser rejeitado.
        let valid_envelope_json = json!({
            "schema": 1,
            "profile": C2PA_PROFILE,
            "claim": claim,
            "signer": {
                "kid": "k-pqc-dup",
                "issuer": "arkhe-issuer",
                "alg": "ML-DSA-65"
            },
            "signature_hex": sig_hex
        })
        .to_string();

        let dup_roots_json = format!(
            r#"{{"schema":1,"profile":"{C2PA_PROFILE}","roots":[{{"kid":"k-pqc-dup","issuer":"arkhe-issuer","public_key_hex":"{pk_hex}","status":"revoked","status":"active"}}]}}"#
        );
        let report_dup_roots =
            verify_c2pa_claim_signature_inner(&valid_envelope_json, &dup_roots_json);
        assert!(!report_dup_roots.ok);
        assert!(!report_dup_roots.signature_verified);
        assert_eq!(report_dup_roots.trust_root_status, "INVALID_TRUST_ROOTS");
        assert!(
            report_dup_roots
                .findings
                .iter()
                .any(|f| f.contains("chave JSON duplicada")),
            "esperava achado de chave duplicada em trust_roots, obteve: {:?}",
            report_dup_roots.findings
        );

        // Controle positivo: o mesmo envelope e trust roots sem chaves duplicadas são aceitos.
        let ok_report = verify_c2pa_claim_signature_inner(&valid_envelope_json, &valid_roots_json);
        assert!(ok_report.ok);
        assert!(ok_report.signature_verified);
    }
}
