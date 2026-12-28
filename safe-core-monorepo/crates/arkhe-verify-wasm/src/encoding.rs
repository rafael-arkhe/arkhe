//! Decodificação das entradas vindas do JavaScript, e o formato do trust root.
//!
//! # Convenções de codificação
//!
//! A API é exposta ao JavaScript como `String`/`Vec<u8>`/`bool`, então cada
//! tipo binário precisa de uma codificação textual combinada:
//!
//! - **hex** para valores de tamanho fixo e curto: chaves públicas (32
//!   bytes), assinaturas (64), raízes Merkle (32), digests (32) e provas de
//!   inclusão (n × 32).
//! - **base64** (standard, com padding) para o payload, que é arbitrário e
//!   pode ser binário.
//!
//! Ambos os decodificadores aceitam o prefixo `0x` opcional no hex e são
//! insensíveis a maiúsculas/minúsculas.

use std::collections::BTreeSet;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::error::VerifyError;

/// Uma chave pública Ed25519, como o JavaScript a envia em hex.
pub const PUBLIC_KEY_HEX_LEN: usize = 32;

/// Tamanho de uma chave pública ML-DSA-65 (NIST FIPS 204), em bytes.
pub const ML_DSA_65_PK_LEN: usize = arkhe_pqc_core::ML_DSA_65_PK_LEN;

/// Tamanho de uma chave pública SLH-DSA-SHA2-128s (NIST FIPS 205), em bytes.
pub const SLH_DSA_SHA2_128S_PK_LEN: usize = 32;

/// Decodifica hex de tamanho fixo, exigindo exatamente `N` bytes.
///
/// O tamanho é verificado aqui, e não no ponto de uso, para que uma chave
/// truncada falhe com [`VerifyError::WrongLength`] em vez de silenciosamente
/// virar outra chave.
pub fn decode_fixed_hex<const N: usize>(value: &str) -> Result<[u8; N], VerifyError> {
    arkhe_verify_primitives::hex::decode_fixed_hex_prefixed::<N>(value).map_err(|err| match err {
        arkhe_verify_primitives::hex::HexError::InvalidHex(msg) => VerifyError::InvalidHex(msg),
        arkhe_verify_primitives::hex::HexError::WrongLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
    })
}

/// Decodifica hex de tamanho variável (provas de inclusão, assinaturas).
pub fn decode_hex(value: &str) -> Result<Vec<u8>, VerifyError> {
    arkhe_verify_primitives::hex::decode_hex_prefixed(value).map_err(|err| match err {
        arkhe_verify_primitives::hex::HexError::InvalidHex(msg) => VerifyError::InvalidHex(msg),
        arkhe_verify_primitives::hex::HexError::WrongLength { expected, actual } => {
            VerifyError::WrongLength { expected, actual }
        }
    })
}

/// Codifica bytes como hex minúsculo.
pub fn encode_hex(bytes: &[u8]) -> String {
    arkhe_verify_primitives::hex::encode_hex(bytes)
}

/// Decodifica o payload em base64 standard (com padding).
pub fn decode_base64(value: &str) -> Result<Vec<u8>, VerifyError> {
    BASE64
        .decode(value)
        .map_err(|err| VerifyError::InvalidBase64(err.to_string()))
}

/// O conjunto de chaves públicas em que a verificação confia.
///
/// Serializado como um array JSON de strings hex (Ed25519 de 32 bytes ou
/// ML-DSA-65 de 1952 bytes) e/ou entradas tipadas explícitas:
///
/// ```json
/// [
///   "1f8f...c2",
///   {"suite": "slh-dsa-sha2-128s", "public_key_hex": "a30b...77"}
/// ]
/// ```
///
/// Strings hex simples de 32 bytes são sempre mapeadas estritamente para
/// Ed25519, evitando colisão com chaves SLH-DSA-SHA2-128s (também de 32 bytes).
/// Um array vazio é aceito e não confia em nada — toda verificação de
/// assinatura falha com [`VerifyError::UntrustedKey`], que é o resultado
/// correto para "nenhuma chave é confiável".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustRoot {
    ed25519_keys: BTreeSet<[u8; PUBLIC_KEY_HEX_LEN]>,
    ml_dsa_65_keys: BTreeSet<Vec<u8>>,
    slh_dsa_sha2_128s_keys: BTreeSet<[u8; SLH_DSA_SHA2_128S_PK_LEN]>,
}

enum TrustRootJsonEntry {
    Hex(String),
    Typed(TypedTrustRootEntry),
}

struct TypedTrustRootEntry {
    suite: String,
    public_key_hex: String,
}

impl<'de> serde::Deserialize<'de> for TrustRootJsonEntry {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct EntryVisitor;

        impl<'de> serde::de::Visitor<'de> for EntryVisitor {
            type Value = TrustRootJsonEntry;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a hex public key string or a typed trust root entry object")
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(TrustRootJsonEntry::Hex(v.to_owned()))
            }

            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(TrustRootJsonEntry::Hex(v))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut suite: Option<String> = None;
                let mut public_key_hex: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "suite" => {
                            if suite.is_some() {
                                return Err(serde::de::Error::duplicate_field("suite"));
                            }
                            suite = Some(map.next_value()?);
                        }
                        "public_key_hex" => {
                            if public_key_hex.is_some() {
                                return Err(serde::de::Error::duplicate_field("public_key_hex"));
                            }
                            public_key_hex = Some(map.next_value()?);
                        }
                        other => {
                            return Err(serde::de::Error::unknown_field(
                                other,
                                &["suite", "public_key_hex"],
                            ));
                        }
                    }
                }
                let suite = suite.ok_or_else(|| serde::de::Error::missing_field("suite"))?;
                let public_key_hex = public_key_hex
                    .ok_or_else(|| serde::de::Error::missing_field("public_key_hex"))?;
                Ok(TrustRootJsonEntry::Typed(TypedTrustRootEntry {
                    suite,
                    public_key_hex,
                }))
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

impl TrustRoot {
    /// Interpreta o trust root a partir do JSON.
    ///
    /// Aceita strings hex simples para Ed25519 (32 bytes) e ML-DSA-65
    /// (1952 bytes), bem como objetos tipados
    /// `{"suite": "<suite>", "public_key_hex": "<hex>"}` para `"ed25519"`,
    /// `"ml-dsa-65"` e `"slh-dsa-sha2-128s"`.
    pub fn parse(json: &str) -> Result<Self, VerifyError> {
        let raw: Vec<TrustRootJsonEntry> = serde_json::from_str(json)
            .map_err(|err| VerifyError::InvalidTrustRoot(err.to_string()))?;

        let mut ed25519_keys = BTreeSet::new();
        let mut ml_dsa_65_keys = BTreeSet::new();
        let mut slh_dsa_sha2_128s_keys = BTreeSet::new();
        for entry in raw {
            match entry {
                TrustRootJsonEntry::Hex(hex_str) => {
                    let bytes = decode_hex(&hex_str).map_err(|err| {
                        VerifyError::InvalidTrustRoot(format!("chave `{hex_str}`: {err}"))
                    })?;
                    match bytes.len() {
                        PUBLIC_KEY_HEX_LEN => {
                            let mut fixed = [0u8; PUBLIC_KEY_HEX_LEN];
                            fixed.copy_from_slice(&bytes);
                            ed25519_keys.insert(fixed);
                        }
                        ML_DSA_65_PK_LEN => {
                            ml_dsa_65_keys.insert(bytes);
                        }
                        actual => {
                            return Err(VerifyError::InvalidTrustRoot(format!(
                                "chave `{hex_str}`: tamanho inválido ({actual} bytes; esperava {PUBLIC_KEY_HEX_LEN} bytes para Ed25519 ou {ML_DSA_65_PK_LEN} bytes para ML-DSA-65)"
                            )));
                        }
                    }
                }
                TrustRootJsonEntry::Typed(TypedTrustRootEntry {
                    suite,
                    public_key_hex,
                }) => {
                    let bytes = decode_hex(&public_key_hex).map_err(|err| {
                        VerifyError::InvalidTrustRoot(format!(
                            "chave `{public_key_hex}` (suíte `{suite}`): {err}"
                        ))
                    })?;
                    match suite.as_str() {
                        "ed25519" => {
                            let fixed: [u8; PUBLIC_KEY_HEX_LEN] =
                                bytes.as_slice().try_into().map_err(|_| {
                                    VerifyError::InvalidTrustRoot(format!(
                                        "chave `{public_key_hex}` (suíte `ed25519`): tamanho inválido ({} bytes; esperava {PUBLIC_KEY_HEX_LEN} bytes)",
                                        bytes.len()
                                    ))
                                })?;
                            ed25519_keys.insert(fixed);
                        }
                        "ml-dsa-65" => {
                            if bytes.len() != ML_DSA_65_PK_LEN {
                                return Err(VerifyError::InvalidTrustRoot(format!(
                                    "chave `{public_key_hex}` (suíte `ml-dsa-65`): tamanho inválido ({} bytes; esperava {ML_DSA_65_PK_LEN} bytes)",
                                    bytes.len()
                                )));
                            }
                            ml_dsa_65_keys.insert(bytes);
                        }
                        "slh-dsa-sha2-128s" => {
                            let fixed: [u8; SLH_DSA_SHA2_128S_PK_LEN] =
                                bytes.as_slice().try_into().map_err(|_| {
                                    VerifyError::InvalidTrustRoot(format!(
                                        "chave `{public_key_hex}` (suíte `slh-dsa-sha2-128s`): tamanho inválido ({} bytes; esperava {SLH_DSA_SHA2_128S_PK_LEN} bytes)",
                                        bytes.len()
                                    ))
                                })?;
                            slh_dsa_sha2_128s_keys.insert(fixed);
                        }
                        _ => {
                            return Err(VerifyError::InvalidTrustRoot(format!(
                                "suíte desconhecida `{suite}` no trust root"
                            )));
                        }
                    }
                }
            }
        }
        Ok(Self {
            ed25519_keys,
            ml_dsa_65_keys,
            slh_dsa_sha2_128s_keys,
        })
    }

    /// Adiciona uma chave pública SLH-DSA-SHA2-128s (32 bytes, FIPS 205) ao trust root.
    #[must_use]
    pub fn with_slh_dsa_sha2_128s_key(mut self, key: [u8; SLH_DSA_SHA2_128S_PK_LEN]) -> Self {
        self.slh_dsa_sha2_128s_keys.insert(key);
        self
    }

    /// `true` se `key` (Ed25519, 32 bytes) está no trust root.
    pub fn contains(&self, key: &[u8; PUBLIC_KEY_HEX_LEN]) -> bool {
        self.ed25519_keys.contains(key)
    }

    /// `true` se `key` (ML-DSA-65, 1952 bytes) está no trust root.
    pub fn contains_ml_dsa_65(&self, key: &[u8]) -> bool {
        key.len() == ML_DSA_65_PK_LEN && self.ml_dsa_65_keys.contains(key)
    }

    /// `true` se `key` (SLH-DSA-SHA2-128s, 32 bytes) está no trust root.
    pub fn contains_slh_dsa_sha2_128s(&self, key: &[u8]) -> bool {
        key.try_into()
            .map(|fixed: [u8; SLH_DSA_SHA2_128S_PK_LEN]| {
                self.slh_dsa_sha2_128s_keys.contains(&fixed)
            })
            .unwrap_or(false)
    }

    /// `true` se `key` (Ed25519 ou ML-DSA-65) está no trust root.
    pub fn contains_bytes(&self, key: &[u8]) -> bool {
        if key.len() == PUBLIC_KEY_HEX_LEN {
            let mut fixed = [0u8; PUBLIC_KEY_HEX_LEN];
            fixed.copy_from_slice(key);
            self.ed25519_keys.contains(&fixed)
        } else if key.len() == ML_DSA_65_PK_LEN {
            self.ml_dsa_65_keys.contains(key)
        } else {
            false
        }
    }

    /// Número de chaves confiáveis (Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s).
    pub fn len(&self) -> usize {
        self.ed25519_keys.len() + self.ml_dsa_65_keys.len() + self.slh_dsa_sha2_128s_keys.len()
    }

    /// `true` se o trust root não confia em nenhuma chave.
    pub fn is_empty(&self) -> bool {
        self.ed25519_keys.is_empty()
            && self.ml_dsa_65_keys.is_empty()
            && self.slh_dsa_sha2_128s_keys.is_empty()
    }

    /// Impressões digitais curtas (`xxxx…yyyy`) de cada chave confiável, em
    /// ordem determinística.
    pub fn short_fingerprints(&self) -> Vec<String> {
        self.ed25519_keys
            .iter()
            .map(|key| key.as_slice())
            .chain(self.ml_dsa_65_keys.iter().map(Vec::as_slice))
            .chain(self.slh_dsa_sha2_128s_keys.iter().map(|key| key.as_slice()))
            .map(|key| {
                let hex = encode_hex(key);
                format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
            })
            .collect()
    }
}

/// Um witness, como o JavaScript o envia.
///
/// O witness atesta o mesmo *subject* que o atestador primário: o que o
/// distingue é a chave, e é por isso que o quórum conta **chaves distintas**
/// e não entradas da lista — caso contrário a mesma testemunha repetida
/// duas vezes satisfaria sozinha um quórum de 2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessJson {
    /// Chave pública Ed25519 do witness, em hex.
    pub public_key_hex: String,
    /// Assinatura Ed25519 do *subject*, em hex.
    pub signature_hex: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_hex_round_trips_and_accepts_prefix_and_case() {
        let bytes = [0xabu8; 32];
        let encoded = encode_hex(&bytes);
        assert_eq!(decode_fixed_hex::<32>(&encoded).expect("decodifica"), bytes);
        assert_eq!(
            decode_fixed_hex::<32>(&encoded.to_uppercase()).expect("decodifica"),
            bytes
        );
        assert_eq!(
            decode_fixed_hex::<32>(&format!("0x{encoded}")).expect("decodifica"),
            bytes
        );
    }

    #[test]
    fn fixed_hex_rejects_wrong_length() {
        let short = encode_hex(&[0u8; 31]);
        assert_eq!(
            decode_fixed_hex::<32>(&short),
            Err(VerifyError::WrongLength {
                expected: 32,
                actual: 31
            })
        );
    }

    #[test]
    fn fixed_hex_rejects_non_hex() {
        assert!(matches!(
            decode_fixed_hex::<32>("zzzz"),
            Err(VerifyError::InvalidHex(_))
        ));
        // Comprimento ímpar também é hex inválido.
        assert!(matches!(
            decode_fixed_hex::<32>("abc"),
            Err(VerifyError::InvalidHex(_))
        ));
    }

    #[test]
    fn trust_root_parses_dedupes_and_rejects_malformed() {
        let key_a = encode_hex(&[1u8; 32]);
        let key_b = encode_hex(&[2u8; 32]);

        let root =
            TrustRoot::parse(&format!("[\"{key_a}\",\"{key_b}\",\"{key_a}\"]")).expect("parse");
        assert_eq!(root.len(), 2, "duplicata não deve contar duas vezes");
        assert!(root.contains(&[1u8; 32]));
        assert!(root.contains(&[2u8; 32]));
        assert!(!root.contains(&[3u8; 32]));

        assert!(TrustRoot::parse("[]").expect("parse").is_empty());
        assert!(matches!(
            TrustRoot::parse("{\"não\":\"é array\"}"),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
        assert!(matches!(
            TrustRoot::parse("[\"curta\"]"),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
        assert!(matches!(
            TrustRoot::parse("não é json"),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
    }

    #[test]
    fn trust_root_short_fingerprints_are_deterministic_and_formatted() {
        let mut bytes_a = [0x01u8; 32];
        bytes_a[0] = 0x1f;
        bytes_a[1] = 0x8f;
        bytes_a[30] = 0x9a;
        bytes_a[31] = 0x2c;

        let mut bytes_b = [0x02u8; 32];
        bytes_b[0] = 0xa3;
        bytes_b[1] = 0x0b;
        bytes_b[30] = 0x4d;
        bytes_b[31] = 0x77;

        let root = TrustRoot::parse(&format!(
            "[\"{}\",\"{}\"]",
            encode_hex(&bytes_b),
            encode_hex(&bytes_a)
        ))
        .expect("parse");

        assert_eq!(root.short_fingerprints(), vec!["1f8f…9a2c", "a30b…4d77"]);
    }

    #[test]
    fn trust_root_accepts_ml_dsa_65_and_mixed_keys_and_rejects_invalid_lengths() {
        let mut ed_key = [0x11u8; 32];
        ed_key[0] = 0xaa;
        ed_key[1] = 0xbb;
        ed_key[30] = 0xcc;
        ed_key[31] = 0xdd;

        let mut pqc_key = vec![0x22u8; ML_DSA_65_PK_LEN];
        pqc_key[0] = 0xde;
        pqc_key[1] = 0xad;
        pqc_key[ML_DSA_65_PK_LEN - 2] = 0xbe;
        pqc_key[ML_DSA_65_PK_LEN - 1] = 0xef;

        let ed_hex = encode_hex(&ed_key);
        let pqc_hex = encode_hex(&pqc_key);
        let root = TrustRoot::parse(&format!("[\"{pqc_hex}\",\"{ed_hex}\",\"{pqc_hex}\"]"))
            .expect("parse mixed trust root");

        assert_eq!(root.len(), 2);
        assert!(!root.is_empty());
        assert!(root.contains(&ed_key));
        assert!(root.contains_bytes(&ed_key));
        assert!(root.contains_ml_dsa_65(&pqc_key));
        assert!(root.contains_bytes(&pqc_key));
        assert!(!root.contains_ml_dsa_65(&[0x22u8; 32]));
        assert_eq!(root.short_fingerprints(), vec!["aabb…ccdd", "dead…beef"]);

        let empty = TrustRoot::parse("[]").expect("empty trust root");
        assert!(!empty.contains(&ed_key));
        assert!(!empty.contains_ml_dsa_65(&pqc_key));
        assert!(!empty.contains_bytes(&ed_key));
        assert!(!empty.contains_bytes(&pqc_key));

        let bad_len = encode_hex(&[0x33u8; 64]);
        let err = TrustRoot::parse(&format!("[\"{bad_len}\"]")).unwrap_err();
        assert!(matches!(err, VerifyError::InvalidTrustRoot(_)));
    }

    #[test]
    fn trust_root_typed_slh_dsa_entries_isolate_from_ed25519_and_validate_input() {
        let mut slh_key = [0x44u8; SLH_DSA_SHA2_128S_PK_LEN];
        slh_key[0] = 0x12;
        slh_key[1] = 0x34;
        slh_key[30] = 0x56;
        slh_key[31] = 0x78;
        let slh_hex = encode_hex(&slh_key);

        let ed_key = [0x99u8; PUBLIC_KEY_HEX_LEN];
        let ed_hex = encode_hex(&ed_key);

        let json = format!(
            r#"["{ed_hex}",{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{slh_hex}"}},{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{slh_hex}"}}]"#
        );
        let root = TrustRoot::parse(&json).expect("parse typed trust root");
        assert_eq!(
            root.len(),
            2,
            "duplicata SLH-DSA não deve contar duas vezes"
        );
        assert!(!root.is_empty());

        // Isolamento estrito entre Ed25519 e SLH-DSA-SHA2-128s (ambos 32 bytes).
        assert!(root.contains(&ed_key));
        assert!(!root.contains_slh_dsa_sha2_128s(&ed_key));
        assert!(root.contains_slh_dsa_sha2_128s(&slh_key));
        assert!(!root.contains(&slh_key));
        assert!(!root.contains_bytes(&slh_key));
        assert!(!root.contains_slh_dsa_sha2_128s(&[0x44u8; 31]));
        assert_eq!(root.short_fingerprints(), vec!["9999…9999", "1234…5678"]);

        // Builder explícito produz o mesmo isolamento.
        let built = TrustRoot::default().with_slh_dsa_sha2_128s_key(slh_key);
        assert_eq!(built.len(), 1);
        assert!(!built.is_empty());
        assert!(built.contains_slh_dsa_sha2_128s(&slh_key));
        assert!(!built.contains(&slh_key));

        // Suíte desconhecida, tamanho errado e campo desconhecido falham fechado.
        assert!(matches!(
            TrustRoot::parse(&format!(
                r#"[{{"suite":"ml-dsa-44","public_key_hex":"{slh_hex}"}}]"#
            )),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
        assert!(matches!(
            TrustRoot::parse(&format!(
                r#"[{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{}"}}]"#,
                encode_hex(&[0x44u8; 31])
            )),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
        assert!(matches!(
            TrustRoot::parse(&format!(
                r#"[{{"suite":"slh-dsa-sha2-128s","public_key_hex":"{slh_hex}","extra":true}}]"#
            )),
            Err(VerifyError::InvalidTrustRoot(_))
        ));
    }

    #[test]
    fn base64_decodes_standard_payloads() {
        assert_eq!(decode_base64("aGVsbG8=").expect("decodifica"), b"hello");
        assert_eq!(decode_base64("").expect("decodifica"), b"");
        assert!(matches!(
            decode_base64("!!!não é base64!!!"),
            Err(VerifyError::InvalidBase64(_))
        ));
    }

    #[test]
    fn witness_json_requires_both_fields() {
        let ok: WitnessJson =
            serde_json::from_str(r#"{"public_key_hex":"aa","signature_hex":"bb"}"#).expect("parse");
        assert_eq!(ok.public_key_hex, "aa");
        assert!(serde_json::from_str::<WitnessJson>(r#"{"public_key_hex":"aa"}"#).is_err());
    }
}
