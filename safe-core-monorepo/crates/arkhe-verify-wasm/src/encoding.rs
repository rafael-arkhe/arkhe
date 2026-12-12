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
pub const ML_DSA_65_PK_LEN: usize = arkhe_verify_primitives::signature::ML_DSA_65_PUBLIC_KEY_LEN;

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
/// Serializado como um array JSON de strings hex:
///
/// ```json
/// ["1f8f...c2", "a30b...77"]
/// ```
///
/// Um array vazio é aceito e não confia em nada — toda verificação de
/// assinatura falha com [`VerifyError::UntrustedKey`], que é o resultado
/// correto para "nenhuma chave é confiável".
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustRoot {
    ed25519_keys: BTreeSet<[u8; PUBLIC_KEY_HEX_LEN]>,
    ml_dsa_65_keys: BTreeSet<Vec<u8>>,
}

impl TrustRoot {
    /// Interpreta o trust root a partir do JSON.
    ///
    /// Aceita chaves públicas Ed25519 (32 bytes) e ML-DSA-65 (1952 bytes) em hex.
    pub fn parse(json: &str) -> Result<Self, VerifyError> {
        let raw: Vec<String> = serde_json::from_str(json)
            .map_err(|err| VerifyError::InvalidTrustRoot(err.to_string()))?;

        let mut ed25519_keys = BTreeSet::new();
        let mut ml_dsa_65_keys = BTreeSet::new();
        for entry in raw {
            let bytes = decode_hex(&entry)
                .map_err(|err| VerifyError::InvalidTrustRoot(format!("chave `{entry}`: {err}")))?;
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
                        "chave `{entry}`: tamanho inválido ({actual} bytes; esperava {PUBLIC_KEY_HEX_LEN} bytes para Ed25519 ou {ML_DSA_65_PK_LEN} bytes para ML-DSA-65)"
                    )));
                }
            }
        }
        Ok(Self {
            ed25519_keys,
            ml_dsa_65_keys,
        })
    }

    /// `true` se `key` (Ed25519, 32 bytes) está no trust root.
    pub fn contains(&self, key: &[u8; PUBLIC_KEY_HEX_LEN]) -> bool {
        self.ed25519_keys.contains(key)
    }

    /// `true` se `key` (ML-DSA-65, 1952 bytes) está no trust root.
    pub fn contains_ml_dsa_65(&self, key: &[u8]) -> bool {
        key.len() == ML_DSA_65_PK_LEN && self.ml_dsa_65_keys.contains(key)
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

    /// Número de chaves confiáveis (Ed25519 + ML-DSA-65).
    pub fn len(&self) -> usize {
        self.ed25519_keys.len() + self.ml_dsa_65_keys.len()
    }

    /// `true` se o trust root não confia em nenhuma chave.
    pub fn is_empty(&self) -> bool {
        self.ed25519_keys.is_empty() && self.ml_dsa_65_keys.is_empty()
    }

    /// Impressões digitais curtas (`xxxx…yyyy`) de cada chave confiável, em
    /// ordem determinística.
    pub fn short_fingerprints(&self) -> Vec<String> {
        self.ed25519_keys
            .iter()
            .map(|key| key.as_slice())
            .chain(self.ml_dsa_65_keys.iter().map(Vec::as_slice))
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
