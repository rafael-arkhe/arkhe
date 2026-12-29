use crate::{
    verify_consistency_proof, verify_inclusion_proof, ConsistencyProof, InclusionProof, Mmr,
    PROFILE_ID,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use unicode_normalization::UnicodeNormalization;
use wasm_bindgen::prelude::*;

/// Desserializa JSON em modo estrito AACA-F0.1 (`UTF-8 -> NFC -> RFC 8785`),
/// rejeitando chaves duplicadas, colisões Unicode NFC e tokens remanescentes
/// recursivamente antes da desserialização tipada.
fn from_strict_json_str<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, String> {
    let mut duplicate_key: Option<String> = None;
    let mut deserializer = serde_json::Deserializer::from_str(raw);

    let scan_result = serde::de::DeserializeSeed::deserialize(
        StrictJsonKeyChecker {
            duplicate_key: &mut duplicate_key,
        },
        &mut deserializer,
    );

    if let Some(key) = duplicate_key {
        return Err(format!(
            "chave JSON duplicada ou colisão NFC rejeitada sob F0.1: {key}"
        ));
    }
    scan_result.map_err(|e| format!("JSON inválido sob F0.1: {e}"))?;
    deserializer
        .end()
        .map_err(|e| format!("tokens remanescentes proibidos sob F0.1: {e}"))?;

    serde_json::from_str(raw).map_err(|e| format!("falha ao desserializar JSON: {e}"))
}

struct StrictJsonKeyChecker<'a> {
    duplicate_key: &'a mut Option<String>,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJsonKeyChecker<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valor JSON válido sem chaves duplicadas (F0.1)")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i128<E>(self, _value: i128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u128<E>(self, _value: u128) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_bytes<E>(self, _value: &[u8]) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_byte_buf<E>(self, _value: Vec<u8>) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        while seq
            .next_element_seed(StrictJsonKeyChecker {
                duplicate_key: self.duplicate_key,
            })?
            .is_some()
        {}
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            let norm_key: String = key.nfc().collect();
            if !seen.insert(norm_key.clone()) {
                *self.duplicate_key = Some(norm_key);
                return Err(serde::de::Error::custom(
                    "chave JSON duplicada ou colisão NFC",
                ));
            }
            map.next_value_seed(StrictJsonKeyChecker {
                duplicate_key: self.duplicate_key,
            })?;
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct RootAndProofOutput {
    profile: String,
    root_hash_hex: String,
    inclusion_proof_hashes: Vec<String>,
    inclusion_proof_directions: Vec<String>,
}

#[derive(Serialize)]
struct ConsistencyProofOutput {
    profile: String,
    old_size: u64,
    new_size: u64,
    old_root_hex: String,
    new_root_hex: String,
    old_peaks: Vec<String>,
    right_siblings: Vec<String>,
    new_peaks: Vec<String>,
}

#[derive(Deserialize)]
struct ProofJsonInput {
    profile: Option<String>,
    leaf_index: u64,
    total_leaves: u64,
    #[serde(alias = "inclusion_proof_hashes", alias = "siblings")]
    hashes: Vec<serde_json::Value>,
    #[serde(alias = "inclusion_proof_directions")]
    directions: Vec<String>,
}

#[derive(Deserialize)]
struct ConsistencyProofJsonInput {
    profile: Option<String>,
    old_size: u64,
    new_size: u64,
    old_peaks: Vec<serde_json::Value>,
    right_siblings: Vec<serde_json::Value>,
    new_peaks: Vec<serde_json::Value>,
}

fn parse_hash_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!("expected 32-byte hash, got {} bytes", bytes.len()));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn parse_hash_value(val: &serde_json::Value) -> Result<[u8; 32], String> {
    if let Some(s) = val.as_str() {
        return parse_hash_hex(s);
    }
    if let Some(arr) = val.as_array() {
        if arr.len() != 32 {
            return Err(format!("expected 32-byte array, got {}", arr.len()));
        }
        let mut out = [0u8; 32];
        for (i, item) in arr.iter().enumerate() {
            let byte = item
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| "invalid byte value in hash array".to_string())?;
            out[i] = byte;
        }
        return Ok(out);
    }
    Err("hash must be a 64-char hex string or 32-byte array".to_string())
}

fn parse_hash_vec(values: &[serde_json::Value]) -> Result<Vec<[u8; 32]>, String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        out.push(parse_hash_value(v)?);
    }
    Ok(out)
}

/// Computes the `AKG-MMR-v2` root hash from a JSON array of 64-char hex leaf strings.
#[wasm_bindgen]
pub fn compute_mmr_root_json(leaves_hex_json: &str) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        from_strict_json_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    let mut mmr = Mmr::new();
    for leaf_hex in leaves_hex {
        mmr.append(parse_hash_hex(&leaf_hex)?);
    }
    Ok(hex::encode(mmr.root()))
}

/// Computes the `AKG-MMR-v2` root and O(log N) inclusion proof for `target_index`
/// from a JSON array of 64-char hex leaf strings.
#[wasm_bindgen]
pub fn mmr_root_and_proof_json(
    leaves_hex_json: &str,
    target_index: usize,
) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        from_strict_json_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    let mut mmr = Mmr::new();
    for leaf_hex in leaves_hex {
        mmr.append(parse_hash_hex(&leaf_hex)?);
    }
    let root_hash_hex = hex::encode(mmr.root());
    let proof = mmr
        .generate_proof(target_index)
        .map_err(|e| e.to_string())?;
    let output = RootAndProofOutput {
        profile: proof.profile.clone(),
        root_hash_hex,
        inclusion_proof_hashes: proof.hashes_hex(),
        inclusion_proof_directions: proof.directions,
    };
    serde_json::to_string(&output).map_err(|e| format!("serialization error: {e}"))
}

/// Generates an `AKG-MMR-v2` M-to-N consistency proof JSON from a JSON array of 64-char hex leaves.
#[wasm_bindgen]
pub fn mmr_consistency_proof_json(
    leaves_hex_json: &str,
    old_size: usize,
) -> Result<String, String> {
    let leaves_hex: Vec<String> =
        from_strict_json_str(leaves_hex_json).map_err(|e| format!("invalid leaves JSON: {e}"))?;
    if old_size > leaves_hex.len() {
        return Err(format!(
            "old_size ({old_size}) exceeds leaf count ({})",
            leaves_hex.len()
        ));
    }
    let mut mmr = Mmr::new();
    let mut old_root = mmr.root();
    for (idx, leaf_hex) in leaves_hex.iter().enumerate() {
        mmr.append(parse_hash_hex(leaf_hex)?);
        if idx + 1 == old_size {
            old_root = mmr.root();
        }
    }
    let new_root = mmr.root();
    let proof = mmr
        .generate_consistency_proof(old_size)
        .map_err(|e| e.to_string())?;
    let output = ConsistencyProofOutput {
        profile: proof.profile.clone(),
        old_size: proof.old_size,
        new_size: proof.new_size,
        old_root_hex: hex::encode(old_root),
        new_root_hex: hex::encode(new_root),
        old_peaks: proof.old_peaks_hex(),
        right_siblings: proof.right_siblings_hex(),
        new_peaks: proof.new_peaks_hex(),
    };
    serde_json::to_string(&output).map_err(|e| format!("serialization error: {e}"))
}

/// Verifies a serialized `AKG-MMR-v2` inclusion proof JSON against a hex leaf and hex root.
///
/// Accepts proof hashes encoded either as 64-char hex strings or 32-byte integer arrays
/// (matching `Digest32` serde JSON representation). Rejects unversioned or mismatched profiles
/// and never panics on untrusted input.
#[wasm_bindgen]
pub fn verify_inclusion_proof_json(
    leaf_hex: &str,
    proof_json: &str,
    expected_root_hex: &str,
) -> bool {
    let Ok(leaf) = parse_hash_hex(leaf_hex) else {
        return false;
    };
    let Ok(expected_root) = parse_hash_hex(expected_root_hex) else {
        return false;
    };
    let Ok(parsed) = from_strict_json_str::<ProofJsonInput>(proof_json) else {
        return false;
    };
    let Some(profile) = parsed.profile else {
        return false;
    };
    if profile != PROFILE_ID {
        return false;
    }

    let Ok(hashes) = parse_hash_vec(&parsed.hashes) else {
        return false;
    };

    let proof = InclusionProof {
        profile,
        leaf_index: parsed.leaf_index,
        total_leaves: parsed.total_leaves,
        hashes,
        directions: parsed.directions,
    };

    verify_inclusion_proof(&leaf, &proof, &expected_root)
}

/// Verifies a serialized `AKG-MMR-v2` consistency proof JSON against `old_root_hex` and `new_root_hex`.
/// Never panics on untrusted input.
#[wasm_bindgen]
pub fn verify_consistency_proof_json(
    old_root_hex: &str,
    new_root_hex: &str,
    proof_json: &str,
) -> bool {
    let Ok(old_root) = parse_hash_hex(old_root_hex) else {
        return false;
    };
    let Ok(new_root) = parse_hash_hex(new_root_hex) else {
        return false;
    };
    let Ok(parsed) = from_strict_json_str::<ConsistencyProofJsonInput>(proof_json) else {
        return false;
    };
    let Some(profile) = parsed.profile else {
        return false;
    };
    if profile != PROFILE_ID {
        return false;
    }

    let Ok(old_peaks) = parse_hash_vec(&parsed.old_peaks) else {
        return false;
    };
    let Ok(right_siblings) = parse_hash_vec(&parsed.right_siblings) else {
        return false;
    };
    let Ok(new_peaks) = parse_hash_vec(&parsed.new_peaks) else {
        return false;
    };

    let proof = ConsistencyProof {
        profile,
        old_size: parsed.old_size,
        new_size: parsed.new_size,
        old_peaks,
        right_siblings,
        new_peaks,
    };

    verify_consistency_proof(&old_root, &new_root, &proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_json_field(json: &str, fragment: &str) -> String {
        let trimmed = json.trim_end();
        assert!(trimmed.ends_with('}'));
        let mut out = trimmed[..trimmed.len() - 1].to_string();
        out.push(',');
        out.push_str(fragment);
        out.push('}');
        out
    }

    #[test]
    fn verify_inclusion_proof_json_rejects_f01_duplicate_and_nfc_keys() {
        let leaf0 = "00".repeat(32);
        let leaf1 = "11".repeat(32);
        let leaves_json = format!(r#"["{leaf0}","{leaf1}"]"#);
        let generated_raw = mmr_root_and_proof_json(&leaves_json, 0).expect("gerar prova válida");
        let generated: serde_json::Value = serde_json::from_str(&generated_raw).unwrap();
        let root_hex = generated["root_hash_hex"].as_str().unwrap();

        let valid_proof = serde_json::json!({
            "profile": generated["profile"],
            "leaf_index": 0,
            "total_leaves": 2,
            "hashes": generated["inclusion_proof_hashes"],
            "directions": generated["inclusion_proof_directions"],
        })
        .to_string();

        assert!(verify_inclusion_proof_json(&leaf0, &valid_proof, root_hex));

        // Chave conhecida duplicada
        let dup_known = append_json_field(&valid_proof, r#""leaf_index":0"#);
        assert!(
            !verify_inclusion_proof_json(&leaf0, &dup_known, root_hex),
            "deve rejeitar chave conhecida duplicada (F0.1)"
        );

        // Chave desconhecida duplicada
        let dup_unknown = append_json_field(&valid_proof, r#""extra":1,"extra":2"#);
        assert!(
            !verify_inclusion_proof_json(&leaf0, &dup_unknown, root_hex),
            "deve rejeitar chave desconhecida duplicada (F0.1)"
        );

        // Chave duplicada via escape Unicode
        let dup_escaped = append_json_field(&valid_proof, r#""extra":1,"\u0065xtra":2"#);
        assert!(
            !verify_inclusion_proof_json(&leaf0, &dup_escaped, root_hex),
            "deve rejeitar chave duplicada por escape Unicode (F0.1)"
        );

        // Colisão Unicode NFC ("café" composto vs decomposto)
        let dup_nfc = append_json_field(&valid_proof, r#""caf\u00e9":1,"cafe\u0301":2"#);
        assert!(
            !verify_inclusion_proof_json(&leaf0, &dup_nfc, root_hex),
            "deve rejeitar colisão Unicode NFC de chaves (F0.1)"
        );

        // Tokens remanescentes após o objeto raiz
        let trailing = format!("{valid_proof} {{\"trailing\":true}}");
        assert!(
            !verify_inclusion_proof_json(&leaf0, &trailing, root_hex),
            "deve rejeitar tokens remanescentes (F0.1)"
        );
    }

    #[test]
    fn verify_consistency_proof_json_rejects_f01_duplicate_and_nfc_keys() {
        let leaf0 = "aa".repeat(32);
        let leaf1 = "bb".repeat(32);
        let leaf2 = "cc".repeat(32);
        let leaves_json = format!(r#"["{leaf0}","{leaf1}","{leaf2}"]"#);
        let generated_raw =
            mmr_consistency_proof_json(&leaves_json, 1).expect("gerar prova de consistência");
        let generated: serde_json::Value = serde_json::from_str(&generated_raw).unwrap();
        let old_root = generated["old_root_hex"].as_str().unwrap();
        let new_root = generated["new_root_hex"].as_str().unwrap();

        assert!(verify_consistency_proof_json(
            old_root,
            new_root,
            &generated_raw
        ));

        let dup_unknown = append_json_field(&generated_raw, r#""extra":1,"extra":2"#);
        assert!(
            !verify_consistency_proof_json(old_root, new_root, &dup_unknown),
            "deve rejeitar chave desconhecida duplicada em consistência (F0.1)"
        );

        let dup_nfc = append_json_field(&generated_raw, r#""caf\u00e9":1,"cafe\u0301":2"#);
        assert!(
            !verify_consistency_proof_json(old_root, new_root, &dup_nfc),
            "deve rejeitar colisão Unicode NFC em consistência (F0.1)"
        );

        let trailing = format!("{generated_raw} {{\"trailing\":1}}");
        assert!(
            !verify_consistency_proof_json(old_root, new_root, &trailing),
            "deve rejeitar tokens remanescentes em consistência (F0.1)"
        );
    }
}
