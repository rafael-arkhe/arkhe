//! Strict RFC 8949 §4.2 deterministic CBOR encoder and decoder.
//!
//! Enforces:
//! - Explicit payload size limit ([`MAX_CBOR_PAYLOAD_BYTES`])
//! - Explicit nesting depth limit ([`MAX_CBOR_DEPTH`])
//! - Minimal canonical integer encoding (no overlong argument encodings)
//! - Definite-length items only (indefinite-length items are rejected)
//! - Lexicographically sorted map keys (bytewise order of encoded keys)
//! - No trailing garbage bytes after the root item

use crate::error::VerifyError;

/// Maximum CBOR payload size accepted by the verifier (4 MiB).
pub const MAX_CBOR_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum container nesting depth accepted by the verifier.
pub const MAX_CBOR_DEPTH: usize = 32;

/// Maximum elements allowed in a single CBOR array or map.
pub const MAX_CBOR_ITEMS: usize = 16_384;

/// A deterministic CBOR data model value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CborValue {
    /// Unsigned 64-bit integer (major type 0).
    Uint(u64),
    /// Negative integer `-1 - n` (major type 1).
    NegInt(u64),
    /// Byte string (major type 2).
    Bytes(Vec<u8>),
    /// UTF-8 text string (major type 3).
    Text(String),
    /// Array of CBOR values (major type 4).
    Array(Vec<CborValue>),
    /// Map of CBOR key-value pairs sorted canonically (major type 5).
    Map(Vec<(CborValue, CborValue)>),
    /// Boolean value (major type 7, simple values 20/21).
    Bool(bool),
    /// Null value (major type 7, simple value 22).
    Null,
}

impl CborValue {
    /// Looks up a text key in a CBOR map.
    #[must_use]
    pub fn map_get(&self, key: &str) -> Option<&CborValue> {
        let CborValue::Map(entries) = self else {
            return None;
        };
        entries.iter().find_map(|(k, v)| match k {
            CborValue::Text(s) if s == key => Some(v),
            _ => None,
        })
    }

    /// Returns the inner text slice if this value is [`CborValue::Text`].
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            CborValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the inner byte slice if this value is [`CborValue::Bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            CborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner unsigned integer if this value is [`CborValue::Uint`].
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            CborValue::Uint(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the inner boolean if this value is [`CborValue::Bool`].
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            CborValue::Bool(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the inner slice if this value is [`CborValue::Array`].
    #[must_use]
    pub fn as_array(&self) -> Option<&[CborValue]> {
        match self {
            CborValue::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    /// Returns the inner entries if this value is [`CborValue::Map`].
    #[must_use]
    pub fn as_map(&self) -> Option<&[(CborValue, CborValue)]> {
        match self {
            CborValue::Map(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}

/// Encodes `value` into strict RFC 8949 §4.2 deterministic CBOR bytes.
///
/// Map keys are automatically sorted in canonical bytewise encoded order.
#[must_use]
pub fn encode_canonical(value: &CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(value, &mut out);
    out
}

fn encode_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let hi = major << 5;
    if val < 24 {
        out.push(hi | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(hi | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(hi | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(hi | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(hi | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_into(value: &CborValue, out: &mut Vec<u8>) {
    match value {
        CborValue::Uint(v) => encode_head(0, *v, out),
        CborValue::NegInt(v) => encode_head(1, *v, out),
        CborValue::Bytes(b) => {
            encode_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        CborValue::Text(s) => {
            encode_head(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        CborValue::Array(items) => {
            encode_head(4, items.len() as u64, out);
            for item in items {
                encode_into(item, out);
            }
        }
        CborValue::Map(entries) => {
            let mut encoded_pairs: Vec<(Vec<u8>, Vec<u8>)> = entries
                .iter()
                .map(|(k, v)| (encode_canonical(k), encode_canonical(v)))
                .collect();
            encoded_pairs.sort_by(|a, b| a.0.cmp(&b.0));
            encode_head(5, encoded_pairs.len() as u64, out);
            for (k_bytes, v_bytes) in encoded_pairs {
                out.extend_from_slice(&k_bytes);
                out.extend_from_slice(&v_bytes);
            }
        }
        CborValue::Bool(false) => out.push(0xf4),
        CborValue::Bool(true) => out.push(0xf5),
        CborValue::Null => out.push(0xf6),
    }
}

/// Decodes `bytes` as strict RFC 8949 §4.2 deterministic CBOR.
pub fn decode_canonical(bytes: &[u8]) -> Result<CborValue, VerifyError> {
    if bytes.is_empty() {
        return Err(VerifyError::InvalidCbor("payload CBOR vazio".to_string()));
    }
    if bytes.len() > MAX_CBOR_PAYLOAD_BYTES {
        return Err(VerifyError::InvalidCbor(format!(
            "payload CBOR excede limite máximo ({} > {} bytes)",
            bytes.len(),
            MAX_CBOR_PAYLOAD_BYTES
        )));
    }

    let mut pos = 0usize;
    let value = decode_item(bytes, &mut pos, 0)?;
    if pos != bytes.len() {
        return Err(VerifyError::InvalidCbor(format!(
            "bytes excedentes após o item CBOR raiz ({} restantes)",
            bytes.len() - pos
        )));
    }
    Ok(value)
}

fn read_byte(bytes: &[u8], pos: &mut usize) -> Result<u8, VerifyError> {
    let b = *bytes
        .get(*pos)
        .ok_or_else(|| VerifyError::InvalidCbor("fim inesperado do stream CBOR".to_string()))?;
    *pos += 1;
    Ok(b)
}

fn read_slice<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], VerifyError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| VerifyError::InvalidCbor("overflow de comprimento CBOR".to_string()))?;
    if end > bytes.len() {
        return Err(VerifyError::InvalidCbor(
            "payload CBOR truncado antes do fim declarado".to_string(),
        ));
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_canonical_arg(bytes: &[u8], pos: &mut usize, additional: u8) -> Result<u64, VerifyError> {
    match additional {
        0..=23 => Ok(u64::from(additional)),
        24 => {
            let v = u64::from(read_byte(bytes, pos)?);
            if v < 24 {
                return Err(VerifyError::InvalidCbor(
                    "inteiro CBOR não-canónico (1 byte para valor < 24)".to_string(),
                ));
            }
            Ok(v)
        }
        25 => {
            let slice = read_slice(bytes, pos, 2)?;
            let v = u64::from(u16::from_be_bytes([slice[0], slice[1]]));
            if v <= u64::from(u8::MAX) {
                return Err(VerifyError::InvalidCbor(
                    "inteiro CBOR não-canónico (2 bytes para valor <= 255)".to_string(),
                ));
            }
            Ok(v)
        }
        26 => {
            let slice = read_slice(bytes, pos, 4)?;
            let v = u64::from(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]));
            if v <= u64::from(u16::MAX) {
                return Err(VerifyError::InvalidCbor(
                    "inteiro CBOR não-canónico (4 bytes para valor <= 65535)".to_string(),
                ));
            }
            Ok(v)
        }
        27 => {
            let slice = read_slice(bytes, pos, 8)?;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err(VerifyError::InvalidCbor(
                    "inteiro CBOR não-canónico (8 bytes para valor <= u32::MAX)".to_string(),
                ));
            }
            Ok(v)
        }
        31 => Err(VerifyError::InvalidCbor(
            "comprimento indefinido proibido em CBOR determinístico (RFC 8949 §4.2)".to_string(),
        )),
        _ => Err(VerifyError::InvalidCbor(format!(
            "informação adicional CBOR inválida: {additional}"
        ))),
    }
}

fn decode_item(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<CborValue, VerifyError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(VerifyError::InvalidCbor(format!(
            "profundidade CBOR excede limite máximo ({MAX_CBOR_DEPTH})"
        )));
    }
    let initial = read_byte(bytes, pos)?;
    let major = initial >> 5;
    let additional = initial & 0x1f;

    match major {
        0 => Ok(CborValue::Uint(read_canonical_arg(bytes, pos, additional)?)),
        1 => Ok(CborValue::NegInt(read_canonical_arg(
            bytes, pos, additional,
        )?)),
        2 => {
            let len_u64 = read_canonical_arg(bytes, pos, additional)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                VerifyError::InvalidCbor("comprimento de bytes excede usize".to_string())
            })?;
            let slice = read_slice(bytes, pos, len)?;
            Ok(CborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len_u64 = read_canonical_arg(bytes, pos, additional)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                VerifyError::InvalidCbor("comprimento de texto excede usize".to_string())
            })?;
            let slice = read_slice(bytes, pos, len)?;
            let s = std::str::from_utf8(slice).map_err(|_| {
                VerifyError::InvalidCbor("texto CBOR não é UTF-8 válido".to_string())
            })?;
            Ok(CborValue::Text(s.to_string()))
        }
        4 => {
            let len_u64 = read_canonical_arg(bytes, pos, additional)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                VerifyError::InvalidCbor("tamanho de array CBOR excede usize".to_string())
            })?;
            if len > MAX_CBOR_ITEMS {
                return Err(VerifyError::InvalidCbor(format!(
                    "array CBOR excede limite de elementos ({len} > {MAX_CBOR_ITEMS})"
                )));
            }
            let mut items = Vec::with_capacity(len.min(256));
            for _ in 0..len {
                items.push(decode_item(bytes, pos, depth + 1)?);
            }
            Ok(CborValue::Array(items))
        }
        5 => {
            let len_u64 = read_canonical_arg(bytes, pos, additional)?;
            let len = usize::try_from(len_u64).map_err(|_| {
                VerifyError::InvalidCbor("tamanho de mapa CBOR excede usize".to_string())
            })?;
            if len > MAX_CBOR_ITEMS {
                return Err(VerifyError::InvalidCbor(format!(
                    "mapa CBOR excede limite de entradas ({len} > {MAX_CBOR_ITEMS})"
                )));
            }
            let mut entries = Vec::with_capacity(len.min(256));
            let mut prev_key_slice: Option<&[u8]> = None;
            for _ in 0..len {
                let key_start = *pos;
                let key = decode_item(bytes, pos, depth + 1)?;
                let key_slice = &bytes[key_start..*pos];
                if let Some(prev) = prev_key_slice {
                    match prev.cmp(key_slice) {
                        std::cmp::Ordering::Less => {}
                        std::cmp::Ordering::Equal => {
                            return Err(VerifyError::InvalidCbor(
                                "chave duplicada em mapa CBOR determinístico".to_string(),
                            ));
                        }
                        std::cmp::Ordering::Greater => {
                            return Err(VerifyError::InvalidCbor(
                                "chaves de mapa CBOR fora de ordem canónica (RFC 8949 §4.2)"
                                    .to_string(),
                            ));
                        }
                    }
                }
                prev_key_slice = Some(key_slice);
                let val = decode_item(bytes, pos, depth + 1)?;
                entries.push((key, val));
            }
            Ok(CborValue::Map(entries))
        }
        7 => match additional {
            20 => Ok(CborValue::Bool(false)),
            21 => Ok(CborValue::Bool(true)),
            22 => Ok(CborValue::Null),
            _ => Err(VerifyError::InvalidCbor(format!(
                "valor simples/float CBOR não suportado: {additional}"
            ))),
        },
        _ => Err(VerifyError::InvalidCbor(format!(
            "tipo principal CBOR não suportado: {major}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_cbor_roundtrip_sorts_map_keys() {
        let value = CborValue::Map(vec![
            (CborValue::Text("zeta".into()), CborValue::Uint(2)),
            (CborValue::Text("alpha".into()), CborValue::Bool(true)),
            (CborValue::Text("b".into()), CborValue::Bytes(vec![1, 2, 3])),
        ]);
        let encoded = encode_canonical(&value);
        let decoded = decode_canonical(&encoded).expect("canonical decode");
        // RFC 8949 §4.2 sorts by encoded key byte order: "b" (len 1: 0x61 'b') < "zeta" (0x64) < "alpha" (0x65)
        let entries = decoded.as_map().expect("map");
        assert_eq!(entries[0].0.as_text(), Some("b"));
        assert_eq!(entries[1].0.as_text(), Some("zeta"));
        assert_eq!(entries[2].0.as_text(), Some("alpha"));
    }

    #[test]
    fn rejects_non_canonical_int_and_unsorted_keys() {
        // Non-canonical 1-byte encoding of 5 (0x18 0x05 instead of 0x05)
        assert!(decode_canonical(&[0x18, 0x05]).is_err());
        // Indefinite length array (0x9f 0xff)
        assert!(decode_canonical(&[0x9f, 0xff]).is_err());
        // Map with keys out of order: {"b": 1, "a": 2}
        let unsorted = [0xa2, 0x61, b'b', 0x01, 0x61, b'a', 0x02];
        assert!(decode_canonical(&unsorted).is_err());
    }
}
