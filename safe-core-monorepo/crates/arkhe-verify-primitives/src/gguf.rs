//! Shared GGUF binary header parsing (magic, version, tensor count, metadata KV count).

use std::fmt;

/// The 4-byte magic prefix of a GGUF file (`"GGUF"`).
pub const GGUF_MAGIC: [u8; 4] = *b"GGUF";

/// Total length of a GGUF v2/v3 header in bytes: magic (4) + version (4) +
/// tensor count (8) + metadata KV count (8).
pub const GGUF_HEADER_LEN: usize = 24;

/// GGUF format versions supported by the header parser (v2 and v3).
pub const GGUF_SUPPORTED_VERSIONS: [u32; 2] = [2, 3];

/// Validated GGUF v2/v3 header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufHeader {
    /// GGUF format version (2 or 3).
    pub version: u32,
    /// Non-negative number of tensors declared in the header.
    pub tensor_count: u64,
    /// Non-negative number of metadata key-value entries declared in the header.
    pub metadata_kv_count: u64,
}

/// Structured error returned by [`parse_gguf_header`], preserving any partial
/// fields that could be decoded before failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GgufHeaderError {
    /// Fewer than 4 bytes were provided, so the magic prefix is incomplete.
    TruncatedMagic {
        /// Number of bytes available in the input slice.
        available_bytes: usize,
    },
    /// The first 4 bytes are not `b"GGUF"`.
    InvalidMagic {
        /// The 4 bytes actually found at offset 0.
        found: [u8; 4],
    },
    /// Fewer than 8 bytes were provided, so the little-endian version is incomplete.
    TruncatedVersion {
        /// Number of bytes available in the input slice.
        available_bytes: usize,
    },
    /// The declared GGUF version is not in [`GGUF_SUPPORTED_VERSIONS`].
    UnsupportedVersion {
        /// The little-endian version read at offset 4.
        version: u32,
        /// `true` if `version != 0 && version & 0x0000_FFFF == 0`, indicating
        /// swapped endianness (as diagnosed by `llama.cpp/ggml/src/gguf.cpp`).
        swapped_endianness: bool,
    },
    /// The tensor count field (signed `i64` at offset 8) is negative.
    NegativeTensorCount {
        /// Parsed GGUF version.
        version: u32,
        /// The negative `i64` tensor count read at offset 8.
        raw_tensor_count: i64,
        /// The metadata KV count if present and non-negative.
        metadata_kv_count: Option<u64>,
    },
    /// The metadata KV count field (signed `i64` at offset 16) is negative.
    NegativeMetadataKvCount {
        /// Parsed GGUF version.
        version: u32,
        /// The tensor count if present and non-negative.
        tensor_count: Option<u64>,
        /// The negative `i64` metadata KV count read at offset 16.
        raw_metadata_kv_count: i64,
    },
    /// Fewer than 24 bytes were provided, so one or both count fields are missing.
    TruncatedCounts {
        /// Parsed GGUF version.
        version: u32,
        /// Number of bytes available in the input slice.
        available_bytes: usize,
        /// The tensor count if present and non-negative.
        tensor_count: Option<u64>,
        /// The metadata KV count if present and non-negative.
        metadata_kv_count: Option<u64>,
    },
}

impl fmt::Display for GgufHeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedMagic { available_bytes } => {
                write!(f, "truncated GGUF magic: {available_bytes} bytes")
            }
            Self::InvalidMagic { .. } => write!(f, "invalid GGUF magic"),
            Self::TruncatedVersion { available_bytes } => {
                write!(f, "truncated GGUF version: {available_bytes} bytes")
            }
            Self::UnsupportedVersion { version, .. } => {
                write!(f, "unsupported GGUF version: {version}")
            }
            Self::NegativeTensorCount {
                raw_tensor_count, ..
            } => write!(f, "negative GGUF tensor count: {raw_tensor_count}"),
            Self::NegativeMetadataKvCount {
                raw_metadata_kv_count,
                ..
            } => write!(
                f,
                "negative GGUF metadata KV count: {raw_metadata_kv_count}"
            ),
            Self::TruncatedCounts {
                available_bytes, ..
            } => write!(f, "truncated GGUF header counts: {available_bytes} bytes"),
        }
    }
}

impl std::error::Error for GgufHeaderError {}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let field: [u8; 4] = bytes.get(offset..offset.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(field))
}

fn read_i64_le(bytes: &[u8], offset: usize) -> Option<i64> {
    let field: [u8; 8] = bytes.get(offset..offset.checked_add(8)?)?.try_into().ok()?;
    Some(i64::from_le_bytes(field))
}

/// Parses and validates the 24-byte GGUF v2/v3 header from `bytes`.
pub fn parse_gguf_header(bytes: &[u8]) -> Result<GgufHeader, GgufHeaderError> {
    let available_bytes = bytes.len();

    let magic: [u8; 4] = match bytes.get(..GGUF_MAGIC.len()) {
        Some(slice) => {
            let mut out = [0u8; 4];
            out.copy_from_slice(slice);
            out
        }
        None => return Err(GgufHeaderError::TruncatedMagic { available_bytes }),
    };

    if magic != GGUF_MAGIC {
        return Err(GgufHeaderError::InvalidMagic { found: magic });
    }

    let version = match read_u32_le(bytes, 4) {
        Some(v) => v,
        None => return Err(GgufHeaderError::TruncatedVersion { available_bytes }),
    };

    if !GGUF_SUPPORTED_VERSIONS.contains(&version) {
        let swapped_endianness = version != 0 && version & 0x0000_FFFF == 0;
        return Err(GgufHeaderError::UnsupportedVersion {
            version,
            swapped_endianness,
        });
    }

    let raw_tensor = read_i64_le(bytes, 8);
    let raw_kv = read_i64_le(bytes, 16);

    let tensor_count = raw_tensor.and_then(|c| (c >= 0).then_some(c as u64));
    let metadata_kv_count = raw_kv.and_then(|c| (c >= 0).then_some(c as u64));

    if let Some(raw_tensor_count) = raw_tensor.filter(|&c| c < 0) {
        return Err(GgufHeaderError::NegativeTensorCount {
            version,
            raw_tensor_count,
            metadata_kv_count,
        });
    }

    if let Some(raw_metadata_kv_count) = raw_kv.filter(|&c| c < 0) {
        return Err(GgufHeaderError::NegativeMetadataKvCount {
            version,
            tensor_count,
            raw_metadata_kv_count,
        });
    }

    match (tensor_count, metadata_kv_count) {
        (Some(tensor_count), Some(metadata_kv_count)) => Ok(GgufHeader {
            version,
            tensor_count,
            metadata_kv_count,
        }),
        _ => Err(GgufHeaderError::TruncatedCounts {
            version,
            available_bytes,
            tensor_count,
            metadata_kv_count,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header_bytes(version: u32, tensors: i64, kvs: i64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(GGUF_HEADER_LEN);
        buf.extend_from_slice(&GGUF_MAGIC);
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&tensors.to_le_bytes());
        buf.extend_from_slice(&kvs.to_le_bytes());
        buf
    }

    #[test]
    fn parses_valid_v2_and_v3_headers() {
        for version in GGUF_SUPPORTED_VERSIONS {
            let bytes = header_bytes(version, 12, 34);
            assert_eq!(
                parse_gguf_header(&bytes),
                Ok(GgufHeader {
                    version,
                    tensor_count: 12,
                    metadata_kv_count: 34,
                })
            );
        }
    }

    #[test]
    fn diagnoses_swapped_endianness_and_negative_counts() {
        let swapped = header_bytes(3u32.swap_bytes(), 1, 1);
        assert_eq!(
            parse_gguf_header(&swapped),
            Err(GgufHeaderError::UnsupportedVersion {
                version: 0x0300_0000,
                swapped_endianness: true,
            })
        );

        let neg_tensors = header_bytes(3, -5, 7);
        assert_eq!(
            parse_gguf_header(&neg_tensors),
            Err(GgufHeaderError::NegativeTensorCount {
                version: 3,
                raw_tensor_count: -5,
                metadata_kv_count: Some(7),
            })
        );
    }
}
