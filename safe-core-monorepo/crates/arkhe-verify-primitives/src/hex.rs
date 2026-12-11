//! Fixed-length and variable-length hex encoding and decoding helpers.

use std::fmt;

/// Error returned when decoding hex strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexError {
    /// The input is not valid hexadecimal.
    InvalidHex(String),
    /// The decoded byte length does not match the expected fixed length.
    WrongLength {
        /// Expected number of decoded bytes.
        expected: usize,
        /// Actual number of decoded bytes.
        actual: usize,
    },
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHex(err) => write!(f, "invalid hex: {err}"),
            Self::WrongLength { expected, actual } => {
                write!(f, "expected {expected} bytes, got {actual}")
            }
        }
    }
}

impl std::error::Error for HexError {}

/// Encodes `bytes` as lowercase hex.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    ::hex::encode(bytes)
}

/// Decodes a raw hex string (without `0x` prefix).
pub fn decode_hex(value: &str) -> Result<Vec<u8>, HexError> {
    ::hex::decode(value).map_err(|err| HexError::InvalidHex(err.to_string()))
}

/// Decodes a hex string, stripping an optional `0x` prefix.
pub fn decode_hex_prefixed(value: &str) -> Result<Vec<u8>, HexError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    decode_hex(trimmed)
}

/// Decodes a raw hex string into a fixed-size byte array of length `N`.
pub fn decode_fixed_hex<const N: usize>(value: &str) -> Result<[u8; N], HexError> {
    let bytes = decode_hex(value)?;
    let actual = bytes.len();
    bytes.try_into().map_err(|_| HexError::WrongLength {
        expected: N,
        actual,
    })
}

/// Decodes a hex string (stripping an optional `0x` prefix) into a fixed-size
/// byte array of length `N`.
pub fn decode_fixed_hex_prefixed<const N: usize>(value: &str) -> Result<[u8; N], HexError> {
    let trimmed = value.strip_prefix("0x").unwrap_or(value);
    decode_fixed_hex::<N>(trimmed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_fixed_hex() {
        let bytes = [0xabu8; 32];
        let encoded = encode_hex(&bytes);
        assert_eq!(decode_fixed_hex::<32>(&encoded), Ok(bytes));
        assert_eq!(
            decode_fixed_hex_prefixed::<32>(&format!("0x{encoded}")),
            Ok(bytes)
        );
        assert!(matches!(
            decode_fixed_hex::<32>(&format!("0x{encoded}")),
            Err(HexError::InvalidHex(_))
        ));
    }

    #[test]
    fn rejects_wrong_length() {
        assert_eq!(
            decode_fixed_hex::<32>(&encode_hex(&[0u8; 31])),
            Err(HexError::WrongLength {
                expected: 32,
                actual: 31
            })
        );
    }
}
