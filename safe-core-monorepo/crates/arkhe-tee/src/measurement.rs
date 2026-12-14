//! Canonical TEE platform, measurement, and hardware quote wire types shared across
//! online DCAP (`arkhe-evidence-verify`, `arkhe-evidence-client`) and pure-offline
//! (`arkhe-verify-core`) verification paths.
//!
//! Both Intel TDX `MRTD` and AMD SEV-SNP launch measurements are full 48-byte
//! SHA-384 digests (`Digest48`). Silent truncation to 32 bytes is rejected fail-closed.

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{TeeError, TeeResult};
use crate::types::{Digest48, ReportData64};

/// Supported hardware confidential computing platforms.
///
/// Any platform outside this canonical set must fail closed in production verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TeePlatform {
    /// Intel Trust Domain Extensions (TDX) DCAP v4/v5.
    IntelTdx,
    /// AMD Secure Encrypted Virtualization - Secure Nested Paging (SEV-SNP) ABI v2.
    AmdSevSnp,
}

impl TeePlatform {
    /// Canonical lowercase domain tag for this hardware platform.
    pub const fn domain_tag(self) -> &'static [u8] {
        match self {
            TeePlatform::IntelTdx => b"intel-tdx",
            TeePlatform::AmdSevSnp => b"amd-sev-snp",
        }
    }

    /// Expected measurement digest width in bytes for this platform.
    ///
    /// Both Intel TDX `MRTD` and AMD SEV-SNP launch measurements are 48-byte SHA-384 digests.
    pub const fn expected_measurement_len(self) -> usize {
        match self {
            TeePlatform::IntelTdx => Digest48::LEN,
            TeePlatform::AmdSevSnp => Digest48::LEN,
        }
    }

    /// Canonical string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            TeePlatform::IntelTdx => "intel-tdx",
            TeePlatform::AmdSevSnp => "amd-sev-snp",
        }
    }
}

/// Canonical enclave launch measurement supporting platform-specific digest lengths.
///
/// Serializes as a lowercase hexadecimal string (96 hex chars for 48-byte SHA-384).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TeeMeasurement {
    /// Full 48-byte SHA-384 measurement (Intel TDX `MRTD` and AMD SEV-SNP `MEASUREMENT`).
    Sha384(Digest48),
}

impl TeeMeasurement {
    /// Construct a 48-byte SHA-384 measurement from raw bytes.
    pub const fn sha384(bytes: [u8; 48]) -> Self {
        Self::Sha384(Digest48(bytes))
    }

    /// Construct from a [`Digest48`].
    pub const fn from_digest48(digest: Digest48) -> Self {
        Self::Sha384(digest)
    }

    /// Parse a hex-encoded measurement and validate its length against `platform`.
    ///
    /// Rejects all-zero measurements and any length mismatch (including 32-byte
    /// truncated Intel TDX `MRTD` or AMD SEV-SNP launch measurements).
    pub fn from_hex_for_platform(platform: TeePlatform, hex_str: &str) -> TeeResult<Self> {
        let expected_len = platform.expected_measurement_len();
        let raw = hex::decode(hex_str).map_err(|e| TeeError::InvalidMeasurement {
            reason: format!("invalid hex for {} measurement: {e}", platform.as_str()),
        })?;
        if raw.len() != expected_len {
            return Err(TeeError::InvalidMeasurement {
                reason: format!(
                    "{} requires a {expected_len}-byte measurement, got {} bytes",
                    platform.as_str(),
                    raw.len()
                ),
            });
        }
        let bytes: [u8; 48] = raw.try_into().map_err(|_| TeeError::InvalidMeasurement {
            reason: format!(
                "{} requires a 48-byte SHA-384 measurement",
                platform.as_str()
            ),
        })?;
        let digest = Digest48(bytes);
        if digest.is_zero() {
            return Err(TeeError::InvalidMeasurement {
                reason: format!("{} measurement must not be all-zero", platform.as_str()),
            });
        }
        Ok(Self::Sha384(digest))
    }

    /// Borrow the underlying measurement bytes.
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            TeeMeasurement::Sha384(d) => d.as_bytes().as_slice(),
        }
    }

    /// Return the 48-byte [`Digest48`] if this is a SHA-384 measurement.
    pub const fn as_digest48(&self) -> Option<&Digest48> {
        match self {
            TeeMeasurement::Sha384(d) => Some(d),
        }
    }

    /// Lowercase hex rendering of the measurement.
    pub fn to_hex(&self) -> String {
        match self {
            TeeMeasurement::Sha384(d) => d.to_hex(),
        }
    }

    /// True if every byte of the measurement is zero.
    pub fn is_zero(&self) -> bool {
        match self {
            TeeMeasurement::Sha384(d) => d.is_zero(),
        }
    }

    /// Validate that this measurement is non-zero and matches `platform`'s required width.
    pub fn validate_for_platform(&self, platform: TeePlatform) -> TeeResult<&Digest48> {
        if self.is_zero() {
            return Err(TeeError::InvalidMeasurement {
                reason: format!("{} measurement must not be all-zero", platform.as_str()),
            });
        }
        let expected_len = platform.expected_measurement_len();
        if self.as_bytes().len() != expected_len {
            return Err(TeeError::InvalidMeasurement {
                reason: format!(
                    "{} requires a {expected_len}-byte measurement, got {} bytes",
                    platform.as_str(),
                    self.as_bytes().len()
                ),
            });
        }
        self.as_digest48()
            .ok_or_else(|| TeeError::InvalidMeasurement {
                reason: format!(
                    "{} requires a 48-byte SHA-384 measurement",
                    platform.as_str()
                ),
            })
    }

    /// Constant-time comparison against raw measurement bytes.
    pub fn ct_eq_bytes(&self, other: &[u8]) -> bool {
        let mine = self.as_bytes();
        mine.len() == other.len() && bool::from(mine.ct_eq(other))
    }
}

impl From<Digest48> for TeeMeasurement {
    fn from(d: Digest48) -> Self {
        Self::Sha384(d)
    }
}

impl From<[u8; 48]> for TeeMeasurement {
    fn from(bytes: [u8; 48]) -> Self {
        Self::Sha384(Digest48(bytes))
    }
}

impl core::fmt::Display for TeeMeasurement {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Serialize for TeeMeasurement {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for TeeMeasurement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = <String as Deserialize>::deserialize(deserializer)?;
        let digest = Digest48::from_hex(&s).map_err(<D::Error as serde::de::Error>::custom)?;
        Ok(Self::Sha384(digest))
    }
}

/// Hardware-backed TEE quote payload and X.509 endorsement certificate chain
/// (AMD SEV-SNP `VCEK -> ASK -> ARK` or Intel TDX DCAP `PCK -> Intermediate -> Root CA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeeHardwareQuote {
    /// Raw binary hardware quote bytes (hex-encoded).
    pub quote_bytes_hex: String,
    /// DER-encoded X.509 certificate chain ordered `[leaf (VCEK/PCK), intermediate...]` (hex-encoded).
    pub cert_chain_der_hex: Vec<String>,
}

/// Verified outcome returned by pure-offline hardware quote verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OfflineQuoteVerification {
    /// Hardware platform that was verified.
    pub platform: TeePlatform,
    /// Full 48-byte measurement verified inside the hardware quote.
    pub measurement: TeeMeasurement,
    /// Full 64-byte `REPORT_DATA` verified inside the hardware quote.
    pub report_data: ReportData64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_32_byte_truncated_tdx_and_sev_snp_measurements() {
        let short_hex = hex::encode([0xAAu8; 32]);
        assert!(TeeMeasurement::from_hex_for_platform(TeePlatform::IntelTdx, &short_hex).is_err());
        assert!(TeeMeasurement::from_hex_for_platform(TeePlatform::AmdSevSnp, &short_hex).is_err());

        let zero_hex = hex::encode([0u8; 48]);
        assert!(TeeMeasurement::from_hex_for_platform(TeePlatform::IntelTdx, &zero_hex).is_err());
    }

    #[test]
    fn accepts_full_48_byte_measurements_and_roundtrips_json() {
        let mut raw = [0u8; 48];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        let hex_str = hex::encode(raw);
        let m = TeeMeasurement::from_hex_for_platform(TeePlatform::IntelTdx, &hex_str).unwrap();
        assert_eq!(m.as_bytes(), &raw);
        let json = serde_json::to_string(&m).unwrap();
        let back: TeeMeasurement = serde_json::from_str(&json).unwrap();
        assert_eq!(back, m);
    }
}
