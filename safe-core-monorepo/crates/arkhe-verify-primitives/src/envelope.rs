//! Versioned multi-suite receipt envelope (`AKG-CBOR-v1` + `BLAKE3`) and
//! fail-closed [`SuitePolicy`] verification.
//!
//! All new receipt emissions across the Arkhe ecosystem use [`SuiteId::MlDsa65`]
//! by default. Legacy RBB checkpoints ([`SuiteId::MlDsa44`]) and legacy
//! `arkhe-flow` / `arkhe-os-verify` receipts ([`SuiteId::Ed25519`]) remain
//! verifiable only when explicitly enabled in both Cargo features and the
//! caller-supplied [`SuitePolicy`].

use std::fmt;

use crate::signature::{Fips204Context, SignatureError};

/// Current version of [`ReceiptEnvelope`].
pub const RECEIPT_ENVELOPE_VERSION_V1: u16 = 1;

/// Domain-separation prefix for `AKG-CBOR-v1` + `BLAKE3` canonical digests.
pub const AKG_CBOR_V1_DOMAIN: &[u8] = b"AKG-CBOR-v1\0";

const SUITE_BIT_ML_DSA_65: u8 = 1 << 0;
const SUITE_BIT_ML_DSA_44: u8 = 1 << 1;
const SUITE_BIT_ED25519: u8 = 1 << 2;
const SUITE_BIT_SLH_DSA_SHA2_128S: u8 = 1 << 3;

/// Cryptographic signature suite identifier carried in [`ReceiptEnvelope`].
///
/// The discriminant is bound into the signed `AKG-CBOR-v1` preimage and digest
/// to prevent algorithm-substitution attacks in transit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[repr(u16)]
pub enum SuiteId {
    /// NIST FIPS 204 ML-DSA-65 — default suite for all new emissions.
    #[default]
    MlDsa65 = 1,
    /// NIST FIPS 204 ML-DSA-44 — legacy RBB checkpoint compatibility only.
    MlDsa44 = 2,
    /// Strict Ed25519 — legacy `arkhe-flow` / `arkhe-os-verify` compatibility only.
    Ed25519 = 3,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s — assinatura pós-quântica baseada em hash (opt-in).
    SlhDsaSha2_128s = 4,
}

impl SuiteId {
    /// Returns the canonical wire identifier for this suite.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self as u16
    }

    /// Parses a wire identifier into a [`SuiteId`], rejecting unknown values.
    #[must_use]
    pub const fn from_u16(raw: u16) -> Option<Self> {
        match raw {
            1 => Some(Self::MlDsa65),
            2 => Some(Self::MlDsa44),
            3 => Some(Self::Ed25519),
            4 => Some(Self::SlhDsaSha2_128s),
            _ => None,
        }
    }

    /// Returns the canonical lowercase string label for this suite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa44 => "ml-dsa-44",
            Self::Ed25519 => "ed25519",
            Self::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
        }
    }

    /// Parses a canonical suite label, rejecting unknown values.
    #[must_use]
    pub fn from_str_id(label: &str) -> Option<Self> {
        match label {
            "ml-dsa-65" => Some(Self::MlDsa65),
            "ml-dsa-44" => Some(Self::MlDsa44),
            "ed25519" => Some(Self::Ed25519),
            "slh-dsa-sha2-128s" => Some(Self::SlhDsaSha2_128s),
            _ => None,
        }
    }

    /// Returns `true` if this suite is post-quantum (FIPS 204 ML-DSA ou FIPS 205 SLH-DSA).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa44 | Self::SlhDsaSha2_128s)
    }

    /// Returns `true` if this suite is restricted to legacy verification only.
    #[must_use]
    pub const fn is_legacy(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::Ed25519)
    }

    const fn bit(self) -> u8 {
        match self {
            Self::MlDsa65 => SUITE_BIT_ML_DSA_65,
            Self::MlDsa44 => SUITE_BIT_ML_DSA_44,
            Self::Ed25519 => SUITE_BIT_ED25519,
            Self::SlhDsaSha2_128s => SUITE_BIT_SLH_DSA_SHA2_128S,
        }
    }
}

impl fmt::Display for SuiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit trust-root policy specifying which [`SuiteId`] values a verifier
/// accepts.
///
/// Defaults to [`SuitePolicy::mldsa65_only`] so production verifiers reject
/// silent downgrades to [`SuiteId::MlDsa44`] or [`SuiteId::Ed25519`] fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SuitePolicy {
    allowed_mask: u8,
}

impl Default for SuitePolicy {
    fn default() -> Self {
        Self::mldsa65_only()
    }
}

impl SuitePolicy {
    /// Safe production default: accepts only [`SuiteId::MlDsa65`].
    #[must_use]
    pub const fn mldsa65_only() -> Self {
        Self {
            allowed_mask: SUITE_BIT_ML_DSA_65,
        }
    }

    /// Constructs a policy from an explicit slice of allowed [`SuiteId`]s.
    ///
    /// An empty slice rejects every suite (fail-closed).
    #[must_use]
    pub fn from_allowed(suites: &[SuiteId]) -> Self {
        let mut mask = 0u8;
        for &suite in suites {
            mask |= suite.bit();
        }
        Self { allowed_mask: mask }
    }

    /// Compatibility policy for RBB checkpoint verification: allows
    /// [`SuiteId::MlDsa65`] and legacy [`SuiteId::MlDsa44`].
    #[must_use]
    pub const fn rbb_compat() -> Self {
        Self {
            allowed_mask: SUITE_BIT_ML_DSA_65 | SUITE_BIT_ML_DSA_44,
        }
    }

    /// Returns a new policy that additionally permits legacy [`SuiteId::Ed25519`].
    #[must_use]
    pub const fn with_ed25519_legacy(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | SUITE_BIT_ED25519,
        }
    }

    /// Returns a new policy that additionally permits legacy [`SuiteId::MlDsa44`].
    #[must_use]
    pub const fn with_mldsa44_legacy(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | SUITE_BIT_ML_DSA_44,
        }
    }

    /// Retorna uma nova política que permite adicionalmente [`SuiteId::SlhDsaSha2_128s`].
    #[must_use]
    pub const fn with_slh_dsa_sha2_128s(self) -> Self {
        Self {
            allowed_mask: self.allowed_mask | SUITE_BIT_SLH_DSA_SHA2_128S,
        }
    }

    /// Returns `true` if `suite` is explicitly permitted by this policy.
    #[must_use]
    pub const fn allows(self, suite: SuiteId) -> bool {
        (self.allowed_mask & suite.bit()) != 0
    }

    /// Enforces this policy against `suite`, failing closed on disallowance.
    pub const fn require_allowed(self, suite: SuiteId) -> Result<(), EnvelopeError> {
        if self.allows(suite) {
            Ok(())
        } else {
            Err(EnvelopeError::DisallowedSuite { suite })
        }
    }
}

/// Optional `AKG-MMR-v2` inclusion proof reference embedded in a [`ReceiptEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MmrProofRef {
    /// 32-byte `AKG-MMR-v2` BLAKE3 root digest.
    pub root: [u8; 32],
    /// Zero-based leaf index in the MMR.
    pub leaf_index: u64,
    /// Total number of leaves in the MMR at proof generation time.
    pub total_leaves: u64,
}

/// Versioned multi-suite receipt envelope serialized with `AKG-CBOR-v1` and
/// digested with `BLAKE3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptEnvelope {
    /// Envelope schema version (currently [`RECEIPT_ENVELOPE_VERSION_V1`]).
    pub version: u16,
    /// Explicit cryptographic suite bound into the signed preimage.
    pub suite: SuiteId,
    /// Canonical FIPS 204 domain-separation context.
    pub context: Fips204Context,
    /// 32-byte BLAKE3 digest of the receipt payload.
    pub payload_digest: [u8; 32],
    /// Optional `AKG-MMR-v2` proof reference.
    pub mmr_proof: Option<MmrProofRef>,
    /// Raw signature bytes produced by `suite` over [`Self::canonical_digest`].
    pub signature: Vec<u8>,
}

impl ReceiptEnvelope {
    /// Creates a new v1 receipt envelope for the default post-quantum suite
    /// ([`SuiteId::MlDsa65`]).
    #[must_use]
    pub fn new_ml_dsa_65(
        context: Fips204Context,
        payload_digest: [u8; 32],
        mmr_proof: Option<MmrProofRef>,
        signature: Vec<u8>,
    ) -> Self {
        Self {
            version: RECEIPT_ENVELOPE_VERSION_V1,
            suite: SuiteId::MlDsa65,
            context,
            payload_digest,
            mmr_proof,
            signature,
        }
    }

    /// Computes the canonical `AKG-CBOR-v1` preimage bytes that bind `version`,
    /// `suite`, `context`, `payload_digest`, and `mmr_proof`.
    ///
    /// Because `suite` is part of the signed preimage, any attempt to downgrade
    /// or substitute the algorithm in transit invalidates the digest and
    /// signature.
    #[must_use]
    pub fn canonical_preimage(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        cbor_encode_array(&mut out, 5);
        cbor_encode_u64(&mut out, u64::from(self.version));
        cbor_encode_u64(&mut out, u64::from(self.suite.as_u16()));
        cbor_encode_bytes(&mut out, self.context.as_bytes());
        cbor_encode_bytes(&mut out, &self.payload_digest);
        encode_mmr_proof_ref(&mut out, self.mmr_proof.as_ref());
        out
    }

    /// Computes the canonical `AKG-CBOR-v1` + `BLAKE3` digest over
    /// [`Self::canonical_preimage`].
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let preimage = self.canonical_preimage();
        let mut hasher = blake3::Hasher::new();
        hasher.update(AKG_CBOR_V1_DOMAIN);
        hasher.update(&preimage);
        *hasher.finalize().as_bytes()
    }

    /// Encodes the full envelope (header fields + signature) into canonical
    /// `AKG-CBOR-v1` bytes.
    #[must_use]
    pub fn encode_cbor(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.signature.len());
        cbor_encode_array(&mut out, 6);
        cbor_encode_u64(&mut out, u64::from(self.version));
        cbor_encode_u64(&mut out, u64::from(self.suite.as_u16()));
        cbor_encode_bytes(&mut out, self.context.as_bytes());
        cbor_encode_bytes(&mut out, &self.payload_digest);
        encode_mmr_proof_ref(&mut out, self.mmr_proof.as_ref());
        cbor_encode_bytes(&mut out, &self.signature);
        out
    }

    /// Decodes a canonical `AKG-CBOR-v1` envelope, rejecting unsupported
    /// versions, unknown suites, unregistered contexts, non-canonical CBOR
    /// encodings, or trailing bytes fail-closed.
    pub fn decode_cbor(bytes: &[u8]) -> Result<Self, EnvelopeError> {
        let mut cursor = CborCursor::new(bytes);
        let len = cursor.read_array_len()?;
        if len != 6 {
            return Err(EnvelopeError::MalformedEncoding);
        }
        let version_u64 = cursor.read_u64()?;
        let version =
            u16::try_from(version_u64).map_err(|_| EnvelopeError::UnsupportedVersion(u16::MAX))?;
        if version != RECEIPT_ENVELOPE_VERSION_V1 {
            return Err(EnvelopeError::UnsupportedVersion(version));
        }

        let suite_u64 = cursor.read_u64()?;
        let suite_raw =
            u16::try_from(suite_u64).map_err(|_| EnvelopeError::UnknownSuite(u16::MAX))?;
        let suite = SuiteId::from_u16(suite_raw).ok_or(EnvelopeError::UnknownSuite(suite_raw))?;

        let ctx_bytes = cursor.read_bytes()?;
        let context =
            Fips204Context::from_bytes(ctx_bytes).ok_or(EnvelopeError::UnregisteredContext)?;

        let digest_bytes = cursor.read_bytes()?;
        let payload_digest: [u8; 32] = digest_bytes
            .try_into()
            .map_err(|_| EnvelopeError::MalformedEncoding)?;

        let mmr_proof = if cursor.peek_null() {
            cursor.read_null()?;
            None
        } else {
            let mmr_len = cursor.read_array_len()?;
            if mmr_len != 3 {
                return Err(EnvelopeError::MalformedEncoding);
            }
            let root_bytes = cursor.read_bytes()?;
            let root: [u8; 32] = root_bytes
                .try_into()
                .map_err(|_| EnvelopeError::MalformedEncoding)?;
            let leaf_index = cursor.read_u64()?;
            let total_leaves = cursor.read_u64()?;
            if total_leaves == 0 || leaf_index >= total_leaves {
                return Err(EnvelopeError::MalformedEncoding);
            }
            Some(MmrProofRef {
                root,
                leaf_index,
                total_leaves,
            })
        };

        let signature = cursor.read_bytes()?.to_vec();
        if !cursor.is_eof() {
            return Err(EnvelopeError::MalformedEncoding);
        }

        Ok(Self {
            version,
            suite,
            context,
            payload_digest,
            mmr_proof,
            signature,
        })
    }
}

/// Error returned when decoding or verifying a [`ReceiptEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// Envelope version is not supported.
    UnsupportedVersion(u16),
    /// Wire `SuiteId` value is unknown.
    UnknownSuite(u16),
    /// Envelope `SuiteId` is disallowed by the caller's [`SuitePolicy`].
    DisallowedSuite {
        /// The suite declared by the envelope.
        suite: SuiteId,
    },
    /// Required Cargo feature for `suite` was not compiled into this verifier.
    SuiteNotCompiled(SuiteId),
    /// Envelope `Fips204Context` is not registered.
    UnregisteredContext,
    /// Canonical `AKG-CBOR-v1` decoding failed.
    MalformedEncoding,
    /// Cryptographic signature verification failed.
    Signature(SignatureError),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => write!(f, "unsupported receipt envelope version {v}"),
            Self::UnknownSuite(raw) => write!(f, "unknown signature suite id {raw}"),
            Self::DisallowedSuite { suite } => {
                write!(f, "signature suite '{suite}' is disallowed by SuitePolicy")
            }
            Self::SuiteNotCompiled(suite) => {
                write!(f, "signature suite '{suite}' is not enabled in this build")
            }
            Self::UnregisteredContext => write!(f, "unregistered FIPS 204 domain context"),
            Self::MalformedEncoding => write!(f, "malformed canonical AKG-CBOR-v1 envelope"),
            Self::Signature(err) => write!(f, "signature verification failed: {err}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

impl From<SignatureError> for EnvelopeError {
    fn from(err: SignatureError) -> Self {
        Self::Signature(err)
    }
}

/// Verifies a [`ReceiptEnvelope`] against `public_key` under an explicit
/// [`SuitePolicy`], returning the verified canonical `AKG-CBOR-v1` + `BLAKE3`
/// digest on success.
///
/// Verification is strictly fail-closed:
/// 1. Rejects unsupported versions.
/// 2. Rejects any suite not permitted by `policy` (preventing downgrade attacks).
/// 3. Rejects any suite whose Cargo feature is disabled in the build.
/// 4. Verifies the signature over [`ReceiptEnvelope::canonical_digest`], which
///    binds `version`, `suite`, `context`, `payload_digest`, and `mmr_proof`.
pub fn verify_receipt_envelope(
    envelope: &ReceiptEnvelope,
    public_key: &[u8],
    policy: &SuitePolicy,
) -> Result<[u8; 32], EnvelopeError> {
    if envelope.version != RECEIPT_ENVELOPE_VERSION_V1 {
        return Err(EnvelopeError::UnsupportedVersion(envelope.version));
    }
    policy.require_allowed(envelope.suite)?;

    let digest = envelope.canonical_digest();

    match envelope.suite {
        SuiteId::MlDsa65 => {
            #[cfg(feature = "ml-dsa-65")]
            {
                crate::signature::verify_ml_dsa_65(
                    &digest,
                    &envelope.signature,
                    public_key,
                    envelope.context,
                )?;
                Ok(digest)
            }
            #[cfg(not(feature = "ml-dsa-65"))]
            {
                let _ = (public_key, digest);
                Err(EnvelopeError::SuiteNotCompiled(SuiteId::MlDsa65))
            }
        }
        SuiteId::MlDsa44 => {
            #[cfg(feature = "ml-dsa-44")]
            {
                crate::signature::verify_ml_dsa_44(
                    &digest,
                    &envelope.signature,
                    public_key,
                    envelope.context,
                )?;
                Ok(digest)
            }
            #[cfg(not(feature = "ml-dsa-44"))]
            {
                let _ = (public_key, digest);
                Err(EnvelopeError::SuiteNotCompiled(SuiteId::MlDsa44))
            }
        }
        SuiteId::Ed25519 => {
            #[cfg(feature = "ed25519-legacy")]
            {
                let pk_arr: &[u8; crate::signature::ED25519_PUBLIC_KEY_LEN] = public_key
                    .try_into()
                    .map_err(|_| SignatureError::WrongPublicKeyLength {
                        expected: crate::signature::ED25519_PUBLIC_KEY_LEN,
                        actual: public_key.len(),
                    })?;
                crate::signature::verify_ed25519_strict(&digest, &envelope.signature, pk_arr)?;
                Ok(digest)
            }
            #[cfg(not(feature = "ed25519-legacy"))]
            {
                let _ = (public_key, digest);
                Err(EnvelopeError::SuiteNotCompiled(SuiteId::Ed25519))
            }
        }
        SuiteId::SlhDsaSha2_128s => {
            #[cfg(feature = "slh-dsa")]
            {
                arkhe_pqc_core::verify_slh_dsa_sha2_128s(
                    public_key,
                    &digest,
                    &envelope.signature,
                    envelope.context.as_bytes(),
                )
                .map_err(|err| match err {
                    arkhe_pqc_core::PqcError::InvalidPublicKeyLength { expected, actual } => {
                        EnvelopeError::Signature(SignatureError::WrongPublicKeyLength {
                            expected,
                            actual,
                        })
                    }
                    arkhe_pqc_core::PqcError::InvalidSignatureLength { expected, actual } => {
                        EnvelopeError::Signature(SignatureError::WrongSignatureLength {
                            expected,
                            actual,
                        })
                    }
                    arkhe_pqc_core::PqcError::UnsupportedAlgorithm => {
                        EnvelopeError::SuiteNotCompiled(SuiteId::SlhDsaSha2_128s)
                    }
                    _ => EnvelopeError::Signature(SignatureError::InvalidSignature),
                })?;
                Ok(digest)
            }
            #[cfg(not(feature = "slh-dsa"))]
            {
                let _ = (public_key, digest);
                Err(EnvelopeError::SuiteNotCompiled(SuiteId::SlhDsaSha2_128s))
            }
        }
    }
}

/// Decodes a canonical `AKG-CBOR-v1` [`ReceiptEnvelope`] from `bytes` and
/// verifies it against `public_key` under `policy`.
pub fn decode_and_verify_receipt_envelope(
    bytes: &[u8],
    public_key: &[u8],
    policy: &SuitePolicy,
) -> Result<(ReceiptEnvelope, [u8; 32]), EnvelopeError> {
    let envelope = ReceiptEnvelope::decode_cbor(bytes)?;
    let digest = verify_receipt_envelope(&envelope, public_key, policy)?;
    Ok((envelope, digest))
}

// --- Minimal canonical CBOR (RFC 8949 §4.2) encoder & decoder ---

fn cbor_encode_head(out: &mut Vec<u8>, major: u8, value: u64) {
    match value {
        0..=23 => out.push((major << 5) | (value as u8)),
        24..=255 => {
            out.push((major << 5) | 24);
            out.push(value as u8);
        }
        256..=65_535 => {
            out.push((major << 5) | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            out.push((major << 5) | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push((major << 5) | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

fn cbor_encode_u64(out: &mut Vec<u8>, value: u64) {
    cbor_encode_head(out, 0, value);
}

fn cbor_encode_bytes(out: &mut Vec<u8>, value: &[u8]) {
    cbor_encode_head(out, 2, value.len() as u64);
    out.extend_from_slice(value);
}

fn cbor_encode_array(out: &mut Vec<u8>, len: u64) {
    cbor_encode_head(out, 4, len);
}

fn encode_mmr_proof_ref(out: &mut Vec<u8>, mmr_proof: Option<&MmrProofRef>) {
    match mmr_proof {
        None => out.push(0xf6),
        Some(proof) => {
            cbor_encode_array(out, 3);
            cbor_encode_bytes(out, &proof.root);
            cbor_encode_u64(out, proof.leaf_index);
            cbor_encode_u64(out, proof.total_leaves);
        }
    }
}

struct CborCursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> CborCursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos == self.input.len()
    }

    fn peek_null(&self) -> bool {
        self.input.get(self.pos).copied() == Some(0xf6)
    }

    fn read_null(&mut self) -> Result<(), EnvelopeError> {
        if self.peek_null() {
            self.pos += 1;
            Ok(())
        } else {
            Err(EnvelopeError::MalformedEncoding)
        }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], EnvelopeError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(EnvelopeError::MalformedEncoding)?;
        let slice = self
            .input
            .get(self.pos..end)
            .ok_or(EnvelopeError::MalformedEncoding)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_head(&mut self, expected_major: u8) -> Result<u64, EnvelopeError> {
        let first = self.take(1)?[0];
        let major = first >> 5;
        let addl = first & 0x1f;
        if major != expected_major {
            return Err(EnvelopeError::MalformedEncoding);
        }
        match addl {
            0..=23 => Ok(u64::from(addl)),
            24 => {
                let v = u64::from(self.take(1)?[0]);
                if v < 24 {
                    return Err(EnvelopeError::MalformedEncoding);
                }
                Ok(v)
            }
            25 => {
                let arr: [u8; 2] = self
                    .take(2)?
                    .try_into()
                    .map_err(|_| EnvelopeError::MalformedEncoding)?;
                let v = u64::from(u16::from_be_bytes(arr));
                if v < 256 {
                    return Err(EnvelopeError::MalformedEncoding);
                }
                Ok(v)
            }
            26 => {
                let arr: [u8; 4] = self
                    .take(4)?
                    .try_into()
                    .map_err(|_| EnvelopeError::MalformedEncoding)?;
                let v = u64::from(u32::from_be_bytes(arr));
                if v < 65_536 {
                    return Err(EnvelopeError::MalformedEncoding);
                }
                Ok(v)
            }
            27 => {
                let arr: [u8; 8] = self
                    .take(8)?
                    .try_into()
                    .map_err(|_| EnvelopeError::MalformedEncoding)?;
                let v = u64::from_be_bytes(arr);
                if v <= u64::from(u32::MAX) {
                    return Err(EnvelopeError::MalformedEncoding);
                }
                Ok(v)
            }
            _ => Err(EnvelopeError::MalformedEncoding),
        }
    }

    fn read_u64(&mut self) -> Result<u64, EnvelopeError> {
        self.read_head(0)
    }

    fn read_array_len(&mut self) -> Result<u64, EnvelopeError> {
        self.read_head(4)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], EnvelopeError> {
        let len =
            usize::try_from(self.read_head(2)?).map_err(|_| EnvelopeError::MalformedEncoding)?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(
        feature = "ml-dsa-65",
        feature = "ml-dsa-44",
        feature = "ed25519-legacy"
    ))]
    use crate::hash::blake3_bytes;

    #[test]
    fn default_suite_and_policy_are_ml_dsa_65_only() {
        assert_eq!(SuiteId::default(), SuiteId::MlDsa65);
        let policy = SuitePolicy::default();
        assert_eq!(policy, SuitePolicy::mldsa65_only());
        assert!(policy.allows(SuiteId::MlDsa65));
        assert!(!policy.allows(SuiteId::MlDsa44));
        assert!(!policy.allows(SuiteId::Ed25519));
        assert!(!policy.allows(SuiteId::SlhDsaSha2_128s));

        assert_eq!(SuiteId::SlhDsaSha2_128s.as_u16(), 4);
        assert_eq!(SuiteId::from_u16(4), Some(SuiteId::SlhDsaSha2_128s));
        assert_eq!(SuiteId::SlhDsaSha2_128s.as_str(), "slh-dsa-sha2-128s");
        assert_eq!(
            SuiteId::from_str_id("slh-dsa-sha2-128s"),
            Some(SuiteId::SlhDsaSha2_128s)
        );
        assert!(SuiteId::SlhDsaSha2_128s.is_post_quantum());
        assert!(!SuiteId::SlhDsaSha2_128s.is_legacy());

        let with_slh = policy.with_slh_dsa_sha2_128s();
        assert!(with_slh.allows(SuiteId::MlDsa65));
        assert!(with_slh.allows(SuiteId::SlhDsaSha2_128s));
        assert!(!with_slh.allows(SuiteId::MlDsa44));
        assert!(!with_slh.allows(SuiteId::Ed25519));
    }

    #[cfg(feature = "ml-dsa-65")]
    #[test]
    fn ml_dsa_65_envelope_roundtrip_and_downgrade_rejection() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x65u8; 32]);
        let payload_digest = blake3_bytes(b"arkhe-multi-suite-golden-v1");
        let mmr = Some(MmrProofRef {
            root: [0xABu8; 32],
            leaf_index: 3,
            total_leaves: 8,
        });
        let mut env = ReceiptEnvelope::new_ml_dsa_65(
            Fips204Context::ReceiptEnvelopeV1,
            payload_digest,
            mmr,
            Vec::new(),
        );
        let digest = env.canonical_digest();
        env.signature = sk
            .sign_deterministic(&digest, env.context.as_bytes())
            .expect("sign ml-dsa-65")
            .to_vec();

        let encoded = env.encode_cbor();
        let (decoded, verified_digest) = decode_and_verify_receipt_envelope(
            &encoded,
            &pk.to_bytes(),
            &SuitePolicy::mldsa65_only(),
        )
        .expect("verify ml-dsa-65 envelope");
        assert_eq!(decoded, env);
        assert_eq!(verified_digest, digest);

        // Mutating SuiteId in transit changes the canonical digest and fails policy.
        let mut substituted = env.clone();
        substituted.suite = SuiteId::Ed25519;
        assert_ne!(substituted.canonical_digest(), digest);
        assert_eq!(
            verify_receipt_envelope(&substituted, &pk.to_bytes(), &SuitePolicy::mldsa65_only()),
            Err(EnvelopeError::DisallowedSuite {
                suite: SuiteId::Ed25519
            })
        );
    }

    #[cfg(feature = "ml-dsa-44")]
    #[test]
    fn ml_dsa_44_legacy_envelope_requires_explicit_policy() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_44_from_seed(&[0x44u8; 32]);
        let payload_digest = blake3_bytes(b"arkhe-rbb-legacy-checkpoint");
        let mut env = ReceiptEnvelope {
            version: RECEIPT_ENVELOPE_VERSION_V1,
            suite: SuiteId::MlDsa44,
            context: Fips204Context::RbbEvidenceV3,
            payload_digest,
            mmr_proof: None,
            signature: Vec::new(),
        };
        let digest = env.canonical_digest();
        env.signature = sk
            .sign_deterministic(&digest, env.context.as_bytes())
            .expect("sign ml-dsa-44")
            .to_vec();

        // Rejected by default production policy (fail-closed against downgrade).
        assert_eq!(
            verify_receipt_envelope(&env, &pk.to_bytes(), &SuitePolicy::mldsa65_only()),
            Err(EnvelopeError::DisallowedSuite {
                suite: SuiteId::MlDsa44
            })
        );

        // Accepted when explicit RBB compatibility policy is supplied.
        assert_eq!(
            verify_receipt_envelope(&env, &pk.to_bytes(), &SuitePolicy::rbb_compat()),
            Ok(digest)
        );
    }

    #[cfg(feature = "ed25519-legacy")]
    #[test]
    fn ed25519_legacy_envelope_requires_explicit_policy() {
        use ed25519_dalek::{Signer, SigningKey};

        let sk = SigningKey::from_bytes(&[0x19u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let payload_digest = blake3_bytes(b"arkhe-flow-legacy-receipt");
        let mut env = ReceiptEnvelope {
            version: RECEIPT_ENVELOPE_VERSION_V1,
            suite: SuiteId::Ed25519,
            context: Fips204Context::ReceiptEnvelopeV1,
            payload_digest,
            mmr_proof: None,
            signature: Vec::new(),
        };
        let digest = env.canonical_digest();
        env.signature = sk.sign(&digest).to_bytes().to_vec();

        // Rejected by default production policy (fail-closed against downgrade).
        assert_eq!(
            verify_receipt_envelope(&env, &pk, &SuitePolicy::mldsa65_only()),
            Err(EnvelopeError::DisallowedSuite {
                suite: SuiteId::Ed25519
            })
        );

        // Accepted only when explicit legacy policy permits Ed25519.
        let legacy_policy = SuitePolicy::mldsa65_only().with_ed25519_legacy();
        assert_eq!(
            verify_receipt_envelope(&env, &pk, &legacy_policy),
            Ok(digest)
        );
    }

    #[test]
    fn cbor_decoder_rejects_unknown_version_suite_and_trailing_bytes() {
        let mut bad_suite = Vec::new();
        cbor_encode_array(&mut bad_suite, 6);
        cbor_encode_u64(&mut bad_suite, 1);
        cbor_encode_u64(&mut bad_suite, 99);
        cbor_encode_bytes(&mut bad_suite, Fips204Context::ReceiptEnvelopeV1.as_bytes());
        cbor_encode_bytes(&mut bad_suite, &[0u8; 32]);
        bad_suite.push(0xf6);
        cbor_encode_bytes(&mut bad_suite, &[]);
        assert_eq!(
            ReceiptEnvelope::decode_cbor(&bad_suite),
            Err(EnvelopeError::UnknownSuite(99))
        );

        let mut bad_ver = Vec::new();
        cbor_encode_array(&mut bad_ver, 6);
        cbor_encode_u64(&mut bad_ver, 2);
        cbor_encode_u64(&mut bad_ver, 1);
        cbor_encode_bytes(&mut bad_ver, Fips204Context::ReceiptEnvelopeV1.as_bytes());
        cbor_encode_bytes(&mut bad_ver, &[0u8; 32]);
        bad_ver.push(0xf6);
        cbor_encode_bytes(&mut bad_ver, &[]);
        assert_eq!(
            ReceiptEnvelope::decode_cbor(&bad_ver),
            Err(EnvelopeError::UnsupportedVersion(2))
        );
    }
}
