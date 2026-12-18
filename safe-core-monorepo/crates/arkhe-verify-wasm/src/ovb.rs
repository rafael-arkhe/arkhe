//! Offline Verification Bundle (`.ovb` v2) ZIP parsing, 10-phase / 44-check
//! verification pipeline, deterministic demo bundle builder, and in-memory
//! tamper simulation.
//!
//! All verification paths enforce explicit size limits on ZIP archives, ZIP
//! entries, and CBOR payloads, and return structured [`OvbVerificationReport`]
//! values without panicking.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use arkhe_l10n::Locale;
use arkhe_verify_primitives::signature::Fips204Context;
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue, MAX_CBOR_PAYLOAD_BYTES};
use crate::encoding::{decode_fixed_hex, encode_hex, TrustRoot, ML_DSA_65_PK_LEN};
use crate::error::VerifyError;
use crate::hash::{blake3_bytes, blake3_domain, blake3_hex, ct_eq_digest, BLAKE3_LEN};
use crate::l10n::{t_fmt_for, t_for};
use crate::mmr::{compute_mmr_peaks, compute_mmr_root};
use crate::pqc::{
    deterministic_mldsa65_keypair, deterministic_mldsa65_sign,
    deterministic_mldsa65_sign_with_context, mldsa65_public_key_bytes, parse_mldsa65_private_key,
    parse_mldsa65_private_key_bytes_or_hex, parse_mldsa65_public_key,
    sign_mldsa65_with_private_key_and_context, verify_mldsa65_with_parsed_key,
    verify_mldsa65_with_parsed_key_and_context, ContextPolicy, AFIR_RECEIPT_CONTEXT,
    ML_DSA_65_SIG_LEN, ML_DSA_CONTEXT,
};

/// Maximum total `.ovb` ZIP archive size accepted (32 MiB).
pub const MAX_OVB_ARCHIVE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of entries allowed inside an `.ovb` ZIP archive.
pub const MAX_OVB_ENTRIES: usize = 256;

/// Maximum uncompressed size of any single ZIP entry (8 MiB).
pub const MAX_OVB_ENTRY_BYTES: usize = 8 * 1024 * 1024;

/// Maximum total uncompressed bytes across all ZIP entries (32 MiB).
pub const MAX_OVB_TOTAL_UNCOMPRESSED_BYTES: usize = 32 * 1024 * 1024;

/// Domain separation prefix for ML-DSA-65 manifest signing.
pub const OVB_MANIFEST_DOMAIN: &[u8] = b"arkhe-ovb-manifest/v2";

/// Domain separation prefix for ML-DSA-65 AFiR receipt signing.
pub const OVB_RECEIPT_DOMAIN: &[u8] = b"arkhe-afirm-receipt/v2";

/// Registered FIPS 204 context used for `.ovb` manifest signatures.
pub const OVB_MANIFEST_CONTEXT: Fips204Context = Fips204Context::HybridPqcV1;

/// Registered FIPS 204 context used for `.ovb` AFiR receipt signatures.
pub const OVB_RECEIPT_CONTEXT: Fips204Context = Fips204Context::AfirV2;

/// Domain separation prefix for canonical bundle ID calculation.
pub const OVB_BUNDLE_ID_DOMAIN: &[u8] = b"arkhe-ovb-bundle-id/v2";

/// Supported `.ovb` manifest schema version.
pub const OVB_FORMAT_VERSION: u64 = 2;

/// Stable machine-readable diagnostic code emitted when legacy audit mode
/// verifies a pre-cutover `.ovb` AFiR receipt signed under `FIPS204_CTX_HYBRID_PQC_V1`.
pub const OVB_LEGACY_CONTEXT_USED: &str = "OVB_LEGACY_CONTEXT_USED";

/// Planned sunset date for the opt-in `legacy-fips204-context-audit` feature.
pub const LEGACY_AUDIT_SUNSET_DATE: &str = "2027-06-30";

/// Removal tracking ticket for the opt-in `legacy-fips204-context-audit` feature.
pub const LEGACY_AUDIT_REMOVAL_TICKET: &str = "ARKHE-FIPS204-LEGACY-SUNSET";

/// Non-fatal structured warning diagnostic emitted during `.ovb` verification
/// (for example, when opt-in legacy audit mode verifies a pre-cutover receipt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbWarning {
    /// Stable machine-readable warning code (e.g., `"OVB_LEGACY_CONTEXT_USED"`).
    pub code: String,
    /// Human-readable diagnostic description.
    pub message: String,
    /// Optional structured parameters for auditing and localization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

/// Status of an individual check within a verification phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbCheckReport {
    /// Short identifier for the check (e.g., `"5.4"`).
    pub id: String,
    /// Human-readable canonical English label for the check.
    pub label: String,
    /// Whether this check passed.
    pub ok: bool,
    /// Optional canonical English detail or mismatch diagnostic.
    pub detail: Option<String>,
    /// Optional stable machine-readable diagnostic code (e.g., `"OVB_DIGEST_MISMATCH"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional structured parameters for UI localization catalogs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

/// Result of one of the 10 verification phases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbPhaseReport {
    /// 1-based phase index (`1..=10`).
    pub number: u8,
    /// Stable machine key (e.g., `"zip_parse"`, `"file_integrity"`, `"mmr_consistency"`).
    pub key: String,
    /// Human-readable canonical English phase title.
    pub label: String,
    /// Whether all checks in this phase passed.
    pub ok: bool,
    /// Number of checks that passed in this phase.
    pub passed_checks: usize,
    /// Total number of checks in this phase.
    pub total_checks: usize,
    /// Detailed checks in this phase.
    pub checks: Vec<OvbCheckReport>,
    /// Optional canonical English summary error for the first failure in this phase.
    pub error: Option<String>,
    /// Optional stable machine-readable diagnostic code for the first failure in this phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional structured parameters for the first failure in this phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

/// Summary of an individual AFiR receipt inside the `.ovb` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbReceiptSummary {
    /// 0-based index of the receipt in sorted filename order.
    pub index: usize,
    /// Archive path (e.g., `"receipts/04.cbor"`).
    pub path: String,
    /// Receipt identifier (e.g., `"AFIR-04"`).
    pub receipt_id: String,
    /// Computed BLAKE3 hex digest of the receipt CBOR bytes.
    pub blake3_hex: String,
    /// Declared BLAKE3 hex digest from `manifest.cbor`, if present.
    pub expected_blake3_hex: Option<String>,
    /// Whether both file integrity and ML-DSA-65 signature passed for this receipt.
    pub ok: bool,
    /// Optional canonical English mismatch or failure reason.
    pub error: Option<String>,
    /// Optional stable machine-readable diagnostic code for the receipt failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Optional structured parameters for the receipt failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
}

/// Cryptographic metadata extracted from the `.ovb` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OvbMetadata {
    /// Manifest format version.
    pub format_version: Option<u64>,
    /// Declared or computed BLAKE3 bundle ID (hex).
    pub bundle_id: Option<String>,
    /// Declared signature & hash algorithm pair (e.g., `"ML-DSA-65 / BLAKE3"`).
    pub algorithm: Option<String>,
    /// Declared MMR root (hex).
    pub mmr_root: Option<String>,
    /// Recomputed MMR root from receipt leaves (hex).
    pub computed_mmr_root: Option<String>,
    /// Pinned WASM digest (hex).
    pub wasm_digest: Option<String>,
    /// Policy digest (hex).
    pub policy_digest: Option<String>,
    /// Signer ML-DSA-65 public key from manifest (hex), if decoded.
    #[serde(default)]
    pub signer_public_key: Option<String>,
    /// BLAKE3 fingerprint of the signer ML-DSA-65 public key (hex), if decoded.
    #[serde(default)]
    pub signer_key_fingerprint: Option<String>,
    /// Number of receipts discovered in the bundle.
    pub receipt_count: usize,
    /// Total compressed archive size in bytes.
    pub archive_bytes: usize,
}

/// High-level semantic category for an `.ovb` verification verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OvbVerdictKind {
    /// All 10 verification phases and all checks passed.
    Verified,
    /// Archive container or CBOR manifest could not be parsed (phases 1–2).
    InvalidFormat,
    /// Cryptographic integrity or authenticity failed (phases 3–5, 8–9, or fallback).
    IntegrityViolation,
    /// Pinned runtime digest or execution policy failed (phases 6–7).
    PolicyViolation,
    /// Bundle structure, policy, and self-consistency checks passed, but signer
    /// key is not authorized by a trust root (check `3.6` failed).
    UntrustedSigner,
}

/// Full structured report returned by [`verify_ovb_bundle_inner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbVerificationReport {
    /// Final fail-closed verdict (`true` iff all 10 phases and all checks passed).
    pub ok: bool,
    /// Structured semantic category for the verification outcome.
    pub verdict_kind: OvbVerdictKind,
    /// Number of phases that passed (`0..=10`).
    pub passed_phases: usize,
    /// Total number of phases (`10`).
    pub total_phases: usize,
    /// Number of individual checks that passed.
    pub passed_checks: usize,
    /// Total number of individual checks evaluated.
    pub total_checks: usize,
    /// Ordered breakdown of all 10 verification phases.
    pub phases: Vec<OvbPhaseReport>,
    /// Extracted cryptographic metadata.
    pub metadata: OvbMetadata,
    /// Per-receipt verification summaries.
    pub receipts: Vec<OvbReceiptSummary>,
    /// First fatal canonical English error cause, if any.
    pub error: Option<String>,
    /// Stable machine-readable diagnostic code for the first fatal failure, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Structured parameters for the first fatal failure, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<BTreeMap<String, String>>,
    /// Non-fatal structured warnings emitted during verification (e.g. legacy audit deprecation diagnostics).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<OvbWarning>,
    /// BCP-47 locale used to localize check labels and diagnostic messages.
    #[serde(default)]
    pub locale: String,
}

fn derive_verdict_kind(ok: bool, phases: &[OvbPhaseReport]) -> OvbVerdictKind {
    if ok {
        return OvbVerdictKind::Verified;
    }

    let has_failed_in =
        |numbers: &[u8]| phases.iter().any(|p| !p.ok && numbers.contains(&p.number));

    if has_failed_in(&[1, 2]) {
        return OvbVerdictKind::InvalidFormat;
    }

    let phase3_has_non_trust_failure = phases.iter().any(|p| {
        p.number == 3
            && !p.ok
            && (p.checks.is_empty() || p.checks.iter().any(|c| !c.ok && c.id != "3.6"))
    });
    let phase3_has_trust_failure = phases
        .iter()
        .any(|p| p.number == 3 && p.checks.iter().any(|c| !c.ok && c.id == "3.6"));

    if phase3_has_non_trust_failure || has_failed_in(&[4, 5, 8, 9]) {
        OvbVerdictKind::IntegrityViolation
    } else if has_failed_in(&[6, 7]) {
        OvbVerdictKind::PolicyViolation
    } else if phase3_has_trust_failure {
        OvbVerdictKind::UntrustedSigner
    } else {
        OvbVerdictKind::IntegrityViolation
    }
}

/// Localized phase title for a stable OVB phase key resolved via `arkhe-l10n`
/// for the requested `locale` (`pt-BR` default, `pt-PT`, or `en-US`).
/// Falls back to `key` if the phase key is unknown or missing from the catalog.
fn canonical_phase_label(key: &str, locale: Locale) -> &str {
    let l10n_key = match key {
        "zip_parse" => "ovb.phase.zip_parse",
        "manifest_cbor" => "ovb.phase.manifest_cbor",
        "mldsa65_signature" => "ovb.phase.mldsa65_signature",
        "bundle_id" => "ovb.phase.bundle_id",
        "file_integrity" => "ovb.phase.file_integrity",
        "wasm_digest" => "ovb.phase.wasm_digest",
        "execution_policy" => "ovb.phase.execution_policy",
        "afir_receipts" => "ovb.phase.afir_receipts",
        "mmr_consistency" => "ovb.phase.mmr_consistency",
        "final_verdict" => "ovb.phase.final_verdict",
        _ => return key,
    };
    let localized = t_for(locale, l10n_key);
    if localized.is_empty() {
        key
    } else {
        localized
    }
}

#[derive(Debug, Clone)]
struct OvbDiag {
    code: &'static str,
    params: Option<BTreeMap<String, String>>,
    message: String,
}

impl OvbDiag {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            params: None,
            message: message.into(),
        }
    }

    fn with_params<const N: usize>(
        code: &'static str,
        mut params: [(&str, String); N],
        message: impl Into<String>,
    ) -> Self {
        Self::with_params_slice(code, &mut params, message.into())
    }

    #[inline(never)]
    fn with_params_slice(
        code: &'static str,
        params: &mut [(&str, String)],
        message: String,
    ) -> Self {
        let mut map = BTreeMap::new();
        for (k, v) in params {
            map.insert((*k).to_string(), std::mem::take(v));
        }
        Self {
            code,
            params: Some(map),
            message,
        }
    }
}

struct PhaseBuilder {
    number: u8,
    key: &'static str,
    checks: Vec<OvbCheckReport>,
}

impl PhaseBuilder {
    fn new(number: u8, key: &'static str) -> Self {
        Self {
            number,
            key,
            checks: Vec::new(),
        }
    }

    #[inline(never)]
    fn push_check(&mut self, id: String, label: String, ok: bool, diag: Option<OvbDiag>) {
        let (detail, code, params) = match diag {
            Some(d) if !ok => (Some(d.message), Some(d.code.to_string()), d.params),
            _ => (None, None, None),
        };
        self.checks.push(OvbCheckReport {
            id,
            label,
            ok,
            detail,
            code,
            params,
        });
    }

    fn push_ok(&mut self, id: impl Into<String>, label: impl Into<String>) {
        self.push_check(id.into(), label.into(), true, None);
    }

    fn push_fail(&mut self, id: impl Into<String>, label: impl Into<String>, diag: OvbDiag) {
        self.push_check(id.into(), label.into(), false, Some(diag));
    }

    fn push_result(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        ok: bool,
        diag: Option<OvbDiag>,
    ) {
        self.push_check(id.into(), label.into(), ok, diag);
    }

    fn finish(self) -> OvbPhaseReport {
        let total_checks = self.checks.len();
        let passed_checks = self.checks.iter().filter(|c| c.ok).count();
        let ok = total_checks > 0 && passed_checks == total_checks;
        let first_failed = self.checks.iter().find(|c| !c.ok);
        let error = first_failed.and_then(|c| c.detail.clone().or_else(|| Some(c.label.clone())));
        let code = first_failed.and_then(|c| c.code.clone());
        let params = first_failed.and_then(|c| c.params.clone());
        OvbPhaseReport {
            number: self.number,
            key: self.key.to_string(),
            label: canonical_phase_label(self.key, Locale::EnUs).to_string(),
            ok,
            passed_checks,
            total_checks,
            checks: self.checks,
            error,
            code,
            params,
        }
    }
}

fn is_safe_archive_path(name: &str) -> bool {
    if name.is_empty() || name.starts_with('/') || name.starts_with('\\') || name.contains('\\') {
        return false;
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return false;
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn compute_bundle_id(
    version: u64,
    algorithm: &str,
    signer_pk: &[u8],
    files: &BTreeMap<String, [u8; BLAKE3_LEN]>,
    wasm_digest: &[u8; BLAKE3_LEN],
    policy_digest: &[u8; BLAKE3_LEN],
    mmr_root: &[u8; BLAKE3_LEN],
    receipt_count: u64,
) -> [u8; BLAKE3_LEN] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OVB_BUNDLE_ID_DOMAIN);
    hasher.update(&version.to_be_bytes());
    hasher.update(&(algorithm.len() as u32).to_be_bytes());
    hasher.update(algorithm.as_bytes());
    hasher.update(&(signer_pk.len() as u32).to_be_bytes());
    hasher.update(signer_pk);
    hasher.update(&(files.len() as u32).to_be_bytes());
    for (path, digest) in files {
        hasher.update(&(path.len() as u32).to_be_bytes());
        hasher.update(path.as_bytes());
        hasher.update(digest);
    }
    hasher.update(wasm_digest);
    hasher.update(policy_digest);
    hasher.update(mmr_root);
    hasher.update(&receipt_count.to_be_bytes());
    *hasher.finalize().as_bytes()
}

fn receipt_signing_message(
    receipt_id: &str,
    sequence: u64,
    event_type: &str,
    amount_minor: u64,
    currency: &str,
    payload_blake3: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(OVB_RECEIPT_DOMAIN.len() + 128);
    out.extend_from_slice(OVB_RECEIPT_DOMAIN);
    out.extend_from_slice(&(receipt_id.len() as u32).to_be_bytes());
    out.extend_from_slice(receipt_id.as_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&(event_type.len() as u32).to_be_bytes());
    out.extend_from_slice(event_type.as_bytes());
    out.extend_from_slice(&amount_minor.to_be_bytes());
    out.extend_from_slice(&(currency.len() as u32).to_be_bytes());
    out.extend_from_slice(currency.as_bytes());
    out.extend_from_slice(&(payload_blake3.len() as u32).to_be_bytes());
    out.extend_from_slice(payload_blake3);
    out
}

fn manifest_signing_message(manifest_cbor: &[u8]) -> Vec<u8> {
    let digest = blake3_bytes(manifest_cbor);
    let mut out = Vec::with_capacity(OVB_MANIFEST_DOMAIN.len() + BLAKE3_LEN);
    out.extend_from_slice(OVB_MANIFEST_DOMAIN);
    out.extend_from_slice(&digest);
    out
}

fn canonical_verify_error(err: &VerifyError) -> String {
    match err {
        VerifyError::InvalidHex(_) => "invalid hexadecimal encoding".to_string(),
        VerifyError::InvalidBase64(_) => "invalid base64 encoding".to_string(),
        VerifyError::WrongLength { expected, actual } => {
            format!("expected {expected} bytes, got {actual}")
        }
        VerifyError::InvalidCbor(_) => "invalid deterministic CBOR (RFC 8949)".to_string(),
        _ => err.code().to_string(),
    }
}

struct ParsedManifest {
    version: u64,
    bundle_id: [u8; BLAKE3_LEN],
    algorithm: String,
    signer_public_key: Vec<u8>,
    files: BTreeMap<String, [u8; BLAKE3_LEN]>,
    wasm_digest: [u8; BLAKE3_LEN],
    policy_digest: [u8; BLAKE3_LEN],
    mmr_root: [u8; BLAKE3_LEN],
    mmr_peaks: Vec<[u8; BLAKE3_LEN]>,
    receipt_count: u64,
}

fn parse_manifest_cbor(cbor: &CborValue) -> Result<ParsedManifest, OvbDiag> {
    let version = cbor
        .map_get("version")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "version".to_string())],
                "Missing or invalid required field 'version'",
            )
        })?;
    if version != OVB_FORMAT_VERSION {
        return Err(OvbDiag::with_params(
            "OVB_UNSUPPORTED_MANIFEST_VERSION",
            [
                ("version", version.to_string()),
                ("expected", OVB_FORMAT_VERSION.to_string()),
            ],
            format!("Unsupported manifest version: {version} (expected {OVB_FORMAT_VERSION})"),
        ));
    }
    let bundle_id_hex = cbor
        .map_get("bundle_id")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "bundle_id".to_string())],
                "Missing required field 'bundle_id'",
            )
        })?;
    let bundle_id = decode_fixed_hex::<BLAKE3_LEN>(bundle_id_hex).map_err(|e| {
        let reason = canonical_verify_error(&e);
        OvbDiag::with_params(
            "OVB_MANIFEST_FIELD_INVALID",
            [
                ("field", "bundle_id".to_string()),
                ("reason", reason.clone()),
            ],
            format!("Invalid bundle_id: {reason}"),
        )
    })?;

    let algorithm = cbor
        .map_get("algorithm")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "algorithm".to_string())],
                "Missing required field 'algorithm'",
            )
        })?
        .to_string();

    let signer_public_key = cbor
        .map_get("signer_public_key")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "signer_public_key".to_string())],
                "Missing required field 'signer_public_key'",
            )
        })?
        .to_vec();

    let files_map = cbor
        .map_get("files")
        .and_then(CborValue::as_map)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "files".to_string())],
                "Missing required field 'files'",
            )
        })?;
    let mut files = BTreeMap::new();
    for (k, v) in files_map {
        let path = k.as_text().ok_or_else(|| {
            OvbDiag::new(
                "OVB_MANIFEST_FILES_KEY_INVALID",
                "Non-text file key in manifest 'files' table",
            )
        })?;
        let digest_hex = v.as_text().ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FILE_DIGEST_INVALID",
                [
                    ("path", path.to_string()),
                    ("reason", "not a hex string".to_string()),
                ],
                format!("Invalid digest for '{path}' in 'files'"),
            )
        })?;
        let digest = decode_fixed_hex::<BLAKE3_LEN>(digest_hex).map_err(|e| {
            let reason = canonical_verify_error(&e);
            OvbDiag::with_params(
                "OVB_MANIFEST_FILE_DIGEST_INVALID",
                [("path", path.to_string()), ("reason", reason.clone())],
                format!("Invalid BLAKE3 digest for '{path}': {reason}"),
            )
        })?;
        files.insert(path.to_string(), digest);
    }

    let wasm_digest_hex = cbor
        .map_get("wasm_digest")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "wasm_digest".to_string())],
                "Missing required field 'wasm_digest'",
            )
        })?;
    let wasm_digest = decode_fixed_hex::<BLAKE3_LEN>(wasm_digest_hex).map_err(|e| {
        let reason = canonical_verify_error(&e);
        OvbDiag::with_params(
            "OVB_MANIFEST_FIELD_INVALID",
            [
                ("field", "wasm_digest".to_string()),
                ("reason", reason.clone()),
            ],
            format!("Invalid wasm_digest: {reason}"),
        )
    })?;

    let policy_digest_hex = cbor
        .map_get("policy_digest")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "policy_digest".to_string())],
                "Missing required field 'policy_digest'",
            )
        })?;
    let policy_digest = decode_fixed_hex::<BLAKE3_LEN>(policy_digest_hex).map_err(|e| {
        let reason = canonical_verify_error(&e);
        OvbDiag::with_params(
            "OVB_MANIFEST_FIELD_INVALID",
            [
                ("field", "policy_digest".to_string()),
                ("reason", reason.clone()),
            ],
            format!("Invalid policy_digest: {reason}"),
        )
    })?;

    let mmr_root_hex = cbor
        .map_get("mmr_root")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "mmr_root".to_string())],
                "Missing required field 'mmr_root'",
            )
        })?;
    let mmr_root = decode_fixed_hex::<BLAKE3_LEN>(mmr_root_hex).map_err(|e| {
        let reason = canonical_verify_error(&e);
        OvbDiag::with_params(
            "OVB_MANIFEST_FIELD_INVALID",
            [
                ("field", "mmr_root".to_string()),
                ("reason", reason.clone()),
            ],
            format!("Invalid mmr_root: {reason}"),
        )
    })?;

    let peaks_arr = cbor
        .map_get("mmr_peaks")
        .and_then(CborValue::as_array)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "mmr_peaks".to_string())],
                "Missing required field 'mmr_peaks'",
            )
        })?;
    let mut mmr_peaks = Vec::with_capacity(peaks_arr.len());
    for (idx, item) in peaks_arr.iter().enumerate() {
        let hex_str = item.as_text().ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_MMR_PEAK_INVALID",
                [
                    ("index", idx.to_string()),
                    ("reason", "not a hex string".to_string()),
                ],
                format!("mmr_peaks[{idx}] is not a hex string"),
            )
        })?;
        let peak = decode_fixed_hex::<BLAKE3_LEN>(hex_str).map_err(|e| {
            let reason = canonical_verify_error(&e);
            OvbDiag::with_params(
                "OVB_MANIFEST_MMR_PEAK_INVALID",
                [("index", idx.to_string()), ("reason", reason.clone())],
                format!("Invalid mmr_peaks[{idx}]: {reason}"),
            )
        })?;
        mmr_peaks.push(peak);
    }

    let receipt_count = cbor
        .map_get("receipt_count")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| {
            OvbDiag::with_params(
                "OVB_MANIFEST_FIELD_MISSING",
                [("field", "receipt_count".to_string())],
                "Missing required field 'receipt_count'",
            )
        })?;

    Ok(ParsedManifest {
        version,
        bundle_id,
        algorithm,
        signer_public_key,
        files,
        wasm_digest,
        policy_digest,
        mmr_root,
        mmr_peaks,
        receipt_count,
    })
}

/// Política de execução declarativa para construção de pacotes `.ovb` v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbPolicySpec {
    /// Exige assinatura ML-DSA-65 (FIPS 204).
    #[serde(default = "default_true")]
    pub require_mldsa65: bool,
    /// Exige digests BLAKE3.
    #[serde(default = "default_true")]
    pub require_blake3: bool,
    /// Exige prova de consistência MMR.
    #[serde(default = "default_true")]
    pub require_mmr: bool,
    /// Limite máximo de recibos aceitos pela política.
    #[serde(default = "default_max_receipts")]
    pub max_receipts: u64,
    /// Exige verificação estritamente offline.
    #[serde(default = "default_true")]
    pub offline_only: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_receipts() -> u64 {
    256
}

fn default_currency() -> String {
    "N/A".to_string()
}

impl Default for OvbPolicySpec {
    fn default() -> Self {
        Self {
            require_mldsa65: true,
            require_blake3: true,
            require_mmr: true,
            max_receipts: default_max_receipts(),
            offline_only: true,
        }
    }
}

/// Especificação de um recibo AFiR a ser selado e assinado em um pacote `.ovb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbReceiptSpec {
    /// Identificador único do recibo (ex.: `"AFIR-01"`).
    pub id: String,
    /// Número de sequência do recibo (1-based).
    pub sequence: u64,
    /// Tipo de evento registrado (ex.: `"release.artifact"`).
    pub event_type: String,
    /// Valor em unidades menores (pode ser `0` para atestações de build).
    #[serde(default)]
    pub amount_minor: u64,
    /// Moeda ou unidade associada (ex.: `"BRL"` ou `"N/A"`).
    #[serde(default = "default_currency")]
    pub currency: String,
    /// Digest BLAKE3 do payload associado (32 bytes).
    pub payload_blake3: [u8; BLAKE3_LEN],
}

/// Artefato adicional empacotado dentro do arquivo ZIP `.ovb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbArtifactSpec {
    /// Caminho interno seguro no arquivo ZIP (ex.: `"artifacts/app.bin"`).
    pub archive_path: String,
    /// Conteúdo binário do artefato.
    pub bytes: Vec<u8>,
}

/// Especificação declarativa em memória para construir um pacote `.ovb` v2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OvbBundleSpec {
    /// Bytes do módulo WebAssembly fixado (`wasm/verify.wasm`).
    /// Quando `None`, usa o cabeçalho mínimo válido (`\0asm` v1).
    pub wasm_bytes: Option<Vec<u8>>,
    /// Política de execução gravada em `policy.cbor`.
    pub policy: OvbPolicySpec,
    /// Recibos AFiR a assinar e ancorar na MMR (1..=128).
    pub receipts: Vec<OvbReceiptSpec>,
    /// Artefatos adicionais empacotados e cobertos pela tabela `files` do manifesto.
    pub artifacts: Vec<OvbArtifactSpec>,
}

/// Runs the complete 10-phase / 44-check (for 12 receipts) offline verification
/// pipeline over raw `.ovb` ZIP bytes without an external trust root.
///
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_inner(bundle_bytes: &[u8]) -> OvbVerificationReport {
    verify_ovb_bundle_with_trust_root_inner(bundle_bytes, None)
}

/// Runs the complete 10-phase offline verification pipeline over raw `.ovb` ZIP
/// bytes, optionally enforcing that the manifest's ML-DSA-65 public key is
/// present in `trust_root` (fail-closed), returning canonical English diagnostics.
///
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_with_trust_root_inner(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
) -> OvbVerificationReport {
    verify_ovb_bundle_with_locale_inner(bundle_bytes, trust_root, Locale::EnUs)
}

fn localize_ovb_diag(
    code: &str,
    params: Option<&BTreeMap<String, String>>,
    locale: Locale,
) -> Option<String> {
    let param = |key: &str| -> &str {
        params
            .and_then(|map| map.get(key))
            .map(String::as_str)
            .unwrap_or("")
    };

    let rendered = match code {
        "OVB_INVALID_ZIP" => t_fmt_for(
            locale,
            "ovb.check.1_1.invalid_zip",
            &[("detail", param("reason"))],
        ),
        "OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS" => t_fmt_for(
            locale,
            "ovb.check.1_1.size_out_of_bounds",
            &[("actual", param("bytes")), ("max", param("max_bytes"))],
        ),
        "OVB_ENTRY_COUNT_OUT_OF_BOUNDS" => t_fmt_for(
            locale,
            "ovb.check.1_2.entry_count_out_of_bounds",
            &[("count", param("count")), ("max", param("max_entries"))],
        ),
        "OVB_ZIP_ENTRY_READ_FAILED" => t_fmt_for(
            locale,
            "ovb.check.1_2.read_entry_error",
            &[("index", param("index")), ("detail", param("reason"))],
        ),
        "OVB_UNSAFE_ARCHIVE_PATH" => t_fmt_for(
            locale,
            "ovb.check.1_2.unsafe_path",
            &[("name", param("path"))],
        ),
        "OVB_DUPLICATE_ARCHIVE_ENTRY" => t_fmt_for(
            locale,
            "ovb.check.1_2.duplicate_entry",
            &[("name", param("path"))],
        ),
        "OVB_ENTRY_DECOMPRESS_FAILED" => t_fmt_for(
            locale,
            "ovb.check.1_2.decompress_error",
            &[("name", param("path")), ("detail", param("reason"))],
        ),
        "OVB_ENTRY_TOO_LARGE" => t_fmt_for(
            locale,
            "ovb.check.1_2.entry_too_large",
            &[("name", param("path")), ("max", param("max_bytes"))],
        ),
        "OVB_TOTAL_UNCOMPRESSED_TOO_LARGE" => t_fmt_for(
            locale,
            "ovb.check.1_2.total_uncompressed_too_large",
            &[("max", param("max_bytes"))],
        ),
        "OVB_ZIP_UNAVAILABLE" => t_for(locale, "ovb.check.1_2.zip_not_opened").to_string(),
        "OVB_MISSING_REQUIRED_ENTRIES" => {
            t_for(locale, "ovb.check.1_3.missing_required").to_string()
        }
        "OVB_MANIFEST_SIZE_INVALID" => t_for(locale, "ovb.check.2_1.invalid_size").to_string(),
        "OVB_MANIFEST_CBOR_INVALID" | "OVB_POLICY_CBOR_INVALID" => t_fmt_for(
            locale,
            "verify_error.invalid_cbor",
            &[("detail", param("reason"))],
        ),
        "OVB_MANIFEST_MISSING" => t_for(locale, "ovb.check.2_2.missing_manifest").to_string(),
        "OVB_MANIFEST_UNDECODED" => t_for(locale, "ovb.check.2_3.manifest_undecoded").to_string(),
        "OVB_MANIFEST_FIELD_MISSING" => {
            let field = param("field");
            if field == "version" {
                t_for(locale, "ovb.manifest.missing_version").to_string()
            } else {
                t_fmt_for(locale, "ovb.manifest.missing_field", &[("field", field)])
            }
        }
        "OVB_UNSUPPORTED_MANIFEST_VERSION" => t_fmt_for(
            locale,
            "ovb.manifest.unsupported_version",
            &[
                ("version", param("version")),
                ("expected", param("expected")),
            ],
        ),
        "OVB_MANIFEST_FIELD_INVALID" => t_fmt_for(
            locale,
            "ovb.manifest.invalid_field",
            &[("field", param("field")), ("detail", param("reason"))],
        ),
        "OVB_MANIFEST_FILES_KEY_INVALID" => {
            t_for(locale, "ovb.manifest.non_text_file_key").to_string()
        }
        "OVB_MANIFEST_FILE_DIGEST_INVALID" => {
            let reason = param("reason");
            if reason.is_empty() {
                t_fmt_for(
                    locale,
                    "ovb.manifest.invalid_file_digest_entry",
                    &[("path", param("path"))],
                )
            } else {
                t_fmt_for(
                    locale,
                    "ovb.manifest.invalid_file_blake3",
                    &[("path", param("path")), ("detail", reason)],
                )
            }
        }
        "OVB_MANIFEST_MMR_PEAK_INVALID" => {
            let reason = param("reason");
            if reason == "not a hex string" {
                t_fmt_for(
                    locale,
                    "ovb.manifest.mmr_peak_not_hex",
                    &[("index", param("index"))],
                )
            } else {
                t_fmt_for(
                    locale,
                    "ovb.manifest.mmr_peak_invalid",
                    &[("index", param("index")), ("detail", reason)],
                )
            }
        }
        "OVB_MANIFEST_FILES_MISSING_IN_ZIP" => t_fmt_for(
            locale,
            "ovb.check.2_4.missing_in_zip",
            &[("files", param("paths"))],
        ),
        "OVB_MANIFEST_UNAVAILABLE" => {
            t_for(locale, "ovb.check.2_4.manifest_unavailable").to_string()
        }
        "OVB_ALGORITHM_NOT_MLDSA65" => t_for(locale, "ovb.check.3_1.wrong_algorithm").to_string(),
        "OVB_INVALID_PUBLIC_KEY" => t_fmt_for(
            locale,
            "ovb.check.3_2.invalid_pk",
            &[("expected", param("expected_bytes"))],
        ),
        "OVB_INVALID_SIGNATURE_LENGTH" => t_fmt_for(
            locale,
            "ovb.check.3_3.invalid_sig_len",
            &[("expected", param("expected_bytes"))],
        ),
        "OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE" => {
            t_for(locale, "ovb.check.3_4.manifest_unavailable").to_string()
        }
        "OVB_MANIFEST_SIGNATURE_INVALID" => t_for(locale, "ovb.check.3_5.sig_mismatch").to_string(),
        "OVB_UNTRUSTED_SIGNER" => t_for(locale, "ovb.check.3_6.untrusted_key").to_string(),
        "OVB_NO_TRUST_ROOT" => t_for(locale, "ovb.check.3_6.no_trust_root").to_string(),
        "OVB_BUNDLE_ID_UNAVAILABLE" => {
            t_for(locale, "ovb.check.4_1.manifest_unavailable").to_string()
        }
        "OVB_BUNDLE_ID_MISMATCH" => t_for(locale, "ovb.check.4_2.mismatch").to_string(),
        "OVB_FILE_UNDECLARED_IN_MANIFEST" => t_fmt_for(
            locale,
            "ovb.check.5_file.undeclared",
            &[("path", param("path"))],
        ),
        "OVB_FILE_MISSING_IN_ZIP" => t_fmt_for(
            locale,
            "ovb.check.5_file.missing_in_zip",
            &[("path", param("path"))],
        ),
        "OVB_DIGEST_MISMATCH" => t_fmt_for(
            locale,
            "ovb.check.5_file.digest_mismatch",
            &[
                ("path", param("path")),
                ("expected", param("expected")),
                ("actual", param("actual")),
            ],
        ),
        "OVB_NO_VALID_RECEIPTS" => t_for(locale, "ovb.check.5_3.no_valid_receipts").to_string(),
        "OVB_NO_RECEIPTS_TO_VALIDATE" => t_for(locale, "ovb.check.5_4.no_receipts").to_string(),
        "OVB_UNDECLARED_FILES" => t_fmt_for(
            locale,
            "ovb.check.5_5.undeclared_files",
            &[("files", param("paths"))],
        ),
        "OVB_FILE_INTEGRITY_FAILED" => {
            t_for(locale, "ovb.check.5_6.tampering_detected").to_string()
        }
        "OVB_WASM_HEADER_INVALID" => t_for(locale, "ovb.check.6_1.invalid_header").to_string(),
        "OVB_WASM_DIGEST_MISMATCH" => t_for(locale, "ovb.check.6_2.digest_mismatch").to_string(),
        "OVB_POLICY_MISSING" => t_for(locale, "ovb.check.7_1.missing_policy").to_string(),
        "OVB_POLICY_RULES_MISSING" => t_for(locale, "ovb.check.7_2.missing_rules").to_string(),
        "OVB_POLICY_DIGEST_MISMATCH" => t_for(locale, "ovb.check.7_3.digest_mismatch").to_string(),
        "OVB_POLICY_VIOLATION" => t_for(locale, "ovb.check.7_4.unsatisfied").to_string(),
        "OVB_NO_AFIR_RECEIPTS" => t_for(locale, "ovb.check.8_1.no_receipts").to_string(),
        "OVB_RECEIPT_FIELD_MISSING" => t_fmt_for(
            locale,
            "ovb.receipt.missing_field",
            &[("field", param("field"))],
        ),
        "OVB_RECEIPT_PUBKEY_UNAVAILABLE" => t_for(locale, "ovb.receipt.pk_unavailable").to_string(),
        "OVB_RECEIPT_TAMPERED" => t_fmt_for(
            locale,
            "ovb.receipt.invalid_signature",
            &[("id", param("receipt_id")), ("path", param("path"))],
        ),
        "OVB_RECEIPT_DIGEST_MISMATCH" => t_fmt_for(
            locale,
            "ovb.receipt.digest_mismatch",
            &[("id", param("receipt_id"))],
        ),
        "OVB_RECEIPT_CBOR_INVALID" => t_fmt_for(
            locale,
            "ovb.receipt.invalid_cbor",
            &[("path", param("path")), ("detail", param("reason"))],
        ),
        "OVB_MMR_LEAF_COUNT_MISMATCH" => t_for(locale, "ovb.check.9_1.count_mismatch").to_string(),
        "OVB_MMR_NO_LEAVES" => t_for(locale, "ovb.check.9_2.no_leaves").to_string(),
        "OVB_MMR_PEAKS_MISMATCH" => t_for(locale, "ovb.check.9_3.peaks_mismatch").to_string(),
        "OVB_MMR_ROOT_MISMATCH" => t_fmt_for(
            locale,
            "ovb.check.9_4.root_mismatch",
            &[("expected", param("expected")), ("actual", param("actual"))],
        ),
        "OVB_PRIOR_PHASES_FAILED" => t_for(locale, "ovb.check.10_1.earlier_failed").to_string(),
        "OVB_BUNDLE_REJECTED" => t_for(locale, "ovb.check.10_2.rejected").to_string(),
        _ => return None,
    };

    if rendered.is_empty() {
        None
    } else {
        Some(rendered)
    }
}

fn static_check_l10n_key(check_id: &str) -> Option<&'static str> {
    match check_id {
        "1.1" => Some("ovb.check.1_1.label"),
        "1.2" => Some("ovb.check.1_2.label"),
        "1.3" => Some("ovb.check.1_3.label"),
        "2.1" => Some("ovb.check.2_1.label"),
        "2.2" => Some("ovb.check.2_2.label"),
        "2.3" => Some("ovb.check.2_3.label"),
        "2.4" => Some("ovb.check.2_4.label"),
        "3.1" => Some("ovb.check.3_1.label"),
        "3.2" => Some("ovb.check.3_2.label"),
        "3.3" => Some("ovb.check.3_3.label"),
        "3.4" => Some("ovb.check.3_4.label"),
        "3.5" => Some("ovb.check.3_5.label"),
        "3.6" => Some("ovb.check.3_6.label"),
        "4.1" => Some("ovb.check.4_1.label"),
        "4.2" => Some("ovb.check.4_2.label"),
        "5.1" => Some("ovb.check.5_1.label"),
        "5.2" => Some("ovb.check.5_2.label"),
        "5.3" => Some("ovb.check.5_3.label"),
        "5.4" => Some("ovb.check.5_4.label"),
        "5.5" => Some("ovb.check.5_5.label"),
        "5.6" => Some("ovb.check.5_6.label"),
        "6.1" => Some("ovb.check.6_1.label"),
        "6.2" => Some("ovb.check.6_2.label"),
        "7.1" => Some("ovb.check.7_1.label"),
        "7.2" => Some("ovb.check.7_2.label"),
        "7.3" => Some("ovb.check.7_3.label"),
        "7.4" => Some("ovb.check.7_4.label"),
        "9.1" => Some("ovb.check.9_1.label"),
        "9.2" => Some("ovb.check.9_2.label"),
        "9.3" => Some("ovb.check.9_3.label"),
        "9.4" => Some("ovb.check.9_4.label"),
        "10.1" => Some("ovb.check.10_1.label"),
        "10.2" => Some("ovb.check.10_2.label"),
        _ => None,
    }
}

/// Runs the complete 10-phase offline verification pipeline over raw `.ovb` ZIP
/// bytes with an explicit [`Locale`] for localized phase and check labels while
/// always preserving structured diagnostic `code` and `params`.
///
/// Uses [`ContextPolicy::Strict`] (fail-closed) by default.
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_with_locale_inner(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
    locale: Locale,
) -> OvbVerificationReport {
    verify_ovb_bundle_with_policy_inner(bundle_bytes, trust_root, locale, ContextPolicy::Strict)
}

/// Runs the complete 10-phase offline verification pipeline over raw `.ovb` ZIP
/// bytes with an explicit [`Locale`] and [`ContextPolicy`].
///
/// Under [`ContextPolicy::Strict`] (default), AFiR receipts MUST be signed under
/// [`Fips204Context::AfirV2`]. Under `ContextPolicy::LegacyAudit` (requires the
/// opt-in `legacy-fips204-context-audit` Cargo feature), pre-cutover receipts
/// signed under [`Fips204Context::HybridPqcV1`] are accepted with a structured
/// [`OVB_LEGACY_CONTEXT_USED`] warning diagnostic.
///
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_with_policy_inner(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
    locale: Locale,
    policy: ContextPolicy,
) -> OvbVerificationReport {
    let _ = policy;
    #[allow(unused_mut)]
    let mut warnings: Vec<OvbWarning> = Vec::new();
    let mut metadata = OvbMetadata {
        archive_bytes: bundle_bytes.len(),
        ..OvbMetadata::default()
    };

    // -----------------------------------------------------------------------
    // Phase 1: Parse ZIP (3 checks)
    // -----------------------------------------------------------------------
    let mut p1 = PhaseBuilder::new(1, "zip_parse");
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let archive_size_ok = !bundle_bytes.is_empty() && bundle_bytes.len() <= MAX_OVB_ARCHIVE_BYTES;
    let mut archive_opt = if archive_size_ok {
        match ZipArchive::new(Cursor::new(bundle_bytes)) {
            Ok(arch) => {
                p1.push_ok("1.1", "ZIP structure and archive size");
                Some(arch)
            }
            Err(err) => {
                p1.push_fail(
                    "1.1",
                    "ZIP structure and archive size",
                    OvbDiag::with_params(
                        "OVB_INVALID_ZIP",
                        [("reason", err.to_string())],
                        format!("Invalid ZIP archive: {err}"),
                    ),
                );
                None
            }
        }
    } else {
        p1.push_fail(
            "1.1",
            "ZIP structure and archive size",
            OvbDiag::with_params(
                "OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS",
                [
                    ("bytes", bundle_bytes.len().to_string()),
                    ("max_bytes", MAX_OVB_ARCHIVE_BYTES.to_string()),
                ],
                format!(
                    "Archive size out of bounds ({} bytes, max {} bytes)",
                    bundle_bytes.len(),
                    MAX_OVB_ARCHIVE_BYTES
                ),
            ),
        );
        None
    };

    if let Some(ref mut archive) = archive_opt {
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            p1.push_fail(
                "1.2",
                "Entry limits and path safety",
                OvbDiag::with_params(
                    "OVB_ENTRY_COUNT_OUT_OF_BOUNDS",
                    [
                        ("count", count.to_string()),
                        ("max_entries", MAX_OVB_ENTRIES.to_string()),
                    ],
                    format!("Entry count out of bounds ({count}, max {MAX_OVB_ENTRIES})"),
                ),
            );
        } else {
            let mut total_uncompressed = 0usize;
            let mut limit_err: Option<OvbDiag> = None;
            for i in 0..count {
                let mut file = match archive.by_index(i) {
                    Ok(f) => f,
                    Err(err) => {
                        limit_err = Some(OvbDiag::with_params(
                            "OVB_ZIP_ENTRY_READ_FAILED",
                            [("index", i.to_string()), ("reason", err.to_string())],
                            format!("Failed to read ZIP entry #{i}: {err}"),
                        ));
                        break;
                    }
                };
                if file.is_dir() {
                    continue;
                }
                let name = file.name().to_string();
                if !is_safe_archive_path(&name) {
                    limit_err = Some(OvbDiag::with_params(
                        "OVB_UNSAFE_ARCHIVE_PATH",
                        [("path", name.clone())],
                        format!("Unsafe path in ZIP archive: '{name}'"),
                    ));
                    break;
                }
                if entries.contains_key(&name) {
                    limit_err = Some(OvbDiag::with_params(
                        "OVB_DUPLICATE_ARCHIVE_ENTRY",
                        [("path", name.clone())],
                        format!("Duplicate entry in ZIP archive: '{name}'"),
                    ));
                    break;
                }
                let mut buf = Vec::new();
                let mut limited = file.by_ref().take((MAX_OVB_ENTRY_BYTES + 1) as u64);
                if let Err(err) = limited.read_to_end(&mut buf) {
                    limit_err = Some(OvbDiag::with_params(
                        "OVB_ENTRY_DECOMPRESS_FAILED",
                        [("path", name.clone()), ("reason", err.to_string())],
                        format!("Failed to decompress '{name}': {err}"),
                    ));
                    break;
                }
                if buf.len() > MAX_OVB_ENTRY_BYTES {
                    limit_err = Some(OvbDiag::with_params(
                        "OVB_ENTRY_TOO_LARGE",
                        [
                            ("path", name.clone()),
                            ("max_bytes", MAX_OVB_ENTRY_BYTES.to_string()),
                        ],
                        format!("Entry '{name}' exceeds the {MAX_OVB_ENTRY_BYTES} byte limit"),
                    ));
                    break;
                }
                total_uncompressed = total_uncompressed.saturating_add(buf.len());
                if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
                    limit_err = Some(OvbDiag::with_params(
                        "OVB_TOTAL_UNCOMPRESSED_TOO_LARGE",
                        [("max_bytes", MAX_OVB_TOTAL_UNCOMPRESSED_BYTES.to_string())],
                        format!(
                            "Total uncompressed size exceeds {MAX_OVB_TOTAL_UNCOMPRESSED_BYTES} bytes"
                        ),
                    ));
                    break;
                }
                entries.insert(name, buf);
            }
            let ok = limit_err.is_none();
            p1.push_result("1.2", "Entry limits and path safety", ok, limit_err);
        }
    } else {
        p1.push_fail(
            "1.2",
            "Entry limits and path safety",
            OvbDiag::new("OVB_ZIP_UNAVAILABLE", "ZIP archive could not be opened"),
        );
    }

    let receipt_paths: Vec<String> = entries
        .keys()
        .filter(|k| k.starts_with("receipts/") && k.ends_with(".cbor"))
        .cloned()
        .collect();
    metadata.receipt_count = receipt_paths.len();

    let has_required = entries.contains_key("manifest.cbor")
        && entries.contains_key("manifest.sig")
        && entries.contains_key("policy.cbor")
        && entries.contains_key("wasm/verify.wasm")
        && !receipt_paths.is_empty();
    p1.push_result(
        "1.3",
        "Required bundle entries present",
        has_required,
        if has_required {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MISSING_REQUIRED_ENTRIES",
                "Missing required entries (manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm, receipts/*.cbor)",
            ))
        },
    );
    let phase1 = p1.finish();

    // -----------------------------------------------------------------------
    // Phase 2: CBOR Manifest (4 checks)
    // -----------------------------------------------------------------------
    let mut p2 = PhaseBuilder::new(2, "manifest_cbor");
    let manifest_bytes = entries.get("manifest.cbor").map(Vec::as_slice);
    let manifest_size_ok =
        manifest_bytes.is_some_and(|b| !b.is_empty() && b.len() <= MAX_CBOR_PAYLOAD_BYTES);
    p2.push_result(
        "2.1",
        "CBOR manifest size within limit",
        manifest_size_ok,
        if manifest_size_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MANIFEST_SIZE_INVALID",
                "manifest.cbor is missing, empty, or exceeds size limit",
            ))
        },
    );

    let manifest_cbor = if let Some(bytes) = manifest_bytes {
        match decode_canonical(bytes) {
            Ok(val) => {
                p2.push_ok("2.2", "Deterministic CBOR decoding (RFC 8949 §4.2)");
                Some(val)
            }
            Err(err) => {
                let reason = canonical_verify_error(&err);
                p2.push_fail(
                    "2.2",
                    "Deterministic CBOR decoding (RFC 8949 §4.2)",
                    OvbDiag::with_params(
                        "OVB_MANIFEST_CBOR_INVALID",
                        [("reason", reason.clone())],
                        format!("Invalid CBOR manifest: {reason}"),
                    ),
                );
                None
            }
        }
    } else {
        p2.push_fail(
            "2.2",
            "Deterministic CBOR decoding (RFC 8949 §4.2)",
            OvbDiag::new("OVB_MANIFEST_MISSING", "manifest.cbor is missing"),
        );
        None
    };

    let parsed_manifest = if let Some(ref cbor) = manifest_cbor {
        match parse_manifest_cbor(cbor) {
            Ok(m) => {
                metadata.format_version = Some(m.version);
                metadata.bundle_id = Some(encode_hex(&m.bundle_id));
                metadata.algorithm = Some(format!("{} / BLAKE3", m.algorithm));
                metadata.mmr_root = Some(encode_hex(&m.mmr_root));
                metadata.wasm_digest = Some(encode_hex(&m.wasm_digest));
                metadata.policy_digest = Some(encode_hex(&m.policy_digest));
                metadata.signer_public_key = Some(encode_hex(&m.signer_public_key));
                metadata.signer_key_fingerprint = Some(blake3_hex(&m.signer_public_key));
                p2.push_ok("2.3", "Schema v2 and required manifest fields");
                Some(m)
            }
            Err(diag) => {
                p2.push_fail("2.3", "Schema v2 and required manifest fields", diag);
                None
            }
        }
    } else {
        p2.push_fail(
            "2.3",
            "Schema v2 and required manifest fields",
            OvbDiag::new(
                "OVB_MANIFEST_DECODE_UNAVAILABLE",
                "CBOR manifest could not be decoded",
            ),
        );
        None
    };

    let manifest_table_matches = if let Some(ref m) = parsed_manifest {
        let mut missing_in_zip = Vec::new();
        for path in m.files.keys() {
            if !entries.contains_key(path) {
                missing_in_zip.push(path.as_str());
            }
        }
        if missing_in_zip.is_empty() {
            p2.push_ok("2.4", "Manifest file table matches ZIP archive");
            true
        } else {
            let paths = missing_in_zip.join(", ");
            p2.push_fail(
                "2.4",
                "Manifest file table matches ZIP archive",
                OvbDiag::with_params(
                    "OVB_MANIFEST_FILES_MISSING_IN_ZIP",
                    [("paths", paths.clone())],
                    format!("Declared files missing from ZIP archive: {paths}"),
                ),
            );
            false
        }
    } else {
        p2.push_fail(
            "2.4",
            "Manifest file table matches ZIP archive",
            OvbDiag::new("OVB_MANIFEST_UNAVAILABLE", "Manifest unavailable"),
        );
        false
    };
    let _ = manifest_table_matches;
    let phase2 = p2.finish();

    // -----------------------------------------------------------------------
    // Phase 3: ML-DSA-65 Signature (6 checks)
    // -----------------------------------------------------------------------
    let mut p3 = PhaseBuilder::new(3, "mldsa65_signature");
    let sig_bytes = entries.get("manifest.sig").map(Vec::as_slice);

    let alg_ok = parsed_manifest
        .as_ref()
        .is_some_and(|m| m.algorithm == "ML-DSA-65");
    p3.push_result(
        "3.1",
        "Declared algorithm ML-DSA-65 (FIPS 204)",
        alg_ok,
        if alg_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_ALGORITHM_NOT_MLDSA65",
                "Manifest algorithm is not ML-DSA-65",
            ))
        },
    );

    let parsed_pk = parsed_manifest
        .as_ref()
        .and_then(|m| parse_mldsa65_public_key(&m.signer_public_key).ok());
    let pk_ok = parsed_pk.is_some();
    p3.push_result(
        "3.2",
        "Valid ML-DSA-65 public key (1952 bytes)",
        pk_ok,
        if pk_ok {
            None
        } else {
            Some(OvbDiag::with_params(
                "OVB_INVALID_PUBLIC_KEY",
                [("expected_bytes", ML_DSA_65_PK_LEN.to_string())],
                format!("Invalid ML-DSA-65 public key (expected {ML_DSA_65_PK_LEN} bytes)"),
            ))
        },
    );

    let sig_len_ok = sig_bytes.is_some_and(|s| s.len() == ML_DSA_65_SIG_LEN);
    p3.push_result(
        "3.3",
        "Valid manifest.sig signature (3309 bytes)",
        sig_len_ok,
        if sig_len_ok {
            None
        } else {
            Some(OvbDiag::with_params(
                "OVB_INVALID_SIGNATURE_LENGTH",
                [("expected_bytes", ML_DSA_65_SIG_LEN.to_string())],
                format!("Invalid manifest.sig length (expected {ML_DSA_65_SIG_LEN} bytes)"),
            ))
        },
    );

    let manifest_msg = manifest_bytes.map(manifest_signing_message);
    p3.push_result(
        "3.4",
        "Canonical signing payload with domain separation",
        manifest_msg.is_some(),
        if manifest_msg.is_some() {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE",
                "manifest.cbor is unavailable to derive the signing payload",
            ))
        },
    );

    let sig_verified = match (&parsed_pk, sig_bytes, &manifest_msg) {
        (Some(pk), Some(sig), Some(msg)) => verify_mldsa65_with_parsed_key(msg, sig, pk).is_ok(),
        _ => false,
    };
    p3.push_result(
        "3.5",
        "ML-DSA-65 cryptographic verification (FIPS 204)",
        sig_verified,
        if sig_verified {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MANIFEST_SIGNATURE_INVALID",
                "Manifest ML-DSA-65 signature verification failed",
            ))
        },
    );

    match trust_root {
        Some(tr) => {
            let signer_trusted = parsed_manifest
                .as_ref()
                .is_some_and(|m| tr.contains_ml_dsa_65(&m.signer_public_key));
            p3.push_result(
                "3.6",
                "ML-DSA-65 public key authorized in trust root",
                signer_trusted,
                if signer_trusted {
                    None
                } else {
                    Some(match &metadata.signer_key_fingerprint {
                        Some(fp) => OvbDiag::with_params(
                            "OVB_UNTRUSTED_SIGNER",
                            [("signer_key_fingerprint", fp.clone())],
                            "Untrusted signer: ML-DSA-65 public key is not present in the trust root",
                        ),
                        None => OvbDiag::new(
                            "OVB_UNTRUSTED_SIGNER",
                            "Untrusted signer: ML-DSA-65 public key is not present in the trust root",
                        ),
                    })
                },
            );
        }
        None => {
            let diag = match &metadata.signer_key_fingerprint {
                Some(fp) => OvbDiag::with_params(
                    "OVB_NO_TRUST_ROOT",
                    [("signer_key_fingerprint", fp.clone())],
                    "Untrusted signer: no trust root provided to authorize the ML-DSA-65 public key",
                ),
                None => OvbDiag::new(
                    "OVB_NO_TRUST_ROOT",
                    "Untrusted signer: no trust root provided to authorize the ML-DSA-65 public key",
                ),
            };
            p3.push_fail("3.6", "ML-DSA-65 public key authorized in trust root", diag);
        }
    }
    let phase3 = p3.finish();

    // -----------------------------------------------------------------------
    // Phase 4: Bundle ID (BLAKE3) (2 checks)
    // -----------------------------------------------------------------------
    let mut p4 = PhaseBuilder::new(4, "bundle_id");
    let computed_bundle_id = parsed_manifest.as_ref().map(|m| {
        compute_bundle_id(
            m.version,
            &m.algorithm,
            &m.signer_public_key,
            &m.files,
            &m.wasm_digest,
            &m.policy_digest,
            &m.mmr_root,
            m.receipt_count,
        )
    });
    p4.push_result(
        "4.1",
        "Canonical Bundle ID calculation (BLAKE3)",
        computed_bundle_id.is_some(),
        if computed_bundle_id.is_some() {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_BUNDLE_ID_UNAVAILABLE",
                "Manifest unavailable to compute Bundle ID",
            ))
        },
    );

    let bundle_id_matches = match (&parsed_manifest, computed_bundle_id) {
        (Some(m), Some(computed)) => ct_eq_digest(&computed, &m.bundle_id),
        _ => false,
    };
    p4.push_result(
        "4.2",
        "Computed Bundle ID matches manifest",
        bundle_id_matches,
        if bundle_id_matches {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_BUNDLE_ID_MISMATCH",
                "Computed BLAKE3 Bundle ID does not match the manifest",
            ))
        },
    );
    let phase4 = p4.finish();

    // -----------------------------------------------------------------------
    // Phase 5: File Integrity (6 checks)
    // -----------------------------------------------------------------------
    let mut p5 = PhaseBuilder::new(5, "file_integrity");
    let mut digest_cache: BTreeMap<&str, [u8; BLAKE3_LEN]> = BTreeMap::new();
    let mut check_file_digest = |path: &str| -> Result<(), OvbDiag> {
        let Some(m) = parsed_manifest.as_ref() else {
            return Err(OvbDiag::new(
                "OVB_MANIFEST_UNAVAILABLE",
                "Manifest unavailable",
            ));
        };
        let Some(expected) = m.files.get(path) else {
            return Err(OvbDiag::with_params(
                "OVB_FILE_UNDECLARED_IN_MANIFEST",
                [("path", path.to_string())],
                format!("'{path}' is not declared in the manifest file table"),
            ));
        };
        let Some((entry_key, bytes)) = entries.get_key_value(path) else {
            return Err(OvbDiag::with_params(
                "OVB_FILE_MISSING_IN_ZIP",
                [("path", path.to_string())],
                format!("'{path}' is missing from the ZIP archive"),
            ));
        };
        let actual = *digest_cache
            .entry(entry_key.as_str())
            .or_insert_with(|| blake3_bytes(bytes));
        if ct_eq_digest(&actual, expected) {
            Ok(())
        } else {
            let expected_hex = encode_hex(expected);
            let actual_hex = encode_hex(&actual);
            Err(OvbDiag::with_params(
                "OVB_DIGEST_MISMATCH",
                [
                    ("path", path.to_string()),
                    ("expected", expected_hex.clone()),
                    ("actual", actual_hex.clone()),
                ],
                format!(
                    "BLAKE3 digest mismatch on {path}: expected {expected_hex}, got {actual_hex}"
                ),
            ))
        }
    };

    let policy_file_res = check_file_digest("policy.cbor");
    p5.push_result(
        "5.1",
        "BLAKE3 integrity of policy.cbor",
        policy_file_res.is_ok(),
        policy_file_res.err(),
    );

    let wasm_file_res = check_file_digest("wasm/verify.wasm");
    p5.push_result(
        "5.2",
        "BLAKE3 integrity of wasm/verify.wasm",
        wasm_file_res.is_ok(),
        wasm_file_res.err(),
    );

    let receipts_non_empty =
        !receipt_paths.is_empty() && receipt_paths.iter().all(|p| !entries[p].is_empty());
    p5.push_result(
        "5.3",
        "Receipts present and non-empty",
        receipts_non_empty,
        if receipts_non_empty {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_NO_VALID_RECEIPTS",
                "No valid receipts found under receipts/",
            ))
        },
    );

    let mut receipt_mismatches: Vec<OvbDiag> = Vec::new();
    for path in &receipt_paths {
        if let Err(diag) = check_file_digest(path) {
            receipt_mismatches.push(diag);
        }
    }
    p5.push_result(
        "5.4",
        "BLAKE3 digests of all receipts match",
        receipts_non_empty && receipt_mismatches.is_empty(),
        if !receipts_non_empty {
            Some(OvbDiag::new(
                "OVB_NO_RECEIPTS_TO_VALIDATE",
                "No receipts available to validate",
            ))
        } else if receipt_mismatches.is_empty() {
            None
        } else {
            let first = receipt_mismatches[0].clone();
            let joined = receipt_mismatches
                .iter()
                .map(|d| d.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            Some(OvbDiag {
                code: first.code,
                params: first.params,
                message: joined,
            })
        },
    );

    let undeclared_files: Option<Vec<&str>> = parsed_manifest.as_ref().map(|m| {
        entries
            .keys()
            .filter(|k| {
                k.as_str() != "manifest.cbor"
                    && k.as_str() != "manifest.sig"
                    && !m.files.contains_key(k.as_str())
            })
            .map(String::as_str)
            .collect()
    });
    match undeclared_files {
        Some(ref list) if list.is_empty() => {
            p5.push_ok("5.5", "No undeclared files in bundle");
        }
        Some(ref list) => {
            let paths = list.join(", ");
            p5.push_fail(
                "5.5",
                "No undeclared files in bundle",
                OvbDiag::with_params(
                    "OVB_UNDECLARED_FILES",
                    [("paths", paths.clone())],
                    format!("Undeclared files in bundle: {paths}"),
                ),
            );
        }
        None => {
            p5.push_fail(
                "5.5",
                "No undeclared files in bundle",
                OvbDiag::new("OVB_MANIFEST_UNAVAILABLE", "Manifest unavailable"),
            );
        }
    }

    let mut extra_file_mismatches: Vec<OvbDiag> = Vec::new();
    if let Some(ref m) = parsed_manifest {
        for path in m.files.keys() {
            if path != "policy.cbor"
                && path != "wasm/verify.wasm"
                && !(path.starts_with("receipts/") && path.ends_with(".cbor"))
            {
                if let Err(diag) = check_file_digest(path) {
                    extra_file_mismatches.push(diag);
                }
            }
        }
    }

    let all_files_ok = p5.checks.iter().all(|c| c.ok) && extra_file_mismatches.is_empty();
    p5.push_result(
        "5.6",
        "Overall file table integrity",
        all_files_ok,
        if all_files_ok {
            None
        } else if !extra_file_mismatches.is_empty() {
            let first = extra_file_mismatches[0].clone();
            let joined = extra_file_mismatches
                .iter()
                .map(|d| d.message.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            Some(OvbDiag {
                code: first.code,
                params: first.params,
                message: joined,
            })
        } else {
            Some(OvbDiag::new(
                "OVB_FILE_INTEGRITY_FAILED",
                "Tampering or inconsistency detected in bundle files",
            ))
        },
    );
    let phase5 = p5.finish();

    // -----------------------------------------------------------------------
    // Phase 6: Pinned Runtime Digest (2 checks)
    // -----------------------------------------------------------------------
    let mut p6 = PhaseBuilder::new(6, "wasm_digest");
    let wasm_bytes = entries.get("wasm/verify.wasm").map(Vec::as_slice);
    let wasm_magic_ok = wasm_bytes.is_some_and(|b| b.len() >= 8 && &b[0..4] == b"\0asm");
    p6.push_result(
        "6.1",
        "Valid WebAssembly binary header (\\0asm)",
        wasm_magic_ok,
        if wasm_magic_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_WASM_HEADER_INVALID",
                "wasm/verify.wasm does not contain a valid WebAssembly header",
            ))
        },
    );

    let wasm_pinned_ok = match (&parsed_manifest, wasm_bytes) {
        (Some(m), Some(bytes)) => {
            let actual = digest_cache
                .get("wasm/verify.wasm")
                .copied()
                .unwrap_or_else(|| blake3_bytes(bytes));
            ct_eq_digest(&actual, &m.wasm_digest)
        }
        _ => false,
    };
    p6.push_result(
        "6.2",
        "BLAKE3 digest of wasm/verify.wasm matches pinned digest",
        wasm_pinned_ok,
        if wasm_pinned_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_WASM_DIGEST_MISMATCH",
                "BLAKE3 digest of wasm/verify.wasm does not match manifest.wasm_digest",
            ))
        },
    );
    let phase6 = p6.finish();

    // -----------------------------------------------------------------------
    // Phase 7: Execution Policy (4 checks)
    // -----------------------------------------------------------------------
    let mut p7 = PhaseBuilder::new(7, "execution_policy");
    let policy_bytes = entries.get("policy.cbor").map(Vec::as_slice);
    let policy_cbor = if let Some(bytes) = policy_bytes {
        match decode_canonical(bytes) {
            Ok(val) => {
                p7.push_ok("7.1", "Deterministic CBOR decoding of policy.cbor");
                Some(val)
            }
            Err(err) => {
                let reason = canonical_verify_error(&err);
                p7.push_fail(
                    "7.1",
                    "Deterministic CBOR decoding of policy.cbor",
                    OvbDiag::with_params(
                        "OVB_POLICY_CBOR_INVALID",
                        [("reason", reason.clone())],
                        format!("Invalid policy.cbor CBOR: {reason}"),
                    ),
                );
                None
            }
        }
    } else {
        p7.push_fail(
            "7.1",
            "Deterministic CBOR decoding of policy.cbor",
            OvbDiag::new("OVB_POLICY_MISSING", "policy.cbor is missing"),
        );
        None
    };

    let policy_rules = policy_cbor.as_ref().and_then(|c| {
        let require_mldsa65 = c.map_get("require_mldsa65")?.as_bool()?;
        let require_blake3 = c.map_get("require_blake3")?.as_bool()?;
        let require_mmr = c.map_get("require_mmr")?.as_bool()?;
        let max_receipts = c.map_get("max_receipts")?.as_u64()?;
        let offline_only = c.map_get("offline_only")?.as_bool()?;
        Some((
            require_mldsa65,
            require_blake3,
            require_mmr,
            max_receipts,
            offline_only,
        ))
    });
    p7.push_result(
        "7.2",
        "Required policy rules present",
        policy_rules.is_some(),
        if policy_rules.is_some() {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_POLICY_RULES_MISSING",
                "policy.cbor does not declare all required policy rules",
            ))
        },
    );

    let policy_digest_ok = match (&parsed_manifest, policy_bytes) {
        (Some(m), Some(bytes)) => {
            let actual = digest_cache
                .get("policy.cbor")
                .copied()
                .unwrap_or_else(|| blake3_bytes(bytes));
            ct_eq_digest(&actual, &m.policy_digest)
        }
        _ => false,
    };
    p7.push_result(
        "7.3",
        "BLAKE3 digest of policy.cbor matches manifest.policy_digest",
        policy_digest_ok,
        if policy_digest_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_POLICY_DIGEST_MISMATCH",
                "BLAKE3 digest of policy.cbor does not match the manifest",
            ))
        },
    );

    let policy_satisfied = match (&parsed_manifest, policy_rules) {
        (
            Some(m),
            Some((require_mldsa65, require_blake3, require_mmr, max_receipts, offline_only)),
        ) => {
            (!require_mldsa65 || m.algorithm == "ML-DSA-65")
                && require_blake3
                && require_mmr
                && offline_only
                && (receipt_paths.len() as u64) <= max_receipts
        }
        _ => false,
    };
    p7.push_result(
        "7.4",
        "Bundle satisfies all execution policy constraints",
        policy_satisfied,
        if policy_satisfied {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_POLICY_VIOLATION",
                "Execution policy constraints were not satisfied",
            ))
        },
    );
    let phase7 = p7.finish();

    // -----------------------------------------------------------------------
    // Phase 8: AFiR Receipts (1 check per receipt — 12 checks for 12 receipts)
    // -----------------------------------------------------------------------
    let mut p8 = PhaseBuilder::new(8, "afir_receipts");
    let mut receipts_out: Vec<OvbReceiptSummary> = Vec::with_capacity(receipt_paths.len());
    let mut leaf_digests: Vec<[u8; BLAKE3_LEN]> = Vec::with_capacity(receipt_paths.len());

    if receipt_paths.is_empty() {
        p8.push_fail(
            "8.1",
            "AFiR receipts present in bundle",
            OvbDiag::new(
                "OVB_NO_AFIR_RECEIPTS",
                "No AFiR receipts found under receipts/",
            ),
        );
    } else {
        for (idx, path) in receipt_paths.iter().enumerate() {
            let bytes = &entries[path];
            let actual_digest = digest_cache
                .get(path.as_str())
                .copied()
                .unwrap_or_else(|| blake3_bytes(bytes));
            let actual_hex = encode_hex(&actual_digest);
            leaf_digests.push(actual_digest);

            let expected_digest = parsed_manifest
                .as_ref()
                .and_then(|m| m.files.get(path))
                .copied();
            let expected_hex = expected_digest.map(|d| encode_hex(&d));

            let mut receipt_id = format!("receipt #{:02}", idx + 1);
            let mut diag_err: Option<OvbDiag> = None;

            match decode_canonical(bytes) {
                Ok(cbor) => {
                    if let Some(id) = cbor.map_get("id").and_then(CborValue::as_text) {
                        receipt_id = id.to_string();
                    }
                    let verify_res: Result<(), OvbDiag> = (|| {
                        let id =
                            cbor.map_get("id")
                                .and_then(CborValue::as_text)
                                .ok_or_else(|| {
                                    OvbDiag::with_params(
                                        "OVB_RECEIPT_FIELD_MISSING",
                                        [("field", "id".to_string()), ("path", path.clone())],
                                        "Missing required field 'id'",
                                    )
                                })?;
                        let sequence = cbor
                            .map_get("sequence")
                            .and_then(CborValue::as_u64)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [("field", "sequence".to_string()), ("path", path.clone())],
                                    "Missing required field 'sequence'",
                                )
                            })?;
                        let event_type = cbor
                            .map_get("event_type")
                            .and_then(CborValue::as_text)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [("field", "event_type".to_string()), ("path", path.clone())],
                                    "Missing required field 'event_type'",
                                )
                            })?;
                        let amount_minor = cbor
                            .map_get("amount_minor")
                            .and_then(CborValue::as_u64)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [
                                        ("field", "amount_minor".to_string()),
                                        ("path", path.clone()),
                                    ],
                                    "Missing required field 'amount_minor'",
                                )
                            })?;
                        let currency = cbor
                            .map_get("currency")
                            .and_then(CborValue::as_text)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [("field", "currency".to_string()), ("path", path.clone())],
                                    "Missing required field 'currency'",
                                )
                            })?;
                        let payload_blake3 = cbor
                            .map_get("payload_blake3")
                            .and_then(CborValue::as_bytes)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [
                                        ("field", "payload_blake3".to_string()),
                                        ("path", path.clone()),
                                    ],
                                    "Missing required field 'payload_blake3'",
                                )
                            })?;
                        let sig = cbor
                            .map_get("signature")
                            .and_then(CborValue::as_bytes)
                            .ok_or_else(|| {
                                OvbDiag::with_params(
                                    "OVB_RECEIPT_FIELD_MISSING",
                                    [("field", "signature".to_string()), ("path", path.clone())],
                                    "Missing required field 'signature'",
                                )
                            })?;
                        if parsed_manifest.is_none() {
                            return Err(OvbDiag::new(
                                "OVB_RECEIPT_PUBKEY_UNAVAILABLE",
                                "Manifest public key unavailable",
                            ));
                        }
                        let pk = parsed_pk.as_ref().ok_or_else(|| {
                            OvbDiag::with_params(
                                "OVB_RECEIPT_TAMPERED",
                                [("receipt_id", id.to_string()), ("path", path.clone())],
                                format!("Invalid ML-DSA-65 signature on receipt {id} ({path})"),
                            )
                        })?;

                        let msg = receipt_signing_message(
                            id,
                            sequence,
                            event_type,
                            amount_minor,
                            currency,
                            payload_blake3,
                        );
                        #[allow(unused_mut)]
                        let mut receipt_sig_ok = verify_mldsa65_with_parsed_key_and_context(
                            &msg,
                            sig,
                            pk,
                            AFIR_RECEIPT_CONTEXT,
                        )
                        .is_ok();
                        #[cfg(feature = "legacy-fips204-context-audit")]
                        if !receipt_sig_ok
                            && policy == ContextPolicy::LegacyAudit
                            && verify_mldsa65_with_parsed_key_and_context(
                                &msg,
                                sig,
                                pk,
                                ML_DSA_CONTEXT,
                            )
                            .is_ok()
                        {
                            receipt_sig_ok = true;
                            let mut warn_params = BTreeMap::new();
                            warn_params.insert("receipt_id".to_string(), id.to_string());
                            warn_params.insert("path".to_string(), path.clone());
                            warn_params.insert(
                                "legacy_context".to_string(),
                                Fips204Context::HybridPqcV1.name().to_string(),
                            );
                            warn_params.insert(
                                "expected_context".to_string(),
                                Fips204Context::AfirV2.name().to_string(),
                            );
                            warn_params.insert(
                                "sunset_date".to_string(),
                                LEGACY_AUDIT_SUNSET_DATE.to_string(),
                            );
                            warn_params.insert(
                                "removal_ticket".to_string(),
                                LEGACY_AUDIT_REMOVAL_TICKET.to_string(),
                            );
                            warnings.push(OvbWarning {
                                code: OVB_LEGACY_CONTEXT_USED.to_string(),
                                message: format!(
                                    "Receipt {id} ({path}) verified using deprecated FIPS 204 context '{}' instead of '{}'; sunset {LEGACY_AUDIT_SUNSET_DATE} ({LEGACY_AUDIT_REMOVAL_TICKET})",
                                    Fips204Context::HybridPqcV1.name(),
                                    Fips204Context::AfirV2.name(),
                                ),
                                params: Some(warn_params),
                            });
                        }
                        if !receipt_sig_ok {
                            return Err(OvbDiag::with_params(
                                "OVB_RECEIPT_TAMPERED",
                                [("receipt_id", id.to_string()), ("path", path.clone())],
                                format!("Invalid ML-DSA-65 signature on receipt {id} ({path})"),
                            ));
                        }

                        if let Some(exp) = expected_digest {
                            if !ct_eq_digest(&actual_digest, &exp) {
                                return Err(OvbDiag::with_params(
                                    "OVB_RECEIPT_DIGEST_MISMATCH",
                                    [("receipt_id", id.to_string()), ("path", path.clone())],
                                    format!("Receipt {id} BLAKE3 digest does not match manifest"),
                                ));
                            }
                        }
                        Ok(())
                    })();

                    if let Err(diag) = verify_res {
                        diag_err = Some(diag);
                    }
                }
                Err(err) => {
                    let reason = canonical_verify_error(&err);
                    diag_err = Some(OvbDiag::with_params(
                        "OVB_RECEIPT_CBOR_INVALID",
                        [("path", path.clone()), ("reason", reason.clone())],
                        format!("Invalid CBOR in {path}: {reason}"),
                    ));
                }
            }

            let ok = diag_err.is_none();
            p8.push_result(
                format!("8.{}", idx + 1),
                t_fmt_for(
                    locale,
                    "ovb.receipt.label",
                    &[("id", receipt_id.as_str()), ("path", path.as_str())],
                ),
                ok,
                diag_err.clone(),
            );
            receipts_out.push(OvbReceiptSummary {
                index: idx,
                path: path.clone(),
                receipt_id,
                blake3_hex: actual_hex,
                expected_blake3_hex: expected_hex,
                ok,
                error: diag_err.as_ref().map(|d| d.message.clone()),
                code: diag_err.as_ref().map(|d| d.code.to_string()),
                params: diag_err.and_then(|d| d.params),
            });
        }
    }
    let phase8 = p8.finish();

    // -----------------------------------------------------------------------
    // Phase 9: MMR Consistency Proof (4 checks)
    // -----------------------------------------------------------------------
    let mut p9 = PhaseBuilder::new(9, "mmr_consistency");
    let count_matches = parsed_manifest
        .as_ref()
        .is_some_and(|m| m.receipt_count == leaf_digests.len() as u64 && !leaf_digests.is_empty());
    p9.push_result(
        "9.1",
        "MMR leaf count matches receipts",
        count_matches,
        if count_matches {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MMR_LEAF_COUNT_MISMATCH",
                "MMR leaf count does not match the number of receipts",
            ))
        },
    );

    let computed_peaks = compute_mmr_peaks(&leaf_digests);
    let computed_root = arkhe_mmr::bag_peaks(leaf_digests.len() as u64, &computed_peaks);
    metadata.computed_mmr_root = Some(encode_hex(&computed_root));
    p9.push_result(
        "9.2",
        "Deterministic MMR peaks and root recomputation (BLAKE3)",
        !leaf_digests.is_empty() && !computed_peaks.is_empty(),
        if !leaf_digests.is_empty() {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MMR_NO_LEAVES",
                "No leaves available to recompute MMR",
            ))
        },
    );

    let peaks_ok = parsed_manifest.as_ref().is_some_and(|m| {
        m.mmr_peaks.len() == computed_peaks.len()
            && m.mmr_peaks
                .iter()
                .zip(computed_peaks.iter())
                .all(|(a, b)| ct_eq_digest(a, b))
    });
    p9.push_result(
        "9.3",
        "Recomputed MMR peaks match sealed history",
        peaks_ok,
        if peaks_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_MMR_PEAKS_MISMATCH",
                "MMR peaks do not match the history sealed in the manifest",
            ))
        },
    );

    let mmr_root_res = match parsed_manifest.as_ref() {
        Some(m) => {
            if peaks_ok && ct_eq_digest(&computed_root, &m.mmr_root) {
                Ok(())
            } else {
                let expected_hex = encode_hex(&m.mmr_root);
                let actual_hex = encode_hex(&computed_root);
                Err(OvbDiag::with_params(
                    "OVB_MMR_ROOT_MISMATCH",
                    [
                        ("expected", expected_hex.clone()),
                        ("actual", actual_hex.clone()),
                    ],
                    format!("MMR root mismatch: expected {expected_hex}, got {actual_hex}"),
                ))
            }
        }
        None => Err(OvbDiag::new(
            "OVB_MANIFEST_UNAVAILABLE",
            "Manifest unavailable to verify MMR root",
        )),
    };
    p9.push_result(
        "9.4",
        "Recomputed MMR root matches manifest.mmr_root",
        mmr_root_res.is_ok(),
        mmr_root_res.err(),
    );
    let phase9 = p9.finish();

    // -----------------------------------------------------------------------
    // Phase 10: Final Verdict (2 checks)
    // -----------------------------------------------------------------------
    let earlier_phases = vec![
        phase1, phase2, phase3, phase4, phase5, phase6, phase7, phase8, phase9,
    ];
    let all_earlier_ok = earlier_phases.iter().all(|p| p.ok);
    let mut p10 = PhaseBuilder::new(10, "final_verdict");
    p10.push_result(
        "10.1",
        "Zero failures in phases 1–9 (fail-closed)",
        all_earlier_ok,
        if all_earlier_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_PRIOR_PHASES_FAILED",
                "One or more verification phases failed",
            ))
        },
    );
    p10.push_result(
        "10.2",
        "Sealed cryptographic verdict",
        all_earlier_ok,
        if all_earlier_ok {
            None
        } else {
            Some(OvbDiag::new(
                "OVB_BUNDLE_REJECTED",
                "Bundle rejected due to integrity or authentication failure",
            ))
        },
    );
    let phase10 = p10.finish();

    let mut phases = earlier_phases;
    phases.push(phase10);

    let total_phases = phases.len();
    let passed_phases = phases.iter().filter(|p| p.ok).count();
    let total_checks: usize = phases.iter().map(|p| p.total_checks).sum();
    let passed_checks: usize = phases.iter().map(|p| p.passed_checks).sum();
    let ok = passed_phases == total_phases && passed_checks == total_checks;
    let verdict_kind = derive_verdict_kind(ok, &phases);
    let first_failed_phase = phases.iter().find(|p| p.error.is_some());
    let mut error = first_failed_phase.and_then(|p| p.error.clone());
    let code = first_failed_phase.and_then(|p| p.code.clone());
    let params = first_failed_phase.and_then(|p| p.params.clone());
    if locale != Locale::EnUs {
        if let Some(code_str) = code.as_deref() {
            if let Some(localized) = localize_ovb_diag(code_str, params.as_ref(), locale) {
                error = Some(localized);
            }
        }
    }

    if locale != Locale::EnUs {
        for receipt in &mut receipts_out {
            let fallback_en = format!("receipt #{:02}", receipt.index + 1);
            if receipt.receipt_id == fallback_en {
                let idx_str = format!("{:02}", receipt.index + 1);
                receipt.receipt_id =
                    t_fmt_for(locale, "ovb.receipt.fallback_id", &[("index", &idx_str)]);
            }
            if let Some(code) = receipt.code.as_deref() {
                if let Some(localized) = localize_ovb_diag(code, receipt.params.as_ref(), locale) {
                    receipt.error = Some(localized);
                }
            }
        }

        for phase in &mut phases {
            phase.label = canonical_phase_label(&phase.key, locale).to_string();
            for (check_idx, check) in phase.checks.iter_mut().enumerate() {
                if phase.number == 8 {
                    if receipts_out.is_empty() && check.id == "8.1" {
                        check.label = t_for(locale, "ovb.check.8_1.label").to_string();
                    } else if let Some(receipt) = receipts_out.get(check_idx) {
                        check.label = t_fmt_for(
                            locale,
                            "ovb.receipt.label",
                            &[
                                ("id", receipt.receipt_id.as_str()),
                                ("path", receipt.path.as_str()),
                            ],
                        );
                    }
                } else if let Some(key) = static_check_l10n_key(&check.id) {
                    check.label = t_for(locale, key).to_string();
                }

                if let Some(code) = check.code.as_deref() {
                    if let Some(localized) = localize_ovb_diag(code, check.params.as_ref(), locale)
                    {
                        check.detail = Some(localized);
                    }
                }
            }

            if let Some(code) = phase.code.as_deref() {
                if let Some(localized) = localize_ovb_diag(code, phase.params.as_ref(), locale) {
                    phase.error = Some(localized);
                }
            }
        }

        if let Some(code) = code.as_deref() {
            if let Some(localized) = localize_ovb_diag(code, params.as_ref(), locale) {
                error = Some(localized);
            }
        }
    }

    OvbVerificationReport {
        ok,
        verdict_kind,
        passed_phases,
        total_phases,
        passed_checks,
        total_checks,
        phases,
        metadata,
        receipts: receipts_out,
        error,
        code,
        params,
        warnings,
        locale: locale.as_str().to_string(),
    }
}

/// Real build artifact input to be hashed with BLAKE3 and sealed into a custom
/// `.ovb` v2 bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvbArtifactInput {
    /// Logical file name of the artifact (stored at `artifacts/<name>` when embedded).
    pub name: String,
    /// Raw bytes of the artifact.
    pub bytes: Vec<u8>,
}

/// Specification for constructing a custom, ML-DSA-65 signed `.ovb` v2 bundle
/// from real artifacts, custom receipts, optional policy CBOR, optional WASM bytes,
/// and a caller-supplied ML-DSA-65 private key (raw 4032 bytes or UTF-8 hex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OvbCustomBundleSpec {
    /// ML-DSA-65 private key (raw 4032 bytes or UTF-8 hex string).
    pub signing_key_bytes: Vec<u8>,
    /// Real artifacts to hash with BLAKE3 and seal into signed receipts.
    pub artifacts: Vec<OvbArtifactInput>,
    /// Additional custom receipt definitions to sign and include in the bundle.
    pub receipts: Vec<OvbReceiptSpec>,
    /// When `true`, embeds each artifact's raw bytes under `artifacts/<name>`.
    pub embed_artifacts: bool,
    /// Optional custom canonical CBOR execution policy (`policy.cbor`).
    pub policy_cbor: Option<Vec<u8>>,
    /// Optional custom WebAssembly verifier binary (`wasm/verify.wasm`).
    pub wasm_bytes: Option<Vec<u8>>,
}

/// Validates a custom canonical CBOR `policy.cbor` payload and converts it into
/// an [`OvbPolicySpec`].
pub fn parse_custom_policy_cbor(
    bytes: &[u8],
    receipt_count: usize,
) -> Result<OvbPolicySpec, VerifyError> {
    if bytes.is_empty() || bytes.len() > MAX_CBOR_PAYLOAD_BYTES || bytes.len() > MAX_OVB_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidOvb(
            "policy.cbor is empty or exceeds the allowed size limit".to_string(),
        ));
    }
    let cbor = decode_canonical(bytes)?;
    let require_mldsa65 = cbor
        .map_get("require_mldsa65")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb(
                "policy.cbor is missing boolean field 'require_mldsa65'".to_string(),
            )
        })?;
    let require_blake3 = cbor
        .map_get("require_blake3")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb(
                "policy.cbor is missing boolean field 'require_blake3'".to_string(),
            )
        })?;
    let require_mmr = cbor
        .map_get("require_mmr")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb(
                "policy.cbor is missing boolean field 'require_mmr'".to_string(),
            )
        })?;
    let max_receipts = cbor
        .map_get("max_receipts")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| {
            VerifyError::InvalidOvb(
                "policy.cbor is missing integer field 'max_receipts'".to_string(),
            )
        })?;
    let offline_only = cbor
        .map_get("offline_only")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb(
                "policy.cbor is missing boolean field 'offline_only'".to_string(),
            )
        })?;

    if !require_blake3 || !require_mmr || !offline_only {
        return Err(VerifyError::InvalidOvb(
            "policy.cbor must require BLAKE3, MMR, and offline_only mode".to_string(),
        ));
    }
    if (receipt_count as u64) > max_receipts {
        return Err(VerifyError::InvalidOvb(format!(
            "receipt count ({receipt_count}) exceeds policy.max_receipts ({max_receipts})"
        )));
    }
    Ok(OvbPolicySpec {
        require_mldsa65,
        require_blake3,
        require_mmr,
        max_receipts,
        offline_only,
    })
}

fn validate_artifact_filename(name: &str) -> Result<(), VerifyError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
        return Err(VerifyError::InvalidOvb(format!(
            "unsafe artifact filename for archiving: '{name}'"
        )));
    }
    Ok(())
}

/// Builds a custom, ML-DSA-65 signed, BLAKE3-hashed, deterministic CBOR,
/// MMR-backed `.ovb` v2 ZIP bundle from real artifact bytes, optional custom
/// receipts, custom policy CBOR, optional WASM bytes, and a caller-supplied
/// ML-DSA-65 private key.
///
/// Enforces all OVB archive size and entry limits (`MAX_OVB_ARCHIVE_BYTES`,
/// `MAX_OVB_ENTRIES`, `MAX_OVB_ENTRY_BYTES`, `MAX_OVB_TOTAL_UNCOMPRESSED_BYTES`).
pub fn build_custom_ovb_bundle(spec: &OvbCustomBundleSpec) -> Result<Vec<u8>, VerifyError> {
    let (pk_bytes, sk) = parse_mldsa65_private_key_bytes_or_hex(&spec.signing_key_bytes)?;

    let mut artifacts_out: Vec<OvbArtifactSpec> = Vec::new();
    let mut receipts_out: Vec<OvbReceiptSpec> =
        Vec::with_capacity(spec.artifacts.len().saturating_add(spec.receipts.len()));

    for (idx, artifact) in spec.artifacts.iter().enumerate() {
        let digest = blake3_bytes(&artifact.bytes);
        if spec.embed_artifacts {
            validate_artifact_filename(&artifact.name)?;
            artifacts_out.push(OvbArtifactSpec {
                archive_path: format!("artifacts/{}", artifact.name),
                bytes: artifact.bytes.clone(),
            });
        }
        let seq = (idx + 1) as u64;
        receipts_out.push(OvbReceiptSpec {
            id: format!("AFIR-{seq:02}"),
            sequence: seq,
            event_type: "artifact.attestation".to_string(),
            amount_minor: 0,
            currency: "NONE".to_string(),
            payload_blake3: digest,
        });
    }
    let base_seq = receipts_out.len() as u64;
    for (idx, r) in spec.receipts.iter().enumerate() {
        let mut receipt = r.clone();
        if receipt.sequence == 0 {
            receipt.sequence = base_seq + (idx + 1) as u64;
        }
        if receipt.id.is_empty() {
            receipt.id = format!("AFIR-{:02}", receipt.sequence);
        }
        receipts_out.push(receipt);
    }

    let policy = match &spec.policy_cbor {
        Some(custom) => parse_custom_policy_cbor(custom, receipts_out.len())?,
        None => OvbPolicySpec::default(),
    };

    let bundle_spec = OvbBundleSpec {
        wasm_bytes: spec.wasm_bytes.clone(),
        policy,
        receipts: receipts_out,
        artifacts: artifacts_out,
    };

    build_ovb_bundle_with_context_signer(&bundle_spec, &pk_bytes, |msg, ctx| {
        sign_mldsa65_with_private_key_and_context(&sk, msg, ctx)
    })
}

/// Monta um pacote `.ovb` v2 com CBOR determinístico, recibos AFiR, prova MMR
/// e artefatos opcionais a partir de [`OvbBundleSpec`], delegando a assinatura
/// criptográfica ML-DSA-65 ao chamador via `sign_fn` (sem contexto explícito).
///
/// Respeita todos os limites de tamanho de ZIP e CBOR definidos neste módulo e
/// não depende de sistema de arquivos, threads ou rede (compatível com
/// `wasm32-unknown-unknown`).
pub fn build_ovb_bundle_with_signer<F>(
    spec: &OvbBundleSpec,
    signer_public_key: &[u8],
    mut sign_fn: F,
) -> Result<Vec<u8>, VerifyError>
where
    F: FnMut(&[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError>,
{
    build_ovb_bundle_with_context_signer(spec, signer_public_key, |msg, _ctx| sign_fn(msg))
}

/// Monta um pacote `.ovb` v2 com CBOR determinístico, recibos AFiR, prova MMR
/// e artefatos opcionais a partir de [`OvbBundleSpec`], delegando a assinatura
/// criptográfica ML-DSA-65 ao chamador com o contexto FIPS 204 explícito
/// (`FIPS204_CTX_AFIR_V2` para recibos AFiR e `FIPS204_CTX_HYBRID_PQC_V1` para
/// o manifesto).
pub fn build_ovb_bundle_with_context_signer<F>(
    spec: &OvbBundleSpec,
    signer_public_key: &[u8],
    mut sign_fn: F,
) -> Result<Vec<u8>, VerifyError>
where
    F: FnMut(&[u8], &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], VerifyError>,
{
    if spec.receipts.is_empty() || spec.receipts.len() > 128 {
        return Err(VerifyError::InvalidOvb(
            "bundle specification must contain between 1 and 128 receipts".to_string(),
        ));
    }

    // Validate the ML-DSA-65 public key before building the bundle.
    let _ = parse_mldsa65_public_key(signer_public_key)?;

    let wasm_artifact: Vec<u8> = match &spec.wasm_bytes {
        Some(bytes) => bytes.clone(),
        None => vec![
            0x00, 0x61, 0x73, 0x6d, // \0asm
            0x01, 0x00, 0x00, 0x00, // version 1
        ],
    };
    if wasm_artifact.len() < 8 || &wasm_artifact[0..4] != b"\0asm" {
        return Err(VerifyError::InvalidOvb(
            "wasm/verify.wasm must contain a valid WebAssembly (\\0asm) header".to_string(),
        ));
    }
    if wasm_artifact.len() > MAX_OVB_ENTRY_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "wasm/verify.wasm exceeds the {MAX_OVB_ENTRY_BYTES}-byte limit"
        )));
    }
    let wasm_digest = blake3_bytes(&wasm_artifact);

    let policy_cbor = encode_canonical(&CborValue::Map(vec![
        (
            CborValue::Text("max_receipts".into()),
            CborValue::Uint(spec.policy.max_receipts),
        ),
        (
            CborValue::Text("offline_only".into()),
            CborValue::Bool(spec.policy.offline_only),
        ),
        (
            CborValue::Text("require_blake3".into()),
            CborValue::Bool(spec.policy.require_blake3),
        ),
        (
            CborValue::Text("require_mldsa65".into()),
            CborValue::Bool(spec.policy.require_mldsa65),
        ),
        (
            CborValue::Text("require_mmr".into()),
            CborValue::Bool(spec.policy.require_mmr),
        ),
        (
            CborValue::Text("version".into()),
            CborValue::Uint(OVB_FORMAT_VERSION),
        ),
    ]));
    if policy_cbor.len() > MAX_CBOR_PAYLOAD_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "policy.cbor exceeds the {MAX_CBOR_PAYLOAD_BYTES}-byte limit"
        )));
    }
    let policy_digest = blake3_bytes(&policy_cbor);

    let mut files_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut files_digests: BTreeMap<String, [u8; BLAKE3_LEN]> = BTreeMap::new();
    let mut total_uncompressed = 0usize;

    let mut register_file =
        |path: String, content: Vec<u8>| -> Result<[u8; BLAKE3_LEN], VerifyError> {
            if !is_safe_archive_path(&path) {
                return Err(VerifyError::InvalidOvb(format!(
                    "unsafe archive path in bundle: '{path}'"
                )));
            }
            if content.len() > MAX_OVB_ENTRY_BYTES {
                return Err(VerifyError::InvalidOvb(format!(
                    "entry '{path}' exceeds the {MAX_OVB_ENTRY_BYTES}-byte limit"
                )));
            }
            if files_bytes.contains_key(&path) {
                return Err(VerifyError::InvalidOvb(format!(
                    "duplicate entry in bundle: '{path}'"
                )));
            }
            total_uncompressed = total_uncompressed.saturating_add(content.len());
            if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
                return Err(VerifyError::InvalidOvb(format!(
                    "total uncompressed size exceeds {MAX_OVB_TOTAL_UNCOMPRESSED_BYTES} bytes"
                )));
            }
            let digest = blake3_bytes(&content);
            files_digests.insert(path.clone(), digest);
            files_bytes.insert(path, content);
            Ok(digest)
        };

    register_file("policy.cbor".to_string(), policy_cbor)?;
    register_file("wasm/verify.wasm".to_string(), wasm_artifact)?;

    for artifact in &spec.artifacts {
        if artifact.archive_path == "manifest.cbor"
            || artifact.archive_path == "manifest.sig"
            || artifact.archive_path == "policy.cbor"
            || artifact.archive_path == "wasm/verify.wasm"
            || artifact.archive_path.starts_with("receipts/")
        {
            return Err(VerifyError::InvalidOvb(format!(
                "reserved artifact path: '{}'",
                artifact.archive_path
            )));
        }
        register_file(artifact.archive_path.clone(), artifact.bytes.clone())?;
    }

    let receipt_count = spec.receipts.len();
    let use_three_digits = receipt_count >= 100;
    let mut leaf_digests: Vec<[u8; BLAKE3_LEN]> = Vec::with_capacity(receipt_count);

    for (idx, receipt) in spec.receipts.iter().enumerate() {
        let msg = receipt_signing_message(
            &receipt.id,
            receipt.sequence,
            &receipt.event_type,
            receipt.amount_minor,
            &receipt.currency,
            &receipt.payload_blake3,
        );
        let sig = sign_fn(&msg, AFIR_RECEIPT_CONTEXT)?;

        let receipt_cbor = encode_canonical(&CborValue::Map(vec![
            (
                CborValue::Text("amount_minor".into()),
                CborValue::Uint(receipt.amount_minor),
            ),
            (
                CborValue::Text("currency".into()),
                CborValue::Text(receipt.currency.clone()),
            ),
            (
                CborValue::Text("event_type".into()),
                CborValue::Text(receipt.event_type.clone()),
            ),
            (
                CborValue::Text("id".into()),
                CborValue::Text(receipt.id.clone()),
            ),
            (
                CborValue::Text("payload_blake3".into()),
                CborValue::Bytes(receipt.payload_blake3.to_vec()),
            ),
            (
                CborValue::Text("sequence".into()),
                CborValue::Uint(receipt.sequence),
            ),
            (
                CborValue::Text("signature".into()),
                CborValue::Bytes(sig.to_vec()),
            ),
        ]));
        if receipt_cbor.len() > MAX_CBOR_PAYLOAD_BYTES {
            return Err(VerifyError::InvalidOvb(format!(
                "receipt '{}' exceeds the CBOR limit of {MAX_CBOR_PAYLOAD_BYTES} bytes",
                receipt.id
            )));
        }

        let num = idx + 1;
        let path = if use_three_digits {
            format!("receipts/{num:03}.cbor")
        } else {
            format!("receipts/{num:02}.cbor")
        };
        let digest = register_file(path, receipt_cbor)?;
        leaf_digests.push(digest);
    }

    // +2 for manifest.cbor and manifest.sig
    if files_bytes.len() + 2 > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(format!(
            "entry count ({}) exceeds the limit of {MAX_OVB_ENTRIES}",
            files_bytes.len() + 2
        )));
    }

    let mmr_peaks = compute_mmr_peaks(&leaf_digests);
    let mmr_root = arkhe_mmr::bag_peaks(leaf_digests.len() as u64, &mmr_peaks);

    let bundle_id = compute_bundle_id(
        OVB_FORMAT_VERSION,
        "ML-DSA-65",
        signer_public_key,
        &files_digests,
        &wasm_digest,
        &policy_digest,
        &mmr_root,
        receipt_count as u64,
    );

    let files_cbor_entries: Vec<(CborValue, CborValue)> = files_digests
        .iter()
        .map(|(k, d)| (CborValue::Text(k.clone()), CborValue::Text(encode_hex(d))))
        .collect();
    let peaks_cbor: Vec<CborValue> = mmr_peaks
        .iter()
        .map(|p| CborValue::Text(encode_hex(p)))
        .collect();

    let manifest_cbor = encode_canonical(&CborValue::Map(vec![
        (
            CborValue::Text("algorithm".into()),
            CborValue::Text("ML-DSA-65".into()),
        ),
        (
            CborValue::Text("bundle_id".into()),
            CborValue::Text(encode_hex(&bundle_id)),
        ),
        (
            CborValue::Text("files".into()),
            CborValue::Map(files_cbor_entries),
        ),
        (
            CborValue::Text("mmr_peaks".into()),
            CborValue::Array(peaks_cbor),
        ),
        (
            CborValue::Text("mmr_root".into()),
            CborValue::Text(encode_hex(&mmr_root)),
        ),
        (
            CborValue::Text("policy_digest".into()),
            CborValue::Text(encode_hex(&policy_digest)),
        ),
        (
            CborValue::Text("receipt_count".into()),
            CborValue::Uint(receipt_count as u64),
        ),
        (
            CborValue::Text("signer_public_key".into()),
            CborValue::Bytes(signer_public_key.to_vec()),
        ),
        (
            CborValue::Text("version".into()),
            CborValue::Uint(OVB_FORMAT_VERSION),
        ),
        (
            CborValue::Text("wasm_digest".into()),
            CborValue::Text(encode_hex(&wasm_digest)),
        ),
    ]));
    if manifest_cbor.len() > MAX_CBOR_PAYLOAD_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "manifest.cbor exceeds the {MAX_CBOR_PAYLOAD_BYTES}-byte limit"
        )));
    }

    let manifest_sig = sign_fn(&manifest_signing_message(&manifest_cbor), ML_DSA_CONTEXT)?;

    total_uncompressed = total_uncompressed
        .saturating_add(manifest_cbor.len())
        .saturating_add(manifest_sig.len());
    if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "total uncompressed size exceeds {MAX_OVB_TOTAL_UNCOMPRESSED_BYTES} bytes"
        )));
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        writer
            .start_file("manifest.cbor", options)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        writer
            .write_all(&manifest_cbor)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;

        writer
            .start_file("manifest.sig", options)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        writer
            .write_all(&manifest_sig)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;

        for (path, content) in &files_bytes {
            writer
                .start_file(path, options)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            writer
                .write_all(content)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        }

        writer
            .finish()
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
    }

    let archive = cursor.into_inner();
    if archive.len() > MAX_OVB_ARCHIVE_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "final ZIP archive exceeds the {MAX_OVB_ARCHIVE_BYTES}-byte limit"
        )));
    }
    Ok(archive)
}

/// Builds a real, ML-DSA-65 signed, BLAKE3-hashed, deterministic CBOR,
/// MMR-backed `.ovb` v2 ZIP bundle with `receipt_count` receipts.
pub fn build_demo_ovb_bundle(receipt_count: usize, seed: u64) -> Result<Vec<u8>, VerifyError> {
    if receipt_count == 0 || receipt_count > 128 {
        return Err(VerifyError::InvalidOvb(
            "receipt_count must be between 1 and 128".to_string(),
        ));
    }

    let (pk_bytes, sk) = deterministic_mldsa65_keypair(seed);
    let receipts = (0..receipt_count)
        .map(|i| {
            let seq = (i + 1) as u64;
            let event_type = if i % 2 == 0 {
                "pix.settlement"
            } else {
                "inference.attestation"
            };
            OvbReceiptSpec {
                id: format!("AFIR-{seq:02}"),
                sequence: seq,
                event_type: event_type.to_string(),
                amount_minor: 100_000u64 + seq * 2_500,
                currency: "BRL".to_string(),
                payload_blake3: blake3_domain(
                    b"arkhe-demo-payload/v2",
                    format!("{seed}:{seq}").as_bytes(),
                ),
            }
        })
        .collect();

    let spec = OvbBundleSpec {
        wasm_bytes: None,
        policy: OvbPolicySpec::default(),
        receipts,
        artifacts: Vec::new(),
    };

    build_ovb_bundle_with_context_signer(&spec, &pk_bytes, |msg, ctx| {
        deterministic_mldsa65_sign_with_context(&sk, msg, ctx)
    })
}

/// Monta e assina um pacote `.ovb` v2 válido em formato ZIP a partir de uma
/// chave privada ML-DSA-65 bruta, payloads de recibos canônicos, política CBOR
/// e bytes WASM.
///
/// Cada item de `receipt_payloads` é uma tupla
/// `(id, event_type, amount_minor, currency, payload_blake3)`.
///
/// Todos os limites de tamanho (`MAX_OVB_ENTRIES`, `MAX_OVB_ENTRY_BYTES`,
/// `MAX_OVB_TOTAL_UNCOMPRESSED_BYTES`, `MAX_CBOR_PAYLOAD_BYTES` e
/// `MAX_OVB_ARCHIVE_BYTES`) são validados antes e após o empacotamento.
pub fn pack_ovb_bundle_inner(
    signing_key_bytes: &[u8],
    receipt_payloads: &[(&str, &str, u64, &str, [u8; BLAKE3_LEN])],
    policy_cbor: &[u8],
    wasm_bytes: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    let sk = parse_mldsa65_private_key(signing_key_bytes)?;
    let pk_bytes = mldsa65_public_key_bytes(&sk);

    if receipt_payloads.is_empty() {
        return Err(VerifyError::InvalidOvb(
            "at least 1 receipt is required to pack an .ovb bundle".to_string(),
        ));
    }

    // 4 fixed entries: manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm
    let total_entries = receipt_payloads.len().saturating_add(4);
    if total_entries > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(format!(
            "entry count ({total_entries}) exceeds MAX_OVB_ENTRIES ({MAX_OVB_ENTRIES})"
        )));
    }

    if policy_cbor.is_empty()
        || policy_cbor.len() > MAX_CBOR_PAYLOAD_BYTES
        || policy_cbor.len() > MAX_OVB_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidOvb(
            "policy.cbor is empty or exceeds the allowed size limit".to_string(),
        ));
    }
    decode_canonical(policy_cbor)?;

    if wasm_bytes.len() < 8
        || &wasm_bytes[0..4] != b"\0asm"
        || wasm_bytes.len() > MAX_OVB_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidOvb(
            "wasm/verify.wasm is invalid or exceeds the allowed size limit".to_string(),
        ));
    }

    let policy_digest = blake3_bytes(policy_cbor);
    let wasm_digest = blake3_bytes(wasm_bytes);

    let mut files_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut files_digests: BTreeMap<String, [u8; BLAKE3_LEN]> = BTreeMap::new();
    let mut leaf_digests: Vec<[u8; BLAKE3_LEN]> = Vec::with_capacity(receipt_payloads.len());
    let mut total_uncompressed: usize = policy_cbor.len().saturating_add(wasm_bytes.len());

    files_bytes.insert("policy.cbor".to_string(), policy_cbor.to_vec());
    files_digests.insert("policy.cbor".to_string(), policy_digest);

    files_bytes.insert("wasm/verify.wasm".to_string(), wasm_bytes.to_vec());
    files_digests.insert("wasm/verify.wasm".to_string(), wasm_digest);

    let seq_width = if receipt_payloads.len() >= 100 { 3 } else { 2 };

    for (i, &(receipt_id, event_type, amount_minor, currency, payload_blake3)) in
        receipt_payloads.iter().enumerate()
    {
        let seq = (i + 1) as u64;
        let msg = receipt_signing_message(
            receipt_id,
            seq,
            event_type,
            amount_minor,
            currency,
            &payload_blake3,
        );
        let sig = deterministic_mldsa65_sign_with_context(&sk, &msg, AFIR_RECEIPT_CONTEXT)?;

        let receipt_cbor = encode_canonical(&CborValue::Map(vec![
            (
                CborValue::Text("amount_minor".into()),
                CborValue::Uint(amount_minor),
            ),
            (
                CborValue::Text("currency".into()),
                CborValue::Text(currency.into()),
            ),
            (
                CborValue::Text("event_type".into()),
                CborValue::Text(event_type.into()),
            ),
            (
                CborValue::Text("id".into()),
                CborValue::Text(receipt_id.into()),
            ),
            (
                CborValue::Text("payload_blake3".into()),
                CborValue::Bytes(payload_blake3.to_vec()),
            ),
            (CborValue::Text("sequence".into()), CborValue::Uint(seq)),
            (
                CborValue::Text("signature".into()),
                CborValue::Bytes(sig.to_vec()),
            ),
        ]));

        if receipt_cbor.len() > MAX_OVB_ENTRY_BYTES {
            return Err(VerifyError::InvalidOvb(format!(
                "receipt #{seq} exceeds MAX_OVB_ENTRY_BYTES ({MAX_OVB_ENTRY_BYTES})"
            )));
        }
        total_uncompressed = total_uncompressed.saturating_add(receipt_cbor.len());
        if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
            return Err(VerifyError::InvalidOvb(format!(
                "total uncompressed size exceeds MAX_OVB_TOTAL_UNCOMPRESSED_BYTES ({MAX_OVB_TOTAL_UNCOMPRESSED_BYTES})"
            )));
        }

        let path = format!("receipts/{seq:0seq_width$}.cbor");
        let digest = blake3_bytes(&receipt_cbor);
        leaf_digests.push(digest);
        files_digests.insert(path.clone(), digest);
        files_bytes.insert(path, receipt_cbor);
    }

    let mmr_peaks = compute_mmr_peaks(&leaf_digests);
    let mmr_root = compute_mmr_root(&leaf_digests);

    let bundle_id = compute_bundle_id(
        OVB_FORMAT_VERSION,
        "ML-DSA-65",
        &pk_bytes,
        &files_digests,
        &wasm_digest,
        &policy_digest,
        &mmr_root,
        receipt_payloads.len() as u64,
    );

    let files_cbor_entries: Vec<(CborValue, CborValue)> = files_digests
        .iter()
        .map(|(k, d)| (CborValue::Text(k.clone()), CborValue::Text(encode_hex(d))))
        .collect();
    let peaks_cbor: Vec<CborValue> = mmr_peaks
        .iter()
        .map(|p| CborValue::Text(encode_hex(p)))
        .collect();

    let manifest_cbor = encode_canonical(&CborValue::Map(vec![
        (
            CborValue::Text("algorithm".into()),
            CborValue::Text("ML-DSA-65".into()),
        ),
        (
            CborValue::Text("bundle_id".into()),
            CborValue::Text(encode_hex(&bundle_id)),
        ),
        (
            CborValue::Text("files".into()),
            CborValue::Map(files_cbor_entries),
        ),
        (
            CborValue::Text("mmr_peaks".into()),
            CborValue::Array(peaks_cbor),
        ),
        (
            CborValue::Text("mmr_root".into()),
            CborValue::Text(encode_hex(&mmr_root)),
        ),
        (
            CborValue::Text("policy_digest".into()),
            CborValue::Text(encode_hex(&policy_digest)),
        ),
        (
            CborValue::Text("receipt_count".into()),
            CborValue::Uint(receipt_payloads.len() as u64),
        ),
        (
            CborValue::Text("signer_public_key".into()),
            CborValue::Bytes(pk_bytes.to_vec()),
        ),
        (
            CborValue::Text("version".into()),
            CborValue::Uint(OVB_FORMAT_VERSION),
        ),
        (
            CborValue::Text("wasm_digest".into()),
            CborValue::Text(encode_hex(&wasm_digest)),
        ),
    ]));

    if manifest_cbor.len() > MAX_CBOR_PAYLOAD_BYTES || manifest_cbor.len() > MAX_OVB_ENTRY_BYTES {
        return Err(VerifyError::InvalidOvb(
            "manifest.cbor exceeds the allowed size limit".to_string(),
        ));
    }

    let manifest_sig = deterministic_mldsa65_sign(
        &sk,
        &manifest_signing_message(&manifest_cbor),
        Fips204Context::HybridPqcV1,
    )?;
    total_uncompressed = total_uncompressed
        .saturating_add(manifest_cbor.len())
        .saturating_add(manifest_sig.len());
    if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "total uncompressed size exceeds MAX_OVB_TOTAL_UNCOMPRESSED_BYTES ({MAX_OVB_TOTAL_UNCOMPRESSED_BYTES})"
        )));
    }

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        writer
            .start_file("manifest.cbor", options)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        writer
            .write_all(&manifest_cbor)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;

        writer
            .start_file("manifest.sig", options)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        writer
            .write_all(&manifest_sig)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;

        for (path, content) in &files_bytes {
            writer
                .start_file(path, options)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            writer
                .write_all(content)
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        }

        writer
            .finish()
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
    }

    let archive = cursor.into_inner();
    if archive.is_empty() || archive.len() > MAX_OVB_ARCHIVE_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "final .ovb archive size ({} bytes) exceeds MAX_OVB_ARCHIVE_BYTES ({MAX_OVB_ARCHIVE_BYTES})",
            archive.len()
        )));
    }

    Ok(archive)
}

/// Flips 1 deterministic byte inside the target receipt's `payload_blake3`
/// field (or last byte if not a standard CBOR receipt) and re-packs the `.ovb`
/// ZIP in memory so ZIP parsing remains valid while File Integrity (Phase 5),
/// AFiR Receipt signature (Phase 8), and MMR Consistency (Phase 9) immediately
/// fail.
pub fn tamper_ovb_receipt_byte_inner(
    bundle_bytes: &[u8],
    receipt_index: usize,
) -> Result<Vec<u8>, VerifyError> {
    if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_OVB_ARCHIVE_BYTES {
        return Err(VerifyError::InvalidOvb(
            "archive size out of bounds".to_string(),
        ));
    }

    let mut archive = ZipArchive::new(Cursor::new(bundle_bytes))
        .map_err(|e| VerifyError::InvalidOvb(format!("invalid ZIP archive: {e}")))?;
    let count = archive.len();
    if count == 0 || count > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(
            "ZIP entry count out of bounds".to_string(),
        ));
    }

    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for i in 0..count {
        let mut file = archive
            .by_index(i)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        if file.is_dir() {
            continue;
        }
        let name = file.name().to_string();
        if !is_safe_archive_path(&name) {
            return Err(VerifyError::InvalidOvb(format!(
                "unsafe archive path: {name}"
            )));
        }
        let mut buf = Vec::new();
        file.by_ref()
            .take((MAX_OVB_ENTRY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        if buf.len() > MAX_OVB_ENTRY_BYTES {
            return Err(VerifyError::InvalidOvb(
                "ZIP entry exceeds size limit".to_string(),
            ));
        }
        entries.insert(name, buf);
    }

    let receipt_paths: Vec<String> = entries
        .keys()
        .filter(|k| k.starts_with("receipts/") && k.ends_with(".cbor"))
        .cloned()
        .collect();
    if receipt_paths.is_empty() {
        return Err(VerifyError::InvalidOvb(
            "no receipts found in bundle".to_string(),
        ));
    }
    let target_idx = receipt_index.min(receipt_paths.len() - 1);
    let target_path = &receipt_paths[target_idx];

    if let Some(target_bytes) = entries.get_mut(target_path) {
        // Prefer flipping 1 byte inside `payload_blake3` so the CBOR structure
        // stays decodable while the BLAKE3 file digest, ML-DSA-65 signature,
        // and MMR root all deterministically fail.
        if let Ok(CborValue::Map(mut map_entries)) = decode_canonical(target_bytes) {
            let mut flipped = false;
            for (k, v) in &mut map_entries {
                if k.as_text() == Some("payload_blake3") {
                    if let CborValue::Bytes(ref mut digest_bytes) = v {
                        if let Some(last) = digest_bytes.last_mut() {
                            *last ^= 0x01;
                            flipped = true;
                        }
                    }
                }
            }
            if flipped {
                *target_bytes = encode_canonical(&CborValue::Map(map_entries));
            } else if let Some(last) = target_bytes.last_mut() {
                *last ^= 0x01;
            }
        } else if let Some(last) = target_bytes.last_mut() {
            *last ^= 0x01;
        }
    }

    #[cfg(target_arch = "wasm32")]
    {
        write_stored_zip(&entries)
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (path, content) in &entries {
                writer
                    .start_file(path, options)
                    .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
                writer
                    .write_all(content)
                    .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
            }
            writer
                .finish()
                .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        }

        Ok(cursor.into_inner())
    }
}

/// Computes standard IEEE 802.3 CRC-32 for Stored ZIP entries without pulling in
/// `ZipWriter` or deflate compression code on `wasm32`.
#[cfg(any(target_arch = "wasm32", test))]
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Writes a minimal standards-compliant Stored (method 0) ZIP archive in memory.
///
/// Used on `wasm32` by [`tamper_ovb_receipt_byte_inner`] so LLVM LTO can strip
/// `zip::ZipWriter` and the deflate encoder from the browser WASM bundle.
#[cfg(any(target_arch = "wasm32", test))]
fn write_stored_zip(entries: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, VerifyError> {
    if entries.len() > usize::from(u16::MAX) {
        return Err(VerifyError::InvalidOvb(
            "too many ZIP entries for Stored writer".to_string(),
        ));
    }

    let mut out = Vec::new();
    let mut central_dir = Vec::new();

    for (name, content) in entries {
        let name_bytes = name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP entry name too long".to_string()))?;
        let data_len = u32::try_from(content.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP entry too large".to_string()))?;
        let local_offset = u32::try_from(out.len())
            .map_err(|_| VerifyError::InvalidOvb("ZIP archive too large".to_string()))?;
        let crc = crc32_ieee(content);

        // Local file header (30 bytes + name)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes()); // signature
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed (2.0)
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // compression method: Stored (0)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes()); // crc32
        out.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        out.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        out.extend_from_slice(&name_len.to_le_bytes()); // file name length
        out.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(content);

        // Central directory header (46 bytes + name)
        central_dir.extend_from_slice(&0x0201_4B50u32.to_le_bytes()); // signature
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // compression method: Stored (0)
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
        central_dir.extend_from_slice(&crc.to_le_bytes()); // crc32
        central_dir.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        central_dir.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        central_dir.extend_from_slice(&name_len.to_le_bytes()); // file name length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment length
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central_dir.extend_from_slice(&local_offset.to_le_bytes()); // local header offset
        central_dir.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| VerifyError::InvalidOvb("ZIP archive too large".to_string()))?;
    let cd_size = u32::try_from(central_dir.len())
        .map_err(|_| VerifyError::InvalidOvb("ZIP central directory too large".to_string()))?;
    let entry_count = u16::try_from(entries.len())
        .map_err(|_| VerifyError::InvalidOvb("too many ZIP entries".to_string()))?;

    out.extend_from_slice(&central_dir);

    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes()); // signature
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
    out.extend_from_slice(&entry_count.to_le_bytes()); // entries on this disk
    out.extend_from_slice(&entry_count.to_le_bytes()); // total entries
    out.extend_from_slice(&cd_size.to_le_bytes()); // cd size
    out.extend_from_slice(&cd_offset.to_le_bytes()); // cd offset
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length

    Ok(out)
}

/// Computes the BLAKE3 hex digest of a byte slice (convenience re-export for OVB callers).
#[must_use]
pub fn ovb_blake3_hex(data: &[u8]) -> String {
    blake3_hex(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_12_receipt_ovb_passes_all_10_phases_and_45_checks_with_trust_root() {
        let bundle = build_demo_ovb_bundle(12, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");

        // Without trust root: fails closed on check 3.6 with UntrustedSigner verdict.
        let unanchored = verify_ovb_bundle_inner(&bundle);
        assert!(!unanchored.ok);
        assert_eq!(unanchored.verdict_kind, OvbVerdictKind::UntrustedSigner);
        assert_eq!(unanchored.passed_phases, 8);
        assert_eq!(unanchored.total_phases, 10);
        assert_eq!(unanchored.passed_checks, 42);
        assert_eq!(unanchored.total_checks, 45);
        assert!(!unanchored.phases[2].ok);
        assert!(!unanchored.phases[2].checks[5].ok);
        assert_eq!(unanchored.phases[2].checks[5].id, "3.6");
        assert_eq!(
            unanchored.phases[2].checks[5].code.as_deref(),
            Some("OVB_NO_TRUST_ROOT")
        );
        assert!(unanchored.phases[2].checks[5]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("no trust root provided"));
        assert_eq!(unanchored.code.as_deref(), Some("OVB_NO_TRUST_ROOT"));
        assert!(unanchored
            .error
            .as_deref()
            .unwrap_or("")
            .contains("trust root"));

        // With matching trust root: passes all 10 phases and 45 checks.
        let report = verify_ovb_bundle_with_locale_inner(&bundle, Some(&tr_demo), Locale::PtBr);

        assert!(report.ok, "unexpected failure: {:?}", report.error);
        assert_eq!(report.verdict_kind, OvbVerdictKind::Verified);
        assert_eq!(report.passed_phases, 10);
        assert_eq!(report.total_phases, 10);
        assert_eq!(report.passed_checks, 45);
        assert_eq!(report.total_checks, 45);
        assert_eq!(report.phases[4].label, "5. Integridade de arquivos");
        let expected_labels = [
            ("zip_parse", "1. Leitura do arquivo ZIP"),
            ("manifest_cbor", "2. Manifesto CBOR"),
            ("mldsa65_signature", "3. Assinatura ML-DSA-65"),
            ("bundle_id", "4. Identificador do pacote (BLAKE3)"),
            ("file_integrity", "5. Integridade de arquivos"),
            ("wasm_digest", "6. Resumo fixado do verificador"),
            ("execution_policy", "7. Política de execução"),
            ("afir_receipts", "8. Recibos AFiR"),
            ("mmr_consistency", "9. Prova de consistência MMR"),
            ("final_verdict", "10. Veredito final"),
        ];
        for (phase, (expected_key, expected_label)) in
            report.phases.iter().zip(expected_labels.iter())
        {
            assert_eq!(phase.key, *expected_key);
            assert_eq!(phase.label, *expected_label);
        }
        assert_eq!(report.receipts.len(), 12);
        assert!(report.receipts.iter().all(|r| r.ok));
        assert_eq!(
            report.metadata.algorithm.as_deref(),
            Some("ML-DSA-65 / BLAKE3")
        );
    }

    #[test]
    fn tampering_receipt_4_fails_file_integrity_receipts_and_mmr() {
        let bundle = build_demo_ovb_bundle(12, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");
        let tampered = tamper_ovb_receipt_byte_inner(&bundle, 3).expect("tamper receipt #04");
        let report = verify_ovb_bundle_with_trust_root_inner(&tampered, Some(&tr_demo));

        assert!(!report.ok);
        assert_eq!(report.verdict_kind, OvbVerdictKind::IntegrityViolation);
        // Phases 1, 2, 3, 4, 6, 7 still pass
        assert!(report.phases[0].ok); // 1. Parse ZIP
        assert!(report.phases[1].ok); // 2. Manifesto CBOR
        assert!(report.phases[2].ok); // 3. Assinatura ML-DSA-65
        assert!(report.phases[3].ok); // 4. Bundle ID
        assert!(!report.phases[4].ok); // 5. Integridade de arquivos FAILS
        assert!(report.phases[5].ok); // 6. Digest WASM fixado
        assert!(report.phases[6].ok); // 7. Política de execução
        assert!(!report.phases[7].ok); // 8. Recibos AFiR FAILS (11/12)
        assert_eq!(report.phases[7].passed_checks, 11);
        assert_eq!(report.phases[7].total_checks, 12);
        assert!(!report.phases[8].ok); // 9. Prova de consistência MMR FAILS
        assert!(!report.phases[9].ok); // 10. Veredito final FAILS
        assert!(!report.receipts[3].ok);
        assert!(report.phases[4]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("receipts/04.cbor"));

        // Even without a trust root, a tampered bundle reports IntegrityViolation (not UntrustedSigner).
        let tampered_no_tr = verify_ovb_bundle_inner(&tampered);
        assert!(!tampered_no_tr.ok);
        assert_eq!(
            tampered_no_tr.verdict_kind,
            OvbVerdictKind::IntegrityViolation
        );
    }

    #[test]
    fn malformed_bytes_never_panic_and_return_structured_fail_report() {
        let report = verify_ovb_bundle_inner(b"not a zip archive");
        assert!(!report.ok);
        assert_eq!(report.verdict_kind, OvbVerdictKind::InvalidFormat);
        assert_eq!(report.total_phases, 10);
        assert!(!report.phases[0].ok);
        assert!(report.error.is_some());
    }

    #[test]
    fn pack_ovb_bundle_inner_produces_verified_bundle_and_enforces_limits() {
        let (pk, sk) = deterministic_mldsa65_keypair(99);
        let sk_bytes = sk.to_bytes();
        let tr = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk))).expect("parse trust root");

        let policy_cbor = encode_canonical(&CborValue::Map(vec![
            (CborValue::Text("max_receipts".into()), CborValue::Uint(256)),
            (
                CborValue::Text("offline_only".into()),
                CborValue::Bool(true),
            ),
            (
                CborValue::Text("require_blake3".into()),
                CborValue::Bool(true),
            ),
            (
                CborValue::Text("require_mldsa65".into()),
                CborValue::Bool(true),
            ),
            (CborValue::Text("require_mmr".into()), CborValue::Bool(true)),
            (CborValue::Text("version".into()), CborValue::Uint(2)),
        ]));
        let wasm_bytes = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

        let d1 = blake3_bytes(b"real-artifact-one");
        let d2 = blake3_bytes(b"real-artifact-two");
        let receipts = [
            ("AFIR-01", "artifact.attestation", 17u64, "BYTES", d1),
            ("AFIR-02", "artifact.attestation", 17u64, "BYTES", d2),
        ];

        let packed = pack_ovb_bundle_inner(&sk_bytes, &receipts, &policy_cbor, &wasm_bytes)
            .expect("pack valid bundle");
        let report = verify_ovb_bundle_with_trust_root_inner(&packed, Some(&tr));
        assert!(report.ok, "unexpected failure: {:?}", report.error);
        assert_eq!(report.verdict_kind, OvbVerdictKind::Verified);
        assert_eq!(report.passed_phases, 10);
        assert_eq!(report.total_phases, 10);
        assert_eq!(report.receipts.len(), 2);

        // Unanchored verification fails closed with UntrustedSigner.
        let unanchored = verify_ovb_bundle_inner(&packed);
        assert!(!unanchored.ok);
        assert_eq!(unanchored.verdict_kind, OvbVerdictKind::UntrustedSigner);

        // Wrong signing key length rejected
        assert!(matches!(
            pack_ovb_bundle_inner(&[0u8; 32], &receipts, &policy_cbor, &wasm_bytes),
            Err(VerifyError::WrongLength { .. })
        ));

        // Empty receipts rejected
        assert!(pack_ovb_bundle_inner(&sk_bytes, &[], &policy_cbor, &wasm_bytes).is_err());

        // Exceeding MAX_OVB_ENTRIES rejected
        let too_many =
            vec![("AFIR-X", "artifact.attestation", 1u64, "BYTES", d1); MAX_OVB_ENTRIES - 3];
        assert!(pack_ovb_bundle_inner(&sk_bytes, &too_many, &policy_cbor, &wasm_bytes).is_err());

        // Invalid WASM magic rejected
        assert!(pack_ovb_bundle_inner(&sk_bytes, &receipts, &policy_cbor, b"notwasm!").is_err());

        // Invalid CBOR policy rejected
        assert!(pack_ovb_bundle_inner(&sk_bytes, &receipts, &[0xff], &wasm_bytes).is_err());
    }

    #[test]
    fn custom_spec_with_artifacts_and_trust_root_passes_and_rejects_untrusted() {
        let (pk_trusted, sk_trusted) = deterministic_mldsa65_keypair(77);
        let (pk_other, _sk_other) = deterministic_mldsa65_keypair(99);

        let artifact_bytes = b"binary-release-payload-v1".to_vec();
        let spec = OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![OvbReceiptSpec {
                id: "REL-01".to_string(),
                sequence: 1,
                event_type: "release.artifact".to_string(),
                amount_minor: 0,
                currency: "N/A".to_string(),
                payload_blake3: blake3_bytes(&artifact_bytes),
            }],
            artifacts: vec![OvbArtifactSpec {
                archive_path: "artifacts/release.bin".to_string(),
                bytes: artifact_bytes,
            }],
        };

        let bundle = build_ovb_bundle_with_context_signer(&spec, &pk_trusted, |msg, ctx| {
            deterministic_mldsa65_sign_with_context(&sk_trusted, msg, ctx)
        })
        .expect("build custom bundle");

        // Without trust root -> fails closed on check 3.6 with UntrustedSigner verdict.
        let report_no_tr = verify_ovb_bundle_inner(&bundle);
        assert!(!report_no_tr.ok);
        assert_eq!(report_no_tr.verdict_kind, OvbVerdictKind::UntrustedSigner);
        assert!(!report_no_tr.phases[2].ok);
        assert_eq!(report_no_tr.phases[2].total_checks, 6);
        assert!(!report_no_tr.phases[2].checks[5].ok);
        assert_eq!(
            report_no_tr.phases[2].code.as_deref(),
            Some("OVB_NO_TRUST_ROOT")
        );
        assert!(report_no_tr.phases[2]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("no trust root provided"));

        // With matching ML-DSA-65 trust root -> passes all 10 phases including check 3.6.
        let tr_trusted = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk_trusted)))
            .expect("parse trusted root");
        let report_trusted = verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_trusted));
        assert!(
            report_trusted.ok,
            "unexpected error: {:?}",
            report_trusted.error
        );
        assert_eq!(report_trusted.verdict_kind, OvbVerdictKind::Verified);
        assert_eq!(report_trusted.passed_phases, 10);
        assert_eq!(report_trusted.phases[2].total_checks, 6);

        // With different ML-DSA-65 key in trust root -> fails closed on Phase 3 check 3.6.
        let tr_other = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk_other)))
            .expect("parse other root");
        let report_untrusted = verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_other));
        assert!(!report_untrusted.ok);
        assert_eq!(
            report_untrusted.verdict_kind,
            OvbVerdictKind::UntrustedSigner
        );
        assert!(!report_untrusted.phases[2].ok);
        assert!(!report_untrusted.phases[9].ok);
        assert!(report_untrusted.phases[2]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("trust root"));

        // Empty trust root -> fails closed.
        let tr_empty = TrustRoot::default();
        let report_empty = verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_empty));
        assert!(!report_empty.ok);
        assert_eq!(report_empty.verdict_kind, OvbVerdictKind::UntrustedSigner);
        assert!(!report_empty.phases[2].ok);
    }

    #[test]
    fn build_ovb_bundle_rejects_unsafe_or_reserved_artifact_paths() {
        let (pk, sk) = deterministic_mldsa65_keypair(1);
        let base_receipt = OvbReceiptSpec {
            id: "R1".to_string(),
            sequence: 1,
            event_type: "release.artifact".to_string(),
            amount_minor: 0,
            currency: "N/A".to_string(),
            payload_blake3: [0u8; BLAKE3_LEN],
        };

        let bad_traversal = OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![base_receipt.clone()],
            artifacts: vec![OvbArtifactSpec {
                archive_path: "../escape.bin".to_string(),
                bytes: vec![1, 2, 3],
            }],
        };
        assert!(
            build_ovb_bundle_with_context_signer(&bad_traversal, &pk, |m, ctx| {
                deterministic_mldsa65_sign_with_context(&sk, m, ctx)
            })
            .is_err()
        );

        let bad_reserved = OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![base_receipt],
            artifacts: vec![OvbArtifactSpec {
                archive_path: "manifest.cbor".to_string(),
                bytes: vec![1, 2, 3],
            }],
        };
        assert!(
            build_ovb_bundle_with_context_signer(&bad_reserved, &pk, |m, ctx| {
                deterministic_mldsa65_sign_with_context(&sk, m, ctx)
            })
            .is_err()
        );
    }

    fn rewrite_ovb_manifest(
        bundle_bytes: &[u8],
        mutate: impl FnOnce(&mut Vec<(CborValue, CborValue)>),
    ) -> Vec<u8> {
        let mut archive = ZipArchive::new(Cursor::new(bundle_bytes)).expect("open zip");
        let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).expect("read entry");
            if file.is_dir() {
                continue;
            }
            let name = file.name().to_string();
            let mut buf = Vec::new();
            file.read_to_end(&mut buf).expect("read bytes");
            entries.insert(name, buf);
        }

        let manifest_bytes = entries.get("manifest.cbor").expect("manifest.cbor");
        let CborValue::Map(mut map) = decode_canonical(manifest_bytes).expect("decode manifest")
        else {
            panic!("manifest.cbor is not a CBOR map");
        };
        mutate(&mut map);
        entries.insert(
            "manifest.cbor".to_string(),
            encode_canonical(&CborValue::Map(map)),
        );

        let mut cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for (path, content) in &entries {
                writer.start_file(path, options).expect("start file");
                writer.write_all(content).expect("write file");
            }
            writer.finish().expect("finish zip");
        }
        cursor.into_inner()
    }

    #[test]
    fn invalid_signer_key_fails_phase3_and_preserves_phase8_receipt_error() {
        let bundle = build_demo_ovb_bundle(4, 2026).expect("build demo bundle");
        let broken = rewrite_ovb_manifest(&bundle, |map| {
            for (k, v) in map.iter_mut() {
                if k.as_text() == Some("signer_public_key") {
                    *v = CborValue::Bytes(vec![0xAA; 16]);
                }
            }
        });

        let report = verify_ovb_bundle_inner(&broken);
        assert!(!report.ok);
        // Phase 2 still parses the manifest schema cleanly.
        assert!(report.phases[1].ok);
        // Phase 3 checks 3.2 (key) and 3.5 (signature) fail.
        assert!(!report.phases[2].ok);
        assert!(!report.phases[2].checks[1].ok);
        assert!(!report.phases[2].checks[4].ok);
        // Phase 8 must emit the per-receipt invalid-signature error, NOT "chave pública do manifesto indisponível".
        assert!(!report.phases[7].ok);
        assert_eq!(report.receipts.len(), 4);
        for receipt in &report.receipts {
            assert!(!receipt.ok);
            assert_eq!(receipt.code.as_deref(), Some("OVB_RECEIPT_TAMPERED"));
            let err = receipt.error.as_deref().unwrap_or("");
            assert!(
                err.contains("Invalid ML-DSA-65 signature on receipt"),
                "unexpected receipt error: {err}"
            );
            assert!(
                !err.contains("Manifest public key unavailable"),
                "wrong error for invalid signer key: {err}"
            );
        }
    }

    #[test]
    fn missing_manifest_file_entry_still_hashes_receipt_on_demand_in_phase8() {
        let bundle = build_demo_ovb_bundle(3, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");
        let baseline = verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_demo));
        assert!(baseline.ok);
        let expected_receipt_02_hex = baseline.receipts[1].blake3_hex.clone();

        let broken = rewrite_ovb_manifest(&bundle, |map| {
            for (k, v) in map.iter_mut() {
                if k.as_text() == Some("files") {
                    if let CborValue::Map(ref mut file_entries) = v {
                        file_entries.retain(|(fk, _)| fk.as_text() != Some("receipts/02.cbor"));
                    }
                }
            }
        });

        let report = verify_ovb_bundle_inner(&broken);
        assert!(!report.ok);
        // Phase 5 fails because receipts/02.cbor is missing from manifest.files.
        assert!(!report.phases[4].ok);
        // Phase 8 still hashes receipts/02.cbor on cache miss to populate blake3_hex and leaf_digests.
        assert_eq!(report.receipts[1].blake3_hex, expected_receipt_02_hex);
        assert!(report.receipts[1].expected_blake3_hex.is_none());
        // Phase 9 recomputes the exact same MMR root from leaf_digests.
        assert_eq!(
            report.metadata.computed_mmr_root,
            baseline.metadata.computed_mmr_root
        );
    }

    #[test]
    fn forged_mmr_peaks_with_matching_root_fail_closed_in_phase9() {
        let bundle = build_demo_ovb_bundle(6, 2026).expect("build demo bundle");
        let forged = rewrite_ovb_manifest(&bundle, |map| {
            for (k, v) in map.iter_mut() {
                if k.as_text() == Some("mmr_peaks") {
                    if let CborValue::Array(ref mut peaks) = v {
                        if let Some(CborValue::Text(ref mut first_peak)) = peaks.first_mut() {
                            let mut bytes =
                                decode_fixed_hex::<BLAKE3_LEN>(first_peak).expect("peak hex");
                            bytes[0] ^= 0xFF;
                            *first_peak = encode_hex(&bytes);
                        }
                    }
                }
            }
        });

        let report = verify_ovb_bundle_inner(&forged);
        assert!(!report.ok);
        // mmr_root in manifest still matches computed_mmr_root, yet both 9.3 and 9.4 must fail closed.
        assert_eq!(report.metadata.mmr_root, report.metadata.computed_mmr_root);
        assert!(!report.phases[8].ok);
        assert!(!report.phases[8].checks[2].ok); // 9.3 peaks
        assert!(!report.phases[8].checks[3].ok); // 9.4 root consistency with peaks
        assert!(!report.phases[9].ok);
    }

    #[allow(dead_code)]
    fn with_locale_env<T>(
        arkhe_lang: Option<&str>,
        lang: Option<&str>,
        f: impl FnOnce() -> T,
    ) -> T {
        static LOCALE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCALE_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev_arkhe_lang = std::env::var_os("ARKHE_LANG");
        let prev_lang = std::env::var_os("LANG");

        match arkhe_lang {
            Some(v) => std::env::set_var("ARKHE_LANG", v),
            None => std::env::remove_var("ARKHE_LANG"),
        }
        match lang {
            Some(v) => std::env::set_var("LANG", v),
            None => std::env::remove_var("LANG"),
        }

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));

        match prev_arkhe_lang {
            Some(v) => std::env::set_var("ARKHE_LANG", v),
            None => std::env::remove_var("ARKHE_LANG"),
        }
        match prev_lang {
            Some(v) => std::env::set_var("LANG", v),
            None => std::env::remove_var("LANG"),
        }

        match result {
            Ok(val) => val,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn assert_no_portuguese_strings(report: &OvbVerificationReport) {
        let forbidden = [
            "recibo",
            "manifesto",
            "assinatura",
            "inválid",
            "indisponível",
            "ausente",
            "divergente",
            "adulteração",
            "não ",
            "política",
            "integridade de arquivos",
            "nenhum ",
        ];
        let mut all_strings: Vec<&str> = Vec::new();
        if let Some(err) = report.error.as_deref() {
            all_strings.push(err);
        }
        for phase in &report.phases {
            all_strings.push(&phase.label);
            if let Some(err) = phase.error.as_deref() {
                all_strings.push(err);
            }
            for check in &phase.checks {
                all_strings.push(&check.label);
                if let Some(detail) = check.detail.as_deref() {
                    all_strings.push(detail);
                }
            }
        }
        for receipt in &report.receipts {
            if let Some(err) = receipt.error.as_deref() {
                all_strings.push(err);
            }
        }
        for text in all_strings {
            let lower = text.to_lowercase();
            for needle in forbidden {
                assert!(
                    !lower.contains(needle),
                    "found Portuguese token '{needle}' in canonical OVB report string: {text}"
                );
            }
        }
    }

    #[test]
    fn structured_diagnostic_codes_and_canonical_english_cover_all_failure_modes() {
        let bundle = build_demo_ovb_bundle(4, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let (other_pk, _) = deterministic_mldsa65_keypair(999);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");
        let tr_other = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&other_pk)))
            .expect("parse other root");

        // 1. Valid bundle: zero Portuguese strings, no error codes.
        let ok_report = verify_ovb_bundle_with_locale_inner(&bundle, Some(&tr_demo), Locale::EnUs);
        assert!(ok_report.ok);
        assert!(ok_report.code.is_none());
        assert_no_portuguese_strings(&ok_report);

        // 2. Invalid ZIP: emits OVB_INVALID_ZIP with reason param.
        let invalid_zip =
            verify_ovb_bundle_with_locale_inner(b"not a zip archive", None, Locale::EnUs);
        assert_eq!(invalid_zip.code.as_deref(), Some("OVB_INVALID_ZIP"));
        assert_eq!(
            invalid_zip.phases[0].code.as_deref(),
            Some("OVB_INVALID_ZIP")
        );
        assert!(invalid_zip.phases[0]
            .params
            .as_ref()
            .and_then(|p| p.get("reason"))
            .is_some());
        assert_no_portuguese_strings(&invalid_zip);

        // 3. Malformed CBOR manifest: emits OVB_MANIFEST_CBOR_INVALID.
        let mut bad_cbor_cursor = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut bad_cbor_cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            writer.start_file("manifest.cbor", options).unwrap();
            writer.write_all(&[0xff, 0xfe, 0xfd]).unwrap();
            writer.finish().unwrap();
        }
        let bad_cbor_report =
            verify_ovb_bundle_with_locale_inner(&bad_cbor_cursor.into_inner(), None, Locale::EnUs);
        assert_eq!(
            bad_cbor_report.phases[1].code.as_deref(),
            Some("OVB_MANIFEST_CBOR_INVALID")
        );
        assert_no_portuguese_strings(&bad_cbor_report);

        // 4. Untrusted signer: emits OVB_UNTRUSTED_SIGNER with signer metadata and check 3.6 fingerprint param.
        let untrusted = verify_ovb_bundle_with_locale_inner(&bundle, Some(&tr_other), Locale::EnUs);
        assert_eq!(untrusted.code.as_deref(), Some("OVB_UNTRUSTED_SIGNER"));
        assert_eq!(
            untrusted.phases[2].code.as_deref(),
            Some("OVB_UNTRUSTED_SIGNER")
        );
        let expected_pk_hex = encode_hex(&demo_pk);
        let expected_fp_hex = blake3_hex(&demo_pk);
        assert_eq!(
            untrusted.metadata.signer_public_key.as_deref(),
            Some(expected_pk_hex.as_str())
        );
        assert_eq!(
            untrusted.metadata.signer_key_fingerprint.as_deref(),
            Some(expected_fp_hex.as_str())
        );
        let check_3_6 = untrusted.phases[2]
            .checks
            .iter()
            .find(|c| c.id == "3.6")
            .expect("check 3.6 present");
        assert_eq!(
            check_3_6
                .params
                .as_ref()
                .and_then(|p| p.get("signer_key_fingerprint"))
                .map(String::as_str),
            Some(expected_fp_hex.as_str())
        );
        assert_no_portuguese_strings(&untrusted);

        // 5. Tampered receipt: emits OVB_DIGEST_MISMATCH, OVB_RECEIPT_TAMPERED, OVB_MMR_ROOT_MISMATCH.
        let tampered = tamper_ovb_receipt_byte_inner(&bundle, 1).expect("tamper receipt");
        let tampered_report =
            verify_ovb_bundle_with_locale_inner(&tampered, Some(&tr_demo), Locale::EnUs);
        assert_eq!(
            tampered_report.phases[4].code.as_deref(),
            Some("OVB_DIGEST_MISMATCH")
        );
        assert_eq!(
            tampered_report.phases[4]
                .params
                .as_ref()
                .and_then(|p| p.get("path"))
                .map(String::as_str),
            Some("receipts/02.cbor")
        );
        assert_eq!(
            tampered_report.phases[7].code.as_deref(),
            Some("OVB_RECEIPT_TAMPERED")
        );
        assert_eq!(
            tampered_report.receipts[1].code.as_deref(),
            Some("OVB_RECEIPT_TAMPERED")
        );
        assert_eq!(
            tampered_report.phases[8].code.as_deref(),
            Some("OVB_MMR_PEAKS_MISMATCH")
        );
        assert_eq!(
            tampered_report.phases[8].checks[3].code.as_deref(),
            Some("OVB_MMR_ROOT_MISMATCH")
        );
        assert_no_portuguese_strings(&tampered_report);

        // 6. Policy violation: emits OVB_POLICY_VIOLATION.
        let bad_policy = OvbPolicySpec {
            max_receipts: 0,
            ..Default::default()
        };
        let (pk, sk) = deterministic_mldsa65_keypair(55);
        let tr_55 = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk))).expect("parse tr");
        let policy_spec = OvbBundleSpec {
            wasm_bytes: None,
            policy: bad_policy,
            receipts: vec![OvbReceiptSpec {
                id: "POL-01".to_string(),
                sequence: 1,
                event_type: "test".to_string(),
                amount_minor: 0,
                currency: "USD".to_string(),
                payload_blake3: [1u8; BLAKE3_LEN],
            }],
            artifacts: vec![],
        };
        let policy_bundle = build_ovb_bundle_with_context_signer(&policy_spec, &pk, |msg, ctx| {
            deterministic_mldsa65_sign_with_context(&sk, msg, ctx)
        })
        .expect("build policy bundle");
        let policy_report =
            verify_ovb_bundle_with_locale_inner(&policy_bundle, Some(&tr_55), Locale::EnUs);
        assert_eq!(
            policy_report.phases[6].code.as_deref(),
            Some("OVB_POLICY_VIOLATION")
        );
        assert_no_portuguese_strings(&policy_report);
    }

    #[test]
    fn verify_ovb_bundle_with_locale_localizes_phase8_receipts_and_error_details() {
        let bundle = build_demo_ovb_bundle(4, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");
        let tampered = tamper_ovb_receipt_byte_inner(&bundle, 1).expect("tamper receipt #02");

        let report_en =
            verify_ovb_bundle_with_locale_inner(&tampered, Some(&tr_demo), Locale::EnUs);
        let report_pt_br =
            verify_ovb_bundle_with_locale_inner(&tampered, Some(&tr_demo), Locale::PtBr);
        let report_pt_pt =
            verify_ovb_bundle_with_locale_inner(&tampered, Some(&tr_demo), Locale::PtPt);

        assert_eq!(report_en.locale, "en-US");
        assert_eq!(report_pt_br.locale, "pt-BR");
        assert_eq!(report_pt_pt.locale, "pt-PT");

        // All 10 phase labels match arkhe-l10n translations for each locale.
        for (report, locale) in [
            (&report_en, Locale::EnUs),
            (&report_pt_br, Locale::PtBr),
            (&report_pt_pt, Locale::PtPt),
        ] {
            assert_eq!(report.phases.len(), 10);
            for phase in &report.phases {
                let l10n_key = format!("ovb.phase.{}", phase.key);
                assert_eq!(
                    phase.label,
                    t_for(locale, &l10n_key),
                    "phase {} ({}) label mismatch for {}",
                    phase.number,
                    phase.key,
                    locale.as_str()
                );
            }
        }
        assert_eq!(report_en.phases[4].label, "5. File integrity");
        assert_eq!(report_pt_br.phases[4].label, "5. Integridade de arquivos");
        assert_eq!(report_pt_pt.phases[4].label, "5. Integridade de ficheiros");

        // Phase 8 dynamic receipt labels are localized across locales.
        assert_eq!(
            report_en.phases[7].checks[1].label,
            "Receipt AFIR-02 (receipts/02.cbor)"
        );
        assert_eq!(
            report_pt_br.phases[7].checks[1].label,
            "Recibo AFIR-02 (receipts/02.cbor)"
        );
        assert_eq!(
            report_pt_pt.phases[7].checks[1].label,
            "Recibo AFIR-02 (receipts/02.cbor)"
        );

        // Structured codes and params are preserved identically across all locales while messages are localized.
        for report in [&report_en, &report_pt_br, &report_pt_pt] {
            assert_eq!(report.code, report_en.code);
            assert_eq!(report.params, report_en.params);
            for (phase, phase_en) in report.phases.iter().zip(report_en.phases.iter()) {
                assert_eq!(phase.code, phase_en.code);
                assert_eq!(phase.params, phase_en.params);
                for (check, check_en) in phase.checks.iter().zip(phase_en.checks.iter()) {
                    assert_eq!(check.code, check_en.code);
                    assert_eq!(check.params, check_en.params);
                }
            }
            for (receipt, receipt_en) in report.receipts.iter().zip(report_en.receipts.iter()) {
                assert_eq!(receipt.code, receipt_en.code);
                assert_eq!(receipt.params, receipt_en.params);
            }
            assert_eq!(
                report.phases[4].code.as_deref(),
                Some("OVB_DIGEST_MISMATCH")
            );
            assert_eq!(
                report.phases[7].code.as_deref(),
                Some("OVB_RECEIPT_TAMPERED")
            );
            assert_eq!(
                report.receipts[1].code.as_deref(),
                Some("OVB_RECEIPT_TAMPERED")
            );
            assert_eq!(
                report.phases[8].checks[3].code.as_deref(),
                Some("OVB_MMR_ROOT_MISMATCH")
            );
        }

        // Default trust-root wrapper keeps canonical en-US output for CLI callers.
        let report_default = verify_ovb_bundle_with_trust_root_inner(&tampered, Some(&tr_demo));
        assert_eq!(report_default.locale, "en-US");
        assert_eq!(report_default.phases[4].label, "5. File integrity");

        // Unknown phase keys fall back safely to the raw key across all locales.
        for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
            assert_eq!(
                canonical_phase_label("unknown_phase_key", locale),
                "unknown_phase_key"
            );
        }

        // Localized error details match each locale.
        assert!(report_en.phases[7]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("Invalid ML-DSA-65 signature"));
        assert!(report_pt_br.phases[7]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("assinatura ML-DSA-65 inválida no recibo AFIR-02"));
        assert!(report_pt_br.receipts[1]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("assinatura ML-DSA-65 inválida no recibo AFIR-02"));
        assert!(report_pt_br.phases[4]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("digest BLAKE3 divergente em receipts/02.cbor"));
        assert!(report_pt_pt.phases[0].label.contains("ficheiro ZIP"));

        // Pack & tamper helpers return canonical English errors (no hardcoded Portuguese).
        let tamper_err = tamper_ovb_receipt_byte_inner(&[], 0).unwrap_err();
        assert!(tamper_err
            .to_string()
            .contains("archive size out of bounds"));
        let (_, demo_sk) = deterministic_mldsa65_keypair(2026);
        let sk_bytes = demo_sk.to_bytes();
        let pack_err = pack_ovb_bundle_inner(&sk_bytes, &[], &[], &[]).unwrap_err();
        assert!(
            pack_err
                .to_string()
                .contains("at least 1 receipt is required"),
            "unexpected pack error: {pack_err}"
        );
    }

    #[test]
    fn verify_ovb_bundle_with_locale_emits_structured_codes_for_all_legacy_fallback_errors() {
        let make_zip = |entries: &[(&str, &[u8])]| -> Vec<u8> {
            let mut cursor = Cursor::new(Vec::new());
            {
                let mut writer = ZipWriter::new(&mut cursor);
                let opts =
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
                for (name, data) in entries {
                    writer.start_file(*name, opts).expect("start zip entry");
                    writer.write_all(data).expect("write zip entry");
                }
                writer.finish().expect("finish zip");
            }
            cursor.into_inner()
        };

        // 1. Archive size out of bounds (empty archive)
        for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
            let report = verify_ovb_bundle_with_locale_inner(&[], None, locale);
            assert_eq!(report.locale, locale.as_str());
            assert_eq!(
                report.code.as_deref(),
                Some("OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS")
            );
            assert_eq!(
                report.phases[0].checks[0].code.as_deref(),
                Some("OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS")
            );
            assert!(report.phases[0].checks[0]
                .params
                .as_ref()
                .is_some_and(|p| p.contains_key("bytes") && p.contains_key("max_bytes")));
        }

        // 2. Invalid ZIP
        for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
            let report = verify_ovb_bundle_with_locale_inner(b"not-a-zip", None, locale);
            assert_eq!(report.locale, locale.as_str());
            assert_eq!(report.code.as_deref(), Some("OVB_INVALID_ZIP"));
            assert_eq!(
                report.phases[0].checks[0].code.as_deref(),
                Some("OVB_INVALID_ZIP")
            );
            assert!(report.phases[0].checks[0]
                .params
                .as_ref()
                .is_some_and(|p| p.contains_key("reason")));
        }

        // 3. Entry count out of bounds (empty ZIP with 0 entries)
        let empty_zip = make_zip(&[]);
        for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
            let report = verify_ovb_bundle_with_locale_inner(&empty_zip, None, locale);
            assert_eq!(report.locale, locale.as_str());
            assert_eq!(
                report.code.as_deref(),
                Some("OVB_ENTRY_COUNT_OUT_OF_BOUNDS")
            );
            assert_eq!(
                report.phases[0].checks[1].code.as_deref(),
                Some("OVB_ENTRY_COUNT_OUT_OF_BOUNDS")
            );
            assert!(report.phases[0].checks[1]
                .params
                .as_ref()
                .is_some_and(|p| p.get("count").map(String::as_str) == Some("0")));
        }

        // 4. Invalid WASM header & invalid policy.cbor CBOR
        let bad_wasm_and_policy = make_zip(&[
            ("manifest.cbor", b"\xa0"),
            ("manifest.sig", b"sig"),
            ("policy.cbor", b""),
            ("wasm/verify.wasm", b"not-wasm"),
            ("receipts/01.cbor", b"\xa0"),
        ]);
        for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
            let report = verify_ovb_bundle_with_locale_inner(&bad_wasm_and_policy, None, locale);
            assert_eq!(report.locale, locale.as_str());
            assert_eq!(
                report.phases[5].checks[0].code.as_deref(),
                Some("OVB_WASM_HEADER_INVALID")
            );
            assert_eq!(
                report.phases[6].checks[0].code.as_deref(),
                Some("OVB_POLICY_CBOR_INVALID")
            );
        }

        // 5. Manifest file digest invalid (both non-text and invalid hex)
        let make_manifest_with_file_value = |file_val: CborValue| -> Vec<u8> {
            let manifest = CborValue::Map(vec![
                (CborValue::Text("version".into()), CborValue::Uint(2)),
                (
                    CborValue::Text("bundle_id".into()),
                    CborValue::Text("aa".repeat(32)),
                ),
                (
                    CborValue::Text("algorithm".into()),
                    CborValue::Text("ML-DSA-65".into()),
                ),
                (
                    CborValue::Text("signer_public_key".into()),
                    CborValue::Bytes(vec![0xBB; 1952]),
                ),
                (
                    CborValue::Text("files".into()),
                    CborValue::Map(vec![(CborValue::Text("policy.cbor".into()), file_val)]),
                ),
            ]);
            encode_canonical(&manifest)
        };

        let non_text_zip = make_zip(&[
            (
                "manifest.cbor",
                &make_manifest_with_file_value(CborValue::Uint(42)),
            ),
            ("manifest.sig", b"sig"),
            ("policy.cbor", b"\xa0"),
            ("wasm/verify.wasm", b"\0asm\x01\x00\x00\x00"),
            ("receipts/01.cbor", b"\xa0"),
        ]);
        let bad_hex_zip = make_zip(&[
            (
                "manifest.cbor",
                &make_manifest_with_file_value(CborValue::Text("not-hex".into())),
            ),
            ("manifest.sig", b"sig"),
            ("policy.cbor", b"\xa0"),
            ("wasm/verify.wasm", b"\0asm\x01\x00\x00\x00"),
            ("receipts/01.cbor", b"\xa0"),
        ]);

        for zip_bytes in [&non_text_zip, &bad_hex_zip] {
            for locale in [Locale::EnUs, Locale::PtBr, Locale::PtPt] {
                let report = verify_ovb_bundle_with_locale_inner(zip_bytes, None, locale);
                assert_eq!(report.locale, locale.as_str());
                assert_eq!(
                    report.phases[1].checks[2].code.as_deref(),
                    Some("OVB_MANIFEST_FILE_DIGEST_INVALID")
                );
                assert_eq!(
                    report.phases[1].checks[2]
                        .params
                        .as_ref()
                        .and_then(|p| p.get("path"))
                        .map(String::as_str),
                    Some("policy.cbor")
                );
            }
        }
    }

    #[test]
    #[ignore = "manual performance benchmark; run with --release -- --ignored --nocapture"]
    fn bench_verify_ovb_bundle_inner() {
        use std::time::Instant;

        let bundle_128 = build_demo_ovb_bundle(128, 2026).expect("build 128-receipt demo bundle");
        let warm = verify_ovb_bundle_inner(&bundle_128);
        assert!(warm.ok, "128-receipt bundle failed: {:?}", warm.error);

        let iters_128 = 20u32;
        let t0 = Instant::now();
        for _ in 0..iters_128 {
            let r = verify_ovb_bundle_inner(&bundle_128);
            assert!(r.ok);
        }
        let elapsed_128 = t0.elapsed();

        // Multi-megabyte archive near MAX_OVB_TOTAL_UNCOMPRESSED_BYTES (32 MiB):
        // 8 MiB wasm/verify.wasm + 3 x 7.5 MiB artifacts (~30.5 MiB uncompressed) + 16 receipts.
        let (pk, sk) = deterministic_mldsa65_keypair(2026);
        let mut wasm_bytes = vec![0xA5u8; MAX_OVB_ENTRY_BYTES];
        wasm_bytes[0..8].copy_from_slice(&[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
        let artifact_size = 7 * 1024 * 1024 + 512 * 1024;
        let artifacts: Vec<OvbArtifactSpec> = (0..3)
            .map(|i| OvbArtifactSpec {
                archive_path: format!("artifacts/blob-{i}.bin"),
                bytes: vec![(0x11u8).wrapping_add(i as u8); artifact_size],
            })
            .collect();
        let receipts: Vec<OvbReceiptSpec> = (0..16)
            .map(|i| {
                let seq = (i + 1) as u64;
                OvbReceiptSpec {
                    id: format!("AFIR-{seq:02}"),
                    sequence: seq,
                    event_type: "release.artifact".to_string(),
                    amount_minor: 0,
                    currency: "N/A".to_string(),
                    payload_blake3: blake3_domain(b"arkhe-bench-payload/v2", &seq.to_le_bytes()),
                }
            })
            .collect();
        let large_spec = OvbBundleSpec {
            wasm_bytes: Some(wasm_bytes),
            policy: OvbPolicySpec::default(),
            receipts,
            artifacts,
        };
        let large_bundle = build_ovb_bundle_with_context_signer(&large_spec, &pk, |msg, ctx| {
            deterministic_mldsa65_sign_with_context(&sk, msg, ctx)
        })
        .expect("build multi-megabyte bundle");
        let warm_large = verify_ovb_bundle_inner(&large_bundle);
        assert!(warm_large.ok, "large bundle failed: {:?}", warm_large.error);

        let iters_large = 10u32;
        let t1 = Instant::now();
        for _ in 0..iters_large {
            let r = verify_ovb_bundle_inner(&large_bundle);
            assert!(r.ok);
        }
        let elapsed_large = t1.elapsed();

        println!(
            "BENCH 128-receipt ({} bytes zip): {:.3} ms/iter ({} iters, total {:.1} ms)",
            bundle_128.len(),
            elapsed_128.as_secs_f64() * 1000.0 / f64::from(iters_128),
            iters_128,
            elapsed_128.as_secs_f64() * 1000.0,
        );
        println!(
            "BENCH multi-MiB ({} bytes zip, ~30.5 MiB uncompressed): {:.3} ms/iter ({} iters, total {:.1} ms)",
            large_bundle.len(),
            elapsed_large.as_secs_f64() * 1000.0 / f64::from(iters_large),
            iters_large,
            elapsed_large.as_secs_f64() * 1000.0,
        );
    }

    #[test]
    fn ovb_rejects_afir_receipt_signed_with_hybrid_pqc_context() {
        let (pk, sk) = deterministic_mldsa65_keypair(303);
        let spec = OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![OvbReceiptSpec {
                id: "AFIR-CTX-01".to_string(),
                sequence: 1,
                event_type: "release.artifact".to_string(),
                amount_minor: 100,
                currency: "BRL".to_string(),
                payload_blake3: blake3_bytes(b"afir-context-separation"),
            }],
            artifacts: Vec::new(),
        };
        let tr = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk))).expect("tr");

        // Signing AFiR receipts with FIPS204_CTX_AFIR_V2 succeeds.
        let valid_bundle = build_ovb_bundle_with_context_signer(&spec, &pk, |msg, ctx| {
            deterministic_mldsa65_sign_with_context(&sk, msg, ctx)
        })
        .expect("build valid bundle");
        let valid_report = verify_ovb_bundle_with_trust_root_inner(&valid_bundle, Some(&tr));
        assert!(
            valid_report.ok,
            "expected valid bundle: {:?}",
            valid_report.error
        );

        // Signing AFiR receipts with FIPS204_CTX_HYBRID_PQC_V1 must be rejected in phase 8.
        let wrong_ctx_bundle = build_ovb_bundle_with_signer(&spec, &pk, |msg| {
            deterministic_mldsa65_sign(&sk, msg, Fips204Context::HybridPqcV1)
        })
        .expect("build wrong-context bundle");
        let wrong_ctx_report =
            verify_ovb_bundle_with_trust_root_inner(&wrong_ctx_bundle, Some(&tr));
        assert!(!wrong_ctx_report.ok);
        assert!(
            wrong_ctx_report.phases[2].ok,
            "manifest signature should still be valid"
        );
        assert!(
            !wrong_ctx_report.phases[7].ok,
            "phase 8 must reject AFiR receipt signed with FIPS204_CTX_HYBRID_PQC_V1"
        );
    }

    #[test]
    fn write_stored_zip_roundtrips_with_zip_archive() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);

        let mut entries = BTreeMap::new();
        entries.insert("manifest.cbor".to_string(), b"cbor-payload".to_vec());
        entries.insert("receipts/0001.cbor".to_string(), vec![0xAA; 1024]);

        let archive_bytes = write_stored_zip(&entries).expect("write stored zip");
        let mut archive = ZipArchive::new(Cursor::new(&archive_bytes)).expect("read stored zip");
        assert_eq!(archive.len(), 2);

        for (expected_name, expected_data) in &entries {
            let mut file = archive.by_name(expected_name).expect("entry exists");
            assert_eq!(file.compression(), CompressionMethod::Stored);
            let mut actual = Vec::new();
            file.read_to_end(&mut actual).expect("read entry");
            assert_eq!(&actual, expected_data);
        }
    }
}
