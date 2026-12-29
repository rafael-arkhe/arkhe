//! Offline Verification Bundle (`.ovb` v2) ZIP parsing, 10-phase / 44-check
//! verification pipeline, deterministic demo bundle builder, and in-memory
//! tamper simulation.
//!
//! All verification paths enforce explicit size limits on ZIP archives, ZIP
//! entries, and CBOR payloads, and return structured [`OvbVerificationReport`]
//! values without panicking.

use std::collections::BTreeMap;

use arkhe_l10n::Locale;
use arkhe_verify_primitives::signature::Fips204Context;
use serde::{Deserialize, Serialize};

use crate::cbor::CborValue;
use crate::encoding::{decode_fixed_hex, TrustRoot};
use crate::error::VerifyError;
use crate::hash::{blake3_bytes, BLAKE3_LEN};
use crate::l10n::{t_fmt_for, t_for};
use crate::ovb_phases::{
    finalize_ovb_report, phase10_final_verdict, phase1_zip_parse, phase2_manifest_cbor,
    phase3_mldsa65_signature, phase4_bundle_id, phase5_file_integrity, phase6_wasm_digest,
    phase7_execution_policy, phase8_afir_receipts, phase9_mmr_consistency,
};
use crate::pqc::ContextPolicy;

pub use crate::ovb_builder::{
    build_custom_ovb_bundle, build_demo_ovb_bundle, build_ovb_bundle_with_context_signer,
    build_ovb_bundle_with_signer, ovb_blake3_hex, pack_ovb_bundle_inner, parse_custom_policy_cbor,
    tamper_ovb_receipt_byte_inner, OvbArtifactInput, OvbCustomBundleSpec,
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

pub(crate) fn derive_verdict_kind(ok: bool, phases: &[OvbPhaseReport]) -> OvbVerdictKind {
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
pub(crate) fn canonical_phase_label(key: &str, locale: Locale) -> &str {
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
pub(crate) struct OvbDiag {
    pub(crate) code: &'static str,
    pub(crate) params: Option<BTreeMap<String, String>>,
    pub(crate) message: String,
}

impl OvbDiag {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            params: None,
            message: message.into(),
        }
    }

    pub(crate) fn with_params<const N: usize>(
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

pub(crate) struct PhaseBuilder {
    number: u8,
    key: &'static str,
    pub(crate) checks: Vec<OvbCheckReport>,
}

impl PhaseBuilder {
    pub(crate) fn new(number: u8, key: &'static str) -> Self {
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

    pub(crate) fn push_ok(&mut self, id: impl Into<String>, label: impl Into<String>) {
        self.push_check(id.into(), label.into(), true, None);
    }

    pub(crate) fn push_fail(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        diag: OvbDiag,
    ) {
        self.push_check(id.into(), label.into(), false, Some(diag));
    }

    pub(crate) fn push_result(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        ok: bool,
        diag: Option<OvbDiag>,
    ) {
        self.push_check(id.into(), label.into(), ok, diag);
    }

    pub(crate) fn finish(self) -> OvbPhaseReport {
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

pub(crate) fn is_safe_archive_path(name: &str) -> bool {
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
pub(crate) fn compute_bundle_id(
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

pub(crate) fn receipt_signing_message(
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

pub(crate) fn manifest_signing_message(manifest_cbor: &[u8]) -> Vec<u8> {
    let digest = blake3_bytes(manifest_cbor);
    let mut out = Vec::with_capacity(OVB_MANIFEST_DOMAIN.len() + BLAKE3_LEN);
    out.extend_from_slice(OVB_MANIFEST_DOMAIN);
    out.extend_from_slice(&digest);
    out
}

pub(crate) fn canonical_verify_error(err: &VerifyError) -> String {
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

pub(crate) struct ParsedManifest {
    pub(crate) version: u64,
    pub(crate) bundle_id: [u8; BLAKE3_LEN],
    pub(crate) algorithm: String,
    pub(crate) signer_public_key: Vec<u8>,
    pub(crate) files: BTreeMap<String, [u8; BLAKE3_LEN]>,
    pub(crate) wasm_digest: [u8; BLAKE3_LEN],
    pub(crate) policy_digest: [u8; BLAKE3_LEN],
    pub(crate) mmr_root: [u8; BLAKE3_LEN],
    pub(crate) mmr_peaks: Vec<[u8; BLAKE3_LEN]>,
    pub(crate) receipt_count: u64,
}

pub(crate) fn parse_manifest_cbor(cbor: &CborValue) -> Result<ParsedManifest, OvbDiag> {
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

const OVB_DIAG_STATIC_KEYS: &[(&str, &str)] = &[
    ("OVB_ZIP_UNAVAILABLE", "ovb.check.1_2.zip_not_opened"),
    (
        "OVB_MISSING_REQUIRED_ENTRIES",
        "ovb.check.1_3.missing_required",
    ),
    ("OVB_MANIFEST_SIZE_INVALID", "ovb.check.2_1.invalid_size"),
    ("OVB_MANIFEST_MISSING", "ovb.check.2_2.missing_manifest"),
    ("OVB_MANIFEST_UNDECODED", "ovb.check.2_3.manifest_undecoded"),
    (
        "OVB_MANIFEST_FILES_KEY_INVALID",
        "ovb.manifest.non_text_file_key",
    ),
    (
        "OVB_MANIFEST_UNAVAILABLE",
        "ovb.check.2_4.manifest_unavailable",
    ),
    ("OVB_ALGORITHM_NOT_MLDSA65", "ovb.check.3_1.wrong_algorithm"),
    (
        "OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE",
        "ovb.check.3_4.manifest_unavailable",
    ),
    (
        "OVB_MANIFEST_SIGNATURE_INVALID",
        "ovb.check.3_5.sig_mismatch",
    ),
    ("OVB_UNTRUSTED_SIGNER", "ovb.check.3_6.untrusted_key"),
    ("OVB_NO_TRUST_ROOT", "ovb.check.3_6.no_trust_root"),
    (
        "OVB_BUNDLE_ID_UNAVAILABLE",
        "ovb.check.4_1.manifest_unavailable",
    ),
    ("OVB_BUNDLE_ID_MISMATCH", "ovb.check.4_2.mismatch"),
    ("OVB_NO_VALID_RECEIPTS", "ovb.check.5_3.no_valid_receipts"),
    ("OVB_NO_RECEIPTS_TO_VALIDATE", "ovb.check.5_4.no_receipts"),
    (
        "OVB_FILE_INTEGRITY_FAILED",
        "ovb.check.5_6.tampering_detected",
    ),
    ("OVB_WASM_HEADER_INVALID", "ovb.check.6_1.invalid_header"),
    ("OVB_WASM_DIGEST_MISMATCH", "ovb.check.6_2.digest_mismatch"),
    ("OVB_POLICY_MISSING", "ovb.check.7_1.missing_policy"),
    ("OVB_POLICY_RULES_MISSING", "ovb.check.7_2.missing_rules"),
    (
        "OVB_POLICY_DIGEST_MISMATCH",
        "ovb.check.7_3.digest_mismatch",
    ),
    ("OVB_POLICY_VIOLATION", "ovb.check.7_4.unsatisfied"),
    ("OVB_NO_AFIR_RECEIPTS", "ovb.check.8_1.no_receipts"),
    (
        "OVB_RECEIPT_PUBKEY_UNAVAILABLE",
        "ovb.receipt.pk_unavailable",
    ),
    (
        "OVB_MMR_LEAF_COUNT_MISMATCH",
        "ovb.check.9_1.count_mismatch",
    ),
    ("OVB_MMR_NO_LEAVES", "ovb.check.9_2.no_leaves"),
    ("OVB_MMR_PEAKS_MISMATCH", "ovb.check.9_3.peaks_mismatch"),
    ("OVB_PRIOR_PHASES_FAILED", "ovb.check.10_1.earlier_failed"),
    ("OVB_BUNDLE_REJECTED", "ovb.check.10_2.rejected"),
];

type OvbDiagFmtSpec = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);

const OVB_DIAG_FMT_SPECS: &[OvbDiagFmtSpec] = &[
    (
        "OVB_INVALID_ZIP",
        "ovb.check.1_1.invalid_zip",
        &[("detail", "reason")],
    ),
    (
        "OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS",
        "ovb.check.1_1.size_out_of_bounds",
        &[("actual", "bytes"), ("max", "max_bytes")],
    ),
    (
        "OVB_ENTRY_COUNT_OUT_OF_BOUNDS",
        "ovb.check.1_2.entry_count_out_of_bounds",
        &[("count", "count"), ("max", "max_entries")],
    ),
    (
        "OVB_ZIP_ENTRY_READ_FAILED",
        "ovb.check.1_2.read_entry_error",
        &[("index", "index"), ("detail", "reason")],
    ),
    (
        "OVB_UNSAFE_ARCHIVE_PATH",
        "ovb.check.1_2.unsafe_path",
        &[("name", "path")],
    ),
    (
        "OVB_DUPLICATE_ARCHIVE_ENTRY",
        "ovb.check.1_2.duplicate_entry",
        &[("name", "path")],
    ),
    (
        "OVB_ENTRY_DECOMPRESS_FAILED",
        "ovb.check.1_2.decompress_error",
        &[("name", "path"), ("detail", "reason")],
    ),
    (
        "OVB_ENTRY_TOO_LARGE",
        "ovb.check.1_2.entry_too_large",
        &[("name", "path"), ("max", "max_bytes")],
    ),
    (
        "OVB_TOTAL_UNCOMPRESSED_TOO_LARGE",
        "ovb.check.1_2.total_uncompressed_too_large",
        &[("max", "max_bytes")],
    ),
    (
        "OVB_MANIFEST_CBOR_INVALID",
        "verify_error.invalid_cbor",
        &[("detail", "reason")],
    ),
    (
        "OVB_POLICY_CBOR_INVALID",
        "verify_error.invalid_cbor",
        &[("detail", "reason")],
    ),
    (
        "OVB_UNSUPPORTED_MANIFEST_VERSION",
        "ovb.manifest.unsupported_version",
        &[("version", "version"), ("expected", "expected")],
    ),
    (
        "OVB_MANIFEST_FIELD_INVALID",
        "ovb.manifest.invalid_field",
        &[("field", "field"), ("detail", "reason")],
    ),
    (
        "OVB_MANIFEST_FILES_MISSING_IN_ZIP",
        "ovb.check.2_4.missing_in_zip",
        &[("files", "paths")],
    ),
    (
        "OVB_INVALID_PUBLIC_KEY",
        "ovb.check.3_2.invalid_pk",
        &[("expected", "expected_bytes")],
    ),
    (
        "OVB_INVALID_SIGNATURE_LENGTH",
        "ovb.check.3_3.invalid_sig_len",
        &[("expected", "expected_bytes")],
    ),
    (
        "OVB_FILE_UNDECLARED_IN_MANIFEST",
        "ovb.check.5_file.undeclared",
        &[("path", "path")],
    ),
    (
        "OVB_FILE_MISSING_IN_ZIP",
        "ovb.check.5_file.missing_in_zip",
        &[("path", "path")],
    ),
    (
        "OVB_DIGEST_MISMATCH",
        "ovb.check.5_file.digest_mismatch",
        &[
            ("path", "path"),
            ("expected", "expected"),
            ("actual", "actual"),
        ],
    ),
    (
        "OVB_UNDECLARED_FILES",
        "ovb.check.5_5.undeclared_files",
        &[("files", "paths")],
    ),
    (
        "OVB_RECEIPT_FIELD_MISSING",
        "ovb.receipt.missing_field",
        &[("field", "field")],
    ),
    (
        "OVB_RECEIPT_TAMPERED",
        "ovb.receipt.invalid_signature",
        &[("id", "receipt_id"), ("path", "path")],
    ),
    (
        "OVB_RECEIPT_DIGEST_MISMATCH",
        "ovb.receipt.digest_mismatch",
        &[("id", "receipt_id")],
    ),
    (
        "OVB_RECEIPT_CBOR_INVALID",
        "ovb.receipt.invalid_cbor",
        &[("path", "path"), ("detail", "reason")],
    ),
    (
        "OVB_MMR_ROOT_MISMATCH",
        "ovb.check.9_4.root_mismatch",
        &[("expected", "expected"), ("actual", "actual")],
    ),
];

pub(crate) fn localize_ovb_diag(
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
        "OVB_MANIFEST_FIELD_MISSING" => {
            let field = param("field");
            if field == "version" {
                t_for(locale, "ovb.manifest.missing_version").to_string()
            } else {
                t_fmt_for(locale, "ovb.manifest.missing_field", &[("field", field)])
            }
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
        _ => {
            if let Some(&(_, key)) = OVB_DIAG_STATIC_KEYS.iter().find(|&&(c, _)| c == code) {
                t_for(locale, key).to_string()
            } else if let Some(&(_, key, mappings)) =
                OVB_DIAG_FMT_SPECS.iter().find(|&&(c, _, _)| c == code)
            {
                let mut pairs = [("", ""); 3];
                let count = mappings.len().min(pairs.len());
                for (i, &(placeholder, param_key)) in mappings.iter().take(count).enumerate() {
                    pairs[i] = (placeholder, param(param_key));
                }
                t_fmt_for(locale, key, &pairs[..count])
            } else {
                return None;
            }
        }
    };

    if rendered.is_empty() {
        None
    } else {
        Some(rendered)
    }
}

const STATIC_CHECK_L10N_KEYS: &[(&str, &str)] = &[
    ("1.1", "ovb.check.1_1.label"),
    ("1.2", "ovb.check.1_2.label"),
    ("1.3", "ovb.check.1_3.label"),
    ("2.1", "ovb.check.2_1.label"),
    ("2.2", "ovb.check.2_2.label"),
    ("2.3", "ovb.check.2_3.label"),
    ("2.4", "ovb.check.2_4.label"),
    ("3.1", "ovb.check.3_1.label"),
    ("3.2", "ovb.check.3_2.label"),
    ("3.3", "ovb.check.3_3.label"),
    ("3.4", "ovb.check.3_4.label"),
    ("3.5", "ovb.check.3_5.label"),
    ("3.6", "ovb.check.3_6.label"),
    ("4.1", "ovb.check.4_1.label"),
    ("4.2", "ovb.check.4_2.label"),
    ("5.1", "ovb.check.5_1.label"),
    ("5.2", "ovb.check.5_2.label"),
    ("5.3", "ovb.check.5_3.label"),
    ("5.4", "ovb.check.5_4.label"),
    ("5.5", "ovb.check.5_5.label"),
    ("5.6", "ovb.check.5_6.label"),
    ("6.1", "ovb.check.6_1.label"),
    ("6.2", "ovb.check.6_2.label"),
    ("7.1", "ovb.check.7_1.label"),
    ("7.2", "ovb.check.7_2.label"),
    ("7.3", "ovb.check.7_3.label"),
    ("7.4", "ovb.check.7_4.label"),
    ("9.1", "ovb.check.9_1.label"),
    ("9.2", "ovb.check.9_2.label"),
    ("9.3", "ovb.check.9_3.label"),
    ("9.4", "ovb.check.9_4.label"),
    ("10.1", "ovb.check.10_1.label"),
    ("10.2", "ovb.check.10_2.label"),
];

pub(crate) fn static_check_l10n_key(check_id: &str) -> Option<&'static str> {
    STATIC_CHECK_L10N_KEYS
        .iter()
        .find(|&&(id, _)| id == check_id)
        .map(|&(_, key)| key)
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
    let mut metadata = OvbMetadata {
        archive_bytes: bundle_bytes.len(),
        ..OvbMetadata::default()
    };

    let p1 = phase1_zip_parse(bundle_bytes, &mut metadata);
    let p2 = phase2_manifest_cbor(&p1.entries, &mut metadata);
    let p3 = phase3_mldsa65_signature(
        &p1.entries,
        p2.parsed_manifest.as_ref(),
        trust_root,
        &metadata,
    );
    let phase4 = phase4_bundle_id(p2.parsed_manifest.as_ref());
    let p5 = phase5_file_integrity(&p1.entries, p2.parsed_manifest.as_ref(), &p1.receipt_paths);
    let phase6 = phase6_wasm_digest(&p1.entries, p2.parsed_manifest.as_ref(), &p5.digest_cache);
    let phase7 = phase7_execution_policy(
        &p1.entries,
        p2.parsed_manifest.as_ref(),
        &p1.receipt_paths,
        &p5.digest_cache,
    );
    let p8 = phase8_afir_receipts(
        &p1.entries,
        p2.parsed_manifest.as_ref(),
        p3.parsed_pk.as_ref(),
        &p1.receipt_paths,
        &p5.digest_cache,
        locale,
        policy,
    );
    let phase9 =
        phase9_mmr_consistency(p2.parsed_manifest.as_ref(), &p8.leaf_digests, &mut metadata);
    let phases = phase10_final_verdict(vec![
        p1.report, p2.report, p3.report, phase4, p5.report, phase6, phase7, p8.report, phase9,
    ]);

    finalize_ovb_report(phases, metadata, p8.receipts, p8.warnings, locale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read, Write};
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipArchive, ZipWriter};

    use crate::cbor::{decode_canonical, encode_canonical};
    use crate::encoding::encode_hex;
    use crate::hash::{blake3_domain, blake3_hex};
    use crate::ovb_builder::{crc32_ieee, write_stored_zip};
    use crate::pqc::{
        deterministic_mldsa65_keypair, deterministic_mldsa65_sign,
        deterministic_mldsa65_sign_with_context,
    };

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
            let name = file.name().expect("read entry name").into_owned();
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
