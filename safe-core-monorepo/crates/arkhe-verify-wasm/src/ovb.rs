//! Offline Verification Bundle (`.ovb` v2) ZIP parsing, 10-phase / 44-check
//! verification pipeline, deterministic demo bundle builder, and in-memory
//! tamper simulation.
//!
//! All verification paths enforce explicit size limits on ZIP archives, ZIP
//! entries, and CBOR payloads, and return structured [`OvbVerificationReport`]
//! values without panicking.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use arkhe_l10n::{t_fmt_for, t_for, Locale};
use serde::{Deserialize, Serialize};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue, MAX_CBOR_PAYLOAD_BYTES};
use crate::encoding::{decode_fixed_hex, encode_hex, TrustRoot, ML_DSA_65_PK_LEN};
use crate::error::VerifyError;
use crate::hash::{blake3_bytes, blake3_domain, blake3_hex, ct_eq_digest, BLAKE3_LEN};
use crate::mmr::{compute_mmr_peaks, compute_mmr_root};
use crate::pqc::{
    deterministic_mldsa65_keypair, deterministic_mldsa65_sign, mldsa65_public_key_bytes,
    parse_mldsa65_private_key, parse_mldsa65_private_key_bytes_or_hex, parse_mldsa65_public_key,
    sign_mldsa65_with_private_key, verify_mldsa65_with_parsed_key, ML_DSA_65_SIG_LEN,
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

/// Domain separation prefix for canonical bundle ID calculation.
pub const OVB_BUNDLE_ID_DOMAIN: &[u8] = b"arkhe-ovb-bundle-id/v2";

/// Supported `.ovb` manifest schema version.
pub const OVB_FORMAT_VERSION: u64 = 2;

/// Status of an individual check within a verification phase.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbCheckReport {
    /// Short identifier for the check (e.g., `"5.4"`).
    pub id: String,
    /// Human-readable label for the check.
    pub label: String,
    /// Whether this check passed.
    pub ok: bool,
    /// Optional detail or mismatch diagnostic.
    pub detail: Option<String>,
}

/// Result of one of the 10 verification phases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OvbPhaseReport {
    /// 1-based phase index (`1..=10`).
    pub number: u8,
    /// Stable machine key (e.g., `"zip_parse"`, `"file_integrity"`, `"mmr_consistency"`).
    pub key: String,
    /// Human-readable phase title.
    pub label: String,
    /// Whether all checks in this phase passed.
    pub ok: bool,
    /// Number of checks that passed in this phase.
    pub passed_checks: usize,
    /// Total number of checks in this phase.
    pub total_checks: usize,
    /// Detailed checks in this phase.
    pub checks: Vec<OvbCheckReport>,
    /// Optional summary error for the first failure in this phase.
    pub error: Option<String>,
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
    /// Optional mismatch or failure reason.
    pub error: Option<String>,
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
    /// First fatal error cause, if any.
    pub error: Option<String>,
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
fn canonical_phase_label(key: &str, locale: Locale) -> &str {
    match key {
        "zip_parse" => t_for(locale, "ovb.phase.zip_parse"),
        "manifest_cbor" => t_for(locale, "ovb.phase.manifest_cbor"),
        "mldsa65_signature" => t_for(locale, "ovb.phase.mldsa65_signature"),
        "bundle_id" => t_for(locale, "ovb.phase.bundle_id"),
        "file_integrity" => t_for(locale, "ovb.phase.file_integrity"),
        "wasm_digest" => t_for(locale, "ovb.phase.wasm_digest"),
        "execution_policy" => t_for(locale, "ovb.phase.execution_policy"),
        "afir_receipts" => t_for(locale, "ovb.phase.afir_receipts"),
        "mmr_consistency" => t_for(locale, "ovb.phase.mmr_consistency"),
        "final_verdict" => t_for(locale, "ovb.phase.final_verdict"),
        _ => key,
    }
}

struct PhaseBuilder {
    number: u8,
    key: &'static str,
    locale: Locale,
    checks: Vec<OvbCheckReport>,
}

impl PhaseBuilder {
    fn new(number: u8, key: &'static str, locale: Locale) -> Self {
        Self {
            number,
            key,
            locale,
            checks: Vec::new(),
        }
    }

    fn push(
        &mut self,
        id: impl Into<String>,
        label: impl Into<String>,
        ok: bool,
        detail: Option<String>,
    ) {
        self.checks.push(OvbCheckReport {
            id: id.into(),
            label: label.into(),
            ok,
            detail,
        });
    }

    fn finish(self) -> OvbPhaseReport {
        let total_checks = self.checks.len();
        let passed_checks = self.checks.iter().filter(|c| c.ok).count();
        let ok = total_checks > 0 && passed_checks == total_checks;
        let error = self
            .checks
            .iter()
            .find(|c| !c.ok)
            .and_then(|c| c.detail.clone().or_else(|| Some(c.label.clone())));
        OvbPhaseReport {
            number: self.number,
            key: self.key.to_string(),
            label: canonical_phase_label(self.key, self.locale).to_string(),
            ok,
            passed_checks,
            total_checks,
            checks: self.checks,
            error,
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

fn parse_manifest_cbor(cbor: &CborValue, locale: Locale) -> Result<ParsedManifest, String> {
    let version = cbor
        .map_get("version")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| t_for(locale, "ovb.manifest.missing_version").to_string())?;
    if version != OVB_FORMAT_VERSION {
        let ver_s = version.to_string();
        let exp_s = OVB_FORMAT_VERSION.to_string();
        return Err(t_fmt_for(
            locale,
            "ovb.manifest.unsupported_version",
            &[("version", &ver_s), ("expected", &exp_s)],
        ));
    }
    let bundle_id_hex = cbor
        .map_get("bundle_id")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "bundle_id")],
            )
        })?;
    let bundle_id = decode_fixed_hex::<BLAKE3_LEN>(bundle_id_hex).map_err(|e| {
        let detail = e.localized_message(locale);
        t_fmt_for(
            locale,
            "ovb.manifest.invalid_field",
            &[("field", "bundle_id"), ("detail", &detail)],
        )
    })?;

    let algorithm = cbor
        .map_get("algorithm")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "algorithm")],
            )
        })?
        .to_string();

    let signer_public_key = cbor
        .map_get("signer_public_key")
        .and_then(CborValue::as_bytes)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "signer_public_key")],
            )
        })?
        .to_vec();

    let files_map = cbor
        .map_get("files")
        .and_then(CborValue::as_map)
        .ok_or_else(|| t_fmt_for(locale, "ovb.manifest.missing_field", &[("field", "files")]))?;
    let mut files = BTreeMap::new();
    for (k, v) in files_map {
        let path = k
            .as_text()
            .ok_or_else(|| t_for(locale, "ovb.manifest.non_text_file_key").to_string())?;
        let digest_hex = v
            .as_text()
            .ok_or_else(|| format!("digest inválido para '{path}' em 'files'"))?;
        let digest = decode_fixed_hex::<BLAKE3_LEN>(digest_hex)
            .map_err(|e| format!("digest BLAKE3 inválido para '{path}': {e}"))?;
        files.insert(path.to_string(), digest);
    }

    let wasm_digest_hex = cbor
        .map_get("wasm_digest")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "wasm_digest")],
            )
        })?;
    let wasm_digest = decode_fixed_hex::<BLAKE3_LEN>(wasm_digest_hex).map_err(|e| {
        let detail = e.localized_message(locale);
        t_fmt_for(
            locale,
            "ovb.manifest.invalid_field",
            &[("field", "wasm_digest"), ("detail", &detail)],
        )
    })?;

    let policy_digest_hex = cbor
        .map_get("policy_digest")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "policy_digest")],
            )
        })?;
    let policy_digest = decode_fixed_hex::<BLAKE3_LEN>(policy_digest_hex).map_err(|e| {
        let detail = e.localized_message(locale);
        t_fmt_for(
            locale,
            "ovb.manifest.invalid_field",
            &[("field", "policy_digest"), ("detail", &detail)],
        )
    })?;

    let mmr_root_hex = cbor
        .map_get("mmr_root")
        .and_then(CborValue::as_text)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "mmr_root")],
            )
        })?;
    let mmr_root = decode_fixed_hex::<BLAKE3_LEN>(mmr_root_hex).map_err(|e| {
        let detail = e.localized_message(locale);
        t_fmt_for(
            locale,
            "ovb.manifest.invalid_field",
            &[("field", "mmr_root"), ("detail", &detail)],
        )
    })?;

    let peaks_arr = cbor
        .map_get("mmr_peaks")
        .and_then(CborValue::as_array)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "mmr_peaks")],
            )
        })?;
    let mut mmr_peaks = Vec::with_capacity(peaks_arr.len());
    for (idx, item) in peaks_arr.iter().enumerate() {
        let idx_s = idx.to_string();
        let hex_str = item.as_text().ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.mmr_peak_not_hex",
                &[("index", &idx_s)],
            )
        })?;
        let peak = decode_fixed_hex::<BLAKE3_LEN>(hex_str).map_err(|e| {
            let detail = e.localized_message(locale);
            t_fmt_for(
                locale,
                "ovb.manifest.mmr_peak_invalid",
                &[("index", &idx_s), ("detail", &detail)],
            )
        })?;
        mmr_peaks.push(peak);
    }

    let receipt_count = cbor
        .map_get("receipt_count")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| {
            t_fmt_for(
                locale,
                "ovb.manifest.missing_field",
                &[("field", "receipt_count")],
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
/// present in `trust_root` (fail-closed), using the environment locale.
///
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_with_trust_root_inner(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
) -> OvbVerificationReport {
    verify_ovb_bundle_with_locale_inner(bundle_bytes, trust_root, Locale::from_env())
}

/// Runs the complete 10-phase offline verification pipeline over raw `.ovb` ZIP
/// bytes, optionally enforcing that the manifest's ML-DSA-65 public key is
/// present in `trust_root` (fail-closed), localizing all check labels and
/// diagnostic messages using `locale`.
///
/// Never panics on untrusted or malformed input.
#[must_use]
pub fn verify_ovb_bundle_with_locale_inner(
    bundle_bytes: &[u8],
    trust_root: Option<&TrustRoot>,
    locale: Locale,
) -> OvbVerificationReport {
    let mut metadata = OvbMetadata {
        archive_bytes: bundle_bytes.len(),
        ..OvbMetadata::default()
    };

    // -----------------------------------------------------------------------
    // Phase 1: Parse ZIP (3 checks)
    // -----------------------------------------------------------------------
    let mut p1 = PhaseBuilder::new(1, "zip_parse", locale);
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let archive_size_ok = !bundle_bytes.is_empty() && bundle_bytes.len() <= MAX_OVB_ARCHIVE_BYTES;
    let mut archive_opt = if archive_size_ok {
        match ZipArchive::new(Cursor::new(bundle_bytes)) {
            Ok(arch) => {
                p1.push("1.1", t_for(locale, "ovb.check.1_1.label"), true, None);
                Some(arch)
            }
            Err(err) => {
                let detail = err.to_string();
                p1.push(
                    "1.1",
                    t_for(locale, "ovb.check.1_1.label"),
                    false,
                    Some(t_fmt_for(
                        locale,
                        "ovb.check.1_1.invalid_zip",
                        &[("detail", &detail)],
                    )),
                );
                None
            }
        }
    } else {
        let actual = bundle_bytes.len().to_string();
        let max = MAX_OVB_ARCHIVE_BYTES.to_string();
        p1.push(
            "1.1",
            t_for(locale, "ovb.check.1_1.label"),
            false,
            Some(t_fmt_for(
                locale,
                "ovb.check.1_1.size_out_of_bounds",
                &[("actual", &actual), ("max", &max)],
            )),
        );
        None
    };

    if let Some(ref mut archive) = archive_opt {
        let count = archive.len();
        if count == 0 || count > MAX_OVB_ENTRIES {
            let count_s = count.to_string();
            let max_s = MAX_OVB_ENTRIES.to_string();
            p1.push(
                "1.2",
                t_for(locale, "ovb.check.1_2.label"),
                false,
                Some(t_fmt_for(
                    locale,
                    "ovb.check.1_2.entry_count_out_of_bounds",
                    &[("count", &count_s), ("max", &max_s)],
                )),
            );
        } else {
            let mut total_uncompressed = 0usize;
            let mut limit_err: Option<String> = None;
            for i in 0..count {
                let mut file = match archive.by_index(i) {
                    Ok(f) => f,
                    Err(err) => {
                        let idx_s = i.to_string();
                        let detail = err.to_string();
                        limit_err = Some(t_fmt_for(
                            locale,
                            "ovb.check.1_2.read_entry_error",
                            &[("index", &idx_s), ("detail", &detail)],
                        ));
                        break;
                    }
                };
                if file.is_dir() {
                    continue;
                }
                let name = file.name().to_string();
                if !is_safe_archive_path(&name) {
                    limit_err = Some(t_fmt_for(
                        locale,
                        "ovb.check.1_2.unsafe_path",
                        &[("name", &name)],
                    ));
                    break;
                }
                if entries.contains_key(&name) {
                    limit_err = Some(t_fmt_for(
                        locale,
                        "ovb.check.1_2.duplicate_entry",
                        &[("name", &name)],
                    ));
                    break;
                }
                let mut buf = Vec::new();
                let mut limited = file.by_ref().take((MAX_OVB_ENTRY_BYTES + 1) as u64);
                if let Err(err) = limited.read_to_end(&mut buf) {
                    let detail = err.to_string();
                    limit_err = Some(t_fmt_for(
                        locale,
                        "ovb.check.1_2.decompress_error",
                        &[("name", &name), ("detail", &detail)],
                    ));
                    break;
                }
                if buf.len() > MAX_OVB_ENTRY_BYTES {
                    let max_s = MAX_OVB_ENTRY_BYTES.to_string();
                    limit_err = Some(t_fmt_for(
                        locale,
                        "ovb.check.1_2.entry_too_large",
                        &[("name", &name), ("max", &max_s)],
                    ));
                    break;
                }
                total_uncompressed = total_uncompressed.saturating_add(buf.len());
                if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
                    let max_s = MAX_OVB_TOTAL_UNCOMPRESSED_BYTES.to_string();
                    limit_err = Some(t_fmt_for(
                        locale,
                        "ovb.check.1_2.total_uncompressed_too_large",
                        &[("max", &max_s)],
                    ));
                    break;
                }
                entries.insert(name, buf);
            }
            p1.push(
                "1.2",
                t_for(locale, "ovb.check.1_2.label"),
                limit_err.is_none(),
                limit_err,
            );
        }
    } else {
        p1.push(
            "1.2",
            t_for(locale, "ovb.check.1_2.label"),
            false,
            Some(t_for(locale, "ovb.check.1_2.zip_not_opened").to_string()),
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
    p1.push(
        "1.3",
        t_for(locale, "ovb.check.1_3.label"),
        has_required,
        if has_required {
            None
        } else {
            Some(t_for(locale, "ovb.check.1_3.missing_required").to_string())
        },
    );
    let phase1 = p1.finish();

    // -----------------------------------------------------------------------
    // Phase 2: Manifesto CBOR (4 checks)
    // -----------------------------------------------------------------------
    let mut p2 = PhaseBuilder::new(2, "manifest_cbor", locale);
    let manifest_bytes = entries.get("manifest.cbor").map(Vec::as_slice);
    let manifest_size_ok =
        manifest_bytes.is_some_and(|b| !b.is_empty() && b.len() <= MAX_CBOR_PAYLOAD_BYTES);
    p2.push(
        "2.1",
        t_for(locale, "ovb.check.2_1.label"),
        manifest_size_ok,
        if manifest_size_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.2_1.invalid_size").to_string())
        },
    );

    let manifest_cbor = if let Some(bytes) = manifest_bytes {
        match decode_canonical(bytes) {
            Ok(val) => {
                p2.push("2.2", t_for(locale, "ovb.check.2_2.label"), true, None);
                Some(val)
            }
            Err(err) => {
                p2.push(
                    "2.2",
                    t_for(locale, "ovb.check.2_2.label"),
                    false,
                    Some(err.localized_message(locale)),
                );
                None
            }
        }
    } else {
        p2.push(
            "2.2",
            t_for(locale, "ovb.check.2_2.label"),
            false,
            Some(t_for(locale, "ovb.check.2_2.missing_manifest").to_string()),
        );
        None
    };

    let parsed_manifest = if let Some(ref cbor) = manifest_cbor {
        match parse_manifest_cbor(cbor, locale) {
            Ok(m) => {
                metadata.format_version = Some(m.version);
                metadata.bundle_id = Some(encode_hex(&m.bundle_id));
                metadata.algorithm = Some(format!("{} / BLAKE3", m.algorithm));
                metadata.mmr_root = Some(encode_hex(&m.mmr_root));
                metadata.wasm_digest = Some(encode_hex(&m.wasm_digest));
                metadata.policy_digest = Some(encode_hex(&m.policy_digest));
                p2.push("2.3", t_for(locale, "ovb.check.2_3.label"), true, None);
                Some(m)
            }
            Err(err) => {
                p2.push(
                    "2.3",
                    t_for(locale, "ovb.check.2_3.label"),
                    false,
                    Some(err),
                );
                None
            }
        }
    } else {
        p2.push(
            "2.3",
            t_for(locale, "ovb.check.2_3.label"),
            false,
            Some(t_for(locale, "ovb.check.2_3.manifest_undecoded").to_string()),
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
            p2.push("2.4", t_for(locale, "ovb.check.2_4.label"), true, None);
            true
        } else {
            let files_joined = missing_in_zip.join(", ");
            p2.push(
                "2.4",
                t_for(locale, "ovb.check.2_4.label"),
                false,
                Some(t_fmt_for(
                    locale,
                    "ovb.check.2_4.missing_in_zip",
                    &[("files", &files_joined)],
                )),
            );
            false
        }
    } else {
        p2.push(
            "2.4",
            t_for(locale, "ovb.check.2_4.label"),
            false,
            Some(t_for(locale, "ovb.check.2_4.manifest_unavailable").to_string()),
        );
        false
    };
    let _ = manifest_table_matches;
    let phase2 = p2.finish();

    // -----------------------------------------------------------------------
    // Phase 3: Assinatura ML-DSA-65 (6 checks)
    // -----------------------------------------------------------------------
    let mut p3 = PhaseBuilder::new(3, "mldsa65_signature", locale);
    let sig_bytes = entries.get("manifest.sig").map(Vec::as_slice);

    let alg_ok = parsed_manifest
        .as_ref()
        .is_some_and(|m| m.algorithm == "ML-DSA-65");
    p3.push(
        "3.1",
        t_for(locale, "ovb.check.3_1.label"),
        alg_ok,
        if alg_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.3_1.wrong_algorithm").to_string())
        },
    );

    let parsed_pk = parsed_manifest
        .as_ref()
        .and_then(|m| parse_mldsa65_public_key(&m.signer_public_key).ok());
    let pk_ok = parsed_pk.is_some();
    p3.push(
        "3.2",
        t_for(locale, "ovb.check.3_2.label"),
        pk_ok,
        if pk_ok {
            None
        } else {
            let exp_s = ML_DSA_65_PK_LEN.to_string();
            Some(t_fmt_for(
                locale,
                "ovb.check.3_2.invalid_pk",
                &[("expected", &exp_s)],
            ))
        },
    );

    let sig_len_ok = sig_bytes.is_some_and(|s| s.len() == ML_DSA_65_SIG_LEN);
    p3.push(
        "3.3",
        t_for(locale, "ovb.check.3_3.label"),
        sig_len_ok,
        if sig_len_ok {
            None
        } else {
            let exp_s = ML_DSA_65_SIG_LEN.to_string();
            Some(t_fmt_for(
                locale,
                "ovb.check.3_3.invalid_sig_len",
                &[("expected", &exp_s)],
            ))
        },
    );

    let manifest_msg = manifest_bytes.map(manifest_signing_message);
    p3.push(
        "3.4",
        t_for(locale, "ovb.check.3_4.label"),
        manifest_msg.is_some(),
        if manifest_msg.is_some() {
            None
        } else {
            Some(t_for(locale, "ovb.check.3_4.manifest_unavailable").to_string())
        },
    );

    let sig_verified = match (&parsed_pk, sig_bytes, &manifest_msg) {
        (Some(pk), Some(sig), Some(msg)) => verify_mldsa65_with_parsed_key(msg, sig, pk).is_ok(),
        _ => false,
    };
    p3.push(
        "3.5",
        t_for(locale, "ovb.check.3_5.label"),
        sig_verified,
        if sig_verified {
            None
        } else {
            Some(t_for(locale, "ovb.check.3_5.sig_mismatch").to_string())
        },
    );

    match trust_root {
        Some(tr) => {
            let signer_trusted = parsed_manifest
                .as_ref()
                .is_some_and(|m| tr.contains_ml_dsa_65(&m.signer_public_key));
            p3.push(
                "3.6",
                t_for(locale, "ovb.check.3_6.label"),
                signer_trusted,
                if signer_trusted {
                    None
                } else {
                    Some(t_for(locale, "ovb.check.3_6.untrusted_key").to_string())
                },
            );
        }
        None => {
            p3.push(
                "3.6",
                t_for(locale, "ovb.check.3_6.label"),
                false,
                Some(t_for(locale, "ovb.check.3_6.no_trust_root").to_string()),
            );
        }
    }
    let phase3 = p3.finish();

    // -----------------------------------------------------------------------
    // Phase 4: Bundle ID (BLAKE3) (2 checks)
    // -----------------------------------------------------------------------
    let mut p4 = PhaseBuilder::new(4, "bundle_id", locale);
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
    p4.push(
        "4.1",
        t_for(locale, "ovb.check.4_1.label"),
        computed_bundle_id.is_some(),
        if computed_bundle_id.is_some() {
            None
        } else {
            Some(t_for(locale, "ovb.check.4_1.manifest_unavailable").to_string())
        },
    );

    let bundle_id_matches = match (&parsed_manifest, computed_bundle_id) {
        (Some(m), Some(computed)) => ct_eq_digest(&computed, &m.bundle_id),
        _ => false,
    };
    p4.push(
        "4.2",
        t_for(locale, "ovb.check.4_2.label"),
        bundle_id_matches,
        if bundle_id_matches {
            None
        } else {
            Some(t_for(locale, "ovb.check.4_2.mismatch").to_string())
        },
    );
    let phase4 = p4.finish();

    // -----------------------------------------------------------------------
    // Phase 5: Integridade de arquivos (6 checks)
    // -----------------------------------------------------------------------
    let mut p5 = PhaseBuilder::new(5, "file_integrity", locale);
    let mut digest_cache: BTreeMap<&str, [u8; BLAKE3_LEN]> = BTreeMap::new();
    let mut check_file_digest = |path: &str| -> Result<(), String> {
        let Some(m) = parsed_manifest.as_ref() else {
            return Err(t_for(locale, "ovb.check.5_file.manifest_unavailable").to_string());
        };
        let Some(expected) = m.files.get(path) else {
            return Err(t_fmt_for(
                locale,
                "ovb.check.5_file.undeclared",
                &[("path", path)],
            ));
        };
        let Some((entry_key, bytes)) = entries.get_key_value(path) else {
            return Err(t_fmt_for(
                locale,
                "ovb.check.5_file.missing_in_zip",
                &[("path", path)],
            ));
        };
        let actual = *digest_cache
            .entry(entry_key.as_str())
            .or_insert_with(|| blake3_bytes(bytes));
        if ct_eq_digest(&actual, expected) {
            Ok(())
        } else {
            let exp_hex = encode_hex(expected);
            let act_hex = encode_hex(&actual);
            Err(t_fmt_for(
                locale,
                "ovb.check.5_file.digest_mismatch",
                &[("path", path), ("expected", &exp_hex), ("actual", &act_hex)],
            ))
        }
    };

    let policy_file_res = check_file_digest("policy.cbor");
    p5.push(
        "5.1",
        t_for(locale, "ovb.check.5_1.label"),
        policy_file_res.is_ok(),
        policy_file_res.err(),
    );

    let wasm_file_res = check_file_digest("wasm/verify.wasm");
    p5.push(
        "5.2",
        t_for(locale, "ovb.check.5_2.label"),
        wasm_file_res.is_ok(),
        wasm_file_res.err(),
    );

    let receipts_non_empty =
        !receipt_paths.is_empty() && receipt_paths.iter().all(|p| !entries[p].is_empty());
    p5.push(
        "5.3",
        t_for(locale, "ovb.check.5_3.label"),
        receipts_non_empty,
        if receipts_non_empty {
            None
        } else {
            Some(t_for(locale, "ovb.check.5_3.no_valid_receipts").to_string())
        },
    );

    let mut receipt_mismatches: Vec<String> = Vec::new();
    for path in &receipt_paths {
        if let Err(err) = check_file_digest(path) {
            receipt_mismatches.push(err);
        }
    }
    p5.push(
        "5.4",
        t_for(locale, "ovb.check.5_4.label"),
        receipts_non_empty && receipt_mismatches.is_empty(),
        if !receipts_non_empty {
            Some(t_for(locale, "ovb.check.5_4.no_receipts").to_string())
        } else if receipt_mismatches.is_empty() {
            None
        } else {
            Some(receipt_mismatches.join("; "))
        },
    );

    let undeclared_files: Vec<String> = if let Some(ref m) = parsed_manifest {
        entries
            .keys()
            .filter(|k| {
                k.as_str() != "manifest.cbor"
                    && k.as_str() != "manifest.sig"
                    && !m.files.contains_key(k.as_str())
            })
            .cloned()
            .collect()
    } else {
        vec![t_for(locale, "ovb.check.5_file.manifest_unavailable").to_string()]
    };
    p5.push(
        "5.5",
        t_for(locale, "ovb.check.5_5.label"),
        undeclared_files.is_empty(),
        if undeclared_files.is_empty() {
            None
        } else {
            let files_joined = undeclared_files.join(", ");
            Some(t_fmt_for(
                locale,
                "ovb.check.5_5.undeclared_files",
                &[("files", &files_joined)],
            ))
        },
    );

    let mut extra_file_mismatches: Vec<String> = Vec::new();
    if let Some(ref m) = parsed_manifest {
        for path in m.files.keys() {
            if path != "policy.cbor"
                && path != "wasm/verify.wasm"
                && !(path.starts_with("receipts/") && path.ends_with(".cbor"))
            {
                if let Err(err) = check_file_digest(path) {
                    extra_file_mismatches.push(err);
                }
            }
        }
    }

    let all_files_ok = p5.checks.iter().all(|c| c.ok) && extra_file_mismatches.is_empty();
    p5.push(
        "5.6",
        t_for(locale, "ovb.check.5_6.label"),
        all_files_ok,
        if all_files_ok {
            None
        } else if !extra_file_mismatches.is_empty() {
            Some(extra_file_mismatches.join("; "))
        } else {
            Some(t_for(locale, "ovb.check.5_6.tampering_detected").to_string())
        },
    );
    let phase5 = p5.finish();

    // -----------------------------------------------------------------------
    // Phase 6: Digest WASM fixado (2 checks)
    // -----------------------------------------------------------------------
    let mut p6 = PhaseBuilder::new(6, "wasm_digest", locale);
    let wasm_bytes = entries.get("wasm/verify.wasm").map(Vec::as_slice);
    let wasm_magic_ok = wasm_bytes.is_some_and(|b| b.len() >= 8 && &b[0..4] == b"\0asm");
    p6.push(
        "6.1",
        t_for(locale, "ovb.check.6_1.label"),
        wasm_magic_ok,
        if wasm_magic_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.6_1.invalid_header").to_string())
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
    p6.push(
        "6.2",
        t_for(locale, "ovb.check.6_2.label"),
        wasm_pinned_ok,
        if wasm_pinned_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.6_2.digest_mismatch").to_string())
        },
    );
    let phase6 = p6.finish();

    // -----------------------------------------------------------------------
    // Phase 7: Política de execução (4 checks)
    // -----------------------------------------------------------------------
    let mut p7 = PhaseBuilder::new(7, "execution_policy", locale);
    let policy_bytes = entries.get("policy.cbor").map(Vec::as_slice);
    let policy_cbor = if let Some(bytes) = policy_bytes {
        match decode_canonical(bytes) {
            Ok(val) => {
                p7.push("7.1", t_for(locale, "ovb.check.7_1.label"), true, None);
                Some(val)
            }
            Err(err) => {
                p7.push(
                    "7.1",
                    t_for(locale, "ovb.check.7_1.label"),
                    false,
                    Some(err.localized_message(locale)),
                );
                None
            }
        }
    } else {
        p7.push(
            "7.1",
            t_for(locale, "ovb.check.7_1.label"),
            false,
            Some(t_for(locale, "ovb.check.7_1.missing_policy").to_string()),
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
    p7.push(
        "7.2",
        t_for(locale, "ovb.check.7_2.label"),
        policy_rules.is_some(),
        if policy_rules.is_some() {
            None
        } else {
            Some(t_for(locale, "ovb.check.7_2.missing_rules").to_string())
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
    p7.push(
        "7.3",
        t_for(locale, "ovb.check.7_3.label"),
        policy_digest_ok,
        if policy_digest_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.7_3.digest_mismatch").to_string())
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
    p7.push(
        "7.4",
        t_for(locale, "ovb.check.7_4.label"),
        policy_satisfied,
        if policy_satisfied {
            None
        } else {
            Some(t_for(locale, "ovb.check.7_4.unsatisfied").to_string())
        },
    );
    let phase7 = p7.finish();

    // -----------------------------------------------------------------------
    // Phase 8: Recibos AFiR (1 check per receipt — 12 checks for 12 receipts)
    // -----------------------------------------------------------------------
    let mut p8 = PhaseBuilder::new(8, "afir_receipts", locale);
    let mut receipts_out: Vec<OvbReceiptSummary> = Vec::with_capacity(receipt_paths.len());
    let mut leaf_digests: Vec<[u8; BLAKE3_LEN]> = Vec::with_capacity(receipt_paths.len());

    if receipt_paths.is_empty() {
        p8.push(
            "8.1",
            t_for(locale, "ovb.check.8_1.label"),
            false,
            Some(t_for(locale, "ovb.check.8_1.no_receipts").to_string()),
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

            let padded_idx = format!("{:02}", idx + 1);
            let mut receipt_id =
                t_fmt_for(locale, "ovb.receipt.fallback_id", &[("index", &padded_idx)]);
            let mut err_msg: Option<String> = None;

            match decode_canonical(bytes) {
                Ok(cbor) => {
                    if let Some(id) = cbor.map_get("id").and_then(CborValue::as_text) {
                        receipt_id = id.to_string();
                    }
                    let verify_res: Result<(), String> = (|| {
                        let id =
                            cbor.map_get("id")
                                .and_then(CborValue::as_text)
                                .ok_or_else(|| {
                                    t_fmt_for(
                                        locale,
                                        "ovb.receipt.missing_field",
                                        &[("field", "id")],
                                    )
                                })?;
                        let sequence = cbor
                            .map_get("sequence")
                            .and_then(CborValue::as_u64)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "sequence")],
                                )
                            })?;
                        let event_type = cbor
                            .map_get("event_type")
                            .and_then(CborValue::as_text)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "event_type")],
                                )
                            })?;
                        let amount_minor = cbor
                            .map_get("amount_minor")
                            .and_then(CborValue::as_u64)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "amount_minor")],
                                )
                            })?;
                        let currency = cbor
                            .map_get("currency")
                            .and_then(CborValue::as_text)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "currency")],
                                )
                            })?;
                        let payload_blake3 = cbor
                            .map_get("payload_blake3")
                            .and_then(CborValue::as_bytes)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "payload_blake3")],
                                )
                            })?;
                        let sig = cbor
                            .map_get("signature")
                            .and_then(CborValue::as_bytes)
                            .ok_or_else(|| {
                                t_fmt_for(
                                    locale,
                                    "ovb.receipt.missing_field",
                                    &[("field", "signature")],
                                )
                            })?;
                        if parsed_manifest.is_none() {
                            return Err(t_for(locale, "ovb.receipt.pk_unavailable").to_string());
                        }
                        let pk = parsed_pk.as_ref().ok_or_else(|| {
                            t_fmt_for(
                                locale,
                                "ovb.receipt.invalid_signature",
                                &[("id", id), ("path", path)],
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
                        verify_mldsa65_with_parsed_key(&msg, sig, pk).map_err(|_| {
                            t_fmt_for(
                                locale,
                                "ovb.receipt.invalid_signature",
                                &[("id", id), ("path", path)],
                            )
                        })?;

                        if let Some(exp) = expected_digest {
                            if !ct_eq_digest(&actual_digest, &exp) {
                                return Err(t_fmt_for(
                                    locale,
                                    "ovb.receipt.digest_mismatch",
                                    &[("id", id)],
                                ));
                            }
                        }
                        Ok(())
                    })();

                    if let Err(err) = verify_res {
                        err_msg = Some(err);
                    }
                }
                Err(err) => {
                    let detail = err.localized_message(locale);
                    err_msg = Some(t_fmt_for(
                        locale,
                        "ovb.receipt.invalid_cbor",
                        &[("path", path), ("detail", &detail)],
                    ));
                }
            }

            let ok = err_msg.is_none();
            p8.push(
                format!("8.{}", idx + 1),
                t_fmt_for(
                    locale,
                    "ovb.receipt.label",
                    &[("id", &receipt_id), ("path", path)],
                ),
                ok,
                err_msg.clone(),
            );
            receipts_out.push(OvbReceiptSummary {
                index: idx,
                path: path.clone(),
                receipt_id,
                blake3_hex: actual_hex,
                expected_blake3_hex: expected_hex,
                ok,
                error: err_msg,
            });
        }
    }
    let phase8 = p8.finish();

    // -----------------------------------------------------------------------
    // Phase 9: Prova de consistência MMR (4 checks)
    // -----------------------------------------------------------------------
    let mut p9 = PhaseBuilder::new(9, "mmr_consistency", locale);
    let count_matches = parsed_manifest
        .as_ref()
        .is_some_and(|m| m.receipt_count == leaf_digests.len() as u64 && !leaf_digests.is_empty());
    p9.push(
        "9.1",
        t_for(locale, "ovb.check.9_1.label"),
        count_matches,
        if count_matches {
            None
        } else {
            Some(t_for(locale, "ovb.check.9_1.count_mismatch").to_string())
        },
    );

    let computed_peaks = compute_mmr_peaks(&leaf_digests);
    let computed_root = arkhe_mmr::bag_peaks(leaf_digests.len() as u64, &computed_peaks);
    metadata.computed_mmr_root = Some(encode_hex(&computed_root));
    p9.push(
        "9.2",
        t_for(locale, "ovb.check.9_2.label"),
        !leaf_digests.is_empty() && !computed_peaks.is_empty(),
        if !leaf_digests.is_empty() {
            None
        } else {
            Some(t_for(locale, "ovb.check.9_2.no_leaves").to_string())
        },
    );

    let peaks_ok = parsed_manifest.as_ref().is_some_and(|m| {
        m.mmr_peaks.len() == computed_peaks.len()
            && m.mmr_peaks
                .iter()
                .zip(computed_peaks.iter())
                .all(|(a, b)| ct_eq_digest(a, b))
    });
    p9.push(
        "9.3",
        t_for(locale, "ovb.check.9_3.label"),
        peaks_ok,
        if peaks_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.9_3.peaks_mismatch").to_string())
        },
    );

    let mmr_root_res = match parsed_manifest.as_ref() {
        Some(m) => {
            if peaks_ok && ct_eq_digest(&computed_root, &m.mmr_root) {
                Ok(())
            } else {
                let exp_hex = encode_hex(&m.mmr_root);
                let act_hex = encode_hex(&computed_root);
                Err(t_fmt_for(
                    locale,
                    "ovb.check.9_4.root_mismatch",
                    &[("expected", &exp_hex), ("actual", &act_hex)],
                ))
            }
        }
        None => Err(t_for(locale, "ovb.check.9_4.manifest_unavailable").to_string()),
    };
    p9.push(
        "9.4",
        t_for(locale, "ovb.check.9_4.label"),
        mmr_root_res.is_ok(),
        mmr_root_res.err(),
    );
    let phase9 = p9.finish();

    // -----------------------------------------------------------------------
    // Phase 10: Veredito final (2 checks)
    // -----------------------------------------------------------------------
    let earlier_phases = vec![
        phase1, phase2, phase3, phase4, phase5, phase6, phase7, phase8, phase9,
    ];
    let all_earlier_ok = earlier_phases.iter().all(|p| p.ok);
    let mut p10 = PhaseBuilder::new(10, "final_verdict", locale);
    p10.push(
        "10.1",
        t_for(locale, "ovb.check.10_1.label"),
        all_earlier_ok,
        if all_earlier_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.10_1.earlier_failed").to_string())
        },
    );
    p10.push(
        "10.2",
        t_for(locale, "ovb.check.10_2.label"),
        all_earlier_ok,
        if all_earlier_ok {
            None
        } else {
            Some(t_for(locale, "ovb.check.10_2.rejected").to_string())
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
    let error = phases.iter().find_map(|p| p.error.clone());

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
            "policy.cbor vazio ou acima do limite permitido".to_string(),
        ));
    }
    let cbor = decode_canonical(bytes)?;
    let require_mldsa65 = cbor
        .map_get("require_mldsa65")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb("policy.cbor sem campo booleano 'require_mldsa65'".to_string())
        })?;
    let require_blake3 = cbor
        .map_get("require_blake3")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb("policy.cbor sem campo booleano 'require_blake3'".to_string())
        })?;
    let require_mmr = cbor
        .map_get("require_mmr")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb("policy.cbor sem campo booleano 'require_mmr'".to_string())
        })?;
    let max_receipts = cbor
        .map_get("max_receipts")
        .and_then(CborValue::as_u64)
        .ok_or_else(|| {
            VerifyError::InvalidOvb("policy.cbor sem campo inteiro 'max_receipts'".to_string())
        })?;
    let offline_only = cbor
        .map_get("offline_only")
        .and_then(CborValue::as_bool)
        .ok_or_else(|| {
            VerifyError::InvalidOvb("policy.cbor sem campo booleano 'offline_only'".to_string())
        })?;

    if !require_blake3 || !require_mmr || !offline_only {
        return Err(VerifyError::InvalidOvb(
            "policy.cbor deve exigir BLAKE3, MMR e modo offline_only".to_string(),
        ));
    }
    if (receipt_count as u64) > max_receipts {
        return Err(VerifyError::InvalidOvb(format!(
            "número de recibos ({receipt_count}) excede policy.max_receipts ({max_receipts})"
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
            "nome de artefato inseguro para arquivamento: '{name}'"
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

    build_ovb_bundle_with_signer(&bundle_spec, &pk_bytes, |msg| {
        sign_mldsa65_with_private_key(&sk, msg)
    })
}

/// Monta um pacote `.ovb` v2 com CBOR determinístico, recibos AFiR, prova MMR
/// e artefatos opcionais a partir de [`OvbBundleSpec`], delegando a assinatura
/// criptográfica ML-DSA-65 ao chamador via `sign_fn`.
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
    if spec.receipts.is_empty() || spec.receipts.len() > 128 {
        return Err(VerifyError::InvalidOvb(
            "a especificação deve conter entre 1 e 128 recibos".to_string(),
        ));
    }

    // Valida a chave pública ML-DSA-65 antes de construir o pacote.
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
            "wasm/verify.wasm deve conter um cabeçalho WebAssembly (\\0asm) válido".to_string(),
        ));
    }
    if wasm_artifact.len() > MAX_OVB_ENTRY_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "wasm/verify.wasm excede o limite de {MAX_OVB_ENTRY_BYTES} bytes"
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
            "policy.cbor excede o limite de {MAX_CBOR_PAYLOAD_BYTES} bytes"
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
                    "caminho inseguro no pacote: '{path}'"
                )));
            }
            if content.len() > MAX_OVB_ENTRY_BYTES {
                return Err(VerifyError::InvalidOvb(format!(
                    "entrada '{path}' excede o limite de {MAX_OVB_ENTRY_BYTES} bytes"
                )));
            }
            if files_bytes.contains_key(&path) {
                return Err(VerifyError::InvalidOvb(format!(
                    "entrada duplicada no pacote: '{path}'"
                )));
            }
            total_uncompressed = total_uncompressed.saturating_add(content.len());
            if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
                return Err(VerifyError::InvalidOvb(format!(
                    "tamanho total descomprimido excede {MAX_OVB_TOTAL_UNCOMPRESSED_BYTES} bytes"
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
                "caminho de artefato reservado: '{}'",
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
        let sig = sign_fn(&msg)?;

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
                "recibo '{}' excede o limite CBOR de {MAX_CBOR_PAYLOAD_BYTES} bytes",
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

    // +2 para manifest.cbor e manifest.sig
    if files_bytes.len() + 2 > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(format!(
            "número de entradas ({}) excede o limite de {MAX_OVB_ENTRIES}",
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
            "manifest.cbor excede o limite de {MAX_CBOR_PAYLOAD_BYTES} bytes"
        )));
    }

    let manifest_sig = sign_fn(&manifest_signing_message(&manifest_cbor))?;

    total_uncompressed = total_uncompressed
        .saturating_add(manifest_cbor.len())
        .saturating_add(manifest_sig.len());
    if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "tamanho total descomprimido excede {MAX_OVB_TOTAL_UNCOMPRESSED_BYTES} bytes"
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
            "arquivo ZIP final excede o limite de {MAX_OVB_ARCHIVE_BYTES} bytes"
        )));
    }
    Ok(archive)
}

/// Builds a real, ML-DSA-65 signed, BLAKE3-hashed, deterministic CBOR,
/// MMR-backed `.ovb` v2 ZIP bundle with `receipt_count` receipts.
pub fn build_demo_ovb_bundle(receipt_count: usize, seed: u64) -> Result<Vec<u8>, VerifyError> {
    if receipt_count == 0 || receipt_count > 128 {
        return Err(VerifyError::InvalidOvb(
            "receipt_count deve estar entre 1 e 128".to_string(),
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

    build_ovb_bundle_with_signer(&spec, &pk_bytes, |msg| deterministic_mldsa65_sign(&sk, msg))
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
            "é necessário fornecer ao menos 1 recibo para empacotar o .ovb".to_string(),
        ));
    }

    // 4 entradas fixas: manifest.cbor, manifest.sig, policy.cbor, wasm/verify.wasm
    let total_entries = receipt_payloads.len().saturating_add(4);
    if total_entries > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(format!(
            "número de entradas ({total_entries}) excede MAX_OVB_ENTRIES ({MAX_OVB_ENTRIES})"
        )));
    }

    if policy_cbor.is_empty()
        || policy_cbor.len() > MAX_CBOR_PAYLOAD_BYTES
        || policy_cbor.len() > MAX_OVB_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidOvb(
            "policy.cbor vazio ou acima do limite permitido".to_string(),
        ));
    }
    decode_canonical(policy_cbor)?;

    if wasm_bytes.len() < 8
        || &wasm_bytes[0..4] != b"\0asm"
        || wasm_bytes.len() > MAX_OVB_ENTRY_BYTES
    {
        return Err(VerifyError::InvalidOvb(
            "wasm/verify.wasm inválido ou acima do limite permitido".to_string(),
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
        let sig = deterministic_mldsa65_sign(&sk, &msg)?;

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
                "recibo #{seq} excede MAX_OVB_ENTRY_BYTES ({MAX_OVB_ENTRY_BYTES})"
            )));
        }
        total_uncompressed = total_uncompressed.saturating_add(receipt_cbor.len());
        if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
            return Err(VerifyError::InvalidOvb(format!(
                "tamanho total descomprimido excede MAX_OVB_TOTAL_UNCOMPRESSED_BYTES ({MAX_OVB_TOTAL_UNCOMPRESSED_BYTES})"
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
            "manifest.cbor excede o limite de tamanho permitido".to_string(),
        ));
    }

    let manifest_sig = deterministic_mldsa65_sign(&sk, &manifest_signing_message(&manifest_cbor))?;
    total_uncompressed = total_uncompressed
        .saturating_add(manifest_cbor.len())
        .saturating_add(manifest_sig.len());
    if total_uncompressed > MAX_OVB_TOTAL_UNCOMPRESSED_BYTES {
        return Err(VerifyError::InvalidOvb(format!(
            "tamanho total descomprimido excede MAX_OVB_TOTAL_UNCOMPRESSED_BYTES ({MAX_OVB_TOTAL_UNCOMPRESSED_BYTES})"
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
            "tamanho final do arquivo .ovb ({} bytes) excede MAX_OVB_ARCHIVE_BYTES ({MAX_OVB_ARCHIVE_BYTES})",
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
            "tamanho do pacote fora dos limites".to_string(),
        ));
    }

    let mut archive = ZipArchive::new(Cursor::new(bundle_bytes))
        .map_err(|e| VerifyError::InvalidOvb(format!("ZIP inválido: {e}")))?;
    let count = archive.len();
    if count == 0 || count > MAX_OVB_ENTRIES {
        return Err(VerifyError::InvalidOvb(
            "número de entradas ZIP fora dos limites".to_string(),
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
            return Err(VerifyError::InvalidOvb(format!("caminho inseguro: {name}")));
        }
        let mut buf = Vec::new();
        file.by_ref()
            .take((MAX_OVB_ENTRY_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| VerifyError::InvalidOvb(e.to_string()))?;
        if buf.len() > MAX_OVB_ENTRY_BYTES {
            return Err(VerifyError::InvalidOvb(
                "entrada ZIP excede limite".to_string(),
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
            "nenhum recibo encontrado no pacote".to_string(),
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

    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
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
        assert!(unanchored.phases[2].checks[5]
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("nenhum trust root fornecido"));
        assert!(unanchored
            .error
            .as_deref()
            .unwrap_or("")
            .contains("trust root"));

        // With matching trust root: passes all 10 phases and 44 checks.
        let report = with_locale_env(None, None, || {
            verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_demo))
        });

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
        assert_eq!(
            report.phases[1].checks[1].label,
            "Decodificação CBOR determinística (RFC 8949 §4.2)"
        );
        assert_eq!(
            report.phases[2].checks[3].label,
            "Payload canônico de assinatura com separação de domínio"
        );
        assert_eq!(
            report.phases[3].checks[0].label,
            "Cálculo canônico do Bundle ID (BLAKE3)"
        );
        assert_eq!(
            report.phases[6].checks[0].label,
            "Decodificação CBOR determinística de policy.cbor"
        );
        assert_eq!(report.receipts.len(), 12);
        assert!(report.receipts.iter().all(|r| r.ok));
        assert_eq!(
            report.metadata.algorithm.as_deref(),
            Some("ML-DSA-65 / BLAKE3")
        );
    }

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

    #[test]
    fn ovb_phase_and_check_labels_default_to_pt_br() {
        let bundle = build_demo_ovb_bundle(12, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");

        let report = with_locale_env(None, None, || {
            verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_demo))
        });

        assert!(report.ok, "unexpected failure: {:?}", report.error);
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
        assert_eq!(
            report.phases[1].checks[1].label,
            "Decodificação CBOR determinística (RFC 8949 §4.2)"
        );
        assert_eq!(
            report.phases[2].checks[3].label,
            "Payload canônico de assinatura com separação de domínio"
        );
        assert_eq!(
            report.phases[3].checks[0].label,
            "Cálculo canônico do Bundle ID (BLAKE3)"
        );
        assert_eq!(
            report.phases[6].checks[0].label,
            "Decodificação CBOR determinística de policy.cbor"
        );
    }

    #[test]
    fn ovb_phase_and_check_labels_respect_arkhe_lang_en_us() {
        let bundle = build_demo_ovb_bundle(12, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");

        let report = with_locale_env(Some("en-US"), None, || {
            verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_demo))
        });

        assert!(report.ok, "unexpected failure: {:?}", report.error);
        let expected_labels = [
            ("zip_parse", "1. ZIP archive parsing"),
            ("manifest_cbor", "2. CBOR manifest"),
            ("mldsa65_signature", "3. ML-DSA-65 signature"),
            ("bundle_id", "4. Bundle ID (BLAKE3)"),
            ("file_integrity", "5. File integrity"),
            ("wasm_digest", "6. Pinned runtime digest"),
            ("execution_policy", "7. Execution policy"),
            ("afir_receipts", "8. AFiR Receipts"),
            ("mmr_consistency", "9. MMR consistency proof"),
            ("final_verdict", "10. Final verdict"),
        ];
        for (phase, (expected_key, expected_label)) in
            report.phases.iter().zip(expected_labels.iter())
        {
            assert_eq!(phase.key, *expected_key);
            assert_eq!(phase.label, *expected_label);
        }
        assert_eq!(
            report.phases[1].checks[1].label,
            "Deterministic CBOR decoding (RFC 8949 §4.2)"
        );
        assert_eq!(
            report.phases[2].checks[3].label,
            "Canonical domain-separated signing payload"
        );
        assert_eq!(
            report.phases[3].checks[0].label,
            "Canonical Bundle ID calculation (BLAKE3)"
        );
        assert_eq!(
            report.phases[6].checks[0].label,
            "Deterministic CBOR decoding of policy.cbor"
        );
    }

    #[test]
    fn canonical_phase_label_and_ovb_checks_use_pt_br_without_pt_pt_terms() {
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
        with_locale_env(None, None, || {
            for (key, expected) in expected_labels {
                assert_eq!(canonical_phase_label(key, Locale::PtBr), expected);
            }
            assert_eq!(
                canonical_phase_label("unknown_phase", Locale::PtBr),
                "unknown_phase"
            );
        });

        let bundle = build_demo_ovb_bundle(12, 2026).expect("build demo bundle");
        let (demo_pk, _) = deterministic_mldsa65_keypair(2026);
        let tr_demo =
            TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&demo_pk))).expect("parse demo root");
        let report = with_locale_env(None, None, || {
            verify_ovb_bundle_with_trust_root_inner(&bundle, Some(&tr_demo))
        });

        assert!(report.ok, "unexpected failure: {:?}", report.error);
        for (phase, (expected_key, expected_label)) in
            report.phases.iter().zip(expected_labels.iter())
        {
            assert_eq!(phase.key, *expected_key);
            assert_eq!(phase.label, *expected_label);
            for check in &phase.checks {
                for forbidden in ["ficheiro", "Descodificação", "descodificado", "canónico"] {
                    assert!(
                        !check.label.contains(forbidden),
                        "check {} label contains pt-PT term '{}': {}",
                        check.id,
                        forbidden,
                        check.label
                    );
                    if let Some(detail) = &check.detail {
                        assert!(
                            !detail.contains(forbidden),
                            "check {} detail contains pt-PT term '{}': {}",
                            check.id,
                            forbidden,
                            detail
                        );
                    }
                }
            }
        }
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

        let bundle = build_ovb_bundle_with_signer(&spec, &pk_trusted, |msg| {
            deterministic_mldsa65_sign(&sk_trusted, msg)
        })
        .expect("build custom bundle");

        // Without trust root -> fails closed on check 3.6 with UntrustedSigner verdict.
        let report_no_tr = verify_ovb_bundle_inner(&bundle);
        assert!(!report_no_tr.ok);
        assert_eq!(report_no_tr.verdict_kind, OvbVerdictKind::UntrustedSigner);
        assert!(!report_no_tr.phases[2].ok);
        assert_eq!(report_no_tr.phases[2].total_checks, 6);
        assert!(!report_no_tr.phases[2].checks[5].ok);
        assert!(report_no_tr.phases[2]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("nenhum trust root fornecido"));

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
        assert!(build_ovb_bundle_with_signer(&bad_traversal, &pk, |m| {
            deterministic_mldsa65_sign(&sk, m)
        })
        .is_err());

        let bad_reserved = OvbBundleSpec {
            wasm_bytes: None,
            policy: OvbPolicySpec::default(),
            receipts: vec![base_receipt],
            artifacts: vec![OvbArtifactSpec {
                archive_path: "manifest.cbor".to_string(),
                bytes: vec![1, 2, 3],
            }],
        };
        assert!(build_ovb_bundle_with_signer(&bad_reserved, &pk, |m| {
            deterministic_mldsa65_sign(&sk, m)
        })
        .is_err());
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
            let err = receipt.error.as_deref().unwrap_or("");
            assert!(
                err.contains("assinatura ML-DSA-65 inválida no recibo"),
                "unexpected receipt error: {err}"
            );
            assert!(
                !err.contains("chave pública do manifesto indisponível"),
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
        let large_bundle = build_ovb_bundle_with_signer(&large_spec, &pk, |msg| {
            deterministic_mldsa65_sign(&sk, msg)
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
    fn ovb_diagnostics_localize_to_en_us_pt_br_and_pt_pt() {
        let bundle = build_demo_ovb_bundle(4, 2026).expect("build demo bundle");
        let tampered = tamper_ovb_receipt_byte_inner(&bundle, 1).expect("tamper receipt 2");

        // Unanchored bundle in en-US: check labels, 3.6 detail, and receipt errors are English.
        let en_unanchored = verify_ovb_bundle_with_locale_inner(&bundle, None, Locale::EnUs);
        assert_eq!(en_unanchored.locale, "en-US");
        assert!(!en_unanchored.ok);
        assert_eq!(
            en_unanchored.phases[0].checks[0].label,
            "ZIP structure and archive size"
        );
        assert_eq!(
            en_unanchored.phases[1].checks[1].label,
            "Deterministic CBOR decoding (RFC 8949 §4.2)"
        );
        let en_3_6 = en_unanchored.phases[2]
            .checks
            .iter()
            .find(|c| c.id == "3.6")
            .expect("check 3.6");
        assert!(
            en_3_6
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("untrusted signer: no trust root provided"),
            "unexpected en-US 3.6 detail: {:?}",
            en_3_6.detail
        );
        // Zero Portuguese leakage in en-US check labels and details.
        for phase in &en_unanchored.phases {
            for check in &phase.checks {
                assert!(
                    !check.label.contains("arquivo")
                        && !check.label.contains("ficheiro")
                        && !check.label.contains("assinatura")
                        && !check.label.contains("Descodificação"),
                    "Portuguese leaked in en-US check label {}: {}",
                    check.id,
                    check.label
                );
            }
        }

        // Tampered bundle in en-US: phase 5, 8, 9 diagnostics are English.
        let (pk, _) = deterministic_mldsa65_keypair(2026);
        let tr = TrustRoot::parse(&format!("[\"{}\"]", encode_hex(&pk))).expect("parse root");
        let en_tampered = verify_ovb_bundle_with_locale_inner(&tampered, Some(&tr), Locale::EnUs);
        assert!(!en_tampered.ok);
        assert!(
            en_tampered.phases[4].checks[3]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("computed BLAKE3 digest for"),
            "unexpected en-US 5.4 detail: {:?}",
            en_tampered.phases[4].checks[3].detail
        );
        assert!(
            en_tampered.receipts[1]
                .error
                .as_deref()
                .unwrap_or("")
                .contains("failed ML-DSA-65 signature verification"),
            "unexpected en-US receipt error: {:?}",
            en_tampered.receipts[1].error
        );
        assert!(
            en_tampered.phases[8].checks[3]
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("MMR root"),
            "unexpected en-US 9.4 detail: {:?}",
            en_tampered.phases[8].checks[3].detail
        );

        // pt-BR uses Brazilian orthography ("arquivo", "Decodificação", "canônico").
        let pt_br = verify_ovb_bundle_with_locale_inner(&bundle, Some(&tr), Locale::PtBr);
        assert_eq!(pt_br.locale, "pt-BR");
        assert!(pt_br.ok);
        assert_eq!(
            pt_br.phases[0].checks[0].label,
            "Estrutura ZIP e tamanho do arquivo"
        );
        assert_eq!(
            pt_br.phases[1].checks[1].label,
            "Decodificação CBOR determinística (RFC 8949 §4.2)"
        );

        // pt-PT uses European Portuguese orthography ("ficheiro", "Descodificação", "canónico").
        let pt_pt = verify_ovb_bundle_with_locale_inner(&bundle, Some(&tr), Locale::PtPt);
        assert_eq!(pt_pt.locale, "pt-PT");
        assert!(pt_pt.ok);
        assert_eq!(
            pt_pt.phases[0].checks[0].label,
            "Estrutura ZIP e tamanho do ficheiro"
        );
        assert_eq!(
            pt_pt.phases[1].checks[1].label,
            "Descodificação CBOR determinística (RFC 8949 §4.2)"
        );
    }
}
