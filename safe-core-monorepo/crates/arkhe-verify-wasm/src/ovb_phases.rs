//! Implementação das 10 fases de verificação do pipeline `.ovb` v2 e da
//! finalização/localização do relatório [`OvbVerificationReport`].

use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Cursor, Read};

use arkhe_l10n::Locale;
use arkhe_pqc_core::MlDsa65PublicKey;
#[cfg(feature = "legacy-fips204-context-audit")]
use arkhe_verify_primitives::signature::Fips204Context;
#[cfg(not(target_arch = "wasm32"))]
use zip::ZipArchive;

#[cfg(target_arch = "wasm32")]
use crate::ovb_zip::{MinimalZipArchive, MinimalZipError};

use crate::cbor::{decode_canonical, CborValue, MAX_CBOR_PAYLOAD_BYTES};
use crate::encoding::{encode_hex, TrustRoot, ML_DSA_65_PK_LEN};
use crate::hash::{blake3_bytes, blake3_hex, ct_eq_digest, BLAKE3_LEN};
use crate::l10n::{t_fmt_for, t_for};
use crate::mmr::compute_mmr_peaks;
use crate::ovb::{
    canonical_phase_label, canonical_verify_error, compute_bundle_id, derive_verdict_kind,
    is_safe_archive_path, localize_ovb_diag, manifest_signing_message, parse_manifest_cbor,
    receipt_signing_message, static_check_l10n_key, OvbDiag, OvbMetadata, OvbPhaseReport,
    OvbReceiptSummary, OvbVerificationReport, OvbWarning, ParsedManifest, PhaseBuilder,
    MAX_OVB_ARCHIVE_BYTES, MAX_OVB_ENTRIES, MAX_OVB_ENTRY_BYTES, MAX_OVB_TOTAL_UNCOMPRESSED_BYTES,
};
#[cfg(feature = "legacy-fips204-context-audit")]
use crate::ovb::{LEGACY_AUDIT_REMOVAL_TICKET, LEGACY_AUDIT_SUNSET_DATE, OVB_LEGACY_CONTEXT_USED};
#[cfg(feature = "legacy-fips204-context-audit")]
use crate::pqc::ML_DSA_CONTEXT;
use crate::pqc::{
    parse_mldsa65_public_key, verify_mldsa65_with_parsed_key,
    verify_mldsa65_with_parsed_key_and_context, ContextPolicy, AFIR_RECEIPT_CONTEXT,
    ML_DSA_65_SIG_LEN,
};

/// Saída intermediária da Fase 1 (leitura e limites do arquivo ZIP).
pub(crate) struct Phase1Output {
    pub(crate) report: OvbPhaseReport,
    pub(crate) entries: BTreeMap<String, Vec<u8>>,
    pub(crate) receipt_paths: Vec<String>,
}

/// Saída intermediária da Fase 2 (decodificação e esquema do manifesto CBOR).
pub(crate) struct Phase2Output {
    pub(crate) report: OvbPhaseReport,
    pub(crate) parsed_manifest: Option<ParsedManifest>,
}

/// Saída intermediária da Fase 3 (assinatura ML-DSA-65 e trust root).
pub(crate) struct Phase3Output {
    pub(crate) report: OvbPhaseReport,
    pub(crate) parsed_pk: Option<MlDsa65PublicKey>,
}

/// Saída intermediária da Fase 5 (integridade BLAKE3 de arquivos).
pub(crate) struct Phase5Output<'a> {
    pub(crate) report: OvbPhaseReport,
    pub(crate) digest_cache: BTreeMap<&'a str, [u8; BLAKE3_LEN]>,
}

/// Saída intermediária da Fase 8 (verificação dos recibos AFiR).
pub(crate) struct Phase8Output {
    pub(crate) report: OvbPhaseReport,
    pub(crate) receipts: Vec<OvbReceiptSummary>,
    pub(crate) leaf_digests: Vec<[u8; BLAKE3_LEN]>,
    pub(crate) warnings: Vec<OvbWarning>,
}

/// Fase 1: leitura do arquivo ZIP, limites de tamanho/entradas e caminhos seguros.
pub(crate) fn phase1_zip_parse(bundle_bytes: &[u8], metadata: &mut OvbMetadata) -> Phase1Output {
    // -----------------------------------------------------------------------
    // Phase 1: Parse ZIP (3 checks)
    // -----------------------------------------------------------------------
    let mut p1 = PhaseBuilder::new(1, "zip_parse");
    let mut entries: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    let archive_size_ok = !bundle_bytes.is_empty() && bundle_bytes.len() <= MAX_OVB_ARCHIVE_BYTES;

    #[cfg(target_arch = "wasm32")]
    {
        let archive_opt = if archive_size_ok {
            match MinimalZipArchive::parse(bundle_bytes) {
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

        if let Some(ref archive) = archive_opt {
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
                    let Some(entry) = archive.entry(i) else {
                        limit_err = Some(OvbDiag::with_params(
                            "OVB_ZIP_ENTRY_READ_FAILED",
                            [
                                ("index", i.to_string()),
                                ("reason", "index out of bounds".to_string()),
                            ],
                            format!("Failed to read ZIP entry #{i}: index out of bounds"),
                        ));
                        break;
                    };
                    if entry.is_dir {
                        continue;
                    }
                    let name = entry.name.clone();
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
                    let buf = match archive.read_entry_bytes(entry, MAX_OVB_ENTRY_BYTES) {
                        Ok(b) => b,
                        Err(MinimalZipError::EntryTooLarge) => {
                            limit_err = Some(OvbDiag::with_params(
                                "OVB_ENTRY_TOO_LARGE",
                                [
                                    ("path", name.clone()),
                                    ("max_bytes", MAX_OVB_ENTRY_BYTES.to_string()),
                                ],
                                format!(
                                    "Entry '{name}' exceeds the {MAX_OVB_ENTRY_BYTES} byte limit"
                                ),
                            ));
                            break;
                        }
                        Err(err) => {
                            limit_err = Some(OvbDiag::with_params(
                                "OVB_ENTRY_DECOMPRESS_FAILED",
                                [("path", name.clone()), ("reason", err.to_string())],
                                format!("Failed to decompress '{name}': {err}"),
                            ));
                            break;
                        }
                    };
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
    }

    #[cfg(not(target_arch = "wasm32"))]
    {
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
                    let name = match file.name() {
                        Ok(n) => n.into_owned(),
                        Err(err) => {
                            limit_err = Some(OvbDiag::with_params(
                                "OVB_ZIP_ENTRY_READ_FAILED",
                                [("index", i.to_string()), ("reason", err.to_string())],
                                format!("Failed to read ZIP entry #{i}: {err}"),
                            ));
                            break;
                        }
                    };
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

    Phase1Output {
        report: p1.finish(),
        entries,
        receipt_paths,
    }
}

/// Fase 2: decodificação determinística CBOR do `manifest.cbor` e tabela de arquivos.
pub(crate) fn phase2_manifest_cbor(
    entries: &BTreeMap<String, Vec<u8>>,
    metadata: &mut OvbMetadata,
) -> Phase2Output {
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

    Phase2Output {
        report: p2.finish(),
        parsed_manifest,
    }
}

/// Fase 3: verificação criptográfica ML-DSA-65 do manifesto e autorização no trust root.
pub(crate) fn phase3_mldsa65_signature(
    entries: &BTreeMap<String, Vec<u8>>,
    parsed_manifest: Option<&ParsedManifest>,
    trust_root: Option<&TrustRoot>,
    metadata: &OvbMetadata,
) -> Phase3Output {
    // -----------------------------------------------------------------------
    // Phase 3: ML-DSA-65 Signature (6 checks)
    // -----------------------------------------------------------------------
    let mut p3 = PhaseBuilder::new(3, "mldsa65_signature");
    let manifest_bytes = entries.get("manifest.cbor").map(Vec::as_slice);
    let sig_bytes = entries.get("manifest.sig").map(Vec::as_slice);

    let alg_ok = parsed_manifest.is_some_and(|m| m.algorithm == "ML-DSA-65");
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

    let parsed_pk =
        parsed_manifest.and_then(|m| parse_mldsa65_public_key(&m.signer_public_key).ok());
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
            let signer_trusted =
                parsed_manifest.is_some_and(|m| tr.contains_ml_dsa_65(&m.signer_public_key));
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

    Phase3Output {
        report: p3.finish(),
        parsed_pk,
    }
}

/// Fase 4: cálculo e conferência do Bundle ID canônico (BLAKE3).
pub(crate) fn phase4_bundle_id(parsed_manifest: Option<&ParsedManifest>) -> OvbPhaseReport {
    // -----------------------------------------------------------------------
    // Phase 4: Bundle ID (BLAKE3) (2 checks)
    // -----------------------------------------------------------------------
    let mut p4 = PhaseBuilder::new(4, "bundle_id");
    let computed_bundle_id = parsed_manifest.map(|m| {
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

    let bundle_id_matches = match (parsed_manifest, computed_bundle_id) {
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

    p4.finish()
}

/// Fase 5: integridade BLAKE3 de `policy.cbor`, `wasm/verify.wasm`, recibos e arquivos extras.
pub(crate) fn phase5_file_integrity<'a>(
    entries: &'a BTreeMap<String, Vec<u8>>,
    parsed_manifest: Option<&ParsedManifest>,
    receipt_paths: &[String],
) -> Phase5Output<'a> {
    // -----------------------------------------------------------------------
    // Phase 5: File Integrity (6 checks)
    // -----------------------------------------------------------------------
    let mut p5 = PhaseBuilder::new(5, "file_integrity");
    let mut digest_cache: BTreeMap<&'a str, [u8; BLAKE3_LEN]> = BTreeMap::new();
    let mut check_file_digest = |path: &str| -> Result<(), OvbDiag> {
        let Some(m) = parsed_manifest else {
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
    for path in receipt_paths {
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

    let undeclared_files: Option<Vec<&str>> = parsed_manifest.map(|m| {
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
    if let Some(m) = parsed_manifest {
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

    Phase5Output {
        report: p5.finish(),
        digest_cache,
    }
}

/// Fase 6: cabeçalho WebAssembly e digest BLAKE3 fixado de `wasm/verify.wasm`.
pub(crate) fn phase6_wasm_digest(
    entries: &BTreeMap<String, Vec<u8>>,
    parsed_manifest: Option<&ParsedManifest>,
    digest_cache: &BTreeMap<&str, [u8; BLAKE3_LEN]>,
) -> OvbPhaseReport {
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

    let wasm_pinned_ok = match (parsed_manifest, wasm_bytes) {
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

    p6.finish()
}

/// Fase 7: decodificação e validação das restrições de `policy.cbor`.
pub(crate) fn phase7_execution_policy(
    entries: &BTreeMap<String, Vec<u8>>,
    parsed_manifest: Option<&ParsedManifest>,
    receipt_paths: &[String],
    digest_cache: &BTreeMap<&str, [u8; BLAKE3_LEN]>,
) -> OvbPhaseReport {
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

    let policy_digest_ok = match (parsed_manifest, policy_bytes) {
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

    let policy_satisfied = match (parsed_manifest, policy_rules) {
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

    p7.finish()
}

/// Fase 8: decodificação CBOR e verificação ML-DSA-65/BLAKE3 de cada recibo AFiR.
pub(crate) fn phase8_afir_receipts(
    entries: &BTreeMap<String, Vec<u8>>,
    parsed_manifest: Option<&ParsedManifest>,
    parsed_pk: Option<&MlDsa65PublicKey>,
    receipt_paths: &[String],
    digest_cache: &BTreeMap<&str, [u8; BLAKE3_LEN]>,
    locale: Locale,
    policy: ContextPolicy,
) -> Phase8Output {
    let _ = policy;
    // -----------------------------------------------------------------------
    // Phase 8: AFiR Receipts (1 check per receipt — 12 checks for 12 receipts)
    // -----------------------------------------------------------------------
    let mut p8 = PhaseBuilder::new(8, "afir_receipts");
    let mut receipts_out: Vec<OvbReceiptSummary> = Vec::with_capacity(receipt_paths.len());
    let mut leaf_digests: Vec<[u8; BLAKE3_LEN]> = Vec::with_capacity(receipt_paths.len());
    #[allow(unused_mut)]
    let mut warnings: Vec<OvbWarning> = Vec::new();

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

            let expected_digest = parsed_manifest.and_then(|m| m.files.get(path)).copied();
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
                        let pk = parsed_pk.ok_or_else(|| {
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

    Phase8Output {
        report: p8.finish(),
        receipts: receipts_out,
        leaf_digests,
        warnings,
    }
}

/// Fase 9: prova de consistência MMR (contagem de folhas, picos e raiz BLAKE3).
pub(crate) fn phase9_mmr_consistency(
    parsed_manifest: Option<&ParsedManifest>,
    leaf_digests: &[[u8; BLAKE3_LEN]],
    metadata: &mut OvbMetadata,
) -> OvbPhaseReport {
    // -----------------------------------------------------------------------
    // Phase 9: MMR Consistency Proof (4 checks)
    // -----------------------------------------------------------------------
    let mut p9 = PhaseBuilder::new(9, "mmr_consistency");
    let count_matches = parsed_manifest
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

    let computed_peaks = compute_mmr_peaks(leaf_digests);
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

    let peaks_ok = parsed_manifest.is_some_and(|m| {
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

    let mmr_root_res = match parsed_manifest {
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

    p9.finish()
}

/// Fase 10: consolidação fail-closed do veredito final sobre as fases 1–9.
pub(crate) fn phase10_final_verdict(earlier_phases: Vec<OvbPhaseReport>) -> Vec<OvbPhaseReport> {
    // -----------------------------------------------------------------------
    // Phase 10: Final Verdict (2 checks)
    // -----------------------------------------------------------------------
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
    phases
}

/// Consolida contadores, veredito semântico e localização do relatório final.
pub(crate) fn finalize_ovb_report(
    mut phases: Vec<OvbPhaseReport>,
    metadata: OvbMetadata,
    mut receipts_out: Vec<OvbReceiptSummary>,
    warnings: Vec<OvbWarning>,
    locale: Locale,
) -> OvbVerificationReport {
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
