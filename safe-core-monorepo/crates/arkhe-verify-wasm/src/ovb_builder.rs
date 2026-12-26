//! Construtores, empacotadores ZIP, validação de política customizada e
//! simulação de adulteração em memória para pacotes `.ovb` v2.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};

use arkhe_verify_primitives::signature::Fips204Context;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::cbor::{decode_canonical, encode_canonical, CborValue, MAX_CBOR_PAYLOAD_BYTES};
use crate::encoding::encode_hex;
use crate::error::VerifyError;
use crate::hash::{blake3_bytes, blake3_domain, blake3_hex, BLAKE3_LEN};
use crate::mmr::{compute_mmr_peaks, compute_mmr_root};
use crate::ovb::{
    compute_bundle_id, is_safe_archive_path, manifest_signing_message, receipt_signing_message,
    OvbArtifactSpec, OvbBundleSpec, OvbPolicySpec, OvbReceiptSpec, MAX_OVB_ARCHIVE_BYTES,
    MAX_OVB_ENTRIES, MAX_OVB_ENTRY_BYTES, MAX_OVB_TOTAL_UNCOMPRESSED_BYTES, OVB_FORMAT_VERSION,
};
use crate::pqc::{
    deterministic_mldsa65_keypair, deterministic_mldsa65_sign,
    deterministic_mldsa65_sign_with_context, mldsa65_public_key_bytes, parse_mldsa65_private_key,
    parse_mldsa65_private_key_bytes_or_hex, parse_mldsa65_public_key,
    sign_mldsa65_with_private_key_and_context, AFIR_RECEIPT_CONTEXT, ML_DSA_65_SIG_LEN,
    ML_DSA_CONTEXT,
};

#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use crate::ovb_zip::{crc32_ieee, write_stored_zip};
pub use crate::ovb_zip::{ovb_blake3_hex, tamper_ovb_receipt_byte_inner};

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
pub(crate) fn tamper_ovb_receipt_byte_inner_impl(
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
pub(crate) fn crc32_ieee_impl(data: &[u8]) -> u32 {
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
pub(crate) fn write_stored_zip_impl(
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, VerifyError> {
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
pub(crate) fn ovb_blake3_hex_impl(data: &[u8]) -> String {
    blake3_hex(data)
}
