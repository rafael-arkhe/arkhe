//! Empacotamento, exportação de pacotes `.ovb` e geração de chaves ML-DSA-65.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::{CliError, CliErrorCode, CliExitCode};
use arkhe_verify::encoding::{decode_fixed_hex, encode_hex};
use arkhe_verify::{
    blake3_bytes, build_custom_ovb_bundle, build_demo_ovb_bundle, build_ovb_bundle,
    pack_ovb_bundle, verify_ovb_bundle_with_trust_root, LocalMlDsa65Signer, OvbArtifactInput,
    OvbArtifactSpec, OvbBundleSpec, OvbCustomBundleSpec, OvbPolicySpec, OvbReceiptSpec, OvbSigner,
    TrustRoot, BLAKE3_LEN,
};
use serde::Deserialize;

use crate::cli_args::ExportOvbArgs;
use crate::cli_l10n::{t_fmt_for, t_for};
use crate::emit_json_ok;

/// Cabeçalho mínimo válido de módulo WebAssembly (`\0asm` v1) usado quando
/// nenhum módulo WASM customizado é fornecido ao empacotar `.ovb`.
const DEFAULT_OVB_WASM_HEADER: &[u8] = &[0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

/// Política CBOR canônica padrão (RFC 8949 §4.2) equivalente a:
/// `{ "version": 2, "require_mmr": true, "max_receipts": 256, "offline_only": true, "require_blake3": true, "require_mldsa65": true }`.
const DEFAULT_OVB_POLICY_CBOR: &[u8] = &[
    0xa6, // map(6)
    0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x02, // "version": 2
    0x6b, b'r', b'e', b'q', b'u', b'i', b'r', b'e', b'_', b'm', b'm', b'r',
    0xf5, // "require_mmr": true
    0x6c, b'm', b'a', b'x', b'_', b'r', b'e', b'c', b'e', b'i', b'p', b't', b's', 0x19, 0x01,
    0x00, // "max_receipts": 256
    0x6c, b'o', b'f', b'f', b'l', b'i', b'n', b'e', b'_', b'o', b'n', b'l', b'y',
    0xf5, // "offline_only": true
    0x6e, b'r', b'e', b'q', b'u', b'i', b'r', b'e', b'_', b'b', b'l', b'a', b'k', b'e', b'3',
    0xf5, // "require_blake3": true
    0x6f, b'r', b'e', b'q', b'u', b'i', b'r', b'e', b'_', b'm', b'l', b'd', b's', b'a', b'6', b'5',
    0xf5, // "require_mldsa65": true
];

pub(crate) fn run_pack_ovb(
    artifacts: &[PathBuf],
    signing_key: &Path,
    policy: Option<&Path>,
    output: &Path,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    let sk_bytes = fs::read(signing_key).with_context(|| {
        format!(
            "não foi possível ler a chave de assinatura `{}`",
            signing_key.display()
        )
    })?;

    let policy_owned: Vec<u8> = match policy {
        Some(path) => fs::read(path)
            .with_context(|| format!("não foi possível ler a política `{}`", path.display()))?,
        None => DEFAULT_OVB_POLICY_CBOR.to_vec(),
    };

    let mut receipt_storage: Vec<(String, u64, [u8; BLAKE3_LEN])> =
        Vec::with_capacity(artifacts.len());
    for (idx, artifact_path) in artifacts.iter().enumerate() {
        let data = fs::read(artifact_path).with_context(|| {
            format!(
                "não foi possível ler o artefato `{}`",
                artifact_path.display()
            )
        })?;
        let digest = blake3_bytes(&data);
        let receipt_id = format!("AFIR-{:02}", idx + 1);
        receipt_storage.push((receipt_id, data.len() as u64, digest));
    }

    let receipt_refs: Vec<(&str, &str, u64, &str, [u8; BLAKE3_LEN])> = receipt_storage
        .iter()
        .map(|(id, size, digest)| (id.as_str(), "artifact.attestation", *size, "BYTES", *digest))
        .collect();

    let bytes = pack_ovb_bundle(
        &sk_bytes,
        &receipt_refs,
        &policy_owned,
        DEFAULT_OVB_WASM_HEADER,
    )
    .map_err(|e| anyhow::anyhow!("falha ao empacotar .ovb: {e}"))?;

    fs::write(output, &bytes)
        .with_context(|| format!("não foi possível gravar o pacote `{}`", output.display()))?;

    let signer_pk = LocalMlDsa65Signer::from_pem_or_bytes(&sk_bytes)
        .map_err(|e| anyhow::anyhow!("falha ao derivar chave pública do assinador: {e}"))?
        .public_key_bytes();
    let self_trust_root = trust_root_for_public_key(&signer_pk)?;
    let report = verify_ovb_bundle_with_trust_root(&bytes, Some(&self_trust_root));
    if json {
        emit_json_ok(serde_json::json!({
            "path": output.display().to_string(),
            "bytes": bytes.len(),
            "receipt_count": report.metadata.receipt_count,
            "passed_checks": report.passed_checks,
            "total_checks": report.total_checks,
            "bundle_id": report.metadata.bundle_id,
            "mmr_root": report.metadata.mmr_root,
        }))?;
    } else {
        let output_disp = output.display().to_string();
        let len_str = bytes.len().to_string();
        let rec_str = report.metadata.receipt_count.to_string();
        let passed_str = report.passed_checks.to_string();
        let total_str = report.total_checks.to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.ovb_packed",
                &[
                    ("path", &output_disp),
                    ("bytes", &len_str),
                    ("receipts", &rec_str),
                    ("passed", &passed_str),
                    ("total", &total_str),
                ],
            )
        );
        if let Some(id) = &report.metadata.bundle_id {
            println!("{}", t_fmt_for(locale, "cli.out.bundle_id", &[("id", id)]));
        }
        if let Some(root) = &report.metadata.mmr_root {
            println!(
                "{}",
                t_fmt_for(locale, "cli.out.mmr_root", &[("root", root)])
            );
        }
    }
    Ok(if report.ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    })
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ManifestArtifactEntry {
    PathOnly(PathBuf),
    Detailed {
        path: PathBuf,
        archive_path: Option<String>,
    },
}

#[derive(Debug, Deserialize)]
struct ManifestReceiptEntry {
    id: Option<String>,
    sequence: Option<u64>,
    event_type: Option<String>,
    #[serde(default)]
    amount_minor: u64,
    currency: Option<String>,
    payload_blake3: Option<String>,
    artifact: Option<PathBuf>,
    payload: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OvbBuildManifest {
    wasm: Option<PathBuf>,
    #[serde(default)]
    policy: OvbPolicySpec,
    #[serde(default)]
    artifacts: Vec<ManifestArtifactEntry>,
    #[serde(default)]
    receipts: Vec<ManifestReceiptEntry>,
}

pub(crate) fn run_keygen(
    output_key: &Path,
    output_pub: &Path,
    force: bool,
    json: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    let signer = LocalMlDsa65Signer::generate().map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.keygen_generate",
            &[("error", &err)]
        ))
    })?;
    signer
        .save_keypair_files(output_key, output_pub, force)
        .map_err(|e| {
            let err = e.to_string();
            let rendered = t_fmt_for(locale, "cli.err.keygen_save", &[("error", &err)]);
            let msg = if rendered == "cli.err.keygen_save" || !rendered.contains(&err) {
                format!("falha ao salvar par de chaves: {err}")
            } else {
                rendered
            };
            let code = if !force && (output_key.exists() || output_pub.exists()) {
                CliErrorCode::AlreadyExists
            } else {
                CliErrorCode::IoError
            };
            CliError::new(code, msg)
        })?;
    let pub_hex = signer.public_key_hex();
    let fingerprint = format!("{}…{}", &pub_hex[..8], &pub_hex[pub_hex.len() - 8..]);
    let key_disp = output_key.display().to_string();
    let pub_disp = output_pub.display().to_string();
    if json {
        emit_json_ok(serde_json::json!({
            "output_key": key_disp,
            "output_pub": pub_disp,
            "fingerprint": fingerprint,
        }))?;
    } else {
        println!("{}", t_for(locale, "cli.out.keygen_title"));
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.keygen_priv", &[("path", &key_disp)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.keygen_pub", &[("path", &pub_disp)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.keygen_fp", &[("fp", &fingerprint)])
        );
    }
    Ok(CliExitCode::Ok)
}

fn resolve_signer(spec: &str, locale: Locale) -> Result<Box<dyn OvbSigner>> {
    if let Some(path_str) = spec.strip_prefix("file:") {
        let key_path = Path::new(path_str);
        let signer = LocalMlDsa65Signer::load_from_file(key_path).map_err(|e| {
            let err = e.to_string();
            let msg = t_fmt_for(
                locale,
                "cli.err.signer_load",
                &[("spec", spec), ("error", &err)],
            );
            let code = if !key_path.exists() {
                CliErrorCode::FileNotFound
            } else {
                CliErrorCode::InvalidInput
            };
            CliError::new(code, msg)
        })?;
        return Ok(Box::new(signer));
    }
    if let Some(var_name) = spec.strip_prefix("env:") {
        let val = std::env::var(var_name).map_err(|_| {
            CliError::new(
                CliErrorCode::EnvironmentError,
                t_fmt_for(locale, "cli.err.signer_env_missing", &[("var", var_name)]),
            )
        })?;
        let signer = LocalMlDsa65Signer::from_pem_or_hex(&val).map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(t_fmt_for(
                locale,
                "cli.err.signer_env_invalid",
                &[("var", var_name), ("error", &err)]
            ))
        })?;
        return Ok(Box::new(signer));
    }
    if let Some(seed_str) = spec.strip_prefix("demo:") {
        let seed: u64 = seed_str
            .parse()
            .with_context(|| t_fmt_for(locale, "cli.err.signer_seed_invalid", &[("spec", spec)]))?;
        return Ok(Box::new(LocalMlDsa65Signer::from_demo_seed(seed)));
    }
    if spec.starts_with("kms:") || spec.starts_with("hsm:") {
        bail!(
            "{}",
            t_fmt_for(locale, "cli.err.signer_external", &[("spec", spec)])
        );
    }

    // Caminho direto para arquivo de chave local (ex.: --signer signer.key).
    let key_path = Path::new(spec);
    let signer = LocalMlDsa65Signer::load_from_file(key_path).map_err(|e| {
        let err = e.to_string();
        let msg = t_fmt_for(
            locale,
            "cli.err.signer_key_file",
            &[("spec", spec), ("error", &err)],
        );
        let code = if !key_path.exists() {
            CliErrorCode::FileNotFound
        } else {
            CliErrorCode::InvalidInput
        };
        CliError::new(code, msg)
    })?;
    Ok(Box::new(signer))
}

fn resolve_relative(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn default_archive_path_for(path: &Path, locale: Locale) -> Result<String> {
    let path_disp = path.display().to_string();
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.invalid_filename",
            &[("path", &path_disp)]
        ))
    })?;
    Ok(format!("artifacts/{file_name}"))
}

fn build_spec_from_cli(
    manifest_path: Option<&Path>,
    cli_artifacts: &[PathBuf],
    locale: Locale,
) -> Result<OvbBundleSpec> {
    let mut wasm_bytes: Option<Vec<u8>> = None;
    let mut policy = OvbPolicySpec::default();
    let mut artifacts: Vec<OvbArtifactSpec> = Vec::new();
    let mut receipts: Vec<OvbReceiptSpec> = Vec::new();

    if let Some(m_path) = manifest_path {
        let base_dir = m_path.parent().unwrap_or_else(|| Path::new("."));
        let m_disp = m_path.display().to_string();
        let raw = fs::read_to_string(m_path)
            .with_context(|| t_fmt_for(locale, "cli.err.read_manifest", &[("path", &m_disp)]))?;
        let parsed: OvbBuildManifest = serde_json::from_str(&raw)
            .with_context(|| t_fmt_for(locale, "cli.err.invalid_manifest", &[("path", &m_disp)]))?;

        policy = parsed.policy;

        if let Some(wasm_rel) = parsed.wasm {
            let wasm_full = resolve_relative(base_dir, &wasm_rel);
            let wasm_disp = wasm_full.display().to_string();
            let bytes = fs::read(&wasm_full)
                .with_context(|| t_fmt_for(locale, "cli.err.read_wasm", &[("path", &wasm_disp)]))?;
            wasm_bytes = Some(bytes);
        }

        for entry in parsed.artifacts {
            let (rel_path, archive_path_opt) = match entry {
                ManifestArtifactEntry::PathOnly(p) => (p, None),
                ManifestArtifactEntry::Detailed { path, archive_path } => (path, archive_path),
            };
            let full_path = resolve_relative(base_dir, &rel_path);
            let full_disp = full_path.display().to_string();
            let bytes = fs::read(&full_path).with_context(|| {
                t_fmt_for(locale, "cli.err.read_artifact", &[("path", &full_disp)])
            })?;
            let archive_path = match archive_path_opt {
                Some(ap) => ap,
                None => default_archive_path_for(&full_path, locale)?,
            };
            artifacts.push(OvbArtifactSpec {
                archive_path,
                bytes,
            });
        }

        for (idx, r) in parsed.receipts.into_iter().enumerate() {
            let seq = r.sequence.unwrap_or((idx + 1) as u64);
            let id = r.id.unwrap_or_else(|| format!("AFIR-{seq:02}"));
            let event_type = r
                .event_type
                .unwrap_or_else(|| "release.artifact".to_string());
            let currency = r.currency.unwrap_or_else(|| "N/A".to_string());

            let payload_blake3 = if let Some(hex_digest) = r.payload_blake3 {
                decode_fixed_hex::<32>(&hex_digest).map_err(|e| {
                    let err = e.to_string();
                    anyhow::anyhow!(t_fmt_for(
                        locale,
                        "cli.err.invalid_receipt_blake3",
                        &[("id", &id), ("error", &err)]
                    ))
                })?
            } else if let Some(art_rel) = r.artifact {
                let art_full = resolve_relative(base_dir, &art_rel);
                let art_disp = art_full.display().to_string();
                let art_bytes = fs::read(&art_full).with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.read_receipt_artifact",
                        &[("path", &art_disp), ("id", &id)],
                    )
                })?;
                blake3_bytes(&art_bytes)
            } else if let Some(payload_text) = r.payload {
                blake3_bytes(payload_text.as_bytes())
            } else {
                blake3_bytes(format!("{id}:{seq}:{event_type}").as_bytes())
            };

            receipts.push(OvbReceiptSpec {
                id,
                sequence: seq,
                event_type,
                amount_minor: r.amount_minor,
                currency,
                payload_blake3,
            });
        }
    }

    for art_path in cli_artifacts {
        let art_disp = art_path.display().to_string();
        let bytes = fs::read(art_path)
            .with_context(|| t_fmt_for(locale, "cli.err.read_artifact", &[("path", &art_disp)]))?;
        let archive_path = default_archive_path_for(art_path, locale)?;
        artifacts.push(OvbArtifactSpec {
            archive_path,
            bytes,
        });
    }

    if receipts.is_empty() && !artifacts.is_empty() {
        for (idx, art) in artifacts.iter().enumerate() {
            let seq = (idx + 1) as u64;
            receipts.push(OvbReceiptSpec {
                id: format!("AFIR-{seq:02}"),
                sequence: seq,
                event_type: "release.artifact".to_string(),
                amount_minor: 0,
                currency: "N/A".to_string(),
                payload_blake3: blake3_bytes(&art.bytes),
            });
        }
    }

    if receipts.is_empty() {
        bail!("{}", t_for(locale, "cli.err.no_receipts_or_artifacts"));
    }

    Ok(OvbBundleSpec {
        wasm_bytes,
        policy,
        receipts,
        artifacts,
    })
}

pub(crate) fn run_export_ovb(args: &ExportOvbArgs, locale: Locale) -> Result<CliExitCode> {
    let output = args.output.as_path();
    let manifest = args.manifest.as_deref();
    let cli_artifacts = args.artifacts.as_slice();
    let signer_spec = args.signer.as_deref();
    let signing_key = args.signing_key.as_deref();
    let policy = args.policy.as_deref();
    let wasm = args.wasm.as_deref();
    let embed_artifacts = args.embed_artifacts;
    let demo = args.demo;
    let receipts = args.receipts;
    let seed = args.seed;

    let has_custom_flags = manifest.is_some()
        || !cli_artifacts.is_empty()
        || signer_spec.is_some()
        || signing_key.is_some()
        || policy.is_some()
        || wasm.is_some()
        || embed_artifacts;

    if demo && has_custom_flags {
        bail!(
            "--demo não pode ser combinado com --manifest, --artifact, --signer, --signing-key, --policy, --wasm ou --embed-artifacts"
        );
    }

    if signer_spec.is_some() && signing_key.is_some() {
        bail!("--signer e --signing-key não podem ser usados simultaneamente");
    }

    let (bytes, self_trust_root) = if !has_custom_flags {
        let bytes = build_demo_ovb_bundle(receipts, seed)
            .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?;
        let demo_pk = LocalMlDsa65Signer::from_demo_seed(seed).public_key_bytes();
        (bytes, trust_root_for_public_key(&demo_pk)?)
    } else if manifest.is_none()
        && signer_spec.is_none()
        && (signing_key.is_some() || policy.is_some() || wasm.is_some() || embed_artifacts)
    {
        if cli_artifacts.is_empty() {
            bail!("pelo menos um --artifact é obrigatório ao exportar um pacote personalizado");
        }
        let key_path = signing_key.ok_or_else(|| {
            anyhow::anyhow!(
                "--signing-key (ou --signer) é obrigatório quando --artifact é informado"
            )
        })?;
        let signing_key_bytes = fs::read(key_path).with_context(|| {
            format!(
                "não foi possível ler a chave de assinatura `{}`",
                key_path.display()
            )
        })?;

        let mut artifact_inputs = Vec::with_capacity(cli_artifacts.len());
        for path in cli_artifacts {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "nome de arquivo inválido para artefato `{}`",
                        path.display()
                    )
                })?
                .to_string();
            let artifact_bytes = fs::read(path)
                .with_context(|| format!("não foi possível ler o artefato `{}`", path.display()))?;
            artifact_inputs.push(OvbArtifactInput {
                name,
                bytes: artifact_bytes,
            });
        }

        let policy_cbor =
            match policy {
                Some(p) => Some(fs::read(p).with_context(|| {
                    format!("não foi possível ler a política `{}`", p.display())
                })?),
                None => None,
            };

        let wasm_bytes = match wasm {
            Some(w) => Some(fs::read(w).with_context(|| {
                format!("não foi possível ler o binário WASM `{}`", w.display())
            })?),
            None => None,
        };

        let signer_pk = LocalMlDsa65Signer::from_pem_or_bytes(&signing_key_bytes)
            .map_err(|e| anyhow::anyhow!("falha ao derivar chave pública do assinador: {e}"))?
            .public_key_bytes();
        let spec = OvbCustomBundleSpec {
            signing_key_bytes,
            artifacts: artifact_inputs,
            receipts: Vec::new(),
            embed_artifacts,
            policy_cbor,
            wasm_bytes,
        };
        let bytes = build_custom_ovb_bundle(&spec)
            .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?;
        (bytes, trust_root_for_public_key(&signer_pk)?)
    } else {
        let mut spec = build_spec_from_cli(manifest, cli_artifacts, locale)?;
        if let Some(w) = wasm {
            spec.wasm_bytes = Some(fs::read(w).with_context(|| {
                format!("não foi possível ler o binário WASM `{}`", w.display())
            })?);
        }
        let signer_str = signer_spec.ok_or_else(|| {
            anyhow::anyhow!(
                "--signer <SPEC> ou --signing-key <PATH> é obrigatório ao exportar com --manifest ou --artifact"
            )
        })?;
        let signer = resolve_signer(signer_str, locale)?;
        let signer_pk = signer.public_key_bytes();
        let bytes = build_ovb_bundle(&spec, signer.as_ref())
            .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?;
        (bytes, trust_root_for_public_key(&signer_pk)?)
    };

    let output_disp = output.display().to_string();
    fs::write(output, &bytes)
        .with_context(|| t_fmt_for(locale, "cli.err.write_bundle", &[("path", &output_disp)]))?;
    let report = verify_ovb_bundle_with_trust_root(&bytes, Some(&self_trust_root));
    if args.json {
        emit_json_ok(serde_json::json!({
            "path": output_disp,
            "bytes": bytes.len(),
            "receipt_count": report.metadata.receipt_count,
            "passed_checks": report.passed_checks,
            "total_checks": report.total_checks,
            "bundle_id": report.metadata.bundle_id,
            "mmr_root": report.metadata.mmr_root,
        }))?;
    } else {
        let len_str = bytes.len().to_string();
        let rec_str = report.metadata.receipt_count.to_string();
        let passed_str = report.passed_checks.to_string();
        let total_str = report.total_checks.to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.ovb_exported",
                &[
                    ("path", &output_disp),
                    ("bytes", &len_str),
                    ("receipts", &rec_str),
                    ("passed", &passed_str),
                    ("total", &total_str),
                ],
            )
        );
        if let Some(id) = &report.metadata.bundle_id {
            println!("{}", t_fmt_for(locale, "cli.out.bundle_id", &[("id", id)]));
        }
        if let Some(root) = &report.metadata.mmr_root {
            println!(
                "{}",
                t_fmt_for(locale, "cli.out.mmr_root", &[("root", root)])
            );
        }
    }
    Ok(if report.ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    })
}

fn trust_root_for_public_key(pk: &[u8]) -> Result<TrustRoot> {
    let json = format!("[\"{}\"]", encode_hex(pk));
    TrustRoot::parse(&json)
        .map_err(|e| anyhow::anyhow!("falha ao construir raiz de confiança do assinador: {e}"))
}
