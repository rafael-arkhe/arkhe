//! `arkhe` — CLI canônico de verificação offline e pacotes `.ovb` do Arkhe OS.
//!
//! Todos os subcomandos de verificação delegam diretamente em `arkhe-verify`
//! (que por sua vez delega no mesmo core Rust de `arkhe-verify-wasm`),
//! garantindo paridade de veredito entre o terminal e o navegador.

#![deny(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use arkhe_l10n::{t_fmt_for, t_for, Locale};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use arkhe_verify::encoding::decode_fixed_hex;
use arkhe_verify::gguf::{
    model_digest_reader, parse_header, verify_model_attestation_reader, HEADER_LEN,
};
use arkhe_verify::sanitize::{sanitize_gguf_reader_with_limits, SanitizeLimits};
use arkhe_verify::{
    blake3_bytes, blake3_hex, build_demo_ovb_bundle, build_ovb_bundle, build_sarif_report,
    tamper_ovb_receipt_byte, verify_attestation, verify_ovb_bundle,
    verify_ovb_bundle_with_trust_root, verify_witness_quorum, LocalMlDsa65Signer, OvbArtifactSpec,
    OvbBundleSpec, OvbPolicySpec, OvbReceiptSpec, OvbSigner, OvbVerificationReport,
    SarifBundleOutcome, TrustRoot, WitnessJson,
};

const EXIT_OK: u8 = 0;
const EXIT_FAIL: u8 = 1;
const EXIT_INPUT: u8 = 2;

#[derive(Parser, Debug)]
#[command(
    name = "arkhe",
    version,
    about = "Arkhe OS — Verificação offline de pacotes .ovb (ML-DSA-65, BLAKE3, CBOR, MMR), atestações e modelos GGUF"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Args, Debug)]
struct VerifyOvbArgs {
    /// Um ou mais caminhos de pacotes .ovb ou diretórios contendo arquivos .ovb
    #[arg(required = true)]
    bundles: Vec<PathBuf>,
    /// Emite o relatório completo em JSON (alias retrocompatível de --format json)
    #[arg(long)]
    json: bool,
    /// Formato de saída do relatório (text, json ou sarif)
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
    /// Arquivo JSON com o trust root de chaves públicas ML-DSA-65 autorizadas
    #[arg(long = "trust-root")]
    trust_root: Option<PathBuf>,
    /// Número de threads paralelas para verificação em lote (0 = automático)
    #[arg(long, default_value_t = 1)]
    jobs: usize,
    /// Interrompe o lote na primeira falha de verificação
    #[arg(long)]
    fail_fast: bool,
    /// Mostra o detalhe de cada passo individual no modo texto
    #[arg(long)]
    verbose: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verifica um ou mais pacotes OfflineVerificationBundle (.ovb) nas 10 fases canônicas
    VerifyOvb(VerifyOvbArgs),
    /// Inspecciona os metadados criptográficos de um pacote .ovb
    InspectOvb {
        /// Caminho do ficheiro .ovb
        bundle: PathBuf,
        /// Emite a inspecção em JSON
        #[arg(long)]
        json: bool,
    },
    /// Gera um par de chaves ML-DSA-65 (FIPS 204) usando o CSPRNG do sistema
    Keygen {
        /// Caminho de saída da chave privada ML-DSA-65 (PEM)
        #[arg(long = "output-key")]
        output_key: PathBuf,
        /// Caminho de saída da chave pública ML-DSA-65 (hex)
        #[arg(long = "output-pub")]
        output_pub: PathBuf,
    },
    /// Exporta um pacote .ovb v2 assinado com ML-DSA-65, BLAKE3, CBOR determinístico e MMR
    ExportOvb {
        /// Caminho de saída do arquivo .ovb
        #[arg(short, long)]
        output: PathBuf,
        /// Manifesto declarativo JSON (ovb-build.json) listando artefatos, recibos, política e WASM
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Artefato adicional a empacotar e atestar no pacote .ovb (pode ser repetido)
        #[arg(long = "artifact")]
        artifacts: Vec<PathBuf>,
        /// Especificação do assinador (file:<caminho>, <caminho>, env:<VAR> ou demo:<seed>)
        #[arg(long)]
        signer: Option<String>,
        /// Força a geração de um pacote de demonstração sintético
        #[arg(long)]
        demo: bool,
        /// Número de recibos AFiR a incluir no modo demo (1..=128)
        #[arg(long, default_value_t = 12)]
        receipts: usize,
        /// Semente determinística para geração das chaves e recibos no modo demo
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },
    /// Altera deterministicamente 1 byte num recibo de um pacote .ovb (para testes de adulteração)
    TamperOvb {
        /// Pacote .ovb de entrada
        input: PathBuf,
        /// Pacote .ovb adulterado de saída
        #[arg(short, long)]
        output: PathBuf,
        /// Índice 0-based do recibo alvo (por omissão: 3 = recibo #04)
        #[arg(long, default_value_t = 3)]
        receipt: usize,
    },
    /// Verifica um ou mais pacotes de release (.ovb) — alias operacional de verify-ovb
    VerifyRelease(VerifyOvbArgs),
    /// Verifica a cadeia de custódia e os recibos AFiR de um ou mais pacotes .ovb
    VerifyCustody(VerifyOvbArgs),
    /// Verifica uma atestação JSON legada (SHA-256 + Ed25519 + Merkle RFC 6962 + Quórum)
    VerifyAttestation {
        /// Ficheiro JSON da atestação
        attestation: PathBuf,
        /// Ficheiro JSON com o trust root (array de chaves públicas Ed25519 em hex)
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        /// Emite o relatório completo em JSON
        #[arg(long)]
        json: bool,
    },
    /// Verifica um registo de ausência/inclusão assinado contra um trust root
    VerifyAbsence {
        /// Ficheiro JSON da atestação/registo
        attestation: PathBuf,
        /// Ficheiro JSON com o trust root
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        /// Emite o relatório em JSON
        #[arg(long)]
        json: bool,
    },
    /// Verifica co-assinaturas de quórum de testemunhas sobre um subject
    VerifyCosignatures {
        /// Ficheiro JSON com lista de testemunhas [{"public_key_hex","signature_hex"}]
        witnesses: PathBuf,
        /// Ficheiro contendo o subject assinado
        #[arg(long)]
        subject: PathBuf,
        /// Ficheiro JSON com o trust root
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        /// Limiar mínimo de testemunhas distintas (>= 2)
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        /// Emite o relatório em JSON
        #[arg(long)]
        json: bool,
    },
    /// Verifica um ficheiro de modelo GGUF (Gate 0 + cabeçalho + digest + atestação opcional)
    VerifyGguf {
        /// Ficheiro GGUF a verificar
        file: PathBuf,
        /// Manifesto JSON de atestação opcional
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// Ficheiro JSON com o trust root opcional
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        /// Emite o relatório em JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspecciona o cabeçalho e calcula o digest SHA-256 de um ficheiro GGUF
    InspectGguf {
        /// Ficheiro GGUF a inspeccionar
        file: PathBuf,
        /// Emite a inspecção em JSON
        #[arg(long)]
        json: bool,
    },
    /// Calcula o digest BLAKE3 canónico de um ficheiro
    Blake3 {
        /// Ficheiro de entrada
        file: PathBuf,
    },
    /// Calcula o digest SHA-256 de um ficheiro
    Sha256 {
        /// Ficheiro de entrada
        file: PathBuf,
    },
    /// Apresenta a versão e as primitivas criptográficas ativas do verificador
    Info,
}

fn localize_command(mut cmd: clap::Command, locale: Locale) -> clap::Command {
    cmd = cmd.about(t_for(locale, "cli.about"));
    for (sub_name, key) in [
        ("verify-ovb", "cli.cmd.verify_ovb"),
        ("inspect-ovb", "cli.cmd.inspect_ovb"),
        ("keygen", "cli.cmd.keygen"),
        ("export-ovb", "cli.cmd.export_ovb"),
        ("tamper-ovb", "cli.cmd.tamper_ovb"),
        ("verify-release", "cli.cmd.verify_release"),
        ("verify-custody", "cli.cmd.verify_custody"),
        ("verify-attestation", "cli.cmd.verify_attestation"),
        ("verify-absence", "cli.cmd.verify_absence"),
        ("verify-cosignatures", "cli.cmd.verify_cosignatures"),
        ("verify-gguf", "cli.cmd.verify_gguf"),
        ("inspect-gguf", "cli.cmd.inspect_gguf"),
        ("blake3", "cli.cmd.blake3"),
        ("sha256", "cli.cmd.sha256"),
        ("info", "cli.cmd.info"),
    ] {
        cmd = cmd.mut_subcommand(sub_name, |sub| sub.about(t_for(locale, key)));
    }
    cmd
}

fn main() -> ExitCode {
    let locale = Locale::from_env();
    let matches = localize_command(Cli::command(), locale).get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    match run(cli.command, locale) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("arkhe: {err:#}");
            ExitCode::from(EXIT_INPUT)
        }
    }
}

fn run(command: Commands, locale: Locale) -> Result<ExitCode> {
    match command {
        Commands::VerifyOvb(args) => run_verify_ovb_batch(&args, false, locale),
        Commands::VerifyRelease(args) => run_verify_ovb_batch(&args, false, locale),
        Commands::VerifyCustody(args) => run_verify_ovb_batch(&args, true, locale),
        Commands::InspectOvb { bundle, json } => run_inspect_ovb(&bundle, json, locale),
        Commands::Keygen {
            output_key,
            output_pub,
        } => run_keygen(&output_key, &output_pub, locale),
        Commands::ExportOvb {
            output,
            manifest,
            artifacts,
            signer,
            demo,
            receipts,
            seed,
        } => run_export_ovb(
            &output,
            manifest.as_deref(),
            &artifacts,
            signer.as_deref(),
            demo,
            receipts,
            seed,
            locale,
        ),
        Commands::TamperOvb {
            input,
            output,
            receipt,
        } => {
            let input_disp = input.display().to_string();
            let bytes = fs::read(&input).with_context(|| {
                t_fmt_for(locale, "cli.err.read_bundle", &[("path", &input_disp)])
            })?;
            let tampered = tamper_ovb_receipt_byte(&bytes, receipt).map_err(|e| {
                let err = e.to_string();
                anyhow::anyhow!(t_fmt_for(locale, "cli.err.tamper_ovb", &[("error", &err)]))
            })?;
            let output_disp = output.display().to_string();
            fs::write(&output, &tampered).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.write_tampered_bundle",
                    &[("path", &output_disp)],
                )
            })?;
            let receipt_num = format!("{:02}", receipt + 1);
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.tamper_saved",
                    &[("path", &output_disp), ("receipt", &receipt_num)],
                )
            );
            Ok(ExitCode::from(EXIT_OK))
        }
        Commands::VerifyAttestation {
            attestation,
            trust_root,
            json,
        }
        | Commands::VerifyAbsence {
            attestation,
            trust_root,
            json,
        } => run_verify_attestation(&attestation, &trust_root, json, locale),
        Commands::VerifyCosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
        } => {
            let subject_disp = subject.display().to_string();
            let subject_bytes = fs::read(&subject).with_context(|| {
                t_fmt_for(locale, "cli.err.read_subject", &[("path", &subject_disp)])
            })?;
            let witnesses_disp = witnesses.display().to_string();
            let witnesses_str = fs::read_to_string(&witnesses).with_context(|| {
                t_fmt_for(locale, "cli.err.read_file", &[("path", &witnesses_disp)])
            })?;
            let parsed_witnesses: Vec<WitnessJson> = serde_json::from_str(&witnesses_str)
                .with_context(|| {
                    t_fmt_for(locale, "cli.err.invalid_json", &[("path", &witnesses_disp)])
                })?;
            let tr_disp = trust_root.display().to_string();
            let tr_str = fs::read_to_string(&trust_root).with_context(|| {
                t_fmt_for(locale, "cli.err.read_trust_root", &[("path", &tr_disp)])
            })?;
            let tr = TrustRoot::parse(&tr_str).map_err(|e| {
                let err = e.to_string();
                anyhow::anyhow!(t_fmt_for(
                    locale,
                    "cli.err.invalid_trust_root",
                    &[("error", &err)]
                ))
            })?;
            let report = verify_witness_quorum(&subject_bytes, &parsed_witnesses, &tr, threshold);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let status = if report.ok { "PASS" } else { "FAIL" };
                let valid = report.valid_witnesses.to_string();
                let required = report.required.to_string();
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.out.cosign_quorum",
                        &[
                            ("status", status),
                            ("valid", &valid),
                            ("required", &required),
                        ],
                    )
                );
                if let Some(err) = &report.error {
                    println!("{}", t_fmt_for(locale, "cli.out.cause", &[("error", err)]));
                }
            }
            Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
        }
        Commands::VerifyGguf {
            file,
            manifest,
            trust_root,
            json,
        } => run_verify_gguf(
            &file,
            manifest.as_deref(),
            trust_root.as_deref(),
            json,
            locale,
        ),
        Commands::InspectGguf { file, json } => run_inspect_gguf(&file, json, locale),
        Commands::Blake3 { file } => {
            let file_disp = file.display().to_string();
            let bytes = fs::read(&file)
                .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &file_disp)]))?;
            println!("{}  {}", blake3_hex(&bytes), file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        Commands::Sha256 { file } => {
            let file_disp = file.display().to_string();
            let mut f = fs::File::open(&file)
                .with_context(|| t_fmt_for(locale, "cli.err.open_file", &[("path", &file_disp)]))?;
            let digest = model_digest_reader(BufReader::new(&mut f))
                .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", &file_disp)]))?;
            println!("{digest}  {}", file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        Commands::Info => {
            println!("Arkhe CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("{}", t_for(locale, "cli.info.unified_core"));
            println!("{}", t_for(locale, "cli.info.primitives"));
            Ok(ExitCode::from(EXIT_OK))
        }
    }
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

fn run_keygen(output_key: &Path, output_pub: &Path, locale: Locale) -> Result<ExitCode> {
    let signer = LocalMlDsa65Signer::generate().map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.keygen_generate",
            &[("error", &err)]
        ))
    })?;
    signer
        .save_keypair_files(output_key, output_pub)
        .map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(t_fmt_for(locale, "cli.err.keygen_save", &[("error", &err)]))
        })?;
    let pub_hex = signer.public_key_hex();
    let fingerprint = format!("{}…{}", &pub_hex[..8], &pub_hex[pub_hex.len() - 8..]);
    let key_disp = output_key.display().to_string();
    let pub_disp = output_pub.display().to_string();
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
    Ok(ExitCode::from(EXIT_OK))
}

fn resolve_signer(spec: &str, locale: Locale) -> Result<Box<dyn OvbSigner>> {
    if let Some(path_str) = spec.strip_prefix("file:") {
        let signer = LocalMlDsa65Signer::load_from_file(Path::new(path_str)).map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(t_fmt_for(
                locale,
                "cli.err.signer_load",
                &[("spec", spec), ("error", &err)]
            ))
        })?;
        return Ok(Box::new(signer));
    }
    if let Some(var_name) = spec.strip_prefix("env:") {
        let val = std::env::var(var_name).with_context(|| {
            t_fmt_for(locale, "cli.err.signer_env_missing", &[("var", var_name)])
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
    let signer = LocalMlDsa65Signer::load_from_file(Path::new(spec)).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.signer_key_file",
            &[("spec", spec), ("error", &err)]
        ))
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

#[allow(clippy::too_many_arguments)]
fn run_export_ovb(
    output: &Path,
    manifest: Option<&Path>,
    cli_artifacts: &[PathBuf],
    signer_spec: Option<&str>,
    demo: bool,
    receipts: usize,
    seed: u64,
    locale: Locale,
) -> Result<ExitCode> {
    let use_demo =
        demo || (manifest.is_none() && cli_artifacts.is_empty() && signer_spec.is_none());

    let bytes = if use_demo {
        if manifest.is_some() || !cli_artifacts.is_empty() {
            bail!("{}", t_for(locale, "cli.err.demo_conflict"));
        }
        build_demo_ovb_bundle(receipts, seed).map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(t_fmt_for(locale, "cli.err.build_ovb", &[("error", &err)]))
        })?
    } else {
        let spec = build_spec_from_cli(manifest, cli_artifacts, locale)?;
        let signer_str = signer_spec
            .ok_or_else(|| anyhow::anyhow!("{}", t_for(locale, "cli.err.signer_required")))?;
        let signer = resolve_signer(signer_str, locale)?;
        build_ovb_bundle(&spec, signer.as_ref()).map_err(|e| {
            let err = e.to_string();
            anyhow::anyhow!(t_fmt_for(locale, "cli.err.build_ovb", &[("error", &err)]))
        })?
    };

    let output_disp = output.display().to_string();
    fs::write(output, &bytes)
        .with_context(|| t_fmt_for(locale, "cli.err.write_bundle", &[("path", &output_disp)]))?;
    let report = verify_ovb_bundle(&bytes);
    let len_str = bytes.len().to_string();
    let rec_str = report.metadata.receipt_count.to_string();
    let passed_str = report.passed_checks.to_string();
    let total_str = report.total_checks.to_string();
    println!(
        "{}",
        t_fmt_for(
            locale,
            "cli.out.export_summary",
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
        println!("Bundle ID: blake3:{id}");
    }
    if let Some(root) = &report.metadata.mmr_root {
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.mmr_root", &[("root", root)])
        );
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn collect_ovb_paths(inputs: &[PathBuf], locale: Locale) -> Result<(Vec<PathBuf>, bool)> {
    let mut found = BTreeSet::new();
    let mut any_dir = false;

    fn walk_dir(dir: &Path, found: &mut BTreeSet<PathBuf>, locale: Locale) -> Result<()> {
        let dir_disp = dir.display().to_string();
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .with_context(|| t_fmt_for(locale, "cli.err.list_dir", &[("path", &dir_disp)]))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| t_fmt_for(locale, "cli.err.read_dir_entries", &[("path", &dir_disp)]))?
            .into_iter()
            .map(|e| e.path())
            .collect();
        entries.sort();

        for path in entries {
            if path.is_dir() {
                walk_dir(&path, found, locale)?;
            } else if path.extension().and_then(|e| e.to_str()) == Some("ovb") {
                found.insert(path);
            }
        }
        Ok(())
    }

    for input in inputs {
        if input.is_dir() {
            any_dir = true;
            walk_dir(input, &mut found, locale)?;
        } else {
            found.insert(input.clone());
        }
    }

    if found.is_empty() {
        bail!("{}", t_for(locale, "cli.err.no_ovb_found"));
    }

    let is_batch = any_dir || inputs.len() > 1 || found.len() > 1;
    Ok((found.into_iter().collect(), is_batch))
}

#[derive(Debug, Serialize)]
struct BatchItemJson {
    path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<OvbVerificationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct BatchReportJson {
    ok: bool,
    total: usize,
    passed: usize,
    failed: usize,
    results: Vec<BatchItemJson>,
}

struct VerifiedEntry {
    index: usize,
    path: PathBuf,
    report: Option<OvbVerificationReport>,
    io_error: Option<String>,
}

fn run_verify_ovb_batch(
    args: &VerifyOvbArgs,
    default_verbose: bool,
    locale: Locale,
) -> Result<ExitCode> {
    let format = if args.json {
        OutputFormat::Json
    } else {
        args.format
    };
    let verbose = args.verbose || default_verbose;

    let trust_root = match &args.trust_root {
        Some(tr_path) => {
            let tr_disp = tr_path.display().to_string();
            let tr_str = fs::read_to_string(tr_path).with_context(|| {
                t_fmt_for(locale, "cli.err.read_trust_root", &[("path", &tr_disp)])
            })?;
            let tr = TrustRoot::parse(&tr_str).map_err(|e| {
                let err = e.to_string();
                anyhow::anyhow!(t_fmt_for(
                    locale,
                    "cli.err.invalid_trust_root",
                    &[("error", &err)]
                ))
            })?;
            Some(tr)
        }
        None => None,
    };

    let (targets, is_batch) = collect_ovb_paths(&args.bundles, locale)?;

    // Preserva erro de entrada (EXIT_INPUT) quando um único arquivo inexistente é informado.
    if !is_batch && targets.len() == 1 {
        let bundle = &targets[0];
        let bundle_disp = bundle.display().to_string();
        let bytes = fs::read(bundle)
            .with_context(|| t_fmt_for(locale, "cli.err.read_bundle", &[("path", &bundle_disp)]))?;
        let report = verify_ovb_bundle_with_trust_root(&bytes, trust_root.as_ref());
        match format {
            OutputFormat::Json => {
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
            OutputFormat::Sarif => {
                let uri = bundle.to_string_lossy();
                let sarif = build_sarif_report(
                    &[SarifBundleOutcome {
                        uri: &uri,
                        report: Some(&report),
                        io_error: None,
                    }],
                    env!("CARGO_PKG_VERSION"),
                );
                println!("{}", serde_json::to_string_pretty(&sarif)?);
            }
            OutputFormat::Text => {
                print_ovb_report(bundle, &report, verbose, locale);
            }
        }
        return Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }));
    }

    let worker_count = if args.jobs == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    } else {
        args.jobs
    }
    .clamp(1, targets.len());

    let next_idx = AtomicUsize::new(0);
    let stop_flag = AtomicBool::new(false);
    let collected: Mutex<Vec<VerifiedEntry>> = Mutex::new(Vec::with_capacity(targets.len()));

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| loop {
                if args.fail_fast && stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= targets.len() {
                    break;
                }
                let path = &targets[idx];
                let entry = match fs::read(path) {
                    Ok(bytes) => {
                        let report = verify_ovb_bundle_with_trust_root(&bytes, trust_root.as_ref());
                        if !report.ok && args.fail_fast {
                            stop_flag.store(true, Ordering::Release);
                        }
                        VerifiedEntry {
                            index: idx,
                            path: path.clone(),
                            report: Some(report),
                            io_error: None,
                        }
                    }
                    Err(err) => {
                        if args.fail_fast {
                            stop_flag.store(true, Ordering::Release);
                        }
                        let path_disp = path.display().to_string();
                        let msg = t_fmt_for(locale, "cli.err.read_bundle", &[("path", &path_disp)]);
                        VerifiedEntry {
                            index: idx,
                            path: path.clone(),
                            report: None,
                            io_error: Some(format!("{msg}: {err}")),
                        }
                    }
                };
                if let Ok(mut guard) = collected.lock() {
                    guard.push(entry);
                }
            });
        }
    });

    let mut entries = collected
        .into_inner()
        .map_err(|_| anyhow::anyhow!("{}", t_for(locale, "cli.err.parallel_collect")))?;
    entries.sort_by_key(|e| e.index);

    let passed = entries
        .iter()
        .filter(|e| e.report.as_ref().is_some_and(|r| r.ok))
        .count();
    let total = entries.len();
    let failed = total - passed;
    let all_ok = failed == 0 && total > 0;

    match format {
        OutputFormat::Json => {
            let batch = BatchReportJson {
                ok: all_ok,
                total,
                passed,
                failed,
                results: entries
                    .into_iter()
                    .map(|e| BatchItemJson {
                        path: e.path.to_string_lossy().into_owned(),
                        report: e.report,
                        error: e.io_error,
                    })
                    .collect(),
            };
            println!("{}", serde_json::to_string_pretty(&batch)?);
        }
        OutputFormat::Sarif => {
            let uris: Vec<String> = entries
                .iter()
                .map(|e| e.path.to_string_lossy().into_owned())
                .collect();
            let outcomes: Vec<SarifBundleOutcome<'_>> = entries
                .iter()
                .zip(uris.iter())
                .map(|(e, uri)| SarifBundleOutcome {
                    uri: uri.as_str(),
                    report: e.report.as_ref(),
                    io_error: e.io_error.as_deref(),
                })
                .collect();
            let sarif = build_sarif_report(&outcomes, env!("CARGO_PKG_VERSION"));
            println!("{}", serde_json::to_string_pretty(&sarif)?);
        }
        OutputFormat::Text => {
            for (i, entry) in entries.iter().enumerate() {
                if i > 0 {
                    println!("------------------------------------------------------------");
                }
                if let Some(report) = &entry.report {
                    print_ovb_report(&entry.path, report, verbose, locale);
                } else if let Some(io_err) = &entry.io_error {
                    let path_disp = entry.path.display().to_string();
                    println!("{}", t_for(locale, "cli.out.ovb_title"));
                    println!(
                        "{}",
                        t_fmt_for(locale, "cli.out.file_label", &[("path", &path_disp)])
                    );
                    println!(
                        "{}",
                        t_fmt_for(locale, "cli.out.verdict_fail_io", &[("error", io_err)])
                    );
                }
            }
            println!();
            let status = if all_ok { "PASS" } else { "FAIL" };
            let passed_s = passed.to_string();
            let total_s = total.to_string();
            let failed_s = failed.to_string();
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.batch_summary",
                    &[
                        ("status", status),
                        ("passed", &passed_s),
                        ("total", &total_s),
                        ("failed", &failed_s),
                    ],
                )
            );
        }
    }

    Ok(ExitCode::from(if all_ok { EXIT_OK } else { EXIT_FAIL }))
}

fn run_inspect_ovb(bundle: &Path, json: bool, locale: Locale) -> Result<ExitCode> {
    let bundle_disp = bundle.display().to_string();
    let bytes = fs::read(bundle)
        .with_context(|| t_fmt_for(locale, "cli.err.read_bundle", &[("path", &bundle_disp)]))?;
    let report = verify_ovb_bundle(&bytes);
    if json {
        println!("{}", serde_json::to_string_pretty(&report.metadata)?);
    } else {
        let size_s = report.metadata.archive_bytes.to_string();
        let ver_s = report
            .metadata
            .format_version
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| t_for(locale, "cli.out.unknown_f").to_string());
        let alg_s = report
            .metadata
            .algorithm
            .as_deref()
            .unwrap_or_else(|| t_for(locale, "cli.out.unknown_m"));
        let bid_s = report
            .metadata
            .bundle_id
            .as_deref()
            .unwrap_or_else(|| t_for(locale, "cli.out.unavailable"));
        let mmr_s = report
            .metadata
            .mmr_root
            .as_deref()
            .unwrap_or_else(|| t_for(locale, "cli.out.unavailable"));
        let rec_s = report.metadata.receipt_count.to_string();
        let status = if report.ok { "PASS" } else { "FAIL" };
        let pp = report.passed_phases.to_string();
        let tp = report.total_phases.to_string();
        let pc = report.passed_checks.to_string();
        let tc = report.total_checks.to_string();
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_bundle", &[("path", &bundle_disp)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_size", &[("bytes", &size_s)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_version", &[("version", &ver_s)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_algorithm", &[("algorithm", alg_s)])
        );
        println!("Bundle ID:   {bid_s}");
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_mmr", &[("root", mmr_s)])
        );
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.inspect_receipts", &[("count", &rec_s)])
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.inspect_verdict",
                &[
                    ("status", status),
                    ("passed_phases", &pp),
                    ("total_phases", &tp),
                    ("passed_checks", &pc),
                    ("total_checks", &tc),
                ],
            )
        );
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn print_ovb_report(bundle: &Path, report: &OvbVerificationReport, verbose: bool, locale: Locale) {
    let bundle_disp = bundle.display().to_string();
    let size_s = report.metadata.archive_bytes.to_string();
    println!("{}", t_for(locale, "cli.out.ovb_title"));
    println!(
        "{}",
        t_fmt_for(
            locale,
            "cli.out.file_bytes",
            &[("path", &bundle_disp), ("bytes", &size_s)],
        )
    );
    if let Some(id) = &report.metadata.bundle_id {
        println!("Bundle ID: blake3:{id}");
    }
    if let Some(alg) = &report.metadata.algorithm {
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.algorithm", &[("algorithm", alg)])
        );
    }
    if let Some(root) = &report.metadata.mmr_root {
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.mmr_root", &[("root", root)])
        );
    }
    println!();
    for phase in &report.phases {
        let mark = if phase.ok { "[PASS]" } else { "[FAIL]" };
        println!(
            "  {mark} {:<32} {}/{}",
            phase.label, phase.passed_checks, phase.total_checks
        );
        if let Some(err) = &phase.error {
            println!(
                "         {}",
                t_fmt_for(locale, "cli.out.cause_lower", &[("error", err)])
            );
        }
        if verbose {
            for check in &phase.checks {
                let cmark = if check.ok {
                    t_for(locale, "cli.out.check_ok")
                } else {
                    t_for(locale, "cli.out.check_fail")
                };
                println!("         - [{}] {} {}", cmark, check.id, check.label);
                if let Some(detail) = &check.detail {
                    println!("           {detail}");
                }
            }
        }
    }
    println!();
    let status = if report.ok { "PASS" } else { "FAIL" };
    let pp = report.passed_phases.to_string();
    let tp = report.total_phases.to_string();
    let pc = report.passed_checks.to_string();
    let tc = report.total_checks.to_string();
    println!(
        "{}",
        t_fmt_for(
            locale,
            "cli.out.ovb_verdict",
            &[
                ("status", status),
                ("passed_phases", &pp),
                ("total_phases", &tp),
                ("passed_checks", &pc),
                ("total_checks", &tc),
            ],
        )
    );
}

fn run_verify_attestation(
    attestation: &Path,
    trust_root: &Path,
    json: bool,
    locale: Locale,
) -> Result<ExitCode> {
    let att_disp = attestation.display().to_string();
    let att_json = fs::read_to_string(attestation)
        .with_context(|| t_fmt_for(locale, "cli.err.read_attestation", &[("path", &att_disp)]))?;
    let tr_disp = trust_root.display().to_string();
    let tr_json = fs::read_to_string(trust_root)
        .with_context(|| t_fmt_for(locale, "cli.err.read_trust_root", &[("path", &tr_disp)]))?;
    let tr = TrustRoot::parse(&tr_json).map_err(|e| {
        let err = e.to_string();
        anyhow::anyhow!(t_fmt_for(
            locale,
            "cli.err.invalid_trust_root",
            &[("error", &err)]
        ))
    })?;
    let report = verify_attestation(&att_json, &tr);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let status = if report.ok { "PASS" } else { "FAIL" };
        let sha256_s = report.sha256.to_string();
        let sig_s = report.signature.to_string();
        let inc_s = report.inclusion.to_string();
        let quo_s = report.quorum.to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.attestation_summary",
                &[
                    ("status", status),
                    ("sha256", &sha256_s),
                    ("signature", &sig_s),
                    ("inclusion", &inc_s),
                    ("quorum", &quo_s),
                ],
            )
        );
        if let Some(err) = &report.error {
            println!("{}", t_fmt_for(locale, "cli.out.cause", &[("error", err)]));
        }
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn run_verify_gguf(
    file: &Path,
    manifest: Option<&Path>,
    trust_root: Option<&Path>,
    json: bool,
    locale: Locale,
) -> Result<ExitCode> {
    use std::io::{Seek, SeekFrom};

    let file_disp = file.display().to_string();
    let mut f = fs::File::open(file)
        .with_context(|| t_fmt_for(locale, "cli.err.open_file", &[("path", &file_disp)]))?;
    let file_len = f
        .metadata()
        .with_context(|| t_fmt_for(locale, "cli.err.read_metadata", &[("path", &file_disp)]))?
        .len();

    let limits = SanitizeLimits::default();
    let sanitize = sanitize_gguf_reader_with_limits(BufReader::new(&mut f), file_len, &limits)
        .with_context(|| t_fmt_for(locale, "cli.err.sanitize_gguf", &[("path", &file_disp)]))?;
    if !sanitize.ok {
        if json {
            println!("{}", serde_json::to_string_pretty(&sanitize)?);
        } else {
            println!("GGUF Gate 0: FAIL ({:?})", sanitize.rejection);
        }
        return Ok(ExitCode::from(EXIT_FAIL));
    }

    f.seek(SeekFrom::Start(0))?;
    if let Some(manifest_path) = manifest {
        let m_disp = manifest_path.display().to_string();
        let manifest_json = fs::read_to_string(manifest_path)
            .with_context(|| t_fmt_for(locale, "cli.err.read_manifest", &[("path", &m_disp)]))?;
        let tr = match trust_root {
            Some(p) => {
                let p_disp = p.display().to_string();
                let s = fs::read_to_string(p).with_context(|| {
                    t_fmt_for(locale, "cli.err.read_trust_root", &[("path", &p_disp)])
                })?;
                TrustRoot::parse(&s).map_err(|e| {
                    let err = e.to_string();
                    anyhow::anyhow!(t_fmt_for(
                        locale,
                        "cli.err.invalid_trust_root",
                        &[("error", &err)]
                    ))
                })?
            }
            None => TrustRoot::default(),
        };
        let report =
            verify_model_attestation_reader(BufReader::new(&mut f), file_len, &manifest_json, &tr)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            let status = if report.ok { "PASS" } else { "FAIL" };
            let header_s = report.header.ok.to_string();
            let digest_s = report.link.as_ref().is_some_and(|l| l.ok).to_string();
            let att_s = report.attestation.ok.to_string();
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.gguf_summary",
                    &[
                        ("status", status),
                        ("header", &header_s),
                        ("digest", &digest_s),
                        ("attestation", &att_s),
                    ],
                )
            );
        }
        Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
    } else {
        run_inspect_gguf(file, json, locale)
    }
}

fn run_inspect_gguf(file: &Path, json: bool, locale: Locale) -> Result<ExitCode> {
    use std::io::{Read, Seek, SeekFrom};

    let file_disp = file.display().to_string();
    let mut f = fs::File::open(file)
        .with_context(|| t_fmt_for(locale, "cli.err.open_file", &[("path", &file_disp)]))?;
    let mut header_buf = [0u8; HEADER_LEN];
    let n = f.read(&mut header_buf)?;
    let header = parse_header(&header_buf[..n]);
    f.seek(SeekFrom::Start(0))?;
    let digest = model_digest_reader(BufReader::new(&mut f))?;

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": header.ok,
                "header": header,
                "sha256_hex": digest,
            }))?
        );
    } else {
        let status = if header.ok {
            t_for(locale, "cli.out.valid")
        } else {
            t_for(locale, "cli.out.invalid")
        };
        let ver_s = format!("{:?}", header.version);
        let ten_s = format!("{:?}", header.tensor_count);
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.gguf_inspect",
                &[
                    ("status", status),
                    ("version", &ver_s),
                    ("tensors", &ten_s),
                    ("digest", &digest),
                ],
            )
        );
    }
    Ok(ExitCode::from(if header.ok { EXIT_OK } else { EXIT_FAIL }))
}
