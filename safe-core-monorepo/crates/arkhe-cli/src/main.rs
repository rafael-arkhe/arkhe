//! `arkhe` — CLI canónico de verificação offline e pacotes `.ovb` do Arkhe OS.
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
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};

use arkhe_verify::encoding::decode_fixed_hex;
use arkhe_verify::gguf::{
    model_digest_reader, parse_header, verify_model_attestation_reader, HEADER_LEN,
};
use arkhe_verify::sanitize::{sanitize_gguf_reader_with_limits, SanitizeLimits};
use arkhe_verify::{
    blake3_bytes, blake3_hex, build_demo_ovb_bundle, build_ovb_bundle, build_sarif_report,
    pack_ovb_bundle, tamper_ovb_receipt_byte, verify_attestation, verify_ovb_bundle,
    verify_ovb_bundle_with_trust_root, verify_witness_quorum, LocalMlDsa65Signer, OvbArtifactSpec,
    OvbBundleSpec, OvbPolicySpec, OvbReceiptSpec, OvbSigner, OvbVerificationReport,
    SarifBundleOutcome, TrustRoot, WitnessJson, BLAKE3_LEN,
};

const EXIT_OK: u8 = 0;
const EXIT_FAIL: u8 = 1;
const EXIT_INPUT: u8 = 2;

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
    /// Empacota artefatos locais reais em um pacote .ovb v2 assinado com ML-DSA-65
    PackOvb {
        /// Caminho(s) do(s) artefato(s) local(is) a atestar
        #[arg(long = "artifact", required = true, num_args = 1..)]
        artifacts: Vec<PathBuf>,
        /// Caminho da chave privada ML-DSA-65 bruta (4032 bytes)
        #[arg(long = "signing-key")]
        signing_key: PathBuf,
        /// Caminho opcional do arquivo de política CBOR canônica
        #[arg(long = "policy")]
        policy: Option<PathBuf>,
        /// Caminho de saída do arquivo .ovb
        #[arg(short, long)]
        output: PathBuf,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("arkhe: {err:#}");
            ExitCode::from(EXIT_INPUT)
        }
    }
}

fn run(command: Commands) -> Result<ExitCode> {
    match command {
        Commands::VerifyOvb(args) => run_verify_ovb_batch(&args, false),
        Commands::VerifyRelease(args) => run_verify_ovb_batch(&args, false),
        Commands::VerifyCustody(args) => run_verify_ovb_batch(&args, true),
        Commands::InspectOvb { bundle, json } => run_inspect_ovb(&bundle, json),
        Commands::Keygen {
            output_key,
            output_pub,
        } => run_keygen(&output_key, &output_pub),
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
        ),
        Commands::PackOvb {
            artifacts,
            signing_key,
            policy,
            output,
        } => run_pack_ovb(&artifacts, &signing_key, policy.as_deref(), &output),
        Commands::TamperOvb {
            input,
            output,
            receipt,
        } => {
            let bytes = fs::read(&input)
                .with_context(|| format!("não foi possível ler o pacote `{}`", input.display()))?;
            let tampered = tamper_ovb_receipt_byte(&bytes, receipt)
                .map_err(|e| anyhow::anyhow!("falha ao adulterar pacote .ovb: {e}"))?;
            fs::write(&output, &tampered).with_context(|| {
                format!(
                    "não foi possível escrever o pacote adulterado `{}`",
                    output.display()
                )
            })?;
            println!(
                "Pacote .ovb adulterado gravado em {} (1 byte alterado no recibo #{:02})",
                output.display(),
                receipt + 1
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
        } => run_verify_attestation(&attestation, &trust_root, json),
        Commands::VerifyCosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
        } => {
            let subject_bytes = fs::read(&subject).with_context(|| {
                format!("não foi possível ler o subject `{}`", subject.display())
            })?;
            let witnesses_str = fs::read_to_string(&witnesses)
                .with_context(|| format!("não foi possível ler `{}`", witnesses.display()))?;
            let parsed_witnesses: Vec<WitnessJson> = serde_json::from_str(&witnesses_str)
                .with_context(|| format!("JSON inválido em `{}`", witnesses.display()))?;
            let tr_str = fs::read_to_string(&trust_root).with_context(|| {
                format!(
                    "não foi possível ler o trust root `{}`",
                    trust_root.display()
                )
            })?;
            let tr = TrustRoot::parse(&tr_str)
                .map_err(|e| anyhow::anyhow!("trust root inválido: {e}"))?;
            let report = verify_witness_quorum(&subject_bytes, &parsed_witnesses, &tr, threshold);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Quórum de co-assinaturas: {} ({}/{} testemunhas válidas)",
                    if report.ok { "PASS" } else { "FAIL" },
                    report.valid_witnesses,
                    report.required
                );
                if let Some(err) = &report.error {
                    println!("Causa: {err}");
                }
            }
            Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
        }
        Commands::VerifyGguf {
            file,
            manifest,
            trust_root,
            json,
        } => run_verify_gguf(&file, manifest.as_deref(), trust_root.as_deref(), json),
        Commands::InspectGguf { file, json } => run_inspect_gguf(&file, json),
        Commands::Blake3 { file } => {
            let bytes = fs::read(&file)
                .with_context(|| format!("não foi possível ler `{}`", file.display()))?;
            println!("{}  {}", blake3_hex(&bytes), file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        Commands::Sha256 { file } => {
            let mut f = fs::File::open(&file)
                .with_context(|| format!("não foi possível abrir `{}`", file.display()))?;
            let digest = model_digest_reader(BufReader::new(&mut f))
                .with_context(|| format!("não foi possível ler `{}`", file.display()))?;
            println!("{digest}  {}", file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        Commands::Info => {
            println!("Arkhe CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("Núcleo unificado: arkhe-verify (mesmo core Rust de arkhe-verify-wasm)");
            println!("Primitivas: ML-DSA-65 (FIPS 204) · BLAKE3 · CBOR RFC 8949 §4.2 · MMR · OVB v2 · Ed25519/RFC 6962");
            Ok(ExitCode::from(EXIT_OK))
        }
    }
}

fn run_pack_ovb(
    artifacts: &[PathBuf],
    signing_key: &Path,
    policy: Option<&Path>,
    output: &Path,
) -> Result<ExitCode> {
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

    let report = verify_ovb_bundle(&bytes);
    println!(
        "Pacote .ovb empacotado: {} ({} bytes, {} recibos, {}/{} passos verificados)",
        output.display(),
        bytes.len(),
        report.metadata.receipt_count,
        report.passed_checks,
        report.total_checks
    );
    if let Some(id) = &report.metadata.bundle_id {
        println!("Bundle ID: blake3:{id}");
    }
    if let Some(root) = &report.metadata.mmr_root {
        println!("Raiz MMR:  mmr:{root}");
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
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

fn run_keygen(output_key: &Path, output_pub: &Path) -> Result<ExitCode> {
    let signer = LocalMlDsa65Signer::generate()
        .map_err(|e| anyhow::anyhow!("falha ao gerar par de chaves ML-DSA-65: {e}"))?;
    signer
        .save_keypair_files(output_key, output_pub)
        .map_err(|e| anyhow::anyhow!("falha ao gravar par de chaves: {e}"))?;
    let pub_hex = signer.public_key_hex();
    let fingerprint = format!("{}…{}", &pub_hex[..8], &pub_hex[pub_hex.len() - 8..]);
    println!("Par de chaves ML-DSA-65 (FIPS 204) gerado com sucesso:");
    println!("  Chave privada: {}", output_key.display());
    println!("  Chave pública: {}", output_pub.display());
    println!("  Fingerprint:   {fingerprint}");
    Ok(ExitCode::from(EXIT_OK))
}

fn resolve_signer(spec: &str) -> Result<Box<dyn OvbSigner>> {
    if let Some(path_str) = spec.strip_prefix("file:") {
        let signer = LocalMlDsa65Signer::load_from_file(Path::new(path_str))
            .map_err(|e| anyhow::anyhow!("falha ao carregar assinador `{spec}`: {e}"))?;
        return Ok(Box::new(signer));
    }
    if let Some(var_name) = spec.strip_prefix("env:") {
        let val = std::env::var(var_name).with_context(|| {
            format!("variável de ambiente `{var_name}` não definida para --signer")
        })?;
        let signer = LocalMlDsa65Signer::from_pem_or_hex(&val).map_err(|e| {
            anyhow::anyhow!("chave ML-DSA-65 inválida na variável `{var_name}`: {e}")
        })?;
        return Ok(Box::new(signer));
    }
    if let Some(seed_str) = spec.strip_prefix("demo:") {
        let seed: u64 = seed_str
            .parse()
            .with_context(|| format!("semente numérica inválida em `--signer {spec}`"))?;
        return Ok(Box::new(LocalMlDsa65Signer::from_demo_seed(seed)));
    }
    if spec.starts_with("kms:") || spec.starts_with("hsm:") {
        bail!(
            "assinador externo `{spec}` requer integração via biblioteca (`arkhe_verify::ExternalOvbSigner` ou trait `OvbSigner`); use `file:<caminho>` ou `env:<VAR>` na CLI"
        );
    }

    // Caminho direto para arquivo de chave local (ex.: --signer signer.key).
    let signer = LocalMlDsa65Signer::load_from_file(Path::new(spec))
        .map_err(|e| anyhow::anyhow!("falha ao carregar chave em `{spec}`: {e}"))?;
    Ok(Box::new(signer))
}

fn resolve_relative(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

fn default_archive_path_for(path: &Path) -> Result<String> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| anyhow::anyhow!("nome de arquivo inválido para `{}`", path.display()))?;
    Ok(format!("artifacts/{file_name}"))
}

fn build_spec_from_cli(
    manifest_path: Option<&Path>,
    cli_artifacts: &[PathBuf],
) -> Result<OvbBundleSpec> {
    let mut wasm_bytes: Option<Vec<u8>> = None;
    let mut policy = OvbPolicySpec::default();
    let mut artifacts: Vec<OvbArtifactSpec> = Vec::new();
    let mut receipts: Vec<OvbReceiptSpec> = Vec::new();

    if let Some(m_path) = manifest_path {
        let base_dir = m_path.parent().unwrap_or_else(|| Path::new("."));
        let raw = fs::read_to_string(m_path)
            .with_context(|| format!("não foi possível ler o manifesto `{}`", m_path.display()))?;
        let parsed: OvbBuildManifest = serde_json::from_str(&raw)
            .with_context(|| format!("manifesto JSON inválido em `{}`", m_path.display()))?;

        policy = parsed.policy;

        if let Some(wasm_rel) = parsed.wasm {
            let wasm_full = resolve_relative(base_dir, &wasm_rel);
            let bytes = fs::read(&wasm_full).with_context(|| {
                format!(
                    "não foi possível ler o WASM fixado `{}`",
                    wasm_full.display()
                )
            })?;
            wasm_bytes = Some(bytes);
        }

        for entry in parsed.artifacts {
            let (rel_path, archive_path_opt) = match entry {
                ManifestArtifactEntry::PathOnly(p) => (p, None),
                ManifestArtifactEntry::Detailed { path, archive_path } => (path, archive_path),
            };
            let full_path = resolve_relative(base_dir, &rel_path);
            let bytes = fs::read(&full_path).with_context(|| {
                format!("não foi possível ler o artefato `{}`", full_path.display())
            })?;
            let archive_path = match archive_path_opt {
                Some(ap) => ap,
                None => default_archive_path_for(&full_path)?,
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
                decode_fixed_hex::<32>(&hex_digest)
                    .map_err(|e| anyhow::anyhow!("payload_blake3 inválido no recibo `{id}`: {e}"))?
            } else if let Some(art_rel) = r.artifact {
                let art_full = resolve_relative(base_dir, &art_rel);
                let art_bytes = fs::read(&art_full).with_context(|| {
                    format!(
                        "não foi possível ler o artefato `{}` referenciado pelo recibo `{id}`",
                        art_full.display()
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
        let bytes = fs::read(art_path)
            .with_context(|| format!("não foi possível ler o artefato `{}`", art_path.display()))?;
        let archive_path = default_archive_path_for(art_path)?;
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
        bail!("nenhum recibo ou artefato definido no manifesto ou via --artifact");
    }

    Ok(OvbBundleSpec {
        wasm_bytes,
        policy,
        receipts,
        artifacts,
    })
}

fn run_export_ovb(
    output: &Path,
    manifest: Option<&Path>,
    cli_artifacts: &[PathBuf],
    signer_spec: Option<&str>,
    demo: bool,
    receipts: usize,
    seed: u64,
) -> Result<ExitCode> {
    let use_demo =
        demo || (manifest.is_none() && cli_artifacts.is_empty() && signer_spec.is_none());

    let bytes = if use_demo {
        if manifest.is_some() || !cli_artifacts.is_empty() {
            bail!("--demo não pode ser combinado com --manifest ou --artifact");
        }
        build_demo_ovb_bundle(receipts, seed)
            .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?
    } else {
        let spec = build_spec_from_cli(manifest, cli_artifacts)?;
        let signer_str = signer_spec.ok_or_else(|| {
            anyhow::anyhow!(
                "--signer <SPEC> é obrigatório ao exportar com --manifest ou --artifact (ex.: --signer file:key.pem)"
            )
        })?;
        let signer = resolve_signer(signer_str)?;
        build_ovb_bundle(&spec, signer.as_ref())
            .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?
    };

    fs::write(output, &bytes)
        .with_context(|| format!("não foi possível escrever o pacote `{}`", output.display()))?;
    let report = verify_ovb_bundle(&bytes);
    println!(
        "Pacote .ovb exportado: {} ({} bytes, {} recibos, {}/{} passos verificados)",
        output.display(),
        bytes.len(),
        report.metadata.receipt_count,
        report.passed_checks,
        report.total_checks
    );
    if let Some(id) = &report.metadata.bundle_id {
        println!("Bundle ID: blake3:{id}");
    }
    if let Some(root) = &report.metadata.mmr_root {
        println!("Raiz MMR:  mmr:{root}");
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn collect_ovb_paths(inputs: &[PathBuf]) -> Result<(Vec<PathBuf>, bool)> {
    let mut found = BTreeSet::new();
    let mut any_dir = false;

    fn walk_dir(dir: &Path, found: &mut BTreeSet<PathBuf>) -> Result<()> {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .with_context(|| format!("não foi possível listar o diretório `{}`", dir.display()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("erro ao ler entradas de `{}`", dir.display()))?
            .into_iter()
            .map(|e| e.path())
            .collect();
        entries.sort();

        for path in entries {
            if path.is_dir() {
                walk_dir(&path, found)?;
            } else if path.extension().and_then(|e| e.to_str()) == Some("ovb") {
                found.insert(path);
            }
        }
        Ok(())
    }

    for input in inputs {
        if input.is_dir() {
            any_dir = true;
            walk_dir(input, &mut found)?;
        } else {
            found.insert(input.clone());
        }
    }

    if found.is_empty() {
        bail!("nenhum arquivo .ovb encontrado nos caminhos informados");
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

fn run_verify_ovb_batch(args: &VerifyOvbArgs, default_verbose: bool) -> Result<ExitCode> {
    let format = if args.json {
        OutputFormat::Json
    } else {
        args.format
    };
    let verbose = args.verbose || default_verbose;

    let trust_root = match &args.trust_root {
        Some(tr_path) => {
            let tr_str = fs::read_to_string(tr_path).with_context(|| {
                format!("não foi possível ler o trust root `{}`", tr_path.display())
            })?;
            let tr = TrustRoot::parse(&tr_str)
                .map_err(|e| anyhow::anyhow!("trust root inválido: {e}"))?;
            Some(tr)
        }
        None => None,
    };

    let (targets, is_batch) = collect_ovb_paths(&args.bundles)?;

    // Preserva erro de entrada (EXIT_INPUT) quando um único arquivo inexistente é informado.
    if !is_batch && targets.len() == 1 {
        let bundle = &targets[0];
        let bytes = fs::read(bundle)
            .with_context(|| format!("não foi possível ler o pacote `{}`", bundle.display()))?;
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
                print_ovb_report(bundle, &report, verbose);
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
                        VerifiedEntry {
                            index: idx,
                            path: path.clone(),
                            report: None,
                            io_error: Some(format!(
                                "não foi possível ler o pacote `{}`: {err}",
                                path.display()
                            )),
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
        .map_err(|_| anyhow::anyhow!("falha interna ao coletar resultados paralelos"))?;
    entries.sort_by_key(|e| e.index);

    let passed = entries
        .iter()
        .filter(|e| e.report.as_ref().is_some_and(|r| r.ok))
        .count();
    let any_io_error = entries.iter().any(|e| e.io_error.is_some());
    let total = entries.len();
    let failed = total - passed;
    let all_ok = failed == 0 && total > 0;

    match format {
        OutputFormat::Json if args.json && args.format != OutputFormat::Json => {
            for entry in entries {
                if let Some(report) = entry.report {
                    println!("{}", serde_json::to_string(&report)?);
                } else if let Some(io_err) = entry.io_error {
                    eprintln!("arkhe: {io_err}");
                }
            }
        }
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
                    print_ovb_report(&entry.path, report, verbose);
                } else if let Some(io_err) = &entry.io_error {
                    println!("Arkhe — Verificação Offline (.ovb)");
                    println!("Arquivo:   {}", entry.path.display());
                    println!("Veredito:  FAIL · {io_err}");
                }
            }
            println!();
            println!(
                "Resumo em lote: {} · {passed}/{total} pacotes aprovados ({failed} falhas)",
                if all_ok { "PASS" } else { "FAIL" }
            );
        }
    }

    let exit_code = if any_io_error {
        EXIT_INPUT
    } else if all_ok {
        EXIT_OK
    } else {
        EXIT_FAIL
    };
    Ok(ExitCode::from(exit_code))
}

fn run_inspect_ovb(bundle: &Path, json: bool) -> Result<ExitCode> {
    let bytes = fs::read(bundle)
        .with_context(|| format!("não foi possível ler o pacote `{}`", bundle.display()))?;
    let report = verify_ovb_bundle(&bytes);
    if json {
        println!("{}", serde_json::to_string_pretty(&report.metadata)?);
    } else {
        println!("Pacote:      {}", bundle.display());
        println!("Tamanho:     {} bytes", report.metadata.archive_bytes);
        println!(
            "Versão:      {}",
            report
                .metadata
                .format_version
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "desconhecida".to_string())
        );
        println!(
            "Algoritmo:   {}",
            report
                .metadata
                .algorithm
                .as_deref()
                .unwrap_or("desconhecido")
        );
        println!(
            "Bundle ID:   {}",
            report
                .metadata
                .bundle_id
                .as_deref()
                .unwrap_or("indisponível")
        );
        println!(
            "Raiz MMR:    {}",
            report
                .metadata
                .mmr_root
                .as_deref()
                .unwrap_or("indisponível")
        );
        println!("Recibos:     {}", report.metadata.receipt_count);
        println!(
            "Veredito:    {} ({}/{} fases, {}/{} passos)",
            if report.ok { "PASS" } else { "FAIL" },
            report.passed_phases,
            report.total_phases,
            report.passed_checks,
            report.total_checks
        );
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn print_ovb_report(bundle: &Path, report: &OvbVerificationReport, verbose: bool) {
    println!("Arkhe — Verificação Offline (.ovb)");
    println!(
        "Ficheiro:  {} ({} bytes)",
        bundle.display(),
        report.metadata.archive_bytes
    );
    if let Some(id) = &report.metadata.bundle_id {
        println!("Bundle ID: blake3:{id}");
    }
    if let Some(alg) = &report.metadata.algorithm {
        println!("Algoritmo: {alg}");
    }
    if let Some(root) = &report.metadata.mmr_root {
        println!("Raiz MMR:  mmr:{root}");
    }
    println!();
    for phase in &report.phases {
        let mark = if phase.ok { "[PASS]" } else { "[FAIL]" };
        println!(
            "  {mark} {:<32} {}/{}",
            phase.label, phase.passed_checks, phase.total_checks
        );
        if let Some(err) = &phase.error {
            println!("         causa: {err}");
        }
        if verbose {
            for check in &phase.checks {
                let cmark = if check.ok { "ok" } else { "falha" };
                println!("         - [{}] {} {}", cmark, check.id, check.label);
                if let Some(detail) = &check.detail {
                    println!("           {detail}");
                }
            }
        }
    }
    println!();
    println!(
        "Veredito: {} · {}/{} fases ({}/{} passos)",
        if report.ok { "PASS" } else { "FAIL" },
        report.passed_phases,
        report.total_phases,
        report.passed_checks,
        report.total_checks
    );
}

fn run_verify_attestation(attestation: &Path, trust_root: &Path, json: bool) -> Result<ExitCode> {
    let att_json = fs::read_to_string(attestation).with_context(|| {
        format!(
            "não foi possível ler a atestação `{}`",
            attestation.display()
        )
    })?;
    let tr_json = fs::read_to_string(trust_root).with_context(|| {
        format!(
            "não foi possível ler o trust root `{}`",
            trust_root.display()
        )
    })?;
    let tr = TrustRoot::parse(&tr_json).map_err(|e| anyhow::anyhow!("trust root inválido: {e}"))?;
    let report = verify_attestation(&att_json, &tr);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "Atestação: {} (sha256={} assinatura={} inclusão={} quórum={})",
            if report.ok { "PASS" } else { "FAIL" },
            report.sha256,
            report.signature,
            report.inclusion,
            report.quorum
        );
        if let Some(err) = &report.error {
            println!("Causa: {err}");
        }
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn run_verify_gguf(
    file: &Path,
    manifest: Option<&Path>,
    trust_root: Option<&Path>,
    json: bool,
) -> Result<ExitCode> {
    use std::io::{Seek, SeekFrom};

    let mut f = fs::File::open(file)
        .with_context(|| format!("não foi possível abrir `{}`", file.display()))?;
    let file_len = f
        .metadata()
        .with_context(|| format!("não foi possível ler metadados de `{}`", file.display()))?
        .len();

    let limits = SanitizeLimits::default();
    let sanitize = sanitize_gguf_reader_with_limits(BufReader::new(&mut f), file_len, &limits)
        .with_context(|| format!("falha ao sanitizar `{}`", file.display()))?;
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
        let manifest_json = fs::read_to_string(manifest_path).with_context(|| {
            format!(
                "não foi possível ler o manifesto `{}`",
                manifest_path.display()
            )
        })?;
        let tr = match trust_root {
            Some(p) => {
                let s = fs::read_to_string(p).with_context(|| {
                    format!("não foi possível ler o trust root `{}`", p.display())
                })?;
                TrustRoot::parse(&s).map_err(|e| anyhow::anyhow!("trust root inválido: {e}"))?
            }
            None => TrustRoot::default(),
        };
        let report =
            verify_model_attestation_reader(BufReader::new(&mut f), file_len, &manifest_json, &tr)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "GGUF: {} (cabeçalho={} digest={} atestação={})",
                if report.ok { "PASS" } else { "FAIL" },
                report.header.ok,
                report.link.as_ref().is_some_and(|l| l.ok),
                report.attestation.ok
            );
        }
        Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
    } else {
        run_inspect_gguf(file, json)
    }
}

fn run_inspect_gguf(file: &Path, json: bool) -> Result<ExitCode> {
    use std::io::{Read, Seek, SeekFrom};

    let mut f = fs::File::open(file)
        .with_context(|| format!("não foi possível abrir `{}`", file.display()))?;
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
        println!(
            "GGUF: {} (versão={:?}, tensores={:?}, sha256={})",
            if header.ok { "válido" } else { "inválido" },
            header.version,
            header.tensor_count,
            digest
        );
    }
    Ok(ExitCode::from(if header.ok { EXIT_OK } else { EXIT_FAIL }))
}
