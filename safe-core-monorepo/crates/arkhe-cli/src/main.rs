//! `arkhe` — CLI canónico de verificação offline e pacotes `.ovb` do Arkhe OS.
//!
//! Todos os subcomandos de verificação delegam diretamente em `arkhe-verify`
//! (que por sua vez delega no mesmo core Rust de `arkhe-verify-wasm`),
//! garantindo paridade de veredito entre o terminal e o navegador.

#![deny(unsafe_code)]

use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use arkhe_verify::gguf::{
    model_digest_reader, parse_header, verify_model_attestation_reader, HEADER_LEN,
};
use arkhe_verify::sanitize::{sanitize_gguf_reader_with_limits, SanitizeLimits};
use arkhe_verify::{
    blake3_hex, build_demo_ovb_bundle, tamper_ovb_receipt_byte, verify_attestation,
    verify_ovb_bundle, verify_witness_quorum, OvbVerificationReport, TrustRoot, WitnessJson,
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

#[derive(Subcommand, Debug)]
enum Commands {
    /// Verifica um pacote OfflineVerificationBundle (.ovb) nas 10 fases canónicas
    VerifyOvb {
        /// Caminho do ficheiro .ovb
        bundle: PathBuf,
        /// Emite o relatório completo em JSON
        #[arg(long)]
        json: bool,
        /// Mostra o detalhe de cada passo individual
        #[arg(long)]
        verbose: bool,
    },
    /// Inspecciona os metadados criptográficos de um pacote .ovb
    InspectOvb {
        /// Caminho do ficheiro .ovb
        bundle: PathBuf,
        /// Emite a inspecção em JSON
        #[arg(long)]
        json: bool,
    },
    /// Exporta um pacote .ovb v2 assinado com ML-DSA-65, BLAKE3, CBOR determinístico e MMR
    ExportOvb {
        /// Caminho de saída do ficheiro .ovb
        #[arg(short, long)]
        output: PathBuf,
        /// Número de recibos AFiR a incluir (1..=128)
        #[arg(long, default_value_t = 12)]
        receipts: usize,
        /// Semente determinística para geração das chaves e recibos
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
    /// Verifica um pacote de release (.ovb) — alias operacional de verify-ovb
    VerifyRelease {
        /// Caminho do ficheiro .ovb
        bundle: PathBuf,
        /// Emite o relatório completo em JSON
        #[arg(long)]
        json: bool,
    },
    /// Verifica a cadeia de custódia e os recibos AFiR de um pacote .ovb
    VerifyCustody {
        /// Caminho do ficheiro .ovb
        bundle: PathBuf,
        /// Emite o relatório completo em JSON
        #[arg(long)]
        json: bool,
    },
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
        Commands::VerifyOvb {
            bundle,
            json,
            verbose,
        } => run_verify_ovb(&bundle, json, verbose),
        Commands::VerifyRelease { bundle, json } => run_verify_ovb(&bundle, json, false),
        Commands::VerifyCustody { bundle, json } => run_verify_ovb(&bundle, json, true),
        Commands::InspectOvb { bundle, json } => run_inspect_ovb(&bundle, json),
        Commands::ExportOvb {
            output,
            receipts,
            seed,
        } => {
            let bytes = build_demo_ovb_bundle(receipts, seed)
                .map_err(|e| anyhow::anyhow!("falha ao construir pacote .ovb: {e}"))?;
            fs::write(&output, &bytes).with_context(|| {
                format!("não foi possível escrever o pacote `{}`", output.display())
            })?;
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

fn run_verify_ovb(bundle: &Path, json: bool, verbose: bool) -> Result<ExitCode> {
    let bytes = fs::read(bundle)
        .with_context(|| format!("não foi possível ler o pacote `{}`", bundle.display()))?;
    let report = verify_ovb_bundle(&bytes);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_ovb_report(bundle, &report, verbose);
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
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
