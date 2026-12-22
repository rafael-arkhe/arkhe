//! `arkhe` — CLI unificado do Arkhe OS.
//!
//! Consolida quatro namespaces sob um único binário Rust (`clap` + `arkhe-l10n`):
//! - `verify`:  verificação offline (zero rede) via `arkhe-verify`
//! - `oracle`:  orquestração do daemon do oráculo via `arkhe-oracle-helper`
//! - `release`: captura de confiança e verificação offline de release via binário isolado
//! - `tui`:     interface interativa de terminal via `arkhe-tui`

#![deny(unsafe_code)]

use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};

mod cli_l10n;
mod trust_root;
mod verify_handlers;

use anyhow::{bail, Context, Result};
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::{
    classify_io_error_kind, raw_args_want_json, CliError, CliErrorCode, CliExitCode,
    CliJsonEnvelope,
};
use arkhe_safe_cli::replication_audit::{
    render_verdict_text, CanonicalReplicationAuditor, ReplicationAuditor, ReplicationOutputFormat,
    VerifyReplicationArgs,
};
use clap::error::ErrorKind as ClapErrorKind;
use clap::{
    Args, Command as ClapCommand, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use cli_l10n::{t_fmt_for, t_for};
use serde::{Deserialize, Serialize};

use arkhe_verify::encoding::{decode_fixed_hex, encode_hex};
use arkhe_verify::gguf::model_digest_reader;
use arkhe_verify::{
    blake3_bytes, blake3_hex, build_custom_ovb_bundle, build_demo_ovb_bundle, build_ovb_bundle,
    pack_ovb_bundle, tamper_ovb_receipt_byte, verify_ovb_bundle_with_trust_root,
    verify_witness_quorum, LocalMlDsa65Signer, OvbArtifactInput, OvbArtifactSpec, OvbBundleSpec,
    OvbCustomBundleSpec, OvbPolicySpec, OvbReceiptSpec, OvbSigner, TrustRoot, WitnessJson,
    BLAKE3_LEN,
};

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
#[command(name = "arkhe", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Args, Debug)]
pub(crate) struct VerifyOvbArgs {
    /// Um ou mais caminhos de pacotes .ovb ou diretórios contendo arquivos .ovb
    #[arg(required = true)]
    pub(crate) bundles: Vec<PathBuf>,
    /// Emite o relatório completo em JSON (alias retrocompatível de --format json)
    #[arg(long)]
    pub(crate) json: bool,
    /// Formato de saída do relatório (text, json ou sarif)
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    pub(crate) format: OutputFormat,
    /// Arquivo JSON com o trust root de chaves públicas ML-DSA-65 autorizadas (obrigatório por padrão)
    #[arg(long = "trust-root")]
    pub(crate) trust_root: Option<PathBuf>,
    /// Permite verificação estrutural sem trust root (NÃO autentica o signatário)
    #[arg(long = "allow-untrusted-signer", conflicts_with = "trust_root")]
    pub(crate) allow_untrusted_signer: bool,
    /// Número de threads paralelas para verificação em lote (0 = automático)
    #[arg(long, default_value_t = 1)]
    pub(crate) jobs: usize,
    /// Interrompe o lote na primeira falha de verificação
    #[arg(long)]
    pub(crate) fail_fast: bool,
    /// Mostra o detalhe de cada passo individual no modo texto
    #[arg(long)]
    pub(crate) verbose: bool,
    /// Grava o relatório em arquivo em vez de stdout
    #[arg(short = 'o', long = "output")]
    pub(crate) output: Option<PathBuf>,
}

#[derive(Args, Debug)]
struct ExportOvbArgs {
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
    /// Caminho da chave privada ML-DSA-65 (bytes crus ou hex) para assinar artefatos reais
    #[arg(long = "signing-key")]
    signing_key: Option<PathBuf>,
    /// Caminho opcional para arquivo policy.cbor personalizado
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Caminho opcional para binário WebAssembly personalizado (wasm/verify.wasm)
    #[arg(long)]
    wasm: Option<PathBuf>,
    /// Embute os bytes dos artefatos em artifacts/<nome> dentro do arquivo .ovb
    #[arg(long = "embed-artifacts")]
    embed_artifacts: bool,
    /// Força a geração de um pacote de demonstração sintético
    #[arg(long)]
    demo: bool,
    /// Número de recibos AFiR a incluir no modo demo (1..=128)
    #[arg(long, default_value_t = 12)]
    receipts: usize,
    /// Semente determinística para geração das chaves e recibos no modo demo
    #[arg(long, default_value_t = 2026)]
    seed: u64,
    /// Emite saída estruturada em JSON
    #[arg(long)]
    json: bool,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Namespace de verificação offline (zero rede)
    Verify {
        #[command(subcommand)]
        command: VerifyCommands,
    },
    /// Namespace de orquestração do daemon do oráculo (delega para arkhe-oracle-helper)
    Oracle(OracleArgs),
    /// Namespace de verificação de release (delega para o carregador de release isolado)
    Release(ReleaseArgs),
    /// Interface interativa de terminal do Arkhe OS (delega para arkhe-tui)
    Tui(TuiArgs),
    /// Inicializa o trust root local em ~/.arkhe/trusted_root.json (ou $ARKHE_HOME/trusted_root.json)
    Init {
        /// Arquivo JSON com o trust root de chaves públicas confiáveis (aceita `-` para stdin)
        #[arg(long = "trust-root", conflicts_with = "public_keys")]
        trust_root: Option<PathBuf>,
        /// Chave pública em hex ou caminho para arquivo `.pub` (pode ser repetido)
        #[arg(long = "public-key", conflicts_with = "trust_root")]
        public_keys: Vec<String>,
        /// Sobrescreve um trust root já existente no diretório local
        #[arg(long)]
        force: bool,
        /// Emite saída estruturada em JSON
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
        /// Sobrescreve arquivos de chave já existentes (use apenas quando a substituição for intencional)
        #[arg(long, default_value_t = false)]
        force: bool,
        /// Emite saída estruturada em JSON
        #[arg(long)]
        json: bool,
    },
    /// Empacota artefatos reais em um pacote .ovb v2 assinado com ML-DSA-65
    PackOvb {
        /// Artefatos a empacotar no pacote .ovb (pode ser repetido)
        #[arg(long = "artifact", required = true)]
        artifacts: Vec<PathBuf>,
        /// Caminho da chave privada ML-DSA-65 (4032 bytes brutos ou hex)
        #[arg(long = "signing-key")]
        signing_key: PathBuf,
        /// Caminho opcional para política CBOR personalizada
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Caminho de saída do arquivo .ovb
        #[arg(short, long)]
        output: PathBuf,
        /// Emite saída estruturada em JSON
        #[arg(long)]
        json: bool,
    },
    /// Exporta um pacote .ovb v2 assinado com ML-DSA-65, BLAKE3, CBOR determinístico e MMR
    ExportOvb(ExportOvbArgs),
    /// Gera scripts de autocompletar para o shell (bash, zsh, fish, powershell, elvish)
    Completion {
        /// Shell alvo para geração do script de autocompletar
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
    /// Inspeciona, lista perfis e adiciona chaves ao trust root local
    TrustRoot {
        #[command(subcommand)]
        command: TrustRootCommands,
    },
    /// Verifica um pacote de replicação independente em modo fail-closed (hashes SHA-256, seeds, selo e custo)
    VerifyReplication(VerifyReplicationArgs),

    // ── Aliases retrocompatíveis de nível superior ──────────────────────────
    /// Verifica um ou mais pacotes OfflineVerificationBundle (.ovb) nas 10 fases canônicas
    #[command(hide = true)]
    VerifyOvb(VerifyOvbArgs),
    /// Inspeciona os metadados criptográficos de um pacote .ovb
    #[command(hide = true)]
    InspectOvb {
        bundle: PathBuf,
        /// Arquivo JSON com o trust root de chaves públicas ML-DSA-65 confiáveis
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long = "allow-untrusted-signer", conflicts_with = "trust_root")]
        allow_untrusted_signer: bool,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    TamperOvb {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3)]
        receipt: usize,
        #[arg(long)]
        json: bool,
    },
    /// Verifica um ou mais pacotes de release (.ovb) — alias operacional de verify-ovb
    #[command(hide = true)]
    VerifyRelease(VerifyOvbArgs),
    /// Verifica a cadeia de custódia e os recibos AFiR de um ou mais pacotes .ovb
    #[command(hide = true)]
    VerifyCustody(VerifyOvbArgs),
    /// Verifica uma atestação JSON legada (SHA-256 + Ed25519 + Merkle RFC 6962 + Quórum)
    #[command(hide = true)]
    VerifyAttestation {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    VerifyAbsence {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    VerifyCosignatures {
        witnesses: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    VerifyGguf {
        file: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    InspectGguf {
        file: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(hide = true)]
    Blake3 {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    Sha256 {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    Info {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
enum VerifyCommands {
    #[command(alias = "verify-ovb")]
    Ovb(VerifyOvbArgs),
    InspectOvb {
        bundle: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long = "allow-untrusted-signer", conflicts_with = "trust_root")]
        allow_untrusted_signer: bool,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    ExportOvb(ExportOvbArgs),
    TamperOvb {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3)]
        receipt: usize,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "verify-release")]
    Release(VerifyOvbArgs),
    #[command(alias = "verify-custody")]
    Custody(VerifyOvbArgs),
    /// Verifica um pacote de replicação independente em modo fail-closed
    #[command(alias = "verify-replication")]
    Replication(VerifyReplicationArgs),
    #[command(alias = "verify-attestation")]
    Attestation {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(alias = "verify-absence")]
    Absence {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(alias = "verify-cosignatures")]
    Cosignatures {
        witnesses: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(alias = "verify-gguf")]
    Gguf {
        file: PathBuf,
        #[arg(long)]
        manifest: Option<PathBuf>,
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    InspectGguf {
        file: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    Blake3 {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Sha256 {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Info {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args, Debug)]
struct OracleArgs {
    #[arg(long, global = true, default_value = "localhost:50051")]
    oracle: String,
    #[arg(long, global = true)]
    json: bool,
    #[arg(long = "helper-bin", global = true)]
    helper_bin: Option<PathBuf>,
    #[command(subcommand)]
    command: OracleCommands,
}

#[derive(Subcommand, Debug)]
enum OracleCommands {
    Shard {
        #[command(subcommand)]
        command: OracleShardCommands,
    },
    Portal {
        #[command(subcommand)]
        command: OraclePortalCommands,
    },
    SelfComplete {
        #[arg(long = "dry-run")]
        dry_run: bool,
        #[arg(long = "loop")]
        loop_mode: bool,
        #[arg(long = "engine-bin")]
        engine_bin: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum OracleShardCommands {
    Create {
        name: String,
        #[arg(long, default_value = "continental-mind")]
        motor: String,
        #[arg(long, default_value = "9001")]
        substrate: String,
        #[arg(long)]
        gpu: bool,
    },
    List,
    Destroy {
        shard_id: String,
    },
    Status {
        shard_id: String,
    },
}

#[derive(Subcommand, Debug)]
enum OraclePortalCommands {
    Status,
    Financial {
        #[command(subcommand)]
        command: OraclePortalFinancialCommands,
    },
}

#[derive(Subcommand, Debug)]
enum OraclePortalFinancialCommands {
    Dashboard,
    Status,
}

#[derive(Args, Debug)]
struct ReleaseArgs {
    #[arg(long = "release-bin", global = true)]
    release_bin: Option<PathBuf>,
    #[command(subcommand)]
    command: ReleaseCommands,
}

#[derive(Subcommand, Debug)]
enum ReleaseCommands {
    CaptureTrust {
        dir: PathBuf,
    },
    CaptureTrustCosign {
        cosign_bin: PathBuf,
        dir: PathBuf,
    },
    VerifyRun {
        wasm: PathBuf,
        bundle: PathBuf,
        trust_dir: PathBuf,
        identity: String,
        hash: String,
        vectors: PathBuf,
        report: PathBuf,
    },
    InspectLocalAbi {
        wasm: PathBuf,
        vectors: PathBuf,
        report: PathBuf,
    },
}

#[derive(Args, Debug)]
struct TuiArgs {
    #[arg(long = "tui-bin")]
    tui_bin: Option<PathBuf>,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    args: Vec<OsString>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum TrustRootCommands {
    /// Inspeciona o trust root ativo (caminho, contagem de chaves e impressões digitais)
    Inspect {
        /// Arquivo JSON de trust root específico (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        /// Emite o relatório em formato JSON estruturado
        #[arg(long)]
        json: bool,
    },
    /// Lista perfis de trust root disponíveis em $ARKHE_HOME/trust-roots/ e o trust root ativo
    List {
        /// Emite a listagem em formato JSON estruturado
        #[arg(long)]
        json: bool,
    },
    /// Adiciona uma ou mais chaves públicas (hex ou arquivo `.pub`) ao trust root local
    Add {
        /// Chave pública em hex ou caminho para arquivo `.pub` (pode ser repetido)
        #[arg(
            long = "public-key",
            value_name = "KEY",
            required_unless_present = "keys"
        )]
        public_keys: Vec<String>,
        /// Chaves públicas posicionais em hex ou caminhos para arquivos `.pub`
        #[arg(value_name = "KEY", required_unless_present = "public_keys")]
        keys: Vec<String>,
        /// Arquivo JSON de trust root alvo (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        /// Emite saída estruturada em JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove uma ou mais chaves públicas (hex, arquivo `.pub` ou impressão digital curta) do trust root local
    #[command(alias = "rm")]
    Remove {
        /// Chave pública em hex ou caminho para arquivo `.pub` (pode ser repetido)
        #[arg(
            long = "public-key",
            value_name = "KEY",
            required_unless_present_any = ["keys", "fingerprints"]
        )]
        public_keys: Vec<String>,
        /// Chaves públicas posicionais em hex ou caminhos para arquivos `.pub`
        #[arg(
            value_name = "KEY",
            required_unless_present_any = ["public_keys", "fingerprints"]
        )]
        keys: Vec<String>,
        /// Impressão digital curta (`xxxx…yyyy` ou `xxxx...yyyy`) da chave a remover (pode ser repetido)
        #[arg(
            long = "fingerprint",
            value_name = "FP",
            required_unless_present_any = ["public_keys", "keys"]
        )]
        fingerprints: Vec<String>,
        /// Permite remover a última chave restante, deixando o trust root vazio (`[]`)
        #[arg(long = "allow-empty")]
        allow_empty: bool,
        /// Arquivo JSON de trust root alvo (padrão: $ARKHE_HOME/trusted_root.json ou ~/.arkhe/trusted_root.json)
        #[arg(long = "trust-root")]
        trust_root: Option<PathBuf>,
        /// Emite saída estruturada em JSON
        #[arg(long)]
        json: bool,
    },
    /// Ativa um perfil nomeado de $ARKHE_HOME/trust-roots/<PROFILE>.json como trust root ativo
    #[command(alias = "switch")]
    Use {
        /// Nome do perfil em $ARKHE_HOME/trust-roots/ (sem extensão `.json`)
        #[arg(value_name = "PROFILE")]
        profile: String,
        /// Emite saída estruturada em JSON
        #[arg(long)]
        json: bool,
    },
}

fn build_localized_command(locale: Locale) -> ClapCommand {
    let mut cmd = Cli::command()
        .about(t_for(locale, "cli.about"))
        .after_help(t_for(locale, "cli.examples"));

    cmd = cmd.mut_subcommand("verify", |sub| {
        sub.about(t_for(locale, "cli.ns.verify.about"))
            .after_help(t_for(locale, "cli.ns.verify.examples"))
            .mut_subcommand("ovb", |c| c.about(t_for(locale, "cli.verify.ovb.about")))
            .mut_subcommand("inspect-ovb", |c| {
                c.about(t_for(locale, "cli.verify.inspect_ovb.about"))
            })
            .mut_subcommand("export-ovb", |c| {
                c.about(t_for(locale, "cli.verify.export_ovb.about"))
            })
            .mut_subcommand("tamper-ovb", |c| {
                c.about(t_for(locale, "cli.verify.tamper_ovb.about"))
            })
            .mut_subcommand("release", |c| {
                c.about(t_for(locale, "cli.verify.release.about"))
            })
            .mut_subcommand("custody", |c| {
                c.about(t_for(locale, "cli.verify.custody.about"))
            })
            .mut_subcommand("replication", |c| {
                c.about(t_for(locale, "cli.verify_replication.about"))
                    .after_help(t_for(locale, "cli.verify_replication.examples"))
            })
            .mut_subcommand("attestation", |c| {
                c.about(t_for(locale, "cli.verify.attestation.about"))
            })
            .mut_subcommand("absence", |c| {
                c.about(t_for(locale, "cli.verify.absence.about"))
            })
            .mut_subcommand("cosignatures", |c| {
                c.about(t_for(locale, "cli.verify.cosignatures.about"))
            })
            .mut_subcommand("gguf", |c| c.about(t_for(locale, "cli.verify.gguf.about")))
            .mut_subcommand("inspect-gguf", |c| {
                c.about(t_for(locale, "cli.verify.inspect_gguf.about"))
            })
            .mut_subcommand("blake3", |c| {
                c.about(t_for(locale, "cli.verify.blake3.about"))
            })
            .mut_subcommand("sha256", |c| {
                c.about(t_for(locale, "cli.verify.sha256.about"))
            })
            .mut_subcommand("info", |c| c.about(t_for(locale, "cli.verify.info.about")))
    });

    cmd = cmd.mut_subcommand("oracle", |sub| {
        sub.about(t_for(locale, "cli.ns.oracle.about"))
            .mut_arg("oracle", |a| {
                a.help(t_for(locale, "cli.oracle.flag.oracle"))
            })
            .mut_arg("json", |a| a.help(t_for(locale, "cli.oracle.flag.json")))
            .mut_arg("helper_bin", |a| {
                a.help(t_for(locale, "cli.oracle.flag.helper_bin"))
            })
            .mut_subcommand("shard", |s| {
                s.about(t_for(locale, "cli.oracle.shard.about"))
                    .mut_subcommand("create", |c| {
                        c.about(t_for(locale, "cli.oracle.shard.create.about"))
                    })
                    .mut_subcommand("list", |c| {
                        c.about(t_for(locale, "cli.oracle.shard.list.about"))
                    })
                    .mut_subcommand("destroy", |c| {
                        c.about(t_for(locale, "cli.oracle.shard.destroy.about"))
                    })
                    .mut_subcommand("status", |c| {
                        c.about(t_for(locale, "cli.oracle.shard.status.about"))
                    })
            })
            .mut_subcommand("portal", |p| {
                p.about(t_for(locale, "cli.oracle.portal.about"))
                    .mut_subcommand("status", |c| {
                        c.about(t_for(locale, "cli.oracle.portal.status.about"))
                    })
                    .mut_subcommand("financial", |f| {
                        f.about(t_for(locale, "cli.oracle.portal.financial.about"))
                            .mut_subcommand("dashboard", |c| {
                                c.about(t_for(
                                    locale,
                                    "cli.oracle.portal.financial.dashboard.about",
                                ))
                            })
                            .mut_subcommand("status", |c| {
                                c.about(t_for(locale, "cli.oracle.portal.financial.status.about"))
                            })
                    })
            })
            .mut_subcommand("self-complete", |c| {
                c.about(t_for(locale, "cli.oracle.self_complete.about"))
            })
    });

    cmd = cmd.mut_subcommand("release", |sub| {
        sub.about(t_for(locale, "cli.ns.release.about"))
            .after_help(t_for(locale, "cli.ns.release.examples"))
            .mut_arg("release_bin", |a| {
                a.help(t_for(locale, "cli.release.flag.release_bin"))
            })
            .mut_subcommand("capture-trust", |c| {
                c.about(t_for(locale, "cli.release.capture_trust.about"))
            })
            .mut_subcommand("capture-trust-cosign", |c| {
                c.about(t_for(locale, "cli.release.capture_trust_cosign.about"))
            })
            .mut_subcommand("verify-run", |c| {
                c.about(t_for(locale, "cli.release.verify_run.about"))
            })
            .mut_subcommand("inspect-local-abi", |c| {
                c.about(t_for(locale, "cli.release.inspect_local_abi.about"))
            })
    });

    cmd = cmd.mut_subcommand("tui", |sub| {
        sub.about(t_for(locale, "cli.ns.tui.about"))
            .mut_arg("tui_bin", |a| a.help(t_for(locale, "cli.tui.flag.tui_bin")))
            .mut_arg("args", |a| a.help(t_for(locale, "cli.tui.flag.args")))
    });

    cmd = cmd.mut_subcommand("init", |sub| {
        sub.about(t_for(locale, "cli.init.about"))
            .after_help(t_for(locale, "cli.init.examples"))
    });
    cmd = cmd.mut_subcommand("keygen", |sub| sub.about(t_for(locale, "cli.keygen.about")));
    cmd = cmd.mut_subcommand("pack-ovb", |sub| {
        sub.about(t_for(locale, "cli.pack_ovb.about"))
    });
    cmd = cmd.mut_subcommand("export-ovb", |sub| {
        sub.about(t_for(locale, "cli.export_ovb.about"))
    });
    cmd = cmd.mut_subcommand("completion", |sub| {
        sub.about(t_for(locale, "cli.completion.about"))
            .after_help(t_for(locale, "cli.completion.examples"))
            .mut_arg("shell", |a| {
                a.help(t_for(locale, "cli.completion.arg.shell"))
            })
    });
    cmd = cmd.mut_subcommand("trust-root", |sub| {
        sub.about(t_for(locale, "cli.trust_root.about"))
            .after_help(t_for(locale, "cli.trust_root.examples"))
            .mut_subcommand("inspect", |c| {
                c.about(t_for(locale, "cli.trust_root.inspect.about"))
                    .mut_arg("trust_root", |a| {
                        a.help(t_for(locale, "cli.trust_root.inspect.flag.trust_root"))
                    })
                    .mut_arg("json", |a| {
                        a.help(t_for(locale, "cli.trust_root.inspect.flag.json"))
                    })
            })
            .mut_subcommand("list", |c| {
                c.about(t_for(locale, "cli.trust_root.list.about"))
                    .mut_arg("json", |a| {
                        a.help(t_for(locale, "cli.trust_root.list.flag.json"))
                    })
            })
            .mut_subcommand("add", |c| {
                c.about(t_for(locale, "cli.trust_root.add.about"))
                    .mut_arg("public_keys", |a| {
                        a.help(t_for(locale, "cli.trust_root.add.flag.public_key"))
                    })
                    .mut_arg("keys", |a| {
                        a.help(t_for(locale, "cli.trust_root.add.flag.keys"))
                    })
                    .mut_arg("trust_root", |a| {
                        a.help(t_for(locale, "cli.trust_root.add.flag.trust_root"))
                    })
            })
            .mut_subcommand("remove", |c| {
                c.about(t_for(locale, "cli.trust_root.remove.about"))
                    .mut_arg("public_keys", |a| {
                        a.help(t_for(locale, "cli.trust_root.remove.flag.public_key"))
                    })
                    .mut_arg("keys", |a| {
                        a.help(t_for(locale, "cli.trust_root.remove.flag.keys"))
                    })
                    .mut_arg("fingerprints", |a| {
                        a.help(t_for(locale, "cli.trust_root.remove.flag.fingerprint"))
                    })
                    .mut_arg("allow_empty", |a| {
                        a.help(t_for(locale, "cli.trust_root.remove.flag.allow_empty"))
                    })
                    .mut_arg("trust_root", |a| {
                        a.help(t_for(locale, "cli.trust_root.remove.flag.trust_root"))
                    })
            })
            .mut_subcommand("use", |c| {
                c.about(t_for(locale, "cli.trust_root.use.about"))
                    .mut_arg("profile", |a| {
                        a.help(t_for(locale, "cli.trust_root.use.arg.profile"))
                    })
            })
    });
    cmd = cmd.mut_subcommand("verify-replication", |sub| {
        sub.about(t_for(locale, "cli.verify_replication.about"))
            .after_help(t_for(locale, "cli.verify_replication.examples"))
    });

    cmd
}

fn wants_json(cmd: &Commands) -> bool {
    match cmd {
        Commands::Oracle(o) => o.json,
        Commands::ExportOvb(args)
        | Commands::Verify {
            command: VerifyCommands::ExportOvb(args),
        } => args.json,
        Commands::VerifyReplication(args)
        | Commands::Verify {
            command: VerifyCommands::Replication(args),
        } => args.effective_format() == ReplicationOutputFormat::Json,
        Commands::Verify {
            command:
                VerifyCommands::Ovb(args)
                | VerifyCommands::Release(args)
                | VerifyCommands::Custody(args),
        }
        | Commands::VerifyOvb(args)
        | Commands::VerifyRelease(args)
        | Commands::VerifyCustody(args) => args.json || args.format == OutputFormat::Json,
        Commands::Verify {
            command:
                VerifyCommands::InspectOvb { json, .. }
                | VerifyCommands::TamperOvb { json, .. }
                | VerifyCommands::Attestation { json, .. }
                | VerifyCommands::Absence { json, .. }
                | VerifyCommands::Cosignatures { json, .. }
                | VerifyCommands::Gguf { json, .. }
                | VerifyCommands::InspectGguf { json, .. }
                | VerifyCommands::Blake3 { json, .. }
                | VerifyCommands::Sha256 { json, .. }
                | VerifyCommands::Info { json },
        }
        | Commands::Init { json, .. }
        | Commands::Keygen { json, .. }
        | Commands::PackOvb { json, .. }
        | Commands::InspectOvb { json, .. }
        | Commands::TamperOvb { json, .. }
        | Commands::VerifyAttestation { json, .. }
        | Commands::VerifyAbsence { json, .. }
        | Commands::VerifyCosignatures { json, .. }
        | Commands::VerifyGguf { json, .. }
        | Commands::InspectGguf { json, .. }
        | Commands::Blake3 { json, .. }
        | Commands::Sha256 { json, .. }
        | Commands::Info { json }
        | Commands::TrustRoot {
            command:
                TrustRootCommands::Inspect { json, .. }
                | TrustRootCommands::List { json }
                | TrustRootCommands::Add { json, .. }
                | TrustRootCommands::Remove { json, .. }
                | TrustRootCommands::Use { json, .. },
        } => *json,
        Commands::Release(_) | Commands::Tui(_) | Commands::Completion { .. } => false,
    }
}

enum DispatchOutcome {
    Contract(CliExitCode),
    Subprocess(ExitCode),
}

fn classify_anyhow_error(err: &anyhow::Error) -> CliErrorCode {
    for cause in err.chain() {
        if let Some(cli_err) = cause.downcast_ref::<CliError>() {
            return cli_err.code();
        }
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            return classify_io_error_kind(io_err.kind());
        }
    }
    CliErrorCode::InvalidInput
}

pub(crate) fn emit_json_error(error_code: CliErrorCode, message: impl Into<String>) {
    let message = message.into();
    let envelope = CliJsonEnvelope::<serde_json::Value>::error(error_code, message.clone());
    if let Ok(rendered) = serde_json::to_string_pretty(&envelope) {
        eprintln!("{rendered}");
    } else {
        eprintln!("arkhe: {message}");
    }
}

pub(crate) fn emit_json_ok<T: Serialize>(data: T) -> Result<()> {
    let envelope = CliJsonEnvelope::ok(data);
    println!("{}", serde_json::to_string_pretty(&envelope)?);
    Ok(())
}

fn emit_cli_error(json_errors: bool, error_code: CliErrorCode, message: &str) -> ExitCode {
    if json_errors {
        emit_json_error(error_code, message);
    } else {
        eprintln!("arkhe: {message}");
    }
    error_code.exit_code().into_exit_code()
}

fn main() -> ExitCode {
    let locale = Locale::from_env();
    let raw_json_requested = raw_args_want_json(env::args_os());
    let matches = match build_localized_command(locale).try_get_matches() {
        Ok(m) => m,
        Err(e) => {
            if matches!(
                e.kind(),
                ClapErrorKind::DisplayHelp | ClapErrorKind::DisplayVersion
            ) {
                let _ = e.print();
                return CliExitCode::Ok.into_exit_code();
            }
            if raw_json_requested {
                emit_json_error(CliErrorCode::InvalidArguments, e.to_string().trim());
            } else {
                let _ = e.print();
            }
            return CliExitCode::InvalidInput.into_exit_code();
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => {
            return emit_cli_error(
                raw_json_requested,
                CliErrorCode::InvalidArguments,
                e.to_string().trim(),
            );
        }
    };
    let json_errors = raw_json_requested || wants_json(&cli.command);
    match run(cli.command, locale) {
        Ok(DispatchOutcome::Contract(exit_code)) => {
            if json_errors && exit_code == CliExitCode::VerificationFailed {
                emit_json_error(
                    CliErrorCode::VerificationFailed,
                    t_for(locale, "verify.status.failed"),
                );
            }
            exit_code.into_exit_code()
        }
        Ok(DispatchOutcome::Subprocess(code)) => code,
        Err(err) => {
            let error_code = classify_anyhow_error(&err);
            emit_cli_error(json_errors, error_code, &format!("{err:#}"))
        }
    }
}

fn run(command: Commands, locale: Locale) -> Result<DispatchOutcome> {
    match command {
        Commands::Verify { command } => Ok(DispatchOutcome::Contract(run_verify(command, locale)?)),
        Commands::Oracle(args) => Ok(DispatchOutcome::Subprocess(run_oracle(args, locale)?)),
        Commands::Release(args) => Ok(DispatchOutcome::Subprocess(run_release(args, locale)?)),
        Commands::Tui(args) => Ok(DispatchOutcome::Subprocess(run_tui(args, locale)?)),
        Commands::Init {
            trust_root,
            public_keys,
            force,
            json,
        } => Ok(DispatchOutcome::Contract(trust_root::run_init(
            trust_root.as_deref(),
            &public_keys,
            force,
            json,
            locale,
        )?)),
        Commands::Completion { shell } => {
            Ok(DispatchOutcome::Contract(run_completion(shell, locale)?))
        }
        Commands::TrustRoot { command } => Ok(DispatchOutcome::Contract(
            trust_root::run_trust_root(command, locale)?,
        )),
        Commands::VerifyReplication(args) => Ok(DispatchOutcome::Contract(run_verify_replication(
            &args, locale,
        )?)),
        Commands::VerifyOvb(args) => Ok(DispatchOutcome::Contract(
            verify_handlers::run_verify_ovb_batch(&args, false, locale)?,
        )),
        Commands::VerifyRelease(args) => Ok(DispatchOutcome::Contract(
            verify_handlers::run_verify_ovb_batch(&args, false, locale)?,
        )),
        Commands::VerifyCustody(args) => Ok(DispatchOutcome::Contract(
            verify_handlers::run_verify_ovb_batch(&args, true, locale)?,
        )),
        Commands::InspectOvb {
            bundle,
            trust_root,
            allow_untrusted_signer,
            json,
            output,
        } => Ok(DispatchOutcome::Contract(verify_handlers::run_inspect_ovb(
            &bundle,
            json,
            trust_root.as_deref(),
            allow_untrusted_signer,
            output.as_deref(),
            locale,
        )?)),
        Commands::Keygen {
            output_key,
            output_pub,
            force,
            json,
        } => Ok(DispatchOutcome::Contract(run_keygen(
            &output_key,
            &output_pub,
            force,
            json,
            locale,
        )?)),
        Commands::ExportOvb(args) => Ok(DispatchOutcome::Contract(run_export_ovb(&args, locale)?)),
        Commands::PackOvb {
            artifacts,
            signing_key,
            policy,
            output,
            json,
        } => Ok(DispatchOutcome::Contract(run_pack_ovb(
            &artifacts,
            &signing_key,
            policy.as_deref(),
            &output,
            json,
            locale,
        )?)),
        Commands::TamperOvb {
            input,
            output,
            receipt,
            json,
        } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::TamperOvb {
                input,
                output,
                receipt,
                json,
            },
            locale,
        )?)),
        Commands::VerifyAttestation {
            attestation,
            trust_root,
            json,
            output,
        } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Attestation {
                attestation,
                trust_root,
                json,
                output,
            },
            locale,
        )?)),
        Commands::VerifyAbsence {
            attestation,
            trust_root,
            json,
            output,
        } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Absence {
                attestation,
                trust_root,
                json,
                output,
            },
            locale,
        )?)),
        Commands::VerifyCosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
            output,
        } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Cosignatures {
                witnesses,
                subject,
                trust_root,
                threshold,
                json,
                output,
            },
            locale,
        )?)),
        Commands::VerifyGguf {
            file,
            manifest,
            trust_root,
            json,
            output,
        } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Gguf {
                file,
                manifest,
                trust_root,
                json,
                output,
            },
            locale,
        )?)),
        Commands::InspectGguf { file, json, output } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::InspectGguf { file, json, output },
            locale,
        )?)),
        Commands::Blake3 { file, json } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Blake3 { file, json },
            locale,
        )?)),
        Commands::Sha256 { file, json } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Sha256 { file, json },
            locale,
        )?)),
        Commands::Info { json } => Ok(DispatchOutcome::Contract(run_verify(
            VerifyCommands::Info { json },
            locale,
        )?)),
    }
}

fn resolve_helper_bin(explicit: Option<PathBuf>, env_var: &str, default_name: &str) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Some(val) = env::var_os(env_var).filter(|v| !v.is_empty()) {
        return PathBuf::from(val);
    }
    PathBuf::from(default_name)
}

fn dispatch_subprocess(bin: &Path, args: &[OsString], locale: Locale) -> Result<ExitCode> {
    let status = ProcessCommand::new(bin)
        .args(args)
        .status()
        .map_err(|err| {
            CliError::new(
                CliErrorCode::HelperExecutionFailed,
                t_fmt_for(
                    locale,
                    "cli.err.spawn_helper",
                    &[
                        ("bin", &bin.display().to_string()),
                        ("detail", &err.to_string()),
                    ],
                ),
            )
        })?;
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(if status.success() {
            CliExitCode::Ok.as_u8()
        } else {
            CliExitCode::VerificationFailed.as_u8()
        });
    Ok(ExitCode::from(code))
}

fn run_oracle(args: OracleArgs, locale: Locale) -> Result<ExitCode> {
    let bin = resolve_helper_bin(
        args.helper_bin,
        "ARKHE_ORACLE_HELPER",
        "arkhe-oracle-helper",
    );
    let mut forwarded: Vec<OsString> =
        vec![OsString::from("--oracle"), OsString::from(args.oracle)];
    if args.json {
        forwarded.push(OsString::from("--json"));
    }
    match args.command {
        OracleCommands::Shard { command } => {
            forwarded.push(OsString::from("shard"));
            match command {
                OracleShardCommands::Create {
                    name,
                    motor,
                    substrate,
                    gpu,
                } => {
                    forwarded.push(OsString::from("create"));
                    forwarded.push(OsString::from(name));
                    forwarded.push(OsString::from("--motor"));
                    forwarded.push(OsString::from(motor));
                    forwarded.push(OsString::from("--substrate"));
                    forwarded.push(OsString::from(substrate));
                    if gpu {
                        forwarded.push(OsString::from("--gpu"));
                    }
                }
                OracleShardCommands::List => forwarded.push(OsString::from("list")),
                OracleShardCommands::Destroy { shard_id } => {
                    forwarded.push(OsString::from("destroy"));
                    forwarded.push(OsString::from(shard_id));
                }
                OracleShardCommands::Status { shard_id } => {
                    forwarded.push(OsString::from("status"));
                    forwarded.push(OsString::from(shard_id));
                }
            }
        }
        OracleCommands::Portal { command } => {
            forwarded.push(OsString::from("portal"));
            match command {
                OraclePortalCommands::Status => forwarded.push(OsString::from("status")),
                OraclePortalCommands::Financial { command } => {
                    forwarded.push(OsString::from("financial"));
                    match command {
                        OraclePortalFinancialCommands::Dashboard => {
                            forwarded.push(OsString::from("dashboard"));
                        }
                        OraclePortalFinancialCommands::Status => {
                            forwarded.push(OsString::from("status"));
                        }
                    }
                }
            }
        }
        OracleCommands::SelfComplete {
            dry_run,
            loop_mode,
            engine_bin,
        } => {
            forwarded.push(OsString::from("self-complete"));
            if dry_run {
                forwarded.push(OsString::from("--dry-run"));
            }
            if loop_mode {
                forwarded.push(OsString::from("--loop"));
            }
            if let Some(engine) = engine_bin {
                forwarded.push(OsString::from("--engine-bin"));
                forwarded.push(OsString::from(engine));
            }
        }
    }
    dispatch_subprocess(&bin, &forwarded, locale)
}

fn run_release(args: ReleaseArgs, locale: Locale) -> Result<ExitCode> {
    let bin = resolve_helper_bin(args.release_bin, "ARKHE_RELEASE_BIN", "release");
    let forwarded: Vec<OsString> = match args.command {
        ReleaseCommands::CaptureTrust { dir } => {
            vec![OsString::from("capture-trust"), dir.into_os_string()]
        }
        ReleaseCommands::CaptureTrustCosign { cosign_bin, dir } => vec![
            OsString::from("capture-trust-cosign"),
            cosign_bin.into_os_string(),
            dir.into_os_string(),
        ],
        ReleaseCommands::VerifyRun {
            wasm,
            bundle,
            trust_dir,
            identity,
            hash,
            vectors,
            report,
        } => vec![
            OsString::from("verify-run"),
            wasm.into_os_string(),
            bundle.into_os_string(),
            trust_dir.into_os_string(),
            OsString::from(identity),
            OsString::from(hash),
            vectors.into_os_string(),
            report.into_os_string(),
        ],
        ReleaseCommands::InspectLocalAbi {
            wasm,
            vectors,
            report,
        } => vec![
            OsString::from("inspect-local-abi"),
            wasm.into_os_string(),
            vectors.into_os_string(),
            report.into_os_string(),
        ],
    };
    dispatch_subprocess(&bin, &forwarded, locale)
}

fn run_tui(args: TuiArgs, locale: Locale) -> Result<ExitCode> {
    let bin = resolve_helper_bin(args.tui_bin, "ARKHE_TUI_BIN", "arkhe-tui");
    dispatch_subprocess(&bin, &args.args, locale)
}

fn run_verify(command: VerifyCommands, locale: Locale) -> Result<CliExitCode> {
    match command {
        VerifyCommands::Ovb(args) => verify_handlers::run_verify_ovb_batch(&args, false, locale),
        VerifyCommands::Release(args) => {
            verify_handlers::run_verify_ovb_batch(&args, false, locale)
        }
        VerifyCommands::Custody(args) => verify_handlers::run_verify_ovb_batch(&args, true, locale),
        VerifyCommands::Replication(args) => run_verify_replication(&args, locale),
        VerifyCommands::InspectOvb {
            bundle,
            trust_root,
            allow_untrusted_signer,
            json,
            output,
        } => verify_handlers::run_inspect_ovb(
            &bundle,
            json,
            trust_root.as_deref(),
            allow_untrusted_signer,
            output.as_deref(),
            locale,
        ),
        VerifyCommands::ExportOvb(args) => run_export_ovb(&args, locale),
        VerifyCommands::TamperOvb {
            input,
            output,
            receipt,
            json,
        } => {
            let bytes = fs::read(&input).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &input.display().to_string())],
                )
            })?;
            let tampered = tamper_ovb_receipt_byte(&bytes, receipt).map_err(|e| {
                anyhow::anyhow!(
                    "{}",
                    t_fmt_for(locale, "cli.err.tamper_ovb", &[("detail", &e.to_string())])
                )
            })?;
            fs::write(&output, &tampered).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.write_file",
                    &[("path", &output.display().to_string())],
                )
            })?;
            if json {
                emit_json_ok(serde_json::json!({
                    "output": output.display().to_string(),
                    "receipt": receipt,
                }))?;
            } else {
                let receipt_num = receipt.to_string();
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.out.ovb_tampered",
                        &[
                            ("path", &output.display().to_string()),
                            ("receipt", &receipt_num),
                        ],
                    )
                );
            }
            Ok(CliExitCode::Ok)
        }
        VerifyCommands::Attestation {
            attestation,
            trust_root,
            json,
            output,
        }
        | VerifyCommands::Absence {
            attestation,
            trust_root,
            json,
            output,
        } => verify_handlers::run_verify_attestation(
            &attestation,
            trust_root.as_deref(),
            json,
            output.as_deref(),
            locale,
        ),
        VerifyCommands::Cosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
            output,
        } => {
            if is_stdin_path(&subject) && is_stdin_path(&witnesses) {
                bail!("não é possível ler --subject e witnesses de stdin (`-`) simultaneamente");
            }
            let subject_bytes = read_input_bytes(&subject, locale)?;
            let witnesses_str = read_input_string(&witnesses, locale)?;
            let parsed_witnesses: Vec<WitnessJson> = serde_json::from_str(&witnesses_str)
                .with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.invalid_json",
                        &[("path", &witnesses.display().to_string())],
                    )
                })?;
            let tr = trust_root::load_required_trust_root(trust_root.as_deref(), locale)?;
            let report = verify_witness_quorum(&subject_bytes, &parsed_witnesses, &tr, threshold);
            let rendered = if json {
                serde_json::to_string_pretty(&report)?
            } else {
                let mut buf = t_fmt_for(
                    locale,
                    "cli.out.quorum",
                    &[
                        ("status", if report.ok { "PASS" } else { "FAIL" }),
                        ("valid", &report.valid_witnesses.to_string()),
                        ("required", &report.required.to_string()),
                    ],
                );
                if let Some(err) = &report.error {
                    let _ = writeln!(buf);
                    let _ = write!(
                        buf,
                        "{}",
                        t_fmt_for(locale, "cli.out.cause", &[("cause", err)])
                    );
                }
                buf
            };
            write_output(output.as_deref(), &rendered, locale)?;
            Ok(if report.ok {
                CliExitCode::Ok
            } else {
                CliExitCode::VerificationFailed
            })
        }
        VerifyCommands::Gguf {
            file,
            manifest,
            trust_root,
            json,
            output,
        } => verify_handlers::run_verify_gguf(
            &file,
            manifest.as_deref(),
            trust_root.as_deref(),
            json,
            output.as_deref(),
            locale,
        ),
        VerifyCommands::InspectGguf { file, json, output } => {
            verify_handlers::run_inspect_gguf(&file, json, output.as_deref(), locale)
        }
        VerifyCommands::Blake3 { file, json } => {
            let bytes = read_input_bytes(&file, locale)?;
            let digest = blake3_hex(&bytes);
            if json {
                emit_json_ok(serde_json::json!({
                    "algorithm": "blake3",
                    "digest": digest,
                    "file": file.display().to_string(),
                }))?;
            } else {
                println!("{digest}  {}", file.display());
            }
            Ok(CliExitCode::Ok)
        }
        VerifyCommands::Sha256 { file, json } => {
            let digest = if is_stdin_path(&file) {
                let stdin = io::stdin();
                model_digest_reader(BufReader::new(stdin.lock()))
                    .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", "-")]))?
            } else {
                let mut f = fs::File::open(&file).with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.open_file",
                        &[("path", &file.display().to_string())],
                    )
                })?;
                model_digest_reader(BufReader::new(&mut f)).with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.read_file",
                        &[("path", &file.display().to_string())],
                    )
                })?
            };
            if json {
                emit_json_ok(serde_json::json!({
                    "algorithm": "sha256",
                    "digest": digest,
                    "file": file.display().to_string(),
                }))?;
            } else {
                println!("{digest}  {}", file.display());
            }
            Ok(CliExitCode::Ok)
        }
        VerifyCommands::Info { json } => {
            if json {
                emit_json_ok(serde_json::json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "core": t_for(locale, "cli.out.info_core"),
                    "primitives": t_for(locale, "cli.out.info_primitives"),
                }))?;
            } else {
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.out.info_version",
                        &[("version", env!("CARGO_PKG_VERSION"))],
                    )
                );
                println!("{}", t_for(locale, "cli.out.info_core"));
                println!("{}", t_for(locale, "cli.out.info_primitives"));
            }
            Ok(CliExitCode::Ok)
        }
    }
}

fn run_verify_replication(args: &VerifyReplicationArgs, locale: Locale) -> Result<CliExitCode> {
    let verdict = CanonicalReplicationAuditor.audit(args);
    let rendered = match args.effective_format() {
        ReplicationOutputFormat::Json => serde_json::to_string_pretty(&verdict)?,
        ReplicationOutputFormat::Text => render_verdict_text(&verdict),
    };
    write_output(args.output.as_deref(), &rendered, locale)?;
    Ok(match verdict.exit_code {
        0 => CliExitCode::Ok,
        1 => CliExitCode::VerificationFailed,
        2 => CliExitCode::InvalidInput,
        _ => CliExitCode::IoOrEnvironment,
    })
}

fn run_pack_ovb(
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

fn run_keygen(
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

fn run_export_ovb(args: &ExportOvbArgs, locale: Locale) -> Result<CliExitCode> {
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

pub(crate) fn is_stdin_path(path: &Path) -> bool {
    path == Path::new("-")
}

pub(crate) fn read_input_bytes(path: &Path, locale: Locale) -> Result<Vec<u8>> {
    if is_stdin_path(path) {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", "-")]))?;
        Ok(buf)
    } else {
        fs::read(path).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_file",
                &[("path", &path.display().to_string())],
            )
        })
    }
}

pub(crate) fn read_input_string(path: &Path, locale: Locale) -> Result<String> {
    if is_stdin_path(path) {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", "-")]))?;
        Ok(buf)
    } else {
        fs::read_to_string(path).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_file",
                &[("path", &path.display().to_string())],
            )
        })
    }
}

pub(crate) fn write_output(output: Option<&Path>, content: &str, locale: Locale) -> Result<()> {
    let rendered = if content.is_empty() || content.ends_with('\n') {
        content.to_string()
    } else {
        format!("{content}\n")
    };
    match output {
        Some(path) => fs::write(path, rendered.as_bytes()).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.write_file",
                &[("path", &path.display().to_string())],
            )
        }),
        None => {
            print!("{rendered}");
            Ok(())
        }
    }
}

fn arkhe_home_dir() -> Option<PathBuf> {
    if let Some(arkhe_home) = env::var_os("ARKHE_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(arkhe_home));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(home).join(".arkhe"));
    }
    #[cfg(windows)]
    if let Some(profile) = env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(profile).join(".arkhe"));
    }
    None
}

pub(crate) fn default_trust_root_path() -> Option<PathBuf> {
    arkhe_home_dir().map(|dir| dir.join("trusted_root.json"))
}

pub(crate) fn default_trust_roots_dir() -> Option<PathBuf> {
    arkhe_home_dir().map(|dir| dir.join("trust-roots"))
}

pub(crate) fn normalize_public_key_input(raw: &str, locale: Locale) -> Result<String> {
    let trimmed = raw.trim();
    let key_text = if is_stdin_path(Path::new(trimmed)) {
        read_input_string(Path::new("-"), locale)?
    } else if Path::new(trimmed).is_file() {
        fs::read_to_string(trimmed)
            .with_context(|| t_fmt_for(locale, "cli.err.read_file", &[("path", trimmed)]))?
    } else {
        trimmed.to_string()
    };
    let stripped = key_text
        .trim()
        .strip_prefix("0x")
        .or_else(|| key_text.trim().strip_prefix("0X"))
        .unwrap_or_else(|| key_text.trim());
    Ok(stripped.to_ascii_lowercase())
}

fn strip_hidden_subcommands(cmd: &ClapCommand, locale: Locale) -> ClapCommand {
    let mut visible = ClapCommand::new("arkhe")
        .version(env!("CARGO_PKG_VERSION"))
        .about(t_for(locale, "cli.about"));
    for arg in cmd.get_arguments() {
        visible = visible.arg(arg.clone());
    }
    for sub in cmd.get_subcommands() {
        if !sub.is_hide_set() {
            visible = visible.subcommand(sub.clone());
        }
    }
    visible
}

fn run_completion(shell: clap_complete::Shell, locale: Locale) -> Result<CliExitCode> {
    let localized = build_localized_command(locale);
    let mut cmd = strip_hidden_subcommands(&localized, locale);
    clap_complete::generate(shell, &mut cmd, "arkhe", &mut io::stdout());
    Ok(CliExitCode::Ok)
}
