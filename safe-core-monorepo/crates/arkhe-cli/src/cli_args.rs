//! Definições de argumentos CLI (`clap`), localização de ajuda e detecção de saída JSON.

use std::ffi::OsString;
use std::path::PathBuf;

use arkhe_l10n::Locale;
use arkhe_safe_cli::replication_audit::{ReplicationOutputFormat, VerifyReplicationArgs};
use clap::{Args, Command as ClapCommand, CommandFactory, Parser, Subcommand, ValueEnum};

use crate::cli_l10n::t_for;

#[derive(Parser, Debug)]
#[command(name = "arkhe", version)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Commands,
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
pub(crate) struct ExportOvbArgs {
    /// Caminho de saída do arquivo .ovb
    #[arg(short, long)]
    pub(crate) output: PathBuf,
    /// Manifesto declarativo JSON (ovb-build.json) listando artefatos, recibos, política e WASM
    #[arg(long)]
    pub(crate) manifest: Option<PathBuf>,
    /// Artefato adicional a empacotar e atestar no pacote .ovb (pode ser repetido)
    #[arg(long = "artifact")]
    pub(crate) artifacts: Vec<PathBuf>,
    /// Especificação do assinador (file:<caminho>, <caminho>, env:<VAR> ou demo:<seed>)
    #[arg(long)]
    pub(crate) signer: Option<String>,
    /// Caminho da chave privada ML-DSA-65 (bytes crus ou hex) para assinar artefatos reais
    #[arg(long = "signing-key")]
    pub(crate) signing_key: Option<PathBuf>,
    /// Caminho opcional para arquivo policy.cbor personalizado
    #[arg(long)]
    pub(crate) policy: Option<PathBuf>,
    /// Caminho opcional para binário WebAssembly personalizado (wasm/verify.wasm)
    #[arg(long)]
    pub(crate) wasm: Option<PathBuf>,
    /// Embute os bytes dos artefatos em artifacts/<nome> dentro do arquivo .ovb
    #[arg(long = "embed-artifacts")]
    pub(crate) embed_artifacts: bool,
    /// Força a geração de um pacote de demonstração sintético
    #[arg(long)]
    pub(crate) demo: bool,
    /// Número de recibos AFiR a incluir no modo demo (1..=128)
    #[arg(long, default_value_t = 12)]
    pub(crate) receipts: usize,
    /// Semente determinística para geração das chaves e recibos no modo demo
    #[arg(long, default_value_t = 2026)]
    pub(crate) seed: u64,
    /// Emite saída estruturada em JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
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
pub(crate) enum VerifyCommands {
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
pub(crate) struct OracleArgs {
    #[arg(long, global = true, default_value = "localhost:50051")]
    pub(crate) oracle: String,
    #[arg(long, global = true)]
    pub(crate) json: bool,
    #[arg(long = "helper-bin", global = true)]
    pub(crate) helper_bin: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: OracleCommands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum OracleCommands {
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
pub(crate) enum OracleShardCommands {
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
pub(crate) enum OraclePortalCommands {
    Status,
    Financial {
        #[command(subcommand)]
        command: OraclePortalFinancialCommands,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum OraclePortalFinancialCommands {
    Dashboard,
    Status,
}

#[derive(Args, Debug)]
pub(crate) struct ReleaseArgs {
    #[arg(long = "release-bin", global = true)]
    pub(crate) release_bin: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: ReleaseCommands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum ReleaseCommands {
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
pub(crate) struct TuiArgs {
    #[arg(long = "tui-bin")]
    pub(crate) tui_bin: Option<PathBuf>,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub(crate) args: Vec<OsString>,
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

pub(crate) fn build_localized_command(locale: Locale) -> ClapCommand {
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

pub(crate) fn wants_json(cmd: &Commands) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;
    use clap::FromArgMatches;

    #[test]
    fn localized_command_exposes_top_level_namespaces() {
        for locale in [Locale::PtBr, Locale::EnUs] {
            let cmd = build_localized_command(locale);
            let names: Vec<&str> = cmd.get_subcommands().map(|s| s.get_name()).collect();
            assert!(names.contains(&"verify"));
            assert!(names.contains(&"oracle"));
            assert!(names.contains(&"release"));
            assert!(names.contains(&"tui"));
            assert!(names.contains(&"export-ovb"));
            assert!(names.contains(&"pack-ovb"));
            assert!(names.contains(&"keygen"));
        }
    }

    #[test]
    fn wants_json_detects_json_flag_and_format() {
        let cmd = build_localized_command(Locale::PtBr);
        let matches = cmd
            .try_get_matches_from(["arkhe", "verify", "ovb", "bundle.ovb", "--format", "json"])
            .expect("argumentos válidos");
        let parsed = Cli::from_arg_matches(&matches).expect("parse válido");
        assert!(wants_json(&parsed.command));
    }
}
