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
use std::fs;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};

use anyhow::{Context, Result};
use arkhe_l10n::{t_fmt_for, t_for, Locale};
use clap::{Args, Command as ClapCommand, CommandFactory, FromArgMatches, Parser, Subcommand};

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
#[command(name = "arkhe", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Offline verification namespace (zero-network)
    Verify {
        #[command(subcommand)]
        command: VerifyCommands,
    },
    /// Oracle daemon orchestration namespace (delegates to arkhe-oracle-helper)
    Oracle(OracleArgs),
    /// Release proof verification namespace (delegates to isolated release loader binary)
    Release(ReleaseArgs),
    /// Launch interactive Arkhe OS TUI (delegates to arkhe-tui)
    Tui(TuiArgs),

    // ── Backwards-compatible top-level aliases for offline verification ──────
    #[command(hide = true)]
    VerifyOvb {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        verbose: bool,
    },
    #[command(hide = true)]
    InspectOvb {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    ExportOvb {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 12)]
        receipts: usize,
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },
    #[command(hide = true)]
    TamperOvb {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3)]
        receipt: usize,
    },
    #[command(hide = true)]
    VerifyRelease {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    VerifyCustody {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    VerifyAttestation {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    VerifyAbsence {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    VerifyCosignatures {
        witnesses: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        #[arg(long)]
        json: bool,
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
    },
    #[command(hide = true)]
    InspectGguf {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(hide = true)]
    Blake3 { file: PathBuf },
    #[command(hide = true)]
    Sha256 { file: PathBuf },
    #[command(hide = true)]
    Info,
}

#[derive(Subcommand, Debug)]
enum VerifyCommands {
    #[command(alias = "verify-ovb")]
    Ovb {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        verbose: bool,
    },
    InspectOvb {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    ExportOvb {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 12)]
        receipts: usize,
        #[arg(long, default_value_t = 2026)]
        seed: u64,
    },
    TamperOvb {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = 3)]
        receipt: usize,
    },
    #[command(alias = "verify-release")]
    Release {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "verify-custody")]
    Custody {
        bundle: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "verify-attestation")]
    Attestation {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "verify-absence")]
    Absence {
        attestation: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long)]
        json: bool,
    },
    #[command(alias = "verify-cosignatures")]
    Cosignatures {
        witnesses: PathBuf,
        #[arg(long)]
        subject: PathBuf,
        #[arg(long = "trust-root")]
        trust_root: PathBuf,
        #[arg(long, default_value_t = 2)]
        threshold: u32,
        #[arg(long)]
        json: bool,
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
    },
    InspectGguf {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    Blake3 {
        file: PathBuf,
    },
    Sha256 {
        file: PathBuf,
    },
    Info,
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

fn build_localized_command(locale: Locale) -> ClapCommand {
    let mut cmd = Cli::command().about(t_for(locale, "cli.about"));

    cmd = cmd.mut_subcommand("verify", |sub| {
        sub.about(t_for(locale, "cli.ns.verify.about"))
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

    cmd
}

fn wants_json(cmd: &Commands) -> bool {
    match cmd {
        Commands::Oracle(o) => o.json,
        Commands::Verify {
            command:
                VerifyCommands::Ovb { json, .. }
                | VerifyCommands::InspectOvb { json, .. }
                | VerifyCommands::Release { json, .. }
                | VerifyCommands::Custody { json, .. }
                | VerifyCommands::Attestation { json, .. }
                | VerifyCommands::Absence { json, .. }
                | VerifyCommands::Cosignatures { json, .. }
                | VerifyCommands::Gguf { json, .. }
                | VerifyCommands::InspectGguf { json, .. },
        }
        | Commands::VerifyOvb { json, .. }
        | Commands::InspectOvb { json, .. }
        | Commands::VerifyRelease { json, .. }
        | Commands::VerifyCustody { json, .. }
        | Commands::VerifyAttestation { json, .. }
        | Commands::VerifyAbsence { json, .. }
        | Commands::VerifyCosignatures { json, .. }
        | Commands::VerifyGguf { json, .. }
        | Commands::InspectGguf { json, .. } => *json,
        _ => false,
    }
}

fn main() -> ExitCode {
    let locale = Locale::from_env();
    let matches = build_localized_command(locale).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("arkhe: {e}");
            return ExitCode::from(EXIT_INPUT);
        }
    };
    let json_errors = wants_json(&cli.command);
    match run(cli.command, locale) {
        Ok(code) => code,
        Err(err) => {
            if json_errors {
                let payload = serde_json::json!({
                    "ok": false,
                    "error": format!("{err:#}"),
                });
                if let Ok(s) = serde_json::to_string_pretty(&payload) {
                    eprintln!("{s}");
                } else {
                    eprintln!("arkhe: {err:#}");
                }
            } else {
                eprintln!("arkhe: {err:#}");
            }
            ExitCode::from(EXIT_INPUT)
        }
    }
}

fn run(command: Commands, locale: Locale) -> Result<ExitCode> {
    match command {
        Commands::Verify { command } => run_verify(command, locale),
        Commands::Oracle(args) => run_oracle(args, locale),
        Commands::Release(args) => run_release(args, locale),
        Commands::Tui(args) => run_tui(args, locale),
        // Backwards-compatible aliases
        Commands::VerifyOvb {
            bundle,
            json,
            verbose,
        } => run_verify(
            VerifyCommands::Ovb {
                bundle,
                json,
                verbose,
            },
            locale,
        ),
        Commands::InspectOvb { bundle, json } => {
            run_verify(VerifyCommands::InspectOvb { bundle, json }, locale)
        }
        Commands::ExportOvb {
            output,
            receipts,
            seed,
        } => run_verify(
            VerifyCommands::ExportOvb {
                output,
                receipts,
                seed,
            },
            locale,
        ),
        Commands::TamperOvb {
            input,
            output,
            receipt,
        } => run_verify(
            VerifyCommands::TamperOvb {
                input,
                output,
                receipt,
            },
            locale,
        ),
        Commands::VerifyRelease { bundle, json } => {
            run_verify(VerifyCommands::Release { bundle, json }, locale)
        }
        Commands::VerifyCustody { bundle, json } => {
            run_verify(VerifyCommands::Custody { bundle, json }, locale)
        }
        Commands::VerifyAttestation {
            attestation,
            trust_root,
            json,
        } => run_verify(
            VerifyCommands::Attestation {
                attestation,
                trust_root,
                json,
            },
            locale,
        ),
        Commands::VerifyAbsence {
            attestation,
            trust_root,
            json,
        } => run_verify(
            VerifyCommands::Absence {
                attestation,
                trust_root,
                json,
            },
            locale,
        ),
        Commands::VerifyCosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
        } => run_verify(
            VerifyCommands::Cosignatures {
                witnesses,
                subject,
                trust_root,
                threshold,
                json,
            },
            locale,
        ),
        Commands::VerifyGguf {
            file,
            manifest,
            trust_root,
            json,
        } => run_verify(
            VerifyCommands::Gguf {
                file,
                manifest,
                trust_root,
                json,
            },
            locale,
        ),
        Commands::InspectGguf { file, json } => {
            run_verify(VerifyCommands::InspectGguf { file, json }, locale)
        }
        Commands::Blake3 { file } => run_verify(VerifyCommands::Blake3 { file }, locale),
        Commands::Sha256 { file } => run_verify(VerifyCommands::Sha256 { file }, locale),
        Commands::Info => run_verify(VerifyCommands::Info, locale),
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
            anyhow::anyhow!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.err.spawn_helper",
                    &[
                        ("bin", &bin.display().to_string()),
                        ("detail", &err.to_string()),
                    ],
                )
            )
        })?;
    let code = status
        .code()
        .and_then(|c| u8::try_from(c).ok())
        .unwrap_or(if status.success() { EXIT_OK } else { EXIT_FAIL });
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

fn run_verify(command: VerifyCommands, locale: Locale) -> Result<ExitCode> {
    match command {
        VerifyCommands::Ovb {
            bundle,
            json,
            verbose,
        } => run_verify_ovb(&bundle, json, verbose, locale),
        VerifyCommands::Release { bundle, json } => run_verify_ovb(&bundle, json, false, locale),
        VerifyCommands::Custody { bundle, json } => run_verify_ovb(&bundle, json, true, locale),
        VerifyCommands::InspectOvb { bundle, json } => run_inspect_ovb(&bundle, json, locale),
        VerifyCommands::ExportOvb {
            output,
            receipts,
            seed,
        } => {
            let bytes = build_demo_ovb_bundle(receipts, seed).map_err(|e| {
                anyhow::anyhow!(
                    "{}",
                    t_fmt_for(locale, "cli.err.build_ovb", &[("detail", &e.to_string())])
                )
            })?;
            fs::write(&output, &bytes).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.write_file",
                    &[("path", &output.display().to_string())],
                )
            })?;
            let report = verify_ovb_bundle(&bytes);
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.ovb_exported",
                    &[
                        ("path", &output.display().to_string()),
                        ("bytes", &bytes.len().to_string()),
                        ("receipts", &report.metadata.receipt_count.to_string()),
                        ("passed", &report.passed_checks.to_string()),
                        ("total", &report.total_checks.to_string()),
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
            Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
        }
        VerifyCommands::TamperOvb {
            input,
            output,
            receipt,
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
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.ovb_tampered",
                    &[
                        ("path", &output.display().to_string()),
                        ("receipt", &format!("{:02}", receipt + 1)),
                    ],
                )
            );
            Ok(ExitCode::from(EXIT_OK))
        }
        VerifyCommands::Attestation {
            attestation,
            trust_root,
            json,
        }
        | VerifyCommands::Absence {
            attestation,
            trust_root,
            json,
        } => run_verify_attestation(&attestation, &trust_root, json, locale),
        VerifyCommands::Cosignatures {
            witnesses,
            subject,
            trust_root,
            threshold,
            json,
        } => {
            let subject_bytes = fs::read(&subject).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &subject.display().to_string())],
                )
            })?;
            let witnesses_str = fs::read_to_string(&witnesses).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &witnesses.display().to_string())],
                )
            })?;
            let parsed_witnesses: Vec<WitnessJson> = serde_json::from_str(&witnesses_str)
                .with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.invalid_json",
                        &[("path", &witnesses.display().to_string())],
                    )
                })?;
            let tr_str = fs::read_to_string(&trust_root).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &trust_root.display().to_string())],
                )
            })?;
            let tr = TrustRoot::parse(&tr_str).map_err(|e| {
                anyhow::anyhow!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.err.invalid_trust_root",
                        &[("detail", &e.to_string())],
                    )
                )
            })?;
            let report = verify_witness_quorum(&subject_bytes, &parsed_witnesses, &tr, threshold);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "cli.out.quorum",
                        &[
                            ("status", if report.ok { "PASS" } else { "FAIL" }),
                            ("valid", &report.valid_witnesses.to_string()),
                            ("required", &report.required.to_string()),
                        ],
                    )
                );
                if let Some(err) = &report.error {
                    println!("{}", t_fmt_for(locale, "cli.out.cause", &[("cause", err)]));
                }
            }
            Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
        }
        VerifyCommands::Gguf {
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
        VerifyCommands::InspectGguf { file, json } => run_inspect_gguf(&file, json, locale),
        VerifyCommands::Blake3 { file } => {
            let bytes = fs::read(&file).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &file.display().to_string())],
                )
            })?;
            println!("{}  {}", blake3_hex(&bytes), file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        VerifyCommands::Sha256 { file } => {
            let mut f = fs::File::open(&file).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.open_file",
                    &[("path", &file.display().to_string())],
                )
            })?;
            let digest = model_digest_reader(BufReader::new(&mut f)).with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.read_file",
                    &[("path", &file.display().to_string())],
                )
            })?;
            println!("{digest}  {}", file.display());
            Ok(ExitCode::from(EXIT_OK))
        }
        VerifyCommands::Info => {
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
            Ok(ExitCode::from(EXIT_OK))
        }
    }
}

fn run_verify_ovb(bundle: &Path, json: bool, verbose: bool, locale: Locale) -> Result<ExitCode> {
    let bytes = fs::read(bundle).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.read_file",
            &[("path", &bundle.display().to_string())],
        )
    })?;
    let report = verify_ovb_bundle(&bytes);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print_ovb_report(bundle, &report, verbose, locale);
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn run_inspect_ovb(bundle: &Path, json: bool, locale: Locale) -> Result<ExitCode> {
    let bytes = fs::read(bundle).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.read_file",
            &[("path", &bundle.display().to_string())],
        )
    })?;
    let report = verify_ovb_bundle(&bytes);
    if json {
        println!("{}", serde_json::to_string_pretty(&report.metadata)?);
    } else {
        let unknown = t_for(locale, "cli.out.unknown");
        let unavailable = t_for(locale, "cli.out.unavailable");
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.file_line",
                &[
                    ("path", &bundle.display().to_string()),
                    ("bytes", &report.metadata.archive_bytes.to_string()),
                ],
            )
        );
        println!(
            "v{}",
            report
                .metadata
                .format_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| unknown.to_string())
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.algorithm",
                &[(
                    "alg",
                    report.metadata.algorithm.as_deref().unwrap_or(unknown)
                )],
            )
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.bundle_id",
                &[(
                    "id",
                    report.metadata.bundle_id.as_deref().unwrap_or(unavailable)
                )],
            )
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.mmr_root",
                &[(
                    "root",
                    report.metadata.mmr_root.as_deref().unwrap_or(unavailable)
                )],
            )
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.verdict",
                &[
                    ("status", if report.ok { "PASS" } else { "FAIL" }),
                    ("passed_phases", &report.passed_phases.to_string()),
                    ("total_phases", &report.total_phases.to_string()),
                    ("passed_checks", &report.passed_checks.to_string()),
                    ("total_checks", &report.total_checks.to_string()),
                ],
            )
        );
    }
    Ok(ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAIL }))
}

fn print_ovb_report(bundle: &Path, report: &OvbVerificationReport, verbose: bool, locale: Locale) {
    println!("{}", t_for(locale, "cli.out.ovb_title"));
    println!(
        "{}",
        t_fmt_for(
            locale,
            "cli.out.file_line",
            &[
                ("path", &bundle.display().to_string()),
                ("bytes", &report.metadata.archive_bytes.to_string()),
            ],
        )
    );
    if let Some(id) = &report.metadata.bundle_id {
        println!("{}", t_fmt_for(locale, "cli.out.bundle_id", &[("id", id)]));
    }
    if let Some(alg) = &report.metadata.algorithm {
        println!(
            "{}",
            t_fmt_for(locale, "cli.out.algorithm", &[("alg", alg)])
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
                t_fmt_for(locale, "cli.out.cause", &[("cause", err)])
            );
        }
        if verbose {
            for check in &phase.checks {
                let cmark = if check.ok {
                    t_for(locale, "verify.status.passed")
                } else {
                    t_for(locale, "verify.status.failed")
                };
                println!("         - {cmark} {} {}", check.id, check.label);
                if let Some(detail) = &check.detail {
                    println!("           {detail}");
                }
            }
        }
    }
    println!();
    println!(
        "{}",
        t_fmt_for(
            locale,
            "cli.out.verdict",
            &[
                ("status", if report.ok { "PASS" } else { "FAIL" }),
                ("passed_phases", &report.passed_phases.to_string()),
                ("total_phases", &report.total_phases.to_string()),
                ("passed_checks", &report.passed_checks.to_string()),
                ("total_checks", &report.total_checks.to_string()),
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
    let att_json = fs::read_to_string(attestation).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.read_file",
            &[("path", &attestation.display().to_string())],
        )
    })?;
    let tr_json = fs::read_to_string(trust_root).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.read_file",
            &[("path", &trust_root.display().to_string())],
        )
    })?;
    let tr = TrustRoot::parse(&tr_json).map_err(|e| {
        anyhow::anyhow!(
            "{}",
            t_fmt_for(
                locale,
                "cli.err.invalid_trust_root",
                &[("detail", &e.to_string())],
            )
        )
    })?;
    let report = verify_attestation(&att_json, &tr);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.attestation",
                &[
                    ("status", if report.ok { "PASS" } else { "FAIL" }),
                    ("sha256", &report.sha256.to_string()),
                    ("signature", &report.signature.to_string()),
                    ("inclusion", &report.inclusion.to_string()),
                    ("quorum", &report.quorum.to_string()),
                ],
            )
        );
        if let Some(err) = &report.error {
            println!("{}", t_fmt_for(locale, "cli.out.cause", &[("cause", err)]));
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

    let mut f = fs::File::open(file).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.open_file",
            &[("path", &file.display().to_string())],
        )
    })?;
    let file_len = f
        .metadata()
        .with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_metadata",
                &[("path", &file.display().to_string())],
            )
        })?
        .len();

    let limits = SanitizeLimits::default();
    let sanitize = sanitize_gguf_reader_with_limits(BufReader::new(&mut f), file_len, &limits)
        .with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.sanitize_gguf",
                &[("path", &file.display().to_string())],
            )
        })?;
    if !sanitize.ok {
        if json {
            println!("{}", serde_json::to_string_pretty(&sanitize)?);
        } else {
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.gguf_gate0_fail",
                    &[("rejection", &format!("{:?}", sanitize.rejection))],
                )
            );
        }
        return Ok(ExitCode::from(EXIT_FAIL));
    }

    f.seek(SeekFrom::Start(0))?;
    if let Some(manifest_path) = manifest {
        let manifest_json = fs::read_to_string(manifest_path).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_file",
                &[("path", &manifest_path.display().to_string())],
            )
        })?;
        let tr = match trust_root {
            Some(p) => {
                let s = fs::read_to_string(p).with_context(|| {
                    t_fmt_for(
                        locale,
                        "cli.err.read_file",
                        &[("path", &p.display().to_string())],
                    )
                })?;
                TrustRoot::parse(&s).map_err(|e| {
                    anyhow::anyhow!(
                        "{}",
                        t_fmt_for(
                            locale,
                            "cli.err.invalid_trust_root",
                            &[("detail", &e.to_string())],
                        )
                    )
                })?
            }
            None => TrustRoot::default(),
        };
        let report =
            verify_model_attestation_reader(BufReader::new(&mut f), file_len, &manifest_json, &tr)?;
        if json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "cli.out.gguf_result",
                    &[
                        ("status", if report.ok { "PASS" } else { "FAIL" }),
                        ("header", &report.header.ok.to_string()),
                        (
                            "digest",
                            &report.link.as_ref().is_some_and(|l| l.ok).to_string()
                        ),
                        ("attestation", &report.attestation.ok.to_string()),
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

    let mut f = fs::File::open(file).with_context(|| {
        t_fmt_for(
            locale,
            "cli.err.open_file",
            &[("path", &file.display().to_string())],
        )
    })?;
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
        println!(
            "{}",
            t_fmt_for(
                locale,
                "cli.out.gguf_inspect",
                &[
                    ("status", status),
                    ("version", &format!("{:?}", header.version)),
                    ("tensors", &format!("{:?}", header.tensor_count)),
                    ("digest", &digest),
                ],
            )
        );
    }
    Ok(ExitCode::from(if header.ok { EXIT_OK } else { EXIT_FAIL }))
}
