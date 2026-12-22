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

mod cli_args;
mod cli_l10n;
mod ovb_export;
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
use clap::{Command as ClapCommand, FromArgMatches};
use cli_args::{
    build_localized_command, wants_json, Cli, Commands, OracleArgs, OracleCommands,
    OraclePortalCommands, OraclePortalFinancialCommands, OracleShardCommands, ReleaseArgs,
    ReleaseCommands, TuiArgs, VerifyCommands,
};
pub(crate) use cli_args::{OutputFormat, TrustRootCommands, VerifyOvbArgs};
use cli_l10n::{t_fmt_for, t_for};
use ovb_export::{run_export_ovb, run_keygen, run_pack_ovb};
use serde::Serialize;

use arkhe_verify::gguf::model_digest_reader;
use arkhe_verify::{blake3_hex, tamper_ovb_receipt_byte, verify_witness_quorum, WitnessJson};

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
