//! Manipuladores de verificação e inspeção offline (OVB em lote, atestações e modelos GGUF).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use arkhe_l10n::Locale;
use arkhe_safe_cli::json_contract::{CliErrorCode, CliExitCode};
use arkhe_verify::gguf::{
    model_digest_reader, parse_header, verify_model_attestation_reader, HEADER_LEN,
};
use arkhe_verify::sanitize::{sanitize_gguf_reader_with_limits, SanitizeLimits};
use arkhe_verify::{
    build_sarif_report, verify_attestation, verify_ovb_bundle_with_trust_root,
    OvbVerificationReport, SarifBundleOutcome,
};
use serde::Serialize;

use crate::cli_l10n::{t_fmt_for, t_for};
use crate::trust_root::{load_optional_trust_root, load_required_trust_root};
use crate::{
    emit_json_error, is_stdin_path, read_input_bytes, read_input_string, write_output,
    OutputFormat, VerifyOvbArgs,
};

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
        if is_stdin_path(input) {
            found.insert(input.clone());
        } else if input.is_dir() {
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
    ok: bool,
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

fn read_bundle_bytes(path: &Path, locale: Locale) -> Result<Vec<u8>> {
    if is_stdin_path(path) {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .with_context(|| t_fmt_for(locale, "cli.err.read_bundle", &[("path", "-")]))?;
        Ok(buf)
    } else {
        fs::read(path).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_bundle",
                &[("path", &path.display().to_string())],
            )
        })
    }
}

fn ovb_report_passed(report: &OvbVerificationReport, allow_untrusted_signer: bool) -> bool {
    report.ok
        || (allow_untrusted_signer && format!("{:?}", report.verdict_kind) == "UntrustedSigner")
}

pub(crate) fn run_verify_ovb_batch(
    args: &VerifyOvbArgs,
    default_verbose: bool,
    locale: Locale,
) -> Result<CliExitCode> {
    let format = if args.json {
        OutputFormat::Json
    } else {
        args.format
    };
    let verbose = args.verbose || default_verbose;

    let stdin_count = args.bundles.iter().filter(|p| is_stdin_path(p)).count();
    if stdin_count > 1 {
        bail!("stdin (`-`) pode ser informado no máximo uma vez por invocação");
    }

    let trust_root = if args.allow_untrusted_signer {
        None
    } else {
        Some(load_required_trust_root(
            args.trust_root.as_deref(),
            locale,
        )?)
    };
    let untrusted_signer = trust_root.is_none();
    if args.allow_untrusted_signer && format != OutputFormat::Json {
        eprintln!(
            "AVISO: verificação sem trust root (--allow-untrusted-signer): autenticidade do signatário NÃO verificada."
        );
    }

    let (targets, is_batch) = collect_ovb_paths(&args.bundles, locale)?;

    // Preserva erro de I/O (CliExitCode::IoOrEnvironment) quando um único arquivo inexistente é informado.
    if !is_batch && targets.len() == 1 {
        let bundle = &targets[0];
        let bytes = read_bundle_bytes(bundle, locale)?;
        let report = verify_ovb_bundle_with_trust_root(&bytes, trust_root.as_ref());
        let rendered = match format {
            OutputFormat::Json => serde_json::to_string_pretty(&report)?,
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
                serde_json::to_string_pretty(&sarif)?
            }
            OutputFormat::Text => {
                format_ovb_report(bundle, &report, verbose, untrusted_signer, locale)
            }
        };
        write_output(args.output.as_deref(), &rendered, locale)?;
        let passed = ovb_report_passed(&report, args.allow_untrusted_signer);
        return Ok(if passed {
            CliExitCode::Ok
        } else {
            CliExitCode::VerificationFailed
        });
    }

    let stdin_bytes: Option<std::result::Result<Vec<u8>, String>> =
        if targets.iter().any(|p| is_stdin_path(p)) {
            Some(read_input_bytes(Path::new("-"), locale).map_err(|e| format!("{e:#}")))
        } else {
            None
        };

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
                let read_result: std::result::Result<Vec<u8>, String> = if is_stdin_path(path) {
                    match &stdin_bytes {
                        Some(Ok(bytes)) => Ok(bytes.clone()),
                        Some(Err(err)) => Err(err.clone()),
                        None => Err("stdin não carregado".to_string()),
                    }
                } else {
                    fs::read(path).map_err(|err| {
                        let path_disp = path.display().to_string();
                        let msg = t_fmt_for(locale, "cli.err.read_bundle", &[("path", &path_disp)]);
                        format!("{msg}: {err}")
                    })
                };
                let entry = match read_result {
                    Ok(bytes) => {
                        let report = verify_ovb_bundle_with_trust_root(&bytes, trust_root.as_ref());
                        if !ovb_report_passed(&report, args.allow_untrusted_signer)
                            && args.fail_fast
                        {
                            stop_flag.store(true, Ordering::Release);
                        }
                        VerifiedEntry {
                            index: idx,
                            path: path.clone(),
                            report: Some(report),
                            io_error: None,
                        }
                    }
                    Err(io_error) => {
                        if args.fail_fast {
                            stop_flag.store(true, Ordering::Release);
                        }
                        VerifiedEntry {
                            index: idx,
                            path: path.clone(),
                            report: None,
                            io_error: Some(io_error),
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
        .filter(|e| {
            e.report
                .as_ref()
                .is_some_and(|r| ovb_report_passed(r, args.allow_untrusted_signer))
        })
        .count();
    let any_io_error = entries.iter().any(|e| e.io_error.is_some());
    let total = entries.len();
    let failed = total - passed;
    let all_ok = failed == 0 && total > 0;

    let rendered = match format {
        OutputFormat::Json if args.json && args.format != OutputFormat::Json => {
            let mut buf = String::new();
            for entry in entries {
                if let Some(report) = entry.report {
                    let _ = writeln!(buf, "{}", serde_json::to_string(&report)?);
                } else if let Some(io_err) = entry.io_error {
                    emit_json_error(CliErrorCode::IoError, io_err);
                }
            }
            buf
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
                        ok: e.report.as_ref().is_some_and(|r| r.ok),
                        report: e.report,
                        error: e.io_error,
                    })
                    .collect(),
            };
            serde_json::to_string_pretty(&batch)?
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
            serde_json::to_string_pretty(&sarif)?
        }
        OutputFormat::Text => {
            let mut buf = String::new();
            for (i, entry) in entries.iter().enumerate() {
                if i > 0 {
                    let _ = writeln!(
                        buf,
                        "------------------------------------------------------------"
                    );
                }
                if let Some(report) = &entry.report {
                    buf.push_str(&format_ovb_report(
                        &entry.path,
                        report,
                        verbose,
                        untrusted_signer,
                        locale,
                    ));
                } else if let Some(io_err) = &entry.io_error {
                    let path_disp = entry.path.display().to_string();
                    let _ = writeln!(buf, "{}", t_for(locale, "cli.out.ovb_title"));
                    let _ = writeln!(
                        buf,
                        "{}",
                        t_fmt_for(locale, "cli.out.file_label", &[("path", &path_disp)])
                    );
                    let _ = writeln!(
                        buf,
                        "{}",
                        t_fmt_for(locale, "cli.out.verdict_fail_io", &[("error", io_err)])
                    );
                }
            }
            let _ = writeln!(buf);
            let status = if all_ok { "PASS" } else { "FAIL" };
            let passed_s = passed.to_string();
            let total_s = total.to_string();
            let failed_s = failed.to_string();
            let _ = writeln!(
                buf,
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
            buf
        }
    };
    write_output(args.output.as_deref(), &rendered, locale)?;

    let exit_code = if any_io_error {
        CliExitCode::IoOrEnvironment
    } else if all_ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    };
    Ok(exit_code)
}

pub(crate) fn run_inspect_ovb(
    bundle: &Path,
    json: bool,
    trust_root_path: Option<&Path>,
    allow_untrusted_signer: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    let bytes = read_bundle_bytes(bundle, locale)?;
    let trust_root = load_optional_trust_root(trust_root_path, allow_untrusted_signer, locale)?;
    let report = verify_ovb_bundle_with_trust_root(&bytes, trust_root.as_ref());
    let rendered = if json {
        serde_json::to_string_pretty(&report.metadata)?
    } else {
        let mut buf = String::new();
        let unknown = t_for(locale, "cli.out.unknown");
        let unavailable = t_for(locale, "cli.out.unavailable");
        let _ = writeln!(
            buf,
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
        let _ = writeln!(
            buf,
            "v{}",
            report
                .metadata
                .format_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| unknown.to_string())
        );
        let _ = writeln!(
            buf,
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
        let _ = writeln!(
            buf,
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
        let _ = writeln!(
            buf,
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
        if trust_root.is_none() {
            let _ = writeln!(
                buf,
                "AVISO: signatário NÃO autenticado (sem --trust-root); apenas integridade estrutural verificada."
            );
        }
        let _ = writeln!(
            buf,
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
        buf
    };
    write_output(output, &rendered, locale)?;
    let exit_ok = if trust_root.is_some() {
        report.ok
    } else {
        report.metadata.format_version.is_some()
    };
    Ok(if exit_ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    })
}

fn format_ovb_report(
    bundle: &Path,
    report: &OvbVerificationReport,
    verbose: bool,
    untrusted_signer: bool,
    locale: Locale,
) -> String {
    let mut buf = String::new();
    let _ = writeln!(buf, "{}", t_for(locale, "cli.out.ovb_title"));
    let _ = writeln!(
        buf,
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
        let _ = writeln!(
            buf,
            "{}",
            t_fmt_for(locale, "cli.out.bundle_id", &[("id", id)])
        );
    }
    if let Some(alg) = &report.metadata.algorithm {
        let _ = writeln!(
            buf,
            "{}",
            t_fmt_for(locale, "cli.out.algorithm", &[("alg", alg)])
        );
    }
    if let Some(root) = &report.metadata.mmr_root {
        let _ = writeln!(
            buf,
            "{}",
            t_fmt_for(locale, "cli.out.mmr_root", &[("root", root)])
        );
    }
    let _ = writeln!(buf);
    for phase in &report.phases {
        let mark = if phase.ok { "[PASS]" } else { "[FAIL]" };
        let phase_key = format!("ovb.phase.{}", phase.key);
        let localized = t_for(locale, &phase_key);
        let phase_label = if localized == phase_key {
            phase.label.as_str()
        } else {
            localized
        };
        let _ = writeln!(
            buf,
            "  {mark} {:<36} {}/{}",
            phase_label, phase.passed_checks, phase.total_checks
        );
        if let Some(err) = &phase.error {
            let _ = writeln!(
                buf,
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
                let _ = writeln!(buf, "         - {cmark} {} {}", check.id, check.label);
                if let Some(detail) = &check.detail {
                    let _ = writeln!(buf, "           {detail}");
                }
            }
        }
    }
    let _ = writeln!(buf);
    let (hash_passed, hash_total) = report
        .phases
        .iter()
        .filter(|p| {
            matches!(
                p.key.as_str(),
                "bundle_id" | "file_integrity" | "wasm_digest" | "mmr_consistency"
            )
        })
        .fold((0usize, 0usize), |(passed_acc, total_acc), p| {
            (passed_acc + p.passed_checks, total_acc + p.total_checks)
        });
    let hash_passed_str = hash_passed.to_string();
    let hash_total_str = hash_total.to_string();
    let algorithm_str = report.metadata.algorithm.as_deref().unwrap_or("BLAKE3");
    let receipts_str = report.metadata.receipt_count.to_string();
    let mmr_root_str = report
        .metadata
        .mmr_root
        .as_deref()
        .unwrap_or_else(|| t_for(locale, "cli.out.unavailable"));
    let total_checks_str = report.total_checks.to_string();
    let total_phases_str = report.total_phases.to_string();
    let archive_bytes_str = report.metadata.archive_bytes.to_string();
    let _ = writeln!(
        buf,
        "{}",
        t_for(locale, "cli.out.replication.summary_title")
    );
    let _ = writeln!(
        buf,
        "  {}",
        t_fmt_for(
            locale,
            "cli.out.replication.hashes",
            &[
                ("passed", &hash_passed_str),
                ("total", &hash_total_str),
                ("algorithm", algorithm_str),
            ],
        )
    );
    let _ = writeln!(
        buf,
        "  {}",
        t_fmt_for(
            locale,
            "cli.out.replication.seeds",
            &[("receipts", &receipts_str), ("mmr_root", mmr_root_str)],
        )
    );
    let _ = writeln!(
        buf,
        "  {}",
        t_fmt_for(
            locale,
            "cli.out.replication.compute_cost",
            &[
                ("total_checks", &total_checks_str),
                ("total_phases", &total_phases_str),
                ("bytes", &archive_bytes_str),
            ],
        )
    );
    let _ = writeln!(buf);
    if untrusted_signer {
        let _ = writeln!(
            buf,
            "AVISO: signatário NÃO autenticado (--allow-untrusted-signer); resultado cobre apenas integridade estrutural."
        );
    }
    let _ = writeln!(
        buf,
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
    buf
}

pub(crate) fn run_verify_attestation(
    attestation: &Path,
    trust_root: Option<&Path>,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    let att_json = read_input_string(attestation, locale)?;
    let tr = load_required_trust_root(trust_root, locale)?;
    let report = verify_attestation(&att_json, &tr);
    let rendered = if json {
        serde_json::to_string_pretty(&report)?
    } else {
        let mut buf = t_fmt_for(
            locale,
            "cli.out.attestation",
            &[
                ("status", if report.ok { "PASS" } else { "FAIL" }),
                ("sha256", &report.sha256.to_string()),
                ("signature", &report.signature.to_string()),
                ("inclusion", &report.inclusion.to_string()),
                ("quorum", &report.quorum.to_string()),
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
    write_output(output, &rendered, locale)?;
    Ok(if report.ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    })
}

pub(crate) fn run_verify_gguf(
    file: &Path,
    manifest: Option<&Path>,
    trust_root: Option<&Path>,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    if is_stdin_path(file) {
        let bytes = read_input_bytes(file, locale)?;
        let file_len = bytes.len() as u64;
        let mut cursor = Cursor::new(bytes);
        verify_gguf_reader(
            &mut cursor,
            file_len,
            file,
            manifest,
            trust_root,
            json,
            output,
            locale,
        )
    } else {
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
        verify_gguf_reader(
            &mut f, file_len, file, manifest, trust_root, json, output, locale,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_gguf_reader<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
    file: &Path,
    manifest: Option<&Path>,
    trust_root: Option<&Path>,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    let limits = SanitizeLimits::default();
    let sanitize =
        sanitize_gguf_reader_with_limits(BufReader::new(&mut *reader), file_len, &limits)
            .with_context(|| {
                t_fmt_for(
                    locale,
                    "cli.err.sanitize_gguf",
                    &[("path", &file.display().to_string())],
                )
            })?;
    if !sanitize.ok {
        let rendered = if json {
            serde_json::to_string_pretty(&sanitize)?
        } else {
            t_fmt_for(
                locale,
                "cli.out.gguf_gate0_fail",
                &[("rejection", &format!("{:?}", sanitize.rejection))],
            )
        };
        write_output(output, &rendered, locale)?;
        return Ok(CliExitCode::VerificationFailed);
    }

    reader.seek(SeekFrom::Start(0))?;
    if let Some(manifest_path) = manifest {
        let manifest_json = fs::read_to_string(manifest_path).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.read_file",
                &[("path", &manifest_path.display().to_string())],
            )
        })?;
        let tr = load_optional_trust_root(trust_root, false, locale)?.unwrap_or_default();
        let report =
            verify_model_attestation_reader(BufReader::new(reader), file_len, &manifest_json, &tr)?;
        let rendered = if json {
            serde_json::to_string_pretty(&report)?
        } else {
            t_fmt_for(
                locale,
                "cli.out.gguf_result",
                &[
                    ("status", if report.ok { "PASS" } else { "FAIL" }),
                    ("header", &report.header.ok.to_string()),
                    (
                        "digest",
                        &report.link.as_ref().is_some_and(|l| l.ok).to_string(),
                    ),
                    ("attestation", &report.attestation.ok.to_string()),
                ],
            )
        };
        write_output(output, &rendered, locale)?;
        Ok(if report.ok {
            CliExitCode::Ok
        } else {
            CliExitCode::VerificationFailed
        })
    } else {
        inspect_gguf_reader(reader, json, output, locale)
    }
}

pub(crate) fn run_inspect_gguf(
    file: &Path,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    if is_stdin_path(file) {
        let bytes = read_input_bytes(file, locale)?;
        let mut cursor = Cursor::new(bytes);
        inspect_gguf_reader(&mut cursor, json, output, locale)
    } else {
        let mut f = fs::File::open(file).with_context(|| {
            t_fmt_for(
                locale,
                "cli.err.open_file",
                &[("path", &file.display().to_string())],
            )
        })?;
        inspect_gguf_reader(&mut f, json, output, locale)
    }
}

fn inspect_gguf_reader<R: Read + Seek>(
    reader: &mut R,
    json: bool,
    output: Option<&Path>,
    locale: Locale,
) -> Result<CliExitCode> {
    let mut header_buf = [0u8; HEADER_LEN];
    let n = reader.read(&mut header_buf)?;
    let header = parse_header(&header_buf[..n]);
    reader.seek(SeekFrom::Start(0))?;
    let digest = model_digest_reader(BufReader::new(reader))?;

    let rendered = if json {
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": header.ok,
            "header": header,
            "sha256_hex": digest,
        }))?
    } else {
        let status = if header.ok {
            t_for(locale, "cli.out.valid")
        } else {
            t_for(locale, "cli.out.invalid")
        };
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
    };
    write_output(output, &rendered, locale)?;
    Ok(if header.ok {
        CliExitCode::Ok
    } else {
        CliExitCode::VerificationFailed
    })
}
