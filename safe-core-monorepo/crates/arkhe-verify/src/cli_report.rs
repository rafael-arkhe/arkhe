//! Construtores de gates e formatadores de relatório do CLI `arkhe-verify`.
//!
//! Este módulo pertence exclusivamente ao binário `src/main.rs` (separado de
//! `src/report.rs`, que expõe os tipos de relatório estruturado da biblioteca
//! `arkhe-verify`).

use arkhe_l10n::{t_fmt_for, t_for, Locale};
use arkhe_verify::gguf::{GgufAttestationReport, GgufHeaderReport};
use arkhe_verify::sanitize::{SanitizeLimits, SanitizeReport};
use arkhe_verify::TrustRoot;

use crate::{Args, Gate, Status, EXIT_GATES};

/// Um valor de cabeçalho, ou `?` quando os bytes não estavam presentes.
fn field<T: std::fmt::Display>(value: Option<T>) -> String {
    match value {
        Some(value) => value.to_string(),
        None => "?".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn print_report(
    args: &Args,
    locale: Locale,
    file_len: u64,
    sanitize: &SanitizeReport,
    limits: &SanitizeLimits,
    trust_root: Option<&TrustRoot>,
    report: Option<&GgufAttestationReport>,
    gates: &[Gate],
) {
    let file_path = args.file.display().to_string();
    let file_bytes = file_len.to_string();

    println!("{}", t_for(locale, "verify.report.title"));
    println!();
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.report.file",
            &[("path", &file_path), ("bytes", &file_bytes)],
        )
    );
    match &args.manifest {
        Some(path) => {
            let p = path.display().to_string();
            println!(
                "{}",
                t_fmt_for(locale, "verify.report.manifest_path", &[("path", &p)])
            );
        }
        None => println!("{}", t_for(locale, "verify.report.manifest_none")),
    }
    match trust_root {
        Some(trust_root) => {
            let count = trust_root.len().to_string();
            let suffix = if args.trust_root.is_none() {
                t_for(locale, "verify.report.trust_root_no_flag")
            } else {
                ""
            };
            println!(
                "{}",
                t_fmt_for(
                    locale,
                    "verify.report.trust_root_count",
                    &[("count", &count), ("suffix", suffix)],
                )
            );
        }
        None => {
            println!("{}", t_for(locale, "verify.report.trust_root_not_read"));
        }
    }
    println!();

    print_gate_0(locale, sanitize, limits, args.verbose);
    println!();

    println!("{}", t_for(locale, "verify.report.gates_heading"));
    for gate in gates {
        println!(
            "  {} {:<13} {}",
            gate.status.mark(locale),
            gate.name,
            gate.summary
        );
        if args.verbose {
            for line in &gate.detail {
                println!("              {line}");
            }
        }
    }

    if let Some(report) = report {
        let ok = report.ok.to_string();
        let header = report.header.ok.to_string();
        let digest = report.link.as_ref().is_some_and(|link| link.ok).to_string();
        let payload = report.payload_is_model.to_string();
        let pipeline = report.attestation.ok.to_string();
        let sha256 = report.attestation.sha256.to_string();
        let signature = report.attestation.signature.to_string();
        let inclusion = report.attestation.inclusion.to_string();
        let quorum = report.attestation.quorum.to_string();

        println!();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "verify.report.core_line",
                &[
                    ("ok", &ok),
                    ("header", &header),
                    ("digest", &digest),
                    ("payload", &payload),
                    ("pipeline", &pipeline),
                ],
            )
        );
        println!(
            "{}",
            t_fmt_for(
                locale,
                "verify.report.core_stages",
                &[
                    ("sha256", &sha256),
                    ("signature", &signature),
                    ("inclusion", &inclusion),
                    ("quorum", &quorum),
                ],
            )
        );
        if let Some(error) = &report.attestation.error {
            println!(
                "{}",
                t_fmt_for(locale, "verify.report.core_cause", &[("error", error)])
            );
        }
        if args.verbose {
            match &report.error {
                Some(error) => println!(
                    "{}",
                    t_fmt_for(
                        locale,
                        "verify.report.core_model_cause",
                        &[("error", error)],
                    )
                ),
                None => println!("{}", t_for(locale, "verify.report.core_model_cause_none")),
            }
        }
    }

    let passed = gates.iter().filter(|g| g.status == Status::Passed).count();
    let failed = gates.iter().filter(|g| g.status == Status::Failed).count();
    let skipped = gates.iter().filter(|g| g.status == Status::Skipped).count();

    let passed_s = passed.to_string();
    let total_s = gates.len().to_string();
    let failed_s = failed.to_string();
    let skipped_s = skipped.to_string();
    let gate0_suffix = if sanitize.ok {
        t_for(locale, "verify.report.summary_gate0_ok")
    } else {
        t_for(locale, "verify.report.summary_gate0_refused")
    };

    println!();
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.report.summary",
            &[
                ("passed", &passed_s),
                ("total", &total_s),
                ("failed", &failed_s),
                ("skipped", &skipped_s),
                ("gate0_suffix", gate0_suffix),
            ],
        )
    );

    let non_passed: Vec<&Gate> = gates
        .iter()
        .filter(|g| g.status != Status::Passed)
        .collect();

    if args.strict && !non_passed.is_empty() {
        let count_s = non_passed.len().to_string();
        println!();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "verify.report.strict_heading",
                &[("count", &count_s)],
            )
        );
        for gate in &non_passed {
            println!(
                "  {} {:<13} {}",
                gate.status.mark(locale),
                gate.name,
                gate.summary
            );
        }
        let consistency_name = t_for(locale, "verify.gate.consistency");
        if non_passed.iter().any(|gate| gate.name == consistency_name) {
            println!("{}", t_for(locale, "verify.report.strict_consistency_note"));
        }
    } else if failed > 0 {
        let exit_code = EXIT_GATES.to_string();
        println!();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "verify.report.failed_note",
                &[
                    ("failed", &failed_s),
                    ("exit_code", &exit_code),
                    ("skipped", &skipped_s),
                ],
            )
        );
    }
}

pub(crate) fn gate_0_refused_gates(locale: Locale) -> Vec<Gate> {
    let summary = t_for(locale, "verify.gate0.not_run_summary");
    let reason = t_for(locale, "verify.gate0.not_run_reason");
    let not_run = |key: &'static str| Gate::skipped(locale, t_for(locale, key), summary, reason);
    vec![
        not_run("verify.gate.header"),
        not_run("verify.gate.digest"),
        not_run("verify.gate.signature"),
        not_run("verify.gate.inclusion"),
        not_run("verify.gate.quorum"),
        not_run("verify.gate.consistency"),
    ]
}

pub(crate) fn print_gate_0(
    locale: Locale,
    report: &SanitizeReport,
    limits: &SanitizeLimits,
    verbose: bool,
) {
    println!("{}", t_for(locale, "verify.gate0.heading"));
    if report.ok {
        let kv = report.kv_pairs_walked.to_string();
        let tensors = report.tensors_walked.to_string();
        let meta_bytes = report.metadata_bytes.to_string();
        let decoded_bytes = report.decoded_metadata_bytes.to_string();
        println!(
            "{}",
            t_fmt_for(
                locale,
                "verify.gate0.passed",
                &[
                    ("kv", &kv),
                    ("tensors", &tensors),
                    ("meta_bytes", &meta_bytes),
                    ("decoded_bytes", &decoded_bytes),
                ],
            )
        );
    } else {
        let cause = report
            .rejection
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| t_for(locale, "verify.gate0.refused_unknown").to_string());
        println!(
            "{}",
            t_fmt_for(locale, "verify.gate0.refused", &[("cause", &cause)])
        );
    }

    if !verbose {
        return;
    }

    let version = field(report.version);
    let meta_bytes = report.metadata_bytes.to_string();
    let max_meta = limits.max_metadata_size.to_string();
    let decoded_bytes = report.decoded_metadata_bytes.to_string();
    let max_decoded = limits.max_decoded_metadata_size.to_string();
    let kv = report.kv_pairs_walked.to_string();
    let declared_kv = field(report.declared_kv_count);
    let tensors = report.tensors_walked.to_string();
    let declared_tensors = field(report.declared_tensor_count);
    let offset = field(report.data_offset);
    let available = field(report.data_bytes_available);
    let max_offset = field(report.max_tensor_offset);
    let seen = report.max_array_nesting_seen.to_string();
    let limit = limits.max_array_nesting.to_string();
    let max_string_len = limits.max_string_len.to_string();
    let max_array_elements = limits.max_array_elements.to_string();
    let max_array_nesting = limits.max_array_nesting.to_string();
    let max_kv_pairs = limits.max_kv_pairs.to_string();
    let max_tensor_count = limits.max_tensor_count.to_string();
    let max_tensor_dims = limits.max_tensor_dims.to_string();
    let max_tensor_dim_value = limits.max_tensor_dim_value.to_string();

    println!(
        "{}",
        t_fmt_for(locale, "verify.gate0.version", &[("version", &version)])
    );
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.gate0.budgets",
            &[
                ("meta_bytes", &meta_bytes),
                ("max_meta", &max_meta),
                ("decoded_bytes", &decoded_bytes),
                ("max_decoded", &max_decoded),
            ],
        )
    );
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.gate0.walk",
            &[
                ("kv", &kv),
                ("declared_kv", &declared_kv),
                ("tensors", &tensors),
                ("declared_tensors", &declared_tensors),
            ],
        )
    );
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.gate0.data_section",
            &[
                ("offset", &offset),
                ("available", &available),
                ("max_offset", &max_offset),
            ],
        )
    );
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.gate0.nesting",
            &[("seen", &seen), ("limit", &limit)],
        )
    );
    println!(
        "{}",
        t_fmt_for(
            locale,
            "verify.gate0.limits",
            &[
                ("max_string_len", &max_string_len),
                ("max_array_elements", &max_array_elements),
                ("max_array_nesting", &max_array_nesting),
                ("max_kv_pairs", &max_kv_pairs),
                ("max_tensor_count", &max_tensor_count),
                ("max_tensor_dims", &max_tensor_dims),
                ("max_tensor_dim_value", &max_tensor_dim_value),
                ("max_metadata_size", &max_meta),
                ("max_decoded_metadata_size", &max_decoded),
            ],
        )
    );
    println!("{}", t_for(locale, "verify.gate0.source"));
    println!("{}", t_for(locale, "verify.gate0.not_measured"));
}

pub(crate) fn header_gate(locale: Locale, header: &GgufHeaderReport) -> Gate {
    let name = t_for(locale, "verify.gate.header");
    let version = field(header.version);
    let tensors = field(header.tensor_count);
    let kv = field(header.metadata_kv_count);

    let gate = if header.ok {
        Gate::passed(
            name,
            t_fmt_for(
                locale,
                "verify.header.passed",
                &[("version", &version), ("tensors", &tensors), ("kv", &kv)],
            ),
        )
    } else {
        Gate::failed(
            name,
            match &header.error {
                Some(cause) => t_fmt_for(locale, "verify.header.failed", &[("cause", cause)]),
                None => t_for(locale, "verify.header.failed_unknown").to_string(),
            },
        )
    };

    let bytes = header.available_bytes.to_string();
    let magic_state = if header.magic_ok {
        t_for(locale, "verify.header.magic_present")
    } else {
        t_for(locale, "verify.header.magic_absent")
    };
    let supported = format!("{:?}", arkhe_verify::gguf::SUPPORTED_VERSIONS);

    gate.detail(t_fmt_for(
        locale,
        "verify.header.detail_bytes",
        &[("bytes", &bytes)],
    ))
    .detail(t_fmt_for(
        locale,
        "verify.header.detail_magic",
        &[("state", magic_state)],
    ))
    .detail(t_fmt_for(
        locale,
        "verify.header.detail_version",
        &[("version", &version), ("supported", &supported)],
    ))
    .detail(t_fmt_for(
        locale,
        "verify.header.detail_tensors",
        &[("tensors", &tensors)],
    ))
    .detail(t_fmt_for(locale, "verify.header.detail_kv", &[("kv", &kv)]))
    .detail(t_for(locale, "verify.header.detail_source"))
}

pub(crate) fn digest_gate(
    locale: Locale,
    standalone_digest: Option<&str>,
    report: Option<&GgufAttestationReport>,
) -> Gate {
    let name = t_for(locale, "verify.gate.digest");
    let source = t_for(locale, "verify.digest.source");

    let Some(report) = report else {
        let computed = standalone_digest.unwrap_or("");
        return Gate::skipped(
            locale,
            name,
            t_fmt_for(
                locale,
                "verify.digest.skipped_summary",
                &[("computed", computed)],
            ),
            t_for(locale, "verify.digest.skipped_reason"),
        )
        .detail(source);
    };

    let computed = report.model_digest_hex.as_str();

    let Some(link) = report.link.as_ref() else {
        return Gate::failed(name, t_for(locale, "verify.digest.unparseable")).detail(source);
    };

    if !link.ok {
        return Gate::failed(
            name,
            t_fmt_for(
                locale,
                "verify.digest.mismatch",
                &[("computed", computed), ("expected", &link.expected_hex)],
            ),
        )
        .detail(match &link.error {
            Some(error) => t_fmt_for(locale, "verify.digest.cause", &[("error", error)]),
            None => t_for(locale, "verify.digest.cause_unknown").to_string(),
        })
        .detail(source);
    }

    if !report.payload_is_model {
        return Gate::failed(
            name,
            t_fmt_for(
                locale,
                "verify.digest.payload_mismatch",
                &[("computed", computed)],
            ),
        )
        .detail(t_for(locale, "verify.digest.payload_mismatch_detail"))
        .detail(source);
    }

    Gate::passed(
        name,
        t_fmt_for(locale, "verify.digest.passed", &[("computed", computed)]),
    )
    .detail(t_fmt_for(
        locale,
        "verify.digest.detail_computed",
        &[("computed", computed)],
    ))
    .detail(t_fmt_for(
        locale,
        "verify.digest.detail_declared",
        &[("expected", &link.expected_hex)],
    ))
    .detail(source)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stage {
    Signature,
    Inclusion,
    Quorum,
}

impl Stage {
    fn name(self, locale: Locale) -> &'static str {
        match self {
            Stage::Signature => t_for(locale, "verify.gate.signature"),
            Stage::Inclusion => t_for(locale, "verify.gate.inclusion"),
            Stage::Quorum => t_for(locale, "verify.gate.quorum"),
        }
    }

    fn needs_trust_root(self) -> bool {
        match self {
            Stage::Signature | Stage::Quorum => true,
            Stage::Inclusion => false,
        }
    }

    fn verdict(self, report: &GgufAttestationReport) -> bool {
        match self {
            Stage::Signature => report.attestation.signature,
            Stage::Inclusion => report.attestation.inclusion,
            Stage::Quorum => report.attestation.quorum,
        }
    }

    fn source(self) -> &'static str {
        match self {
            Stage::Signature => {
                "fonte: arkhe_verify::gguf::verify_model_attestation (gguf.rs:395) → \
                 arkhe_verify::facade::verify_attestation (facade.rs:155) → \
                 arkhe-verify-wasm/src/attestation.rs:216 (`verify_signature_inner`)"
            }
            Stage::Inclusion => {
                "fonte: arkhe_verify::gguf::verify_model_attestation (gguf.rs:395) → \
                 arkhe_verify::facade::verify_attestation (facade.rs:155) → \
                 arkhe-verify-wasm/src/attestation.rs:228 (`verify_inclusion_inner`)"
            }
            Stage::Quorum => {
                "fonte: arkhe_verify::gguf::verify_model_attestation (gguf.rs:395) → \
                 arkhe_verify::facade::verify_attestation (facade.rs:155) → \
                 arkhe-verify-wasm/src/attestation.rs:241 (`verify_witness_quorum_inner`)"
            }
        }
    }
}

pub(crate) fn stage_gate(
    locale: Locale,
    stage: Stage,
    report: Option<&GgufAttestationReport>,
    trust_root: &TrustRoot,
) -> Gate {
    let name = stage.name(locale);

    let Some(report) = report else {
        return Gate::skipped(
            locale,
            name,
            t_for(locale, "verify.stage.no_manifest_summary"),
            t_for(locale, "verify.stage.no_manifest_reason"),
        );
    };

    if stage.needs_trust_root() && trust_root.is_empty() {
        let reason = if stage == Stage::Signature {
            t_for(locale, "verify.stage.empty_trust_root_reason_signature")
        } else {
            t_for(locale, "verify.stage.empty_trust_root_reason_quorum")
        };
        return Gate::skipped(
            locale,
            name,
            t_for(locale, "verify.stage.empty_trust_root_summary"),
            reason,
        )
        .detail(t_fmt_for(
            locale,
            "verify.stage.empty_trust_root_detail",
            &[("name", name)],
        ))
        .detail(stage.source());
    }

    let gate = if stage.verdict(report) {
        Gate::passed(
            name,
            match stage {
                Stage::Signature => t_for(locale, "verify.stage.signature.passed"),
                Stage::Inclusion => t_for(locale, "verify.stage.inclusion.passed"),
                Stage::Quorum => t_for(locale, "verify.stage.quorum.passed"),
            },
        )
    } else {
        Gate::failed(
            name,
            match stage {
                Stage::Signature => t_for(locale, "verify.stage.signature.failed"),
                Stage::Inclusion => t_for(locale, "verify.stage.inclusion.failed"),
                Stage::Quorum => t_for(locale, "verify.stage.quorum.failed"),
            },
        )
    };

    gate.detail(stage.source())
}

pub(crate) fn consistency_gate(locale: Locale) -> Gate {
    Gate::skipped(
        locale,
        t_for(locale, "verify.gate.consistency"),
        t_for(locale, "verify.consistency.skipped_summary"),
        t_for(locale, "verify.consistency.skipped_reason"),
    )
    .detail(t_for(locale, "verify.consistency.detail_source"))
}
