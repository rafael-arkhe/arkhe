//! CI conformance tests ensuring `docs/FIPS-204-CONTEXTOS.md`,
//! `ADR-0001-two-pqc-crates.md`, and `ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md`
//! stay strictly synchronized with `arkhe-pqc-core` and `arkhe-verify-primitives`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use arkhe_verify_primitives::{Fips204Context, SuiteId};

fn parse_markdown_context_rows(markdown: &str) -> Vec<(String, String, usize)> {
    let mut rows = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|')
            || trimmed.starts_with("| :---")
            || trimmed.starts_with("| Identificador")
        {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.len() != 5 {
            continue;
        }
        let id = cols[0].trim_matches('`').to_string();
        let hex_val = cols[3].trim_matches('`').trim_matches('"').to_string();
        let byte_len: usize = cols[4]
            .trim_matches('`')
            .parse()
            .expect("valid byte length in FIPS-204-CONTEXTOS.md");
        rows.push((id, hex_val, byte_len));
    }
    rows
}

#[test]
fn docs_fips204_contextos_matches_canonical_registry() {
    let doc_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../docs/FIPS-204-CONTEXTOS.md");
    let content = fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", doc_path.display()));

    let actual = parse_markdown_context_rows(&content);
    let expected: Vec<(String, String, usize)> = Fips204Context::ALL
        .iter()
        .map(|ctx| {
            (
                ctx.name().to_string(),
                hex::encode(ctx.as_bytes()),
                ctx.as_bytes().len(),
            )
        })
        .collect();

    assert_eq!(
        actual, expected,
        "docs/FIPS-204-CONTEXTOS.md drifted from Fips204Context::ALL"
    );
}

#[test]
fn default_manifests_never_enable_legacy_fips204_context_audit() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let manifests = [
        "safe-core-monorepo/crates/arkhe-pqc-core/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify-primitives/Cargo.toml",
        "arkhe-monorepo/packages/arkhe-pqc/Cargo.toml",
    ];

    for rel in manifests {
        let path = repo_root.join(rel);
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') {
                continue;
            }
            if (trimmed.starts_with("default") || trimmed.starts_with("full"))
                && trimmed.contains("legacy-fips204-context-audit")
            {
                panic!(
                    "{} must never enable `legacy-fips204-context-audit` in default/full features",
                    path.display()
                );
            }
            if trimmed.contains("arkhe-verify-wasm")
                && trimmed.contains("legacy-fips204-context-audit")
                && !trimmed.starts_with("legacy-fips204-context-audit")
            {
                panic!(
                    "{} must never enable `legacy-fips204-context-audit` unconditionally on arkhe-verify-wasm",
                    path.display()
                );
            }
        }
    }
}

fn parse_pqc_core_version_and_features(manifest: &str) -> (String, Vec<String>) {
    let mut section = "";
    let mut version = None;
    let mut features = Vec::new();

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();

        match section {
            "[package]" if key == "version" => {
                let parsed = value.trim_matches('"').to_string();
                if !parsed.is_empty() {
                    version = Some(parsed);
                }
            }
            "[features]" if key != "default" && key != "std" => {
                features.push(key.to_string());
            }
            _ => {}
        }
    }

    let version = version.expect("arkhe-pqc-core/Cargo.toml must declare [package].version");
    assert!(
        !features.is_empty(),
        "arkhe-pqc-core/Cargo.toml must declare non-default/std Cargo features"
    );
    (version, features)
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')
}

fn contains_exact_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle_len = needle.len();
    let mut offset = 0;

    while let Some(rel_idx) = haystack[offset..].find(needle) {
        let start = offset + rel_idx;
        let end = start + needle_len;
        let left_ok = start == 0 || !is_token_char(bytes[start - 1]);
        let right_ok = end == bytes.len() || !is_token_char(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }

    false
}

#[test]
fn pqc_adrs_match_crate_version_features_and_suites() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let pqc_manifest_path = repo_root.join("safe-core-monorepo/crates/arkhe-pqc-core/Cargo.toml");
    let pqc_manifest = fs::read_to_string(&pqc_manifest_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", pqc_manifest_path.display()));
    let (crate_version, cargo_features) = parse_pqc_core_version_and_features(&pqc_manifest);

    let suites: Vec<SuiteId> = (0u16..=u16::MAX).filter_map(SuiteId::from_u16).collect();
    assert!(
        !suites.is_empty(),
        "SuiteId::from_u16 must expose at least one registered suite"
    );

    let adrs = [
        "safe-core-monorepo/docs/decisions/ADR-0001-two-pqc-crates.md",
        "safe-core-monorepo/docs/decisions/ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md",
    ];

    for rel in adrs {
        let adr_path = repo_root.join(rel);
        let content = fs::read_to_string(&adr_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", adr_path.display()));

        assert!(
            contains_exact_token(&content, &crate_version),
            "{rel} drifted from arkhe-pqc-core version `{crate_version}`"
        );

        for feature in &cargo_features {
            assert!(
                contains_exact_token(&content, feature),
                "{rel} is missing arkhe-pqc-core Cargo feature `{feature}`"
            );
        }

        for suite in &suites {
            let label = suite.as_str();
            assert!(
                contains_exact_token(&content, label),
                "{rel} is missing canonical SuiteId label `{label}` (discriminant {})",
                suite.as_u16()
            );
        }
    }
}

const PQC_CONSUMER_MARKER_PREFIX: &str = "<!-- arkhe-pqc-core-consumers:";
const PQC_CONSUMER_MARKER_SUFFIX: &str = "-->";
const PQC_ADRS: [&str; 2] = [
    "safe-core-monorepo/docs/decisions/ADR-0001-two-pqc-crates.md",
    "safe-core-monorepo/docs/decisions/ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdrPqcConsumerMarker {
    internal: usize,
    pending_fips204_satellites: usize,
}

fn parse_adr_pqc_consumer_marker(markdown: &str, rel_path: &str) -> AdrPqcConsumerMarker {
    let mut found = None;
    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim();
        let Some(rest) = trimmed.strip_prefix(PQC_CONSUMER_MARKER_PREFIX) else {
            continue;
        };
        let body = rest
            .strip_suffix(PQC_CONSUMER_MARKER_SUFFIX)
            .unwrap_or_else(|| {
                panic!(
                    "{rel_path} has malformed consumer marker (missing closing `-->`): {trimmed}"
                )
            })
            .trim();

        let mut internal = None;
        let mut pending_fips204_satellites = None;
        for part in body.split(';') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part.split_once('=').unwrap_or_else(|| {
                panic!("{rel_path} has invalid key=value entry in consumer marker: `{part}`")
            });
            let key = key.trim();
            let value = value.trim();
            match key {
                "internal" => {
                    let parsed: usize = value.parse().unwrap_or_else(|e| {
                        panic!("{rel_path} has invalid `internal` count `{value}`: {e}")
                    });
                    internal = Some(parsed);
                }
                "pending-fips204-satellites" => {
                    let parsed: usize = value.parse().unwrap_or_else(|e| {
                        panic!(
                            "{rel_path} has invalid `pending-fips204-satellites` count `{value}`: {e}"
                        )
                    });
                    pending_fips204_satellites = Some(parsed);
                }
                other => {
                    panic!("{rel_path} has unknown key `{other}` in consumer marker: {trimmed}");
                }
            }
        }

        let marker = AdrPqcConsumerMarker {
            internal: internal
                .unwrap_or_else(|| panic!("{rel_path} consumer marker is missing `internal=<N>`")),
            pending_fips204_satellites: pending_fips204_satellites.unwrap_or_else(|| {
                panic!("{rel_path} consumer marker is missing `pending-fips204-satellites=<M>`")
            }),
        };

        assert!(
            found.replace(marker).is_none(),
            "{rel_path} must declare at most one `{PQC_CONSUMER_MARKER_PREFIX}` marker"
        );
    }

    found.unwrap_or_else(|| {
        panic!(
            "{rel_path} must declare a structured marker `{PQC_CONSUMER_MARKER_PREFIX} internal=<N>; pending-fips204-satellites=<M> {PQC_CONSUMER_MARKER_SUFFIX}`"
        )
    })
}

fn is_dependency_section(section: &str) -> bool {
    if matches!(
        section,
        "[dependencies]" | "[dev-dependencies]" | "[build-dependencies]"
    ) {
        return true;
    }
    let inner = section
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    if inner.starts_with("target.") {
        return inner.ends_with(".dependencies")
            || inner.ends_with(".dev-dependencies")
            || inner.ends_with(".build-dependencies");
    }
    false
}

fn is_pqc_core_subtable_section(section: &str) -> bool {
    let inner = section
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or("");
    matches!(
        inner,
        "dependencies.arkhe-pqc-core"
            | "dev-dependencies.arkhe-pqc-core"
            | "build-dependencies.arkhe-pqc-core"
    ) || (inner.starts_with("target.")
        && (inner.ends_with(".dependencies.arkhe-pqc-core")
            || inner.ends_with(".dev-dependencies.arkhe-pqc-core")
            || inner.ends_with(".build-dependencies.arkhe-pqc-core")))
}

fn parse_manifest_pqc_core_consumer(manifest: &str) -> Option<String> {
    let mut section = "";
    let mut package_name = None;
    let mut depends_on_pqc_core = false;

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line;
            if is_pqc_core_subtable_section(section) {
                depends_on_pqc_core = true;
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();

        if section == "[package]" && key == "name" {
            let parsed = value.trim_matches('"').to_string();
            if !parsed.is_empty() {
                package_name = Some(parsed);
            }
        } else if is_dependency_section(section)
            && (key == "arkhe-pqc-core"
                || key.starts_with("arkhe-pqc-core.")
                || value.contains("package = \"arkhe-pqc-core\""))
        {
            depends_on_pqc_core = true;
        }
    }

    let pkg = package_name?;
    if pkg == "arkhe-pqc-core" || !depends_on_pqc_core {
        return None;
    }
    Some(pkg)
}

fn collect_pqc_consumers_recursive(dir: &Path, consumers: &mut BTreeSet<String>) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()));

    for entry in entries {
        let entry =
            entry.unwrap_or_else(|e| panic!("failed to read dir entry in {}: {e}", dir.display()));
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if path.is_dir() {
            if matches!(
                name.as_ref(),
                ".git" | "target" | "node_modules" | ".venv" | ".lake" | "dist"
            ) {
                continue;
            }
            collect_pqc_consumers_recursive(&path, consumers);
        } else if name == "Cargo.toml" {
            let manifest = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
            if let Some(pkg) = parse_manifest_pqc_core_consumer(&manifest) {
                consumers.insert(pkg);
            }
        }
    }
}

fn collect_workspace_pqc_core_consumers(repo_root: &Path) -> BTreeSet<String> {
    let mut consumers = BTreeSet::new();
    collect_pqc_consumers_recursive(repo_root, &mut consumers);
    consumers
}

fn expected_pending_satellite_phrase(count: usize) -> String {
    if count == 1 {
        "1 crate satélite ainda em `fips204`".to_string()
    } else {
        format!("{count} crates satélites ainda em `fips204`")
    }
}

fn mismatched_pending_satellite_phrase(count: usize) -> String {
    if count == 1 {
        "1 crates satélites ainda em `fips204`".to_string()
    } else {
        format!("{count} crate satélite ainda em `fips204`")
    }
}

#[test]
fn test_adr_pqc_consumer_count_matches_workspace_manifests() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let actual_consumers = collect_workspace_pqc_core_consumers(&repo_root);
    assert!(
        !actual_consumers.is_empty(),
        "workspace must contain at least one Cargo.toml depending on arkhe-pqc-core"
    );

    let actual_count = actual_consumers.len();
    let expected_internal_phrase = format!("{actual_count} pacotes internos");
    let mut reference_pending_satellites = None;

    for rel in PQC_ADRS {
        let adr_path = repo_root.join(rel);
        let content = fs::read_to_string(&adr_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", adr_path.display()));
        let marker = parse_adr_pqc_consumer_marker(&content, rel);

        assert_eq!(
            marker.internal, actual_count,
            "{rel} declares {} internal arkhe-pqc-core consumers, but workspace Cargo.toml manifests contain {} ({:?})",
            marker.internal, actual_count, actual_consumers
        );

        assert_eq!(
            marker.pending_fips204_satellites, 0,
            "{rel} must not regress `pending-fips204-satellites` above 0 after rbb-arkhe migration (got {})",
            marker.pending_fips204_satellites
        );

        if let Some(prev) = reference_pending_satellites {
            assert_eq!(
                marker.pending_fips204_satellites, prev,
                "{rel} drifted in `pending-fips204-satellites` ({}) vs ADR-0001 ({prev})",
                marker.pending_fips204_satellites
            );
        } else {
            reference_pending_satellites = Some(marker.pending_fips204_satellites);
        }

        assert!(
            content.contains(&expected_internal_phrase),
            "{rel} prose/table must mention `{expected_internal_phrase}` matching the workspace count ({actual_count})"
        );
        let expected_satellite_phrase =
            expected_pending_satellite_phrase(marker.pending_fips204_satellites);
        assert!(
            content.contains(&expected_satellite_phrase),
            "{rel} must mention `{expected_satellite_phrase}` matching its structured marker"
        );
        let mismatched_satellite_phrase =
            mismatched_pending_satellite_phrase(marker.pending_fips204_satellites);
        assert!(
            !content.contains(&mismatched_satellite_phrase),
            "{rel} contains mismatched singular/plural phrase `{mismatched_satellite_phrase}`"
        );

        for consumer in &actual_consumers {
            assert!(
                contains_exact_token(&content, consumer),
                "{rel} is missing internal arkhe-pqc-core consumer `{consumer}` found in workspace Cargo.toml manifests"
            );
        }
    }
}
