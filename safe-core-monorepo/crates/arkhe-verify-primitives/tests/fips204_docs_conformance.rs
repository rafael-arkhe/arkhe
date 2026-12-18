//! CI conformance tests ensuring `docs/FIPS-204-CONTEXTOS.md`,
//! `ADR-0001-two-pqc-crates.md`, and `ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md`
//! stay strictly synchronized with `arkhe-pqc-core` and `arkhe-verify-primitives`.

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
