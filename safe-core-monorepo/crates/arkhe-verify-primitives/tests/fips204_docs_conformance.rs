//! CI conformance test ensuring `docs/FIPS-204-CONTEXTOS.md` stays strictly
//! synchronized with `arkhe_verify_primitives::Fips204Context::ALL`.

use std::fs;
use std::path::Path;

use arkhe_verify_primitives::Fips204Context;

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
        "safe-core-monorepo/verifier-workspace/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify/Cargo.toml",
        "safe-core-monorepo/crates/arkhe-verify-primitives/Cargo.toml",
        "verification/arkhe-proof-release/verification/crates/arkhe-policy-verify-wasm/Cargo.toml",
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
