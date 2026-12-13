//! Isolamento de workspace compartilhado entre `CargoTestEvaluator` e
//! `StaticValidator`s: nenhum dos dois deve escrever no `manifest_dir` real.

use arkhe_rsi_core::RsiError;
use std::path::{Component, Path};

/// Environment variables stripped from every `cargo` invocation inside `arkhe-rsi`.
pub(crate) const CARGO_ENV_REMOVE: &[&str] = &["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"];

/// Rejects candidate artifact target paths that attempt path traversal or target
/// build/manifest/test files (`Cargo.toml`, `Cargo.lock`, `build.rs`, `.cargo/*`,
/// `tests/*`, `benches/*`, or `*_test.rs`/`*_tests.rs`/`test.rs`/`tests.rs`).
pub(crate) fn validate_candidate_target_path(target_file: &Path) -> Result<(), RsiError> {
    if target_file.as_os_str().is_empty() {
        return Err(RsiError::Backend(
            "candidate target_file cannot be empty".to_string(),
        ));
    }

    let mut saw_normal = false;
    for comp in target_file.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::ParentDir => {
                return Err(RsiError::Backend(format!(
                    "rejected candidate target path `{}`: path traversal or absolute path is forbidden",
                    target_file.display()
                )));
            }
            Component::CurDir => {}
            Component::Normal(part) => {
                saw_normal = true;
                let lower = part.to_string_lossy().to_ascii_lowercase();
                if matches!(lower.as_str(), "tests" | "benches" | ".cargo") {
                    return Err(RsiError::Backend(format!(
                        "rejected candidate target path `{}`: targeting `{lower}` directory is forbidden",
                        target_file.display()
                    )));
                }
            }
        }
    }

    if !saw_normal {
        return Err(RsiError::Backend(format!(
            "rejected candidate target path `{}`: no target filename",
            target_file.display()
        )));
    }

    if let Some(file_name) = target_file.file_name() {
        let lower = file_name.to_string_lossy().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "cargo.toml" | "cargo.lock" | "build.rs" | "test.rs" | "tests.rs"
        ) || lower.ends_with("_test.rs")
            || lower.ends_with("_tests.rs")
        {
            return Err(RsiError::Backend(format!(
                "rejected candidate target path `{}`: modifying manifest, build script, or test files is forbidden",
                target_file.display()
            )));
        }
    }

    Ok(())
}

/// Parsed summary from Rust's standard `#[test]` harness (`libtest`) stdout.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ParsedTestSummary {
    pub passed: u64,
    pub failed: u64,
    pub ignored: u64,
    pub saw_summary: bool,
}

/// Parses the final `test result: ...` summary line emitted by Rust's test harness.
pub(crate) fn parse_libtest_summary(output: &str) -> ParsedTestSummary {
    let mut last = ParsedTestSummary::default();
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("test result:") else {
            continue;
        };
        let Some((_, counts_part)) = rest.split_once('.') else {
            continue;
        };
        let mut passed = None;
        let mut failed = None;
        let mut ignored = None;
        for segment in counts_part.split(';') {
            let mut parts = segment.split_whitespace();
            let Some(num_str) = parts.next() else {
                continue;
            };
            let Some(label) = parts.next() else {
                continue;
            };
            let Ok(num) = num_str.parse::<u64>() else {
                continue;
            };
            match label {
                "passed" => passed = Some(num),
                "failed" => failed = Some(num),
                "ignored" => ignored = Some(num),
                _ => {}
            }
        }
        if let (Some(p), Some(f), Some(i)) = (passed, failed, ignored) {
            last = ParsedTestSummary {
                passed: p,
                failed: f,
                ignored: i,
                saw_summary: true,
            };
        }
    }
    last
}

/// Returns `true` only when the test runner exited 0, produced a valid summary,
/// executed at least one passing test, and had zero failures and zero ignored tests.
pub(crate) fn test_summary_passed_strictly(exit_code: i32, summary: &ParsedTestSummary) -> bool {
    exit_code == 0
        && summary.saw_summary
        && summary.passed >= 1
        && summary.failed == 0
        && summary.ignored == 0
}

/// Copia `manifest_dir` para um `tempfile::TempDir` novo, pulando `target/`
/// (recompilado do zero na cópia). O chamador nunca escreve em `manifest_dir`
/// diretamente — só no `TempDir` retornado, que se apaga sozinho ao sair de
/// escopo, com sucesso ou falha.
pub(crate) fn isolate(manifest_dir: &Path) -> Result<tempfile::TempDir, RsiError> {
    let workspace = tempfile::tempdir()
        .map_err(|e| RsiError::Backend(format!("failed to create isolated workspace: {e}")))?;
    copy_dir_excluding_target(manifest_dir, workspace.path()).map_err(|e| {
        RsiError::Backend(format!(
            "failed to copy {} into isolated workspace: {e}",
            manifest_dir.display()
        ))
    })?;
    Ok(workspace)
}

fn copy_dir_excluding_target(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());

        if entry.file_type()?.is_dir() {
            if entry.file_name() == "target" {
                continue;
            }
            copy_dir_excluding_target(&src_path, &dst_path)?;
        } else {
            std::fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}
