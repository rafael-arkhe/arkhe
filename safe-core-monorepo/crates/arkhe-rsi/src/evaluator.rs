//! `Evaluator` — avalia um `Artifact` de código executando o toolchain real
//! exclusivamente dentro de um backend de sandbox (`OsSandboxEvaluator` ou
//! `WasmSandboxEvaluator`).

use crate::os_sandbox::OsSandboxEvaluator;
use crate::wasm_sandbox::WasmSandboxEvaluator;
use arkhe_rsi_core::{Artifact, EvaluationResult, RsiError};
use std::path::PathBuf;

pub trait Evaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError>;
}

/// Avaliador legado mantido apenas por compatibilidade de API.
///
/// **Descontinuado**: a execução direta de `cargo build`/`cargo test` no host
/// foi removida. `CargoTestEvaluator::evaluate` agora delega obrigatoriamente
/// para [`OsSandboxEvaluator`] (ou [`WasmSandboxEvaluator`] como fallback) e
/// falha fechado (`Err`) quando nenhum backend de sandbox está disponível.
#[deprecated(
    note = "Execução direta no host descontinuada; utilize OsSandboxEvaluator ou WasmSandboxEvaluator"
)]
pub struct CargoTestEvaluator {
    manifest_dir: PathBuf,
    target_file: PathBuf,
    force_unavailable_sandbox: bool,
}

#[allow(deprecated)]
impl CargoTestEvaluator {
    pub fn new(manifest_dir: impl Into<PathBuf>, target_file: impl Into<PathBuf>) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            force_unavailable_sandbox: false,
        }
    }

    #[cfg(test)]
    fn without_sandbox_backends(
        manifest_dir: impl Into<PathBuf>,
        target_file: impl Into<PathBuf>,
    ) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            force_unavailable_sandbox: true,
        }
    }
}

#[allow(deprecated)]
impl Evaluator for CargoTestEvaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError> {
        if !self.force_unavailable_sandbox {
            if let Ok(os_eval) = OsSandboxEvaluator::try_new(&self.manifest_dir, &self.target_file)
            {
                return os_eval.evaluate(artifact);
            }

            if wasm_target_installed() {
                let wasm_eval = WasmSandboxEvaluator::new(&self.manifest_dir, &self.target_file);
                return wasm_eval.evaluate(artifact);
            }
        }

        Err(RsiError::Backend(
            "nenhum backend de sandbox (OsSandboxEvaluator ou WasmSandboxEvaluator) disponível; \
             execução direta no host em CargoTestEvaluator foi descontinuada (falha fechada)"
                .to_string(),
        ))
    }
}

fn wasm_target_installed() -> bool {
    std::process::Command::new("rustup")
        .args(["target", "list", "--installed"])
        .output()
        .map(|out| {
            out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|line| line.trim() == "wasm32-wasip1")
        })
        .unwrap_or(false)
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use arkhe_rsi_core::ArtifactKind;

    const PLACEHOLDER: &str =
        "// placeholder original — nunca deveria sobreviver a um evaluate()\n";

    /// Cria um crate Cargo real e isolado (fora do workspace) para avaliar contra.
    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"eval-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), PLACEHOLDER).unwrap();
        dir
    }

    #[test]
    fn passing_code_scores_one() {
        let dir = fixture_dir();
        let evaluator = CargoTestEvaluator::new(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() { assert_eq!(add(2, 2), 4); }
}
"#,
        );
        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(result.score, 1.0);
    }

    #[test]
    fn code_that_fails_to_compile_scores_zero() {
        let dir = fixture_dir();
        let evaluator = CargoTestEvaluator::new(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b",
        );
        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(result.score, 0.0);
        assert_eq!(result.metrics.get("build_ok"), Some(&0.0));
    }

    #[test]
    fn code_that_compiles_but_fails_tests_scores_half() {
        let dir = fixture_dir();
        let evaluator = CargoTestEvaluator::new(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() { assert_eq!(add(2, 2), 5); }
}
"#,
        );
        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(result.score, 0.5);
    }

    #[test]
    fn evaluate_never_mutates_the_original_manifest_dir() {
        let dir = fixture_dir();
        let evaluator = CargoTestEvaluator::new(dir.path(), "src/lib.rs");

        let good = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        let broken = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b",
        );
        evaluator.evaluate(&good).unwrap();
        evaluator.evaluate(&broken).unwrap();

        let untouched = std::fs::read_to_string(dir.path().join("src/lib.rs")).unwrap();
        assert_eq!(untouched, PLACEHOLDER);
    }

    #[test]
    fn fails_closed_when_no_sandbox_backend_is_available() {
        let dir = fixture_dir();
        let evaluator = CargoTestEvaluator::without_sandbox_backends(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        let err = evaluator
            .evaluate(&artifact)
            .expect_err("CargoTestEvaluator must fail closed without a sandbox backend");
        assert!(err.to_string().contains("nenhum backend de sandbox"));
    }
}
