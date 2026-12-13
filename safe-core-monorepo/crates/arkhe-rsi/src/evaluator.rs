//! `Evaluator` — avalia um `Artifact` de código executando o toolchain real
//! exclusivamente dentro de um backend de sandbox (`OsSandboxEvaluator` ou
//! `WasmSandboxEvaluator`).

use crate::os_sandbox::OsSandboxEvaluator;
use crate::wasm_sandbox::WasmSandboxEvaluator;
use arkhe_rsi_core::{Artifact, EvaluationResult, RsiError};
#[cfg(feature = "unsafe-host-evaluator")]
use std::path::{Path, PathBuf};
#[cfg(feature = "unsafe-host-evaluator")]
use std::time::{Duration, Instant};

pub trait Evaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError>;
}

/// **UNSAFE HOST OPT-IN (`feature = "unsafe-host-evaluator"`):**
/// Copia `manifest_dir` para um diretório descartável, escreve o conteúdo do
/// artefato em `target_file` (relativo à raiz copiada) e roda `cargo build` +
/// `cargo test` diretamente no host. Use [`crate::WasmSandboxEvaluator`]
/// (o [`crate::DefaultEvaluator`]) para avaliação isolada de candidatos.
///
/// Score: `1.0` apenas se compilar e executar pelo menos 1 teste com 0 falhas
/// e 0 testes ignorados; `0.0` caso contrário.
#[cfg(feature = "unsafe-host-evaluator")]
pub struct CargoTestEvaluator {
    manifest_dir: PathBuf,
    target_file: PathBuf,
    timeout: Duration,
}

#[cfg(feature = "unsafe-host-evaluator")]
impl CargoTestEvaluator {
    pub fn new(manifest_dir: impl Into<PathBuf>, target_file: impl Into<PathBuf>) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            timeout: Duration::from_secs(120),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn run_cargo(
        &self,
        workspace: &Path,
        args: &[&str],
    ) -> Result<(bool, String, Duration), RsiError> {
        let start = Instant::now();
        let (success, stdout, _stderr) = crate::process_timeout::run_with_timeout_env_removed(
            "cargo",
            args,
            Some(workspace),
            crate::workspace::CARGO_ENV_REMOVE,
            self.timeout,
        )?;
        Ok((success, stdout, start.elapsed()))
    }
}

#[cfg(feature = "unsafe-host-evaluator")]
impl Evaluator for CargoTestEvaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError> {
        crate::workspace::validate_candidate_target_path(&self.target_file)?;
        let workspace = crate::workspace::isolate(&self.manifest_dir)?;

        let target_path = workspace.path().join(&self.target_file);
        std::fs::write(&target_path, &artifact.content).map_err(|e| {
            RsiError::Backend(format!("failed to write {}: {e}", target_path.display()))
        })?;

        let (build_ok, _build_out, build_time) =
            self.run_cargo(workspace.path(), &["build", "--quiet"])?;
        if !build_ok {
            return Ok(EvaluationResult::new(0.0)
                .with_metric("build_ok", 0.0)
                .with_metric("build_secs", build_time.as_secs_f64()));
        }

        let (tests_cmd_ok, test_stdout, test_time) =
            self.run_cargo(workspace.path(), &["test", "--lib", "--quiet"])?;
        let summary = crate::workspace::parse_libtest_summary(&test_stdout);
        let exit_code = if tests_cmd_ok { 0 } else { 1 };
        let tests_ok = crate::workspace::test_summary_passed_strictly(exit_code, &summary);

        Ok(EvaluationResult::new(if tests_ok { 1.0 } else { 0.0 })
            .with_metric("build_ok", 1.0)
            .with_metric("build_secs", build_time.as_secs_f64())
            .with_metric("tests_ok", if tests_ok { 1.0 } else { 0.0 })
            .with_metric("tests_passed", summary.passed as f64)
            .with_metric("tests_failed", summary.failed as f64)
            .with_metric("tests_ignored", summary.ignored as f64)
            .with_metric("test_secs", test_time.as_secs_f64()))
        // `workspace` sai de escopo aqui e se apaga, tenha o build passado ou não.
    }
}

#[cfg(all(test, feature = "unsafe-host-evaluator"))]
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
    fn code_that_compiles_but_fails_tests_scores_zero() {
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
        assert_eq!(result.score, 0.0);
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
