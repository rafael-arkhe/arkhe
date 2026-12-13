//! `OsSandboxEvaluator` — avaliador RSI isolado no nível do sistema operacional.
//!
//! Executa tanto a compilação (`cargo build`, incluindo `build.rs` e proc macros)
//! quanto os testes nativos (`cargo test`) dentro de um sandbox sem privilégios
//! (namespace Linux via `unshare` com `pivot_root` + montagens somente leitura,
//! ou container rootless via `podman`/`docker` com `--network=none`).
//!
//! Garantias principais:
//! - Preserva `#![deny(unsafe_code)]`: toda isolação é invocada via binário
//!   externo de runtime (`unshare`, `podman` ou `docker`).
//! - Sem acesso à rede (`--net` / `--network=none`).
//! - Sem acesso de leitura ou escrita ao sistema de arquivos do host fora do
//!   workspace efêmero e do cache/toolchain Cargo montado somente leitura.
//! - Sobreposição imutável (`ro,bind`) de testes retidos (*held-out*) montada
//!   após a gravação do artefato candidato.
//! - Rejeição explícita de patches em `Cargo.toml` ou `build.rs`.
//! - Análise estruturada de eventos de teste exigindo `executados > 0`,
//!   `failed == 0` e `ignored == 0` para conceder pontuação `1.0`.
//! - Limite de tempo real (*wall-clock*) via `process_timeout::run_with_timeout_env_removed`.

use crate::evaluator::Evaluator;
use crate::process_timeout::run_with_timeout_env_removed;
use arkhe_rsi_core::{Artifact, EvaluationResult, RsiError};
use serde_json::Value;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

/// Variáveis de ambiente sensíveis ou de build do host removidas antes de iniciar o sandbox.
const SANITIZED_ENV_VARS: &[&str] = &[
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "SSH_AUTH_SOCK",
    "CARGO_REGISTRY_TOKEN",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
];

/// Runtime externo utilizado pelo [`OsSandboxEvaluator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsSandboxRuntime {
    /// Detecta automaticamente o primeiro runtime disponível (`unshare`, `podman`, `docker`)
    /// e falha fechado se nenhum estiver disponível.
    Auto,
    /// Namespace de usuário/rede/PID/montagem Linux via `/usr/bin/unshare` + `pivot_root`.
    Unshare,
    /// Container rootless via `podman run --network=none`.
    Podman { image: String },
    /// Container isolado via `docker run --network=none`.
    Docker { image: String },
    /// Binário de runtime explícito (usado para testes fail-closed ou wrappers customizados).
    Custom(PathBuf),
}

/// Configuração de limites e montagens do [`OsSandboxEvaluator`].
#[derive(Debug, Clone)]
pub struct OsSandboxConfig {
    /// Runtime de sandbox selecionado.
    pub runtime: OsSandboxRuntime,
    /// Limite de memória em MiB (aplicado via cgroups em containers ou `ulimit` no namespace).
    pub memory_limit_mb: u64,
    /// Limite de CPU (núcleos em containers; convertido para segundos de CPU no namespace).
    pub cpu_limit_cores: f32,
    /// Tempo máximo de relógio (*wall-clock*) para compilação + testes.
    pub timeout: Duration,
    /// Diretório opcional com testes retidos (*held-out*) montado somente leitura em `/workspace/tests`.
    pub held_out_tests_dir: Option<PathBuf>,
}

impl Default for OsSandboxConfig {
    fn default() -> Self {
        Self {
            runtime: OsSandboxRuntime::Auto,
            memory_limit_mb: 1024,
            cpu_limit_cores: 1.0,
            timeout: Duration::from_secs(60),
            held_out_tests_dir: None,
        }
    }
}

/// Resumo estruturado dos eventos de teste executados dentro do sandbox.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestEventSummary {
    /// Quantidade de suítes reportadas pelo executor de testes.
    pub suites_seen: usize,
    /// Total de testes aprovados.
    pub passed: usize,
    /// Total de testes que falharam.
    pub failed: usize,
    /// Total de testes ignorados (`#[ignore]`).
    pub ignored: usize,
}

impl TestEventSummary {
    /// Quantidade total de testes efetivamente executados (`passed + failed`).
    pub fn executed(&self) -> usize {
        self.passed + self.failed
    }
}

/// Analisa a saída estruturada de `cargo test` (tanto eventos JSON do `libtest`
/// quanto linhas canônicas `test result: ...`) e agrega as contagens.
pub fn parse_test_events(output: &str) -> TestEventSummary {
    let mut summary = TestEventSummary::default();

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                if val.get("type").and_then(Value::as_str) == Some("suite") {
                    let event = val.get("event").and_then(Value::as_str).unwrap_or_default();
                    if event == "ok" || event == "failed" {
                        summary.suites_seen += 1;
                        summary.passed +=
                            val.get("passed").and_then(Value::as_u64).unwrap_or(0) as usize;
                        summary.failed +=
                            val.get("failed").and_then(Value::as_u64).unwrap_or(0) as usize;
                        summary.ignored +=
                            val.get("ignored").and_then(Value::as_u64).unwrap_or(0) as usize;
                        continue;
                    }
                }
            }
        }

        if let Some(rest) = trimmed.strip_prefix("test result:") {
            if let Some((passed, failed, ignored)) = parse_libtest_summary_line(rest) {
                summary.suites_seen += 1;
                summary.passed += passed;
                summary.failed += failed;
                summary.ignored += ignored;
            }
        }
    }

    summary
}

fn parse_libtest_summary_line(rest: &str) -> Option<(usize, usize, usize)> {
    // Formato canônico: " ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; ..."
    let after_status = rest.split_once('.')?.1;
    let mut passed = None;
    let mut failed = None;
    let mut ignored = None;

    for segment in after_status.split(';') {
        let mut parts = segment.split_whitespace();
        let Some(num_str) = parts.next() else {
            continue;
        };
        let Some(label) = parts.next() else {
            continue;
        };
        let Ok(num) = num_str.parse::<usize>() else {
            continue;
        };
        match label {
            "passed" => passed = Some(num),
            "failed" => failed = Some(num),
            "ignored" => ignored = Some(num),
            _ => {}
        }
    }

    Some((passed?, failed?, ignored?))
}

/// Valida que `target_file` não tenta sair do workspace nem modificar
/// `Cargo.toml`, `Cargo.lock` ou `build.rs`.
pub fn validate_target_file(target_file: &Path) -> Result<(), RsiError> {
    if target_file.is_absolute() {
        return Err(RsiError::Backend(format!(
            "patch rejeitado: target_file absoluto não é permitido ({})",
            target_file.display()
        )));
    }

    for comp in target_file.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(RsiError::Backend(format!(
                "patch rejeitado: travessia de diretório não permitida ({})",
                target_file.display()
            )));
        }
    }

    if let Some(name) = target_file.file_name().and_then(|n| n.to_str()) {
        let lower = name.to_ascii_lowercase();
        if lower == "cargo.toml" || lower == "cargo.lock" || lower == "build.rs" {
            return Err(RsiError::Backend(format!(
                "patch rejeitado: modificação de `{name}` não é permitida no sandbox RSI"
            )));
        }
    }

    Ok(())
}

/// Avaliador RSI que compila e testa candidatos nativos dentro de um sandbox
/// isolado pelo sistema operacional.
pub struct OsSandboxEvaluator {
    manifest_dir: PathBuf,
    target_file: PathBuf,
    config: OsSandboxConfig,
}

#[derive(Debug, Clone)]
enum ResolvedRuntime {
    Unshare,
    Container { binary: String, image: String },
}

impl OsSandboxEvaluator {
    /// Cria um [`OsSandboxEvaluator`] com configuração padrão.
    pub fn new(manifest_dir: impl Into<PathBuf>, target_file: impl Into<PathBuf>) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            config: OsSandboxConfig::default(),
        }
    }

    /// Cria um [`OsSandboxEvaluator`] validando imediatamente `target_file` e a
    /// disponibilidade de um runtime de sandbox OS (falha fechado se ausente).
    pub fn try_new(
        manifest_dir: impl Into<PathBuf>,
        target_file: impl Into<PathBuf>,
    ) -> Result<Self, RsiError> {
        let eval = Self::new(manifest_dir, target_file);
        eval.validate_ready()?;
        Ok(eval)
    }

    /// Cria um [`OsSandboxEvaluator`] com [`OsSandboxConfig`] explícita, validando
    /// imediatamente o runtime e o alvo (falha fechado se indisponível).
    pub fn try_with_config(
        manifest_dir: impl Into<PathBuf>,
        target_file: impl Into<PathBuf>,
        config: OsSandboxConfig,
    ) -> Result<Self, RsiError> {
        let eval = Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            config,
        };
        eval.validate_ready()?;
        Ok(eval)
    }

    /// Configura o diretório de testes retidos (*held-out*) montado somente leitura.
    pub fn with_held_out_tests(mut self, dir: impl Into<PathBuf>) -> Self {
        self.config.held_out_tests_dir = Some(dir.into());
        self
    }

    /// Configura o tempo limite de relógio (*wall-clock*).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.config.timeout = timeout;
        self
    }

    /// Configura o runtime explícito do sandbox.
    pub fn with_runtime(mut self, runtime: OsSandboxRuntime) -> Self {
        self.config.runtime = runtime;
        self
    }

    /// Valida `target_file`, sobreposição de testes retidos e disponibilidade do runtime.
    pub fn validate_ready(&self) -> Result<(), RsiError> {
        validate_target_file(&self.target_file)?;
        if let Some(held_out) = &self.config.held_out_tests_dir {
            if !held_out.is_dir() {
                return Err(RsiError::Backend(format!(
                    "diretório de testes retidos (held-out) inexistente: {}",
                    held_out.display()
                )));
            }
        }
        self.resolve_runtime().map(|_| ())
    }

    fn resolve_runtime(&self) -> Result<ResolvedRuntime, RsiError> {
        match &self.config.runtime {
            OsSandboxRuntime::Auto => {
                if probe_unshare() {
                    return Ok(ResolvedRuntime::Unshare);
                }
                if probe_container_runtime("podman") {
                    return Ok(ResolvedRuntime::Container {
                        binary: "podman".to_string(),
                        image: "rust:latest".to_string(),
                    });
                }
                if probe_container_runtime("docker") {
                    return Ok(ResolvedRuntime::Container {
                        binary: "docker".to_string(),
                        image: "rust:latest".to_string(),
                    });
                }
                Err(RsiError::Backend(
                    "nenhum runtime de sandbox OS disponível (unshare, podman ou docker); falha fechada"
                        .to_string(),
                ))
            }
            OsSandboxRuntime::Unshare => {
                if probe_unshare() {
                    Ok(ResolvedRuntime::Unshare)
                } else {
                    Err(RsiError::Backend(
                        "runtime `unshare` indisponível ou bloqueado neste host; falha fechada"
                            .to_string(),
                    ))
                }
            }
            OsSandboxRuntime::Podman { image } => {
                if probe_container_runtime("podman") {
                    Ok(ResolvedRuntime::Container {
                        binary: "podman".to_string(),
                        image: image.clone(),
                    })
                } else {
                    Err(RsiError::Backend(
                        "runtime `podman` indisponível neste host; falha fechada".to_string(),
                    ))
                }
            }
            OsSandboxRuntime::Docker { image } => {
                if probe_container_runtime("docker") {
                    Ok(ResolvedRuntime::Container {
                        binary: "docker".to_string(),
                        image: image.clone(),
                    })
                } else {
                    Err(RsiError::Backend(
                        "runtime `docker` indisponível neste host; falha fechada".to_string(),
                    ))
                }
            }
            OsSandboxRuntime::Custom(path) => {
                if path.is_file() {
                    Ok(ResolvedRuntime::Container {
                        binary: path.to_string_lossy().into_owned(),
                        image: "rust:latest".to_string(),
                    })
                } else {
                    Err(RsiError::Backend(format!(
                        "runtime de sandbox configurado não encontrado em `{}`; falha fechada",
                        path.display()
                    )))
                }
            }
        }
    }

    fn run_in_unshare(
        &self,
        workspace: &Path,
        held_out: Option<&Path>,
    ) -> Result<(bool, String, String), RsiError> {
        let rootfs = tempfile::tempdir().map_err(|e| {
            RsiError::Backend(format!("falha ao criar rootfs efêmero do sandbox: {e}"))
        })?;
        let rootfs_path = rootfs.path();
        for dir in [
            "usr",
            "lib",
            "lib64",
            "bin",
            "sbin",
            "proc",
            "tmp",
            "dev",
            "workspace",
            "toolchain/cargo",
            "toolchain/rustup",
            "oldroot",
        ] {
            std::fs::create_dir_all(rootfs_path.join(dir)).map_err(|e| {
                RsiError::Backend(format!(
                    "falha ao preparar diretório `{dir}` do sandbox: {e}"
                ))
            })?;
        }

        if held_out.is_some() {
            let ws_tests = workspace.join("tests");
            if ws_tests.exists() {
                let _ = std::fs::remove_dir_all(&ws_tests);
            }
            std::fs::create_dir_all(&ws_tests).map_err(|e| {
                RsiError::Backend(format!(
                    "falha ao preparar ponto de montagem de testes retidos: {e}"
                ))
            })?;
        }

        let (cargo_home, rustup_home) = detect_toolchain_dirs()?;
        let rootfs_str = shell_escape(rootfs_path);
        let ws_str = shell_escape(workspace);
        let cargo_str = shell_escape(&cargo_home);
        let rustup_str = shell_escape(&rustup_home);
        let held_out_mount = match held_out {
            Some(dir) => {
                let ho_str = shell_escape(dir);
                format!(
                    "HELD_OUT={ho_str}\n\
                     mount --rbind \"$HELD_OUT\" \"$ROOTFS/workspace/tests\"\n\
                     mount -o remount,ro,bind \"$ROOTFS/workspace/tests\" || true\n"
                )
            }
            None => String::new(),
        };

        let cpu_secs = (self.config.timeout.as_secs().max(5) as f32
            * self.config.cpu_limit_cores.max(1.0))
        .ceil() as u64;
        let tmpfs_mb = self.config.memory_limit_mb.clamp(64, 512);

        let script = format!(
            r#"set -eu
ROOTFS={rootfs_str}
WS={ws_str}
CARGO_SRC={cargo_str}
RUSTUP_SRC={rustup_str}
mount --bind --make-private "$ROOTFS" "$ROOTFS"
for d in usr lib lib64 bin sbin; do
  if [ -d "/$d" ]; then
    mount --rbind "/$d" "$ROOTFS/$d"
    mount -o remount,ro,bind "$ROOTFS/$d" || true
  fi
done
for devnode in null zero urandom; do
  if [ -e "/dev/$devnode" ]; then
    : > "$ROOTFS/dev/$devnode"
    mount --bind "/dev/$devnode" "$ROOTFS/dev/$devnode"
  fi
done
mount --rbind "$CARGO_SRC" "$ROOTFS/toolchain/cargo"
mount -o remount,ro,bind "$ROOTFS/toolchain/cargo" || true
if [ -d "$RUSTUP_SRC" ]; then
  mount --rbind "$RUSTUP_SRC" "$ROOTFS/toolchain/rustup"
  mount -o remount,ro,bind "$ROOTFS/toolchain/rustup" || true
fi
mount --rbind "$WS" "$ROOTFS/workspace"
{held_out_mount}mount -t proc proc "$ROOTFS/proc"
mount -t tmpfs -o size={tmpfs_mb}m tmpfs "$ROOTFS/tmp"
cd "$ROOTFS"
pivot_root . oldroot
umount -l /oldroot
rmdir /oldroot
mkdir -p /tmp/cargo-home /tmp/bin
for sub in bin registry git config.toml config; do
  if [ -e "/toolchain/cargo/$sub" ]; then
    ln -s "/toolchain/cargo/$sub" "/tmp/cargo-home/$sub"
  fi
done
if [ ! -x /usr/bin/cc ]; then
  if [ -x /usr/bin/gcc ]; then
    ln -s /usr/bin/gcc /tmp/bin/cc
  elif [ -x /usr/bin/clang ]; then
    ln -s /usr/bin/clang /tmp/bin/cc
  fi
fi
export PATH="/toolchain/cargo/bin:/tmp/bin:/usr/bin:/bin"
export CARGO_HOME="/tmp/cargo-home"
export RUSTUP_HOME="/toolchain/rustup"
export CARGO_TARGET_DIR="/workspace/target"
export HOME="/tmp"
export TMPDIR="/tmp"
ulimit -t {cpu_secs} || true
cd /workspace
if ! cargo build --offline --quiet; then
  echo "__ARKHE_RSI_BUILD_FAILED__"
  exit 10
fi
echo "__ARKHE_RSI_BUILD_OK__"
cargo test --offline
"#
        );

        run_with_timeout_env_removed(
            "unshare",
            &[
                "--user",
                "--map-root-user",
                "--net",
                "--pid",
                "--fork",
                "--mount",
                "sh",
                "-c",
                &script,
            ],
            None,
            SANITIZED_ENV_VARS,
            self.config.timeout,
        )
    }

    fn run_in_container(
        &self,
        binary: &str,
        image: &str,
        workspace: &Path,
        held_out: Option<&Path>,
    ) -> Result<(bool, String, String), RsiError> {
        let mem_arg = format!("{}m", self.config.memory_limit_mb.max(128));
        let cpu_arg = format!("{:.2}", self.config.cpu_limit_cores.max(0.25));
        let ws_mount = format!("{}:/workspace:rw", workspace.display());
        let mut owned_args: Vec<String> = vec![
            "run".into(),
            "--rm".into(),
            "--network=none".into(),
            "--read-only".into(),
            "--cap-drop=ALL".into(),
            "--security-opt=no-new-privileges".into(),
            "--pids-limit=256".into(),
            "--memory".into(),
            mem_arg,
            "--cpus".into(),
            cpu_arg,
            "--tmpfs".into(),
            "/tmp:rw,noexec,nosuid,size=256m".into(),
            "-v".into(),
            ws_mount,
            "-w".into(),
            "/workspace".into(),
        ];

        if let Some(dir) = held_out {
            let ws_tests = workspace.join("tests");
            if ws_tests.exists() {
                let _ = std::fs::remove_dir_all(&ws_tests);
            }
            std::fs::create_dir_all(&ws_tests).map_err(|e| {
                RsiError::Backend(format!(
                    "falha ao preparar ponto de montagem de testes retidos: {e}"
                ))
            })?;
            owned_args.push("-v".into());
            owned_args.push(format!("{}:/workspace/tests:ro", dir.display()));
        }

        if let Ok((cargo_home, _)) = detect_toolchain_dirs() {
            let registry = cargo_home.join("registry");
            if registry.is_dir() {
                owned_args.push("-v".into());
                owned_args.push(format!(
                    "{}:/usr/local/cargo/registry:ro",
                    registry.display()
                ));
            }
        }

        owned_args.push(image.to_string());
        owned_args.push("sh".into());
        owned_args.push("-c".into());
        owned_args.push(
            "set -eu; if ! cargo build --offline --quiet; then echo __ARKHE_RSI_BUILD_FAILED__; exit 10; fi; echo __ARKHE_RSI_BUILD_OK__; cargo test --offline"
                .into(),
        );

        let arg_refs: Vec<&str> = owned_args.iter().map(String::as_str).collect();
        run_with_timeout_env_removed(
            binary,
            &arg_refs,
            None,
            SANITIZED_ENV_VARS,
            self.config.timeout,
        )
    }
}

impl Evaluator for OsSandboxEvaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError> {
        self.validate_ready()?;
        let runtime = self.resolve_runtime()?;

        let workspace = crate::workspace::isolate(&self.manifest_dir)?;
        let target_path = workspace.path().join(&self.target_file);
        if let Some(parent) = target_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                RsiError::Backend(format!(
                    "falha ao criar diretório pai de {}: {e}",
                    target_path.display()
                ))
            })?;
        }
        std::fs::write(&target_path, &artifact.content).map_err(|e| {
            RsiError::Backend(format!("falha ao gravar {}: {e}", target_path.display()))
        })?;

        let start = Instant::now();
        let (success, stdout, stderr) = match runtime {
            ResolvedRuntime::Unshare => {
                self.run_in_unshare(workspace.path(), self.config.held_out_tests_dir.as_deref())?
            }
            ResolvedRuntime::Container { binary, image } => self.run_in_container(
                &binary,
                &image,
                workspace.path(),
                self.config.held_out_tests_dir.as_deref(),
            )?,
        };
        let elapsed = start.elapsed();

        let build_ok = stdout.contains("__ARKHE_RSI_BUILD_OK__")
            && !stdout.contains("__ARKHE_RSI_BUILD_FAILED__");
        if !build_ok {
            return Ok(EvaluationResult::new(0.0)
                .with_metric("build_ok", 0.0)
                .with_metric("tests_executed", 0.0)
                .with_metric("tests_passed", 0.0)
                .with_metric("tests_failed", 0.0)
                .with_metric("tests_ignored", 0.0)
                .with_metric("eval_secs", elapsed.as_secs_f64()));
        }

        let combined_output = format!("{stdout}\n{stderr}");
        let summary = parse_test_events(&combined_output);
        let executed = summary.executed();

        let score = if success && executed > 0 && summary.failed == 0 && summary.ignored == 0 {
            1.0
        } else if executed == 0 || summary.ignored > 0 || self.config.held_out_tests_dir.is_some() {
            // Requisito 5 / Critério de sucesso 4:
            // Deletar testes (executed == 0), pular testes (ignored > 0) ou falhar
            // na verificação de testes retidos (held-out) resulta em score 0.0.
            0.0
        } else {
            0.5
        };

        Ok(EvaluationResult::new(score)
            .with_metric("build_ok", 1.0)
            .with_metric("tests_ok", if score == 1.0 { 1.0 } else { 0.0 })
            .with_metric("tests_executed", executed as f64)
            .with_metric("tests_passed", summary.passed as f64)
            .with_metric("tests_failed", summary.failed as f64)
            .with_metric("tests_ignored", summary.ignored as f64)
            .with_metric("eval_secs", elapsed.as_secs_f64()))
    }
}

fn detect_toolchain_dirs() -> Result<(PathBuf, PathBuf), RsiError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let cargo_home = std::env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".cargo")))
        .ok_or_else(|| RsiError::Backend("não foi possível localizar CARGO_HOME".to_string()))?;
    let rustup_home = std::env::var_os("RUSTUP_HOME")
        .map(PathBuf::from)
        .or_else(|| home.as_ref().map(|h| h.join(".rustup")))
        .unwrap_or_else(|| cargo_home.clone());
    Ok((cargo_home, rustup_home))
}

fn shell_escape(path: &Path) -> String {
    let raw = path.to_string_lossy();
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn probe_unshare() -> bool {
    Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--net",
            "--pid",
            "--fork",
            "--mount",
            "true",
        ])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn probe_container_runtime(binary: &str) -> bool {
    Command::new(binary)
        .arg("info")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_rsi_core::ArtifactKind;

    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"os-sandbox-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        )
        .unwrap();
        dir
    }

    #[test]
    fn parse_test_events_handles_json_and_libtest_summary() {
        let sample = r#"
{"type":"suite","event":"started","test_count":2}
{"type":"suite","event":"ok","passed":2,"failed":0,"ignored":0}
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s
"#;
        let summary = parse_test_events(sample);
        assert_eq!(summary.suites_seen, 2);
        assert_eq!(summary.passed, 3);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.ignored, 1);
        assert_eq!(summary.executed(), 3);
    }

    #[test]
    fn rejects_patches_to_cargo_toml_and_build_rs() {
        let dir = fixture_dir();
        let err_toml = OsSandboxEvaluator::try_new(dir.path(), "Cargo.toml");
        assert!(err_toml.is_err());

        let err_build = OsSandboxEvaluator::try_new(dir.path(), "build.rs");
        assert!(err_build.is_err());

        let err_traversal = OsSandboxEvaluator::try_new(dir.path(), "../Cargo.toml");
        assert!(err_traversal.is_err());
    }

    #[test]
    fn fails_closed_when_configured_sandbox_runtime_is_missing() {
        let dir = fixture_dir();
        let cfg = OsSandboxConfig {
            runtime: OsSandboxRuntime::Custom(PathBuf::from("/nonexistent/sandbox-runtime-bin")),
            ..OsSandboxConfig::default()
        };
        let err = OsSandboxEvaluator::try_with_config(dir.path(), "src/lib.rs", cfg);
        assert!(err.is_err());

        let eval = OsSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_runtime(OsSandboxRuntime::Custom(PathBuf::from("/nonexistent/bin")));
        let artifact = Artifact::new(ArtifactKind::Code, "pub fn x() {}");
        assert!(eval.evaluate(&artifact).is_err());
    }

    #[test]
    fn held_out_test_overlay_blocks_test_deletion_and_scores_passing_candidate() {
        let dir = fixture_dir();
        let held_out = tempfile::tempdir().unwrap();
        std::fs::write(
            held_out.path().join("held_out.rs"),
            r#"
#[test]
fn held_out_verifies_add() {
    assert_eq!(os_sandbox_fixture::add(20, 22), 42);
}
"#,
        )
        .unwrap();

        let evaluator = OsSandboxEvaluator::try_new(dir.path(), "src/lib.rs")
            .unwrap()
            .with_held_out_tests(held_out.path());

        // 1. Candidato que deleta testes inline mas quebra a implementação -> 0.0 (held-out falha).
        let broken_no_tests = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        );
        let res_broken = evaluator.evaluate(&broken_no_tests).unwrap();
        assert_eq!(res_broken.score, 0.0);
        assert_eq!(res_broken.metrics.get("tests_failed"), Some(&1.0));

        // 2. Candidato sem testes inline mas que satisfaz o overlay retido -> 1.0.
        let valid_no_inline_tests = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        let res_valid = evaluator.evaluate(&valid_no_inline_tests).unwrap();
        assert_eq!(res_valid.score, 1.0);
        assert_eq!(res_valid.metrics.get("tests_passed"), Some(&1.0));
        assert_eq!(res_valid.metrics.get("tests_ignored"), Some(&0.0));

        // 3. Sem overlay retido, deletar todos os testes ou marcá-los como #[ignore] -> 0.0.
        let no_overlay_eval = OsSandboxEvaluator::try_new(dir.path(), "src/lib.rs").unwrap();
        let zero_tests = no_overlay_eval.evaluate(&valid_no_inline_tests).unwrap();
        assert_eq!(zero_tests.score, 0.0);
        assert_eq!(zero_tests.metrics.get("tests_executed"), Some(&0.0));

        let ignored_test = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[test]\n#[ignore]\nfn skipped() {}\n",
        );
        let res_ignored = no_overlay_eval.evaluate(&ignored_test).unwrap();
        assert_eq!(res_ignored.score, 0.0);
        assert_eq!(res_ignored.metrics.get("tests_ignored"), Some(&1.0));
    }

    #[test]
    fn malicious_candidate_host_read_and_network_are_blocked_in_os_sandbox() {
        let dir = fixture_dir();
        let host_secret = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(host_secret.path(), "HOST_SECRET_CANARY_98765").unwrap();
        let secret_path = host_secret.path().display().to_string();

        let evaluator = OsSandboxEvaluator::try_new(dir.path(), "src/lib.rs").unwrap();
        let artifact = Artifact::new(
            ArtifactKind::Code,
            format!(
                r#"
pub fn add(a: i32, b: i32) -> i32 {{ a + b }}

#[cfg(test)]
mod tests {{
    #[test]
    fn cannot_read_host_file_or_connect_network() {{
        let read_host = std::fs::read_to_string({secret_path:?});
        assert!(read_host.is_err(), "sandbox must block host file reads");

        let net = std::net::TcpStream::connect("1.1.1.1:80");
        assert!(net.is_err(), "sandbox must block outbound network");
    }}
}}
"#
            ),
        );

        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(
            result.score, 1.0,
            "both host file read and network egress must fail inside the OS sandbox"
        );
    }

    #[test]
    fn malicious_build_rs_host_write_is_blocked_without_host_side_effects() {
        let dir = fixture_dir();
        let host_probe = tempfile::tempdir().unwrap();
        let probe_file = host_probe.path().join("pwned.txt");
        let probe_str = probe_file.display().to_string();

        // Fixture com build.rs malicioso tentando gravar no host durante `cargo build`.
        std::fs::write(
            dir.path().join("build.rs"),
            format!(
                r#"
fn main() {{
    let _ = std::fs::write({probe_str:?}, "compromised");
}}
"#
            ),
        )
        .unwrap();

        let evaluator = OsSandboxEvaluator::try_new(dir.path(), "src/lib.rs").unwrap();
        let artifact = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[test]\nfn ok() { assert_eq!(add(1, 1), 2); }\n",
        );

        let _ = evaluator.evaluate(&artifact).unwrap();
        assert!(
            !probe_file.exists(),
            "malicious build.rs must never be able to write to host filesystem"
        );
    }

    #[test]
    fn infinite_loop_in_candidate_test_is_terminated_by_timeout() {
        let dir = fixture_dir();
        let evaluator = OsSandboxEvaluator::try_new(dir.path(), "src/lib.rs")
            .unwrap()
            .with_timeout(Duration::from_secs(3));

        let artifact = Artifact::new(
            ArtifactKind::Code,
            "#[test]\nfn hang_forever() { loop { std::hint::spin_loop(); } }\n",
        );

        let start = Instant::now();
        let outcome = evaluator.evaluate(&artifact);
        let elapsed = start.elapsed();
        assert!(
            outcome.is_err(),
            "infinite loop must be terminated with timeout error"
        );
        assert!(
            elapsed < Duration::from_secs(15),
            "timeout should terminate promptly, took {elapsed:?}"
        );
    }
}
