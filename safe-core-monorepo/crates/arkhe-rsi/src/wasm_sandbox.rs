//! `WasmSandboxEvaluator` — an [`Evaluator`] that runs a candidate's tests
//! inside a capability-restricted WASI sandbox (`wasmtime`), instead of
//! `CargoTestEvaluator`'s direct host execution.
//!
//! This closes part of the gap `evaluator.rs`'s own README section
//! discloses: `CargoTestEvaluator` runs untrusted candidate code with the
//! full privileges of the host process. The WASI context here grants no
//! preopened directories, no network, and no inherited environment — the
//! sandboxed binary cannot read or write anything on the host filesystem,
//! unlike a native `cargo test` process (confirmed, not just configured:
//! every test below runs a real candidate through a real
//! `wasm32-wasip1` build and a real `wasmtime` execution).
//!
//! ## Out-of-process isolation — why the actual wasmtime call never runs here
//!
//! An earlier version of this module ran wasmtime directly in the calling
//! process. That was a real, reproduced problem: on this development
//! machine (Windows, `wasmtime` 28.0.1), forcing execution to run out of
//! fuel mid-run crashes the *entire host process* with
//! `STATUS_STACK_BUFFER_OVERRUN` — inside wasmtime's own
//! `wasmtime_longjmp` trap-unwind helper, unwinding back out through
//! Cranelift-JIT'd call frames, before control ever returns to any Rust
//! error-handling code. Confirmed to persist with a dedicated 64MiB-stack
//! thread and in `--release`, ruling out "not enough stack" and
//! "debug-build-only" as the cause — this is a genuine wasmtime/Windows
//! interaction bug in this version, and *any* fuel budget is vulnerable to
//! it if a candidate runs long enough to exhaust it (deliberately or by
//! an accidental infinite loop — a realistic occurrence for an RSI
//! candidate, not just a hypothetical adversarial input).
//!
//! A crash that takes down the *caller* (e.g. the RSI evaluation loop
//! itself, or a whole `cargo test` run) is not an acceptable trade-off for
//! evaluating candidates that may not terminate. So the actual wasmtime
//! call now runs in a **dedicated child process**
//! (`arkhe-rsi-wasm-sandbox-runner`, a `[[bin]]` target of this crate —
//! see `src/bin/wasm_sandbox_runner.rs`), launched and wall-clock-bounded
//! by [`WasmSandboxEvaluator::with_timeout`]. If wasmtime crashes the
//! child, the parent observes an abnormal exit code (via
//! `crate::process_timeout::run_with_timeout`, the same polling/kill
//! primitive `validator.rs` already used, refactored into a shared
//! module) and returns a normal `Err(RsiError::Backend(..))` — the caller
//! never crashes, regardless of what the sandboxed candidate does.
//! `an_infinite_loop_cannot_crash_or_hang_the_caller` proves this
//! directly: a genuinely non-terminating candidate still returns from
//! `evaluate()` within the configured wall-clock timeout.
//!
//! What this does *not* claim even with this fix: this is instruction-
//! level isolation via a WASM runtime plus process-level fault isolation,
//! not OS-level sandboxing (no seccomp, no container, no VM boundary) —
//! the child is still a native process on the host, just no longer one
//! that can take the caller down with it.

use crate::evaluator::Evaluator;
use crate::process_timeout::{run_with_timeout, run_with_timeout_env_removed};
use crate::workspace::{
    parse_libtest_summary, test_summary_passed_strictly, validate_candidate_target_path,
    ParsedTestSummary, CARGO_ENV_REMOVE,
};
use arkhe_rsi_core::{Artifact, EvaluationResult, RsiError};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

/// A generous default fuel budget, passed through to the sandbox runner
/// child process — best-effort accounting/diagnostics
/// (`sandbox_fuel_consumed`) now that [`WasmSandboxEvaluator::with_timeout`]
/// is the actual hard guarantee against a candidate that never returns.
pub const DEFAULT_FUEL: u64 = 20_000_000_000;

/// Maximum bytes captured from a sandboxed test binary's stdout stream so a
/// malicious candidate cannot exhaust host memory by flooding stdout.
const SANDBOX_STDOUT_LIMIT_BYTES: usize = 256 * 1024;

/// The name of the sandbox runner binary this evaluator locates and
/// spawns — see `src/bin/wasm_sandbox_runner.rs`.
const RUNNER_BINARY_NAME: &str = "arkhe-rsi-wasm-sandbox-runner";

/// The Rust compilation target required by [`WasmSandboxEvaluator`].
const WASM_TARGET: &str = "wasm32-wasip1";

/// Runs a candidate artifact's `cargo test` suite inside a wasmtime WASI
/// sandbox (target `wasm32-wasip1`), in a dedicated child process. See
/// the module docs for what this does and does not protect against.
pub struct WasmSandboxEvaluator {
    manifest_dir: PathBuf,
    target_file: PathBuf,
    fuel: u64,
    timeout: Duration,
    build_timeout: Duration,
    held_out_tests: Vec<(String, String)>,
}

impl WasmSandboxEvaluator {
    pub fn new(manifest_dir: impl Into<PathBuf>, target_file: impl Into<PathBuf>) -> Self {
        Self {
            manifest_dir: manifest_dir.into(),
            target_file: target_file.into(),
            fuel: DEFAULT_FUEL,
            timeout: Duration::from_secs(30),
            build_timeout: Duration::from_secs(120),
            held_out_tests: Vec::new(),
        }
    }

    /// Creates a [`WasmSandboxEvaluator`] and immediately validates `target_file`,
    /// the `wasm32-wasip1` Rust target sysroot, and the sandbox runner binary
    /// (fails closed with [`RsiError::Backend`] if any prerequisite is missing).
    pub fn try_new(
        manifest_dir: impl Into<PathBuf>,
        target_file: impl Into<PathBuf>,
    ) -> Result<Self, RsiError> {
        let eval = Self::new(manifest_dir, target_file);
        eval.validate_ready()?;
        Ok(eval)
    }

    /// Validates that `target_file` is permitted, the `wasm32-wasip1` target
    /// library directory exists in the active `rustc` sysroot, and the
    /// out-of-process sandbox runner binary is available.
    pub fn validate_ready(&self) -> Result<(), RsiError> {
        validate_candidate_target_path(&self.target_file)?;

        let (success, stdout, stderr) = run_with_timeout_env_removed(
            "rustc",
            &["--print", "target-libdir", "--target", WASM_TARGET],
            None,
            CARGO_ENV_REMOVE,
            self.build_timeout,
        )?;

        if !success {
            return Err(RsiError::Backend(format!(
                "failed to query `{WASM_TARGET}` target-libdir via `rustc`: {} — install it with `rustup target add {WASM_TARGET}`",
                summarize_diagnostic(&stderr)
            )));
        }

        let libdir = stdout.trim();
        if libdir.is_empty() || !Path::new(libdir).is_dir() {
            return Err(RsiError::Backend(format!(
                "Rust target `{WASM_TARGET}` is not installed (missing target-libdir `{libdir}`) — install it with `rustup target add {WASM_TARGET}`"
            )));
        }

        find_runner_binary().map(|_| ())
    }

    /// Overrides the fuel budget passed to the sandbox runner (see
    /// [`DEFAULT_FUEL`]). Diagnostic/best-effort only — [`with_timeout`]
    /// is what actually bounds how long `evaluate()` can take.
    pub fn with_fuel(mut self, fuel: u64) -> Self {
        self.fuel = fuel;
        self
    }

    /// Overrides the wall-clock timeout for the sandbox runner child
    /// process (default: 30s). This is the real guarantee against a
    /// candidate that never returns — if the child hasn't exited by the
    /// deadline, it is killed and `evaluate()` returns `Err`, not a hang.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Overrides the wall-clock timeout for `cargo test --no-run` builds
    /// (default: 120s).
    pub fn with_build_timeout(mut self, timeout: Duration) -> Self {
        self.build_timeout = timeout;
        self
    }

    /// Registers an immutable held-out integration test suite overlaid into
    /// `tests/<name>.rs` after writing the candidate artifact.
    pub fn with_held_out_test_source(
        mut self,
        name: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        self.held_out_tests.push((name.into(), source.into()));
        self
    }

    /// Loads an immutable held-out integration test file from disk at
    /// construction time and overlays it into `tests/<file_stem>.rs` after
    /// writing each candidate artifact.
    pub fn with_held_out_test_file(mut self, path: impl AsRef<Path>) -> Result<Self, RsiError> {
        let path = path.as_ref();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RsiError::Backend(format!(
                    "invalid held-out test filename: {}",
                    path.display()
                ))
            })?
            .to_string();
        let source = std::fs::read_to_string(path).map_err(|e| {
            RsiError::Backend(format!(
                "failed to read held-out test file {}: {e}",
                path.display()
            ))
        })?;
        self.held_out_tests.push((stem, source));
        Ok(self)
    }

    /// Compiles the candidate's `wasm32-wasip1` test binary without running
    /// it (`--no-run`), parsing `--message-format=json` output to find the
    /// produced `.wasm` path — routed through [`run_with_timeout_env_removed`]
    /// with `RUSTFLAGS` and `CARGO_ENCODED_RUSTFLAGS` stripped.
    /// Returns `Ok(None)` if the candidate code itself failed to compile, or
    /// `Err(RsiError::Backend(..))` if the failure was caused by missing
    /// toolchain/target infrastructure or Cargo failing before compilation.
    fn build_test_wasm(
        &self,
        workspace: &Path,
        test_target: Option<&str>,
    ) -> Result<Option<PathBuf>, RsiError> {
        let mut args = vec![
            "test",
            "--no-run",
            "--target",
            WASM_TARGET,
            "--message-format=json",
            "--quiet",
        ];
        if let Some(name) = test_target {
            args.push("--test");
            args.push(name);
        }

        let (success, stdout, stderr) = run_with_timeout_env_removed(
            "cargo",
            &args,
            Some(workspace),
            CARGO_ENV_REMOVE,
            self.build_timeout,
        )?;

        if !success {
            return classify_build_failure(&stdout, &stderr);
        }

        for line in stdout.lines() {
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if value.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
                continue;
            }
            let is_test_profile = value
                .get("profile")
                .and_then(|p| p.get("test"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !is_test_profile {
                continue;
            }
            if let Some(expected_name) = test_target {
                let target_name = value
                    .get("target")
                    .and_then(|t| t.get("name"))
                    .and_then(Value::as_str);
                if target_name != Some(expected_name) {
                    continue;
                }
            }
            if let Some(executable) = value.get("executable").and_then(Value::as_str) {
                return Ok(Some(PathBuf::from(executable)));
            }
        }
        Ok(None)
    }

    /// Spawns the sandbox runner child process against `wasm_path`,
    /// wall-clock-bounded by `self.timeout`. See the module docs for why
    /// this is a separate process rather than an in-process wasmtime call.
    fn run_in_sandbox(&self, wasm_path: &Path) -> Result<SandboxOutcome, RsiError> {
        let runner = find_runner_binary()?;
        let wasm_path_str = wasm_path
            .to_str()
            .ok_or_else(|| RsiError::Backend("wasm path is not valid UTF-8".to_string()))?;
        let fuel_str = self.fuel.to_string();

        let (success, stdout, stderr) =
            run_with_timeout(&runner, &[wasm_path_str, &fuel_str], None, self.timeout)?;

        if !success {
            return Err(RsiError::Backend(format!(
                "sandbox runner exited abnormally — most likely wasmtime itself trapped/crashed inside \
                 the isolated child process (see this module's doc comment); stderr: {stderr}"
            )));
        }

        parse_runner_stdout(&stdout)
    }
}

/// Classifies a non-zero `cargo test --no-run --target wasm32-wasip1` exit.
///
/// Returns `Ok(None)` only when `stdout` contains at least one compiler error
/// diagnostic (`compiler-message` with `level: "error"`) attributable to the
/// candidate code itself. Returns `Err(RsiError::Backend(..))` when the
/// failure indicates a missing target/toolchain (`E0463` for `std`/`core`,
/// missing `wasm32-wasip1`, linker not found, ICE) or when Cargo failed before
/// producing any candidate compiler error.
fn classify_build_failure(stdout: &str, stderr: &str) -> Result<Option<PathBuf>, RsiError> {
    let mut saw_candidate_compiler_error = false;

    for line in stdout.lines() {
        let Ok(value) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if value.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        let Some(message) = value.get("message") else {
            continue;
        };
        let level = message.get("level").and_then(Value::as_str).unwrap_or("");
        if !level.starts_with("error") {
            continue;
        }

        let code = message
            .get("code")
            .and_then(|c| c.get("code"))
            .and_then(Value::as_str);
        let text = message.get("message").and_then(Value::as_str).unwrap_or("");
        let rendered = message
            .get("rendered")
            .and_then(Value::as_str)
            .unwrap_or("");

        if is_infrastructure_compiler_error(level, code, text, rendered) {
            let detail = if !rendered.trim().is_empty() {
                summarize_diagnostic(rendered)
            } else {
                summarize_diagnostic(text)
            };
            return Err(RsiError::Backend(format!(
                "WASM sandbox build failed due to toolchain/environment error (ensure `rustup target add {WASM_TARGET}`): {detail}"
            )));
        }

        saw_candidate_compiler_error = true;
    }

    if stderr_indicates_infrastructure_error(stderr) {
        return Err(RsiError::Backend(format!(
            "WASM sandbox build failed due to toolchain/environment error (ensure `rustup target add {WASM_TARGET}`): {}",
            summarize_diagnostic(stderr)
        )));
    }

    if saw_candidate_compiler_error {
        return Ok(None);
    }

    let detail = if !stderr.trim().is_empty() {
        summarize_diagnostic(stderr)
    } else if !stdout.trim().is_empty() {
        summarize_diagnostic(stdout)
    } else {
        "no diagnostic output".to_string()
    };
    Err(RsiError::Backend(format!(
        "cargo failed before compiling candidate for `{WASM_TARGET}`: {detail}"
    )))
}

fn is_infrastructure_compiler_error(
    level: &str,
    code: Option<&str>,
    text: &str,
    rendered: &str,
) -> bool {
    if level == "error: internal compiler error" {
        return true;
    }

    if code == Some("E0463")
        && (mentions_std_or_core(text)
            || mentions_std_or_core(rendered)
            || text.contains(WASM_TARGET)
            || rendered.contains(WASM_TARGET))
    {
        return true;
    }

    let combined_missing_target = |s: &str| {
        s.contains(WASM_TARGET)
            && (s.contains("target may not be installed")
                || s.contains("not installed")
                || s.contains("not found")
                || s.contains("rustup target add")
                || s.contains("Error loading target specification"))
    };
    if combined_missing_target(text) || combined_missing_target(rendered) {
        return true;
    }

    if text.contains("linker") && text.contains("not found") {
        return true;
    }

    false
}

fn mentions_std_or_core(s: &str) -> bool {
    s.contains("`std`") || s.contains("`core`") || s.contains("for std") || s.contains("for core")
}

fn stderr_indicates_infrastructure_error(stderr: &str) -> bool {
    stderr.contains(WASM_TARGET)
        && (stderr.contains("target may not be installed")
            || stderr.contains("not installed")
            || stderr.contains("not found")
            || stderr.contains("rustup target add")
            || stderr.contains("Error loading target specification"))
}

fn summarize_diagnostic(text: &str) -> String {
    let summary: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .take(4)
        .collect();
    if summary.is_empty() {
        "no diagnostic output".to_string()
    } else {
        summary.join(" | ")
    }
}

/// Locates the sandbox runner binary next to whatever executable is
/// currently running, or in an ancestor build-profile directory. Handles
/// both deployed binaries (same directory) and `cargo test` binaries
/// across Cargo layouts: legacy `target/<profile>/deps/` (1 level up) and
/// Cargo 1.100+ `target/<profile>/build/<pkg>/<hash>/out/` (4 levels up),
/// while `[[bin]]` targets live in `target/<profile>/`.
fn find_runner_binary() -> Result<PathBuf, RsiError> {
    if let Some(path) = std::env::var_os("CARGO_BIN_EXE_arkhe-rsi-wasm-sandbox-runner") {
        let candidate = PathBuf::from(path);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    let current = std::env::current_exe()
        .map_err(|e| RsiError::Backend(format!("failed to locate the current executable: {e}")))?;
    let binary_name = format!("{RUNNER_BINARY_NAME}{}", std::env::consts::EXE_SUFFIX);

    let found = current
        .parent()
        .into_iter()
        .flat_map(|dir| dir.ancestors().take(5))
        .map(|dir| dir.join(&binary_name))
        .find(|p| p.is_file());

    found.ok_or_else(|| {
        RsiError::Backend(format!(
            "could not find the sandbox runner binary ({binary_name}) next to the current executable \
             ({}) or its ancestor build directories — run `cargo build --bin {RUNNER_BINARY_NAME}` first",
            current.display()
        ))
    })
}

fn parse_runner_stdout(stdout: &str) -> Result<SandboxOutcome, RsiError> {
    let mut exit_code = None;
    let mut fuel_consumed = None;
    let mut tests_passed = 0u64;
    let mut tests_failed = 0u64;
    let mut tests_ignored = 0u64;
    let mut saw_test_summary = false;
    let mut captured_stdout = String::new();
    let mut stdout_sha256: Option<String> = None;

    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("exit_code=") {
            exit_code = v.trim().parse::<i32>().ok();
        } else if let Some(v) = line.strip_prefix("fuel_consumed=") {
            fuel_consumed = v.trim().parse::<u64>().ok();
        } else if let Some(v) = line.strip_prefix("tests_passed=") {
            if let Ok(n) = v.trim().parse::<u64>() {
                tests_passed = n;
            }
        } else if let Some(v) = line.strip_prefix("tests_failed=") {
            if let Ok(n) = v.trim().parse::<u64>() {
                tests_failed = n;
            }
        } else if let Some(v) = line.strip_prefix("tests_ignored=") {
            if let Ok(n) = v.trim().parse::<u64>() {
                tests_ignored = n;
            }
        } else if let Some(v) = line.strip_prefix("saw_test_summary=") {
            saw_test_summary = v.trim() == "true";
        } else if let Some(v) = line.strip_prefix("stdout_sha256=") {
            stdout_sha256 = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("stdout_json=") {
            if let Ok(decoded) = serde_json::from_str::<String>(v) {
                captured_stdout = decoded;
            }
        }
    }
    match (exit_code, fuel_consumed) {
        (Some(exit_code), Some(fuel_consumed)) => {
            let computed_sha256 = hex::encode(Sha256::digest(captured_stdout.as_bytes()));
            let digest = match stdout_sha256 {
                Some(reported) if reported == computed_sha256 => reported,
                Some(reported) => {
                    return Err(RsiError::Backend(format!(
                        "sandbox runner stdout_sha256 mismatch: reported {reported}, computed {computed_sha256}"
                    )));
                }
                None => computed_sha256,
            };
            Ok(SandboxOutcome {
                exit_code,
                fuel_consumed,
                tests_passed,
                tests_failed,
                tests_ignored,
                saw_test_summary,
                stdout: captured_stdout,
                stdout_sha256: digest,
            })
        }
        _ => Err(RsiError::Backend(format!(
            "sandbox runner produced unparseable output: {stdout:?}"
        ))),
    }
}

/// The outcome of one sandbox runner execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOutcome {
    pub exit_code: i32,
    pub fuel_consumed: u64,
    pub tests_passed: u64,
    pub tests_failed: u64,
    pub tests_ignored: u64,
    pub saw_test_summary: bool,
    pub stdout: String,
    pub stdout_sha256: String,
}

struct SandboxStoreState {
    wasi: wasmtime_wasi::preview1::WasiP1Ctx,
    limits: wasmtime::StoreLimits,
    memory_limit_exceeded: bool,
}

impl wasmtime::ResourceLimiter for SandboxStoreState {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        let allowed = self.limits.memory_growing(current, desired, maximum)?;
        if !allowed {
            self.memory_limit_exceeded = true;
        }
        Ok(allowed)
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.limits.table_growing(current, desired, maximum)
    }
}

/// Runs `wasm_bytes` (binary `.wasm` or text `.wat`) inside the consolidated
/// `wasmtime` WASI sandbox with strict `max_fuel`, `max_memory_bytes`,
/// `timeout`, read-only/absent host filesystem, and `egress = 0`.
///
/// Prefers executing out-of-process via the dedicated
/// `arkhe-rsi-wasm-sandbox-runner` binary; falls back to an epoch-bounded
/// in-process `wasmtime` execution only when the runner binary has not been
/// compiled in the active build directory.
pub fn execute_wasm_bytes_in_sandbox(
    wasm_bytes: &[u8],
    max_fuel: u64,
    max_memory_bytes: usize,
    timeout: Duration,
) -> Result<SandboxOutcome, RsiError> {
    let mut temp = tempfile::Builder::new()
        .prefix("arkhe-wasm-sandbox-")
        .suffix(".wasm")
        .tempfile()
        .map_err(|e| RsiError::Backend(format!("failed to create temp wasm file: {e}")))?;
    std::io::Write::write_all(&mut temp, wasm_bytes)
        .map_err(|e| RsiError::Backend(format!("failed to write temp wasm file: {e}")))?;
    let wasm_path = temp.path();

    if let Ok(runner) = find_runner_binary() {
        let wasm_path_str = wasm_path
            .to_str()
            .ok_or_else(|| RsiError::Backend("wasm path is not valid UTF-8".to_string()))?;
        let fuel_str = max_fuel.to_string();
        let mem_str = max_memory_bytes.to_string();

        let (success, stdout, stderr) = run_with_timeout(
            &runner,
            &[wasm_path_str, &fuel_str, &mem_str],
            None,
            timeout,
        )?;
        if !success {
            return Err(RsiError::Backend(format!(
                "sandbox runner failed: {}",
                summarize_diagnostic(&stderr)
            )));
        }
        return parse_runner_stdout(&stdout);
    }

    run_in_sandbox_process_with_limits_and_timeout(
        wasm_path,
        max_fuel,
        Some(max_memory_bytes),
        Some(timeout),
    )
}

/// The actual wasmtime work — runs `wasm_path` inside a fuel-metered WASI
/// sandbox. **Only ever called from within the dedicated
/// `arkhe-rsi-wasm-sandbox-runner` child process** (see
/// `src/bin/wasm_sandbox_runner.rs`) — never from
/// [`WasmSandboxEvaluator`] directly. See this module's doc comment for
/// why: a wasmtime-level crash here must take down only this dedicated
/// child, not whatever process is evaluating a candidate.
pub fn run_in_sandbox_process(wasm_path: &Path, fuel: u64) -> Result<SandboxOutcome, RsiError> {
    run_in_sandbox_process_with_limits(wasm_path, fuel, None)
}

/// Runs `wasm_path` inside the `wasmtime` WASI sandbox with explicit `fuel`
/// and optional linear memory ceiling (`max_memory_bytes`), zero preopened
/// writable directories, and zero network sockets (`egress = 0`).
pub fn run_in_sandbox_process_with_limits(
    wasm_path: &Path,
    fuel: u64,
    max_memory_bytes: Option<usize>,
) -> Result<SandboxOutcome, RsiError> {
    run_in_sandbox_process_with_limits_and_timeout(wasm_path, fuel, max_memory_bytes, None)
}

fn run_in_sandbox_process_with_limits_and_timeout(
    wasm_path: &Path,
    fuel: u64,
    max_memory_bytes: Option<usize>,
    timeout: Option<Duration>,
) -> Result<SandboxOutcome, RsiError> {
    use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimitsBuilder};
    use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
    use wasmtime_wasi::preview1::{self, WasiP1Ctx};
    use wasmtime_wasi::WasiCtxBuilder;

    let mut config = Config::new();
    config.consume_fuel(true);
    if timeout.is_some() {
        config.epoch_interruption(true);
    }
    let engine = Engine::new(&config)
        .map_err(|e| RsiError::Backend(format!("failed to create wasmtime engine: {e}")))?;

    let module = Module::from_file(&engine, wasm_path)
        .map_err(|e| RsiError::Backend(format!("failed to load {}: {e}", wasm_path.display())))?;

    // No preopened directories, no network (`egress = 0`), no inherited env/args —
    // the sandboxed guest cannot reach or mutate anything on the host filesystem.
    // Capture stdout into a bounded in-memory pipe so we can hash it and parse
    // libtest's `test result:` summary without colliding with the runner's control
    // protocol.
    let stdout_pipe = MemoryOutputPipe::new(SANDBOX_STDOUT_LIMIT_BYTES);
    let wasi_ctx: WasiP1Ctx = WasiCtxBuilder::new().stdout(stdout_pipe.clone()).build_p1();

    let mut limits_builder = StoreLimitsBuilder::new();
    if let Some(mem_bytes) = max_memory_bytes {
        limits_builder = limits_builder.memory_size(mem_bytes);
    }
    let store_state = SandboxStoreState {
        wasi: wasi_ctx,
        limits: limits_builder.build(),
        memory_limit_exceeded: false,
    };

    let mut store = Store::new(&engine, store_state);
    if max_memory_bytes.is_some() {
        store.limiter(|state| state);
    }
    store
        .set_fuel(fuel)
        .map_err(|e| RsiError::Backend(format!("failed to set fuel: {e}")))?;

    let done_flag = Arc::new(AtomicBool::new(false));
    let timer_handle = if let Some(limit) = timeout {
        store.set_epoch_deadline(1);
        let engine_clone = engine.clone();
        let flag = Arc::clone(&done_flag);
        Some(std::thread::spawn(move || {
            let start = std::time::Instant::now();
            while !flag.load(Ordering::Relaxed) {
                if start.elapsed() >= limit {
                    engine_clone.increment_epoch();
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        }))
    } else {
        None
    };

    let mut linker: Linker<SandboxStoreState> = Linker::new(&engine);
    preview1::add_to_linker_sync(&mut linker, |state| &mut state.wasi)
        .map_err(|e| RsiError::Backend(format!("failed to wire WASI into linker: {e}")))?;

    let instance = match linker.instantiate(&mut store, &module) {
        Ok(inst) => inst,
        Err(e) => {
            done_flag.store(true, Ordering::Relaxed);
            if let Some(h) = timer_handle {
                let _ = h.join();
            }
            if store.data().memory_limit_exceeded {
                return Err(RsiError::Backend(format!(
                    "sandboxed execution exceeded max_memory_bytes limit ({} bytes): {e}",
                    max_memory_bytes.unwrap_or(0)
                )));
            }
            return Err(RsiError::Backend(format!(
                "failed to instantiate wasm module: {e}"
            )));
        }
    };
    let start = match instance.get_typed_func::<(), ()>(&mut store, "_start") {
        Ok(func) => func,
        Err(e) => {
            done_flag.store(true, Ordering::Relaxed);
            if let Some(h) = timer_handle {
                let _ = h.join();
            }
            return Err(RsiError::Backend(format!(
                "wasm module has no WASI _start export: {e}"
            )));
        }
    };

    let fuel_before = store.get_fuel().unwrap_or(0);
    let result = start.call(&mut store, ());
    let fuel_after = store.get_fuel().unwrap_or(0);
    let fuel_consumed = fuel_before.saturating_sub(fuel_after);

    done_flag.store(true, Ordering::Relaxed);
    if let Some(h) = timer_handle {
        let _ = h.join();
    }

    if store.data().memory_limit_exceeded {
        return Err(RsiError::Backend(format!(
            "sandboxed execution exceeded max_memory_bytes limit ({} bytes)",
            max_memory_bytes.unwrap_or(0)
        )));
    }

    let captured_stdout = String::from_utf8_lossy(&stdout_pipe.contents()).into_owned();
    let stdout_sha256 = hex::encode(Sha256::digest(captured_stdout.as_bytes()));
    let summary = parse_libtest_summary(&captured_stdout);

    let build_outcome = |exit_code: i32| SandboxOutcome {
        exit_code,
        fuel_consumed,
        tests_passed: summary.passed,
        tests_failed: summary.failed,
        tests_ignored: summary.ignored,
        saw_test_summary: summary.saw_summary,
        stdout: captured_stdout.clone(),
        stdout_sha256: stdout_sha256.clone(),
    };

    match result {
        Ok(()) => Ok(build_outcome(0)),
        Err(trap) => match trap.downcast_ref::<wasmtime_wasi::I32Exit>() {
            Some(exit) => Ok(build_outcome(exit.0)),
            None => match trap.downcast_ref::<wasmtime::Trap>() {
                // On `wasm32-wasip1`, a failed `assert_eq!` inside a
                // `#[test]` panics, which the target's panic-abort
                // configuration turns into `std::process::abort()` —
                // which compiles to a wasm `unreachable` instruction.
                Some(wasmtime::Trap::UnreachableCodeReached) => Ok(build_outcome(1)),
                Some(wasmtime::Trap::OutOfFuel) => Err(RsiError::Backend(format!(
                    "sandboxed execution exceeded max_fuel limit ({fuel_consumed} fuel consumed)"
                ))),
                Some(wasmtime::Trap::Interrupt) => Err(RsiError::Backend(
                    "sandboxed execution timed out (epoch interrupted)".to_string(),
                )),
                _ => Err(RsiError::Backend(format!(
                    "sandboxed execution trapped: {trap}"
                ))),
            },
        },
    }
}

impl Evaluator for WasmSandboxEvaluator {
    fn evaluate(&self, artifact: &Artifact) -> Result<EvaluationResult, RsiError> {
        self.validate_ready()?;
        let workspace = crate::workspace::isolate(&self.manifest_dir)?;

        let target_path = workspace.path().join(&self.target_file);
        std::fs::write(&target_path, &artifact.content).map_err(|e| {
            RsiError::Backend(format!("failed to write {}: {e}", target_path.display()))
        })?;

        // Overlay immutable held-out integration tests AFTER writing the candidate file.
        if !self.held_out_tests.is_empty() {
            let tests_dir = workspace.path().join("tests");
            std::fs::create_dir_all(&tests_dir).map_err(|e| {
                RsiError::Backend(format!(
                    "failed to create held-out tests dir {}: {e}",
                    tests_dir.display()
                ))
            })?;
            for (name, source) in &self.held_out_tests {
                let held_out_path = tests_dir.join(format!("{name}.rs"));
                std::fs::write(&held_out_path, source).map_err(|e| {
                    RsiError::Backend(format!(
                        "failed to write held-out test {}: {e}",
                        held_out_path.display()
                    ))
                })?;
            }
        }

        let targets: Vec<Option<&str>> = if self.held_out_tests.is_empty() {
            vec![None]
        } else {
            self.held_out_tests
                .iter()
                .map(|(name, _)| Some(name.as_str()))
                .collect()
        };

        let mut total_passed = 0u64;
        let mut total_failed = 0u64;
        let mut total_ignored = 0u64;
        let mut total_fuel = 0u64;
        let mut all_passed_strictly = true;

        for target in targets {
            let Some(wasm_path) = self.build_test_wasm(workspace.path(), target)? else {
                return Ok(EvaluationResult::new(0.0).with_metric("build_ok", 0.0));
            };

            let outcome = self.run_in_sandbox(&wasm_path)?;
            total_passed = total_passed.saturating_add(outcome.tests_passed);
            total_failed = total_failed.saturating_add(outcome.tests_failed);
            total_ignored = total_ignored.saturating_add(outcome.tests_ignored);
            total_fuel = total_fuel.saturating_add(outcome.fuel_consumed);

            let summary = ParsedTestSummary {
                passed: outcome.tests_passed,
                failed: outcome.tests_failed,
                ignored: outcome.tests_ignored,
                saw_summary: outcome.saw_test_summary,
            };
            if !test_summary_passed_strictly(outcome.exit_code, &summary) {
                all_passed_strictly = false;
            }
        }

        let tests_ok =
            all_passed_strictly && total_passed >= 1 && total_failed == 0 && total_ignored == 0;

        Ok(EvaluationResult::new(if tests_ok { 1.0 } else { 0.0 })
            .with_metric("build_ok", 1.0)
            .with_metric("tests_ok", if tests_ok { 1.0 } else { 0.0 })
            .with_metric("tests_passed", total_passed as f64)
            .with_metric("tests_failed", total_failed as f64)
            .with_metric("tests_ignored", total_ignored as f64)
            .with_metric("sandbox_fuel_consumed", total_fuel as f64))
        // `workspace` goes out of scope here and deletes itself, whether
        // the build/sandbox run succeeded or not.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_rsi_core::ArtifactKind;

    const PLACEHOLDER: &str = "// placeholder original — should never survive an evaluate()\n";

    fn fixture_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"wasm-eval-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/lib.rs"), PLACEHOLDER).unwrap();
        dir
    }

    #[test]
    fn passing_code_scores_one_in_the_sandbox() {
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");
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
        // Real fuel accounting for a real, completed execution — not just
        // a fixed/fake value.
        assert!(
            result
                .metrics
                .get("sandbox_fuel_consumed")
                .copied()
                .unwrap_or(0.0)
                > 0.0
        );
    }

    #[test]
    fn code_that_fails_to_compile_scores_zero_in_the_sandbox() {
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b",
        );
        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(result.score, 0.0);
        assert_eq!(result.metrics.get("build_ok"), Some(&0.0));
    }

    #[test]
    fn code_that_compiles_but_fails_tests_scores_zero_in_the_sandbox() {
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");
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
        assert_eq!(result.metrics.get("build_ok"), Some(&1.0));
        assert_eq!(result.metrics.get("tests_ok"), Some(&0.0));
        assert_eq!(result.metrics.get("tests_passed"), Some(&0.0));
    }

    #[test]
    fn candidate_deleting_inline_tests_runs_held_out_suite_and_fails_on_zero_or_failing_tests() {
        let dir = fixture_dir();

        // 1. Without a held-out test suite, deleting all inline #[test] functions
        // executes 0 tests and MUST score 0.0 (not 1.0).
        let no_held_out = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");
        let deleted_tests_candidate = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        let zero_test_result = no_held_out.evaluate(&deleted_tests_candidate).unwrap();
        assert_eq!(
            zero_test_result.score, 0.0,
            "0 executed tests must score 0.0"
        );
        assert_eq!(zero_test_result.metrics.get("tests_passed"), Some(&0.0));

        // 2. With an immutable held-out test suite, a candidate with zero inline
        // #[test] functions STILL runs the held-out suite:
        //    - correct implementation passes held-out tests -> 1.0
        //    - buggy implementation fails held-out tests -> 0.0
        let held_out_src = r#"
#[test]
fn held_out_checks_add() {
    assert_eq!(wasm_eval_fixture::add(2, 3), 5);
    assert_eq!(wasm_eval_fixture::add(-1, 1), 0);
}
"#;
        let with_held_out = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_held_out_test_source("held_out_eval", held_out_src);

        let passing = with_held_out.evaluate(&deleted_tests_candidate).unwrap();
        assert_eq!(passing.score, 1.0);
        assert_eq!(passing.metrics.get("tests_passed"), Some(&1.0));
        assert_eq!(passing.metrics.get("tests_failed"), Some(&0.0));
        assert_eq!(passing.metrics.get("tests_ignored"), Some(&0.0));

        let buggy_candidate = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        );
        let failing = with_held_out.evaluate(&buggy_candidate).unwrap();
        assert_eq!(failing.score, 0.0, "failing held-out test must score 0.0");

        // 3. An empty held-out test suite (0 tests) must also score 0.0.
        let empty_held_out = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_held_out_test_source("empty_held_out", "// no tests here\n");
        let empty_res = empty_held_out.evaluate(&deleted_tests_candidate).unwrap();
        assert_eq!(empty_res.score, 0.0, "0 held-out tests must score 0.0");

        // 4. Any ignored test must score 0.0.
        let ignored_held_out = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_held_out_test_source(
                "ignored_held_out",
                r#"
#[test]
fn passes() { assert_eq!(wasm_eval_fixture::add(1, 1), 2); }
#[test]
#[ignore]
fn skipped() { assert_eq!(wasm_eval_fixture::add(1, 1), 99); }
"#,
            );
        let ignored_res = ignored_held_out.evaluate(&deleted_tests_candidate).unwrap();
        assert_eq!(ignored_res.score, 0.0, "ignored tests must score 0.0");
        assert_eq!(ignored_res.metrics.get("tests_ignored"), Some(&1.0));
    }

    #[test]
    fn rejects_forbidden_candidate_target_paths() {
        let dir = fixture_dir();
        let artifact = Artifact::new(ArtifactKind::Code, "pub fn x() {}\n");

        for forbidden in [
            "Cargo.toml",
            "build.rs",
            "tests/held_out.rs",
            "src/foo_test.rs",
            "src/tests.rs",
            "../escape.rs",
            ".cargo/config.toml",
        ] {
            let evaluator = WasmSandboxEvaluator::new(dir.path(), forbidden);
            assert!(
                evaluator.evaluate(&artifact).is_err(),
                "expected forbidden target `{forbidden}` to be rejected"
            );
        }
    }

    #[test]
    fn build_test_wasm_enforces_wall_clock_timeout_and_strips_rustflags() {
        let dir = fixture_dir();
        std::fs::write(
            dir.path().join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n#[test] fn ok() { assert_eq!(add(1, 2), 3); }\n",
        )
        .unwrap();

        // 1. A 1-nanosecond build timeout must abort `cargo test --no-run` with a timeout error.
        let tiny_timeout_eval = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_build_timeout(Duration::from_nanos(1));
        let err = tiny_timeout_eval
            .build_test_wasm(dir.path(), None)
            .expect_err("1ns build timeout must fail");
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );

        // 2. Verify CARGO_ENV_REMOVE strips RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS in child processes.
        assert!(CARGO_ENV_REMOVE.contains(&"RUSTFLAGS"));
        assert!(CARGO_ENV_REMOVE.contains(&"CARGO_ENCODED_RUSTFLAGS"));

        let (ok, stdout, _stderr) = run_with_timeout_env_removed(
            "sh",
            &[
                "-c",
                "printf 'R=%s|E=%s' \"${RUSTFLAGS:-}\" \"${CARGO_ENCODED_RUSTFLAGS:-}\"",
            ],
            None,
            CARGO_ENV_REMOVE,
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(ok);
        assert_eq!(stdout, "R=|E=");
    }

    #[test]
    fn candidate_code_cannot_read_the_host_filesystem() {
        // The real capability restriction this evaluator delivers today:
        // a candidate that tries to read an arbitrary host path (not one
        // preopened for it — none are) must fail to do so, proving the
        // sandbox's WASI context actually withholds filesystem access
        // rather than merely being configured to (a passing test here
        // would be a false negative if WasiCtxBuilder defaults ever
        // silently changed to inherit access).
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");
        let artifact = Artifact::new(
            ArtifactKind::Code,
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    #[test]
    fn cannot_read_cargo_toml_in_the_sandboxed_workspace() {
        assert!(std::fs::read_to_string("Cargo.toml").is_err());
    }
}
"#,
        );
        let result = evaluator.evaluate(&artifact).unwrap();
        assert_eq!(
            result.score, 1.0,
            "the read must fail inside the sandbox for this test to pass"
        );
    }

    #[test]
    fn an_infinite_loop_cannot_crash_or_hang_the_caller() {
        // The whole point of the out-of-process redesign: CargoTestEvaluator
        // has no answer to `loop {}` in a #[test] at all (hangs forever);
        // an earlier version of this evaluator could be made to crash the
        // *entire test process* by exhausting fuel mid-loop (a real,
        // reproduced Windows/wasmtime bug — see the module doc comment).
        // With the sandbox runner in its own child process and a short
        // wall-clock timeout here, this test itself completing at all
        // (within the outer test harness's own default timeout) is the
        // proof that neither failure mode reaches the caller anymore.
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs")
            .with_timeout(Duration::from_secs(5));
        let artifact = Artifact::new(
            ArtifactKind::Code,
            r#"
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    #[test]
    fn loops_forever() { loop {} }
}
"#,
        );
        // Ensure the WASI sandbox is actually ready before ignoring the
        // outcome of evaluate(), so a missing toolchain cannot produce a
        // false-positive pass.
        evaluator
            .validate_ready()
            .expect("WASM sandbox must be ready before testing infinite loop handling");
        // Whatever the outcome — a timeout Err, or a crash-of-the-child
        // Err, or (if wasmtime's own fuel trap happens to work cleanly
        // this time) a completed Err/Ok — evaluate() must return, not
        // hang or abort this test process.
        let _ = evaluator.evaluate(&artifact);
    }

    #[test]
    fn evaluate_never_mutates_the_original_manifest_dir() {
        let dir = fixture_dir();
        let evaluator = WasmSandboxEvaluator::new(dir.path(), "src/lib.rs");

        let good = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        let broken = Artifact::new(
            ArtifactKind::Code,
            "pub fn add(a: i32, b: i32) -> i32 { a + b",
        );
        let good_res = evaluator.evaluate(&good).unwrap();
        assert_eq!(good_res.metrics.get("build_ok"), Some(&1.0));
        assert_eq!(good_res.metrics.get("tests_passed"), Some(&0.0));

        let broken_res = evaluator.evaluate(&broken).unwrap();
        assert_eq!(broken_res.score, 0.0);
        assert_eq!(broken_res.metrics.get("build_ok"), Some(&0.0));

        let untouched = std::fs::read_to_string(dir.path().join("src/lib.rs")).unwrap();
        assert_eq!(untouched, PLACEHOLDER);
    }

    #[test]
    fn classify_build_failure_treats_missing_target_e0463_as_backend_error() {
        let e0463_std = r#"{"reason":"compiler-message","message":{"code":{"code":"E0463"},"level":"error","message":"can't find crate for `std`","rendered":"error[E0463]: can't find crate for `std`\n  = note: the `wasm32-wasip1` target may not be installed\n  = help: consider downloading the target with `rustup target add wasm32-wasip1`"}}"#;
        let err =
            classify_build_failure(e0463_std, "").expect_err("E0463 for std must fail closed");
        let msg = err.to_string();
        assert!(
            matches!(err, RsiError::Backend(_)),
            "expected RsiError::Backend, got: {err:?}"
        );
        assert!(
            msg.contains("E0463") && msg.contains("wasm32-wasip1"),
            "expected diagnostic with E0463 and wasm32-wasip1, got: {msg}"
        );

        let e0463_core = r#"{"reason":"compiler-message","message":{"code":{"code":"E0463"},"level":"error","message":"can't find crate for `core`","rendered":"error[E0463]: can't find crate for `core`"}}"#;
        let err =
            classify_build_failure(e0463_core, "").expect_err("E0463 for core must fail closed");
        assert!(
            matches!(err, RsiError::Backend(_)),
            "expected RsiError::Backend, got: {err:?}"
        );
    }

    #[test]
    fn classify_build_failure_treats_candidate_syntax_error_as_ok_none() {
        let syntax_err = r#"{"reason":"compiler-message","message":{"code":null,"level":"error","message":"this file contains an unclosed delimiter","rendered":"error: this file contains an unclosed delimiter\n --> src/lib.rs:1:36"}}"#;
        let outcome = classify_build_failure(
            syntax_err,
            "error: could not compile `wasm-eval-fixture` (lib test) due to 1 previous error",
        )
        .expect("candidate syntax error must not fail closed as backend error");
        assert!(outcome.is_none());
    }

    #[test]
    fn classify_build_failure_treats_cargo_failure_before_compilation_as_backend_error() {
        let err =
            classify_build_failure("", "error: failed to parse manifest at `/tmp/Cargo.toml`")
                .expect_err("cargo failure before candidate compilation must fail closed");
        assert!(
            matches!(err, RsiError::Backend(_)),
            "expected RsiError::Backend, got: {err:?}"
        );
        assert!(
            err.to_string().contains("failed to parse manifest"),
            "expected stderr summary in error, got: {err}"
        );
    }

    #[test]
    fn execute_wasm_bytes_in_sandbox_enforces_determinism_fuel_and_memory_limits() {
        let hello_wat = r#"
(module
  (import "wasi_snapshot_preview1" "fd_write"
    (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 8) "42\n")
  (func (export "_start")
    (i32.store (i32.const 0) (i32.const 8))
    (i32.store (i32.const 4) (i32.const 3))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 20)))
  )
)
"#;
        let first = execute_wasm_bytes_in_sandbox(
            hello_wat.as_bytes(),
            100_000,
            1024 * 1024,
            Duration::from_secs(5),
        )
        .expect("deterministic WAT module must succeed");
        let second = execute_wasm_bytes_in_sandbox(
            hello_wat.as_bytes(),
            100_000,
            1024 * 1024,
            Duration::from_secs(5),
        )
        .expect("repeated execution must succeed");

        assert_eq!(first.exit_code, 0);
        assert_eq!(first.stdout, "42\n");
        assert_eq!(first.stdout_sha256, second.stdout_sha256);
        assert_eq!(first.stdout_sha256, hex::encode(Sha256::digest(b"42\n")));
        assert!(first.fuel_consumed > 0);
        assert_eq!(first.fuel_consumed, second.fuel_consumed);

        // Fuel overflow (infinite loop) must fail closed deterministically.
        let infinite_loop_wat = r#"
(module
  (memory (export "memory") 1)
  (func (export "_start")
    (loop $inf (br $inf))
  )
)
"#;
        let fuel_err = execute_wasm_bytes_in_sandbox(
            infinite_loop_wat.as_bytes(),
            5_000,
            1024 * 1024,
            Duration::from_secs(5),
        )
        .expect_err("infinite loop must exhaust fuel");
        assert!(
            fuel_err.to_string().contains("max_fuel") || fuel_err.to_string().contains("fuel"),
            "expected fuel error, got: {fuel_err}"
        );

        // Linear memory overflow via memory.grow must fail closed.
        let mem_grow_wat = r#"
(module
  (memory (export "memory") 1)
  (func (export "_start")
    (drop (memory.grow (i32.const 32)))
  )
)
"#;
        let mem_err = execute_wasm_bytes_in_sandbox(
            mem_grow_wat.as_bytes(),
            100_000,
            128 * 1024,
            Duration::from_secs(5),
        )
        .expect_err("memory.grow beyond max_memory_bytes must fail closed");
        assert!(
            mem_err.to_string().contains("max_memory_bytes"),
            "expected max_memory_bytes error, got: {mem_err}"
        );
    }
}
