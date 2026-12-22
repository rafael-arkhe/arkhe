//! Tool advertisement and dispatch — the `ToolCall` half of the turn.
//!
//! An [`InferenceEngine`](arkhe_inference::InferenceEngine) can answer in two
//! ways: with content, or with a request to call a tool. `AgiCoordinator`
//! handles the second by advertising every registered [`Tool`] to the engine
//! on each request (`InferenceRequest::tools`) and dispatching whatever
//! comes back:
//!
//! - a tool that ran has its output appended to the response as
//!   `[tool:<name>] <output>`;
//! - a tool that failed has its error appended as `[tool:<name> failed]
//!   <reason>` and the turn *continues* — a broken tool must not turn into a
//!   failed turn, because the model's own answer is still a valid answer.
//!
//! That second path is why [`ToolRegistry::execute`] returns a `Result`
//! rather than panicking on an unknown name: `does_not_exist` is something a
//! model does, not something a program should crash on.
//!
//! # Why the registry has interior mutability
//!
//! `AgiCoordinator` holds a [`ToolRegistry`] as an ordinary field and shares
//! itself across tasks, so `AgiCoordinator::register_tool` takes `&self` and
//! `ToolRegistry::register` has to as well. The registry wraps its tool list
//! in an `RwLock` and never holds that lock across a tool's own `await` — a
//! slow HTTP fetch inside one call must not block registering another tool.
//!
//! # Signature, and what it does not do
//!
//! A [`Tool`] describes itself ([`Tool::definition`], fresh on every call)
//! and executes against the arguments of one call ([`Tool::execute`]). It is
//! *not* given the [`ToolCall`]'s `id`: that belongs to the engine that
//! minted it, and a tool has nothing to say about which turn the call came
//! from. Validating arguments is each tool's own job — there is no schema
//! validator here, so a tool that advertises a `url` parameter must also be
//! the one that rejects a call without one, as
//! [`FetchUrlTool`] does with [`ToolError::InvalidArguments`].

use arkhe_inference::{ToolCall, ToolDefinition};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Canonical capability identifier required to execute [`CodeInterpreterRequest`]
/// payloads inside the WASI sandbox (`egress = 0`).
pub const CODE_INTERPRETER_CAPABILITY: &str = "code_interpreter:exec";

/// Size of a single WebAssembly linear memory page (64 KiB).
pub const WASM_LINEAR_MEMORY_PAGE_BYTES: usize = 64 * 1024;

/// Default CPU instruction (`fuel`) budget for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_MAX_FUEL: u64 = 1_000_000;

/// Hard upper bound for `max_fuel` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_FUEL: u64 = 50_000_000;

/// Default linear memory ceiling (16 MiB) for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;

/// Hard upper bound (64 MiB) for `max_memory_bytes` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_MEMORY_BYTES: usize = 64 * 1024 * 1024;

/// Default wall-clock timeout (5 seconds) for one sandboxed code interpreter execution.
pub const DEFAULT_CODE_INTERPRETER_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound (30 seconds) for `timeout_ms` accepted by [`CodeInterpreterLimits`].
pub const MAX_CODE_INTERPRETER_TIMEOUT_MS: u64 = 30_000;

/// How long one [`FetchUrlTool`] fetch may take before it is abandoned.
///
/// A turn waits for its tool calls, so a server that accepts a connection and
/// then goes quiet must not be able to hold the turn open indefinitely. 30
/// seconds is longer than any fetch worth blocking a conversation on.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Default strict upper bound, in bytes, for an HTTP response body returned by
/// [`FetchUrlTool`].
///
/// Bounding response size prevents an upstream server from exhausting process
/// memory or flooding the model's context window with an unbounded payload.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// One capability the coordinator can advertise and dispatch to.
///
/// Object-safe, `Send + Sync + 'static`, and async by way of `async-trait`:
/// a registry stores `Arc<dyn Tool>` and executes tools from whichever task
/// is processing the turn.
///
/// ```no_run
/// use arkhe_agi::executor::{Tool, ToolError, ToolRegistry};
/// use arkhe_inference::{ToolCall, ToolDefinition};
/// use serde_json::Value;
///
/// struct Echo;
///
/// #[async_trait::async_trait]
/// impl Tool for Echo {
///     fn definition(&self) -> ToolDefinition {
///         ToolDefinition {
///             name: "echo".to_string(),
///             description: "Repeats its `text` argument".to_string(),
///             parameters: serde_json::json!({
///                 "type": "object",
///                 "properties": { "text": { "type": "string" } },
///                 "required": ["text"],
///             }),
///         }
///     }
///
///     async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
///         let text = arguments
///             .get("text")
///             .and_then(Value::as_str)
///             .ok_or_else(|| ToolError::InvalidArguments {
///                 tool: "echo".to_string(),
///                 reason: "expected a `text` string argument".to_string(),
///             })?;
///         Ok(text.to_uppercase())
///     }
/// }
///
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// let registry = ToolRegistry::new();
/// registry.register(Echo).await;
///
/// let call = ToolCall {
///     id: "call-1".to_string(),
///     name: "echo".to_string(),
///     arguments: serde_json::json!({ "text": "hi" }),
/// };
/// assert_eq!(registry.execute(&call).await.unwrap(), "HI");
/// # }
/// ```
#[async_trait::async_trait]
pub trait Tool: Send + Sync + 'static {
    /// How this tool is advertised to the inference engine.
    ///
    /// Called on every request rather than cached at registration, so a tool
    /// is free to describe itself differently per call (a parameter list
    /// that depends on configuration, say). `name` is what a `ToolCall` is
    /// matched against, and it is what the coordinator prints in
    /// `[tool:<name>]`.
    fn definition(&self) -> ToolDefinition;

    /// Runs this tool against the arguments one `ToolCall` carried.
    ///
    /// `Ok` is the tool's output as text — it is appended to the turn's
    /// response verbatim, so it should read as something worth showing a
    /// person, not as a debug dump. `Err` is everything else: unusable
    /// arguments ([`ToolError::InvalidArguments`]) or the tool running and
    /// failing ([`ToolError::Failed`]). Neither is fatal to the turn.
    async fn execute(&self, arguments: &Value) -> Result<String, ToolError>;
}

/// Everything that can go wrong while dispatching a tool call.
///
/// The distinction between variants is for the operator reading the log: a
/// missing tool and a broken tool are different problems with different
/// fixes. The coordinator treats them identically — the reason is appended
/// to the response and the turn goes on.
#[derive(Debug, Error)]
pub enum ToolError {
    /// No registered tool has this name. A model naming a tool that was
    /// never advertised, or misspelling one that was.
    #[error("no tool named `{name}` is registered")]
    NotFound {
        /// The name the call asked for, as it arrived.
        name: String,
    },

    /// The tool exists but could not read the arguments it was called with.
    #[error("tool `{tool}` could not read its arguments: {reason}")]
    InvalidArguments {
        /// The tool's name.
        tool: String,
        /// What was wrong with the arguments, in the tool's own words. It
        /// may quote the arguments back — they came from a model, not from
        /// a trusted source, and this string is only ever logged or shown,
        /// never parsed.
        reason: String,
    },

    /// The tool ran and failed: a transport error, a non-2xx status, a
    /// timeout, a backend that is down.
    #[error("tool `{tool}` failed: {reason}")]
    Failed {
        /// The tool's name.
        tool: String,
        /// What went wrong, including whatever the underlying library said.
        reason: String,
    },
}

/// The tools one coordinator can advertise and dispatch to.
///
/// Empty by default (`ToolRegistry::new`), which is the right default for a
/// coordinator whose engine cannot emit tool calls: advertising nothing
/// costs nothing.
pub struct ToolRegistry {
    /// In registration order, so `definitions` is stable across calls and a
    /// prompt sees the same tool list turn after turn.
    tools: tokio::sync::RwLock<Vec<Arc<dyn Tool>>>,
}

impl ToolRegistry {
    /// A registry with no tools.
    pub fn new() -> Self {
        Self {
            tools: tokio::sync::RwLock::new(Vec::new()),
        }
    }

    /// Registers `tool` under the name in its [`Tool::definition`],
    /// replacing in place any tool already registered under that name.
    ///
    /// Replacing rather than appending keeps the name-to-tool map a map: two
    /// tools with the same name would make `execute` dispatch to whichever
    /// happened to be found first. Everything else keeps the order it was
    /// registered in, and a re-registration does not move a tool in the
    /// advertised list.
    pub async fn register(&self, tool: impl Tool + 'static) {
        let name = tool.definition().name;
        let mut tools = self.tools.write().await;

        match tools.iter_mut().find(|t| t.definition().name == name) {
            Some(slot) => *slot = Arc::new(tool),
            None => tools.push(Arc::new(tool)),
        }
    }

    /// Definitions of every registered tool, in registration order.
    ///
    /// This is what goes into `InferenceRequest::tools` — the model can only
    /// call what it has been told about.
    pub async fn definitions(&self) -> Vec<ToolDefinition> {
        self.tools
            .read()
            .await
            .iter()
            .map(|t| t.definition())
            .collect()
    }

    /// How many tools are registered.
    pub async fn len(&self) -> usize {
        self.tools.read().await.len()
    }

    /// Whether no tools are registered.
    pub async fn is_empty(&self) -> bool {
        self.tools.read().await.is_empty()
    }

    /// Dispatches `call` to the registered tool with that name.
    ///
    /// [`ToolError::NotFound`] for a name nothing was registered under;
    /// otherwise the tool's own result. The registry's lock is released
    /// before the tool runs, so the lookup above is not held across the
    /// tool's I/O.
    pub async fn execute(&self, call: &ToolCall) -> Result<String, ToolError> {
        let tool = {
            let tools = self.tools.read().await;
            tools
                .iter()
                .find(|t| t.definition().name == call.name)
                .cloned()
        };

        match tool {
            Some(tool) => tool.execute(&call.arguments).await,
            None => Err(ToolError::NotFound {
                name: call.name.clone(),
            }),
        }
    }
}

impl Default for ToolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// Strict, fail-closed resource and isolation limits for one deterministic
/// WebAssembly (`wasmtime` WASI) code-interpreter execution.
///
/// Network egress is unconditionally disabled (`allow_network` MUST be `false`,
/// enforcing `egress = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterLimits {
    /// Maximum Wasmtime instruction `fuel` units consumable by the execution.
    pub max_fuel: u64,
    /// Maximum WebAssembly linear memory allocation in bytes.
    pub max_memory_bytes: usize,
    /// Maximum wall-clock execution duration in milliseconds.
    pub timeout_ms: u64,
    /// Network egress flag — MUST remain `false` (`egress = 0`); any `true`
    /// value is rejected fail-closed before invoking the sandbox.
    #[serde(default)]
    pub allow_network: bool,
}

impl Default for CodeInterpreterLimits {
    fn default() -> Self {
        Self {
            max_fuel: DEFAULT_CODE_INTERPRETER_MAX_FUEL,
            max_memory_bytes: DEFAULT_CODE_INTERPRETER_MAX_MEMORY_BYTES,
            timeout_ms: DEFAULT_CODE_INTERPRETER_TIMEOUT_MS,
            allow_network: false,
        }
    }
}

impl CodeInterpreterLimits {
    /// Validates all resource bounds and enforces `allow_network == false`
    /// (`egress = 0`) in fail-closed mode.
    pub fn validate(&self, tool_name: &str) -> Result<(), ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        if self.allow_network {
            return Err(invalid(
                "FAIL_CLOSED: allow_network must be false (egress = 0)".to_string(),
            ));
        }
        if self.max_fuel == 0 || self.max_fuel > MAX_CODE_INTERPRETER_FUEL {
            return Err(invalid(format!(
                "FAIL_CLOSED: max_fuel ({}) must be in 1..={MAX_CODE_INTERPRETER_FUEL}",
                self.max_fuel
            )));
        }
        if self.max_memory_bytes < WASM_LINEAR_MEMORY_PAGE_BYTES
            || self.max_memory_bytes > MAX_CODE_INTERPRETER_MEMORY_BYTES
        {
            return Err(invalid(format!(
                "FAIL_CLOSED: max_memory_bytes ({}) must be in {WASM_LINEAR_MEMORY_PAGE_BYTES}..={MAX_CODE_INTERPRETER_MEMORY_BYTES}",
                self.max_memory_bytes
            )));
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_CODE_INTERPRETER_TIMEOUT_MS {
            return Err(invalid(format!(
                "FAIL_CLOSED: timeout_ms ({}) must be in 1..={MAX_CODE_INTERPRETER_TIMEOUT_MS}",
                self.timeout_ms
            )));
        }

        Ok(())
    }

    /// Validates that `self` stays strictly within `ceiling` (cannot raise
    /// `max_fuel`, `max_memory_bytes`, `timeout_ms`, or enable network egress).
    pub fn enforce_within_ceiling(&self, ceiling: &Self, tool_name: &str) -> Result<(), ToolError> {
        self.validate(tool_name)?;
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        if self.max_fuel > ceiling.max_fuel {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested max_fuel ({}) exceeds tool ceiling ({})",
                self.max_fuel, ceiling.max_fuel
            )));
        }
        if self.max_memory_bytes > ceiling.max_memory_bytes {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested max_memory_bytes ({}) exceeds tool ceiling ({})",
                self.max_memory_bytes, ceiling.max_memory_bytes
            )));
        }
        if self.timeout_ms > ceiling.timeout_ms {
            return Err(invalid(format!(
                "FAIL_CLOSED: requested timeout_ms ({}) exceeds tool ceiling ({})",
                self.timeout_ms, ceiling.timeout_ms
            )));
        }
        Ok(())
    }
}

/// Deterministic input contract for executing a WebAssembly module inside the
/// `wasmtime` WASI sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterRequest {
    /// WebAssembly text format (`.wat`) module source. Mutually exclusive with
    /// [`Self::wasm_hex`].
    #[serde(default)]
    pub wasm_wat: Option<String>,
    /// Hex-encoded binary WebAssembly (`.wasm`) module bytes. Mutually
    /// exclusive with [`Self::wasm_wat`].
    #[serde(default)]
    pub wasm_hex: Option<String>,
    /// Optional per-request resource limits (must not exceed the tool's
    /// configured ceiling and must keep `allow_network == false`).
    #[serde(default)]
    pub limits: Option<CodeInterpreterLimits>,
}

impl CodeInterpreterRequest {
    /// Extracts the raw module bytes (WAT UTF-8 text or decoded `.wasm` binary)
    /// in fail-closed mode.
    pub fn decode_module_bytes(&self, tool_name: &str) -> Result<Vec<u8>, ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: tool_name.to_string(),
            reason,
        };

        match (&self.wasm_wat, &self.wasm_hex) {
            (Some(_), Some(_)) => Err(invalid(
                "FAIL_CLOSED: provide either `wasm_wat` or `wasm_hex`, not both".to_string(),
            )),
            (None, None) => Err(invalid(
                "FAIL_CLOSED: expected a `wasm_wat` or `wasm_hex` module payload".to_string(),
            )),
            (Some(wat), None) => {
                let trimmed = wat.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "FAIL_CLOSED: `wasm_wat` payload must not be empty".to_string(),
                    ));
                }
                Ok(trimmed.as_bytes().to_vec())
            }
            (None, Some(hex_str)) => {
                let trimmed = hex_str.trim();
                if trimmed.is_empty() {
                    return Err(invalid(
                        "FAIL_CLOSED: `wasm_hex` payload must not be empty".to_string(),
                    ));
                }
                hex::decode(trimmed).map_err(|e| {
                    invalid(format!(
                        "FAIL_CLOSED: `wasm_hex` is not valid hexadecimal: {e}"
                    ))
                })
            }
        }
    }
}

/// Deterministic output contract produced by a completed sandbox execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeInterpreterOutput {
    /// Bounded UTF-8 `stdout` captured from the WASI guest.
    pub stdout: String,
    /// Lowercase hex `SHA-256` digest of [`Self::stdout`].
    pub stdout_sha256: String,
    /// Exact Wasmtime `fuel` units consumed during execution.
    pub fuel_consumed: u64,
    /// WASI guest exit code (`0` on normal success).
    pub exit_code: i32,
}

/// Deterministic WebAssembly (`wasmtime` WASI) code interpreter tool backed by
/// `arkhe_rsi::wasm_sandbox` (`arkhe-rsi-wasm-sandbox-runner`).
///
/// Security contract (fail-closed):
///
/// - **Bounded CPU (`max_fuel`)**: every execution is metered with Wasmtime
///   fuel and aborts deterministically on `OutOfFuel`.
/// - **Bounded linear memory (`max_memory_bytes`)**: enforced via a Wasmtime
///   `ResourceLimiter` on both module instantiation and `memory.grow`.
/// - **Bounded wall-clock duration (`timeout_ms`)**: enforced by process
///   timeout (or epoch interruption fallback).
/// - **Read-only / zero host filesystem**: WASI grants no writable preopened
///   directories.
/// - **Zero network egress (`egress = 0`)**: `allow_network` MUST be `false`
///   and WASI exposes zero network sockets.
#[derive(Clone, Debug)]
pub struct CodeInterpreterTool {
    limits: CodeInterpreterLimits,
}

impl Default for CodeInterpreterTool {
    fn default() -> Self {
        Self::new()
    }
}

impl CodeInterpreterTool {
    /// The name this tool advertises and is dispatched by.
    pub const NAME: &'static str = "code_interpreter";

    /// The capability identifier mirrored in `ToolCapabilityPolicy`.
    pub const CAPABILITY: &'static str = CODE_INTERPRETER_CAPABILITY;

    /// Creates a [`CodeInterpreterTool`] with default strict limits
    /// (`allow_network = false`, `egress = 0`).
    pub fn new() -> Self {
        Self {
            limits: CodeInterpreterLimits::default(),
        }
    }

    /// Creates a [`CodeInterpreterTool`] with custom resource ceilings,
    /// failing closed if `limits` violates any safety invariant (including
    /// `allow_network == true`).
    pub fn with_limits(limits: CodeInterpreterLimits) -> Result<Self, ToolError> {
        limits.validate(Self::NAME)?;
        Ok(Self { limits })
    }

    /// Returns the configured hard resource ceilings for this tool.
    pub fn limits(&self) -> &CodeInterpreterLimits {
        &self.limits
    }

    /// Validates and executes a [`CodeInterpreterRequest`] inside the
    /// consolidated `arkhe_rsi::wasm_sandbox` runtime.
    pub async fn execute_request(
        &self,
        request: &CodeInterpreterRequest,
    ) -> Result<CodeInterpreterOutput, ToolError> {
        self.limits.validate(Self::NAME)?;

        let effective_limits = match &request.limits {
            Some(requested) => {
                requested.enforce_within_ceiling(&self.limits, Self::NAME)?;
                requested.clone()
            }
            None => self.limits.clone(),
        };

        let wasm_bytes = request.decode_module_bytes(Self::NAME)?;
        let max_fuel = effective_limits.max_fuel;
        let max_memory_bytes = effective_limits.max_memory_bytes;
        let timeout = Duration::from_millis(effective_limits.timeout_ms);

        let outcome = tokio::task::spawn_blocking(move || {
            arkhe_rsi::wasm_sandbox::execute_wasm_bytes_in_sandbox(
                &wasm_bytes,
                max_fuel,
                max_memory_bytes,
                timeout,
            )
        })
        .await
        .map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("sandbox worker join error: {e}"),
        })?
        .map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: e.to_string(),
        })?;

        Ok(CodeInterpreterOutput {
            stdout: outcome.stdout,
            stdout_sha256: outcome.stdout_sha256,
            fuel_consumed: outcome.fuel_consumed,
            exit_code: outcome.exit_code,
        })
    }
}

#[async_trait::async_trait]
impl Tool for CodeInterpreterTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: format!(
                "Executes a deterministic WebAssembly (WAT/WASM) module inside an isolated \
                 wasmtime WASI sandbox (capability `{}`) with strict fuel ({}), linear memory \
                 ({} bytes), timeout ({} ms), read-only filesystem, and egress = 0.",
                Self::CAPABILITY,
                self.limits.max_fuel,
                self.limits.max_memory_bytes,
                self.limits.timeout_ms,
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "wasm_wat": {
                        "type": "string",
                        "description": "WebAssembly text format (WAT) module exporting WASI `_start`.",
                    },
                    "wasm_hex": {
                        "type": "string",
                        "description": "Hex-encoded binary `.wasm` module exporting WASI `_start`.",
                    },
                    "limits": {
                        "type": "object",
                        "properties": {
                            "max_fuel": { "type": "integer", "minimum": 1 },
                            "max_memory_bytes": { "type": "integer", "minimum": 65536 },
                            "timeout_ms": { "type": "integer", "minimum": 1 },
                            "allow_network": { "type": "boolean", "const": false }
                        }
                    }
                },
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        let request: CodeInterpreterRequest =
            serde_json::from_value(arguments.clone()).map_err(|e| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!("FAIL_CLOSED: invalid code_interpreter request payload: {e}"),
            })?;

        let output = self.execute_request(&request).await?;
        serde_json::to_string(&output).map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("failed to serialize CodeInterpreterOutput: {e}"),
        })
    }
}

/// `GET {base_url}{url}` — the one tool that ships with the coordinator.
///
/// Proof that the dispatch path works end to end against a real network
/// stack (`reqwest`), and a template for the tools that do not ship yet. It
/// is pointed at a base URL — a mock server in tests, an internal API in a
/// deployment — and fetches a path relative to it.
///
/// The base URL is the tool's whole authority. Security contract:
///
/// - **Same origin**: every resolved request URL must have the exact same
///   `(scheme, host, port)` as `base_url`.
/// - **Path prefix preservation**: the normalized request path must stay
///   within `base_url`'s path prefix; traversal (`..`), backslashes (`\`),
///   userinfo delimiters (`@`), double slashes (`//`), and control
///   characters are refused with [`ToolError::InvalidArguments`].
/// - **No `3xx` redirects**: the HTTP client uses
///   `reqwest::redirect::Policy::none()`, and any `3xx` (or non-2xx) response
///   fails with [`ToolError::Failed`] without following `Location`.
/// - **Fail-closed initialization**: misconfigured HTTP clients or invalid
///   base URLs never silently fall back to `reqwest::Client::new()`; they
///   return an error from [`FetchUrlTool::try_with_config`] or fail
///   deterministically in [`Tool::execute`].
/// - **Bounded body**: response bodies are read in chunks and aborted with
///   [`ToolError::Failed`] if they exceed `max_response_bytes` (defaulting to
///   [`DEFAULT_MAX_RESPONSE_BYTES`]).
///
/// ```
/// # #[tokio::main(flavor = "current_thread")]
/// # async fn main() {
/// use arkhe_agi::executor::{FetchUrlTool, Tool, ToolRegistry};
/// use arkhe_inference::ToolCall;
///
/// let mut server = mockito::Server::new_async().await;
/// let _mock = server
///     .mock("GET", "/weather")
///     .with_status(200)
///     .with_body("sunny, 22C")
///     .create_async()
///     .await;
///
/// let registry = ToolRegistry::new();
/// registry.register(FetchUrlTool::with_base_url(server.url())).await;
///
/// let call = ToolCall {
///     id: "call-1".to_string(),
///     name: FetchUrlTool::NAME.to_string(),
///     arguments: serde_json::json!({ "url": "/weather" }),
/// };
/// assert_eq!(registry.execute(&call).await.unwrap(), "sunny, 22C");
///
/// // An unknown name is an error, not a panic — `Failed`, never a crash.
/// let unknown = ToolCall {
///     id: "call-2".to_string(),
///     name: "nope".to_string(),
///     arguments: serde_json::json!({}),
/// };
/// assert!(registry.execute(&unknown).await.is_err());
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct FetchUrlTool {
    /// Without a trailing slash, for display and [`Self::base_url`].
    base_url: String,
    /// Validated `base_url` parsed as a [`reqwest::Url`], or the deterministic
    /// configuration error returned by [`Tool::execute`].
    parsed_base_url: Result<reqwest::Url, String>,
    /// Cloned per tool, pooled internally by `reqwest`, configured with
    /// `reqwest::redirect::Policy::none()`, or the deterministic build error
    /// returned by [`Tool::execute`].
    http: Result<reqwest::Client, String>,
    /// Maximum response body size in bytes permitted by this tool.
    max_response_bytes: usize,
}

impl FetchUrlTool {
    /// The name this tool advertises and is dispatched by.
    pub const NAME: &'static str = "fetch_url";

    fn parse_base_url(trimmed: &str) -> Result<reqwest::Url, String> {
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|e| format!("invalid base URL `{trimmed}`: {e}"))?;

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "invalid base URL `{trimmed}`: scheme must be `http` or `https`"
            ));
        }
        if parsed.host_str().is_none() {
            return Err(format!("invalid base URL `{trimmed}`: missing host"));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(format!(
                "invalid base URL `{trimmed}`: query and fragment are not permitted"
            ));
        }

        Ok(parsed)
    }

    fn build_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
        reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("failed to build HTTP client: {e}"))
    }

    /// Fallible constructor enforcing the full security contract upfront:
    /// validates `base_url`, configures `timeout` with
    /// `reqwest::redirect::Policy::none()`, and sets a strict
    /// `max_response_bytes` ceiling.
    pub fn try_with_config(
        base_url: impl Into<String>,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, ToolError> {
        if max_response_bytes == 0 {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: "max_response_bytes must be greater than zero".to_string(),
            });
        }

        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        let parsed =
            Self::parse_base_url(&trimmed).map_err(|reason| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason,
            })?;
        let http = Self::build_http_client(timeout).map_err(|reason| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason,
        })?;

        Ok(Self {
            base_url: trimmed,
            parsed_base_url: Ok(parsed),
            http: Ok(http),
            max_response_bytes,
        })
    }

    /// A tool that fetches paths relative to `url`, with any trailing slash
    /// trimmed, a [`DEFAULT_FETCH_TIMEOUT`] per request, and
    /// [`DEFAULT_MAX_RESPONSE_BYTES`] as the response body limit.
    pub fn with_base_url(url: impl Into<String>) -> Self {
        Self::with_timeout(url, DEFAULT_FETCH_TIMEOUT)
    }

    /// The same, with an explicit per-request timeout.
    ///
    /// Exists so a test need not wait out the default, and so a caller
    /// fetching something knowingly slow can say so. If `url` or the HTTP
    /// client configuration is invalid, the error is retained and surfaced
    /// deterministically in [`Tool::execute`] rather than silently falling
    /// back to a permissive `reqwest::Client::new()`.
    pub fn with_timeout(url: impl Into<String>, timeout: Duration) -> Self {
        let trimmed = url.into().trim().trim_end_matches('/').to_string();
        let parsed_base_url = Self::parse_base_url(&trimmed);
        let http = Self::build_http_client(timeout);

        Self {
            base_url: trimmed,
            parsed_base_url,
            http,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }

    /// Overrides the maximum response body size in bytes for this tool.
    pub fn with_max_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// The base URL every call is resolved against, without a trailing
    /// slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Maximum response body size in bytes accepted by this tool.
    pub fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Reads the `url` path argument, refusing anything that is not a safe
    /// relative path.
    fn path_argument(&self, arguments: &Value) -> Result<String, ToolError> {
        let invalid = |reason: String| ToolError::InvalidArguments {
            tool: Self::NAME.to_string(),
            reason,
        };

        let raw = arguments
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("expected a `url` string argument".to_string()))?;

        if raw.chars().any(char::is_control) {
            return Err(invalid(
                "the `url` argument must not contain control characters".to_string(),
            ));
        }

        let url = raw.trim();

        if url.is_empty() {
            return Err(invalid("the `url` argument is empty".to_string()));
        }
        if url.contains("://") {
            return Err(invalid(format!(
                "`{url}` is an absolute URL; this tool only fetches paths relative to {}",
                self.base_url
            )));
        }
        if url.starts_with("//") {
            return Err(invalid(format!(
                "`{url}` is a protocol-relative URL; this tool only fetches paths relative to {}",
                self.base_url
            )));
        }
        if url.contains("//") {
            return Err(invalid(format!(
                "`{url}` contains `//`, which is not permitted"
            )));
        }
        if url.contains('\\') {
            return Err(invalid(format!(
                "`{url}` contains a backslash, which is not permitted"
            )));
        }
        if url.contains('@') {
            return Err(invalid(format!(
                "`{url}` contains `@`, which is not permitted"
            )));
        }

        let lower = url.to_ascii_lowercase();
        if url.contains("..")
            || lower.contains("%2e%2e")
            || lower.contains("%2e.")
            || lower.contains(".%2e")
            || lower.contains("%5c")
        {
            return Err(invalid(format!(
                "`{url}` contains a path traversal sequence, which is not permitted"
            )));
        }

        Ok(if url.starts_with('/') {
            url.to_string()
        } else {
            format!("/{url}")
        })
    }

    /// Resolves a validated relative path against `parsed_base_url` and
    /// verifies that origin `(scheme, host, port)` and `base_url` path prefix
    /// are strictly preserved.
    fn resolve_url(&self, path: &str) -> Result<reqwest::Url, ToolError> {
        let base = self
            .parsed_base_url
            .as_ref()
            .map_err(|reason| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: reason.clone(),
            })?;

        let mut base_for_join = base.clone();
        if !base_for_join.path().ends_with('/') {
            let with_slash = format!("{}/", base_for_join.path());
            base_for_join.set_path(&with_slash);
        }

        let relative = path.trim_start_matches('/');
        let joined = base_for_join.join(&format!("./{relative}")).map_err(|e| {
            ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "could not resolve path `{path}` against {}: {e}",
                    self.base_url
                ),
            }
        })?;

        let resolved =
            reqwest::Url::parse(joined.as_str()).map_err(|e| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!("resolved URL for `{path}` is invalid: {e}"),
            })?;

        let same_origin = resolved.scheme() == base.scheme()
            && resolved.host_str() == base.host_str()
            && resolved.port_or_known_default() == base.port_or_known_default()
            && resolved.username() == base.username()
            && resolved.password() == base.password();

        if !same_origin {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "resolved URL `{resolved}` escaped the origin of {}",
                    self.base_url
                ),
            });
        }

        let base_prefix = base.path().trim_end_matches('/');
        let within_prefix = if base_prefix.is_empty() {
            resolved.path().starts_with('/')
        } else {
            resolved.path() == base_prefix
                || resolved.path().starts_with(&format!("{base_prefix}/"))
        };

        if !within_prefix {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "resolved path `{}` escaped the base path prefix `{}`",
                    resolved.path(),
                    base.path()
                ),
            });
        }

        Ok(resolved)
    }
}

#[async_trait::async_trait]
impl Tool for FetchUrlTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: format!(
                "Fetches the body of a path with an HTTP GET. Paths are relative to {}, which \
                 is the only host this tool can reach.",
                self.base_url
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "url": {
                        "type": "string",
                        "description": "Path to fetch, e.g. `/weather`.",
                    },
                },
                "required": ["url"],
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        let http = self.http.as_ref().map_err(|reason| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: reason.clone(),
        })?;

        if self.max_response_bytes == 0 {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: "max_response_bytes must be greater than zero".to_string(),
            });
        }

        let path = self.path_argument(arguments)?;
        let url = self.resolve_url(&path)?;

        let mut response = http
            .get(url.clone())
            .send()
            .await
            .map_err(|e| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("GET {url}: {e}"),
            })?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "GET {url} answered HTTP {} redirect (redirects are blocked)",
                    status.as_u16()
                ),
            });
        }
        if !status.is_success() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("GET {url} answered HTTP {}", status.as_u16()),
            });
        }

        if let Some(content_length) = response.content_length() {
            if content_length > self.max_response_bytes as u64 {
                return Err(ToolError::Failed {
                    tool: Self::NAME.to_string(),
                    reason: format!(
                        "GET {url} response body ({content_length} bytes) exceeds max_response_bytes limit of {} bytes",
                        self.max_response_bytes
                    ),
                });
            }
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("GET {url} answered HTTP {status} but its body could not be read: {e}"),
        })? {
            if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(ToolError::Failed {
                    tool: Self::NAME.to_string(),
                    reason: format!(
                        "GET {url} response body exceeded max_response_bytes limit of {} bytes",
                        self.max_response_bytes
                    ),
                });
            }
            body.extend_from_slice(&chunk);
        }

        String::from_utf8(body).map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("GET {url} answered HTTP {status} with non-UTF-8 body: {e}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tool that records the arguments it was called with.
    struct Recorder {
        seen: Arc<tokio::sync::Mutex<Vec<Value>>>,
    }

    #[async_trait::async_trait]
    impl Tool for Recorder {
        fn definition(&self) -> ToolDefinition {
            ToolDefinition {
                name: "recorder".to_string(),
                description: "Records its arguments".to_string(),
                parameters: serde_json::json!({ "type": "object" }),
            }
        }

        async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
            self.seen.lock().await.push(arguments.clone());
            Ok("recorded".to_string())
        }
    }

    fn call(name: &str, arguments: Value) -> ToolCall {
        ToolCall {
            id: "call-1".to_string(),
            name: name.to_string(),
            arguments,
        }
    }

    #[tokio::test]
    async fn a_new_registry_advertises_nothing() {
        let registry = ToolRegistry::new();
        assert!(registry.is_empty().await);
        assert_eq!(registry.len().await, 0);
        assert!(registry.definitions().await.is_empty());
    }

    #[tokio::test]
    async fn registration_shows_up_in_the_advertised_definitions() {
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::new(tokio::sync::Mutex::new(Vec::new())),
            })
            .await;

        let definitions = registry.definitions().await;
        assert_eq!(definitions.len(), 1);
        assert_eq!(definitions[0].name, "recorder");
    }

    #[tokio::test]
    async fn a_registered_tool_runs_and_its_arguments_arrive_intact() {
        let seen = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();
        registry
            .register(Recorder {
                seen: Arc::clone(&seen),
            })
            .await;

        let result = registry
            .execute(&call("recorder", serde_json::json!({"a": 1})))
            .await;

        assert_eq!(result.unwrap(), "recorded");
        let seen = seen.lock().await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0], serde_json::json!({"a": 1}));
    }

    #[tokio::test]
    async fn an_unknown_tool_is_an_error_and_not_a_panic() {
        let registry = ToolRegistry::new();
        let err = registry
            .execute(&call("does_not_exist", serde_json::json!({})))
            .await
            .unwrap_err();

        match &err {
            ToolError::NotFound { name } => assert_eq!(name, "does_not_exist"),
            other => panic!("expected NotFound, got {other:?}"),
        }
        assert!(err.to_string().contains("does_not_exist"), "{err}");
    }

    #[tokio::test]
    async fn re_registering_a_name_replaces_it_in_place() {
        let first = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let second = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let registry = ToolRegistry::new();

        registry
            .register(Recorder {
                seen: Arc::clone(&first),
            })
            .await;
        registry
            .register(Recorder {
                seen: Arc::clone(&second),
            })
            .await;

        assert_eq!(registry.len().await, 1);
        registry
            .execute(&call("recorder", serde_json::json!({})))
            .await
            .unwrap();
        assert!(
            first.lock().await.is_empty(),
            "the replaced tool must not run"
        );
        assert_eq!(second.lock().await.len(), 1);
    }

    #[test]
    fn fetch_url_advertises_itself_with_a_url_parameter() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1/");
        let definition = tool.definition();

        assert_eq!(definition.name, FetchUrlTool::NAME);
        assert_eq!(definition.parameters["required"][0], "url");
        // The trailing slash was trimmed, so concatenation cannot double it.
        assert_eq!(tool.base_url(), "http://127.0.0.1:1");
    }

    #[test]
    fn a_missing_or_unusable_url_argument_is_named_in_the_error() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1");

        let missing = tool.path_argument(&serde_json::json!({})).unwrap_err();
        assert!(missing.to_string().contains("fetch_url"), "{missing}");

        let empty = tool
            .path_argument(&serde_json::json!({"url": "  "}))
            .unwrap_err();
        assert!(empty.to_string().contains("empty"), "{empty}");

        let absolute = tool
            .path_argument(&serde_json::json!({"url": "https://example.org/steal"}))
            .unwrap_err();
        assert!(absolute.to_string().contains("absolute URL"), "{absolute}");
    }

    #[test]
    fn a_path_without_a_leading_slash_still_resolves_against_the_base() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:1");
        assert_eq!(
            tool.path_argument(&serde_json::json!({"url": "weather"}))
                .unwrap(),
            "/weather"
        );
        assert_eq!(
            tool.path_argument(&serde_json::json!({"url": "/weather"}))
                .unwrap(),
            "/weather"
        );
    }

    #[tokio::test]
    async fn fetch_url_returns_the_body_and_reports_a_failed_status() {
        let mut server = mockito::Server::new_async().await;
        let _ok = server
            .mock("GET", "/weather")
            .with_status(200)
            .with_body("sunny, 22C")
            .create_async()
            .await;
        let _missing = server
            .mock("GET", "/gone")
            .with_status(404)
            .create_async()
            .await;

        let tool = FetchUrlTool::with_base_url(server.url());
        let arguments = serde_json::json!({"url": "/weather"});
        assert_eq!(tool.execute(&arguments).await.unwrap(), "sunny, 22C");

        let err = tool
            .execute(&serde_json::json!({"url": "/gone"}))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("404"), "{err}");
    }

    #[tokio::test]
    async fn fetch_url_reports_a_transport_failure_instead_of_panicking() {
        // Port 1 is reserved, so nothing is listening: a refused connection
        // is immediate, and the short timeout bounds the test either way.
        let tool = FetchUrlTool::with_timeout("http://127.0.0.1:1", Duration::from_millis(500));
        let err = tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
    }

    #[tokio::test]
    async fn fetch_url_fails_closed_when_http_client_is_unavailable() {
        let tool = FetchUrlTool {
            base_url: "http://127.0.0.1:1".to_string(),
            parsed_base_url: FetchUrlTool::parse_base_url("http://127.0.0.1:1"),
            http: Err("simulated HTTP client builder failure".to_string()),
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        };

        let err = tool
            .execute(&serde_json::json!({ "url": "/weather" }))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(
            err.to_string()
                .contains("simulated HTTP client builder failure"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn fetch_url_blocks_3xx_redirect_to_external_origin() {
        let mut origin = mockito::Server::new_async().await;
        let mut external = mockito::Server::new_async().await;

        let external_secret = external
            .mock("GET", "/secret")
            .with_status(200)
            .with_body("top-secret")
            .expect(0)
            .create_async()
            .await;

        let redirect_target = format!("{}/secret", external.url());
        let origin_redirect = origin
            .mock("GET", "/redirect")
            .with_status(302)
            .with_header("location", &redirect_target)
            .expect(1)
            .create_async()
            .await;

        let registry = ToolRegistry::new();
        registry
            .register(FetchUrlTool::with_base_url(origin.url()))
            .await;

        let err = registry
            .execute(&call(
                FetchUrlTool::NAME,
                serde_json::json!({"url": "/redirect"}),
            ))
            .await
            .unwrap_err();

        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(err.to_string().contains("302"), "{err}");
        origin_redirect.assert_async().await;
        external_secret.assert_async().await;
    }

    #[test]
    fn fetch_url_rejects_path_traversal_and_protocol_relative_urls() {
        let tool = FetchUrlTool::with_base_url("http://127.0.0.1:8080/api/v1");

        let malicious_inputs = [
            "/../admin",
            "../admin",
            "/nested/../../admin",
            "//169.254.169.254/latest/meta-data",
            "/a//b",
            "\\\\evil",
            "/foo\\bar",
            "/user@evil.example",
            "/weather\r\nX-Injected: 1",
            "/weather\0null",
            "\x07/weather",
            "/%2e%2e/admin",
            "/%5cevil",
        ];

        for candidate in malicious_inputs {
            let err = tool
                .path_argument(&serde_json::json!({"url": candidate}))
                .unwrap_err();
            assert!(
                matches!(err, ToolError::InvalidArguments { .. }),
                "expected InvalidArguments for `{candidate}`, got {err:?}"
            );
        }

        let valid_path = tool
            .path_argument(&serde_json::json!({"url": "/weather"}))
            .unwrap();
        let resolved = tool.resolve_url(&valid_path).unwrap();
        assert_eq!(resolved.as_str(), "http://127.0.0.1:8080/api/v1/weather");
    }

    #[tokio::test]
    async fn fetch_url_rejects_oversized_response_body() {
        let mut server = mockito::Server::new_async().await;
        let _oversized = server
            .mock("GET", "/big")
            .with_status(200)
            .with_body("x".repeat(128))
            .create_async()
            .await;
        let _chunked_oversized = server
            .mock("GET", "/big-chunked")
            .with_status(200)
            .with_chunked_body(|w| w.write_all(&[b'x'; 65]))
            .create_async()
            .await;
        let _exact = server
            .mock("GET", "/exact")
            .with_status(200)
            .with_body("y".repeat(64))
            .create_async()
            .await;

        let tool = FetchUrlTool::try_with_config(server.url(), DEFAULT_FETCH_TIMEOUT, 64)
            .expect("valid config must succeed");
        assert_eq!(tool.max_response_bytes(), 64);

        let err = tool
            .execute(&serde_json::json!({"url": "/big"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
        assert!(err.to_string().contains("64"), "{err}");

        let chunked_err = tool
            .execute(&serde_json::json!({"url": "/big-chunked"}))
            .await
            .unwrap_err();
        assert!(
            matches!(chunked_err, ToolError::Failed { .. }),
            "{chunked_err:?}"
        );
        assert!(chunked_err.to_string().contains("64"), "{chunked_err}");

        let ok = tool
            .execute(&serde_json::json!({"url": "/exact"}))
            .await
            .unwrap();
        assert_eq!(ok.len(), 64);
    }

    #[tokio::test]
    async fn fetch_url_fails_closed_on_invalid_base_url_and_zero_limit() {
        assert!(matches!(
            FetchUrlTool::try_with_config("not-a-url", DEFAULT_FETCH_TIMEOUT, 1024),
            Err(ToolError::InvalidArguments { .. })
        ));
        assert!(matches!(
            FetchUrlTool::try_with_config("file:///etc/passwd", DEFAULT_FETCH_TIMEOUT, 1024),
            Err(ToolError::InvalidArguments { .. })
        ));
        assert!(matches!(
            FetchUrlTool::try_with_config("http://127.0.0.1:8080", DEFAULT_FETCH_TIMEOUT, 0),
            Err(ToolError::InvalidArguments { .. })
        ));

        let invalid_tool = FetchUrlTool::with_base_url("not-a-url");
        let err = invalid_tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");

        let zero_limit_tool =
            FetchUrlTool::with_base_url("http://127.0.0.1:8080").with_max_bytes(0);
        let err = zero_limit_tool
            .execute(&serde_json::json!({"url": "/weather"}))
            .await
            .unwrap_err();
        assert!(matches!(err, ToolError::Failed { .. }), "{err:?}");
    }
}
