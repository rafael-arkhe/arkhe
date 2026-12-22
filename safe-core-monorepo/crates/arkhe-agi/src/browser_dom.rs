//! Interactive browser DOM tool contract and policy primitives.
//!
//! Defines [`BrowserAction`], [`DomainAllowlistPolicy`], and
//! [`BrowserObservation`] for fail-closed browser DOM interaction with strict
//! domain allowlisting, anti-SSRF / `3xx` redirect blocking inherited from
//! [`crate::executor`], bounded step/timeout/DOM budgets, and prompt-injection
//! sanitization via [`crate::prompt_guard::PromptGuard`].

use crate::executor::{parse_http_url, validate_allowed_host};
use serde::{Deserialize, Serialize};

/// Default maximum number of interactive DOM steps allowed per session.
pub const DEFAULT_BROWSER_MAX_STEPS: usize = 16;

/// Default maximum DOM payload size in bytes before deterministic truncation.
pub const DEFAULT_BROWSER_MAX_DOM_BYTES: usize = 64 * 1024;

/// Default per-navigation timeout in milliseconds.
pub const DEFAULT_BROWSER_TIMEOUT_MS: u64 = 10_000;

/// One interactive browser DOM action supported by `BrowserDomTool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum BrowserAction {
    /// Navigates the ephemeral browser session to an allowlisted `http`/`https` URL.
    Navigate {
        /// Target URL to load (validated against [`DomainAllowlistPolicy`]).
        url: String,
    },
    /// Clicks a button, submit input, or link matching `selector` in the active DOM.
    Click {
        /// Element selector (e.g. `#submit-btn`, `[name="submit"]`, or button text).
        selector: String,
    },
    /// Fills an `<input>` or `<textarea>` matching `selector` with `value`.
    Fill {
        /// Input selector (e.g. `#note`, `[name="note"]`, or input name).
        selector: String,
        /// Value to assign to the input field.
        value: String,
    },
    /// Extracts visible text and computes `dom_sha256` from the active truncated DOM.
    ExtractDom {
        /// Optional selector scoping text extraction; extracts whole document when `None`.
        #[serde(default)]
        selector: Option<String>,
    },
}

/// Fail-closed domain allowlist and resource budget policy for `BrowserDomTool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainAllowlistPolicy {
    /// Exact hostnames permitted for navigation and form/link submission (no wildcards).
    pub allowed_hosts: Vec<String>,
    /// Maximum number of browser actions permitted within one ephemeral session.
    pub max_steps: usize,
    /// Maximum number of raw DOM bytes retained before deterministic UTF-8 truncation.
    pub max_dom_bytes: usize,
    /// Per-request timeout in milliseconds.
    pub timeout_ms: u64,
}

impl DomainAllowlistPolicy {
    /// Creates a policy with explicit `allowed_hosts` and default step, DOM-size,
    /// and timeout budgets.
    pub fn with_allowed_hosts(allowed_hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            allowed_hosts: allowed_hosts.into_iter().map(Into::into).collect(),
            max_steps: DEFAULT_BROWSER_MAX_STEPS,
            max_dom_bytes: DEFAULT_BROWSER_MAX_DOM_BYTES,
            timeout_ms: DEFAULT_BROWSER_TIMEOUT_MS,
        }
    }

    /// Validates all policy invariants in fail-closed mode.
    pub fn validate(&self) -> Result<(), String> {
        if self.allowed_hosts.is_empty() {
            return Err("DomainAllowlistPolicy requires at least one allowed host".to_string());
        }
        for host in &self.allowed_hosts {
            let trimmed = host.trim();
            if trimmed.is_empty() {
                return Err("DomainAllowlistPolicy contains an empty host".to_string());
            }
            if trimmed.contains('*') {
                return Err(format!(
                    "DomainAllowlistPolicy forbids wildcard host `{trimmed}`"
                ));
            }
            if trimmed.chars().any(char::is_control)
                || trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains('@')
                || trimmed.contains("://")
            {
                return Err(format!(
                    "DomainAllowlistPolicy contains invalid host `{trimmed}`"
                ));
            }
        }
        if self.max_steps == 0 {
            return Err("DomainAllowlistPolicy.max_steps must be greater than zero".to_string());
        }
        if self.max_dom_bytes == 0 {
            return Err(
                "DomainAllowlistPolicy.max_dom_bytes must be greater than zero".to_string(),
            );
        }
        if self.timeout_ms == 0 {
            return Err("DomainAllowlistPolicy.timeout_ms must be greater than zero".to_string());
        }
        Ok(())
    }

    /// Parses `raw_url` with shared anti-SSRF rules and verifies that its host is
    /// explicitly listed in `self.allowed_hosts`.
    pub fn validate_url(&self, raw_url: &str) -> Result<reqwest::Url, String> {
        self.validate()?;
        let parsed = parse_http_url(raw_url, true)?;
        validate_allowed_host(&parsed, &self.allowed_hosts)?;
        Ok(parsed)
    }
}

/// Sanitized, hash-sealed observation emitted by `BrowserDomTool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserObservation {
    /// Final allowlisted URL of the active DOM snapshot.
    pub url: String,
    /// Lowercase 64-character SHA-256 hex digest of the truncated DOM bytes.
    pub dom_sha256: String,
    /// Prompt-guard-sanitized (or redacted) text extracted from the DOM.
    pub redacted_text: String,
}
