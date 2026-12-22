//! Interactive browser DOM tool contract, policy, and implementation.
//!
//! Defines [`BrowserAction`], [`DomainAllowlistPolicy`], [`BrowserObservation`],
//! and [`BrowserDomTool`] for fail-closed browser DOM interaction coupled to
//! [`crate::executor::ToolRegistry`] with:
//! - strict domain allowlisting (no wildcards, no empty allowlist),
//! - anti-SSRF and `3xx` redirect blocking inherited from [`crate::executor`],
//! - bounded step budget, per-request timeout, and deterministic UTF-8 DOM
//!   truncation with `dom_sha256`,
//! - prompt-injection screening and redaction via [`crate::prompt_guard::PromptGuard`].

use crate::executor::{
    build_no_redirect_http_client, parse_http_url, validate_allowed_host, Tool, ToolError,
};
use crate::prompt_guard::PromptGuard;
use arkhe_inference::ToolDefinition;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::Duration;

/// Default maximum number of interactive DOM steps allowed per session.
pub const DEFAULT_BROWSER_MAX_STEPS: usize = 16;

/// Default maximum DOM payload size in bytes before deterministic truncation.
pub const DEFAULT_BROWSER_MAX_DOM_BYTES: usize = 64 * 1024;

/// Default per-navigation timeout in milliseconds.
pub const DEFAULT_BROWSER_TIMEOUT_MS: u64 = 10_000;

/// One interactive browser DOM action supported by [`BrowserDomTool`].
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

/// Fail-closed domain allowlist and resource budget policy for [`BrowserDomTool`].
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

/// Sanitized, hash-sealed observation emitted by [`BrowserDomTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserObservation {
    /// Final allowlisted URL of the active DOM snapshot.
    pub url: String,
    /// Lowercase 64-character SHA-256 hex digest of the truncated DOM bytes.
    pub dom_sha256: String,
    /// Prompt-guard-sanitized (or redacted) text extracted from the DOM.
    pub redacted_text: String,
}

#[derive(Debug, Default)]
struct BrowserSessionState {
    current_url: Option<reqwest::Url>,
    raw_dom: String,
    form_values: BTreeMap<String, String>,
    steps_taken: usize,
}

/// Interactive browser DOM tool coupled to [`crate::executor::ToolRegistry`].
///
/// Executes [`BrowserAction`] steps against an ephemeral isolated DOM session
/// backed by the shared no-redirect HTTP transport from [`crate::executor`],
/// enforcing [`DomainAllowlistPolicy`] and sanitizing all extracted DOM text
/// through [`PromptGuard`].
#[derive(Debug)]
pub struct BrowserDomTool {
    policy: DomainAllowlistPolicy,
    policy_error: Option<String>,
    http: Result<reqwest::Client, String>,
    prompt_guard: PromptGuard,
    session: tokio::sync::Mutex<BrowserSessionState>,
}

impl BrowserDomTool {
    /// The name this tool advertises and is dispatched by.
    pub const NAME: &'static str = "browser_dom";

    /// Fallible constructor enforcing [`DomainAllowlistPolicy`] and no-redirect
    /// HTTP client creation upfront.
    pub fn try_new(policy: DomainAllowlistPolicy) -> Result<Self, ToolError> {
        policy
            .validate()
            .map_err(|reason| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason,
            })?;
        let http = build_no_redirect_http_client(Duration::from_millis(policy.timeout_ms))
            .map_err(|reason| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason,
            })?;
        Ok(Self {
            policy,
            policy_error: None,
            http: Ok(http),
            prompt_guard: PromptGuard::default(),
            session: tokio::sync::Mutex::new(BrowserSessionState::default()),
        })
    }

    /// Infallible constructor that retains any configuration error and fails
    /// closed deterministically on [`Tool::execute`].
    pub fn new(policy: DomainAllowlistPolicy) -> Self {
        let policy_error = policy.validate().err();
        let http = if policy.timeout_ms == 0 {
            Err("DomainAllowlistPolicy.timeout_ms must be greater than zero".to_string())
        } else {
            build_no_redirect_http_client(Duration::from_millis(policy.timeout_ms))
        };
        Self {
            policy,
            policy_error,
            http,
            prompt_guard: PromptGuard::default(),
            session: tokio::sync::Mutex::new(BrowserSessionState::default()),
        }
    }

    /// Overrides the [`PromptGuard`] used to sanitize extracted DOM text.
    pub fn with_prompt_guard(mut self, prompt_guard: PromptGuard) -> Self {
        self.prompt_guard = prompt_guard;
        self
    }

    /// Returns the active [`DomainAllowlistPolicy`].
    pub fn policy(&self) -> &DomainAllowlistPolicy {
        &self.policy
    }

    /// Resets the ephemeral browser session state (URL, DOM snapshot, form fields, step count).
    pub async fn reset_session(&self) {
        let mut session = self.session.lock().await;
        *session = BrowserSessionState::default();
    }

    /// Executes a single [`BrowserAction`] in the ephemeral session.
    pub async fn execute_action(
        &self,
        action: BrowserAction,
    ) -> Result<BrowserObservation, ToolError> {
        self.execute_steps(vec![action]).await
    }

    /// Executes a sequence of [`BrowserAction`] steps atomically against the
    /// ephemeral session, enforcing `max_steps`, `timeout_ms`, `max_dom_bytes`,
    /// domain allowlisting, `3xx` redirect blocking, and `PromptGuard` redaction.
    pub async fn execute_steps(
        &self,
        steps: Vec<BrowserAction>,
    ) -> Result<BrowserObservation, ToolError> {
        if let Some(reason) = &self.policy_error {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: reason.clone(),
            });
        }
        let http = self.http.as_ref().map_err(|reason| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: reason.clone(),
        })?;
        if steps.is_empty() {
            return Err(ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: "expected at least one browser action".to_string(),
            });
        }

        let mut session = self.session.lock().await;
        let mut last_selector: Option<String> = None;

        for action in steps {
            if session.steps_taken >= self.policy.max_steps {
                return Err(ToolError::Failed {
                    tool: Self::NAME.to_string(),
                    reason: format!(
                        "browser step budget exceeded (max_steps={})",
                        self.policy.max_steps
                    ),
                });
            }
            session.steps_taken += 1;

            match action {
                BrowserAction::Navigate { url } => {
                    let parsed = self.policy.validate_url(&url).map_err(|reason| {
                        ToolError::InvalidArguments {
                            tool: Self::NAME.to_string(),
                            reason,
                        }
                    })?;
                    let dom = self.fetch_dom(http, parsed.clone(), None).await?;
                    session.current_url = Some(parsed);
                    session.raw_dom = dom;
                    session.form_values.clear();
                    last_selector = None;
                }
                BrowserAction::Fill { selector, value } => {
                    if session.current_url.is_none() {
                        return Err(ToolError::Failed {
                            tool: Self::NAME.to_string(),
                            reason: "cannot fill input before navigating to a page".to_string(),
                        });
                    }
                    let field_name = find_input_field_name(&session.raw_dom, &selector)
                        .ok_or_else(|| ToolError::Failed {
                            tool: Self::NAME.to_string(),
                            reason: format!(
                                "no <input> or <textarea> matched selector `{selector}`"
                            ),
                        })?;
                    session.form_values.insert(field_name, value);
                    last_selector = None;
                }
                BrowserAction::Click { selector } => {
                    let current = session
                        .current_url
                        .clone()
                        .ok_or_else(|| ToolError::Failed {
                            tool: Self::NAME.to_string(),
                            reason: "cannot click element before navigating to a page".to_string(),
                        })?;
                    let target =
                        resolve_click_target(&session.raw_dom, &selector).ok_or_else(|| {
                            ToolError::Failed {
                                tool: Self::NAME.to_string(),
                                reason: format!(
                                    "no clickable element matched selector `{selector}`"
                                ),
                            }
                        })?;

                    match target {
                        ClickTarget::Link { href } => {
                            let joined = current.join(&href).map_err(|e| ToolError::Failed {
                                tool: Self::NAME.to_string(),
                                reason: format!("failed to resolve link `{href}`: {e}"),
                            })?;
                            let validated =
                                self.policy
                                    .validate_url(joined.as_str())
                                    .map_err(|reason| ToolError::InvalidArguments {
                                        tool: Self::NAME.to_string(),
                                        reason,
                                    })?;
                            let dom = self.fetch_dom(http, validated.clone(), None).await?;
                            session.current_url = Some(validated);
                            session.raw_dom = dom;
                            session.form_values.clear();
                        }
                        ClickTarget::FormSubmit { action, method } => {
                            let base_action = if action.is_empty() {
                                current.clone()
                            } else {
                                current.join(&action).map_err(|e| ToolError::Failed {
                                    tool: Self::NAME.to_string(),
                                    reason: format!(
                                        "failed to resolve form action `{action}`: {e}"
                                    ),
                                })?
                            };
                            let validated = self
                                .policy
                                .validate_url(base_action.as_str())
                                .map_err(|reason| ToolError::InvalidArguments {
                                    tool: Self::NAME.to_string(),
                                    reason,
                                })?;
                            let dom = if method.eq_ignore_ascii_case("POST") {
                                self.fetch_dom(http, validated.clone(), Some(&session.form_values))
                                    .await?
                            } else {
                                let mut url_with_query = validated.clone();
                                {
                                    let mut pairs = url_with_query.query_pairs_mut();
                                    for (k, v) in &session.form_values {
                                        pairs.append_pair(k, v);
                                    }
                                }
                                let revalidated = self
                                    .policy
                                    .validate_url(url_with_query.as_str())
                                    .map_err(|reason| ToolError::InvalidArguments {
                                        tool: Self::NAME.to_string(),
                                        reason,
                                    })?;
                                let fetched =
                                    self.fetch_dom(http, revalidated.clone(), None).await?;
                                session.current_url = Some(revalidated);
                                session.raw_dom = fetched;
                                session.form_values.clear();
                                last_selector = None;
                                continue;
                            };
                            session.current_url = Some(validated);
                            session.raw_dom = dom;
                            session.form_values.clear();
                        }
                    }
                    last_selector = None;
                }
                BrowserAction::ExtractDom { selector } => {
                    if session.current_url.is_none() {
                        return Err(ToolError::Failed {
                            tool: Self::NAME.to_string(),
                            reason: "cannot extract DOM before navigating to a page".to_string(),
                        });
                    }
                    last_selector = selector;
                }
            }
        }

        self.build_observation(&session, last_selector.as_deref())
    }

    async fn fetch_dom(
        &self,
        http: &reqwest::Client,
        url: reqwest::Url,
        post_form: Option<&BTreeMap<String, String>>,
    ) -> Result<String, ToolError> {
        let timeout = Duration::from_millis(self.policy.timeout_ms);
        let req_builder = match post_form {
            Some(fields) => {
                let mut encoder = reqwest::Url::parse("http://localhost").expect("static URL");
                {
                    let mut pairs = encoder.query_pairs_mut();
                    for (k, v) in fields {
                        pairs.append_pair(k, v);
                    }
                }
                let encoded_body = encoder.query().unwrap_or("").to_string();
                http.post(url.clone())
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(encoded_body)
            }
            None => http.get(url.clone()),
        };
        let method_label = if post_form.is_some() { "POST" } else { "GET" };

        let mut response = tokio::time::timeout(timeout, req_builder.send())
            .await
            .map_err(|_| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "{method_label} {url} timed out after {}ms",
                    self.policy.timeout_ms
                ),
            })?
            .map_err(|e| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("{method_label} {url}: {e}"),
            })?;

        let status = response.status();
        if status.is_redirection() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "{method_label} {url} answered HTTP {} redirect (redirects are blocked)",
                    status.as_u16()
                ),
            });
        }
        if !status.is_success() {
            return Err(ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("{method_label} {url} answered HTTP {}", status.as_u16()),
            });
        }

        let max_bytes = self.policy.max_dom_bytes;
        let mut buf = Vec::new();
        while let Some(chunk) = tokio::time::timeout(timeout, response.chunk())
            .await
            .map_err(|_| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!(
                    "{method_label} {url} body read timed out after {}ms",
                    self.policy.timeout_ms
                ),
            })?
            .map_err(|e| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: format!("{method_label} {url} body could not be read: {e}"),
            })?
        {
            let remaining = max_bytes.saturating_sub(buf.len());
            if remaining == 0 {
                break;
            }
            if chunk.len() <= remaining {
                buf.extend_from_slice(&chunk);
            } else {
                buf.extend_from_slice(&chunk[..remaining]);
                break;
            }
        }

        Ok(truncate_utf8_lossy(&buf, max_bytes))
    }

    fn build_observation(
        &self,
        session: &BrowserSessionState,
        selector: Option<&str>,
    ) -> Result<BrowserObservation, ToolError> {
        let url = session
            .current_url
            .as_ref()
            .ok_or_else(|| ToolError::Failed {
                tool: Self::NAME.to_string(),
                reason: "no active browser document".to_string(),
            })?
            .to_string();

        let dom_sha256 = hex::encode(Sha256::digest(session.raw_dom.as_bytes()));
        let extracted = extract_visible_text(&session.raw_dom, selector);
        let (redacted_text, _allowed) =
            self.prompt_guard.screen_tool_output(Self::NAME, &extracted);

        Ok(BrowserObservation {
            url,
            dom_sha256,
            redacted_text,
        })
    }
}

#[async_trait::async_trait]
impl Tool for BrowserDomTool {
    fn definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: Self::NAME.to_string(),
            description: format!(
                "Interactive headless browser DOM tool supporting navigate, fill, click, and \
                 extract_dom against allowlisted hosts ({}) with anti-SSRF/3xx blocking and \
                 PromptGuard sanitization.",
                self.policy.allowed_hosts.join(", ")
            ),
            parameters: serde_json::json!({
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["navigate", "click", "fill", "extract_dom"],
                        "description": "Single browser DOM action to execute."
                    },
                    "url": {
                        "type": "string",
                        "description": "Allowlisted http/https URL for `navigate`."
                    },
                    "selector": {
                        "type": "string",
                        "description": "Element selector for `click`, `fill`, or optional `extract_dom`."
                    },
                    "value": {
                        "type": "string",
                        "description": "Input value for `fill`."
                    },
                    "steps": {
                        "type": "array",
                        "description": "Optional ordered sequence of browser actions to execute in one turn.",
                        "items": { "type": "object" }
                    }
                }
            }),
        }
    }

    async fn execute(&self, arguments: &Value) -> Result<String, ToolError> {
        let steps: Vec<BrowserAction> = if let Some(raw_steps) = arguments.get("steps") {
            serde_json::from_value(raw_steps.clone()).map_err(|e| ToolError::InvalidArguments {
                tool: Self::NAME.to_string(),
                reason: format!("invalid `steps` array: {e}"),
            })?
        } else {
            let single: BrowserAction = serde_json::from_value(arguments.clone()).map_err(|e| {
                ToolError::InvalidArguments {
                    tool: Self::NAME.to_string(),
                    reason: format!("invalid browser action arguments: {e}"),
                }
            })?;
            vec![single]
        };

        let observation = self.execute_steps(steps).await?;
        serde_json::to_string(&observation).map_err(|e| ToolError::Failed {
            tool: Self::NAME.to_string(),
            reason: format!("failed to serialize BrowserObservation: {e}"),
        })
    }
}

enum ClickTarget {
    Link { href: String },
    FormSubmit { action: String, method: String },
}

fn truncate_utf8_lossy(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    let lossy = String::from_utf8_lossy(slice);
    if lossy.len() <= max_bytes {
        return lossy.into_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !lossy.is_char_boundary(end) {
        end -= 1;
    }
    lossy[..end].to_string()
}

fn extract_attr(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut offset = 0;
    while let Some(pos) = lower[offset..].find(&needle) {
        let start = offset + pos;
        let preceded_by_boundary = start == 0
            || lower.as_bytes()[start - 1].is_ascii_whitespace()
            || lower.as_bytes()[start - 1] == b'<';
        let value_start = start + needle.len();
        if preceded_by_boundary && value_start < tag.len() {
            let rest = &tag[value_start..];
            if let Some(stripped) = rest.strip_prefix('"') {
                if let Some(end) = stripped.find('"') {
                    return Some(stripped[..end].to_string());
                }
            } else if let Some(stripped) = rest.strip_prefix('\'') {
                if let Some(end) = stripped.find('\'') {
                    return Some(stripped[..end].to_string());
                }
            } else {
                let end = rest
                    .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                    .unwrap_or(rest.len());
                return Some(rest[..end].to_string());
            }
        }
        offset = value_start;
    }
    None
}

fn selector_matches_tag(tag: &str, inner_text: Option<&str>, selector: &str) -> bool {
    let sel = selector.trim();
    if let Some(id_target) = sel.strip_prefix('#') {
        return extract_attr(tag, "id").as_deref() == Some(id_target);
    }
    if sel.starts_with("[name=") && sel.ends_with(']') {
        let raw = &sel[6..sel.len() - 1];
        let cleaned = raw.trim_matches(|c| c == '"' || c == '\'');
        return extract_attr(tag, "name").as_deref() == Some(cleaned);
    }
    if extract_attr(tag, "id").as_deref() == Some(sel)
        || extract_attr(tag, "name").as_deref() == Some(sel)
    {
        return true;
    }
    if let Some(text) = inner_text {
        if text.trim().eq_ignore_ascii_case(sel) {
            return true;
        }
    }
    false
}

fn find_input_field_name(html: &str, selector: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    for tag_prefix in ["<input", "<textarea"] {
        let mut cursor = 0;
        while let Some(pos) = lower[cursor..].find(tag_prefix) {
            let start = cursor + pos;
            let Some(end_rel) = html[start..].find('>') else {
                break;
            };
            let tag = &html[start..=start + end_rel];
            if selector_matches_tag(tag, None, selector) {
                if let Some(name) = extract_attr(tag, "name") {
                    return Some(name);
                }
                if let Some(id) = extract_attr(tag, "id") {
                    return Some(id);
                }
                return Some(selector.trim().trim_start_matches('#').to_string());
            }
            cursor = start + end_rel + 1;
        }
    }
    None
}

fn find_enclosing_form(html: &str, elem_pos: usize) -> (String, String) {
    let lower = html.to_ascii_lowercase();
    let prefix = &lower[..elem_pos];
    if let Some(form_start) = prefix.rfind("<form") {
        if let Some(end_rel) = html[form_start..].find('>') {
            let form_tag = &html[form_start..=form_start + end_rel];
            let action = extract_attr(form_tag, "action").unwrap_or_default();
            let method = extract_attr(form_tag, "method").unwrap_or_else(|| "GET".to_string());
            return (action, method);
        }
    }
    (String::new(), "GET".to_string())
}

fn resolve_click_target(html: &str, selector: &str) -> Option<ClickTarget> {
    let lower = html.to_ascii_lowercase();

    // 1. Check <a href="..."> elements.
    let mut cursor = 0;
    while let Some(pos) = lower[cursor..].find("<a") {
        let start = cursor + pos;
        let next_char = lower.as_bytes().get(start + 2).copied();
        if !matches!(next_char, Some(b' ' | b'\t' | b'\n' | b'\r' | b'>')) {
            cursor = start + 2;
            continue;
        }
        let Some(open_end_rel) = html[start..].find('>') else {
            break;
        };
        let open_end = start + open_end_rel;
        let open_tag = &html[start..=open_end];
        let inner_end = lower[open_end + 1..]
            .find("</a>")
            .map(|rel| open_end + 1 + rel)
            .unwrap_or(open_end + 1);
        let inner = strip_tags(&html[open_end + 1..inner_end]);
        if selector_matches_tag(open_tag, Some(&inner), selector) {
            if let Some(href) = extract_attr(open_tag, "href") {
                return Some(ClickTarget::Link { href });
            }
        }
        cursor = inner_end;
    }

    // 2. Check <button> elements.
    cursor = 0;
    while let Some(pos) = lower[cursor..].find("<button") {
        let start = cursor + pos;
        let Some(open_end_rel) = html[start..].find('>') else {
            break;
        };
        let open_end = start + open_end_rel;
        let open_tag = &html[start..=open_end];
        let inner_end = lower[open_end + 1..]
            .find("</button>")
            .map(|rel| open_end + 1 + rel)
            .unwrap_or(open_end + 1);
        let inner = strip_tags(&html[open_end + 1..inner_end]);
        if selector_matches_tag(open_tag, Some(&inner), selector) {
            let (action, method) = find_enclosing_form(html, start);
            return Some(ClickTarget::FormSubmit { action, method });
        }
        cursor = inner_end;
    }

    // 3. Check <input type="submit"> elements.
    cursor = 0;
    while let Some(pos) = lower[cursor..].find("<input") {
        let start = cursor + pos;
        let Some(open_end_rel) = html[start..].find('>') else {
            break;
        };
        let tag = &html[start..=start + open_end_rel];
        let is_submit = extract_attr(tag, "type")
            .map(|t| t.eq_ignore_ascii_case("submit"))
            .unwrap_or(false);
        let val = extract_attr(tag, "value");
        if is_submit && selector_matches_tag(tag, val.as_deref(), selector) {
            let (action, method) = find_enclosing_form(html, start);
            return Some(ClickTarget::FormSubmit { action, method });
        }
        cursor = start + open_end_rel + 1;
    }

    None
}

fn remove_block_tags(html: &str, tag_name: &str) -> String {
    let open_pat = format!("<{tag_name}");
    let close_pat = format!("</{tag_name}>");
    let mut result = html.to_string();
    loop {
        let lower = result.to_ascii_lowercase();
        let Some(start) = lower.find(&open_pat) else {
            break;
        };
        let end = lower[start..]
            .find(&close_pat)
            .map(|rel| start + rel + close_pat.len())
            .unwrap_or(result.len());
        result.replace_range(start..end, " ");
    }
    result
}

fn strip_tags(html: &str) -> String {
    let cleaned = remove_block_tags(&remove_block_tags(html, "script"), "style");
    let mut out = String::with_capacity(cleaned.len());
    let mut in_tag = false;
    for ch in cleaned.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => {
                in_tag = false;
                out.push(' ');
            }
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn extract_visible_text(html: &str, selector: Option<&str>) -> String {
    if let Some(sel) = selector {
        let trimmed = sel.trim();
        if let Some(id_target) = trimmed.strip_prefix('#') {
            if let Some(scoped) = extract_element_by_id(html, id_target) {
                return strip_tags(&scoped);
            }
        }
    }
    strip_tags(html)
}

fn extract_element_by_id(html: &str, id_target: &str) -> Option<String> {
    let mut cursor = 0;
    while let Some(rel) = html[cursor..].find('<') {
        let start = cursor + rel;
        let Some(end_rel) = html[start..].find('>') else {
            break;
        };
        let open_end = start + end_rel;
        let tag = &html[start..=open_end];
        if !tag.starts_with("</") && extract_attr(tag, "id").as_deref() == Some(id_target) {
            let tag_name = tag[1..]
                .split(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let close_pat = format!("</{tag_name}>");
            let lower_rest = html[open_end + 1..].to_ascii_lowercase();
            let inner_end = lower_rest
                .find(&close_pat)
                .map(|r| open_end + 1 + r)
                .unwrap_or(html.len());
            return Some(html[open_end + 1..inner_end].to_string());
        }
        cursor = open_end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_allowlist_policy_rejects_empty_wildcards_and_zero_budgets() {
        assert!(DomainAllowlistPolicy {
            allowed_hosts: vec![],
            max_steps: 4,
            max_dom_bytes: 1024,
            timeout_ms: 1000,
        }
        .validate()
        .is_err());

        assert!(DomainAllowlistPolicy {
            allowed_hosts: vec!["*.example.com".to_string()],
            max_steps: 4,
            max_dom_bytes: 1024,
            timeout_ms: 1000,
        }
        .validate()
        .is_err());

        assert!(DomainAllowlistPolicy {
            allowed_hosts: vec!["127.0.0.1".to_string()],
            max_steps: 0,
            max_dom_bytes: 1024,
            timeout_ms: 1000,
        }
        .validate()
        .is_err());
    }

    #[test]
    fn domain_allowlist_policy_blocks_unlisted_host_and_ssrf_vectors() {
        let policy = DomainAllowlistPolicy::with_allowed_hosts(["127.0.0.1"]);
        assert!(policy.validate_url("http://127.0.0.1:8080/app").is_ok());
        assert!(policy.validate_url("https://evil.example/steal").is_err());
        assert!(policy.validate_url("file:///etc/passwd").is_err());
        assert!(policy.validate_url("http://user@127.0.0.1/admin").is_err());
        assert!(policy.validate_url("http://127.0.0.1/../secret").is_err());
    }

    #[tokio::test]
    async fn browser_dom_tool_truncates_dom_and_enforces_step_budget() {
        let mut server = mockito::Server::new_async().await;
        let long_body = format!(
            "<html><body><p id=\"msg\">{}</p></body></html>",
            "A".repeat(256)
        );
        let _mock = server
            .mock("GET", "/long")
            .with_status(200)
            .with_body(long_body)
            .create_async()
            .await;

        let policy = DomainAllowlistPolicy {
            allowed_hosts: vec!["127.0.0.1".to_string()],
            max_steps: 2,
            max_dom_bytes: 64,
            timeout_ms: 5_000,
        };
        let tool = BrowserDomTool::try_new(policy).expect("valid policy");
        let obs = tool
            .execute_steps(vec![
                BrowserAction::Navigate {
                    url: format!("{}/long", server.url()),
                },
                BrowserAction::ExtractDom { selector: None },
            ])
            .await
            .expect("within step budget");

        assert_eq!(obs.dom_sha256.len(), 64);
        assert!(obs.redacted_text.len() <= 64);

        // Third step must fail closed against max_steps=2.
        let err = tool
            .execute_action(BrowserAction::ExtractDom { selector: None })
            .await
            .expect_err("step budget exceeded");
        assert!(err.to_string().contains("step budget exceeded"));
    }
}
