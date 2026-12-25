//! Contrato e política fail-closed do sidecar MCP sandboxed (`browser.*`).
//!
//! Define os limites padrão, a política [`BrowserSandboxConfig`] (allowlist
//! explícita sem wildcards e proteção anti-SSRF) e os argumentos estritos
//! (`#[serde(deny_unknown_fields)]`) das quatro ferramentas DOM:
//! `browser.navigate`, `browser.click`, `browser.fill` e `browser.extract_dom`.

use serde_json::{json, Value};

/// Nomes canônicos das quatro ferramentas DOM expostas pelo sidecar MCP sandboxed.
pub const BROWSER_TOOL_NAMES: [&str; 4] = [
    "browser.navigate",
    "browser.click",
    "browser.fill",
    "browser.extract_dom",
];

/// Limite padrão de sessões concorrentes no sidecar de navegador sandboxed.
pub const DEFAULT_BROWSER_MAX_CONCURRENT_SESSIONS: usize = 4;
/// TTL padrão (em milissegundos) antes da expiração automática de uma sessão DOM.
pub const DEFAULT_BROWSER_SESSION_TTL_MS: u64 = 30_000;
/// Teto padrão de bytes aceitos por resposta HTML (alinhado ao `FetchUrlTool`).
pub const DEFAULT_BROWSER_MAX_RESPONSE_BYTES: usize = 262_144;
/// Timeout padrão (em milissegundos) por requisição HTTP do sidecar.
pub const DEFAULT_BROWSER_REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Política fail-closed que governa o sidecar MCP de automação DOM (`browser.*`).
///
/// Exige allowlist explícita de domínios (sem wildcards), limite de sessões
/// concorrentes, TTL de expiração automática e teto de resposta HTTP.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserSandboxConfig {
    /// Domínios/hosts explicitamente permitidos (correspondência exata em minúsculas; wildcards são proibidos).
    pub allowed_domains: Vec<String>,
    /// Número máximo de sessões DOM ativas simultaneamente.
    pub max_concurrent_sessions: usize,
    /// Tempo de vida máximo (TTL) de cada sessão em milissegundos.
    pub session_ttl_ms: u64,
    /// Limite máximo de bytes lidos por resposta HTTP (proteção anti-OOM/SSRF).
    pub max_response_bytes: usize,
    /// Timeout máximo por requisição HTTP em milissegundos.
    pub request_timeout_ms: u64,
}

/// Argumentos estritos da ferramenta MCP `browser.navigate`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserNavigateArgs {
    /// Identificador único da sessão DOM sandboxed.
    pub session_id: String,
    /// URL `http` ou `https` cujo domínio consta na allowlist obrigatória.
    pub url: String,
}

/// Argumentos estritos da ferramenta MCP `browser.click`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserClickArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor determinístico do elemento clicável (`#id`, `name=...`, texto ou tag).
    pub selector: String,
}

/// Argumentos estritos da ferramenta MCP `browser.fill`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserFillArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor determinístico do campo de entrada (`#id`, `name=...` ou tag `input`/`textarea`).
    pub selector: String,
    /// Valor textual a preencher no campo selecionado.
    pub value: String,
}

/// Argumentos estritos da ferramenta MCP `browser.extract_dom`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserExtractDomArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor opcional para restringir a extração a um elemento específico.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

/// Retorna os schemas JSON estritos das quatro ferramentas MCP `browser.*`.
pub fn browser_tool_schemas() -> Value {
    json!({
        "browser.navigate": schemars::schema_for!(BrowserNavigateArgs),
        "browser.click": schemars::schema_for!(BrowserClickArgs),
        "browser.fill": schemars::schema_for!(BrowserFillArgs),
        "browser.extract_dom": schemars::schema_for!(BrowserExtractDomArgs),
    })
}
