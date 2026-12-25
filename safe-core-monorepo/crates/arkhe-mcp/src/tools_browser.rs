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

impl BrowserSandboxConfig {
    /// Constrói e valida a política em modo estritamente fail-closed.
    pub fn new(
        allowed_domains: Vec<String>,
        max_concurrent_sessions: usize,
        session_ttl_ms: u64,
    ) -> Result<Self, String> {
        let cfg = Self {
            allowed_domains,
            max_concurrent_sessions,
            session_ttl_ms,
            max_response_bytes: DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
        };
        cfg.validated()
    }

    /// Ajusta o teto máximo de bytes por resposta HTTP mantendo validação fail-closed.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Result<Self, String> {
        self.max_response_bytes = max_response_bytes;
        self.validated()
    }

    /// Ajusta o timeout por requisição HTTP em milissegundos mantendo validação fail-closed.
    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Result<Self, String> {
        self.request_timeout_ms = request_timeout_ms;
        self.validated()
    }

    /// Carrega a política a partir de variáveis de ambiente quando `ARKHE_MCP_BROWSER_ALLOWED_DOMAINS` estiver definida.
    ///
    /// Retorna `Ok(None)` quando a variável não está definida (sidecar DOM permanece fechado por padrão).
    /// Retorna `Err` se a variável estiver definida porém inválida (fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        let raw_domains = match std::env::var("ARKHE_MCP_BROWSER_ALLOWED_DOMAINS") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_ALLOWED_DOMAINS: {err}"
                ));
            }
        };
        let allowed_domains: Vec<String> = raw_domains
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let max_concurrent_sessions = match std::env::var("ARKHE_MCP_BROWSER_MAX_SESSIONS") {
            Ok(v) => v.trim().parse::<usize>().map_err(|err| {
                format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_MAX_SESSIONS inválido: {err}")
            })?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_MAX_CONCURRENT_SESSIONS,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_MAX_SESSIONS: {err}"
                ));
            }
        };

        let session_ttl_ms = match std::env::var("ARKHE_MCP_BROWSER_TTL_MS") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|err| format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_TTL_MS inválido: {err}"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_SESSION_TTL_MS,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_TTL_MS: {err}"
                ));
            }
        };

        let max_response_bytes = match std::env::var("ARKHE_MCP_BROWSER_MAX_BYTES") {
            Ok(v) => v.trim().parse::<usize>().map_err(|err| {
                format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_MAX_BYTES inválido: {err}")
            })?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_MAX_BYTES: {err}"
                ));
            }
        };

        let cfg = Self {
            allowed_domains,
            max_concurrent_sessions,
            session_ttl_ms,
            max_response_bytes,
            request_timeout_ms: DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
        };
        cfg.validated().map(Some)
    }

    /// Valida e normaliza a política em modo fail-closed.
    pub fn validated(self) -> Result<Self, String> {
        if self.allowed_domains.is_empty() {
            return Err(
                "FAIL_CLOSED: allowed_domains é obrigatório e não pode estar vazio".to_string(),
            );
        }
        if self.max_concurrent_sessions == 0 {
            return Err("FAIL_CLOSED: max_concurrent_sessions deve ser maior que zero".to_string());
        }
        if self.session_ttl_ms == 0 {
            return Err("FAIL_CLOSED: session_ttl_ms deve ser maior que zero".to_string());
        }
        if self.max_response_bytes == 0 {
            return Err("FAIL_CLOSED: max_response_bytes deve ser maior que zero".to_string());
        }
        if self.request_timeout_ms == 0 {
            return Err("FAIL_CLOSED: request_timeout_ms deve ser maior que zero".to_string());
        }

        let mut normalized = Vec::with_capacity(self.allowed_domains.len());
        for raw in &self.allowed_domains {
            let domain = normalize_allowed_domain(raw)?;
            if !normalized.contains(&domain) {
                normalized.push(domain);
            }
        }
        normalized.sort();

        Ok(Self {
            allowed_domains: normalized,
            max_concurrent_sessions: self.max_concurrent_sessions,
            session_ttl_ms: self.session_ttl_ms,
            max_response_bytes: self.max_response_bytes,
            request_timeout_ms: self.request_timeout_ms,
        })
    }

    /// Verifica se o host normalizado consta exatamente na allowlist configurada.
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        let lower = host.trim().to_ascii_lowercase();
        if is_forbidden_metadata_host(&lower) {
            return false;
        }
        self.allowed_domains.iter().any(|allowed| allowed == &lower)
    }

    /// Valida uma URL de navegação aplicando as regras anti-SSRF do `FetchUrlTool`
    /// combinadas com a allowlist obrigatória de domínios.
    pub fn validate_url(&self, raw_url: &str) -> Result<url::Url, String> {
        if raw_url.chars().any(char::is_control) {
            return Err("FAIL_CLOSED: a URL não pode conter caracteres de controle".to_string());
        }

        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("FAIL_CLOSED: a URL não pode ser vazia".to_string());
        }
        if trimmed.contains('\\') {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém barra invertida, não permitida"
            ));
        }
        if trimmed.contains('@') {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém `@` (userinfo), não permitido"
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        if trimmed.contains("..")
            || lower.contains("%2e%2e")
            || lower.contains("%2e.")
            || lower.contains(".%2e")
            || lower.contains("%5c")
        {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém sequência de path traversal, não permitida"
            ));
        }

        let parsed = url::Url::parse(trimmed)
            .map_err(|err| format!("FAIL_CLOSED: URL inválida `{trimmed}`: {err}"))?;

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "FAIL_CLOSED: esquema `{}` não permitido; use apenas `http` ou `https`",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("FAIL_CLOSED: credenciais embutidas na URL não são permitidas".to_string());
        }
        if parsed.path().contains("//") {
            return Err(format!(
                "FAIL_CLOSED: caminho `{}` contém `//`, não permitido",
                parsed.path()
            ));
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| format!("FAIL_CLOSED: URL `{trimmed}` sem host"))?;
        if is_forbidden_metadata_host(host) {
            return Err(format!(
                "FAIL_CLOSED: host `{host}` bloqueado pela proteção anti-SSRF"
            ));
        }
        if !self.is_domain_allowed(host) {
            return Err(format!(
                "FAIL_CLOSED: domínio `{host}` fora da allowlist configurada"
            ));
        }

        Ok(parsed)
    }
}

fn is_forbidden_metadata_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "169.254.169.254" | "metadata.google.internal" | "0.0.0.0" | "::" | "[::]"
    )
}

fn normalize_allowed_domain(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err(
            "FAIL_CLOSED: domínio na allowlist não pode conter caracteres de controle".to_string(),
        );
    }
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err("FAIL_CLOSED: domínio vazio na allowlist".to_string());
    }
    if cleaned.contains('*') {
        return Err(format!(
            "FAIL_CLOSED: wildcard proibido em allowed_domains: `{cleaned}`"
        ));
    }
    if cleaned.contains("://")
        || cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.contains('@')
        || cleaned.contains('?')
        || cleaned.contains('#')
        || cleaned.contains(':')
    {
        return Err(format!(
            "FAIL_CLOSED: entrada inválida em allowed_domains `{cleaned}` (informe apenas o host, sem esquema, porta ou caminho)"
        ));
    }
    if is_forbidden_metadata_host(&cleaned) {
        return Err(format!(
            "FAIL_CLOSED: host `{cleaned}` bloqueado pela proteção anti-SSRF"
        ));
    }
    Ok(cleaned)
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
