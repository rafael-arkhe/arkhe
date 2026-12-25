//! Contrato e política fail-closed do sidecar MCP sandboxed (`browser.*`).
//!
//! Define os limites padrão, a política [`BrowserSandboxConfig`] (allowlist
//! explícita sem wildcards e proteção anti-SSRF) e os argumentos estritos
//! (`#[serde(deny_unknown_fields)]`) das quatro ferramentas DOM:
//! `browser.navigate`, `browser.click`, `browser.fill` e `browser.extract_dom`.

use std::net::IpAddr;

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
    /// Permite explicitamente endereços de loopback apenas em testes automatizados (padrão `false`).
    #[serde(default)]
    pub allow_loopback_for_tests: bool,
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
            allow_loopback_for_tests: false,
        };
        cfg.validated()
    }

    /// Habilita ou desabilita explicitamente o uso de endereços de loopback para testes mantendo validação fail-closed.
    pub fn with_allow_loopback_for_tests(mut self, allow: bool) -> Result<Self, String> {
        self.allow_loopback_for_tests = allow;
        self.validated()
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
            allow_loopback_for_tests: false,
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
            let domain = normalize_allowed_domain(raw, self.allow_loopback_for_tests)?;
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
            allow_loopback_for_tests: self.allow_loopback_for_tests,
        })
    }

    /// Verifica se o host normalizado consta exatamente na allowlist configurada.
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        let normalized = normalize_host_str(host).to_ascii_lowercase();
        if normalized.is_empty()
            || validate_browser_host(&normalized, self.allow_loopback_for_tests).is_err()
        {
            return false;
        }
        self.allowed_domains
            .iter()
            .any(|allowed| allowed == &normalized)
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

        let raw_host = parsed
            .host_str()
            .ok_or_else(|| format!("FAIL_CLOSED: URL `{trimmed}` sem host"))?;
        let host = normalize_host_str(raw_host);
        validate_browser_host(host, self.allow_loopback_for_tests)?;
        if !self.is_domain_allowed(host) {
            return Err(format!(
                "FAIL_CLOSED: domínio `{host}` fora da allowlist configurada"
            ));
        }

        Ok(parsed)
    }
}

fn normalize_host_str(host: &str) -> &str {
    host.trim().trim_end_matches('.')
}

/// Valida um endereço IP contra a política anti-SSRF do sidecar `browser.*`.
///
/// Bloqueia em modo fail-closed:
/// - IPv4: não roteável (`0.0.0.0/8`), RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`,
///   `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), link-local/metadata (`169.254.0.0/16`),
///   protocolo IETF (`192.0.0.0/24`), documentação, benchmarking (`198.18.0.0/15`),
///   multicast (`224.0.0.0/4`), reservado/broadcast (`240.0.0.0/4`) e loopback
///   (`127.0.0.0/8`, exceto quando `allow_loopback == true`).
/// - IPv6: IPv4-mapped (`::ffff:0:0/96`, validado via `to_ipv4_mapped()`),
///   unspecified (`::`), multicast (`ff00::/8`), link-local (`fe80::/10`),
///   ULA (`fc00::/7`, incluindo AWS IMDS `fd00:ec2::254`), site-local legado (`fec0::/10`),
///   documentação (`2001:db8::/32`) e loopback (`::1`, exceto quando `allow_loopback == true`).
pub fn validate_browser_ip(ip: IpAddr, allow_loopback: bool) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return if allow_loopback {
                    Ok(())
                } else {
                    Err(format!(
                        "FAIL_CLOSED: IP loopback `{v4}` bloqueado pela proteção anti-SSRF"
                    ))
                };
            }
            let [a, b, c, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_ietf_protocol = a == 192 && b == 0 && c == 0;
            let is_benchmarking = a == 198 && (b == 18 || b == 19);
            let is_reserved = a >= 240;

            if is_this_network
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
                || is_ietf_protocol
                || is_benchmarking
                || is_reserved
            {
                return Err(format!(
                    "FAIL_CLOSED: IP `{v4}` bloqueado pela proteção anti-SSRF"
                ));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return validate_browser_ip(IpAddr::V4(mapped_v4), allow_loopback);
            }
            if v6.is_loopback() {
                return if allow_loopback {
                    Ok(())
                } else {
                    Err(format!(
                        "FAIL_CLOSED: IP loopback `{v6}` bloqueado pela proteção anti-SSRF"
                    ))
                };
            }
            let segments = v6.segments();
            let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
            let is_ula = (segments[0] & 0xfe00) == 0xfc00;
            let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
            let is_documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
            let is_aws_imds_v6 = segments == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];

            if v6.is_unspecified()
                || v6.is_multicast()
                || is_link_local
                || is_ula
                || is_site_local
                || is_documentation
                || is_aws_imds_v6
            {
                return Err(format!(
                    "FAIL_CLOSED: IP `{v6}` bloqueado pela proteção anti-SSRF"
                ));
            }
            Ok(())
        }
    }
}

/// Valida um host (nome de domínio ou literal IP) contra a política anti-SSRF do sidecar `browser.*`.
pub fn validate_browser_host(host: &str, allow_loopback: bool) -> Result<(), String> {
    let lower = normalize_host_str(host).to_ascii_lowercase();
    if lower.is_empty() {
        return Err("FAIL_CLOSED: host vazio bloqueado pela proteção anti-SSRF".to_string());
    }

    if matches!(
        lower.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) {
        return Err(format!(
            "FAIL_CLOSED: host de metadata `{lower}` bloqueado pela proteção anti-SSRF"
        ));
    }

    if lower == "localhost" || lower.ends_with(".localhost") {
        return if allow_loopback {
            Ok(())
        } else {
            Err(format!(
                "FAIL_CLOSED: host loopback `{lower}` bloqueado pela proteção anti-SSRF"
            ))
        };
    }

    let unbracketed = lower
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&lower);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return validate_browser_ip(ip, allow_loopback);
    }

    if let Ok(parsed_host) = url::Host::parse(&lower) {
        match parsed_host {
            url::Host::Ipv4(v4) => return validate_browser_ip(IpAddr::V4(v4), allow_loopback),
            url::Host::Ipv6(v6) => return validate_browser_ip(IpAddr::V6(v6), allow_loopback),
            url::Host::Domain(_) => {}
        }
    }

    Ok(())
}

fn normalize_allowed_domain(raw: &str, allow_loopback: bool) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err(
            "FAIL_CLOSED: domínio na allowlist não pode conter caracteres de controle".to_string(),
        );
    }
    let cleaned = normalize_host_str(raw).to_ascii_lowercase();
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
    validate_browser_host(&cleaned, allow_loopback)?;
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

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn validate_url_blocks_ipv4_mapped_metadata_and_private_ranges() {
        // Loopback deve ser rejeitado por padrão (fail-closed).
        assert!(
            BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 2, 5_000).is_err(),
            "127.0.0.1 deve ser rejeitado por padrão sem allow_loopback_for_tests"
        );

        // Domínios e IPs privados/metadata/CGNAT/reservados devem ser bloqueados em validate_browser_ip.
        let forbidden_ips: [IpAddr; 18] = [
            IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
            IpAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6("fe80::1".parse().expect("fe80")),
            IpAddr::V6("fc00::1".parse().expect("fc00")),
            IpAddr::V6("fd00:ec2::254".parse().expect("aws imds v6")),
            IpAddr::V6("::ffff:169.254.169.254".parse().expect("v4-mapped imds")),
        ];
        for ip in forbidden_ips {
            assert!(
                validate_browser_ip(ip, false).is_err(),
                "IP proibido deveria ser rejeitado: {ip}"
            );
        }

        // Loopback só passa quando allow_loopback == true.
        assert!(validate_browser_ip(IpAddr::V4(Ipv4Addr::LOCALHOST), true).is_ok());
        assert!(validate_browser_ip(IpAddr::V6(Ipv6Addr::LOCALHOST), true).is_ok());
        assert!(validate_browser_ip(
            IpAddr::V6("::ffff:127.0.0.1".parse().expect("v4-mapped loopback")),
            true
        )
        .is_ok());
        assert!(validate_browser_ip(
            IpAddr::V6("::ffff:169.254.169.254".parse().expect("v4-mapped imds")),
            true
        )
        .is_err());

        // IPs públicos roteáveis continuam permitidos.
        assert!(validate_browser_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), false).is_ok());
        assert!(validate_browser_ip(
            IpAddr::V6(
                "2606:2800:220:1:248:1893:25c8:1946"
                    .parse()
                    .expect("v6 public")
            ),
            false
        )
        .is_ok());

        // Normalização de trailing dot em allowlist e validate_url.
        let cfg = BrowserSandboxConfig::new(vec!["Example.COM.".to_string()], 2, 5_000)
            .expect("domínio público com trailing dot deve ser normalizado");
        assert_eq!(cfg.allowed_domains, vec!["example.com".to_string()]);
        assert!(cfg.validate_url("https://example.com./docs").is_ok());
        assert!(cfg.validate_url("https://example.com/docs").is_ok());

        // URLs com metadata, IPv4-mapped IPv6, AWS IMDS IPv6, RFC 1918, CGNAT e trailing dot em metadata falham fechado.
        for bad_url in [
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[::ffff:10.0.0.1]/secret",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fc00::1]/",
            "http://[::1]/",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://10.0.0.1/admin",
            "http://172.16.0.1/admin",
            "http://192.168.1.1/admin",
            "http://100.64.0.1/admin",
            "http://240.0.0.1/admin",
            "http://127.0.0.1/admin",
            "http://localhost/admin",
        ] {
            assert!(
                cfg.validate_url(bad_url).is_err(),
                "URL anti-SSRF deveria falhar fechado: {bad_url}"
            );
        }
    }
}
