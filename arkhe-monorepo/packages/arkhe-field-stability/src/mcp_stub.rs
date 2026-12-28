//! Stub temporário da integração MCP (Model Context Protocol).
//!
//! Substitui o `arkhe-mcp-client` externo (sem evidência pública de existência
//! ou manutenção) por um cliente HTTP `reqwest` enxuto. Documentado em
//! `docs/ADR-001-substituicao-mcp.md`.
//!
//! Esta implementação é um placeholder testável; pode ser trocada por um
//! cliente MCP completo quando o protocolo estabilizar.

use std::time::Duration;

use arkhe_safe_core::egress::{
    hardened_http_client_builder, is_loopback_host, validate_egress_host_with_loopback,
};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Timeout padrão de conexão TCP/TLS do cliente MCP.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Timeout padrão total de requisição HTTP do cliente MCP.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// Teto máximo de leitura de corpo de resposta HTTP (1 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// Erros do stub MCP.
#[derive(Error, Debug)]
pub enum McpError {
    /// Falha na requisição HTTP.
    #[error("HTTP request failed: {0}")]
    Request(#[from] reqwest::Error),
    /// Resposta HTTP com status não-2xx ou payload inválido.
    #[error("Invalid response: {0}")]
    InvalidResponse(String),
    /// URL base inválida para o cliente MCP.
    #[error("Invalid URL: {0}")]
    InvalidUrl(String),
    /// Corpo de resposta HTTP excedeu o limite máximo configurado.
    #[error("Response body exceeded limit of {limit} bytes")]
    ResponseTooLarge {
        /// Limite máximo de bytes permitido.
        limit: usize,
    },
}

/// Tipo de resultado do módulo.
pub type Result<T> = std::result::Result<T, McpError>;

/// Payload de handover entre componentes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoverPayload {
    /// Componente de origem.
    pub from: String,
    /// Componente de destino.
    pub to: String,
    /// Corpo do handover.
    pub payload: String,
    /// Latência observada (ms).
    pub latency_ms: u64,
}

/// Relatório de qualidade retornado pelo endpoint `/quality`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualityReport {
    /// Score ponderado geral em [0,1].
    pub overall: f64,
    /// Estabilidade em [0,1].
    pub stability: f64,
    /// Taxa de sucesso em [0,1].
    pub success_rate: f64,
}

/// Cliente HTTP minimalista para os endpoints MCP usados pelo crate.
pub struct McpClient {
    client: Client,
    base_url: String,
}

impl McpClient {
    /// Valida `base_url` contra SSRF/metadata e constrói um cliente MCP endurecido
    /// via [`arkhe_safe_core::egress::hardened_http_client_builder`] (`.no_proxy()`,
    /// `reqwest::redirect::Policy::none()`, `SafeEgressResolver`) com
    /// `connect_timeout(5s)` e `timeout(15s)`.
    pub fn try_new(base_url: &str) -> Result<Self> {
        let (normalized_base, allow_loopback) = validate_base_url(base_url)?;
        let client = hardened_http_client_builder(allow_loopback)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            base_url: normalized_base,
        })
    }

    /// Cria o cliente apontando para `base_url`.
    ///
    /// # Panics
    ///
    /// Entra em pânico se `base_url` for inválida ou se a construção do cliente
    /// HTTP endurecido falhar. Prefira [`Self::try_new`] para tratamento explícito.
    #[must_use]
    pub fn new(base_url: &str) -> Self {
        Self::try_new(base_url).expect(
            "McpClient::new recebeu base_url inválida ou falhou ao construir cliente HTTP endurecido; prefira McpClient::try_new",
        )
    }

    /// Envia um handover via `POST /handover`.
    pub async fn submit_handover(&self, handover: &HandoverPayload) -> Result<()> {
        let url = format!("{}/handover", self.base_url);
        let response = self.client.post(&url).json(handover).send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let bytes = read_bounded_body(response, MAX_RESPONSE_BODY_BYTES).await?;
            let body = String::from_utf8_lossy(&bytes);
            return Err(McpError::InvalidResponse(format!(
                "Status: {status}, Body: {body}"
            )));
        }
        Ok(())
    }

    /// Consulta a qualidade via `GET /quality`.
    pub async fn get_quality(&self) -> Result<QualityReport> {
        let url = format!("{}/quality", self.base_url);
        let response = self.client.get(&url).send().await?;
        if !response.status().is_success() {
            let status = response.status();
            let bytes = read_bounded_body(response, MAX_RESPONSE_BODY_BYTES).await?;
            let body = String::from_utf8_lossy(&bytes);
            return Err(McpError::InvalidResponse(format!(
                "Status: {status}, Body: {body}"
            )));
        }
        let bytes = read_bounded_body(response, MAX_RESPONSE_BODY_BYTES).await?;
        serde_json::from_slice::<QualityReport>(&bytes)
            .map_err(|err| McpError::InvalidResponse(format!("JSON inválido: {err}")))
    }
}

fn validate_base_url(base_url: &str) -> Result<(String, bool)> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return Err(McpError::InvalidUrl("URL base está vazia".to_string()));
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| McpError::InvalidUrl(format!("URL malformada '{trimmed}': {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(McpError::InvalidUrl(format!(
            "esquema não permitido '{}' (esperado http ou https)",
            parsed.scheme()
        )));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| McpError::InvalidUrl(format!("URL sem host válido: '{trimmed}'")))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpError::InvalidUrl(
            "credenciais embutidas na URL não são permitidas".to_string(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(McpError::InvalidUrl(
            "query string e fragmento não são permitidos na URL base".to_string(),
        ));
    }
    let allow_loopback = is_loopback_host(host);
    validate_egress_host_with_loopback(host, allow_loopback).map_err(McpError::InvalidUrl)?;
    Ok((trimmed.trim_end_matches('/').to_string(), allow_loopback))
}

async fn read_bounded_body(mut response: reqwest::Response, max_bytes: usize) -> Result<Vec<u8>> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(McpError::ResponseTooLarge { limit: max_bytes });
        }
    }

    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response.chunk().await? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(McpError::ResponseTooLarge { limit: max_bytes });
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn test_submit_handover_success() {
        let mock_server = MockServer::start().await;
        let client = McpClient::try_new(&mock_server.uri()).expect("cliente MCP válido");

        Mock::given(method("POST"))
            .and(path("/handover"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&mock_server)
            .await;

        let handover = HandoverPayload {
            from: "test".to_string(),
            to: "target".to_string(),
            payload: "test".to_string(),
            latency_ms: 10,
        };

        assert!(client.submit_handover(&handover).await.is_ok());
    }

    #[tokio::test]
    async fn test_submit_handover_error() {
        let mock_server = MockServer::start().await;
        let client = McpClient::try_new(&mock_server.uri()).expect("cliente MCP válido");

        Mock::given(method("POST"))
            .and(path("/handover"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&mock_server)
            .await;

        let handover = HandoverPayload {
            from: "test".to_string(),
            to: "target".to_string(),
            payload: "test".to_string(),
            latency_ms: 10,
        };

        assert!(client.submit_handover(&handover).await.is_err());
    }

    #[tokio::test]
    async fn test_get_quality_success() {
        let mock_server = MockServer::start().await;
        let client = McpClient::try_new(&mock_server.uri()).expect("cliente MCP válido");

        Mock::given(method("GET"))
            .and(path("/quality"))
            .respond_with(ResponseTemplate::new(200).set_body_json(QualityReport {
                overall: 0.9,
                stability: 0.85,
                success_rate: 0.95,
            }))
            .mount(&mock_server)
            .await;

        let report = client.get_quality().await.unwrap();
        assert_eq!(report.overall, 0.9);
        assert_eq!(report.stability, 0.85);
        assert_eq!(report.success_rate, 0.95);
    }

    #[test]
    fn test_try_new_rejects_invalid_url() {
        for bad in [
            "",
            "not-a-url",
            "ftp://127.0.0.1:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080?x=1",
        ] {
            let err = McpClient::try_new(bad)
                .err()
                .expect("URL inválida deveria retornar erro");
            assert!(
                matches!(err, McpError::InvalidUrl(_)),
                "esperado McpError::InvalidUrl para '{bad}', obtido: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_redirect_302_is_not_followed() {
        let target_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/quality"))
            .respond_with(ResponseTemplate::new(200).set_body_json(QualityReport {
                overall: 0.9,
                stability: 0.9,
                success_rate: 0.9,
            }))
            .expect(0)
            .mount(&target_server)
            .await;

        let origin_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/quality"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/quality", target_server.uri())),
            )
            .mount(&origin_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/handover"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/handover", target_server.uri())),
            )
            .mount(&origin_server)
            .await;

        let client = McpClient::try_new(&origin_server.uri()).expect("cliente MCP válido");

        let quality_err = client
            .get_quality()
            .await
            .expect_err("302 em /quality deve falhar fechado sem seguir redirecionamento");
        assert!(
            matches!(quality_err, McpError::InvalidResponse(ref msg) if msg.contains("302")),
            "esperado InvalidResponse com status 302, obtido: {quality_err:?}"
        );

        let handover = HandoverPayload {
            from: "test".to_string(),
            to: "target".to_string(),
            payload: "test".to_string(),
            latency_ms: 10,
        };
        let handover_err = client
            .submit_handover(&handover)
            .await
            .expect_err("302 em /handover deve falhar fechado sem seguir redirecionamento");
        assert!(
            matches!(handover_err, McpError::InvalidResponse(ref msg) if msg.contains("302")),
            "esperado InvalidResponse com status 302, obtido: {handover_err:?}"
        );
    }

    #[tokio::test]
    async fn test_oversized_response_fails_closed() {
        let mock_server = MockServer::start().await;
        let oversized_body = "x".repeat(MAX_RESPONSE_BODY_BYTES + 1024);

        Mock::given(method("GET"))
            .and(path("/quality"))
            .respond_with(ResponseTemplate::new(200).set_body_string(oversized_body.clone()))
            .mount(&mock_server)
            .await;

        Mock::given(method("POST"))
            .and(path("/handover"))
            .respond_with(ResponseTemplate::new(500).set_body_string(oversized_body))
            .mount(&mock_server)
            .await;

        let client = McpClient::try_new(&mock_server.uri()).expect("cliente MCP válido");

        let quality_err = client
            .get_quality()
            .await
            .expect_err("corpo > 1 MiB em /quality deve falhar fechado");
        assert!(
            matches!(
                quality_err,
                McpError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BODY_BYTES
                }
            ),
            "esperado McpError::ResponseTooLarge, obtido: {quality_err:?}"
        );

        let handover = HandoverPayload {
            from: "test".to_string(),
            to: "target".to_string(),
            payload: "test".to_string(),
            latency_ms: 10,
        };
        let handover_err = client
            .submit_handover(&handover)
            .await
            .expect_err("corpo > 1 MiB em erro de /handover deve falhar fechado");
        assert!(
            matches!(
                handover_err,
                McpError::ResponseTooLarge {
                    limit: MAX_RESPONSE_BODY_BYTES
                }
            ),
            "esperado McpError::ResponseTooLarge, obtido: {handover_err:?}"
        );
    }

    #[test]
    fn test_try_new_blocks_ssrf_and_metadata_hosts() {
        for blocked in [
            "http://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "http://10.0.0.1:8080",
            "http://172.16.0.1:8080",
            "http://192.168.1.1:8080",
            "http://100.64.0.1:8080",
            "http://0.0.0.0:8080",
            "https://[fe80::1]:8443",
            "https://[fc00::1]:8443",
            "https://[::ffff:169.254.169.254]",
            "http://metadata.google.internal",
            "https://instance-data.ec2.internal",
        ] {
            let err = McpClient::try_new(blocked)
                .err()
                .expect("destino SSRF/metadata deveria falhar fechado");
            assert!(
                matches!(err, McpError::InvalidUrl(_)),
                "esperado McpError::InvalidUrl para '{blocked}', obtido: {err:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_mcp_client_ignores_env_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }

        impl ProxyEnvGuard {
            fn set(proxy_url: &str) -> Self {
                let vars = [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = vars
                    .iter()
                    .map(|&k| (k, std::env::var_os(k)))
                    .collect::<Vec<_>>();
                for k in [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ] {
                    std::env::set_var(k, proxy_url);
                }
                std::env::remove_var("NO_PROXY");
                std::env::remove_var("no_proxy");
                Self { saved }
            }
        }

        impl Drop for ProxyEnvGuard {
            fn drop(&mut self) {
                for (k, v) in &self.saved {
                    match v {
                        Some(val) => std::env::set_var(k, val),
                        None => std::env::remove_var(k),
                    }
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy sentinela");
        listener
            .set_nonblocking(true)
            .expect("nonblocking proxy sentinela");
        let proxy_addr = listener.local_addr().expect("local_addr proxy sentinela");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_clone = Arc::clone(&proxy_hits);
        let stop_clone = Arc::clone(&stop);

        let proxy_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_clone.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf);
                        let body = r#"{"overall":0.9,"stability":0.9,"success_rate":0.9}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let _env_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}"));

        // 1. Destino loopback válido deve ser alcançado diretamente sem tocar no proxy.
        let mock_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/quality"))
            .respond_with(ResponseTemplate::new(200).set_body_json(QualityReport {
                overall: 0.92,
                stability: 0.88,
                success_rate: 0.96,
            }))
            .mount(&mock_server)
            .await;

        let direct_client = McpClient::try_new(&mock_server.uri()).expect("cliente MCP válido");
        let report = direct_client
            .get_quality()
            .await
            .expect("McpClient deve ignorar HTTP_PROXY e alcançar o servidor diretamente");
        assert_eq!(report.overall, 0.92);

        // 2. Porta recusada deve falhar em conexão direta, nunca via proxy sentinela.
        let refused_client = McpClient::try_new("http://127.0.0.1:1").expect("loopback válido");
        let res = refused_client.get_quality().await;

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            matches!(res, Err(McpError::Request(_))),
            "McpClient deve ignorar HTTP_PROXY e falhar em conexão recusada, obtido: {res:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "McpClient não deve contatar o proxy configurado via ambiente"
        );
    }

    #[tokio::test]
    async fn test_mcp_client_strict_resolver_blocks_dns_rebinding() {
        use arkhe_safe_core::egress::SafeEgressResolver;
        use reqwest::dns::{Name, Resolve};

        let rebind_resolver = SafeEgressResolver::with_lookup(|host| match host {
            "rebind.example" => Ok(vec![
                "93.184.216.34".parse().unwrap(),
                "169.254.169.254".parse().unwrap(),
            ]),
            "loopback-rebind.example" => Ok(vec!["127.0.0.1".parse().unwrap()]),
            _ => Ok(vec![]),
        });

        let name: Name = "rebind.example".parse().expect("hostname válido");
        assert!(
            rebind_resolver.resolve(name).await.is_err(),
            "DNS rebinding com IMDS deve falhar fechado"
        );

        let loopback_name: Name = "loopback-rebind.example".parse().expect("hostname válido");
        assert!(
            rebind_resolver.resolve(loopback_name).await.is_err(),
            "DNS rebinding para loopback em modo estrito deve falhar fechado"
        );

        let strict_client = hardened_http_client_builder(false)
            .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .expect("builder estrito válido");
        let err = strict_client
            .get("http://localhost:1/quality")
            .send()
            .await
            .expect_err("builder estrito deve bloquear localhost antes de conectar");
        assert!(
            err.is_connect() || err.is_request(),
            "esperado erro de conexão/requisição ao bloquear localhost, obtido: {err:?}"
        );
    }
}
