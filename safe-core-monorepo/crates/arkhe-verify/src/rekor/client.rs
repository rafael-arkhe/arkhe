//! O adaptador HTTP para uma instância Rekor.
//!
//! **Este é o único módulo da crate que faz rede.** Nada mais aqui abre socket:
//! as demais funções são puras sobre dados já obtidos, e é por isso que os
//! testes conseguem exercitar o modelo e as verificações inteiros sem tocar a
//! internet. Os dois métodos de [`RekorClient`] são as duas chamadas de rede
//! que existem nesta crate.
//!
//! ```
//! use arkhe_verify::RekorClient;
//!
//! // A instância pública do Sigstore é o padrão.
//! assert_eq!(RekorClient::new().base_url(), "https://rekor.sigstore.dev");
//!
//! // E é configurável: um espelho, um proxy, ou um servidor de teste.
//! let local = RekorClient::with_base_url("http://127.0.0.1:8080/");
//! assert_eq!(local.base_url(), "http://127.0.0.1:8080");
//! ```
//!
//! # Nenhuma chamada de rede nos testes
//!
//! O adaptador é exercitado contra um servidor **local** (`mockito`), como faz
//! o `arkhe-orcid`, e nunca contra a instância pública. Ver
//! `tests/rekor_mock.rs`. A instância padrão é, portanto, um valor de
//! configuração documentado — não um endereço que esta crate já tenha
//! consultado.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use arkhe_core::egress::{
    is_loopback_host, validate_egress_host_with_loopback, SafeEgressResolver,
};

use crate::error::RekorError;
use crate::rekor::{ConsistencyProof, LogEntry};

/// A instância pública do Sigstore, que é o que código de produção quer.
///
/// Usada por [`RekorClient::new`]; quem precisa apontar para outro host (um
/// espelho, um proxy, um servidor de teste) usa [`RekorClient::with_base_url`]
/// ou [`RekorClient::try_with_base_url`].
pub const DEFAULT_BASE_URL: &str = "https://rekor.sigstore.dev";

/// Teto máximo de bytes lidos de uma resposta HTTP do Rekor antes do parse JSON (1 MiB).
pub const MAX_REKOR_RESPONSE_BYTES: usize = 1024 * 1024;

/// Timeout de conexão TCP/TLS para requisições ao Rekor.
pub const REKOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Timeout total de requisição HTTP para chamadas ao Rekor.
pub const REKOR_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Estado interno do cliente HTTP, sempre *fail-closed* caso a URL base ou o
/// construtor TLS/HTTP falhem na inicialização.
#[derive(Clone, Debug)]
enum ClientState {
    Ready(reqwest::Client),
    InvalidBaseUrl(String),
    TransportInit(String),
}

/// Fala com a API de log de uma instância Rekor.
///
/// Barato de clonar (o `reqwest::Client` interno tem pool de conexões) e sem
/// estado por consulta: o mesmo cliente busca qualquer número de entradas.
#[derive(Clone, Debug)]
pub struct RekorClient {
    base_url: String,
    http: ClientState,
}

impl RekorClient {
    /// Um cliente apontado para a instância pública do Sigstore
    /// ([`DEFAULT_BASE_URL`]).
    pub fn new() -> Self {
        Self::with_base_url(DEFAULT_BASE_URL)
    }

    /// Um cliente apontado para `url`, validando o esquema e a ausência de
    /// credenciais embutidas antes da construção.
    ///
    /// Aceita `https://` para qualquer host válido e permite `http://` apenas
    /// em endereços de loopback (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn try_with_base_url(url: impl Into<String>) -> Result<Self, RekorError> {
        let (base_url, allow_loopback) = validate_base_url(&url.into())?;
        let http = build_hardened_http_client(allow_loopback)?;
        Ok(Self {
            base_url,
            http: ClientState::Ready(http),
        })
    }

    /// Um cliente apontado para `url`, com a barra final removida.
    ///
    /// É como os testes apontam o cliente para um servidor local, e como um
    /// operador o aponta para um espelho. Caso `url` viole a política de URL
    /// base ou o cliente HTTP não possa ser inicializado, o cliente permanece
    /// em estado *fail-closed* e rejeita toda requisição sem tocar a rede.
    pub fn with_base_url(url: impl Into<String>) -> Self {
        let raw = url.into();
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        match validate_base_url(&raw) {
            Ok((base_url, allow_loopback)) => match build_hardened_http_client(allow_loopback) {
                Ok(http) => Self {
                    base_url,
                    http: ClientState::Ready(http),
                },
                Err(RekorError::Transport(reason)) => Self {
                    base_url,
                    http: ClientState::TransportInit(reason),
                },
                Err(other) => Self {
                    base_url,
                    http: ClientState::TransportInit(other.to_string()),
                },
            },
            Err(RekorError::InvalidBaseUrl(reason)) => Self {
                base_url: trimmed,
                http: ClientState::InvalidBaseUrl(reason),
            },
            Err(other) => Self {
                base_url: trimmed,
                http: ClientState::InvalidBaseUrl(other.to_string()),
            },
        }
    }

    /// A URL base contra a qual este cliente emite requisições, sem barra
    /// final.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Busca a entrada de log em `log_index`.
    ///
    /// Emite `GET {base}/api/v1/log/entries?logIndex={log_index}`.
    ///
    /// A resposta do Rekor é **um objeto JSON com um único par chave-valor**,
    /// cuja chave é o UUID da entrada e cujo valor é a [`LogEntry`]; este
    /// método desembrulha o mapa e devolve a entrada. Uma resposta com zero ou
    /// mais de um elemento é [`RekorError::MalformedLogEntry`], não uma escolha
    /// arbitrária do primeiro.
    ///
    /// | Resposta | Erro |
    /// |---|---|
    /// | `2xx` | interpretada; corpo que não é o mapa esperado é [`RekorError::MalformedLogEntry`] |
    /// | `404` | [`RekorError::NotFound`] |
    /// | `429` | [`RekorError::RateLimited`] |
    /// | `5xx` | [`RekorError::Provider`] |
    /// | outro `não-2xx` | [`RekorError::UnexpectedResponse`] |
    /// | sem resposta | [`RekorError::Transport`] |
    pub async fn log_entry(&self, log_index: u64) -> Result<LogEntry, RekorError> {
        let url = entries_url(&self.base_url, log_index);
        let response = self.get(&url, RekorError::NotFound { log_index }).await?;
        let body = read_bounded_body(response, &url, MAX_REKOR_RESPONSE_BYTES).await?;

        let entries: BTreeMap<String, LogEntry> =
            serde_json::from_slice(&body).map_err(|err| RekorError::MalformedLogEntry {
                reason: format!(
                    "GET {url} não devolveu um objeto JSON de UUID para entrada: {err}"
                ),
            })?;

        if entries.len() != 1 {
            return Err(RekorError::MalformedLogEntry {
                reason: format!(
                    "GET {url} devolveu {} entradas; esperava exatamente uma",
                    entries.len()
                ),
            });
        }

        entries
            .into_values()
            .next()
            .ok_or_else(|| RekorError::MalformedLogEntry {
                reason: format!("GET {url} devolveu um mapa que não pôde ser desembrulhado"),
            })
    }

    /// Busca a prova de consistência entre dois tamanhos de árvore.
    ///
    /// Emite
    /// `GET {base}/api/v1/log/proof?firstSize={first_size}&lastSize={last_size}&treeSize={tree_size}`.
    ///
    /// Devolve os bytes que o log publica. **Não verifica a consistência**: o
    /// core do `arkhe-verify-wasm` cobre hash, assinatura Ed25519, inclusão
    /// RFC 6962 e quórum — não cobre prova de consistência. Verificar exigiria
    /// um verificador novo no core, e escrevê-lo aqui seria exatamente a
    /// duplicação que a arquitetura de "um core, duas cascas" existe para
    /// impedir. Ver a nota em [`ConsistencyProof`].
    pub async fn consistency_proof(
        &self,
        first_size: u64,
        last_size: u64,
        tree_size: u64,
    ) -> Result<ConsistencyProof, RekorError> {
        let url = proof_url(&self.base_url, first_size, last_size, tree_size);
        let response = self
            .get(
                &url,
                RekorError::UnexpectedResponse {
                    reason: format!(
                        "GET {url} respondeu 404: o log não tem essa prova de consistência"
                    ),
                },
            )
            .await?;

        let body = read_bounded_body(response, &url, MAX_REKOR_RESPONSE_BYTES).await?;
        serde_json::from_slice(&body).map_err(|err| RekorError::UnexpectedResponse {
            reason: format!("GET {url} não devolveu uma prova de consistência: {err}"),
        })
    }

    /// Emite o `GET` e mapeia o status, sem interpretar o corpo.
    ///
    /// O 404 é o único status cujo significado depende de quem chamou — "esse
    /// índice não existe" é [`RekorError::NotFound`] quando se sabe o índice
    /// pedido, e uma resposta inesperada quando não se sabe —, então ele é
    /// passado como valor em vez de ser adivinhado a partir do texto do erro.
    async fn get(
        &self,
        url: &str,
        on_not_found: RekorError,
    ) -> Result<reqwest::Response, RekorError> {
        let http = match &self.http {
            ClientState::Ready(client) => client,
            ClientState::InvalidBaseUrl(reason) => {
                return Err(RekorError::InvalidBaseUrl(reason.clone()));
            }
            ClientState::TransportInit(reason) => {
                return Err(RekorError::Transport(reason.clone()));
            }
        };

        let response = http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|err| RekorError::Transport(format!("GET {url}: {err}")))?;

        let status = response.status().as_u16();
        match status {
            200..=299 => Ok(response),
            404 => Err(on_not_found),
            429 => Err(RekorError::RateLimited),
            500..=599 => Err(RekorError::Provider { status }),
            other => Err(RekorError::UnexpectedResponse {
                reason: format!("GET {url} respondeu HTTP {other}"),
            }),
        }
    }
}

impl Default for RekorClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Constrói o `reqwest::Client` endurecido: sem redirecionamentos automáticos,
/// sem proxy de ambiente (`.no_proxy()`), com resolvedor DNS fail-closed
/// [`SafeEgressResolver`] e timeouts explícitos de conexão e requisição (sem
/// fallback para `Client::new()`).
fn build_hardened_http_client(allow_loopback: bool) -> Result<reqwest::Client, RekorError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(SafeEgressResolver::with_allow_loopback(
            allow_loopback,
        )))
        .connect_timeout(REKOR_CONNECT_TIMEOUT)
        .timeout(REKOR_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| {
            RekorError::Transport(format!(
                "falha ao inicializar cliente HTTP endurecido do Rekor: {err}"
            ))
        })
}

/// Lê o corpo HTTP em blocos respeitando o teto `max_bytes` antes de qualquer
/// desserialização JSON.
async fn read_bounded_body(
    mut response: reqwest::Response,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, RekorError> {
    if let Some(declared_len) = response.content_length() {
        if declared_len > max_bytes as u64 {
            return Err(RekorError::UnexpectedResponse {
                reason: format!(
                    "GET {url} declarou {declared_len} bytes, excedendo o teto de {max_bytes} bytes"
                ),
            });
        }
    }

    let initial_capacity = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes))
        .unwrap_or(0);
    let mut body = Vec::with_capacity(initial_capacity);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| RekorError::Transport(format!("GET {url} ao ler corpo: {err}")))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RekorError::UnexpectedResponse {
                reason: format!("GET {url} excedeu o teto de {max_bytes} bytes no corpo HTTP"),
            });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Valida `raw` segundo o contrato de segurança de URL base do Rekor:
/// `https://` obrigatório (com `http://` permitido apenas para loopback),
/// bloqueio anti-SSRF via `arkhe-safe-core` e sem credenciais, query ou
/// fragmento embutidos.
fn validate_base_url(raw: &str) -> Result<(String, bool), RekorError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed).map_err(|err| {
        RekorError::InvalidBaseUrl(format!("não foi possível interpretar `{raw}`: {err}"))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RekorError::InvalidBaseUrl(
            "credenciais embutidas na URL base não são permitidas".to_string(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(RekorError::InvalidBaseUrl(
            "parâmetros de query ou fragmento na URL base não são permitidos".to_string(),
        ));
    }

    let host = parsed.host_str().ok_or_else(|| {
        RekorError::InvalidBaseUrl("a URL base deve conter um host válido".to_string())
    })?;

    let allow_loopback = is_loopback_host(host);
    validate_egress_host_with_loopback(host, allow_loopback).map_err(RekorError::InvalidBaseUrl)?;

    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback => {}
        "http" => {
            return Err(RekorError::InvalidBaseUrl(format!(
                "esquema `http://` só é permitido para loopback (`127.0.0.1`, `localhost`, `[::1]`), recebido host `{host}`"
            )));
        }
        other => {
            return Err(RekorError::InvalidBaseUrl(format!(
                "esquema `{other}` não é permitido; use `https://`"
            )));
        }
    }

    Ok((trimmed.to_string(), allow_loopback))
}

/// `GET {base}/api/v1/log/entries?logIndex={log_index}`.
fn entries_url(base_url: &str, log_index: u64) -> String {
    format!("{base_url}/api/v1/log/entries?logIndex={log_index}")
}

/// `GET {base}/api/v1/log/proof?firstSize=&lastSize=&treeSize=`.
fn proof_url(base_url: &str, first_size: u64, last_size: u64, tree_size: u64) -> String {
    format!(
        "{base_url}/api/v1/log/proof?firstSize={first_size}&lastSize={last_size}&treeSize={tree_size}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_base_url_is_the_sigstore_public_instance() {
        assert_eq!(RekorClient::new().base_url(), DEFAULT_BASE_URL);
        assert_eq!(RekorClient::default().base_url(), DEFAULT_BASE_URL);
    }

    #[test]
    fn a_trailing_slash_does_not_double_up_in_the_url() {
        let client = RekorClient::with_base_url("http://127.0.0.1:1/");
        assert_eq!(client.base_url(), "http://127.0.0.1:1");
        assert_eq!(
            entries_url(client.base_url(), 42),
            "http://127.0.0.1:1/api/v1/log/entries?logIndex=42"
        );
    }

    #[test]
    fn the_entries_url_uses_the_log_index_query_parameter() {
        assert_eq!(
            entries_url("https://rekor.sigstore.dev", 7),
            "https://rekor.sigstore.dev/api/v1/log/entries?logIndex=7"
        );
    }

    #[test]
    fn the_proof_url_carries_the_three_sizes() {
        assert_eq!(
            proof_url("https://rekor.sigstore.dev", 10, 20, 30),
            "https://rekor.sigstore.dev/api/v1/log/proof?firstSize=10&lastSize=20&treeSize=30"
        );
    }

    /// Não há servidor nesta porta. Este é o único teste que deixa a crate
    /// tentar uma conexão, e ele **falha de propósito** — nada é transmitido, e
    /// o que se verifica é o mapeamento do erro de transporte.
    #[tokio::test]
    async fn a_refused_connection_is_a_transport_error() {
        let client = RekorClient::with_base_url("http://127.0.0.1:1/");
        assert!(matches!(
            client.log_entry(0).await,
            Err(RekorError::Transport(_))
        ));
        assert!(matches!(
            client.consistency_proof(1, 2, 3).await,
            Err(RekorError::Transport(_))
        ));
    }

    #[test]
    fn try_with_base_url_enforces_https_and_loopback_policy() {
        assert!(RekorClient::try_with_base_url("https://rekor.sigstore.dev/").is_ok());
        assert!(RekorClient::try_with_base_url("http://127.0.0.1:8080/").is_ok());
        assert!(RekorClient::try_with_base_url("http://localhost:8080").is_ok());
        assert!(RekorClient::try_with_base_url("http://[::1]:8080").is_ok());

        assert!(matches!(
            RekorClient::try_with_base_url("http://rekor.sigstore.dev"),
            Err(RekorError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            RekorClient::try_with_base_url("https://user:pass@rekor.sigstore.dev"),
            Err(RekorError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            RekorClient::try_with_base_url("ftp://rekor.sigstore.dev"),
            Err(RekorError::InvalidBaseUrl(_))
        ));
    }

    #[tokio::test]
    async fn with_base_url_fails_closed_before_network_on_invalid_url() {
        let client = RekorClient::with_base_url("http://rekor.sigstore.dev");
        assert!(matches!(
            client.log_entry(0).await,
            Err(RekorError::InvalidBaseUrl(_))
        ));
    }

    #[tokio::test]
    async fn try_with_base_url_rejects_private_cgnat_ula_and_metadata_hosts() {
        for forbidden in [
            "https://10.0.0.1",
            "https://172.16.0.1",
            "https://192.168.1.1",
            "https://100.64.0.1",
            "https://169.254.169.254",
            "https://metadata.google.internal",
            "https://[fd00:ec2::254]",
            "https://[fc00::1]",
            "https://[fe80::1]",
            "https://[::ffff:169.254.169.254]",
        ] {
            assert!(
                matches!(
                    RekorClient::try_with_base_url(forbidden),
                    Err(RekorError::InvalidBaseUrl(_))
                ),
                "RekorClient deve rejeitar host privado/metadata: {forbidden}"
            );

            let client = RekorClient::with_base_url(forbidden);
            assert!(
                matches!(
                    client.log_entry(0).await,
                    Err(RekorError::InvalidBaseUrl(_))
                ),
                "RekorClient::with_base_url deve falhar fechado em host privado/metadata: {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn rekor_client_ignores_env_proxy() {
        use std::ffi::OsString;
        use std::io::Write as _;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        static PROXY_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        struct ProxyEnvGuard {
            _lock: tokio::sync::MutexGuard<'static, ()>,
            saved: Vec<(&'static str, Option<OsString>)>,
        }

        impl ProxyEnvGuard {
            async fn set(proxy_url: &str) -> Self {
                let lock = PROXY_ENV_LOCK.lock().await;
                const KEYS: [&str; 8] = [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                    "NO_PROXY",
                    "no_proxy",
                ];
                let saved = KEYS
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
                for k in ["NO_PROXY", "no_proxy"] {
                    std::env::remove_var(k);
                }
                Self { _lock: lock, saved }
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
            .expect("configurar proxy sentinela nonblocking");
        let proxy_addr = listener.local_addr().expect("local_addr proxy");
        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_clone = Arc::clone(&proxy_hits);
        let stop_clone = Arc::clone(&stop);

        let proxy_thread = std::thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        hits_clone.fetch_add(1, Ordering::SeqCst);
                        let _ = stream.write_all(
                            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let _env_guard = ProxyEnvGuard::set(&format!("http://{proxy_addr}")).await;
        let client = RekorClient::with_base_url("http://127.0.0.1:1/");
        let err = client.log_entry(0).await;

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            matches!(err, Err(RekorError::Transport(_))),
            "RekorClient deve falhar diretamente com Transport em porta recusada, obtido: {err:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "RekorClient não deve rotear requisições pelo proxy de ambiente (HTTP_PROXY/HTTPS_PROXY)"
        );
    }
}
