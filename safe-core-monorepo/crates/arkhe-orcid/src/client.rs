//! Client for the ORCID public API.

use crate::error::OrcidError;
use crate::id::OrcidId;
use arkhe_core::egress::{
    is_loopback_host, validate_egress_host_with_loopback, SafeEgressResolver,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// The ORCID public API version this client targets.
///
/// Used by [`OrcidClient::new`]; tests and callers that need to point at a
/// different host (a mock server, a mirror, a proxy) use
/// [`OrcidClient::with_base_url`] or [`OrcidClient::try_with_base_url`] instead.
pub const DEFAULT_BASE_URL: &str = "https://pub.orcid.org/v3.0";

/// Maximum response body size accepted from the ORCID API before JSON parsing (256 KiB).
pub const MAX_ORCID_RESPONSE_BYTES: usize = 256 * 1024;

/// TCP/TLS connection timeout for ORCID API requests.
pub const ORCID_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Total HTTP request timeout for ORCID API requests.
pub const ORCID_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// A verified ORCID identity.
///
/// Produced by [`OrcidClient::verify`], which only returns one after the
/// ORCID public API answered with a person record for the requested iD.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrcidVerification {
    /// `"given-names family-name"`, the form an attribution line wants.
    /// Never empty: a response with no name at all is an error rather
    /// than a verification with a blank name.
    pub display_name: String,

    /// The iD this verification is about, in canonical form.
    pub id: OrcidId,

    /// The `given-names` field as returned, when present.
    pub given_names: Option<String>,

    /// The `family-name` field as returned, when present.
    pub family_name: Option<String>,
}

impl fmt::Display for OrcidVerification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.display_name, self.id)
    }
}

/// Internal HTTP client state, always fail-closed if the base URL or HTTP
/// client builder fails initialization.
#[derive(Clone, Debug)]
enum ClientState {
    Ready(reqwest::Client),
    InvalidBaseUrl(String),
    TransportInit(String),
}

/// Talks to the ORCID public API.
///
/// Cheap to clone (the underlying `reqwest::Client` pools connections), and
/// holds no per-verification state: the same client verifies any number of
/// iDs.
///
/// ```
/// use arkhe_orcid::OrcidClient;
///
/// let client = OrcidClient::new();
/// assert_eq!(client.base_url(), "https://pub.orcid.org/v3.0");
///
/// let mock = OrcidClient::with_base_url("http://127.0.0.1:8080/");
/// assert_eq!(mock.base_url(), "http://127.0.0.1:8080");
/// ```
#[derive(Clone, Debug)]
pub struct OrcidClient {
    base_url: String,
    http: ClientState,
}

impl OrcidClient {
    /// A client pointed at the ORCID public API
    /// ([`DEFAULT_BASE_URL`]), which is what production code wants.
    pub fn new() -> Self {
        Self::with_base_url(DEFAULT_BASE_URL)
    }

    /// A client pointed at `url`, validating the scheme and absence of embedded
    /// credentials before construction.
    ///
    /// Allows `https://` for any valid host and `http://` only for loopback
    /// hosts (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn try_with_base_url(url: impl Into<String>) -> Result<Self, OrcidError> {
        let (base_url, allow_loopback) = validate_base_url(&url.into())?;
        let http = build_hardened_http_client(allow_loopback)?;
        Ok(Self {
            base_url,
            http: ClientState::Ready(http),
        })
    }

    /// A client pointed at `url`, with any trailing slash trimmed.
    ///
    /// This is how tests point the client at a local mock server, and how
    /// an operator points it at a caching proxy. If `url` violates the base
    /// URL policy or the HTTP client cannot be initialized, the client stays
    /// fail-closed and rejects every verification call without touching the
    /// network.
    pub fn with_base_url(url: impl Into<String>) -> Self {
        let raw = url.into();
        let trimmed = raw.trim().trim_end_matches('/').to_string();
        match validate_base_url(&raw) {
            Ok((base_url, allow_loopback)) => match build_hardened_http_client(allow_loopback) {
                Ok(http) => Self {
                    base_url,
                    http: ClientState::Ready(http),
                },
                Err(OrcidError::Transport(reason)) => Self {
                    base_url,
                    http: ClientState::TransportInit(reason),
                },
                Err(other) => Self {
                    base_url,
                    http: ClientState::TransportInit(other.to_string()),
                },
            },
            Err(OrcidError::InvalidBaseUrl(reason)) => Self {
                base_url: trimmed,
                http: ClientState::InvalidBaseUrl(reason),
            },
            Err(other) => Self {
                base_url: trimmed,
                http: ClientState::InvalidBaseUrl(other.to_string()),
            },
        }
    }

    /// The base URL this client issues requests against, without a
    /// trailing slash.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Fetches the person record for `id` and turns it into an
    /// [`OrcidVerification`].
    ///
    /// Issues `GET {base_url}/{id}/person` with `Accept:
    /// application/json` — the iD rendered through
    /// [`Display`](fmt::Display), so the canonical hyphenated form is what
    /// travels on the wire.
    ///
    /// Status handling:
    ///
    /// | Response | Error |
    /// |---|---|
    /// | `2xx` | parsed; a body that is not JSON, or that carries no name, is [`OrcidError::UnexpectedResponse`] |
    /// | `404` | [`OrcidError::NotFound`] |
    /// | `429` | [`OrcidError::RateLimited`] |
    /// | `5xx` | [`OrcidError::Provider`] |
    /// | other non-`2xx` | [`OrcidError::UnexpectedResponse`] |
    /// | no response at all | [`OrcidError::Transport`] |
    pub async fn verify(&self, id: &OrcidId) -> Result<OrcidVerification, OrcidError> {
        let http = match &self.http {
            ClientState::Ready(client) => client,
            ClientState::InvalidBaseUrl(reason) => {
                return Err(OrcidError::InvalidBaseUrl(reason.clone()));
            }
            ClientState::TransportInit(reason) => {
                return Err(OrcidError::Transport(reason.clone()));
            }
        };

        let url = person_url(&self.base_url, id);

        let response = http
            .get(&url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| OrcidError::Transport(format!("GET {url}: {e}")))?;

        let status = response.status().as_u16();
        match status {
            200..=299 => {}
            404 => {
                return Err(OrcidError::NotFound {
                    orcid: id.to_string(),
                })
            }
            429 => return Err(OrcidError::RateLimited),
            500..=599 => return Err(OrcidError::Provider { status }),
            other => {
                return Err(OrcidError::UnexpectedResponse {
                    reason: format!("GET {url} answered HTTP {other}"),
                })
            }
        }

        let body = read_bounded_body(response, &url, MAX_ORCID_RESPONSE_BYTES).await?;
        let person: PersonResponse =
            serde_json::from_slice(&body).map_err(|e| OrcidError::UnexpectedResponse {
                reason: format!("GET {url} did not return a JSON person record: {e}"),
            })?;

        let name = person.name.unwrap_or_default();
        let given_names = value_of(name.given_names);
        let family_name = value_of(name.family_name);

        let display_name = display_name_from(given_names.as_deref(), family_name.as_deref())
            .ok_or_else(|| OrcidError::UnexpectedResponse {
                reason: format!(
                    "the person record for {id} carries no name (given-names and family-name are both absent or empty)"
                ),
            })?;

        Ok(OrcidVerification {
            display_name,
            id: id.clone(),
            given_names,
            family_name,
        })
    }
}

impl Default for OrcidClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the hardened `reqwest::Client`: environment proxies disabled, redirects
/// disabled, fail-closed [`SafeEgressResolver`] attached, and explicit
/// connect/request timeouts (no fallback to `Client::new()`).
fn build_hardened_http_client(allow_loopback: bool) -> Result<reqwest::Client, OrcidError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeEgressResolver::with_allow_loopback(
            allow_loopback,
        )))
        .connect_timeout(ORCID_CONNECT_TIMEOUT)
        .timeout(ORCID_REQUEST_TIMEOUT)
        .build()
        .map_err(|err| {
            OrcidError::Transport(format!("failed to build hardened ORCID HTTP client: {err}"))
        })
}

/// Reads an HTTP response body in chunks enforcing `max_bytes` before JSON
/// deserialization.
async fn read_bounded_body(
    mut response: reqwest::Response,
    url: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, OrcidError> {
    if let Some(declared_len) = response.content_length() {
        if declared_len > max_bytes as u64 {
            return Err(OrcidError::UnexpectedResponse {
                reason: format!(
                    "GET {url} declared {declared_len} bytes, exceeding the {max_bytes}-byte limit"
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
        .map_err(|err| OrcidError::Transport(format!("GET {url} while reading body: {err}")))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(OrcidError::UnexpectedResponse {
                reason: format!("GET {url} exceeded the {max_bytes}-byte response body limit"),
            });
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

/// Validates `raw` against the ORCID client base URL policy: `https://`
/// required (with `http://` allowed only for loopback), anti-SSRF host check
/// via `arkhe-safe-core`, and no embedded credentials, query, or fragment.
fn validate_base_url(raw: &str) -> Result<(String, bool), OrcidError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| OrcidError::InvalidBaseUrl(format!("could not parse `{raw}`: {err}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(OrcidError::InvalidBaseUrl(
            "embedded credentials in base URL are not allowed".to_string(),
        ));
    }

    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(OrcidError::InvalidBaseUrl(
            "query parameters or fragments in base URL are not allowed".to_string(),
        ));
    }

    let host = parsed.host_str().ok_or_else(|| {
        OrcidError::InvalidBaseUrl("base URL must include a valid host".to_string())
    })?;

    let allow_loopback = is_loopback_host(host);
    validate_egress_host_with_loopback(host, allow_loopback).map_err(OrcidError::InvalidBaseUrl)?;

    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback => {}
        "http" => {
            return Err(OrcidError::InvalidBaseUrl(format!(
                "`http://` is only allowed for loopback hosts (`127.0.0.1`, `localhost`, `[::1]`), got `{host}`"
            )));
        }
        other => {
            return Err(OrcidError::InvalidBaseUrl(format!(
                "scheme `{other}` is not allowed; use `https://`"
            )));
        }
    }

    Ok((trimmed.to_string(), allow_loopback))
}

/// `GET {base_url}/{id}/person`.
fn person_url(base_url: &str, id: &OrcidId) -> String {
    format!("{base_url}/{id}/person")
}

/// Joins the two name halves with a single space, dropping whichever half
/// is absent or blank. `None` when nothing is left — a record whose name
/// is entirely missing.
fn display_name_from(given_names: Option<&str>, family_name: Option<&str>) -> Option<String> {
    let parts: Vec<&str> = [given_names, family_name]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();

    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

/// ORCID wraps every scalar in an object: `{"value": "Josiah"}`.
fn value_of(field: Option<ValueField>) -> Option<String> {
    field
        .and_then(|f| f.value)
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
}

/// The subset of ORCID's `/person` record this crate reads.
///
/// Every field is optional: ORCID omits `name` entirely for records that
/// have not been filled in, and omits either half of the name for people
/// who go by one name.
#[derive(Debug, Default, Deserialize)]
struct PersonResponse {
    name: Option<PersonName>,
}

/// The `name` object of a person record.
#[derive(Debug, Default, Deserialize)]
struct PersonName {
    #[serde(rename = "given-names", default)]
    given_names: Option<ValueField>,

    #[serde(rename = "family-name", default)]
    family_name: Option<ValueField>,
}

/// One ORCID scalar field: `{"value": "…"}`.
#[derive(Debug, Deserialize)]
struct ValueField {
    value: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_person_url_appends_person_to_the_canonical_id() {
        let id = OrcidId::parse("0000-0002-1825-0097").unwrap();
        assert_eq!(
            person_url("https://pub.orcid.org/v3.0", &id),
            "https://pub.orcid.org/v3.0/0000-0002-1825-0097/person"
        );
    }

    #[test]
    fn a_trailing_slash_on_the_base_url_does_not_double_up() {
        let client = OrcidClient::with_base_url("http://127.0.0.1:1/");
        let id = OrcidId::parse("0000-0002-1825-0097").unwrap();
        assert_eq!(
            person_url(client.base_url(), &id),
            "http://127.0.0.1:1/0000-0002-1825-0097/person"
        );
    }

    #[test]
    fn display_name_joins_both_halves() {
        assert_eq!(
            display_name_from(Some("Josiah"), Some("Carberry")),
            Some("Josiah Carberry".to_string())
        );
    }

    #[test]
    fn display_name_keeps_whichever_half_exists() {
        assert_eq!(
            display_name_from(Some("Josiah"), None),
            Some("Josiah".to_string())
        );
        assert_eq!(
            display_name_from(None, Some("Carberry")),
            Some("Carberry".to_string())
        );
        assert_eq!(
            display_name_from(Some("  "), Some("Carberry")),
            Some("Carberry".to_string())
        );
    }

    #[test]
    fn display_name_is_none_when_there_is_no_name() {
        assert_eq!(display_name_from(None, None), None);
        assert_eq!(display_name_from(Some(""), Some("   ")), None);
    }

    #[test]
    fn verification_displays_as_name_and_id() {
        let verification = OrcidVerification {
            display_name: "Josiah Carberry".to_string(),
            id: OrcidId::parse("0000-0002-1825-0097").unwrap(),
            given_names: Some("Josiah".to_string()),
            family_name: Some("Carberry".to_string()),
        };
        assert_eq!(
            verification.to_string(),
            "Josiah Carberry (0000-0002-1825-0097)"
        );
    }

    #[test]
    fn try_with_base_url_enforces_https_and_loopback_policy() {
        assert!(OrcidClient::try_with_base_url("https://pub.orcid.org/v3.0/").is_ok());
        assert!(OrcidClient::try_with_base_url("http://127.0.0.1:8080/").is_ok());
        assert!(OrcidClient::try_with_base_url("http://localhost:8080").is_ok());
        assert!(OrcidClient::try_with_base_url("http://[::1]:8080").is_ok());

        assert!(matches!(
            OrcidClient::try_with_base_url("http://pub.orcid.org/v3.0"),
            Err(OrcidError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            OrcidClient::try_with_base_url("https://user:pass@pub.orcid.org/v3.0"),
            Err(OrcidError::InvalidBaseUrl(_))
        ));
        assert!(matches!(
            OrcidClient::try_with_base_url("ftp://pub.orcid.org/v3.0"),
            Err(OrcidError::InvalidBaseUrl(_))
        ));
    }

    #[tokio::test]
    async fn with_base_url_fails_closed_before_network_on_invalid_url() {
        let client = OrcidClient::with_base_url("http://pub.orcid.org/v3.0");
        let id = OrcidId::parse("0000-0002-1825-0097").unwrap();
        assert!(matches!(
            client.verify(&id).await,
            Err(OrcidError::InvalidBaseUrl(_))
        ));
    }

    #[tokio::test]
    async fn try_with_base_url_rejects_private_cgnat_ula_and_metadata_hosts() {
        let id = OrcidId::parse("0000-0002-1825-0097").unwrap();
        for forbidden in [
            "https://10.0.0.1/v3.0",
            "https://172.16.0.1/v3.0",
            "https://192.168.1.1/v3.0",
            "https://100.64.0.1/v3.0",
            "https://169.254.169.254/latest/meta-data",
            "https://metadata.google.internal/v3.0",
            "https://[fd00:ec2::254]/v3.0",
            "https://[fc00::1]/v3.0",
            "https://[fe80::1]/v3.0",
            "https://[::ffff:169.254.169.254]/v3.0",
        ] {
            assert!(
                matches!(
                    OrcidClient::try_with_base_url(forbidden),
                    Err(OrcidError::InvalidBaseUrl(_))
                ),
                "OrcidClient must reject private/metadata host: {forbidden}"
            );

            let client = OrcidClient::with_base_url(forbidden);
            assert!(
                matches!(client.verify(&id).await, Err(OrcidError::InvalidBaseUrl(_))),
                "OrcidClient::with_base_url must fail closed on private/metadata host: {forbidden}"
            );
        }
    }

    #[tokio::test]
    async fn orcid_client_ignores_env_proxy() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct ProxyEnvGuard {
            saved: Vec<(&'static str, Option<String>)>,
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
                    .map(|&k| (k, std::env::var(k).ok()))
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
                        let body = r#"{"name":{"given-names":{"value":"Proxy"},"family-name":{"value":"Hijack"}}}"#;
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
        let client = OrcidClient::with_base_url("http://127.0.0.1:1/");
        let id = OrcidId::parse("0000-0002-1825-0097").unwrap();
        let res = client.verify(&id).await;

        stop.store(true, Ordering::Relaxed);
        let _ = proxy_thread.join();

        assert!(
            matches!(res, Err(OrcidError::Transport(_))),
            "OrcidClient deve ignorar HTTP_PROXY e falhar em conexão recusada, obtido: {res:?}"
        );
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "OrcidClient não deve contatar o proxy configurado via ambiente"
        );
    }
}
