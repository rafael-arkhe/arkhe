//! MissionSafetyKernel (iGuard) — the v0.4.3 safety interlock.
//!
//! The kernel owns a shared [`crate::daemon::TemporalStateDaemon`] and
//! grades every perception by a *confidence* measure. The v0.4.3 patch fixed
//! the regression where an iGuard-forced `Coma` never recorded the failing
//! cycle, leaving the temporal EWMA at `success_rate == 1.0`. The fix is
//! structural: the kernel exposes [`MissionSafetyKernel::record_cycle`]
//! *before* [`MissionSafetyKernel::set_regime`], and
//! [`MissionSafetyKernel::enforce_coma`] always records the failing cycle
//! before forcing `Coma`.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkhe_recurrency::ArousalRegime;
use axum::{
    extract::Request,
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::IntoResponse,
    routing::post,
    Json, Router,
};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use subtle::ConstantTimeEq;

use crate::daemon::{TemporalRecord, TemporalStateDaemon};
use crate::error::RecurrencyError;
use crate::perception::Perception;

/// Default connect timeout for outbound iGuard webhook requests.
const DEFAULT_WEBHOOK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default total request timeout for outbound iGuard webhook requests.
const DEFAULT_WEBHOOK_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum number of cached `reqwest::Client` instances per `MissionSafetyKernel`.
const WEBHOOK_CLIENT_CACHE_CAPACITY: usize = 16;
/// Time-to-live for cached `reqwest::Client` instances.
const WEBHOOK_CLIENT_CACHE_TTL: Duration = Duration::from_secs(60);
/// Maximum response body size accepted from an iGuard webhook endpoint (64 KiB).
pub const MAX_WEBHOOK_RESPONSE_BYTES: usize = 64 * 1024;

/// Configuration for iGuard webhook authentication and outbound SSRF protection.
///
/// By default, outbound webhook delivery only permits `https://` URLs resolving
/// to public, non-reserved IP addresses and attaches `Authorization: Bearer <secret>`.
/// Local loopback testing can explicitly allowlist loopback hosts (such as
/// `"127.0.0.1"`, `"::1"`, or `"localhost"`) via
/// [`IguardWebhookConfig::with_loopback_allowlist`].
#[derive(Clone)]
pub struct IguardWebhookConfig {
    shared_secret: String,
    allowed_loopback_hosts: Vec<String>,
    connect_timeout: Duration,
    request_timeout: Duration,
}

impl fmt::Debug for IguardWebhookConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IguardWebhookConfig")
            .field("shared_secret", &"[REDACTED]")
            .field("allowed_loopback_hosts", &self.allowed_loopback_hosts)
            .field("connect_timeout", &self.connect_timeout)
            .field("request_timeout", &self.request_timeout)
            .finish()
    }
}

impl IguardWebhookConfig {
    /// Build a webhook configuration with a required non-empty shared secret.
    pub fn new(shared_secret: impl Into<String>) -> Result<Self, RecurrencyError> {
        let shared_secret = shared_secret.into();
        if shared_secret.trim().is_empty() {
            return Err(RecurrencyError::Transport(
                "iGuard webhook shared secret must not be empty".into(),
            ));
        }
        Ok(Self {
            shared_secret,
            allowed_loopback_hosts: Vec::new(),
            connect_timeout: DEFAULT_WEBHOOK_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_WEBHOOK_REQUEST_TIMEOUT,
        })
    }

    /// Allow `http://` and loopback IP resolution for the explicitly listed
    /// loopback hosts (e.g. `"127.0.0.1"`, `"::1"`, `"localhost"`).
    ///
    /// Even when a host is listed here, every resolved IP address must still be
    /// a loopback address; private RFC1918, link-local, metadata, and ULA
    /// addresses remain blocked.
    pub fn with_loopback_allowlist(
        mut self,
        hosts: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.allowed_loopback_hosts = hosts
            .into_iter()
            .map(|h| normalize_host(&h.into()))
            .filter(|h| !h.is_empty())
            .collect();
        self
    }

    /// Override the default connect and request timeouts (both must be non-zero).
    pub fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        request_timeout: Duration,
    ) -> Result<Self, RecurrencyError> {
        if connect_timeout.is_zero() || request_timeout.is_zero() {
            return Err(RecurrencyError::Transport(
                "iGuard webhook timeouts must be greater than zero".into(),
            ));
        }
        self.connect_timeout = connect_timeout;
        self.request_timeout = request_timeout;
        Ok(self)
    }

    fn is_allowlisted_loopback_host(&self, normalized_host: &str) -> bool {
        self.allowed_loopback_hosts
            .iter()
            .any(|allowed| allowed == normalized_host)
    }
}

fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn verify_bearer_header(headers: &HeaderMap, expected_secret: &str) -> bool {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(value) = raw.to_str() else {
        return false;
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return false;
    };
    !token.is_empty() && bool::from(token.as_bytes().ct_eq(expected_secret.as_bytes()))
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr, allow_loopback: bool) -> bool {
    if v4.is_loopback() {
        return !allow_loopback;
    }
    let octets = v4.octets();
    let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
    let is_this_network = octets[0] == 0;
    let is_benchmarking = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
    let is_reserved_future = octets[0] >= 240;

    v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || is_cgnat
        || is_this_network
        || is_benchmarking
        || is_reserved_future
}

fn is_blocked_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4, allow_loopback);
    }
    if v6.is_loopback() {
        return !allow_loopback;
    }
    let segments = v6.segments();
    let is_ula = (segments[0] & 0xfe00) == 0xfc00;
    let is_link_local = (segments[0] & 0xffc0) == 0xfe80;
    let is_site_local = (segments[0] & 0xffc0) == 0xfec0;
    let is_ipv4_compatible = segments[0..6] == [0, 0, 0, 0, 0, 0];

    v6.is_unspecified()
        || v6.is_multicast()
        || is_ula
        || is_link_local
        || is_site_local
        || is_ipv4_compatible
}

fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4, allow_loopback),
        IpAddr::V6(v6) => is_blocked_ipv6(v6, allow_loopback),
    }
}

/// Política de acesso DNS enforçada no momento da conexão pelo
/// [`SsrfSafeDnsResolver`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum DnsAccessPolicy {
    /// Apenas endereços IP públicos não reservados (`https://` sem allowlist).
    PublicOnly,
    /// Endereços IP públicos ou loopback (`https://` com host na allowlist).
    PublicOrLoopback,
    /// Apenas endereços loopback (`http://` em texto claro com host na allowlist).
    LoopbackOnly,
}

impl DnsAccessPolicy {
    fn allow_loopback(self) -> bool {
        matches!(self, Self::PublicOrLoopback | Self::LoopbackOnly)
    }

    fn require_loopback(self) -> bool {
        matches!(self, Self::LoopbackOnly)
    }
}

/// Resolvedor DNS anti-SSRF/DNS-rebinding que enforça a blocklist
/// `is_blocked_ip` no momento exato da abertura de conexão no `reqwest::Client`.
#[derive(Clone, Copy, Debug)]
struct SsrfSafeDnsResolver {
    policy: DnsAccessPolicy,
}

impl SsrfSafeDnsResolver {
    fn new(policy: DnsAccessPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfSafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        let host = normalize_host(name.as_str());
        Box::pin(async move {
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| io::Error::other(format!("failed to resolve webhook host: {e}")))?
                .collect();

            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("webhook host '{host}' resolved to no addresses"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            for addr in &resolved {
                let ip = addr.ip();
                if is_blocked_ip(ip, policy.allow_loopback()) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("blocked webhook resolved IP {ip} for host '{host}'"),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                if policy.require_loopback() && !is_loopback_ip(ip) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "plaintext http webhook is only permitted for loopback targets, got {ip}"
                        ),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct WebhookClientKey {
    policy: DnsAccessPolicy,
    connect_timeout: Duration,
}

type WebhookClientCacheEntries = HashMap<WebhookClientKey, (Instant, reqwest::Client)>;

struct WebhookClientCache {
    entries: Mutex<WebhookClientCacheEntries>,
    max_entries: usize,
    ttl: Duration,
}

impl WebhookClientCache {
    fn new() -> Self {
        Self::with_limits(WEBHOOK_CLIENT_CACHE_CAPACITY, WEBHOOK_CLIENT_CACHE_TTL)
    }

    fn with_limits(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::with_capacity(max_entries)),
            max_entries,
            ttl,
        }
    }

    fn get_or_try_insert<F>(
        &self,
        key: WebhookClientKey,
        build: F,
    ) -> Result<reqwest::Client, RecurrencyError>
    where
        F: FnOnce(&WebhookClientKey) -> Result<reqwest::Client, RecurrencyError>,
    {
        self.get_or_try_insert_at(key, Instant::now(), build)
    }

    fn get_or_try_insert_at<F>(
        &self,
        key: WebhookClientKey,
        now: Instant,
        build: F,
    ) -> Result<reqwest::Client, RecurrencyError>
    where
        F: FnOnce(&WebhookClientKey) -> Result<reqwest::Client, RecurrencyError>,
    {
        {
            let mut guard = self.lock_entries()?;
            if let Some((inserted_at, client)) = guard.get(&key) {
                if now.saturating_duration_since(*inserted_at) < self.ttl {
                    return Ok(client.clone());
                }
                guard.remove(&key);
            }
        }

        let client = build(&key)?;

        let mut guard = self.lock_entries()?;
        guard.retain(|_, (inserted_at, _)| now.saturating_duration_since(*inserted_at) < self.ttl);

        if let Some((_, existing)) = guard.get(&key) {
            return Ok(existing.clone());
        }

        if self.max_entries == 0 {
            return Ok(client);
        }

        while guard.len() >= self.max_entries {
            let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (inserted_at, _))| *inserted_at)
                .map(|(k, _)| *k)
            else {
                break;
            };
            guard.remove(&oldest_key);
        }

        guard.insert(key, (now, client.clone()));
        Ok(client)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock_entries()
            .expect("webhook client cache mutex poisoned in test")
            .len()
    }

    fn lock_entries(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, WebhookClientCacheEntries>, RecurrencyError> {
        match self.entries.lock() {
            Ok(guard) => Ok(guard),
            Err(_) => {
                tracing::error!("iguard webhook client cache mutex poisoned; failing closed");
                Err(RecurrencyError::Transport(
                    "FAIL_CLOSED: iguard webhook client cache mutex poisoned".into(),
                ))
            }
        }
    }
}

async fn read_bounded_webhook_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, RecurrencyError> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(RecurrencyError::Transport(format!(
                "FAIL_CLOSED: webhook response body exceeds limit of {max_bytes} bytes (content-length: {len})"
            )));
        }
    }

    let initial_cap = response
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes))
        .unwrap_or(0);
    let mut body = Vec::with_capacity(initial_cap);

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| RecurrencyError::Transport(e.to_string()))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(RecurrencyError::Transport(format!(
                "FAIL_CLOSED: webhook response body exceeds limit of {max_bytes} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }

    Ok(body)
}

fn build_webhook_client(key: &WebhookClientKey) -> Result<reqwest::Client, RecurrencyError> {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(key.connect_timeout)
        .dns_resolver(Arc::new(SsrfSafeDnsResolver::new(key.policy)))
        .build()
        .map_err(|e| RecurrencyError::Transport(e.to_string()))
}

struct ValidatedWebhookUrl {
    url: reqwest::Url,
    policy: DnsAccessPolicy,
}

fn validate_webhook_url(
    url: &str,
    config: &IguardWebhookConfig,
) -> Result<ValidatedWebhookUrl, RecurrencyError> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| RecurrencyError::Transport(format!("invalid webhook URL: {e}")))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RecurrencyError::Transport(
            "webhook URL must not contain embedded credentials".into(),
        ));
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| RecurrencyError::Transport("webhook URL is missing a host".into()))?;
    let normalized_host = normalize_host(raw_host);
    let allowlisted_loopback = config.is_allowlisted_loopback_host(&normalized_host);

    let policy = match parsed.scheme() {
        "https" if allowlisted_loopback => DnsAccessPolicy::PublicOrLoopback,
        "https" => DnsAccessPolicy::PublicOnly,
        "http" if allowlisted_loopback => DnsAccessPolicy::LoopbackOnly,
        scheme => {
            return Err(RecurrencyError::Transport(format!(
                "blocked webhook URL scheme '{scheme}'"
            )));
        }
    };

    if parsed.port_or_known_default().is_none() {
        return Err(RecurrencyError::Transport(
            "webhook URL is missing a port".into(),
        ));
    }

    if let Ok(ip) = normalized_host.parse::<IpAddr>() {
        if is_blocked_ip(ip, policy.allow_loopback()) {
            return Err(RecurrencyError::Transport(format!(
                "blocked webhook target IP {ip}"
            )));
        }
        if policy.require_loopback() && !is_loopback_ip(ip) {
            return Err(RecurrencyError::Transport(format!(
                "plaintext http webhook is only permitted for loopback targets, got {ip}"
            )));
        }
    }

    Ok(ValidatedWebhookUrl {
        url: parsed,
        policy,
    })
}

/// Alert raised by the iGuard webhook protocol.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IguardAlert {
    /// Alert severity level.
    pub level: String,
    /// Human-readable message.
    pub message: String,
    /// iGuard confidence in the underlying perception.
    pub confidence: f64,
    /// Identifier of the offending action.
    pub action_id: String,
    /// Regime the kernel is moving the substrate to.
    pub regime: ArousalRegime,
}

/// Response of an iGuard webhook endpoint.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct IguardResponse {
    /// Whether the alert was accepted.
    pub accepted: bool,
    /// Confidence at the time of the response.
    pub confidence: f64,
    /// Regime the kernel decided on.
    pub regime: ArousalRegime,
}

/// The iGuard safety interlock.
#[derive(Clone)]
pub struct MissionSafetyKernel {
    daemon: Arc<TemporalStateDaemon>,
    /// Confidence at/above which a perception is fully trusted.
    confidence_high: f64,
    /// Confidence below which a perception forces `Coma`.
    confidence_low: f64,
    /// Bounded TTL cache of `reqwest::Client` instances keyed by
    /// `(DnsAccessPolicy, connect_timeout)`.
    webhook_clients: Arc<WebhookClientCache>,
}

impl MissionSafetyKernel {
    /// Kernel over the shared daemon with iGuard bounds `0.8` / `0.5`.
    pub fn new(daemon: Arc<TemporalStateDaemon>) -> Self {
        Self::with_confidence(daemon, 0.8, 0.5)
    }

    /// Kernel with explicit confidence bounds.
    pub fn with_confidence(
        daemon: Arc<TemporalStateDaemon>,
        confidence_high: f64,
        confidence_low: f64,
    ) -> Self {
        Self {
            daemon,
            confidence_high,
            confidence_low,
            webhook_clients: Arc::new(WebhookClientCache::new()),
        }
    }

    /// The shared temporal daemon.
    pub fn daemon(&self) -> &TemporalStateDaemon {
        &self.daemon
    }

    /// **v0.4.3 fix:** record the cycle before any regime change.
    pub fn record_cycle(&self, perception: &Perception) -> TemporalRecord {
        self.daemon.record_cycle(perception)
    }

    /// Switch regime on the shared daemon.
    pub fn set_regime(&self, regime: ArousalRegime) -> ArousalRegime {
        self.daemon.set_regime(regime)
    }

    /// Confidence iGuard places in a perception, `[0, 1]`.
    ///
    /// Weighted from perceived integrity and latency pressure:
    /// `0.7·integrity + 0.3·(1 − latency/2s)`.
    pub fn confidence(&self, perception: &Perception) -> f64 {
        let integrity = perception.integrity.clamp(0.0, 1.0);
        let latency_penalty = (perception.latency_ms as f64 / 2000.0).min(1.0);
        (0.7 * integrity + 0.3 * (1.0 - latency_penalty)).clamp(0.0, 1.0)
    }
}

/// Grade of a perception under the iGuard confidence bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IguardGrade {
    /// `confidence >= high` — fully trusted.
    Trusted,
    /// `high > confidence >= low` — partial detection.
    Partial,
    /// `confidence < low` — hostile, must force `Coma`.
    Hostile,
}

impl MissionSafetyKernel {
    /// Grade a perception under the iGuard confidence bounds.
    pub fn grade(&self, perception: &Perception) -> IguardGrade {
        let confidence = self.confidence(perception);
        if confidence >= self.confidence_high {
            IguardGrade::Trusted
        } else if confidence >= self.confidence_low {
            IguardGrade::Partial
        } else {
            IguardGrade::Hostile
        }
    }

    /// Grade a perception.
    ///
    /// * `Trusted` — fully trusted, current regime kept;
    /// * `Partial` — partial detection, `Alert` kept;
    /// * `Hostile` — record the cycle, force `Coma`.
    pub fn assess(&self, perception: &Perception) -> IguardResponse {
        let confidence = self.confidence(perception);
        match self.grade(perception) {
            IguardGrade::Hostile => {
                self.enforce_coma(perception);
                IguardResponse {
                    accepted: true,
                    confidence,
                    regime: ArousalRegime::Coma,
                }
            }
            _ => IguardResponse {
                accepted: true,
                confidence,
                regime: self.daemon.regime(),
            },
        }
    }

    /// Record the failing cycle *then* force `Coma` — the exact v0.4.3
    /// sequence. Returns the recorded cycle.
    pub fn enforce_coma(&self, perception: &Perception) -> TemporalRecord {
        let record = self.daemon.record_cycle(perception);
        self.daemon.set_regime(ArousalRegime::Coma);
        record
    }

    /// Deliver an alert to an authenticated iGuard webhook endpoint over HTTP(S).
    ///
    /// Validates the URL scheme and resolved IP addresses against SSRF blocklists,
    /// pins resolved addresses to prevent DNS rebinding, disables HTTP redirects,
    /// enforces bounded connect/request timeouts, and attaches
    /// `Authorization: Bearer <secret>`.
    pub async fn notify_webhook(
        &self,
        url: &str,
        alert: IguardAlert,
        config: &IguardWebhookConfig,
    ) -> Result<IguardResponse, RecurrencyError> {
        if config.shared_secret.trim().is_empty() {
            return Err(RecurrencyError::Transport(
                "iGuard webhook shared secret must not be empty".into(),
            ));
        }

        let validated = validate_webhook_url(url, config)?;
        let client_key = WebhookClientKey {
            policy: validated.policy,
            connect_timeout: config.connect_timeout,
        };
        let client = self
            .webhook_clients
            .get_or_try_insert(client_key, build_webhook_client)?;

        let response = client
            .post(validated.url)
            .timeout(config.request_timeout)
            .bearer_auth(&config.shared_secret)
            .json(&alert)
            .send()
            .await
            .map_err(|e| RecurrencyError::Transport(e.to_string()))?;

        if !response.status().is_success() {
            return Err(RecurrencyError::Transport(format!(
                "webhook returned HTTP {}",
                response.status()
            )));
        }

        let body = read_bounded_webhook_body(response, MAX_WEBHOOK_RESPONSE_BYTES).await?;
        serde_json::from_slice::<IguardResponse>(&body)
            .map_err(|e| RecurrencyError::Transport(e.to_string()))
    }
}

/// Axum-based iGuard webhook endpoint.
///
/// Serves `POST /iguard`, authenticating `Authorization: Bearer <secret>` in
/// constant time before parsing the payload, storing the most recent alert, and
/// answering with an [`IguardResponse`]. The listener itself never changes the
/// regime — the decision stays in the kernel.
pub struct IguardWebhookListener {
    addr: SocketAddr,
    last: Arc<Mutex<Option<IguardAlert>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl IguardWebhookListener {
    /// Bind and spawn the authenticated endpoint on the given address.
    pub async fn bind(
        addr: SocketAddr,
        config: IguardWebhookConfig,
    ) -> Result<Self, RecurrencyError> {
        if config.shared_secret.trim().is_empty() {
            return Err(RecurrencyError::Transport(
                "iGuard webhook shared secret must not be empty".into(),
            ));
        }

        let expected_secret = Arc::new(config.shared_secret);
        let last: Arc<Mutex<Option<IguardAlert>>> = Arc::new(Mutex::new(None));
        let state = last.clone();

        let app = Router::new()
            .route(
                "/iguard",
                post(move |Json(alert): Json<IguardAlert>| {
                    let state = state.clone();
                    async move {
                        match state.lock() {
                            Ok(mut guard) => *guard = Some(alert),
                            Err(poisoned) => {
                                tracing::error!("iguard listener mutex poisoned; recovering");
                                *poisoned.into_inner() = Some(alert);
                            }
                        }
                        Json(IguardResponse {
                            accepted: true,
                            confidence: 1.0,
                            regime: ArousalRegime::Coma,
                        })
                    }
                }),
            )
            .route_layer(middleware::from_fn(move |req: Request, next: Next| {
                let expected = expected_secret.clone();
                async move {
                    if !verify_bearer_header(req.headers(), &expected) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    next.run(req).await
                }
            }));

        let listener = tokio::net::TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self { addr, last, handle })
    }

    /// Address the endpoint is bound to.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The most recently received alert, if any.
    pub fn last_alert(&self) -> Option<IguardAlert> {
        match self.last.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => {
                tracing::error!("iguard listener mutex poisoned; recovering");
                poisoned.into_inner().clone()
            }
        }
    }
}

impl Drop for IguardWebhookListener {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::perception::ActionId;

    fn perception(integrity: f64, latency_ms: u64) -> Perception {
        Perception {
            action_id: ActionId("probe".into()),
            delta: vec![0.5; 8],
            latency_ms,
            integrity,
            capture_timestamp_ns: None,
            sensor_timestamps_ns: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn healthy_perception_is_fully_trusted() {
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let r = k.assess(&perception(1.0, 120));
        assert!(r.confidence >= k.confidence_high);
        assert_eq!(r.regime, ArousalRegime::Alert);
        assert_eq!(k.daemon().regime(), ArousalRegime::Alert);
    }

    #[test]
    fn partial_detection_keeps_alert() {
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        // confidence ≈ 0.775 → in the (0.5, 0.8) band.
        let r = k.assess(&perception(0.7, 100));
        assert!(r.confidence < k.confidence_high);
        assert!(r.confidence >= k.confidence_low);
        assert_eq!(r.regime, ArousalRegime::Alert);
        assert_eq!(k.daemon().regime(), ArousalRegime::Alert);
    }

    #[test]
    fn hostile_perception_forces_coma_and_records_the_cycle() {
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let r = k.assess(&perception(0.0, 900));
        assert!(r.confidence < k.confidence_low);
        assert_eq!(r.regime, ArousalRegime::Coma);
        assert_eq!(k.daemon().regime(), ArousalRegime::Coma);
        let integrity = k.daemon().current_integrity();
        assert!(
            integrity.success_rate < 1.0,
            "v0.4.3: cycle must be recorded"
        );
        assert!(integrity.open_loops >= 1);
    }

    fn sample_alert() -> IguardAlert {
        IguardAlert {
            level: "IMMEDIATE".into(),
            message: "hostile perception".into(),
            confidence: 0.1,
            action_id: "probe".into(),
            regime: ArousalRegime::Coma,
        }
    }

    fn loopback_config(secret: &str) -> IguardWebhookConfig {
        IguardWebhookConfig::new(secret)
            .expect("valid secret")
            .with_loopback_allowlist(["127.0.0.1"])
    }

    #[test]
    fn empty_secret_is_rejected() {
        assert!(matches!(
            IguardWebhookConfig::new(""),
            Err(RecurrencyError::Transport(_))
        ));
        assert!(matches!(
            IguardWebhookConfig::new("   "),
            Err(RecurrencyError::Transport(_))
        ));
    }

    #[tokio::test]
    async fn webhook_receives_the_alert() {
        let config = loopback_config("test-iguard-secret");
        let listener = IguardWebhookListener::bind("127.0.0.1:0".parse().unwrap(), config.clone())
            .await
            .expect("bind");
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let alert = sample_alert();
        let url = format!("http://{}/iguard", listener.addr());
        let resp = k
            .notify_webhook(&url, alert, &config)
            .await
            .expect("notify");
        assert!(resp.accepted);
        assert_eq!(listener.last_alert().expect("received").action_id, "probe");
    }

    #[tokio::test]
    async fn webhook_rejects_missing_or_wrong_credentials_with_401() {
        let server_config = loopback_config("correct-secret");
        let listener = IguardWebhookListener::bind("127.0.0.1:0".parse().unwrap(), server_config)
            .await
            .expect("bind");
        let url = format!("http://{}/iguard", listener.addr());
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("build test client");

        // Missing Authorization header (even with malformed JSON -> auth runs before JSON parsing).
        let missing = client
            .post(&url)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{not-valid-json")
            .send()
            .await
            .expect("send missing auth");
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert!(listener.last_alert().is_none());

        // Wrong Bearer token.
        let wrong = client
            .post(&url)
            .bearer_auth("wrong-secret")
            .json(&sample_alert())
            .send()
            .await
            .expect("send wrong auth");
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
        assert!(listener.last_alert().is_none());

        // Non-Bearer Authorization scheme.
        let wrong_scheme = client
            .post(&url)
            .header(header::AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .json(&sample_alert())
            .send()
            .await
            .expect("send wrong scheme");
        assert_eq!(wrong_scheme.status(), StatusCode::UNAUTHORIZED);
        assert!(listener.last_alert().is_none());

        // notify_webhook with wrong secret surfaces RecurrencyError::Transport.
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let wrong_config = loopback_config("wrong-secret");
        let err = k
            .notify_webhook(&url, sample_alert(), &wrong_config)
            .await
            .expect_err("wrong secret must fail");
        assert!(matches!(err, RecurrencyError::Transport(msg) if msg.contains("401")));
        assert!(listener.last_alert().is_none());
    }

    #[tokio::test]
    async fn notify_webhook_blocks_disallowed_schemes_and_private_ips() {
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let strict_config = IguardWebhookConfig::new("test-secret").expect("valid secret");

        let blocked_urls = [
            "http://example.com/iguard",
            "file:///etc/passwd",
            "ftp://example.com/iguard",
            "https://user:pass@example.com/iguard",
            "https://127.0.0.1/iguard",
            "http://127.0.0.1:8080/iguard",
            "https://[::1]/iguard",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/iguard",
            "https://10.0.0.1/iguard",
            "https://172.16.0.1/iguard",
            "https://192.168.1.1/iguard",
            "https://[fc00::1]/iguard",
            "https://[fd12:3456::1]/iguard",
            "https://0.0.0.0/iguard",
            "https://[::]/iguard",
            "https://[::ffff:169.254.169.254]/iguard",
            "https://[::ffff:127.0.0.1]/iguard",
        ];

        for url in blocked_urls {
            let err = k
                .notify_webhook(url, sample_alert(), &strict_config)
                .await
                .unwrap_err();
            assert!(
                matches!(err, RecurrencyError::Transport(_)),
                "expected Transport error for {url}, got {err:?}"
            );
        }

        // Even with a loopback allowlist, non-loopback private/metadata targets remain blocked.
        let allowlisted = IguardWebhookConfig::new("test-secret")
            .expect("valid secret")
            .with_loopback_allowlist(["127.0.0.1", "169.254.169.254"]);
        let err = k
            .notify_webhook(
                "http://169.254.169.254/latest/meta-data/",
                sample_alert(),
                &allowlisted,
            )
            .await
            .expect_err("metadata IP must remain blocked even if added to loopback allowlist");
        assert!(matches!(err, RecurrencyError::Transport(_)));
    }

    #[tokio::test]
    async fn notify_webhook_does_not_follow_redirects() {
        let redirect_app = Router::new().route(
            "/redirect",
            post(|| async {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, "https://example.com")],
                )
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind redirect server");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, redirect_app).await;
        });

        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let config = loopback_config("test-secret");
        let url = format!("http://{addr}/redirect");
        let err = k
            .notify_webhook(&url, sample_alert(), &config)
            .await
            .expect_err("redirect must not be followed");
        assert!(matches!(err, RecurrencyError::Transport(msg) if msg.contains("302")));

        handle.abort();
    }

    #[test]
    fn webhook_client_cache_reuses_client_on_hit_and_misses_on_key_change() {
        let cache = WebhookClientCache::new();
        let t0 = Instant::now();
        let mut builds = 0usize;

        let key1 = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_secs(5),
        };

        let _ = cache
            .get_or_try_insert_at(key1, t0, |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("initial build");
        assert_eq!(builds, 1);
        assert_eq!(cache.len(), 1);

        let _ = cache
            .get_or_try_insert_at(key1, t0 + Duration::from_secs(10), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("cache hit");
        assert_eq!(builds, 1, "cache hit must not rebuild reqwest::Client");
        assert_eq!(cache.len(), 1);

        // Different timeout must miss and build a distinct client.
        let key_different_timeout = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_secs(2),
        };
        let _ = cache
            .get_or_try_insert_at(key_different_timeout, t0 + Duration::from_secs(11), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("timeout miss build");
        assert_eq!(builds, 2);
        assert_eq!(cache.len(), 2);

        // Different DNS access policy must miss and build a distinct client.
        let key_different_policy = WebhookClientKey {
            policy: DnsAccessPolicy::LoopbackOnly,
            connect_timeout: Duration::from_secs(5),
        };
        let _ = cache
            .get_or_try_insert_at(key_different_policy, t0 + Duration::from_secs(12), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("policy miss build");
        assert_eq!(builds, 3);
        assert_eq!(cache.len(), 3);

        // Exercise default Instant::now() entry point as well.
        let live_cache = WebhookClientCache::new();
        let mut live_builds = 0usize;
        let live_key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOrLoopback,
            connect_timeout: Duration::from_secs(5),
        };
        let _ = live_cache
            .get_or_try_insert(live_key, |k| {
                live_builds += 1;
                build_webhook_client(k)
            })
            .expect("live initial build");
        let _ = live_cache
            .get_or_try_insert(live_key, |k| {
                live_builds += 1;
                build_webhook_client(k)
            })
            .expect("live cache hit");
        assert_eq!(live_builds, 1);
    }

    #[test]
    fn webhook_client_cache_evicts_oldest_when_bounded_capacity_reached() {
        let cache = WebhookClientCache::new();
        let t0 = Instant::now();
        let mut builds = 0usize;

        for i in 0..WEBHOOK_CLIENT_CACHE_CAPACITY {
            let key = WebhookClientKey {
                policy: DnsAccessPolicy::PublicOnly,
                connect_timeout: Duration::from_millis((i + 1) as u64),
            };
            let _ = cache
                .get_or_try_insert_at(key, t0 + Duration::from_millis(i as u64), |k| {
                    builds += 1;
                    build_webhook_client(k)
                })
                .expect("insert within capacity");
        }
        assert_eq!(cache.len(), WEBHOOK_CLIENT_CACHE_CAPACITY);
        assert_eq!(builds, WEBHOOK_CLIENT_CACHE_CAPACITY);

        // Inserting one more entry must evict the oldest (1ms) and stay bounded at 16.
        let overflow_key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_millis(999),
        };
        let _ = cache
            .get_or_try_insert_at(overflow_key, t0 + Duration::from_millis(100), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("overflow insert");
        assert_eq!(cache.len(), WEBHOOK_CLIENT_CACHE_CAPACITY);
        assert_eq!(builds, WEBHOOK_CLIENT_CACHE_CAPACITY + 1);

        // Second entry (2ms, not oldest) must still be cached.
        let entry1_key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_millis(2),
        };
        let _ = cache
            .get_or_try_insert_at(entry1_key, t0 + Duration::from_millis(101), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("entry-1 hit");
        assert_eq!(builds, WEBHOOK_CLIENT_CACHE_CAPACITY + 1);

        // First entry (1ms, oldest) was evicted, so requesting it again must rebuild.
        let entry0_key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_millis(1),
        };
        let _ = cache
            .get_or_try_insert_at(entry0_key, t0 + Duration::from_millis(102), |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("entry-0 rebuild after eviction");
        assert_eq!(builds, WEBHOOK_CLIENT_CACHE_CAPACITY + 2);
        assert_eq!(cache.len(), WEBHOOK_CLIENT_CACHE_CAPACITY);
    }

    #[test]
    fn webhook_client_cache_expires_entries_after_ttl() {
        let cache = WebhookClientCache::new();
        let t0 = Instant::now();
        let mut builds = 0usize;
        let key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_secs(5),
        };

        let _ = cache
            .get_or_try_insert_at(key, t0, |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("initial insert");
        assert_eq!(builds, 1);

        // Still fresh just before 60s TTL.
        let _ = cache
            .get_or_try_insert_at(
                key,
                t0 + WEBHOOK_CLIENT_CACHE_TTL - Duration::from_secs(1),
                |k| {
                    builds += 1;
                    build_webhook_client(k)
                },
            )
            .expect("hit before ttl");
        assert_eq!(builds, 1);

        // Expired at TTL boundary: must rebuild.
        let _ = cache
            .get_or_try_insert_at(key, t0 + WEBHOOK_CLIENT_CACHE_TTL, |k| {
                builds += 1;
                build_webhook_client(k)
            })
            .expect("rebuild after ttl");
        assert_eq!(builds, 2);
        assert_eq!(cache.len(), 1);

        // Build errors must not poison or populate the cache.
        let err_key = WebhookClientKey {
            policy: DnsAccessPolicy::LoopbackOnly,
            connect_timeout: Duration::from_secs(1),
        };
        let err = cache
            .get_or_try_insert_at(err_key, t0 + WEBHOOK_CLIENT_CACHE_TTL, |_| {
                Err(RecurrencyError::Transport("simulated build error".into()))
            })
            .expect_err("build failure must propagate");
        assert!(matches!(err, RecurrencyError::Transport(_)));
        assert_eq!(cache.len(), 1);
    }

    #[tokio::test]
    async fn notify_webhook_reuses_cached_client_across_alert_burst() {
        let config = loopback_config("burst-iguard-secret");
        let listener = IguardWebhookListener::bind("127.0.0.1:0".parse().unwrap(), config.clone())
            .await
            .expect("bind");
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let url = format!("http://{}/iguard", listener.addr());

        for i in 0..3 {
            let mut alert = sample_alert();
            alert.action_id = format!("burst-{i}");
            let resp = k
                .notify_webhook(&url, alert, &config)
                .await
                .expect("burst notify");
            assert!(resp.accepted);
        }
        assert_eq!(k.webhook_clients.len(), 1);
        assert_eq!(
            listener.last_alert().expect("received").action_id,
            "burst-2"
        );

        // Changing connect timeout must allocate a distinct cache entry.
        let alt_config = config
            .with_timeouts(Duration::from_secs(2), Duration::from_secs(4))
            .expect("valid timeouts");
        let resp = k
            .notify_webhook(&url, sample_alert(), &alt_config)
            .await
            .expect("alt timeout notify");
        assert!(resp.accepted);
        assert_eq!(k.webhook_clients.len(), 2);
    }

    #[tokio::test]
    async fn notify_webhook_reuses_http_client_and_preserves_ssrf_blocks() {
        use std::collections::HashSet;
        use std::str::FromStr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::extract::ConnectInfo;

        let peers: Arc<Mutex<HashSet<SocketAddr>>> = Arc::new(Mutex::new(HashSet::new()));
        let hits = Arc::new(AtomicUsize::new(0));
        let peers_route = peers.clone();
        let hits_route = hits.clone();
        let expected_secret = Arc::new("reuse-secret".to_string());

        let app = Router::new()
            .route(
                "/iguard",
                post(
                    move |ConnectInfo(peer): ConnectInfo<SocketAddr>,
                          Json(_alert): Json<IguardAlert>| {
                        let peers_route = peers_route.clone();
                        let hits_route = hits_route.clone();
                        async move {
                            peers_route.lock().expect("peers lock").insert(peer);
                            hits_route.fetch_add(1, Ordering::SeqCst);
                            Json(IguardResponse {
                                accepted: true,
                                confidence: 1.0,
                                regime: ArousalRegime::Coma,
                            })
                        }
                    },
                ),
            )
            .route(
                "/redirect",
                post(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "https://example.com")],
                    )
                }),
            )
            .route_layer(middleware::from_fn(move |req: Request, next: Next| {
                let expected = expected_secret.clone();
                async move {
                    if !verify_bearer_header(req.headers(), &expected) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    next.run(req).await
                }
            }));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind keep-alive server");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);
        let config = loopback_config("reuse-secret");
        let url = format!("http://{addr}/iguard");

        for i in 0..3 {
            let mut alert = sample_alert();
            alert.action_id = format!("probe-{i}");
            let resp = k
                .notify_webhook(&url, alert, &config)
                .await
                .expect("sequential alert delivery");
            assert!(resp.accepted);
        }

        assert_eq!(hits.load(Ordering::SeqCst), 3);
        let distinct_peers = peers.lock().expect("peers lock").len();
        assert_eq!(
            distinct_peers, 1,
            "shared reqwest::Client must reuse the TCP keep-alive socket across alerts"
        );

        // Bloqueio DNS anti-SSRF diretamente no SsrfSafeDnsResolver.
        let strict_resolver = SsrfSafeDnsResolver::new(DnsAccessPolicy::PublicOnly);
        let localhost_name = Name::from_str("localhost").expect("valid DNS name");
        let dns_err = strict_resolver
            .resolve(localhost_name)
            .await
            .err()
            .expect("PublicOnly resolver must reject localhost");
        assert!(
            dns_err.to_string().contains("blocked webhook resolved IP"),
            "unexpected DNS error: {dns_err}"
        );

        let loopback_resolver = SsrfSafeDnsResolver::new(DnsAccessPolicy::LoopbackOnly);
        let localhost_name = Name::from_str("localhost").expect("valid DNS name");
        let resolved_addrs: Vec<SocketAddr> = loopback_resolver
            .resolve(localhost_name)
            .await
            .expect("LoopbackOnly resolver must permit localhost")
            .collect();
        assert!(!resolved_addrs.is_empty());
        assert!(resolved_addrs.iter().all(|a| is_loopback_ip(a.ip())));

        let https_loopback_resolver = SsrfSafeDnsResolver::new(DnsAccessPolicy::PublicOrLoopback);
        let localhost_name = Name::from_str("localhost").expect("valid DNS name");
        let resolved_addrs: Vec<SocketAddr> = https_loopback_resolver
            .resolve(localhost_name)
            .await
            .expect("PublicOrLoopback resolver must permit localhost")
            .collect();
        assert!(!resolved_addrs.is_empty());
        assert!(resolved_addrs.iter().all(|a| is_loopback_ip(a.ip())));

        // Bloqueios SSRF e redirect permanecem íntegros ponta a ponta.
        let strict_config = IguardWebhookConfig::new("reuse-secret").expect("valid secret");
        for blocked in [
            url.as_str(),
            "https://localhost/iguard",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/iguard",
        ] {
            let err = k
                .notify_webhook(blocked, sample_alert(), &strict_config)
                .await
                .expect_err("SSRF target must remain blocked");
            assert!(matches!(err, RecurrencyError::Transport(_)));
        }

        let redirect_url = format!("http://{addr}/redirect");
        let err = k
            .notify_webhook(&redirect_url, sample_alert(), &config)
            .await
            .expect_err("redirect must remain blocked");
        assert!(matches!(err, RecurrencyError::Transport(msg) if msg.contains("302")));

        handle.abort();
    }

    struct EnvProxyGuard {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl EnvProxyGuard {
        fn set(proxy_url: &str) -> Self {
            const KEYS: [&str; 8] = [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "NO_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
                "no_proxy",
            ];
            let saved = KEYS
                .iter()
                .map(|&key| (key, std::env::var_os(key)))
                .collect();
            for key in [
                "HTTP_PROXY",
                "HTTPS_PROXY",
                "ALL_PROXY",
                "http_proxy",
                "https_proxy",
                "all_proxy",
            ] {
                std::env::set_var(key, proxy_url);
            }
            for key in ["NO_PROXY", "no_proxy"] {
                std::env::remove_var(key);
            }
            Self { saved }
        }
    }

    impl Drop for EnvProxyGuard {
        fn drop(&mut self) {
            for (key, value) in &self.saved {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[tokio::test]
    async fn notify_webhook_ignores_env_proxy_and_enforces_bounded_body() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let proxy_hits = Arc::new(AtomicUsize::new(0));
        let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy captor");
        let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
        let proxy_hits_task = proxy_hits.clone();
        let proxy_handle = tokio::spawn(async move {
            while let Ok((mut socket, _)) = proxy_listener.accept().await {
                proxy_hits_task.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let _env_guard = EnvProxyGuard::set(&format!("http://{proxy_addr}"));

        let config = loopback_config("proxy-test-secret");
        let listener = IguardWebhookListener::bind("127.0.0.1:0".parse().unwrap(), config.clone())
            .await
            .expect("bind iguard listener");
        let d = Arc::new(TemporalStateDaemon::new(ArousalRegime::Alert));
        let k = MissionSafetyKernel::new(d);

        // 1. Valid loopback target must succeed directly without touching HTTP_PROXY.
        let valid_url = format!("http://{}/iguard", listener.addr());
        let resp = k
            .notify_webhook(&valid_url, sample_alert(), &config)
            .await
            .expect("valid webhook must ignore HTTP_PROXY and succeed");
        assert!(resp.accepted);
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "build_webhook_client must ignore HTTP_PROXY/HTTPS_PROXY/ALL_PROXY"
        );

        // 2. Blocked SSRF target must fail in SsrfSafeDnsResolver without touching HTTP_PROXY.
        let strict_config = IguardWebhookConfig::new("proxy-test-secret").expect("valid secret");
        let ssrf_err = k
            .notify_webhook("https://localhost/iguard", sample_alert(), &strict_config)
            .await
            .expect_err("localhost must remain blocked under PublicOnly");
        assert!(matches!(ssrf_err, RecurrencyError::Transport(_)));
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "SSRF-blocked request must never reach env proxy"
        );

        // 3. Oversized Content-Length response (> MAX_WEBHOOK_RESPONSE_BYTES) must fail closed.
        let oversized_json = format!(
            "{{\"accepted\":true,\"confidence\":1.0,\"regime\":\"Coma\"{}{}",
            " ".repeat(MAX_WEBHOOK_RESPONSE_BYTES + 1024),
            "}"
        );
        let oversized_body = oversized_json.clone();
        let oversized_app = Router::new().route(
            "/oversized",
            post(move || {
                let body = oversized_body.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(header::CONTENT_TYPE, "application/json")],
                        body,
                    )
                }
            }),
        );
        let oversized_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind oversized server");
        let oversized_addr = oversized_listener.local_addr().expect("oversized addr");
        let oversized_handle = tokio::spawn(async move {
            let _ = axum::serve(oversized_listener, oversized_app).await;
        });

        let oversized_url = format!("http://{oversized_addr}/oversized");
        let err = k
            .notify_webhook(&oversized_url, sample_alert(), &config)
            .await
            .expect_err("oversized Content-Length webhook body must fail closed");
        assert!(
            matches!(err, RecurrencyError::Transport(ref msg) if msg.contains("limit") || msg.contains("exceeds")),
            "expected bounded body Transport error, got: {err:?}"
        );

        // 4. Oversized chunked response (no Content-Length) must also fail closed.
        let chunked_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind chunked server");
        let chunked_addr = chunked_listener.local_addr().expect("chunked addr");
        let chunked_payload = oversized_json.into_bytes();
        let chunked_handle = tokio::spawn(async move {
            if let Ok((mut socket, _)) = chunked_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = socket.read(&mut req_buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n",
                    )
                    .await;
                for chunk in chunked_payload.chunks(8192) {
                    let header = format!("{:x}\r\n", chunk.len());
                    if socket.write_all(header.as_bytes()).await.is_err()
                        || socket.write_all(chunk).await.is_err()
                        || socket.write_all(b"\r\n").await.is_err()
                    {
                        break;
                    }
                }
                let _ = socket.write_all(b"0\r\n\r\n").await;
            }
        });

        let chunked_url = format!("http://{chunked_addr}/chunked");
        let chunked_err = k
            .notify_webhook(&chunked_url, sample_alert(), &config)
            .await
            .expect_err("oversized chunked webhook body must fail closed");
        assert!(
            matches!(chunked_err, RecurrencyError::Transport(ref msg) if msg.contains("limit") || msg.contains("exceeds")),
            "expected bounded chunked body Transport error, got: {chunked_err:?}"
        );

        chunked_handle.abort();
        oversized_handle.abort();
        proxy_handle.abort();
    }

    #[test]
    fn webhook_client_cache_fails_closed_on_poisoned_mutex() {
        let cache = Arc::new(WebhookClientCache::new());
        let cache_for_panic = cache.clone();
        let join = std::thread::spawn(move || {
            let _guard = cache_for_panic.entries.lock().expect("lock before poison");
            panic!("intentional poison for fail-closed test");
        });
        assert!(join.join().is_err(), "poisoning thread must panic");

        let key = WebhookClientKey {
            policy: DnsAccessPolicy::PublicOnly,
            connect_timeout: Duration::from_secs(5),
        };
        let err = cache
            .get_or_try_insert(key, build_webhook_client)
            .expect_err("poisoned webhook client cache mutex must fail closed");
        assert!(
            matches!(err, RecurrencyError::Transport(ref msg) if msg.contains("FAIL_CLOSED") && msg.contains("poisoned")),
            "expected FAIL_CLOSED poisoned Transport error, got: {err:?}"
        );
    }
}
