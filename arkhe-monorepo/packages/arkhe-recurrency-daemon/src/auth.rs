//! Transport security (TLS / mTLS) and role-based gRPC authentication for
//! `arkhe-recurrency-daemon`.
//!
//! Supported authentication mechanisms:
//! 1. **mTLS client certificates** — verified by tonic's `ServerTlsConfig`
//!    against `RECURRENCY_TLS_CLIENT_CA_PATH`, then mapped from leaf X.509
//!    Subject Common Name (CN) or DNS/URI SAN to a [`PrincipalRole`].
//! 2. **Bearer tokens** — `authorization: Bearer <token>` metadata validated
//!    using constant-time comparison (`subtle::ConstantTimeEq`).
//!
//! No default secrets or certificates are hardcoded anywhere in this module.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use subtle::ConstantTimeEq;
use tonic::metadata::MetadataValue;
use tonic::service::interceptor::InterceptedService;
use tonic::service::Interceptor;
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, ServerTlsConfig,
};
use tonic::{Request, Status};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::proto::recurrency_service_client::RecurrencyServiceClient;

/// Default loopback bind address for `arkhe-recurrency-daemon`.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:50051";

/// Authorization roles for the 491-AGI-CORTEX recurrency control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrincipalRole {
    /// Full control-plane authority (`safe-core`): may invoke `SetRegime`,
    /// `WatchTickets`, and `ProcessStimulus` (including regime overrides).
    SafeCore,
    /// Stimulus producer (`lobo-frontal`): may only invoke `ProcessStimulus`
    /// with `regime == AROUSAL_UNSPECIFIED`.
    Stimulus,
    /// Read-only telemetry subscriber (`arkhe-observability`): may only
    /// subscribe to `WatchTickets`.
    Observability,
}

impl PrincipalRole {
    /// Canonical role label for logs and audit messages.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeCore => "safe-core",
            Self::Stimulus => "stimulus",
            Self::Observability => "observability",
        }
    }
}

/// Authenticated caller identity attached to every authorized gRPC request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedPrincipal {
    pub role: PrincipalRole,
    pub subject: String,
}

impl AuthenticatedPrincipal {
    /// Construct a principal with an explicit role and subject identifier.
    pub fn new(role: PrincipalRole, subject: impl Into<String>) -> Self {
        Self {
            role,
            subject: subject.into(),
        }
    }
}

/// Server-side authentication policy supporting mTLS client certificates and
/// constant-time bearer token validation.
#[derive(Clone, Debug, Default)]
pub struct AuthPolicy {
    bearer_tokens: Vec<(PrincipalRole, Vec<u8>)>,
    cert_principals: HashMap<String, PrincipalRole>,
    mtls_enabled: bool,
}

impl AuthPolicy {
    /// Create an empty fail-closed policy (all requests rejected until at
    /// least one bearer token or mTLS client CA mapping is configured).
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an auth policy pre-populated with canonical mTLS subject
    /// mappings (`safe-core`, `lobo-frontal`/`stimulus`,
    /// `arkhe-observability`/`observability`).
    pub fn with_default_mtls_mappings() -> Self {
        let mut policy = Self::new();
        policy.mtls_enabled = true;
        policy
            .cert_principals
            .insert("safe-core".to_string(), PrincipalRole::SafeCore);
        policy
            .cert_principals
            .insert("lobo-frontal".to_string(), PrincipalRole::Stimulus);
        policy
            .cert_principals
            .insert("stimulus".to_string(), PrincipalRole::Stimulus);
        policy.cert_principals.insert(
            "arkhe-observability".to_string(),
            PrincipalRole::Observability,
        );
        policy
            .cert_principals
            .insert("observability".to_string(), PrincipalRole::Observability);
        policy
    }

    /// Register a bearer token for `role`. Empty or whitespace-only tokens
    /// are rejected to prevent accidental open-auth misconfiguration.
    pub fn with_bearer_token(
        mut self,
        role: PrincipalRole,
        token: impl AsRef<str>,
    ) -> Result<Self> {
        let token = token.as_ref();
        if token.trim().is_empty() {
            bail!(
                "bearer token for role '{}' must not be empty",
                role.as_str()
            );
        }
        self.bearer_tokens.push((role, token.as_bytes().to_vec()));
        Ok(self)
    }

    /// Register an mTLS certificate subject (CN or DNS/URI SAN) mapping.
    pub fn with_cert_principal(mut self, subject: impl Into<String>, role: PrincipalRole) -> Self {
        self.mtls_enabled = true;
        self.cert_principals.insert(subject.into(), role);
        self
    }

    /// Load bearer tokens and optional mTLS subject mappings from environment
    /// variables:
    /// - `RECURRENCY_SAFE_CORE_TOKEN` -> [`PrincipalRole::SafeCore`]
    /// - `RECURRENCY_STIMULUS_TOKEN` -> [`PrincipalRole::Stimulus`]
    /// - `RECURRENCY_OBSERVABILITY_TOKEN` -> [`PrincipalRole::Observability`]
    pub fn from_env(mtls_enabled: bool) -> Result<Self> {
        let mut policy = if mtls_enabled {
            Self::with_default_mtls_mappings()
        } else {
            Self::new()
        };

        for (var, role) in [
            ("RECURRENCY_SAFE_CORE_TOKEN", PrincipalRole::SafeCore),
            ("RECURRENCY_STIMULUS_TOKEN", PrincipalRole::Stimulus),
            (
                "RECURRENCY_OBSERVABILITY_TOKEN",
                PrincipalRole::Observability,
            ),
        ] {
            if let Some(token) = non_empty_env(var) {
                policy = policy.with_bearer_token(role, token)?;
            }
        }

        Ok(policy)
    }

    /// Returns `true` if at least one authentication method (mTLS or bearer
    /// token) is configured.
    pub fn has_any_auth_method(&self) -> bool {
        self.mtls_enabled || !self.bearer_tokens.is_empty()
    }

    /// Validate a raw bearer token in constant time without short-circuiting
    /// across configured token entries.
    fn verify_bearer_token(&self, candidate: &str) -> Option<AuthenticatedPrincipal> {
        if candidate.is_empty() || self.bearer_tokens.is_empty() {
            return None;
        }
        let candidate_bytes = candidate.as_bytes();
        let mut matched_role: Option<PrincipalRole> = None;

        for (role, expected) in &self.bearer_tokens {
            if bool::from(expected.as_slice().ct_eq(candidate_bytes)) {
                matched_role = Some(*role);
            }
        }

        matched_role
            .map(|role| AuthenticatedPrincipal::new(role, format!("bearer:{}", role.as_str())))
    }

    /// Extract and map a verified mTLS peer leaf certificate to a principal.
    fn verify_peer_cert(&self, req: &Request<()>) -> Option<AuthenticatedPrincipal> {
        if !self.mtls_enabled {
            return None;
        }
        let certs = req.peer_certs()?;
        let leaf = certs.first()?;
        let (_, parsed) = X509Certificate::from_der(leaf.as_ref()).ok()?;

        // Check Subject Common Name(s) first.
        for cn in parsed.subject().iter_common_name() {
            if let Ok(cn_str) = cn.as_str() {
                if let Some(&role) = self.cert_principals.get(cn_str) {
                    return Some(AuthenticatedPrincipal::new(role, format!("mtls:{cn_str}")));
                }
            }
        }

        // Fall back to Subject Alternative Name (DNS or URI).
        if let Ok(Some(san)) = parsed.subject_alternative_name() {
            for name in &san.value.general_names {
                let candidate = match name {
                    GeneralName::DNSName(dns) => Some(*dns),
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                };
                if let Some(ident) = candidate {
                    if let Some(&role) = self.cert_principals.get(ident) {
                        return Some(AuthenticatedPrincipal::new(role, format!("mtls:{ident}")));
                    }
                }
            }
        }

        None
    }

    /// Authenticate a gRPC request via mTLS peer certificate or `authorization`
    /// bearer metadata.
    #[allow(clippy::result_large_err)]
    pub fn authenticate(&self, req: &Request<()>) -> Result<AuthenticatedPrincipal, Status> {
        if let Some(principal) = self.verify_peer_cert(req) {
            return Ok(principal);
        }

        if let Some(auth_val) = req.metadata().get("authorization") {
            let auth_str = auth_val
                .to_str()
                .map_err(|_| Status::unauthenticated("invalid authorization metadata encoding"))?;
            let token = auth_str.strip_prefix("Bearer ").ok_or_else(|| {
                Status::unauthenticated("authorization header must use Bearer scheme")
            })?;
            if let Some(principal) = self.verify_bearer_token(token) {
                return Ok(principal);
            }
            return Err(Status::unauthenticated("invalid bearer token"));
        }

        Err(Status::unauthenticated(
            "authentication required: present a valid mTLS client certificate or Bearer token",
        ))
    }
}

/// Tonic [`Interceptor`] enforcing authentication on every incoming RPC and
/// injecting [`AuthenticatedPrincipal`] into request extensions.
#[derive(Clone, Debug)]
pub struct AuthInterceptor {
    policy: Arc<AuthPolicy>,
}

impl AuthInterceptor {
    pub fn new(policy: AuthPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
        }
    }
}

impl Interceptor for AuthInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let principal = self.policy.authenticate(&request)?;
        request.extensions_mut().insert(principal);
        Ok(request)
    }
}

/// Resolved server startup configuration (bind address, optional TLS/mTLS,
/// auth policy, and explicit local-dev override).
#[derive(Debug)]
pub struct ServerSecurityConfig {
    pub bind_addr: SocketAddr,
    pub tls_config: Option<ServerTlsConfig>,
    pub auth_policy: AuthPolicy,
    pub allow_insecure_local_dev: bool,
}

impl ServerSecurityConfig {
    /// Load and validate server security configuration from environment
    /// variables. Fails closed if binding a non-loopback address without TLS
    /// and authentication (unless `RECURRENCY_ALLOW_INSECURE_LOCAL_DEV=true|1`).
    pub fn from_env() -> Result<Self> {
        let addr_raw =
            non_empty_env("RECURRENCY_GRPC_ADDR").unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string());
        let bind_addr: SocketAddr = addr_raw
            .parse()
            .with_context(|| format!("invalid RECURRENCY_GRPC_ADDR '{addr_raw}'"))?;

        let cert_path = non_empty_env("RECURRENCY_TLS_CERT_PATH").map(PathBuf::from);
        let key_path = non_empty_env("RECURRENCY_TLS_KEY_PATH").map(PathBuf::from);
        let client_ca_path = non_empty_env("RECURRENCY_TLS_CLIENT_CA_PATH").map(PathBuf::from);
        let allow_insecure_local_dev = env_flag("RECURRENCY_ALLOW_INSECURE_LOCAL_DEV");

        let tls_config = build_server_tls(
            cert_path.as_deref(),
            key_path.as_deref(),
            client_ca_path.as_deref(),
        )?;
        let mtls_enabled = client_ca_path.is_some();
        let auth_policy = AuthPolicy::from_env(mtls_enabled)?;

        let cfg = Self {
            bind_addr,
            tls_config,
            auth_policy,
            allow_insecure_local_dev,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Enforce fail-closed startup invariants.
    pub fn validate(&self) -> Result<()> {
        if !self.bind_addr.ip().is_loopback() && !self.allow_insecure_local_dev {
            if self.tls_config.is_none() {
                bail!(
                    "refusing to bind non-loopback address {} without TLS: set RECURRENCY_TLS_CERT_PATH and RECURRENCY_TLS_KEY_PATH (or set RECURRENCY_ALLOW_INSECURE_LOCAL_DEV=1 for local dev)",
                    self.bind_addr
                );
            }
            if !self.auth_policy.has_any_auth_method() {
                bail!(
                    "refusing to bind non-loopback address {} without authentication: set RECURRENCY_TLS_CLIENT_CA_PATH or role bearer tokens (or set RECURRENCY_ALLOW_INSECURE_LOCAL_DEV=1 for local dev)",
                    self.bind_addr
                );
            }
        }
        Ok(())
    }
}

/// Build a [`ServerTlsConfig`] from optional PEM file paths, failing closed
/// on partial/mismatched configuration.
pub fn build_server_tls(
    cert_path: Option<&std::path::Path>,
    key_path: Option<&std::path::Path>,
    client_ca_path: Option<&std::path::Path>,
) -> Result<Option<ServerTlsConfig>> {
    match (cert_path, key_path) {
        (None, None) => {
            if client_ca_path.is_some() {
                bail!("RECURRENCY_TLS_CLIENT_CA_PATH requires RECURRENCY_TLS_CERT_PATH and RECURRENCY_TLS_KEY_PATH");
            }
            Ok(None)
        }
        (Some(_), None) | (None, Some(_)) => {
            bail!("both RECURRENCY_TLS_CERT_PATH and RECURRENCY_TLS_KEY_PATH must be set together");
        }
        (Some(cert), Some(key)) => {
            let cert_pem = std::fs::read(cert)
                .with_context(|| format!("read server TLS cert '{}'", cert.display()))?;
            let key_pem = std::fs::read(key)
                .with_context(|| format!("read server TLS key '{}'", key.display()))?;
            let mut tls = ServerTlsConfig::new().identity(Identity::from_pem(cert_pem, key_pem));
            if let Some(ca_path) = client_ca_path {
                let ca_pem = std::fs::read(ca_path)
                    .with_context(|| format!("read mTLS client CA '{}'", ca_path.display()))?;
                tls = tls.client_ca_root(Certificate::from_pem(ca_pem));
            }
            Ok(Some(tls))
        }
    }
}

/// Client-side interceptor that attaches an optional `authorization: Bearer`
/// header to every outgoing gRPC request.
#[derive(Clone, Debug, Default)]
pub struct BearerAuthInterceptor {
    header_value: Option<MetadataValue<tonic::metadata::Ascii>>,
}

impl BearerAuthInterceptor {
    /// Create an interceptor with no bearer token (e.g. for mTLS-only clients).
    pub fn none() -> Self {
        Self { header_value: None }
    }

    /// Create an interceptor attaching `authorization: Bearer <token>`.
    pub fn new(token: impl AsRef<str>) -> Result<Self> {
        let token = token.as_ref();
        if token.trim().is_empty() {
            bail!("client bearer token must not be empty");
        }
        let value = format!("Bearer {token}")
            .parse::<MetadataValue<_>>()
            .context("invalid characters in bearer token for gRPC metadata")?;
        Ok(Self {
            header_value: Some(value),
        })
    }
}

impl Interceptor for BearerAuthInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if let Some(val) = &self.header_value {
            request.metadata_mut().insert("authorization", val.clone());
        }
        Ok(request)
    }
}

/// Client-side TLS/mTLS + bearer token configuration for connecting to
/// `arkhe-recurrency-daemon`.
#[derive(Clone, Debug, Default)]
pub struct ClientSecurityConfig {
    pub tls_ca_pem: Option<Vec<u8>>,
    pub tls_domain: Option<String>,
    pub tls_client_cert_pem: Option<Vec<u8>>,
    pub tls_client_key_pem: Option<Vec<u8>>,
    pub bearer_token: Option<String>,
}

impl ClientSecurityConfig {
    /// Load client TLS/mTLS and bearer token configuration from environment
    /// variables:
    /// - `RECURRENCY_TLS_CA_PATH`
    /// - `RECURRENCY_TLS_DOMAIN`
    /// - `RECURRENCY_TLS_CLIENT_CERT_PATH`
    /// - `RECURRENCY_TLS_CLIENT_KEY_PATH`
    /// - `RECURRENCY_AUTH_TOKEN` (falls back to `fallback_token_env` if set)
    pub fn from_env_with_token_fallback(fallback_token_env: Option<&str>) -> Result<Self> {
        let tls_ca_pem = match non_empty_env("RECURRENCY_TLS_CA_PATH") {
            Some(path) => Some(
                std::fs::read(&path)
                    .with_context(|| format!("read RECURRENCY_TLS_CA_PATH '{path}'"))?,
            ),
            None => None,
        };
        let tls_domain = non_empty_env("RECURRENCY_TLS_DOMAIN");
        let client_cert_path = non_empty_env("RECURRENCY_TLS_CLIENT_CERT_PATH");
        let client_key_path = non_empty_env("RECURRENCY_TLS_CLIENT_KEY_PATH");

        let (tls_client_cert_pem, tls_client_key_pem) = match (client_cert_path, client_key_path) {
            (None, None) => (None, None),
            (Some(_), None) | (None, Some(_)) => {
                bail!("RECURRENCY_TLS_CLIENT_CERT_PATH and RECURRENCY_TLS_CLIENT_KEY_PATH must be set together");
            }
            (Some(cert), Some(key)) => (
                Some(
                    std::fs::read(&cert).with_context(|| {
                        format!("read RECURRENCY_TLS_CLIENT_CERT_PATH '{cert}'")
                    })?,
                ),
                Some(
                    std::fs::read(&key)
                        .with_context(|| format!("read RECURRENCY_TLS_CLIENT_KEY_PATH '{key}'"))?,
                ),
            ),
        };

        let bearer_token = non_empty_env("RECURRENCY_AUTH_TOKEN")
            .or_else(|| fallback_token_env.and_then(non_empty_env));

        Ok(Self {
            tls_ca_pem,
            tls_domain,
            tls_client_cert_pem,
            tls_client_key_pem,
            bearer_token,
        })
    }

    /// Build tonic [`ClientTlsConfig`] if any TLS option is configured.
    pub fn build_client_tls(&self) -> Result<Option<ClientTlsConfig>> {
        let has_tls = self.tls_ca_pem.is_some()
            || self.tls_domain.is_some()
            || self.tls_client_cert_pem.is_some()
            || self.tls_client_key_pem.is_some();
        if !has_tls {
            return Ok(None);
        }

        let mut tls = ClientTlsConfig::new();
        if let Some(ca) = &self.tls_ca_pem {
            tls = tls.ca_certificate(Certificate::from_pem(ca));
        }
        if let Some(domain) = &self.tls_domain {
            tls = tls.domain_name(domain.clone());
        }
        match (&self.tls_client_cert_pem, &self.tls_client_key_pem) {
            (Some(cert), Some(key)) => {
                tls = tls.identity(Identity::from_pem(cert, key));
            }
            (None, None) => {}
            _ => bail!("client TLS certificate and private key must both be provided"),
        }
        Ok(Some(tls))
    }
}

/// Concrete type alias for a [`RecurrencyServiceClient`] wired with
/// [`BearerAuthInterceptor`].
pub type AuthenticatedRecurrencyClient =
    RecurrencyServiceClient<InterceptedService<Channel, BearerAuthInterceptor>>;

/// Connect a [`RecurrencyServiceClient`] to `endpoint` using optional TLS/mTLS
/// and bearer authentication from [`ClientSecurityConfig`].
pub async fn connect_client(
    endpoint: impl Into<String>,
    security: &ClientSecurityConfig,
) -> Result<AuthenticatedRecurrencyClient> {
    let endpoint_str = endpoint.into();
    let mut ep = Endpoint::from_shared(endpoint_str.clone())
        .with_context(|| format!("invalid recurrency gRPC endpoint '{endpoint_str}'"))?;

    if let Some(tls) = security.build_client_tls()? {
        ep = ep
            .tls_config(tls)
            .context("apply client TLS configuration")?;
    }

    let channel = ep
        .connect()
        .await
        .with_context(|| format!("connect recurrency daemon at {endpoint_str}"))?;

    let interceptor = match &security.bearer_token {
        Some(token) => BearerAuthInterceptor::new(token)?,
        None => BearerAuthInterceptor::none(),
    };

    Ok(RecurrencyServiceClient::with_interceptor(
        channel,
        interceptor,
    ))
}

fn non_empty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .filter(|value| !value.trim().is_empty())
}

fn env_flag(key: &str) -> bool {
    std::env::var(key)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_loopback_without_tls_fails_closed() {
        let cfg = ServerSecurityConfig {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            tls_config: None,
            auth_policy: AuthPolicy::new()
                .with_bearer_token(PrincipalRole::SafeCore, "secret-token")
                .unwrap(),
            allow_insecure_local_dev: false,
        };
        let err = cfg
            .validate()
            .expect_err("non-loopback without TLS must fail closed");
        assert!(err.to_string().contains("without TLS"));
    }

    #[test]
    fn non_loopback_with_tls_but_no_auth_fails_closed() {
        let cfg = ServerSecurityConfig {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            tls_config: Some(ServerTlsConfig::new()),
            auth_policy: AuthPolicy::new(),
            allow_insecure_local_dev: false,
        };
        let err = cfg
            .validate()
            .expect_err("non-loopback without auth must fail closed");
        assert!(err.to_string().contains("without authentication"));
    }

    #[test]
    fn non_loopback_with_explicit_local_dev_flag_is_allowed() {
        let cfg = ServerSecurityConfig {
            bind_addr: "0.0.0.0:50051".parse().unwrap(),
            tls_config: None,
            auth_policy: AuthPolicy::new(),
            allow_insecure_local_dev: true,
        };
        cfg.validate()
            .expect("explicit local-dev flag must permit startup");
    }

    #[test]
    fn loopback_without_tls_is_allowed() {
        let cfg = ServerSecurityConfig {
            bind_addr: DEFAULT_BIND_ADDR.parse().unwrap(),
            tls_config: None,
            auth_policy: AuthPolicy::new(),
            allow_insecure_local_dev: false,
        };
        cfg.validate()
            .expect("loopback startup without TLS must be permitted");
    }

    #[test]
    fn empty_bearer_token_is_rejected() {
        assert!(AuthPolicy::new()
            .with_bearer_token(PrincipalRole::SafeCore, "")
            .is_err());
        assert!(AuthPolicy::new()
            .with_bearer_token(PrincipalRole::SafeCore, "   ")
            .is_err());
    }

    #[test]
    fn constant_time_bearer_validation_distinguishes_roles() {
        let policy = AuthPolicy::new()
            .with_bearer_token(PrincipalRole::SafeCore, "sc-secret")
            .unwrap()
            .with_bearer_token(PrincipalRole::Stimulus, "stim-secret")
            .unwrap()
            .with_bearer_token(PrincipalRole::Observability, "obs-secret")
            .unwrap();

        let mut req = Request::new(());
        req.metadata_mut()
            .insert("authorization", "Bearer sc-secret".parse().unwrap());
        assert_eq!(
            policy.authenticate(&req).unwrap().role,
            PrincipalRole::SafeCore
        );

        let mut req = Request::new(());
        req.metadata_mut()
            .insert("authorization", "Bearer stim-secret".parse().unwrap());
        assert_eq!(
            policy.authenticate(&req).unwrap().role,
            PrincipalRole::Stimulus
        );

        let mut req = Request::new(());
        req.metadata_mut()
            .insert("authorization", "Bearer obs-secret".parse().unwrap());
        assert_eq!(
            policy.authenticate(&req).unwrap().role,
            PrincipalRole::Observability
        );

        let mut bad = Request::new(());
        bad.metadata_mut()
            .insert("authorization", "Bearer wrong".parse().unwrap());
        assert_eq!(
            policy.authenticate(&bad).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        let empty = Request::new(());
        assert_eq!(
            policy.authenticate(&empty).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }
}
