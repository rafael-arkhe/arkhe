use anyhow::bail;
use axum::{
    Router,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, Uri, header},
    middleware::{self, Next},
    response::{IntoResponse, Json, Response},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Mutex;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use tracing::{info, warn};

const ENV_AUTH_TOKEN: &str = "ARKHE_SAGEMAKER_PROXY_TOKEN";
const ENV_CORS_ORIGINS: &str = "ARKHE_SAGEMAKER_CORS_ORIGINS";
const ENV_BIND_ADDR: &str = "ARKHE_SAGEMAKER_BIND_ADDR";
const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8242";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SageMakerRequest {
    model: String,
    input: serde_json::Value,
    params: Option<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SageMakerResponse {
    prediction: serde_json::Value,
    model: String,
    phi_c: f64,
    duration_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct HealthResponse {
    status: String,
    substrate: String,
    version: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Metrics {
    requests_total: u64,
    errors_total: u64,
    avg_duration_ms: f64,
}

struct AppState {
    metrics: Arc<Mutex<Metrics>>,
    auth_token: String,
}

#[derive(Clone, Debug)]
struct ProxyConfig {
    auth_token: String,
    cors_origins: Vec<HeaderValue>,
    bind_addr: String,
}

impl ProxyConfig {
    fn from_env() -> anyhow::Result<Self> {
        let token = std::env::var(ENV_AUTH_TOKEN).ok();
        let cors_origins = std::env::var(ENV_CORS_ORIGINS).ok();
        let bind_addr = std::env::var(ENV_BIND_ADDR).ok();
        Self::from_values(
            token.as_deref(),
            cors_origins.as_deref(),
            bind_addr.as_deref(),
        )
    }

    fn from_values(
        auth_token: Option<&str>,
        cors_origins: Option<&str>,
        bind_addr: Option<&str>,
    ) -> anyhow::Result<Self> {
        let Some(token) = auth_token.map(str::trim).filter(|t| !t.is_empty()) else {
            bail!(
                "{ENV_AUTH_TOKEN} must be set to a non-empty value before starting arkhe-sagemaker-proxy"
            );
        };

        let parsed_origins = cors_origins.map(parse_cors_origins).unwrap_or_default();

        let bind_addr = bind_addr
            .map(str::trim)
            .filter(|addr| !addr.is_empty())
            .unwrap_or(DEFAULT_BIND_ADDR)
            .to_string();

        Ok(Self {
            auth_token: token.to_string(),
            cors_origins: parsed_origins,
            bind_addr,
        })
    }
}

fn parse_cors_origins(raw: &str) -> Vec<HeaderValue> {
    let mut origins = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" || trimmed.contains('*') {
            warn!("Ignoring wildcard CORS origin entry in {ENV_CORS_ORIGINS}: {trimmed}");
            continue;
        }
        let Ok(uri) = trimmed.parse::<Uri>() else {
            warn!("Ignoring invalid CORS origin entry in {ENV_CORS_ORIGINS}: {trimmed}");
            continue;
        };
        let valid_scheme = matches!(uri.scheme_str(), Some("http" | "https"));
        let has_no_path_or_query =
            uri.query().is_none() && uri.path() == "/" && !trimmed.ends_with('/');
        if !valid_scheme || uri.authority().is_none() || !has_no_path_or_query {
            warn!("Ignoring invalid CORS origin entry in {ENV_CORS_ORIGINS}: {trimmed}");
            continue;
        }
        match HeaderValue::from_str(trimmed) {
            Ok(value) => origins.push(value),
            Err(_) => {
                warn!("Ignoring invalid CORS origin header value in {ENV_CORS_ORIGINS}: {trimmed}");
            }
        }
    }
    origins
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

async fn require_bearer_auth(
    State(state): State<Arc<AppState>>,
    request: Request,
    next: Next,
) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| constant_time_eq(token.as_bytes(), state.auth_token.as_bytes()));

    if authorized {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    }
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "healthy".into(),
        substrate: "824.2".into(),
        version: "870-G.4.0".into(),
    })
}

async fn ready() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ready".into(),
        substrate: "824.2".into(),
        version: "870-G.4.0".into(),
    })
}

async fn invoke(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SageMakerRequest>,
) -> Result<Json<SageMakerResponse>, StatusCode> {
    let start = std::time::Instant::now();

    let mut metrics = state.metrics.lock().await;
    metrics.requests_total += 1;

    let model_name = req.model.clone();
    let response = SageMakerResponse {
        prediction: serde_json::json!({
            "status": "simulated",
            "model": req.model,
            "phi_c": 0.870,
        }),
        model: model_name.clone(),
        phi_c: 0.870,
        duration_ms: start.elapsed().as_millis() as u64,
    };

    info!("Invoked model {} in {}ms", model_name, response.duration_ms);
    Ok(Json(response))
}

async fn get_metrics(State(state): State<Arc<AppState>>) -> Json<Metrics> {
    let metrics = state.metrics.lock().await;
    Json(metrics.clone())
}

fn build_cors_layer(allowed_origins: Vec<HeaderValue>) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(allowed_origins))
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
}

fn build_router(state: Arc<AppState>, allowed_origins: Vec<HeaderValue>) -> Router {
    let protected_routes = Router::new()
        .route("/invoke", post(invoke))
        .route("/metrics", get(get_metrics))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth,
        ));

    Router::new()
        .route("/health", get(health))
        .route("/ready", get(ready))
        .merge(protected_routes)
        .layer(build_cors_layer(allowed_origins))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter("info,arkhe_sagemaker_proxy=debug")
        .init();

    let config = ProxyConfig::from_env()?;

    let state = Arc::new(AppState {
        metrics: Arc::new(Mutex::new(Metrics {
            requests_total: 0,
            errors_total: 0,
            avg_duration_ms: 0.0,
        })),
        auth_token: config.auth_token,
    });

    let app = build_router(state, config.cors_origins);

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    info!("ARKHE SageMaker Proxy listening on {}", config.bind_addr);
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_app(allowed_origins: Vec<HeaderValue>) -> Router {
        let state = Arc::new(AppState {
            metrics: Arc::new(Mutex::new(Metrics {
                requests_total: 0,
                errors_total: 0,
                avg_duration_ms: 0.0,
            })),
            auth_token: "test-secret-token".to_string(),
        });
        build_router(state, allowed_origins)
    }

    #[test]
    fn config_rejects_missing_or_blank_token() {
        assert!(ProxyConfig::from_values(None, None, None).is_err());
        assert!(ProxyConfig::from_values(Some(""), None, None).is_err());
        assert!(ProxyConfig::from_values(Some("   \t\n  "), None, None).is_err());
    }

    #[test]
    fn config_defaults_bind_addr_to_loopback() {
        let cfg = ProxyConfig::from_values(Some("secret"), None, None).unwrap();
        assert_eq!(cfg.bind_addr, "127.0.0.1:8242");
        assert!(cfg.cors_origins.is_empty());

        let blank_bind = ProxyConfig::from_values(Some("secret"), None, Some("   ")).unwrap();
        assert_eq!(blank_bind.bind_addr, "127.0.0.1:8242");

        let custom_bind =
            ProxyConfig::from_values(Some("secret"), None, Some("0.0.0.0:9000")).unwrap();
        assert_eq!(custom_bind.bind_addr, "0.0.0.0:9000");
    }

    #[test]
    fn cors_origin_parser_ignores_wildcards_and_invalid_entries() {
        let origins = parse_cors_origins(
            "*, https://*.example.com, not-a-url, ftp://bad.example, https://ok.example/path, https://allowed.example, http://localhost:3000",
        );
        let parsed: Vec<&str> = origins.iter().map(|h| h.to_str().unwrap()).collect();
        assert_eq!(
            parsed,
            vec!["https://allowed.example", "http://localhost:3000"]
        );
    }

    #[tokio::test]
    async fn unauthenticated_invoke_and_metrics_return_401_without_wildcard_cors() {
        let app = test_app(vec![]);

        let invoke_req = Request::builder()
            .method(Method::POST)
            .uri("/invoke")
            .header(header::ORIGIN, "https://untrusted.example")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"model":"probe-model","input":{"text":"hello"}}"#,
            ))
            .unwrap();
        let invoke_res = app.clone().oneshot(invoke_req).await.unwrap();
        assert_eq!(invoke_res.status(), StatusCode::UNAUTHORIZED);
        assert!(
            invoke_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );

        let metrics_req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::ORIGIN, "https://untrusted.example")
            .body(Body::empty())
            .unwrap();
        let metrics_res = app.oneshot(metrics_req).await.unwrap();
        assert_eq!(metrics_res.status(), StatusCode::UNAUTHORIZED);
        assert!(
            metrics_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }

    #[tokio::test]
    async fn invalid_bearer_token_returns_401() {
        let app = test_app(vec![]);

        let wrong_token_req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::AUTHORIZATION, "Bearer wrong-token")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(wrong_token_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let wrong_scheme_req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::AUTHORIZATION, "Basic dGVzdDp0ZXN0")
            .body(Body::empty())
            .unwrap();
        let res = app.oneshot(wrong_scheme_req).await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn valid_bearer_token_succeeds_for_invoke_and_metrics() {
        let app = test_app(vec![]);

        let invoke_req = Request::builder()
            .method(Method::POST)
            .uri("/invoke")
            .header(header::AUTHORIZATION, "Bearer test-secret-token")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"model":"probe-model","input":{"text":"hello"}}"#,
            ))
            .unwrap();
        let invoke_res = app.clone().oneshot(invoke_req).await.unwrap();
        assert_eq!(invoke_res.status(), StatusCode::OK);

        let metrics_req = Request::builder()
            .method(Method::GET)
            .uri("/metrics")
            .header(header::AUTHORIZATION, "Bearer test-secret-token")
            .body(Body::empty())
            .unwrap();
        let metrics_res = app.oneshot(metrics_req).await.unwrap();
        assert_eq!(metrics_res.status(), StatusCode::OK);

        let body_bytes = metrics_res.into_body().collect().await.unwrap().to_bytes();
        let metrics: Metrics = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(metrics.requests_total, 1);
    }

    #[tokio::test]
    async fn health_and_ready_remain_accessible_without_auth() {
        let app = test_app(vec![]);

        let health_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health_res.status(), StatusCode::OK);

        let ready_res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cors_allows_only_explicitly_configured_origins() {
        let allowed = parse_cors_origins("https://trusted.example");
        let app = test_app(allowed);

        let trusted_preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/invoke")
            .header(header::ORIGIN, "https://trusted.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "authorization, content-type",
            )
            .body(Body::empty())
            .unwrap();
        let trusted_res = app.clone().oneshot(trusted_preflight).await.unwrap();
        assert_eq!(
            trusted_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://trusted.example")
        );

        let untrusted_preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/invoke")
            .header(header::ORIGIN, "https://untrusted.example")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap();
        let untrusted_res = app.oneshot(untrusted_preflight).await.unwrap();
        assert!(
            untrusted_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .is_none()
        );
    }
}
