//! Autenticação JWT (HS256) e Bearer estático fail-closed para transporte
//! Streamable HTTP do `arkhe-mcp`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2_hmac::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// Configuração fail-closed de autenticação HTTP do `arkhe-mcp`.
#[derive(Clone)]
pub enum HttpAuthConfig {
    /// Token Bearer estático comparado em tempo constante.
    BearerToken(Vec<u8>),
    /// Token JWT assinado com HMAC-SHA256 (`HS256`).
    JwtHs256 {
        /// Segredo HMAC-SHA256 compartilhado (não pode ser vazio).
        secret: Vec<u8>,
        /// Emissor (`iss`) exigido quando configurado.
        expected_issuer: Option<String>,
        /// Audiência (`aud`) exigida quando configurada.
        expected_audience: Option<String>,
    },
}

/// Identidade autenticada propagada via `Request::extensions()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    /// Sujeito autenticado (`sub` no JWT ou `"bearer-static"`).
    pub subject: String,
    /// Identificador opcional de tenant (`tenant_id` no JWT).
    pub tenant_id: Option<String>,
}

/// Erro de autenticação HTTP (sempre mapeado para `401 Unauthorized`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthError(pub String);

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    sub: String,
    exp: u64,
    #[serde(default)]
    iss: Option<String>,
    #[serde(default)]
    aud: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
}

impl HttpAuthConfig {
    /// Cria configuração a partir de variáveis de ambiente (`ARKHE_MCP_JWT_SECRET`
    /// ou `ARKHE_MCP_BEARER_TOKEN`). Falha em modo fail-closed se nenhuma estiver definida.
    pub fn from_env() -> Result<Self, AuthError> {
        if let Ok(secret) = std::env::var("ARKHE_MCP_JWT_SECRET") {
            let trimmed = secret.trim();
            if !trimmed.is_empty() {
                return Ok(Self::JwtHs256 {
                    secret: trimmed.as_bytes().to_vec(),
                    expected_issuer: std::env::var("ARKHE_MCP_JWT_ISSUER")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    expected_audience: std::env::var("ARKHE_MCP_JWT_AUDIENCE")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                });
            }
        }
        if let Ok(token) = std::env::var("ARKHE_MCP_BEARER_TOKEN") {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                return Ok(Self::BearerToken(trimmed.as_bytes().to_vec()));
            }
        }
        Err(AuthError(
            "FAIL_CLOSED: defina ARKHE_MCP_JWT_SECRET ou ARKHE_MCP_BEARER_TOKEN para habilitar transporte HTTP".into(),
        ))
    }

    /// Valida o cabeçalho `Authorization: Bearer <token>` em modo fail-closed.
    pub fn verify_authorization_header(
        &self,
        header_value: Option<&str>,
    ) -> Result<AuthenticatedCaller, AuthError> {
        let raw = header_value
            .ok_or_else(|| AuthError("cabeçalho Authorization ausente".into()))?
            .trim();
        let token = raw
            .strip_prefix("Bearer ")
            .or_else(|| raw.strip_prefix("bearer "))
            .ok_or_else(|| AuthError("esquema Authorization deve ser Bearer".into()))?
            .trim();
        if token.is_empty() {
            return Err(AuthError("token Bearer vazio".into()));
        }

        match self {
            Self::BearerToken(expected) => {
                if expected.is_empty() {
                    return Err(AuthError("segredo Bearer não configurado".into()));
                }
                let supplied = token.as_bytes();
                if supplied.len() == expected.len() && bool::from(supplied.ct_eq(expected)) {
                    Ok(AuthenticatedCaller {
                        subject: "bearer-static".into(),
                        tenant_id: None,
                    })
                } else {
                    Err(AuthError("token Bearer inválido".into()))
                }
            }
            Self::JwtHs256 {
                secret,
                expected_issuer,
                expected_audience,
            } => {
                if secret.is_empty() {
                    return Err(AuthError("segredo JWT não configurado".into()));
                }
                verify_hs256_jwt(
                    token,
                    secret,
                    expected_issuer.as_deref(),
                    expected_audience.as_deref(),
                    current_unix_secs(),
                )
            }
        }
    }
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn verify_hs256_jwt(
    token: &str,
    secret: &[u8],
    expected_issuer: Option<&str>,
    expected_audience: Option<&str>,
    now_unix: u64,
) -> Result<AuthenticatedCaller, AuthError> {
    let mut parts = token.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| AuthError("JWT malformado: cabeçalho ausente".into()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| AuthError("JWT malformado: payload ausente".into()))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| AuthError("JWT malformado: assinatura ausente".into()))?;
    if parts.next().is_some() {
        return Err(AuthError("JWT malformado: segmentos extras".into()));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| AuthError("cabeçalho JWT inválido".into()))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| AuthError("JSON de cabeçalho JWT inválido".into()))?;
    if header.alg != "HS256" {
        return Err(AuthError(
            "algoritmo JWT não suportado (exigido HS256)".into(),
        ));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| AuthError("assinatura JWT inválida".into()))?;
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|_| AuthError("segredo HMAC inválido".into()))?;
    mac.update(header_b64.as_bytes());
    mac.update(b".");
    mac.update(payload_b64.as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    if sig_bytes.len() != expected_sig.len()
        || !bool::from(sig_bytes.as_slice().ct_eq(expected_sig.as_slice()))
    {
        return Err(AuthError("assinatura JWT não confere".into()));
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| AuthError("payload JWT inválido".into()))?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| AuthError("JSON de claims JWT inválido".into()))?;
    if claims.sub.trim().is_empty() {
        return Err(AuthError("claim sub ausente no JWT".into()));
    }
    if claims.exp <= now_unix {
        return Err(AuthError("JWT expirado".into()));
    }
    if let Some(iss) = expected_issuer {
        if claims.iss.as_deref() != Some(iss) {
            return Err(AuthError("emissor JWT (iss) não confere".into()));
        }
    }
    if let Some(aud) = expected_audience {
        if claims.aud.as_deref() != Some(aud) {
            return Err(AuthError("audiência JWT (aud) não confere".into()));
        }
    }
    Ok(AuthenticatedCaller {
        subject: claims.sub,
        tenant_id: claims.tenant_id,
    })
}

/// Middleware Axum fail-closed que exige credencial válida antes de encaminhar ao MCP HTTP.
pub async fn auth_middleware(
    State(auth): State<Arc<HttpAuthConfig>>,
    mut req: Request<Body>,
    next: Next,
) -> Response {
    let header_value = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    match auth.verify_authorization_header(header_value) {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            axum::Json(serde_json::json!({
                "ok": false,
                "error": err.0,
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign_test_jwt(secret: &[u8], payload: &serde_json::Value) -> String {
        let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(header_b64.as_bytes());
        mac.update(b".");
        mac.update(payload_b64.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{header_b64}.{payload_b64}.{sig_b64}")
    }

    #[test]
    fn bearer_auth_accepts_exact_and_rejects_mismatch() {
        let cfg = HttpAuthConfig::BearerToken(b"super-secret-token".to_vec());
        let ok = cfg
            .verify_authorization_header(Some("Bearer super-secret-token"))
            .unwrap();
        assert_eq!(ok.subject, "bearer-static");
        assert!(cfg.verify_authorization_header(None).is_err());
        assert!(cfg
            .verify_authorization_header(Some("Bearer wrong"))
            .is_err());
    }

    #[test]
    fn hs256_jwt_validates_signature_exp_iss_and_aud() {
        let secret = b"arkhe-jwt-test-secret";
        let cfg = HttpAuthConfig::JwtHs256 {
            secret: secret.to_vec(),
            expected_issuer: Some("arkhe-auth".into()),
            expected_audience: Some("arkhe-mcp".into()),
        };
        let future_exp = current_unix_secs() + 3600;
        let valid = sign_test_jwt(
            secret,
            &serde_json::json!({
                "sub": "agent-1",
                "tenant_id": "tenant-br",
                "iss": "arkhe-auth",
                "aud": "arkhe-mcp",
                "exp": future_exp,
            }),
        );
        let caller = cfg
            .verify_authorization_header(Some(&format!("Bearer {valid}")))
            .unwrap();
        assert_eq!(caller.subject, "agent-1");
        assert_eq!(caller.tenant_id.as_deref(), Some("tenant-br"));

        let expired = sign_test_jwt(
            secret,
            &serde_json::json!({
                "sub": "agent-1",
                "iss": "arkhe-auth",
                "aud": "arkhe-mcp",
                "exp": 1,
            }),
        );
        assert!(cfg
            .verify_authorization_header(Some(&format!("Bearer {expired}")))
            .is_err());

        let wrong_secret = sign_test_jwt(
            b"other-secret",
            &serde_json::json!({
                "sub": "agent-1",
                "iss": "arkhe-auth",
                "aud": "arkhe-mcp",
                "exp": future_exp,
            }),
        );
        assert!(cfg
            .verify_authorization_header(Some(&format!("Bearer {wrong_secret}")))
            .is_err());
    }
}
