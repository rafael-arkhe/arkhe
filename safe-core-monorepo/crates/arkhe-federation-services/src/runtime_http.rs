//! Wrapper HTTP mínimo para integração do `safe-core-monorepo` com o `arkhe-runtime`
//! via SDK oficial [`arkhe_runtime_client::ArkheRuntimeClient`].
//!
//! # Isolamento de rede para token estático
//!
//! A autenticação utiliza token Bearer estático compartilhado (`ARKHE_API_TOKEN`, com
//! fallback para `ARKHE_RUNTIME_TOKEN`). Esse modo **exige isolamento em rede privada**
//! (VPC, malha interna ou loopback) até a adoção futura de tokens delegados de curta
//! duração ou mTLS ponta a ponta.
//!
//! # Paridade de `.proto` em CI
//!
//! A unificação do crate `arkhe-federation-proto` entre `arkhe` e `arkhe-chain` fica
//! fora desta entrega tática; a paridade obrigatória dos arquivos `.proto` permanece
//! garantida em CI.

use std::time::Duration;

pub use arkhe_runtime_client::{
    ArkheRuntimeClient, CognitionHandoffEnvelope, CognitionHandoffRecord, CognitionHandoffResponse,
    EvidenceEnvelope, RuntimeClientError, SimpleWorkRequest, SimpleWorkResponse,
};

/// Wrapper HTTP mínimo sobre [`ArkheRuntimeClient`] autenticado com token Bearer estático.
#[derive(Debug, Clone)]
pub struct RuntimeHttpBridge {
    client: ArkheRuntimeClient,
}

impl RuntimeHttpBridge {
    /// Cria uma ponte HTTP para o `arkhe-runtime` exigindo URL base e token Bearer não vazios.
    ///
    /// Falha fechado (`Err`) caso `base_url` ou `bearer_token` estejam vazios.
    pub fn new(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let token = bearer_token.into().trim().to_string();
        if token.is_empty() {
            return Err(RuntimeClientError::InvalidResponse(
                "ARKHE_API_TOKEN / ARKHE_RUNTIME_TOKEN ausente ou vazio (fail-closed)".into(),
            ));
        }
        let client = ArkheRuntimeClient::new(base_url, Some(token))?;
        Ok(Self { client })
    }

    /// Cria uma ponte HTTP com timeout explícito.
    pub fn with_timeout(
        base_url: impl Into<String>,
        bearer_token: impl Into<String>,
        timeout: Duration,
    ) -> Result<Self, RuntimeClientError> {
        let token = bearer_token.into().trim().to_string();
        if token.is_empty() {
            return Err(RuntimeClientError::InvalidResponse(
                "ARKHE_API_TOKEN / ARKHE_RUNTIME_TOKEN ausente ou vazio (fail-closed)".into(),
            ));
        }
        let client = ArkheRuntimeClient::with_timeout(base_url, Some(token), timeout)?;
        Ok(Self { client })
    }

    /// Constrói a ponte a partir de `ARKHE_RUNTIME_URL` e `ARKHE_API_TOKEN`
    /// (com fallback para `ARKHE_RUNTIME_TOKEN`), falhando fechado se ausentes.
    pub fn from_env() -> Result<Self, RuntimeClientError> {
        let base_url = std::env::var("ARKHE_RUNTIME_URL").unwrap_or_default();
        let token = std::env::var("ARKHE_API_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("ARKHE_RUNTIME_TOKEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_default();
        Self::new(base_url, token)
    }

    /// Retorna a URL base normalizada configurada para o `arkhe-runtime`.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.client.base_url()
    }

    /// Submete trabalho simplificado via `POST /v1/work/simple`.
    pub async fn submit_simple_work(
        &self,
        req: &SimpleWorkRequest,
    ) -> Result<SimpleWorkResponse, RuntimeClientError> {
        self.client.submit_simple_work(req).await
    }

    /// Submete um envelope cognitivo via `POST /v1/cognition/handoff`.
    pub async fn submit_cognition_handoff(
        &self,
        envelope: &CognitionHandoffEnvelope,
    ) -> Result<CognitionHandoffResponse, RuntimeClientError> {
        self.client.submit_cognition_handoff(envelope).await
    }

    /// Consulta um envelope de evidência via `GET /v1/evidence/{digest}`.
    pub async fn get_evidence(
        &self,
        digest_hex: &str,
    ) -> Result<EvidenceEnvelope, RuntimeClientError> {
        self.client.get_evidence(digest_hex).await
    }

    /// Obtém os bytes canônicos de um objeto via `GET /v1/objects/{kind}/{digest}`.
    pub async fn get_object(
        &self,
        kind: &str,
        digest_hex: &str,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        self.client.get_object(kind, digest_hex).await
    }

    /// Verifica a sonda `GET /healthz` do `arkhe-runtime`.
    pub async fn healthz(&self) -> Result<serde_json::Value, RuntimeClientError> {
        self.client.healthz().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn runtime_http_bridge_sends_static_token_to_work_simple() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req.starts_with("POST /v1/work/simple HTTP/1.1"),
                "caminho inesperado: {req}"
            );
            assert!(
                req.to_ascii_lowercase()
                    .contains("authorization: bearer static-arkhe-token"),
                "cabeçalho Authorization ausente: {req}"
            );
            let body = r#"{"record_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","formal_verdict":"Approved"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let bridge =
            RuntimeHttpBridge::new(format!("http://{addr}"), "static-arkhe-token").unwrap();
        let req = SimpleWorkRequest::new("validar roteamento de borda", "simulate")
            .with_requested_by("arkhe-federation-services");
        let resp = bridge.submit_simple_work(&req).await.unwrap();
        assert_eq!(resp.record_hash, "a".repeat(64));
        assert_eq!(resp.formal_verdict.as_deref(), Some("Approved"));

        // Fail-closed quando token está vazio
        assert!(RuntimeHttpBridge::new(format!("http://{addr}"), "   ").is_err());

        server.await.unwrap();
    }
}
