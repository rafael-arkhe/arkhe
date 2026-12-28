//! Adaptador Rust canônico para comunicação dos serviços federados do `arkhe` com o `arkhe-runtime`
//! via [`arkhe_runtime_client::ArkheRuntimeClient`] com autenticação delegada HMAC-SHA256.

use arkhe_runtime_client::{
    ArkheRuntimeClient, CognitionHandoffRequest, CognitionHandoffResponse, FederatedWorkRequest,
    RuntimeClientError, RuntimeCredentialProvider, SimpleWorkRequest, SimpleWorkResponse,
    RUNTIME_DEFAULT_SCOPE,
};
use serde_json::Value;

/// Adaptador federado que delega chamadas HTTP autenticadas ao SDK canônico `arkhe-runtime-client`.
#[derive(Clone, Debug)]
pub struct ArkheRuntimeFederationAdapter {
    client: ArkheRuntimeClient,
    default_actor: String,
}

impl ArkheRuntimeFederationAdapter {
    /// Cria um adaptador autenticado por HMAC-SHA256 delegado (`v1.<b64>.<sig>`).
    pub fn from_delegated_hmac(
        base_url: impl Into<String>,
        delegation_key: impl Into<Vec<u8>>,
        default_actor: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let actor = default_actor.into();
        if actor.trim().is_empty() {
            return Err(RuntimeClientError::CredentialError(
                "FAIL_CLOSED: default_actor não pode ser vazio".to_string(),
            ));
        }
        let provider = RuntimeCredentialProvider::signed_delegation_with_metadata(
            delegation_key.into(),
            "arkhe-federation-services",
            RUNTIME_DEFAULT_SCOPE,
            60,
        )?;
        let client = ArkheRuntimeClient::with_credentials(base_url, provider, actor.clone())?;
        Ok(Self {
            client,
            default_actor: actor,
        })
    }

    /// Constrói o adaptador a partir de variáveis de ambiente (`ARKHE_RUNTIME_URL`,
    /// `ARKHE_RUNTIME_DELEGATION_KEY` e `ARKHE_RUNTIME_ACTOR`). Falha fechado se ausentes.
    pub fn from_env() -> Result<Self, RuntimeClientError> {
        let base_url = std::env::var("ARKHE_RUNTIME_URL").map_err(|_| {
            RuntimeClientError::CredentialError(
                "FAIL_CLOSED: ARKHE_RUNTIME_URL ausente no ambiente".to_string(),
            )
        })?;
        let delegation_key = std::env::var("ARKHE_RUNTIME_DELEGATION_KEY").map_err(|_| {
            RuntimeClientError::CredentialError(
                "FAIL_CLOSED: ARKHE_RUNTIME_DELEGATION_KEY ausente no ambiente".to_string(),
            )
        })?;
        let actor = std::env::var("ARKHE_RUNTIME_ACTOR")
            .unwrap_or_else(|_| "arkhe-federation-services".to_string());
        Self::from_delegated_hmac(base_url, delegation_key.into_bytes(), actor)
    }

    /// Constrói o adaptador via [`Self::from_env`] somente quando `ARKHE_RUNTIME_URL` estiver
    /// definido e não vazio. Se `ARKHE_RUNTIME_URL` estiver definido mas `ARKHE_RUNTIME_DELEGATION_KEY`
    /// estiver ausente ou inválido, falha fechado (`Err`).
    pub fn from_env_if_configured() -> Result<Option<Self>, RuntimeClientError> {
        match std::env::var("ARKHE_RUNTIME_URL") {
            Ok(url) if !url.trim().is_empty() => Self::from_env().map(Some),
            _ => Ok(None),
        }
    }

    /// Retorna o cliente canônico subjacente.
    #[must_use]
    pub fn inner(&self) -> &ArkheRuntimeClient {
        &self.client
    }

    /// Submete trabalho simples na rota de borda `/v1/work/simple`.
    pub async fn submit_simple_work(
        &self,
        request: &SimpleWorkRequest,
        actor: Option<&str>,
    ) -> Result<SimpleWorkResponse, RuntimeClientError> {
        let effective_actor = actor.unwrap_or(&self.default_actor);
        self.client
            .submit_simple_work_for_actor(effective_actor, request)
            .await
    }

    /// Submete handoff cognitivo na rota de borda `/v1/cognition/handoff`.
    pub async fn submit_cognition_handoff(
        &self,
        request: &CognitionHandoffRequest,
        actor: Option<&str>,
    ) -> Result<CognitionHandoffResponse, RuntimeClientError> {
        let effective_actor = actor.unwrap_or(&self.default_actor);
        self.client
            .submit_cognition_handoff_for_actor(effective_actor, request)
            .await
    }

    /// Submete trabalho federado no endpoint `/v1/federated/work`.
    pub async fn submit_federated_work(
        &self,
        request: &FederatedWorkRequest,
    ) -> Result<Value, RuntimeClientError> {
        self.client.submit_federated_work(request).await
    }

    /// Lê um objeto canônico validando o conjunto estrito dos 5 tipos CamelCase.
    pub async fn get_canonical_object(
        &self,
        kind: &str,
        id: &str,
        actor: Option<&str>,
    ) -> Result<Vec<u8>, RuntimeClientError> {
        let effective_actor = actor.unwrap_or(&self.default_actor);
        self.client
            .get_canonical_object_for_actor(effective_actor, kind, id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_runtime_client::verify_delegated_runtime_token;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn federation_adapter_authenticates_with_delegated_hmac_and_submits_simple_work() {
        let key = b"arkhe-federation-adapter-secret-32b".to_vec();
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local_addr");
        let server_key = key.clone();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.expect("read");
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(
                req.starts_with("POST /v1/work/simple HTTP/1.1"),
                "requisição inesperada: {req}"
            );
            let auth_line = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization: bearer "))
                .expect("header Authorization ausente");
            let token = auth_line
                .split_once("Bearer ")
                .or_else(|| auth_line.split_once("bearer "))
                .expect("prefixo Bearer")
                .1
                .trim();
            let now = chrono::Utc::now().timestamp();
            let claims = verify_delegated_runtime_token(token, &server_key, now)
                .expect("token HMAC delegado válido");
            assert_eq!(claims.tenant_id, "federation-node-alpha");

            let body = r#"{"record_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","formal_verdict":"OK"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
        });

        let adapter = ArkheRuntimeFederationAdapter::from_delegated_hmac(
            format!("http://{addr}"),
            key,
            "federation-node-alpha",
        )
        .expect("criar adaptador");

        let resp = adapter
            .submit_simple_work(
                &SimpleWorkRequest {
                    prompt: "verificar postura federada".to_string(),
                    capability: "simulate".to_string(),
                    trust_anchor: Some("federation-node-alpha".to_string()),
                    telemetry: None,
                    telemetry_attestation: None,
                    worker_record: None,
                    review_decision: None,
                    human_review: None,
                    phi_c: None,
                    declared_effect: None,
                },
                None,
            )
            .await
            .expect("simple work via SDK canônico");
        assert_eq!(
            resp.record_hash,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(resp.formal_verdict.as_deref(), Some("OK"));
        server.await.expect("server join");
    }

    #[test]
    fn federation_adapter_rejects_empty_actor_fail_closed() {
        let err = ArkheRuntimeFederationAdapter::from_delegated_hmac(
            "http://127.0.0.1:8080",
            b"secret".to_vec(),
            "   ",
        )
        .expect_err("ator vazio deve falhar fechado");
        assert!(err.to_string().contains("FAIL_CLOSED"));
    }
}
