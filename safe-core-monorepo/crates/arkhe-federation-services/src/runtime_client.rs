//! Cliente gRPC mTLS em Rust apontando para `arkhe-runtime` (`WorkSubmissionService` e `EvidenceQueryService`).

use arkhe_federation_proto::{
    connect_mtls_channel, sign_host_telemetry_bundle, sign_work_intent, EvidenceQueryServiceClient,
    GetEvidenceRequest, GetEvidenceResponse, GetObjectRequest, GetObjectResponse, MtlsMaterials,
    ObjectKind, SignedHostTelemetryBundle, SubmitCognitionHandoffRequest,
    SubmitCognitionHandoffResponse, SubmitFederatedWorkRequest, SubmitFederatedWorkResponse,
    SubmitWorkRequest, SubmitWorkResponse, WorkIntent, WorkSubmissionServiceClient,
    DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
use ed25519_dalek::SigningKey;
use std::time::Duration;
use tonic::transport::Channel;

use crate::config::load_signing_key_env;

/// Configuração fail-closed do cliente gRPC mTLS voltado ao `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct RuntimeGrpcClientConfig {
    /// Endpoint gRPC do `arkhe-runtime` (ex.: `https://127.0.0.1:50050`).
    pub endpoint: String,
    /// Domínio TLS esperado no certificado do servidor `arkhe-runtime`.
    pub server_domain: String,
    /// Materiais mTLS (CA, certificado folha do cliente e chave privada).
    pub mtls: MtlsMaterials,
    /// Chave privada Ed25519 usada para assinar `WorkIntent` e `SignedHostTelemetryBundle`.
    pub signing_key: SigningKey,
    /// Timeout estrito por chamada RPC.
    pub rpc_timeout: Duration,
}

impl RuntimeGrpcClientConfig {
    /// Carrega a configuração do cliente `arkhe-runtime` a partir do ambiente em modo fail-closed.
    pub fn from_env() -> Result<Self, String> {
        let endpoint = std::env::var("ARKHE_RUNTIME_GRPC_ENDPOINT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_RUNTIME_GRPC_ENDPOINT é obrigatório")?;
        if !endpoint.starts_with("https://") {
            return Err(format!(
                "FAIL_CLOSED: ARKHE_RUNTIME_GRPC_ENDPOINT deve usar https:// (recebido: '{endpoint}')"
            ));
        }
        let server_domain = std::env::var("ARKHE_RUNTIME_SERVER_DOMAIN")
            .unwrap_or_else(|_| "arkhe-runtime.local".to_string());
        let ca_path = std::env::var("ARKHE_MTLS_CA_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_MTLS_CA_CERT é obrigatório")?;
        let cert_path = std::env::var("ARKHE_MTLS_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_MTLS_CERT é obrigatório")?;
        let key_path = std::env::var("ARKHE_MTLS_KEY")
            .map_err(|_| "FAIL_CLOSED: ARKHE_MTLS_KEY é obrigatório")?;

        let ca_cert_pem = std::fs::read(&ca_path)
            .map_err(|e| format!("FAIL_CLOSED: erro ao ler ARKHE_MTLS_CA_CERT '{ca_path}': {e}"))?;
        let cert_pem = std::fs::read(&cert_path)
            .map_err(|e| format!("FAIL_CLOSED: erro ao ler ARKHE_MTLS_CERT '{cert_path}': {e}"))?;
        let key_pem = std::fs::read(&key_path)
            .map_err(|e| format!("FAIL_CLOSED: erro ao ler ARKHE_MTLS_KEY '{key_path}': {e}"))?;

        let signing_key = load_signing_key_env("ARKHE_SIGNING_KEY_HEX")?;
        let rpc_timeout = std::env::var("ARKHE_RPC_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_RPC_TIMEOUT);

        Ok(Self {
            endpoint,
            server_domain,
            mtls: MtlsMaterials {
                ca_cert_pem,
                cert_pem,
                key_pem,
            },
            signing_key,
            rpc_timeout,
        })
    }
}

/// Cliente gRPC mTLS tipado para submissão de trabalho e consulta de evidências no `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct RuntimeGrpcClient {
    channel: Channel,
    signing_key: SigningKey,
}

impl RuntimeGrpcClient {
    /// Conecta ao `arkhe-runtime` exigindo mTLS e timeout configurado.
    pub async fn connect(config: RuntimeGrpcClientConfig) -> Result<Self, String> {
        let channel = connect_mtls_channel(
            &config.endpoint,
            &config.server_domain,
            &config.mtls,
            config.rpc_timeout,
        )
        .await
        .map_err(|e| format!("FAIL_CLOSED: falha ao conectar mTLS ao arkhe-runtime: {e}"))?;
        Ok(Self {
            channel,
            signing_key: config.signing_key,
        })
    }

    /// Constrói e assina um `WorkIntent` canônico para submissão via gRPC.
    pub fn build_signed_intent(
        &self,
        requested_by: impl Into<String>,
        intent_type: impl Into<String>,
        prompt: impl Into<String>,
        parameters_json: &[u8],
    ) -> WorkIntent {
        let prompt_str = prompt.into();
        let target_digest = blake3::hash(prompt_str.as_bytes()).as_bytes().to_vec();
        let parameters_digest = blake3::hash(parameters_json).as_bytes().to_vec();
        let request_identity = uuid::Uuid::new_v4().as_bytes().to_vec();
        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.to_string(),
            requested_by: requested_by.into(),
            intent_type: intent_type.into(),
            target_digest,
            parameters_digest,
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at: chrono::Utc::now().timestamp(),
            prompt: prompt_str,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_work_intent(&mut intent, &self.signing_key);
        intent
    }

    /// Constrói e assina um `SignedHostTelemetryBundle` obrigatório vinculado ao `intent_digest`.
    pub fn build_signed_telemetry(
        &self,
        intent_digest: Vec<u8>,
        payload_json: impl Into<String>,
    ) -> SignedHostTelemetryBundle {
        let mut bundle = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent_digest,
            prev_safety_e6: 900_000,
            prev_utility_e6: 850_000,
            prev_capability_e6: 800_000,
            next_safety_e6: 920_000,
            next_utility_e6: 870_000,
            next_capability_e6: 820_000,
            issued_at: chrono::Utc::now().timestamp(),
            payload_json: payload_json.into(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_host_telemetry_bundle(&mut bundle, &self.signing_key);
        bundle
    }

    /// Submete um `WorkIntent` assinado e seu `SignedHostTelemetryBundle` ao `arkhe-runtime`.
    pub async fn submit_work(
        &self,
        intent: WorkIntent,
        telemetry_attestation: SignedHostTelemetryBundle,
        capability: impl Into<String>,
        tenant_id: impl Into<String>,
    ) -> Result<SubmitWorkResponse, tonic::Status> {
        let mut client = WorkSubmissionServiceClient::new(self.channel.clone());
        let req = SubmitWorkRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent: Some(intent),
            telemetry_attestation: Some(telemetry_attestation),
            capability: capability.into(),
            tenant_id: tenant_id.into(),
        };
        client.submit_work(req).await.map(|r| r.into_inner())
    }

    /// Submete trabalho federado completo ao `arkhe-runtime`.
    pub async fn submit_federated_work(
        &self,
        intent: WorkIntent,
        telemetry_attestation: SignedHostTelemetryBundle,
        tenant_id: impl Into<String>,
    ) -> Result<SubmitFederatedWorkResponse, tonic::Status> {
        let mut client = WorkSubmissionServiceClient::new(self.channel.clone());
        let req = SubmitFederatedWorkRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent: Some(intent),
            telemetry_attestation: Some(telemetry_attestation),
            tenant_id: tenant_id.into(),
        };
        client
            .submit_federated_work(req)
            .await
            .map(|r| r.into_inner())
    }

    /// Encaminha um handoff cognitivo assinado ao `arkhe-runtime`.
    pub async fn submit_cognition_handoff(
        &self,
        req: SubmitCognitionHandoffRequest,
    ) -> Result<SubmitCognitionHandoffResponse, tonic::Status> {
        let mut client = WorkSubmissionServiceClient::new(self.channel.clone());
        client
            .submit_cognition_handoff(req)
            .await
            .map(|r| r.into_inner())
    }

    /// Consulta o envelope evidencial de um digest no `arkhe-runtime`.
    pub async fn get_evidence(
        &self,
        digest: Vec<u8>,
        tenant_id: impl Into<String>,
    ) -> Result<GetEvidenceResponse, tonic::Status> {
        let mut client = EvidenceQueryServiceClient::new(self.channel.clone());
        let req = GetEvidenceRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            tenant_id: tenant_id.into(),
            digest,
        };
        client.get_evidence(req).await.map(|r| r.into_inner())
    }

    /// Recupera os bytes canônicos de um objeto evidencial tipado (`ObjectKind`) no `arkhe-runtime`.
    pub async fn get_object(
        &self,
        digest: Vec<u8>,
        kind: ObjectKind,
        tenant_id: impl Into<String>,
    ) -> Result<GetObjectResponse, tonic::Status> {
        let mut client = EvidenceQueryServiceClient::new(self.channel.clone());
        let req = GetObjectRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            tenant_id: tenant_id.into(),
            kind: kind as i32,
            digest,
        };
        client.get_object(req).await.map(|r| r.into_inner())
    }
}
