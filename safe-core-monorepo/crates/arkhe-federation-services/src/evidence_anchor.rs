//! Servidor gRPC de ancoragem evidencial que delega ao `arkhe-evidence-client`
//! (`EvidentialClient` / `MtlsEvidentialClient`) em paralelo ao `PgWormGraph`.

use arkhe_evidence_client::EvidentialClient;
use arkhe_federation_proto::{
    ensure_protocol_version, sign_anchor_response, validate_request_peer_identity, verify_evidence,
    verify_receipt, AnchorReceiptRequest, AnchorReceiptResponse, EvidenceAnchorService,
    PROTOCOL_VERSION,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::json;
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};

/// Serviço gRPC que ancora `EvidenceEnvelope` e `ExecutionReceipt` no `arkhe-evidence-service`
/// usando exclusivamente a trait [`EvidentialClient`].
pub struct EvidenceAnchorGrpcService {
    signing_key: SigningKey,
    trusted_runtime_signer: VerifyingKey,
    allowed_peers: Vec<String>,
    client: Arc<dyn EvidentialClient>,
    runtime_adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
}

impl EvidenceAnchorGrpcService {
    /// Constrói o serviço de ancoragem evidencial com chave confiável fixada e cliente append-only remoto.
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        trusted_runtime_signer: VerifyingKey,
        allowed_peers: Vec<String>,
        client: Arc<dyn EvidentialClient>,
    ) -> Self {
        Self {
            signing_key,
            trusted_runtime_signer,
            allowed_peers,
            client,
            runtime_adapter: None,
        }
    }

    /// Conecta opcionalmente o adaptador canônico [`crate::runtime_adapter::ArkheRuntimeFederationAdapter`].
    #[must_use]
    pub fn with_runtime_adapter(
        mut self,
        adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
    ) -> Self {
        self.runtime_adapter = adapter;
        self
    }

    /// Retorna o adaptador canônico conectado ao `arkhe-runtime`, quando configurado.
    #[must_use]
    pub fn runtime_adapter(
        &self,
    ) -> Option<&crate::runtime_adapter::ArkheRuntimeFederationAdapter> {
        self.runtime_adapter.as_ref()
    }

    /// Retorna a chave pública Ed25519 deste serviço de ancoragem.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

#[tonic::async_trait]
impl EvidenceAnchorService for EvidenceAnchorGrpcService {
    async fn anchor_receipt(
        &self,
        request: Request<AnchorReceiptRequest>,
    ) -> Result<Response<AnchorReceiptResponse>, Status> {
        let started = Instant::now();
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        let req = request.into_inner();

        if let Err(err) = ensure_protocol_version(&req.protocol_version) {
            return Err(Status::failed_precondition(format!("FAIL_CLOSED: {err}")));
        }

        let envelope = req
            .envelope
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing EvidenceEnvelope"))?;
        let receipt = req
            .receipt
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing ExecutionReceipt"))?;

        let env_digest = verify_evidence(&envelope, &self.trusted_runtime_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;
        let rcpt_digest = verify_receipt(&receipt, &self.trusted_runtime_signer)
            .map_err(|err| Status::permission_denied(format!("FAIL_CLOSED: {err}")))?;

        let payload = serde_json::to_vec(&json!({
            "protocol_version": PROTOCOL_VERSION,
            "evidence_digest": hex::encode(env_digest),
            "receipt_digest": hex::encode(rcpt_digest),
            "receipt_id": receipt.receipt_id,
            "tenant_id": envelope.tenant_id,
            "status": receipt.status,
        }))
        .map_err(|e| Status::internal(format!("failed to serialize anchor payload: {e}")))?;

        let anchored = self.client.append(payload).await.map_err(|e| {
            Status::unavailable(format!("FAIL_CLOSED: evidence anchor failed: {e}"))
        })?;

        let checkpoint_root = hex::decode(&anchored.checkpoint.mmr_root_hex).map_err(|e| {
            Status::internal(format!("invalid checkpoint mmr_root_hex from enclave: {e}"))
        })?;

        let mut response = AnchorReceiptResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            anchor_record_hash: anchored.record.hash.to_vec(),
            sequence_index: anchored.record.index,
            checkpoint_root,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_anchor_response(&mut response, &self.signing_key);

        tracing::info!(
            event = "evidence_anchor.anchored",
            peer = %peer_id,
            sequence_index = anchored.record.index,
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(response))
    }
}
