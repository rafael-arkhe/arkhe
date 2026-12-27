//! Servidor gRPC de ancoragem evidencial que delega ao `arkhe-evidence-client`
//! (`EvidentialClient` / `MtlsEvidentialClient`) em paralelo ao `PgWormGraph`.

use crate::config::validate_production_workload_binding;
use arkhe_evidence_client::EvidentialClient;
#[cfg(any(test, feature = "test-constitutional-evaluator"))]
use arkhe_federation_proto::verify_attestation;
use arkhe_federation_proto::{
    ensure_protocol_version, sign_anchor_response, validate_request_peer_identity,
    verify_attestation_with_trusted_workloads, verify_evidence, verify_receipt,
    AnchorReceiptRequest, AnchorReceiptResponse, EvidenceAnchorService, WorkloadIdentityBinding,
    PROTOCOL_VERSION,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde_json::json;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};

/// Resolve a allowlist `trusted_workloads` sob política fail-closed para `anchor_receipt`.
///
/// Invariante de produção:
/// - Quando `require_trusted_workloads == true` (builds de produção sem `test` nem
///   `feature = "test-constitutional-evaluator"`), `trusted_workloads` é obrigatório e não pode
///   ser vazio; `None` e `Some(&[])` retornam erro fail-closed para mapeamento em
///   [`Status::failed_precondition`].
/// - Quando `require_trusted_workloads == false` (builds de teste), `Some(&[])` continua sendo
///   rejeitado em modo fail-closed, enquanto `None` é preservado apenas para compatibilidade com
///   a suíte legada `mtls_services.rs`.
pub fn resolve_anchor_trusted_workloads(
    trusted_workloads: Option<&[WorkloadIdentityBinding]>,
    require_trusted_workloads: bool,
) -> Result<Option<&[WorkloadIdentityBinding]>, &'static str> {
    if require_trusted_workloads {
        let trusted = trusted_workloads.filter(|w| !w.is_empty()).ok_or(
            "FAIL_CLOSED: trusted_workloads é obrigatório e não pode ser vazio em produção",
        )?;
        return Ok(Some(trusted));
    }

    match trusted_workloads {
        Some([]) => Err("FAIL_CLOSED: trusted_workloads não pode ser vazio"),
        Some(trusted) => Ok(Some(trusted)),
        None => Ok(None),
    }
}

/// Serviço gRPC que ancora `EvidenceEnvelope` e `ExecutionReceipt` no `arkhe-evidence-service`
/// usando exclusivamente a trait [`EvidentialClient`] com verificação de quórum multi-hub (`k-of-n`).
///
/// Invariante fail-closed de produção: em builds sem `cfg(any(test, feature = "test-constitutional-evaluator"))`,
/// `trusted_workloads` deve estar configurado e não vazio para aceitar qualquer chamada `anchor_receipt`.
pub struct EvidenceAnchorGrpcService {
    signing_key: SigningKey,
    trusted_hub_signers: Vec<VerifyingKey>,
    min_quorum: usize,
    allowed_peers: Vec<String>,
    client: Arc<dyn EvidentialClient>,
    runtime_adapter: Option<crate::runtime_adapter::ArkheRuntimeFederationAdapter>,
    quarantine_state: Option<Arc<crate::quarantine::L10QuarantineState>>,
    trusted_workloads: Option<Vec<WorkloadIdentityBinding>>,
}

impl EvidenceAnchorGrpcService {
    /// Constrói o serviço de ancoragem evidencial com conjunto de chaves confiáveis de hubs
    /// e quórum mínimo (`1 <= min_quorum <= trusted_hub_signers.len()`), falhando fechado
    /// caso haja chaves duplicadas ou quórum inválido.
    pub fn try_new(
        signing_key: SigningKey,
        trusted_hub_signers: Vec<VerifyingKey>,
        min_quorum: usize,
        allowed_peers: Vec<String>,
        client: Arc<dyn EvidentialClient>,
    ) -> Result<Self, String> {
        if trusted_hub_signers.is_empty() {
            return Err(
                "FAIL_CLOSED: trusted_hub_signers must contain at least one verifying key".into(),
            );
        }
        if min_quorum == 0 || min_quorum > trusted_hub_signers.len() {
            return Err(format!(
                "FAIL_CLOSED: invalid min_quorum={min_quorum} for {} trusted hub signers (require 1 <= k <= n)",
                trusted_hub_signers.len()
            ));
        }
        let mut seen = HashSet::with_capacity(trusted_hub_signers.len());
        for vk in &trusted_hub_signers {
            if !seen.insert(vk.to_bytes()) {
                return Err("FAIL_CLOSED: duplicate verifying key in trusted_hub_signers".into());
            }
        }
        Ok(Self {
            signing_key,
            trusted_hub_signers,
            min_quorum,
            allowed_peers,
            client,
            runtime_adapter: None,
            quarantine_state: None,
            trusted_workloads: None,
        })
    }

    /// Configura a allowlist fechada de identidades de workload confiáveis aceitas em `anchor_receipt`.
    ///
    /// Nota: uma allowlist vazia (`vec![]`) será rejeitada em tempo de execução por `anchor_receipt`
    /// em modo fail-closed. Prefira [`Self::try_with_trusted_workloads`] para falhar fechado já na
    /// construção do serviço.
    #[must_use]
    pub fn with_trusted_workloads(mut self, workloads: Vec<WorkloadIdentityBinding>) -> Self {
        self.trusted_workloads = Some(workloads);
        self
    }

    /// Configura a allowlist fechada de identidades de workload confiáveis aceitas em `anchor_receipt`,
    /// falhando fechado se `workloads` estiver vazio.
    pub fn try_with_trusted_workloads(
        mut self,
        workloads: Vec<WorkloadIdentityBinding>,
    ) -> Result<Self, String> {
        if workloads.is_empty() {
            return Err("FAIL_CLOSED: trusted_workloads não pode ser vazio".into());
        }
        self.trusted_workloads = Some(workloads);
        Ok(self)
    }

    /// Retorna a allowlist fechada de identidades de workload confiáveis, quando configurada.
    #[must_use]
    pub fn trusted_workloads(&self) -> Option<&[WorkloadIdentityBinding]> {
        self.trusted_workloads.as_deref()
    }

    /// Conecta opcionalmente o estado de quarentena L10 e auditoria correlacionada.
    #[must_use]
    pub fn with_quarantine_state(
        mut self,
        state: Option<Arc<crate::quarantine::L10QuarantineState>>,
    ) -> Self {
        self.quarantine_state = state;
        self
    }

    /// Retorna o estado de quarentena L10 conectado, quando configurado.
    #[must_use]
    pub fn quarantine_state(&self) -> Option<&Arc<crate::quarantine::L10QuarantineState>> {
        self.quarantine_state.as_ref()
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

    /// Retorna o quórum mínimo configurado (`k`).
    #[must_use]
    pub fn min_quorum(&self) -> usize {
        self.min_quorum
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
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined_async("evidence_anchor").await?;
        }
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

        let (env_digest, matched_signer) = self
            .trusted_hub_signers
            .iter()
            .find_map(|vk| verify_evidence(&envelope, vk).ok().map(|d| (d, *vk)))
            .ok_or_else(|| {
                Status::permission_denied(
                    "FAIL_CLOSED: untrusted signer or invalid EvidenceEnvelope signature",
                )
            })?;
        let rcpt_digest = verify_receipt(&receipt, &matched_signer).map_err(|err| {
            Status::permission_denied(format!(
                "FAIL_CLOSED: untrusted signer or invalid receipt: {err}"
            ))
        })?;

        #[cfg(not(any(test, feature = "test-constitutional-evaluator")))]
        let Some(trusted_workloads) =
            resolve_anchor_trusted_workloads(self.trusted_workloads.as_deref(), true)
                .map_err(Status::failed_precondition)?
        else {
            return Err(Status::failed_precondition(
                "FAIL_CLOSED: trusted_workloads é obrigatório e não pode ser vazio em produção",
            ));
        };

        #[cfg(any(test, feature = "test-constitutional-evaluator"))]
        let trusted_workloads =
            resolve_anchor_trusted_workloads(self.trusted_workloads.as_deref(), false)
                .map_err(Status::failed_precondition)?;

        let mut verified_attestation_signers: HashSet<[u8; 32]> = HashSet::new();
        for att in &req.attestations {
            if !att.approved {
                continue;
            }
            let subject_matches = att.subject_digest == receipt.proposal_digest
                || att.subject_digest == receipt.verdict_digest
                || att.subject_digest == receipt.intent_digest;
            if !subject_matches {
                continue;
            }
            if validate_production_workload_binding(
                "CrossValidationAttestation",
                att.workload_identity.as_ref(),
            )
            .is_err()
            {
                continue;
            }
            for vk in &self.trusted_hub_signers {
                #[cfg(not(any(test, feature = "test-constitutional-evaluator")))]
                let verified =
                    verify_attestation_with_trusted_workloads(att, vk, trusted_workloads);

                #[cfg(any(test, feature = "test-constitutional-evaluator"))]
                let verified = match trusted_workloads {
                    Some(trusted) => verify_attestation_with_trusted_workloads(att, vk, trusted),
                    None => verify_attestation(att, vk),
                };

                if verified.is_ok() {
                    verified_attestation_signers.insert(vk.to_bytes());
                    break;
                }
            }
        }

        if self.min_quorum > 1 && verified_attestation_signers.len() < self.min_quorum {
            return Err(Status::failed_precondition(format!(
                "FAIL_CLOSED: QUORUM_NOT_MET: required {} distinct trusted hub attestations, got {}",
                self.min_quorum,
                verified_attestation_signers.len()
            )));
        }

        let payload = serde_json::to_vec(&json!({
            "protocol_version": PROTOCOL_VERSION,
            "evidence_digest": hex::encode(env_digest),
            "receipt_digest": hex::encode(rcpt_digest),
            "receipt_id": receipt.receipt_id,
            "tenant_id": envelope.tenant_id,
            "status": receipt.status,
            "quorum_attestations": verified_attestation_signers.len(),
            "min_quorum": self.min_quorum,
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

        if let Some(q) = &self.quarantine_state {
            q.emit_audit_record_async(
                "evidence_anchor",
                "receipt_anchored",
                &receipt.receipt_id,
                rcpt_digest.to_vec(),
                &format!("sequence_index={}", anchored.record.index),
            )
            .await?;
        }

        tracing::info!(
            event = "evidence_anchor.anchored",
            peer = %peer_id,
            sequence_index = anchored.record.index,
            quorum_attestations = verified_attestation_signers.len(),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(response))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_evidence_client::FailClosedClient;

    fn sample_workload() -> WorkloadIdentityBinding {
        WorkloadIdentityBinding {
            workload_id: "arkhe-verifier:prod-hub-1".into(),
            binary_sha256: vec![0x11; 32],
            trusted_base_manifest_digest: vec![0x22; 32],
            compiler_version: "rustc 1.85.0".into(),
        }
    }

    #[test]
    fn resolve_anchor_trusted_workloads_production_rejects_none_and_empty() {
        let err_none = resolve_anchor_trusted_workloads(None, true).unwrap_err();
        assert!(
            err_none.contains(
                "FAIL_CLOSED: trusted_workloads é obrigatório e não pode ser vazio em produção"
            ),
            "mensagem inesperada para None em produção: {err_none}"
        );

        let err_empty = resolve_anchor_trusted_workloads(Some(&[]), true).unwrap_err();
        assert!(
            err_empty.contains(
                "FAIL_CLOSED: trusted_workloads é obrigatório e não pode ser vazio em produção"
            ),
            "mensagem inesperada para Some(&[]) em produção: {err_empty}"
        );

        let workloads = [sample_workload()];
        let resolved = resolve_anchor_trusted_workloads(Some(&workloads), true)
            .expect("allowlist não vazia deve ser aceita em produção");
        assert_eq!(resolved, Some(workloads.as_slice()));
    }

    #[test]
    fn resolve_anchor_trusted_workloads_test_mode_rejects_empty_and_allows_none() {
        let err_empty = resolve_anchor_trusted_workloads(Some(&[]), false).unwrap_err();
        assert!(
            err_empty.contains("FAIL_CLOSED: trusted_workloads não pode ser vazio"),
            "mensagem inesperada para Some(&[]) em teste: {err_empty}"
        );

        assert_eq!(
            resolve_anchor_trusted_workloads(None, false)
                .expect("None deve permanecer compatível em builds de teste"),
            None
        );

        let workloads = [sample_workload()];
        assert_eq!(
            resolve_anchor_trusted_workloads(Some(&workloads), false)
                .expect("allowlist não vazia deve ser aceita em teste"),
            Some(workloads.as_slice())
        );
    }

    #[test]
    fn try_with_trusted_workloads_rejects_empty_fail_closed() {
        let anchor_key = SigningKey::from_bytes(&[1u8; 32]);
        let hub_key = SigningKey::from_bytes(&[2u8; 32]);

        let svc = EvidenceAnchorGrpcService::try_new(
            anchor_key.clone(),
            vec![hub_key.verifying_key()],
            1,
            vec!["runtime.arkhe.local".into()],
            Arc::new(FailClosedClient::new("test")),
        )
        .unwrap();

        let err = match svc.try_with_trusted_workloads(vec![]) {
            Ok(_) => panic!("allowlist vazia deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.contains("FAIL_CLOSED: trusted_workloads"),
            "mensagem inesperada: {err}"
        );

        let workloads = vec![sample_workload()];
        let svc_ok = EvidenceAnchorGrpcService::try_new(
            anchor_key,
            vec![hub_key.verifying_key()],
            1,
            vec!["runtime.arkhe.local".into()],
            Arc::new(FailClosedClient::new("test")),
        )
        .unwrap()
        .try_with_trusted_workloads(workloads.clone())
        .expect("allowlist não vazia deve ser aceita");
        assert_eq!(svc_ok.trusted_workloads(), Some(workloads.as_slice()));
    }
}
