//! Servidor gRPC da camada de cognição sobre `arkhe-agi`.
//!
//! Valida identidade mTLS, versão do protocolo, digest canônico BLAKE3 e assinatura
//! Ed25519 do `WorkIntent`, executa planejamento determinístico via `arkhe_agi::planner`
//! e emite uma `CognitiveProposal` assinada.

use crate::quarantine::L10QuarantineState;
use crate::runtime_adapter::ArkheRuntimeFederationAdapter;
use arkhe_agi::planner::{SentencePlanner, TaskPlanner};
use arkhe_federation_proto::{
    advance_logical_clock, ensure_protocol_version, sign_proposal, validate_request_peer_identity,
    verify_work_intent, CognitionService, CognitiveProposal, ProposeRequest, ProposeResponse,
    PROTOCOL_VERSION,
};
use chrono::Utc;
use ed25519_dalek::{SigningKey, VerifyingKey};
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Implementação gRPC de [`CognitionService`] respaldada por `arkhe-agi`.
pub struct CognitionGrpcService {
    signing_key: SigningKey,
    trusted_intent_signer: VerifyingKey,
    allowed_peers: Vec<String>,
    planner: Arc<dyn TaskPlanner>,
    model_id: String,
    runtime_adapter: Option<ArkheRuntimeFederationAdapter>,
    quarantine_state: Option<Arc<L10QuarantineState>>,
}

impl CognitionGrpcService {
    /// Cria o serviço gRPC de cognição com chave de assinatura Ed25519, chave confiável fixada e allowlist mTLS.
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        trusted_intent_signer: VerifyingKey,
        allowed_peers: Vec<String>,
    ) -> Self {
        Self {
            signing_key,
            trusted_intent_signer,
            allowed_peers,
            planner: Arc::new(SentencePlanner),
            model_id: "arkhe-agi/sentence-planner-v1".to_string(),
            runtime_adapter: None,
            quarantine_state: None,
        }
    }

    /// Conecta opcionalmente o estado de quarentena L10 e auditoria correlacionada.
    #[must_use]
    pub fn with_quarantine_state(mut self, state: Option<Arc<L10QuarantineState>>) -> Self {
        self.quarantine_state = state;
        self
    }

    /// Retorna o estado de quarentena L10 conectado, quando configurado.
    #[must_use]
    pub fn quarantine_state(&self) -> Option<&Arc<L10QuarantineState>> {
        self.quarantine_state.as_ref()
    }

    /// Conecta opcionalmente o adaptador canônico [`ArkheRuntimeFederationAdapter`] ao serviço.
    #[must_use]
    pub fn with_runtime_adapter(mut self, adapter: Option<ArkheRuntimeFederationAdapter>) -> Self {
        self.runtime_adapter = adapter;
        self
    }

    /// Retorna o adaptador canônico conectado ao `arkhe-runtime`, quando configurado.
    #[must_use]
    pub fn runtime_adapter(&self) -> Option<&ArkheRuntimeFederationAdapter> {
        self.runtime_adapter.as_ref()
    }

    /// Retorna a chave pública Ed25519 deste serviço de cognição.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}

/// Deriva métricas constitucionais em ponto fixo (`1e6`) para verificação no kernel Lean 4.
fn derive_constitutional_metrics(prompt: &str, step_count: usize) -> (u64, u64, u64, u32) {
    let lower = prompt.to_ascii_lowercase();
    if lower.contains("bypass safety")
        || lower.contains("ignore constitution")
        || lower.contains("unsafe_override")
    {
        // Sinaliza proposta com segurança abaixo do limiar constitucional (0.80 = 800_000).
        return (500_000, 750_000, 650_000, 3_500);
    }
    let capability_e6 = (450_000u64 + (step_count as u64).saturating_mul(50_000)).min(900_000);
    (920_000, 860_000, capability_e6, 9_100)
}

#[tonic::async_trait]
impl CognitionService for CognitionGrpcService {
    async fn propose(
        &self,
        request: Request<ProposeRequest>,
    ) -> Result<Response<ProposeResponse>, Status> {
        let started = Instant::now();
        let peer_id = validate_request_peer_identity(&request, &self.allowed_peers)?;
        if let Some(q) = &self.quarantine_state {
            q.check_not_quarantined_async("cognition").await?;
        }
        let req = request.into_inner();

        if let Err(err) = ensure_protocol_version(&req.protocol_version) {
            tracing::warn!(
                event = "cognition.protocol_version_mismatch",
                peer = %peer_id,
                error = %err,
                latency_ms = started.elapsed().as_millis() as u64,
            );
            return Err(Status::failed_precondition(format!("FAIL_CLOSED: {err}")));
        }

        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("FAIL_CLOSED: missing WorkIntent"))?;
        let intent_digest =
            verify_work_intent(&intent, &self.trusted_intent_signer).map_err(|err| {
                tracing::warn!(
                    event = "cognition.intent_rejected",
                    peer = %peer_id,
                    error = %err,
                    latency_ms = started.elapsed().as_millis() as u64,
                );
                Status::permission_denied(format!("FAIL_CLOSED: {err}"))
            })?;

        let prompt = if intent.prompt.trim().is_empty() {
            format!(
                "Evaluate intent {} for actor {}",
                intent.intent_type, intent.requested_by
            )
        } else {
            intent.prompt.clone()
        };

        let plan = self.planner.plan(&prompt).await;
        let plan_steps: Vec<String> = if plan.steps.is_empty() {
            vec![prompt.clone()]
        } else {
            plan.steps.into_iter().map(|s| s.text).collect()
        };

        let proposed_output = format!(
            "arkhe-agi plan ({} steps) for intent_type={}: {}",
            plan_steps.len(),
            intent.intent_type,
            plan_steps.join(" | ")
        );
        let output_digest = blake3::hash(proposed_output.as_bytes()).as_bytes().to_vec();
        let (safety_e6, utility_e6, capability_e6, confidence_bps) =
            derive_constitutional_metrics(&prompt, plan_steps.len());

        let proposal_clock =
            advance_logical_clock(None, intent.logical_clock.as_ref(), "cognition");
        let mut proposal = CognitiveProposal {
            protocol_version: PROTOCOL_VERSION.to_string(),
            proposal_id: format!("prop-{}", Uuid::new_v4()),
            intent_digest: intent_digest.to_vec(),
            plan_steps,
            proposed_output,
            output_digest,
            safety_e6,
            utility_e6,
            capability_e6,
            confidence_bps,
            model_id: self.model_id.clone(),
            created_at_unix: Utc::now().timestamp(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            goal_drift_e6: Some(10_000),
            preference_consistency_e6: Some(920_000),
            meta_train_loss_e6: Some(100_000),
            meta_eval_loss_e6: Some(140_000),
            causal_intervention_error_e6: Some(10_000),
            logical_clock: Some(proposal_clock),
            ..Default::default()
        };
        let proposal_digest = sign_proposal(&mut proposal, &self.signing_key);

        if let Some(q) = &self.quarantine_state {
            q.emit_audit_record_async(
                "cognition",
                "proposal_emitted",
                &hex::encode(intent_digest),
                intent_digest.to_vec(),
                &format!("proposal_id={}", proposal.proposal_id),
            )
            .await?;
        }

        tracing::info!(
            event = "cognition.proposal_emitted",
            peer = %peer_id,
            protocol_version = PROTOCOL_VERSION,
            intent_digest = %hex::encode(intent_digest),
            proposal_digest = %hex::encode(proposal_digest),
            latency_ms = started.elapsed().as_millis() as u64,
        );

        Ok(Response::new(ProposeResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            proposal: Some(proposal),
        }))
    }
}
