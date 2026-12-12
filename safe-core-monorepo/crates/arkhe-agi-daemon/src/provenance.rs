//! Camada 4 — Proveniência evidencial em enclave TEE (`arkhe-evidence-client`).
//!
//! Persiste recibos assinados exclusivamente por meio de [`MtlsEvidentialClient`]
//! ou [`FailClosedClient`], comunicando com `arkhe-evidence-service` em processo
//! separado. Nunca importa `arkhe-evidence-service` nem `local-dev-simulator`.

use std::sync::Arc;

use arkhe_evidence_client::{
    EvidentialClient, EvidentialReceipt, FailClosedClient, MtlsClientConfig, MtlsEvidentialClient,
};
use serde::Serialize;

use crate::cognition::CognitiveProposal;
use crate::containment::ContainmentDecision;
use crate::error::DaemonError;
use crate::formal::FormalVerificationReceipt;

#[derive(Serialize)]
struct CanonicalIntentEvidence<'a> {
    intent_id: &'a str,
    subject: &'a str,
    session_id: &'a str,
    plan_summary: &'a str,
    approved_tools: &'a [String],
    constitution_version: u64,
    containment_block_hash_hex: &'a str,
    lean_verdict: String,
    safety_e6: u64,
    utility_e6: u64,
    capability_e6: u64,
    violations: u64,
    rsi_record_hash_hex: Option<&'a str>,
}

/// Estágio de proveniência fail-closed conectado exclusivamente a [`EvidentialClient`].
pub struct EvidenceStage {
    client: Arc<dyn EvidentialClient>,
}

impl EvidenceStage {
    /// Constrói o estágio com cliente mTLS + SPIFFE apontando para `arkhe-evidence-service` remoto.
    pub fn from_mtls(config: MtlsClientConfig) -> Result<Self, DaemonError> {
        let client = MtlsEvidentialClient::new(config)
            .map_err(|e| DaemonError::EvidenceFailedClosed(e.to_string()))?;
        Ok(Self {
            client: Arc::new(client),
        })
    }

    /// Constrói o estágio em modo estritamente fail-closed usando [`FailClosedClient`].
    pub fn fail_closed(reason: impl Into<String>) -> Self {
        Self {
            client: Arc::new(FailClosedClient::new(reason)),
        }
    }

    /// Constrói o estágio a partir de uma referência [`Arc<dyn EvidentialClient>`].
    pub fn from_client(client: Arc<dyn EvidentialClient>) -> Self {
        Self { client }
    }

    /// Retorna o cliente evidencial compartilhado para uso em `arkhe-agent-vm` (`EvidenceBus`).
    pub fn client(&self) -> Arc<dyn EvidentialClient> {
        Arc::clone(&self.client)
    }

    /// Persiste o registro canônico da transição aprovada no enclave TEE e exige
    /// um [`EvidentialReceipt`] assinado antes de liberar a Camada 5.
    pub async fn commit_verified_transition(
        &self,
        intent_id: &str,
        subject: &str,
        proposal: &CognitiveProposal,
        containment: &ContainmentDecision,
        formal: &FormalVerificationReceipt,
    ) -> Result<EvidentialReceipt, DaemonError> {
        let record = CanonicalIntentEvidence {
            intent_id,
            subject,
            session_id: &proposal.session_id,
            plan_summary: &proposal.plan_summary,
            approved_tools: &containment.approved_tools,
            constitution_version: containment.constitution_version,
            containment_block_hash_hex: &containment.temporal_block_hash_hex,
            lean_verdict: formal.verdict.to_string(),
            safety_e6: formal.transition.next.safety_e6,
            utility_e6: formal.transition.next.utility_e6,
            capability_e6: formal.transition.next.capability_e6,
            violations: formal.transition.next_violations,
            rsi_record_hash_hex: proposal.rsi_record_hash_hex.as_deref(),
        };

        let payload = serde_json::to_vec(&record).map_err(|e| {
            DaemonError::EvidenceFailedClosed(format!(
                "falha ao serializar payload evidencial: {e}"
            ))
        })?;

        self.client
            .append(payload)
            .await
            .map_err(|e| DaemonError::EvidenceFailedClosed(e.to_string()))
    }
}
