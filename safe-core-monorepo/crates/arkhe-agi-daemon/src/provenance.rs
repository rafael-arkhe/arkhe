//! Camada 4 — Proveniência evidencial em enclave TEE (`arkhe-evidence-client`).
//!
//! Persiste recibos assinados exclusivamente por meio de [`MtlsEvidentialClient`]
//! ou [`FailClosedClient`], comunicando com `arkhe-evidence-service` em processo
//! separado. Nunca importa `arkhe-evidence-service` nem `local-dev-simulator`.

use std::sync::Arc;

use arkhe_evidence_client::{
    EvidentialClient, FailClosedClient, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust,
    VerifiedReceipt,
};
use serde::{Deserialize, Serialize};

use crate::cognition::CognitiveProposal;
use crate::containment::ContainmentDecision;
use crate::error::DaemonError;
use crate::formal::FormalVerificationReceipt;

/// Registro canônico de evidência da intenção comprometido no enclave TEE antes da Camada 5.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalIntentEvidence {
    /// Identificador único da intenção.
    pub intent_id: String,
    /// Sujeito autenticado.
    pub subject: String,
    /// Identificador de sessão.
    pub session_id: String,
    /// Resumo do plano cognitivo.
    pub plan_summary: String,
    /// Ferramentas aprovadas pela Camada 2.
    pub approved_tools: Vec<String>,
    /// Versão da política constitucional aplicada.
    pub constitution_version: u64,
    /// Hash do bloco gravado na `TemporalHashChain` na Camada 2.
    pub containment_block_hash_hex: String,
    /// Veredito formal do kernel Lean 4.
    pub lean_verdict: String,
    /// Pontuação de segurança quantizada (e6).
    pub safety_e6: u64,
    /// Utilidade quantizada (e6).
    pub utility_e6: u64,
    /// Capacidade quantizada (e6).
    pub capability_e6: u64,
    /// Contador acumulado de violações.
    pub violations: u64,
    /// Hash do registro RSI, quando aplicável.
    pub rsi_record_hash_hex: Option<String>,
    /// Identificador da atestação empírica verificada.
    pub attestation_id: String,
    /// Identificador da chave do avaliador (ou `"local-aavm-dry-run"`).
    pub evaluator_key_id: String,
    /// Digest BLAKE3 hexadecimal da atestação empírica verificada.
    pub attestation_digest_hex: String,
    /// Hash BLAKE3 hexadecimal da intenção vinculada pela atestação.
    pub intent_hash: String,
    /// Hashes BLAKE3 hexadecimais de cada chamada de ferramenta vinculada pela atestação.
    pub tool_arguments_hashes: Vec<String>,
    /// Digest BLAKE3 hexadecimal agregado do payload canônico da atestação.
    pub payload_digest_hex: String,
}

/// Estágio de proveniência fail-closed conectado exclusivamente a [`EvidentialClient`].
pub struct EvidenceStage {
    client: Arc<dyn EvidentialClient>,
    pinned_trust: Option<PinnedEnclaveTrust>,
}

impl EvidenceStage {
    /// Constrói o estágio com cliente mTLS + SPIFFE apontando para `arkhe-evidence-service` remoto.
    pub fn from_mtls(config: MtlsClientConfig) -> Result<Self, DaemonError> {
        let pinned_trust = config.pinned_trust.clone();
        let client = MtlsEvidentialClient::new(config)
            .map_err(|e| DaemonError::EvidenceFailedClosed(e.to_string()))?;
        Ok(Self {
            client: Arc::new(client),
            pinned_trust: Some(pinned_trust),
        })
    }

    /// Constrói o estágio em modo estritamente fail-closed usando [`FailClosedClient`].
    pub fn fail_closed(reason: impl Into<String>) -> Self {
        Self {
            client: Arc::new(FailClosedClient::new(reason)),
            pinned_trust: None,
        }
    }

    /// Constrói o estágio a partir de uma referência [`Arc<dyn EvidentialClient>`].
    pub fn from_client(client: Arc<dyn EvidentialClient>) -> Self {
        Self {
            client,
            pinned_trust: None,
        }
    }

    /// Retorna o cliente evidencial compartilhado para uso em `arkhe-agent-vm` (`EvidenceBus`).
    pub fn client(&self) -> Arc<dyn EvidentialClient> {
        Arc::clone(&self.client)
    }

    /// Retorna a política de confiança fixada do enclave quando configurada via mTLS.
    pub fn pinned_trust(&self) -> Option<&PinnedEnclaveTrust> {
        self.pinned_trust.as_ref()
    }

    /// Persiste o registro canônico da transição aprovada no enclave TEE e exige
    /// um [`VerifiedReceipt`] criptograficamente verificado antes de liberar a Camada 5.
    pub async fn commit_verified_transition(
        &self,
        intent_id: &str,
        subject: &str,
        proposal: &CognitiveProposal,
        containment: &ContainmentDecision,
        formal: &FormalVerificationReceipt,
    ) -> Result<VerifiedReceipt, DaemonError> {
        let record = CanonicalIntentEvidence {
            intent_id: intent_id.to_string(),
            subject: subject.to_string(),
            session_id: proposal.session_id.clone(),
            plan_summary: proposal.plan_summary.clone(),
            approved_tools: containment.approved_tools.clone(),
            constitution_version: containment.constitution_version,
            containment_block_hash_hex: containment.temporal_block_hash_hex.clone(),
            lean_verdict: formal.verdict.to_string(),
            safety_e6: formal.transition.next.safety_e6,
            utility_e6: formal.transition.next.utility_e6,
            capability_e6: formal.transition.next.capability_e6,
            violations: formal.transition.next_violations,
            rsi_record_hash_hex: proposal.rsi_record_hash_hex.clone(),
            attestation_id: proposal.attestation.attestation_id.clone(),
            evaluator_key_id: proposal.attestation.evaluator_key_id.clone(),
            attestation_digest_hex: proposal.attestation.attestation_digest_hex.clone(),
            intent_hash: proposal.attestation.payload_digest.intent_hash.clone(),
            tool_arguments_hashes: proposal
                .attestation
                .payload_digest
                .tool_arguments_hashes
                .clone(),
            payload_digest_hex: proposal.attestation.payload_digest.payload_digest.clone(),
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
