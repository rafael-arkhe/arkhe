//! Camada 4 — Proveniência evidencial em enclave TEE (`arkhe-evidence-client`).
//!
//! Persiste recibos assinados exclusivamente por meio de [`MtlsEvidentialClient`]
//! ou [`FailClosedClient`], comunicando com `arkhe-evidence-service` em processo
//! separado. Nunca importa `arkhe-evidence-service` nem `local-dev-simulator`.

use std::sync::Arc;

use arkhe_evidence_client::{
    EvidentialClient, FailClosedClient, MtlsClientConfig, MtlsEvidentialClient, PinnedEnclaveTrust,
    TeePlatform, VerifiedReceipt,
};
use serde::{Deserialize, Serialize};

use crate::cognition::CognitiveProposal;
use crate::containment::{
    canonical_intent_hash_hex, canonical_tool_arguments_hash_hex, ContainmentDecision,
};
use crate::error::DaemonError;
use crate::execution::ExecutionTarget;
use crate::formal::FormalVerificationReceipt;

const OPEN_WEIGHT_BUNDLE_DOMAIN: &[u8] = b"arkhe-open-weight-bundle-v1";
const TEE_QUOTE_DIGEST_DOMAIN: &[u8] = b"arkhe-tee-quote-digest-v1";

/// Identificador canônico da política zero-trust exigida na Camada 5.
pub const ZERO_TRUST_POLICY_V1: &str = "zero-trust:fail-closed-v1";

/// Retorna o identificador canônico da interface autorizada pela mediação zero-trust de microkernel
/// para o destino de execução informado.
pub fn allowed_interface_for_target(target: ExecutionTarget) -> &'static str {
    target.canonical_interface()
}

/// Calcula o digest BLAKE3 canônico separado por domínio de um bundle open-weight
/// vinculando `model_id`, `integrity_hash` e `allowed_interface`.
pub fn compute_open_weight_bundle_hash(
    model_id: &str,
    integrity_hash: &str,
    allowed_interface: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OPEN_WEIGHT_BUNDLE_DOMAIN);
    for field in [model_id, integrity_hash, allowed_interface] {
        hasher.update(&(field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize().as_bytes())
}

/// Calcula o digest BLAKE3 canônico separado por domínio da quote/atestação TEE
/// vinculando plataforma, medição do enclave e chave pública `ML-DSA-65` fixada.
pub fn compute_tee_quote_digest(
    platform: TeePlatform,
    enclave_measurement_hex: &str,
    enclave_public_key_hex: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TEE_QUOTE_DIGEST_DOMAIN);
    let tag = platform.domain_tag();
    hasher.update(&(tag.len() as u64).to_be_bytes());
    hasher.update(tag);
    hasher.update(&(enclave_measurement_hex.len() as u64).to_be_bytes());
    hasher.update(enclave_measurement_hex.as_bytes());
    hasher.update(&(enclave_public_key_hex.len() as u64).to_be_bytes());
    hasher.update(enclave_public_key_hex.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Evidência canônica por ferramenta vinculando nome, recurso e digest BLAKE3 dos argumentos.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttestedToolEvidence {
    /// Nome da ferramenta aprovada.
    pub tool_name: String,
    /// Recurso alvo autorizado.
    pub resource: String,
    /// Hash BLAKE3 hexadecimal canônico de `arguments_json`.
    pub arguments_hash_hex: String,
}

/// Registro canônico assinado pelo enclave TEE na Camada 4 e reverificado na Camada 5.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CanonicalIntentEvidence {
    /// Identificador único da intenção.
    pub intent_id: String,
    /// Sujeito autenticado solicitante.
    pub subject: String,
    /// Identificador da sessão.
    pub session_id: String,
    /// Hash BLAKE3 hexadecimal canônico da intenção textual.
    pub intent_hash_hex: String,
    /// Resumo do plano cognitivo gerado na Camada 1.
    pub plan_summary: String,
    /// Lista de nomes de ferramentas aprovadas na Camada 2.
    pub approved_tools: Vec<String>,
    /// Lista detalhada de ferramentas com digests canônicos dos argumentos aprovados.
    pub attested_tools: Vec<AttestedToolEvidence>,
    /// Versão constitucional aplicada na Camada 2.
    pub constitution_version: u64,
    /// Hash hexadecimal do bloco gravado na `TemporalHashChain`.
    pub containment_block_hash_hex: String,
    /// Veredito textual retornado pelo kernel Lean 4 (`"OK"`).
    pub lean_verdict: String,
    /// Pontuação de segurança quantizada (`1e6`).
    pub safety_e6: u64,
    /// Utilidade humana quantizada (`1e6`).
    pub utility_e6: u64,
    /// Capacidade quantizada (`1e6`).
    pub capability_e6: u64,
    /// Contador monotônico de violações mantido pelo daemon.
    pub violations: u64,
    /// Hash hexadecimal do registro RSI, quando aplicável.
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
    /// Identificador canônico do modelo open-weight vinculado ao plano cognitivo.
    pub model_id: String,
    /// Hash BLAKE3 hexadecimal (64 dígitos) de integridade do bundle/pesos open-weight.
    pub integrity_hash: String,
    /// Interface autorizada pela política zero-trust (`"local-aavm"` ou `"external-arkhe-chain"`).
    pub allowed_interface: String,
    /// Digest BLAKE3 canônico do bundle open-weight (`model_id` + `integrity_hash` + `allowed_interface`).
    pub open_weight_bundle_hash: String,
    /// Medição do enclave TEE (`MRTD`/`PCR0`) vinculada à política `PinnedEnclaveTrust`.
    pub tee_measurement_hex: String,
    /// Digest BLAKE3 hexadecimal da quote/atestação TEE vinculada ao recibo.
    pub tee_quote_digest: String,
    /// Política zero-trust ativa exigida para liberação na Camada 5.
    pub zero_trust_policy: String,
    /// Veredito da política zero-trust do microkernel (deve ser `"ALLOW"`).
    pub microkernel_policy_verdict: String,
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

    /// Retorna a política [`PinnedEnclaveTrust`] configurada quando conectado via mTLS ao enclave TEE.
    pub fn pinned_trust(&self) -> Option<&PinnedEnclaveTrust> {
        self.pinned_trust.as_ref()
    }

    /// Persiste o registro canônico da transição aprovada no enclave TEE e exige
    /// um [`VerifiedReceipt`] criptograficamente verificado antes de liberar a Camada 5.
    pub async fn commit_verified_transition(
        &self,
        intent_id: &str,
        subject: &str,
        target: ExecutionTarget,
        proposal: &CognitiveProposal,
        containment: &ContainmentDecision,
        formal: &FormalVerificationReceipt,
    ) -> Result<VerifiedReceipt, DaemonError> {
        let expected_intent_hash = canonical_intent_hash_hex(&proposal.intent);
        if expected_intent_hash != containment.intent_hash_hex {
            return Err(DaemonError::EvidenceFailedClosed(
                "divergência entre digest da intenção da Camada 1 e da Camada 2".to_string(),
            ));
        }

        if containment.tool_argument_hashes.len() != proposal.proposed_tools.len() {
            return Err(DaemonError::EvidenceFailedClosed(
                "divergência na quantidade de ferramentas entre Camada 1 e Camada 2".to_string(),
            ));
        }

        let mut attested_tools = Vec::with_capacity(proposal.proposed_tools.len());
        for (tool, digest) in proposal
            .proposed_tools
            .iter()
            .zip(containment.tool_argument_hashes.iter())
        {
            let recomputed = canonical_tool_arguments_hash_hex(&tool.arguments_json)?;
            if tool.name != digest.tool_name
                || tool.resource != digest.resource
                || recomputed != digest.arguments_hash_hex
            {
                return Err(DaemonError::EvidenceFailedClosed(format!(
                    "divergência no digest dos argumentos da ferramenta '{}' antes do commit TEE",
                    tool.name
                )));
            }
            attested_tools.push(AttestedToolEvidence {
                tool_name: digest.tool_name.clone(),
                resource: digest.resource.clone(),
                arguments_hash_hex: digest.arguments_hash_hex.clone(),
            });
        }

        let expected_interface = allowed_interface_for_target(target);
        if proposal.allowed_interface != expected_interface {
            return Err(DaemonError::EvidenceFailedClosed(format!(
                "divergência entre allowed_interface da Camada 1 ('{}') e destino autorizado ('{expected_interface}')",
                proposal.allowed_interface
            )));
        }

        let open_weight_bundle_hash = compute_open_weight_bundle_hash(
            &proposal.model_id,
            &proposal.model_integrity_hash,
            &proposal.allowed_interface,
        );
        let tee_quote_digest = self
            .pinned_trust
            .as_ref()
            .map(|trust| {
                compute_tee_quote_digest(
                    trust.expected_platform,
                    &trust.expected_measurement_hex,
                    &trust.pinned_public_key_hex,
                )
            })
            .unwrap_or_default();

        let record = CanonicalIntentEvidence {
            intent_id: intent_id.to_string(),
            subject: subject.to_string(),
            session_id: proposal.session_id.clone(),
            intent_hash_hex: containment.intent_hash_hex.clone(),
            plan_summary: proposal.plan_summary.clone(),
            approved_tools: containment.approved_tools.clone(),
            attested_tools,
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
            model_id: proposal.model_id.clone(),
            integrity_hash: proposal.model_integrity_hash.clone(),
            allowed_interface: proposal.allowed_interface.clone(),
            open_weight_bundle_hash,
            tee_measurement_hex: self
                .pinned_trust
                .as_ref()
                .map(|trust| trust.expected_measurement_hex.clone())
                .unwrap_or_default(),
            tee_quote_digest,
            zero_trust_policy: ZERO_TRUST_POLICY_V1.to_string(),
            microkernel_policy_verdict: "ALLOW".to_string(),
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
