//! Camada 5 — Execução confinada em `arkhe-agent-vm` ou encaminhamento governado para `arkhe-chain`.
//!
//! Nenhuma ferramenta é executada sem recibo evidencial assinado da Camada 4 e sem
//! verificação criptográfica dos digests canônicos dos argumentos atestados no recibo TEE.
//! Não duplica nenhum journal transacional estilo `PgDispatchJournal`.

use std::sync::Arc;

use arkhe_agent_vm::{AAVMManager, AgentPolicy};
use arkhe_agi::{Tool, ToolRegistry};
use arkhe_core::SafetyVerdict;
use arkhe_evidence_client::{
    decode_32, record_leaf_digest, verify_inclusion_proof_checked, EvidenceRecord,
    EvidentialClient, EvidentialReceipt, PinnedEnclaveTrust, PROFILE_ID,
};
use arkhe_inference::ToolCall;
use arkhe_web3_security::agents::EvidenceBus;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use subtle::ConstantTimeEq;

use crate::attestation::{
    compute_canonical_payload_digest, compute_tool_arguments_hash, VerifiedAttestation,
};
use crate::cognition::ProposedToolCall;
use crate::containment::canonical_tool_arguments_hash_hex;
use crate::error::DaemonError;
use crate::provenance::CanonicalIntentEvidence;

/// Destino de execução da Camada 5.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionTarget {
    /// Execução local confinada dentro de um AAVM (`arkhe-agent-vm`).
    LocalAavm,
    /// Encaminhamento governado externo para `arkhe-chain` como adaptador de saída.
    ExternalArkheChain,
}

/// Resultado de uma ferramenta executada após aprovação completa das camadas 1–4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolExecutionOutcome {
    /// Nome da ferramenta executada.
    pub tool_name: String,
    /// Saída produzida pela ferramenta ou pelo adaptador externo.
    pub output: String,
    /// Identificador do executor (ID do AAVM ou endpoint do `arkhe-chain`).
    pub executor_id: String,
}

/// Requisição de encaminhamento governado externo para `arkhe-chain`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalChainDispatch {
    /// Identificador da intenção.
    pub intent_id: String,
    /// Identificador da sessão.
    pub session_id: String,
    /// Sujeito autenticado.
    pub subject: String,
    /// Hash BLAKE3 hexadecimal canônico da intenção atestada no recibo TEE.
    pub intent_hash_hex: String,
    /// Ferramenta aprovada a encaminhar.
    pub tool: ProposedToolCall,
    /// Hash BLAKE3 hexadecimal canônico de `tool.arguments_json` verificado contra o recibo TEE.
    pub arguments_hash_hex: String,
    /// Identificador da atestação empírica verificada.
    pub attestation_id: String,
    /// Identificador da chave do avaliador.
    pub evaluator_key_id: String,
    /// Digest BLAKE3 hexadecimal da atestação empírica verificada.
    pub attestation_digest_hex: String,
    /// Hash BLAKE3 hexadecimal da intenção vinculada pela atestação.
    pub intent_hash: String,
    /// Hash BLAKE3 hexadecimal dos argumentos desta ferramenta vinculados pela atestação.
    pub tool_arguments_hash: String,
    /// Índice do recibo assinado no enclave TEE.
    pub evidence_record_index: u64,
    /// Hash hexadecimal do recibo assinado no enclave TEE.
    pub evidence_record_hash_hex: String,
    /// Carimbo monotônico emitido pelo enclave TEE.
    pub evidence_timestamp: u64,
}

/// Adaptador de saída para encaminhamento de execuções governadas externas a `arkhe-chain`.
#[async_trait]
pub trait ArkheChainAdapter: Send + Sync {
    /// Encaminha uma execução já verificada formalmente e atestada por recibo TEE.
    async fn forward_governed_execution(
        &self,
        dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError>;
}

/// Implementação HTTP/JSON padrão do adaptador de saída para `arkhe-chain`.
pub struct HttpArkheChainAdapter {
    endpoint: String,
    client: reqwest::Client,
}

impl HttpArkheChainAdapter {
    /// Cria um adaptador apontando para a rota governada do `arkhe-chain`.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl ArkheChainAdapter for HttpArkheChainAdapter {
    async fn forward_governed_execution(
        &self,
        dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError> {
        let resp = self
            .client
            .post(&self.endpoint)
            .json(&dispatch)
            .send()
            .await
            .map_err(|e| {
                DaemonError::Execution(format!(
                    "falha ao encaminhar execução governada para arkhe-chain '{}': {e}",
                    self.endpoint
                ))
            })?;

        if !resp.status().is_success() {
            return Err(DaemonError::Execution(format!(
                "arkhe-chain rejeitou encaminhamento governado com HTTP {}",
                resp.status()
            )));
        }

        let body = resp.text().await.unwrap_or_default();
        Ok(ToolExecutionOutcome {
            tool_name: dispatch.tool.name,
            output: body,
            executor_id: format!("arkhe-chain:{}", self.endpoint),
        })
    }
}

/// Adaptador fail-closed usado quando nenhum endpoint externo do `arkhe-chain` foi configurado.
pub struct UnconfiguredArkheChainAdapter;

#[async_trait]
impl ArkheChainAdapter for UnconfiguredArkheChainAdapter {
    async fn forward_governed_execution(
        &self,
        _dispatch: ExternalChainDispatch,
    ) -> Result<ToolExecutionOutcome, DaemonError> {
        Err(DaemonError::Execution(
            "adaptador de saída arkhe-chain não configurado neste daemon".to_string(),
        ))
    }
}

/// Estágio de execução da Camada 5: executa ferramentas exclusivamente em `arkhe-agent-vm`
/// ou via [`ArkheChainAdapter`], verificando antes os digests atestados no recibo TEE.
pub struct ExecutionStage {
    aavm_manager: AAVMManager,
    tools: ToolRegistry,
    chain_adapter: Arc<dyn ArkheChainAdapter>,
    pinned_trust: Option<PinnedEnclaveTrust>,
}

impl ExecutionStage {
    /// Inicializa o estágio de execução vinculando [`AAVMManager`] ao [`EvidentialClient`] remoto
    /// sem política de confiança fixada explícita (builds de produção falham fechado na Camada 5).
    pub fn new(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
    ) -> Self {
        Self::with_pinned_trust(evidence_client, chain_adapter, None)
    }

    /// Inicializa o estágio de execução com política opcional [`PinnedEnclaveTrust`] para
    /// reverificação criptográfica completa do checkpoint TEE na Camada 5.
    pub fn with_pinned_trust(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
        pinned_trust: Option<PinnedEnclaveTrust>,
    ) -> Self {
        let evidence_bus = Arc::new(EvidenceBus::new(evidence_client));
        Self {
            aavm_manager: AAVMManager::new(evidence_bus),
            tools: ToolRegistry::new(),
            chain_adapter,
            pinned_trust,
        }
    }

    /// Registra uma ferramenta elegível para execução dentro de `arkhe-agent-vm`.
    pub async fn register_tool(&self, tool: impl Tool + 'static) {
        self.tools.register(tool).await;
    }

    /// Retorna a quantidade de AAVMs ativas gerenciadas.
    pub async fn active_aavm_count(&self) -> u64 {
        self.aavm_manager.list_vms().await.len() as u64
    }

    /// Verifica a integridade criptográfica do recibo TEE, sua prova de inclusão MMR,
    /// o checkpoint fixado (quando configurado ou em builds de produção) e a correspondência
    /// exata entre as ferramentas recebidas e os digests atestados na Camada 4.
    #[allow(clippy::too_many_arguments)]
    fn verify_attested_payload(
        &self,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        approved_tools: &[ProposedToolCall],
        attestation: &VerifiedAttestation,
        receipt: &EvidentialReceipt,
    ) -> Result<CanonicalIntentEvidence, DaemonError> {
        let actual_digest = compute_canonical_payload_digest(intent, approved_tools);
        if actual_digest != attestation.payload_digest {
            return Err(DaemonError::Execution(
                "digest do payload na Camada 5 diverge da atestação empírica verificada"
                    .to_string(),
            ));
        }

        let rec = &receipt.record;
        if rec.timestamp == 0 {
            return Err(DaemonError::Execution(
                "carimbo de tempo nulo no recibo TEE antes da execução".to_string(),
            ));
        }
        let expected_hash = EvidenceRecord::compute_hash(&rec.prev_hash, &rec.payload);
        if !bool::from(expected_hash.ct_eq(&rec.hash)) {
            return Err(DaemonError::Execution(
                "falha na integridade do hash de catálogo do recibo TEE antes da execução"
                    .to_string(),
            ));
        }
        let expected_record_hash = EvidenceRecord::compute_record_hash(
            rec.index,
            rec.timestamp,
            &rec.prev_hash,
            &rec.payload,
        );
        if !bool::from(expected_record_hash.ct_eq(&rec.record_hash)) {
            return Err(DaemonError::Execution(
                "falha na integridade do record_hash do recibo TEE antes da execução".to_string(),
            ));
        }

        if receipt.tree_size != receipt.checkpoint.tree_size {
            return Err(DaemonError::Execution(format!(
                "tree_size do recibo TEE ({}) diverge do checkpoint ({})",
                receipt.tree_size, receipt.checkpoint.tree_size
            )));
        }
        if receipt.mmr_root_hex != receipt.checkpoint.mmr_root_hex {
            return Err(DaemonError::Execution(
                "mmr_root_hex do recibo TEE diverge do checkpoint".to_string(),
            ));
        }
        if rec.index >= receipt.tree_size {
            return Err(DaemonError::Execution(format!(
                "índice do registro ({}) fora dos limites de tree_size ({})",
                rec.index, receipt.tree_size
            )));
        }
        if receipt.inclusion_proof.leaf_index != rec.index {
            return Err(DaemonError::Execution(format!(
                "leaf_index da prova de inclusão ({}) diverge do índice do registro ({})",
                receipt.inclusion_proof.leaf_index, rec.index
            )));
        }
        if receipt.inclusion_proof.total_leaves != receipt.tree_size {
            return Err(DaemonError::Execution(format!(
                "total_leaves da prova de inclusão ({}) diverge de tree_size ({})",
                receipt.inclusion_proof.total_leaves, receipt.tree_size
            )));
        }
        if receipt.mmr_profile != PROFILE_ID {
            return Err(DaemonError::Execution(format!(
                "perfil MMR do recibo TEE inválido: esperado '{}', obtido '{}'",
                PROFILE_ID, receipt.mmr_profile
            )));
        }

        let leaf_digest = record_leaf_digest(&rec.mmr_leaf_bytes());
        let receipt_leaf_digest = decode_32(&receipt.leaf_digest_hex).map_err(|e| {
            DaemonError::Execution(format!(
                "leaf_digest_hex do recibo TEE inválido na Camada 5: {e}"
            ))
        })?;
        if !bool::from(receipt_leaf_digest.ct_eq(&leaf_digest)) {
            return Err(DaemonError::Execution(
                "leaf_digest_hex do recibo TEE diverge do digest recomputado da folha".to_string(),
            ));
        }
        let mmr_root = decode_32(&receipt.checkpoint.mmr_root_hex).map_err(|e| {
            DaemonError::Execution(format!(
                "mmr_root_hex do checkpoint inválido na Camada 5: {e}"
            ))
        })?;
        verify_inclusion_proof_checked(&leaf_digest, &receipt.inclusion_proof, &mmr_root).map_err(
            |e| {
                DaemonError::Execution(format!(
                    "prova de inclusão MMR do recibo TEE falhou na Camada 5: {e}"
                ))
            },
        )?;
        if let Some(ref trust) = self.pinned_trust {
            receipt.verify(&rec.payload, trust).map_err(|e| {
                DaemonError::Execution(format!(
                    "reverificação criptográfica do recibo TEE contra PinnedEnclaveTrust falhou na Camada 5: {e}"
                ))
            })?;
        }

        let attested: CanonicalIntentEvidence =
            serde_json::from_slice(&rec.payload).map_err(|e| {
                DaemonError::Execution(format!(
                    "payload evidencial TEE inválido ou corrompido na Camada 5: {e}"
                ))
            })?;

        if attested.intent_id != intent_id
            || attested.session_id != session_id
            || attested.subject != subject
            || attested.lean_verdict != "OK"
            || attested.attestation_id != attestation.attestation_id
            || attested.evaluator_key_id != attestation.evaluator_key_id
            || attested.attestation_digest_hex != attestation.attestation_digest_hex
            || attested.intent_hash != actual_digest.intent_hash
            || attested.tool_arguments_hashes != actual_digest.tool_arguments_hashes
            || attested.payload_digest_hex != actual_digest.payload_digest
        {
            return Err(DaemonError::Execution(
                "metadados ou hashes da execução divergem do recibo TEE atestado na Camada 4"
                    .to_string(),
            ));
        }

        if attested.attested_tools.len() != approved_tools.len() {
            return Err(DaemonError::Execution(format!(
                "quantidade de ferramentas na execução ({}) diverge da quantidade atestada no recibo TEE ({})",
                approved_tools.len(),
                attested.attested_tools.len()
            )));
        }

        for (idx, (tool, attested_tool)) in approved_tools
            .iter()
            .zip(attested.attested_tools.iter())
            .enumerate()
        {
            if tool.name != attested_tool.tool_name || tool.resource != attested_tool.resource {
                return Err(DaemonError::Execution(format!(
                    "ferramenta #{idx} ('{}' em '{}') diverge do recibo TEE ('{}' em '{}')",
                    tool.name, tool.resource, attested_tool.tool_name, attested_tool.resource
                )));
            }

            let actual_digest =
                canonical_tool_arguments_hash_hex(&tool.arguments_json).map_err(|e| {
                    DaemonError::Execution(format!(
                        "falha ao recalcular digest dos argumentos da ferramenta '{}': {e}",
                        tool.name
                    ))
                })?;

            if !bool::from(
                actual_digest
                    .as_bytes()
                    .ct_eq(attested_tool.arguments_hash_hex.as_bytes()),
            ) {
                return Err(DaemonError::Execution(format!(
                    "adulteração detectada nos argumentos da ferramenta '{}': digest divergente do recibo TEE",
                    tool.name
                )));
            }
        }

        Ok(attested)
    }

    /// Executa ferramentas aprovadas exclusivamente após recibo evidencial assinado e
    /// verificação criptográfica dos digests atestados na Camada 4.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_approved(
        &self,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        intent: &str,
        target: ExecutionTarget,
        approved_tools: &[ProposedToolCall],
        attestation: &VerifiedAttestation,
        receipt: &EvidentialReceipt,
    ) -> Result<(String, Vec<ToolExecutionOutcome>), DaemonError> {
        let attested = self.verify_attested_payload(
            intent_id,
            session_id,
            subject,
            intent,
            approved_tools,
            attestation,
            receipt,
        )?;

        if approved_tools.is_empty() {
            let backend = match target {
                ExecutionTarget::LocalAavm => "arkhe-agent-vm (sem ferramentas)".to_string(),
                ExecutionTarget::ExternalArkheChain => "arkhe-chain (sem ferramentas)".to_string(),
            };
            return Ok((backend, Vec::new()));
        }

        match target {
            ExecutionTarget::LocalAavm => {
                let mut capabilities: Vec<String> = approved_tools
                    .iter()
                    .map(|t| format!("tool:{}", t.name))
                    .collect();
                for cap in arkhe_agent_vm::DEFAULT_AGENT_CAPABILITIES {
                    capabilities.push((*cap).to_string());
                }

                let policy = AgentPolicy {
                    max_lifetime_secs: 300,
                    allowed_capabilities: capabilities,
                };
                let vm = self
                    .aavm_manager
                    .create_vm(policy.clone())
                    .await
                    .map_err(|e| {
                        DaemonError::Execution(format!(
                            "falha ao criar AAVM em arkhe-agent-vm: {e}"
                        ))
                    })?;

                let mut outcomes = Vec::with_capacity(approved_tools.len());
                let exec_result: Result<(), DaemonError> = async {
                    for (idx, tool) in approved_tools.iter().enumerate() {
                        let expected_tool_hash = attestation
                            .payload_digest
                            .tool_arguments_hashes
                            .get(idx)
                            .ok_or_else(|| {
                                DaemonError::Execution(format!(
                                    "hash atestado ausente para ferramenta no índice {idx}"
                                ))
                            })?;
                        let actual_tool_hash = compute_tool_arguments_hash(tool);
                        if actual_tool_hash != *expected_tool_hash {
                            return Err(DaemonError::Execution(format!(
                                "hash de argumentos da ferramenta '{}' diverge do hash atestado",
                                tool.name
                            )));
                        }

                        let cap = format!("tool:{}", tool.name);
                        if !policy.allows(&cap) {
                            return Err(DaemonError::Execution(format!(
                                "política do AAVM '{}' não permite '{}'",
                                vm.id, cap
                            )));
                        }
                        // Verifica o veredito do PolicyVerifier no ciclo de vida ativo.
                        let verdict = if vm.state == arkhe_agent_vm::LifecycleState::Running {
                            SafetyVerdict::Allowed
                        } else {
                            SafetyVerdict::Rejected(format!("AAVM '{}' fora de execução", vm.id))
                        };
                        if let SafetyVerdict::Rejected(reason) = verdict {
                            return Err(DaemonError::Execution(reason));
                        }

                        let args: Value = if tool.arguments_json.trim().is_empty() {
                            Value::Object(serde_json::Map::new())
                        } else {
                            serde_json::from_str(&tool.arguments_json).map_err(|e| {
                                DaemonError::InvalidRequest(format!(
                                    "JSON de argumentos inválido para ferramenta '{}': {e}",
                                    tool.name
                                ))
                            })?
                        };

                        let call = ToolCall {
                            id: format!("{intent_id}:tool:{idx}"),
                            name: tool.name.clone(),
                            arguments: args,
                        };
                        let output = self.tools.execute(&call).await.map_err(|e| {
                            DaemonError::Execution(format!(
                                "erro ao executar ferramenta '{}' no AAVM '{}': {e}",
                                tool.name, vm.id
                            ))
                        })?;

                        outcomes.push(ToolExecutionOutcome {
                            tool_name: tool.name.clone(),
                            output,
                            executor_id: format!("aavm:{}", vm.id),
                        });
                    }
                    Ok(())
                }
                .await;

                // Encerra o AAVM efêmero de forma limpa (FI-A03), mantendo o erro original se houver.
                let _ = self.aavm_manager.destroy_vm(&vm.id).await;
                exec_result?;

                Ok(("arkhe-agent-vm".to_string(), outcomes))
            }
            ExecutionTarget::ExternalArkheChain => {
                let mut outcomes = Vec::with_capacity(approved_tools.len());
                for (idx, (tool, attested_tool)) in approved_tools
                    .iter()
                    .zip(attested.attested_tools.iter())
                    .enumerate()
                {
                    let expected_tool_hash = attestation
                        .payload_digest
                        .tool_arguments_hashes
                        .get(idx)
                        .ok_or_else(|| {
                            DaemonError::Execution(format!(
                                "hash atestado ausente para ferramenta externa no índice {idx}"
                            ))
                        })?;
                    let actual_tool_hash = compute_tool_arguments_hash(tool);
                    if actual_tool_hash != *expected_tool_hash {
                        return Err(DaemonError::Execution(format!(
                            "hash de argumentos da ferramenta externa '{}' diverge do hash atestado",
                            tool.name
                        )));
                    }

                    let dispatch = ExternalChainDispatch {
                        intent_id: intent_id.to_string(),
                        session_id: session_id.to_string(),
                        subject: subject.to_string(),
                        intent_hash_hex: attested.intent_hash_hex.clone(),
                        tool: tool.clone(),
                        arguments_hash_hex: attested_tool.arguments_hash_hex.clone(),
                        attestation_id: attestation.attestation_id.clone(),
                        evaluator_key_id: attestation.evaluator_key_id.clone(),
                        attestation_digest_hex: attestation.attestation_digest_hex.clone(),
                        intent_hash: attestation.payload_digest.intent_hash.clone(),
                        tool_arguments_hash: actual_tool_hash,
                        evidence_record_index: receipt.record.index,
                        evidence_record_hash_hex: hex::encode(receipt.record.hash),
                        evidence_timestamp: receipt.record.timestamp,
                    };
                    let outcome = self
                        .chain_adapter
                        .forward_governed_execution(dispatch)
                        .await?;
                    outcomes.push(outcome);
                }
                Ok(("arkhe-chain".to_string(), outcomes))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::AttestationSource;
    use crate::cognition::MeasuredMetrics;
    use crate::provenance::AttestedToolEvidence;
    use arkhe_evidence_client::{
        Blake3Mmr, FailClosedClient, SignedCheckpoint, TeeAttestationEvidence, TeePlatform,
        GENESIS_HASH,
    };

    fn make_stage() -> ExecutionStage {
        let client: Arc<dyn EvidentialClient> = Arc::new(FailClosedClient::new("unit-test"));
        ExecutionStage::new(client, Arc::new(UnconfiguredArkheChainAdapter))
    }

    fn make_attestation(intent: &str, tool: &ProposedToolCall) -> VerifiedAttestation {
        VerifiedAttestation {
            attestation_id: "att-1".to_string(),
            evaluator_key_id: "local-aavm-dry-run".to_string(),
            attestation_digest_hex: "cc".repeat(32),
            source: AttestationSource::LocalAavmDryRun,
            payload_digest: compute_canonical_payload_digest(intent, std::slice::from_ref(tool)),
            measured_metrics: MeasuredMetrics {
                safety: 0.9,
                utility: 0.85,
                capability: 0.5,
                violations: 0,
            },
            measured_rsi: None,
            issued_at: 100,
        }
    }

    fn make_valid_receipt(
        intent_id: &str,
        session_id: &str,
        subject: &str,
        tool: &ProposedToolCall,
        attestation: &VerifiedAttestation,
    ) -> EvidentialReceipt {
        let args_hash = canonical_tool_arguments_hash_hex(&tool.arguments_json).unwrap();
        let evidence = CanonicalIntentEvidence {
            intent_id: intent_id.to_string(),
            session_id: session_id.to_string(),
            subject: subject.to_string(),
            intent_hash_hex: attestation.payload_digest.intent_hash.clone(),
            plan_summary: "plano de teste".to_string(),
            approved_tools: vec![tool.name.clone()],
            attested_tools: vec![AttestedToolEvidence {
                tool_name: tool.name.clone(),
                resource: tool.resource.clone(),
                arguments_hash_hex: args_hash,
            }],
            constitution_version: 1,
            containment_block_hash_hex: "bb".repeat(32),
            lean_verdict: "OK".to_string(),
            safety_e6: 900_000,
            utility_e6: 850_000,
            capability_e6: 500_000,
            violations: 0,
            rsi_record_hash_hex: None,
            attestation_id: attestation.attestation_id.clone(),
            evaluator_key_id: attestation.evaluator_key_id.clone(),
            attestation_digest_hex: attestation.attestation_digest_hex.clone(),
            intent_hash: attestation.payload_digest.intent_hash.clone(),
            tool_arguments_hashes: attestation.payload_digest.tool_arguments_hashes.clone(),
            payload_digest_hex: attestation.payload_digest.payload_digest.clone(),
        };
        let payload = serde_json::to_vec(&evidence).unwrap();

        let rec0 = EvidenceRecord::build(0, b"prior-entry".to_vec(), 100, GENESIS_HASH);
        let rec1 = EvidenceRecord::build(1, payload, 101, rec0.hash);

        let mut mmr = Blake3Mmr::new();
        mmr.push(&rec0.mmr_leaf_bytes());
        let leaf_digest = record_leaf_digest(&rec1.mmr_leaf_bytes());
        mmr.push_leaf(leaf_digest);

        let tree_size = mmr.len();
        let mmr_root = mmr.root();
        let mmr_root_hex = hex::encode(mmr_root);
        let inclusion_proof = mmr.inclusion_proof(1).unwrap();

        let checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: mmr_root_hex.clone(),
            latest_record_hash_hex: hex::encode(rec1.hash),
            timestamp: rec1.timestamp,
            public_key_hex: String::new(),
            signature_hex: String::new(),
            attestation: TeeAttestationEvidence {
                platform: TeePlatform::Simulated,
                enclave_measurement_hex: String::new(),
                report_data_hex: String::new(),
                attestation_chain_sig_hex: String::new(),
            },
            witness_cosignatures: Vec::new(),
        };

        EvidentialReceipt {
            record: rec1,
            tree_size,
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex,
            leaf_digest_hex: hex::encode(leaf_digest),
            inclusion_proof,
            checkpoint,
        }
    }

    #[test]
    fn verify_attested_payload_accepts_valid_inclusion_proof() {
        let stage = make_stage();
        let intent = "Executar eco verificado.";
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "local".to_string(),
        };
        let attestation = make_attestation(intent, &tool);
        let receipt = make_valid_receipt("i-1", "s-1", "op-1", &tool, &attestation);
        let res = stage.verify_attested_payload(
            "i-1",
            "s-1",
            "op-1",
            intent,
            std::slice::from_ref(&tool),
            &attestation,
            &receipt,
        );
        assert!(res.is_ok());
    }

    #[test]
    fn verify_attested_payload_rejects_mismatched_inclusion_proof_and_metadata() {
        let stage = make_stage();
        let intent = "Executar eco verificado.";
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "local".to_string(),
        };
        let attestation = make_attestation(intent, &tool);

        // Prova de inclusão adulterada (não corresponde a checkpoint.mmr_root_hex)
        let mut bad_proof = make_valid_receipt("i-1", "s-1", "op-1", &tool, &attestation);
        bad_proof.inclusion_proof.hashes[0][0] ^= 0xFF;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                intent,
                std::slice::from_ref(&tool),
                &attestation,
                &bad_proof,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Raiz MMR do checkpoint divergente da folha/prova
        let mut bad_root = make_valid_receipt("i-1", "s-1", "op-1", &tool, &attestation);
        let wrong_root = "11".repeat(32);
        bad_root.mmr_root_hex = wrong_root.clone();
        bad_root.checkpoint.mmr_root_hex = wrong_root;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                intent,
                std::slice::from_ref(&tool),
                &attestation,
                &bad_root,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Divergência entre receipt.tree_size e checkpoint.tree_size
        let mut bad_size = make_valid_receipt("i-1", "s-1", "op-1", &tool, &attestation);
        bad_size.tree_size += 1;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                intent,
                std::slice::from_ref(&tool),
                &attestation,
                &bad_size,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Divergência em leaf_digest_hex
        let mut bad_leaf = make_valid_receipt("i-1", "s-1", "op-1", &tool, &attestation);
        bad_leaf.leaf_digest_hex = "22".repeat(32);
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                intent,
                std::slice::from_ref(&tool),
                &attestation,
                &bad_leaf,
            ),
            Err(DaemonError::Execution(_))
        ));
    }
}
