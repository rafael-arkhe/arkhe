//! Camada 5 — Execução confinada em `arkhe-agent-vm` ou encaminhamento governado para `arkhe-chain`.
//!
//! Nenhuma ferramenta é executada sem recibo evidencial assinado da Camada 4 e sem
//! verificação criptográfica dos digests canônicos dos argumentos atestados no recibo TEE.
//! Não duplica nenhum journal transacional estilo `PgDispatchJournal`.

use std::sync::Arc;

use arkhe_agent_vm::{AAVMManager, AgentPolicy};
use arkhe_agi::{Tool, ToolRegistry};
use arkhe_core::SafetyVerdict;
use arkhe_evidence_client::{EvidentialClient, EvidentialReceipt, PinnedEnclaveTrust};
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
    fn verify_attested_payload(
        &self,
        intent_id: &str,
        session_id: &str,
        subject: &str,
        approved_tools: &[ProposedToolCall],
        receipt: &EvidentialReceipt,
    ) -> Result<CanonicalIntentEvidence, DaemonError> {
        receipt.verify_inclusion().map_err(|e| {
            DaemonError::Execution(format!(
                "falha na verificação de inclusão/integridade do recibo TEE antes da execução: {e}"
            ))
        })?;

        match &self.pinned_trust {
            Some(trust) => {
                receipt.checkpoint.verify_pinned(trust).map_err(|e| {
                    DaemonError::Execution(format!(
                        "falha na verificação do checkpoint TEE fixado antes da execução: {e}"
                    ))
                })?;
            }
            None => {
                #[cfg(all(not(debug_assertions), not(test)))]
                return Err(DaemonError::Execution(
                    "política de confiança fixada (PinnedEnclaveTrust) ausente na Camada 5 em modo de produção (fail-closed)"
                        .to_string(),
                ));
            }
        }

        let rec = &receipt.record;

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
        {
            return Err(DaemonError::Execution(
                "metadados da execução divergem do recibo TEE atestado na Camada 4".to_string(),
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
        let attested =
            self.verify_attested_payload(intent_id, session_id, subject, approved_tools, receipt)?;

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
                for (tool, attested_tool) in
                    approved_tools.iter().zip(attested.attested_tools.iter())
                {
                    let dispatch = ExternalChainDispatch {
                        intent_id: intent_id.to_string(),
                        session_id: session_id.to_string(),
                        subject: subject.to_string(),
                        intent_hash_hex: attested.intent_hash_hex.clone(),
                        tool: tool.clone(),
                        arguments_hash_hex: attested_tool.arguments_hash_hex.clone(),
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
    use crate::provenance::AttestedToolEvidence;
    use arkhe_evidence_client::{
        record_leaf_digest, Blake3Mmr, EvidenceRecord, FailClosedClient, SignedCheckpoint,
        TeeAttestationEvidence, TeePlatform, GENESIS_HASH, PROFILE_ID,
    };

    fn build_receipt_for_payload(payload: Vec<u8>) -> EvidentialReceipt {
        let record = EvidenceRecord::build(0, payload, 1_700_000_001, GENESIS_HASH);
        let leaf_digest = record_leaf_digest(&record.mmr_leaf_bytes());
        let mut mmr = Blake3Mmr::new();
        mmr.push_leaf(leaf_digest);
        let tree_size = mmr.len();
        let mmr_root = mmr.root();
        let inclusion_proof = mmr.inclusion_proof(0).expect("inclusion proof");
        let checkpoint = SignedCheckpoint {
            tree_size,
            mmr_root_hex: hex::encode(mmr_root),
            latest_record_hash_hex: hex::encode(record.hash),
            timestamp: record.timestamp,
            public_key_hex: "00".repeat(32),
            signature_hex: "00".repeat(32),
            attestation: TeeAttestationEvidence {
                platform: TeePlatform::Simulated,
                enclave_measurement_hex: "11".repeat(48),
                report_data_hex: "22".repeat(64),
                attestation_chain_sig_hex: "33".repeat(64),
            },
            witness_cosignatures: Vec::new(),
        };
        EvidentialReceipt {
            record,
            tree_size,
            mmr_profile: PROFILE_ID.to_string(),
            mmr_root_hex: hex::encode(mmr_root),
            leaf_digest_hex: hex::encode(leaf_digest),
            inclusion_proof,
            checkpoint,
        }
    }

    fn make_valid_receipt(
        intent_id: &str,
        session_id: &str,
        subject: &str,
        tool: &ProposedToolCall,
    ) -> EvidentialReceipt {
        let args_hash = canonical_tool_arguments_hash_hex(&tool.arguments_json).unwrap();
        let evidence = CanonicalIntentEvidence {
            intent_id: intent_id.to_string(),
            session_id: session_id.to_string(),
            subject: subject.to_string(),
            intent_hash_hex: "aa".repeat(32),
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
    fn verify_attested_payload_rejects_fabricated_record_with_replayed_checkpoint() {
        let legit_tool = ProposedToolCall {
            name: "echo".to_string(),
            resource: "local".to_string(),
            arguments_json: r#"{"msg":"ok"}"#.to_string(),
        };
        let legit_evidence = CanonicalIntentEvidence {
            intent_id: "intent-legit".to_string(),
            subject: "operator".to_string(),
            session_id: "sess-1".to_string(),
            intent_hash_hex: "aa".repeat(32),
            plan_summary: "legit".to_string(),
            approved_tools: vec!["echo".to_string()],
            attested_tools: vec![AttestedToolEvidence {
                tool_name: "echo".to_string(),
                resource: "local".to_string(),
                arguments_hash_hex: canonical_tool_arguments_hash_hex(&legit_tool.arguments_json)
                    .unwrap(),
            }],
            constitution_version: 1,
            containment_block_hash_hex: "bb".repeat(32),
            lean_verdict: "OK".to_string(),
            safety_e6: 900_000,
            utility_e6: 900_000,
            capability_e6: 500_000,
            violations: 0,
            rsi_record_hash_hex: None,
        };
        let legit_payload = serde_json::to_vec(&legit_evidence).unwrap();
        let legit_receipt = build_receipt_for_payload(legit_payload);

        let stage_no_trust = ExecutionStage::new(
            Arc::new(FailClosedClient::new("test")),
            Arc::new(UnconfiguredArkheChainAdapter),
        );

        // Recibo com prova de inclusão consistente deve passar quando não há trust fixado em teste.
        stage_no_trust
            .verify_attested_payload(
                "intent-legit",
                "sess-1",
                "operator",
                &[legit_tool.clone()],
                &legit_receipt,
            )
            .expect("valid receipt inclusion should pass");

        // Atacante constrói EvidenceRecord autoconsistente para ferramenta maliciosa
        // e o emparelha com o SignedCheckpoint reaproveitado do recibo legítimo.
        let evil_tool = ProposedToolCall {
            name: "shell".to_string(),
            resource: "host".to_string(),
            arguments_json: r#"{"cmd":"id"}"#.to_string(),
        };
        let evil_evidence = CanonicalIntentEvidence {
            intent_id: "intent-evil".to_string(),
            subject: "attacker".to_string(),
            session_id: "sess-evil".to_string(),
            intent_hash_hex: "cc".repeat(32),
            plan_summary: "evil".to_string(),
            approved_tools: vec!["shell".to_string()],
            attested_tools: vec![AttestedToolEvidence {
                tool_name: "shell".to_string(),
                resource: "host".to_string(),
                arguments_hash_hex: canonical_tool_arguments_hash_hex(&evil_tool.arguments_json)
                    .unwrap(),
            }],
            constitution_version: 1,
            containment_block_hash_hex: "dd".repeat(32),
            lean_verdict: "OK".to_string(),
            safety_e6: 900_000,
            utility_e6: 900_000,
            capability_e6: 500_000,
            violations: 0,
            rsi_record_hash_hex: None,
        };
        let evil_payload = serde_json::to_vec(&evil_evidence).unwrap();
        let fabricated_record = EvidenceRecord::build(
            legit_receipt.record.index,
            evil_payload,
            legit_receipt.record.timestamp,
            legit_receipt.record.prev_hash,
        );
        let mut forged_receipt = legit_receipt.clone();
        forged_receipt.record = fabricated_record;
        forged_receipt.leaf_digest_hex =
            hex::encode(record_leaf_digest(&forged_receipt.record.mmr_leaf_bytes()));

        let err = stage_no_trust
            .verify_attested_payload(
                "intent-evil",
                "sess-evil",
                "attacker",
                &[evil_tool],
                &forged_receipt,
            )
            .expect_err("fabricated record paired with replayed checkpoint must be rejected");
        assert!(matches!(err, DaemonError::Execution(_)));

        // Quando PinnedEnclaveTrust está configurado, checkpoint não assinado/não fixado também falha fechado.
        let stage_with_trust = ExecutionStage::with_pinned_trust(
            Arc::new(FailClosedClient::new("test")),
            Arc::new(UnconfiguredArkheChainAdapter),
            Some(PinnedEnclaveTrust {
                expected_platform: TeePlatform::IntelTdx,
                expected_measurement_hex: "aa".repeat(48),
                attestation_root_public_key_hex: "bb".repeat(32),
                pinned_public_key_hex: "cc".repeat(32),
                trusted_witnesses: Vec::new(),
                witness_quorum_threshold: 1,
            }),
        );
        let err = stage_with_trust
            .verify_attested_payload(
                "intent-legit",
                "sess-1",
                "operator",
                &[legit_tool],
                &legit_receipt,
            )
            .expect_err("untrusted checkpoint must be rejected when PinnedEnclaveTrust is set");
        assert!(matches!(err, DaemonError::Execution(_)));
    }

    #[test]
    fn verify_attested_payload_accepts_valid_inclusion_proof() {
        let stage = ExecutionStage::new(
            Arc::new(FailClosedClient::new("test")),
            Arc::new(UnconfiguredArkheChainAdapter),
        );
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "local".to_string(),
        };
        let receipt = make_valid_receipt("i-1", "s-1", "op-1", &tool);
        let res = stage.verify_attested_payload(
            "i-1",
            "s-1",
            "op-1",
            std::slice::from_ref(&tool),
            &receipt,
        );
        assert!(res.is_ok());
    }

    #[test]
    fn verify_attested_payload_rejects_mismatched_inclusion_proof_and_metadata() {
        let stage = ExecutionStage::new(
            Arc::new(FailClosedClient::new("test")),
            Arc::new(UnconfiguredArkheChainAdapter),
        );
        let tool = ProposedToolCall {
            name: "echo".to_string(),
            arguments_json: r#"{"text":"ok"}"#.to_string(),
            resource: "local".to_string(),
        };

        // Prova de inclusão adulterada (não corresponde a checkpoint.mmr_root_hex)
        let mut bad_proof = make_valid_receipt("i-1", "s-1", "op-1", &tool);
        bad_proof.inclusion_proof.hashes[0][0] ^= 0xFF;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                std::slice::from_ref(&tool),
                &bad_proof,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Raiz MMR do checkpoint divergente da folha/prova
        let mut bad_root = make_valid_receipt("i-1", "s-1", "op-1", &tool);
        let wrong_root = "11".repeat(32);
        bad_root.mmr_root_hex = wrong_root.clone();
        bad_root.checkpoint.mmr_root_hex = wrong_root;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                std::slice::from_ref(&tool),
                &bad_root,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Divergência entre receipt.tree_size e checkpoint.tree_size
        let mut bad_size = make_valid_receipt("i-1", "s-1", "op-1", &tool);
        bad_size.tree_size += 1;
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                std::slice::from_ref(&tool),
                &bad_size,
            ),
            Err(DaemonError::Execution(_))
        ));

        // Divergência em leaf_digest_hex
        let mut bad_leaf = make_valid_receipt("i-1", "s-1", "op-1", &tool);
        bad_leaf.leaf_digest_hex = "22".repeat(32);
        assert!(matches!(
            stage.verify_attested_payload(
                "i-1",
                "s-1",
                "op-1",
                std::slice::from_ref(&tool),
                &bad_leaf,
            ),
            Err(DaemonError::Execution(_))
        ));
    }
}
