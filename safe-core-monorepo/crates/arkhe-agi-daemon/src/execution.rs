//! Camada 5 — Execução confinada em `arkhe-agent-vm` ou encaminhamento governado para `arkhe-chain`.
//!
//! Nenhuma ferramenta é executada sem recibo evidencial assinado da Camada 4 e sem
//! verificação criptográfica dos digests canônicos dos argumentos atestados no recibo TEE.
//! Não duplica nenhum journal transacional estilo `PgDispatchJournal`.

use std::sync::Arc;

use arkhe_agent_vm::{AAVMManager, AgentPolicy};
use arkhe_agi::{Tool, ToolRegistry};
use arkhe_core::SafetyVerdict;
use arkhe_evidence_client::{EvidenceRecord, EvidentialClient, EvidentialReceipt};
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
}

impl ExecutionStage {
    /// Inicializa o estágio de execução vinculando [`AAVMManager`] ao [`EvidentialClient`] remoto.
    pub fn new(
        evidence_client: Arc<dyn EvidentialClient>,
        chain_adapter: Arc<dyn ArkheChainAdapter>,
    ) -> Self {
        let evidence_bus = Arc::new(EvidenceBus::new(evidence_client));
        Self {
            aavm_manager: AAVMManager::new(evidence_bus),
            tools: ToolRegistry::new(),
            chain_adapter,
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

    /// Verifica a integridade criptográfica do recibo TEE e a correspondência exata
    /// entre as ferramentas recebidas, a atestação verificada e os digests atestados na Camada 4.
    fn verify_attested_payload(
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
        let attested = Self::verify_attested_payload(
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
