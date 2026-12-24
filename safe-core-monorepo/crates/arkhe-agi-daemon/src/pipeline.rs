//! Pipeline canônico de 5 camadas do `arkhe-agi-daemon`.
//!
//! Ordem imutável e fail-closed:
//! 1. **Cognição e atestação empírica** (`arkhe-agi` + `AttestedDryRunVerifier` + `arkhe-rsi`)
//! 2. **Contenção determinística** (`arkhe-kernel` + `arkhe-governance` + validação de schema)
//! 3. **Verificação formal Lean 4** (`arkhe-agi-lean-bridge` exigindo `AgiVerdictCode::Ok` sob limites fixados)
//! 4. **Proveniência em enclave TEE** (`arkhe-evidence-client` via `MtlsEvidentialClient`/`FailClosedClient`)
//! 5. **Execução confinada** (`arkhe-agent-vm` ou adaptador de saída `arkhe-chain` com conferência de digests)

use std::sync::Arc;

use arkhe_agi::Tool;
use arkhe_inference::ToolDefinition;
use uuid::Uuid;

use crate::attestation::SignedMetricAttestation;
use crate::cognition::{CognitiveStage, ProposedToolCall};
use crate::containment::DeterministicContainment;
use crate::error::DaemonError;
use crate::execution::{ExecutionStage, ExecutionTarget, ToolExecutionOutcome};
use crate::formal::FormalGate;
use crate::provenance::EvidenceStage;

/// Requisição de domínio para o pipeline de 5 camadas.
#[derive(Debug, Clone)]
pub struct IntentRequest {
    /// Identificador da sessão.
    pub session_id: String,
    /// Sujeito autenticado solicitando a execução.
    pub subject: String,
    /// Intenção textual enviada pelo operador.
    pub intent: String,
    /// Ferramentas solicitadas pela intenção.
    pub requested_tools: Vec<ProposedToolCall>,
    /// Alvo de execução da Camada 5.
    pub execution_target: ExecutionTarget,
    /// Atestação empírica assinada por avaliador externo fixado (opcional para `LocalAavm` sem RSI).
    pub metric_attestation: Option<SignedMetricAttestation>,
}

/// Resultado completo do ciclo das 5 camadas.
#[derive(Debug, Clone)]
pub struct IntentOutcome {
    /// Identificador único atribuído a esta intenção.
    pub intent_id: String,
    /// Resumo do plano cognitivo gerado na Camada 1.
    pub cognitive_plan_summary: String,
    /// Hash hexadecimal do bloco gravado na `TemporalHashChain` na Camada 2.
    pub containment_block_hash_hex: String,
    /// Veredito textual retornado pelo kernel Lean 4 (sempre `"OK"` em sucesso).
    pub lean_verdict: String,
    /// Índice do registro assinado pelo enclave TEE na Camada 4.
    pub evidence_record_index: u64,
    /// Hash hexadecimal do registro assinado pelo enclave TEE na Camada 4.
    pub evidence_record_hash_hex: String,
    /// Carimbo monotônico emitido pelo enclave TEE na Camada 4.
    pub evidence_timestamp: u64,
    /// Backend de execução utilizado na Camada 5.
    pub execution_backend: String,
    /// Saídas das ferramentas executadas após recebimento do recibo assinado.
    pub tool_outputs: Vec<ToolExecutionOutcome>,
    /// Hash hexadecimal do registro RSI, quando aplicável.
    pub rsi_record_hash_hex: Option<String>,
}

/// Snapshot de saúde operacional do pipeline.
#[derive(Debug, Clone)]
pub struct PipelineHealth {
    /// Indica que o validador Lean 4 está carregado e pronto.
    pub lean_kernel_ready: bool,
    /// Indica que o cliente evidencial remoto está configurado.
    pub evidence_client_configured: bool,
    /// Número de AAVMs ativas em `arkhe-agent-vm`.
    pub active_aavm_count: u64,
    /// Altura atual da cadeia temporal do `arkhe-kernel`.
    pub containment_chain_height: u64,
}

/// Orquestrador fino das cinco camadas canônicas em `safe-core-monorepo`.
pub struct OrchestrationPipeline {
    cognition: CognitiveStage,
    containment: DeterministicContainment,
    formal: FormalGate,
    evidence: EvidenceStage,
    execution: ExecutionStage,
}

impl OrchestrationPipeline {
    /// Monta o pipeline com os cinco estágios explícitos.
    pub fn new(
        cognition: CognitiveStage,
        containment: DeterministicContainment,
        formal: FormalGate,
        evidence: EvidenceStage,
        execution: ExecutionStage,
    ) -> Self {
        Self {
            cognition,
            containment,
            formal,
            evidence,
            execution,
        }
    }

    /// Registra uma ferramenta elegível para execução dentro de `arkhe-agent-vm`,
    /// propagando sua definição de parâmetros para dry-run (Camada 1) e contenção (Camada 2).
    pub async fn register_tool(&self, tool: impl Tool + 'static) {
        let definition = tool.definition();
        self.cognition
            .register_tool_definition(definition.clone())
            .await;
        self.containment.register_tool_definition(definition).await;
        self.execution.register_tool(tool).await;
    }

    /// Registra a definição de parâmetros de uma ferramenta externa (ex.: `arkhe-chain`)
    /// para validação de schema na Camada 2.
    pub async fn register_tool_schema(&self, definition: ToolDefinition) {
        self.containment.register_tool_definition(definition).await;
    }

    /// Executa o ciclo completo das 5 camadas em modo estritamente fail-closed.
    pub async fn execute_intent(&self, req: IntentRequest) -> Result<IntentOutcome, DaemonError> {
        let intent_id = format!("intent-{}", Uuid::new_v4());
        let session_id = if req.session_id.trim().is_empty() {
            "default-session".to_string()
        } else {
            req.session_id.clone()
        };
        let subject = if req.subject.trim().is_empty() {
            return Err(DaemonError::InvalidRequest(
                "campo `subject` obrigatório para avaliação de governança".to_string(),
            ));
        } else {
            req.subject.clone()
        };

        // Camada 1 — Cognição (arkhe-agi + detecção de prompt injection + atestação/dry-run + arkhe-rsi)
        let current_violations = self.formal.violations();
        let proposal = self
            .cognition
            .propose(
                &session_id,
                &req.intent,
                req.requested_tools,
                req.execution_target,
                current_violations,
                req.metric_attestation.as_ref(),
            )
            .await?;

        // Camada 2 — Contenção determinística (arkhe-kernel + arkhe-governance + schema JSON)
        let containment = self.containment.evaluate(&subject, &proposal).await?;

        // Camada 3 — Verificação formal Lean 4 (arkhe-agi-lean-bridge -> AgiVerdictCode::Ok)
        let formal = self.formal.verify_transition(
            proposal.measured_metrics,
            proposal.attestation.measured_rsi.as_ref(),
            None,
        )?;

        // Camada 4 — Proveniência assinada em enclave TEE (arkhe-evidence-client, fail-closed)
        // IMPORTANTE: somente após este recibo assinado a Camada 5 pode ser invocada.
        let receipt = self
            .evidence
            .commit_verified_transition(
                &intent_id,
                &subject,
                req.execution_target,
                &proposal,
                &containment,
                &formal,
            )
            .await?;

        // Camada 5 — Execução confinada (arkhe-agent-vm ou adaptador de saída arkhe-chain)
        let (execution_backend, tool_outputs) = self
            .execution
            .execute_approved(
                &intent_id,
                &session_id,
                &subject,
                &req.intent,
                req.execution_target,
                &proposal.proposed_tools,
                &proposal.attestation,
                &receipt,
            )
            .await?;

        Ok(IntentOutcome {
            intent_id,
            cognitive_plan_summary: proposal.plan_summary,
            containment_block_hash_hex: containment.temporal_block_hash_hex,
            lean_verdict: formal.verdict.to_string(),
            evidence_record_index: receipt.record.index,
            evidence_record_hash_hex: hex::encode(receipt.record.hash),
            evidence_timestamp: receipt.record.timestamp,
            execution_backend,
            tool_outputs,
            rsi_record_hash_hex: proposal.rsi_record_hash_hex,
        })
    }

    /// Retorna o estado de saúde operacional das camadas do daemon.
    pub async fn health(&self) -> PipelineHealth {
        PipelineHealth {
            lean_kernel_ready: true,
            evidence_client_configured: true,
            active_aavm_count: self.execution.active_aavm_count().await,
            containment_chain_height: self.containment.chain_height().await,
        }
    }
}

/// Alias conveniente para compartilhamento do pipeline entre servidores TCP e Unix socket.
pub type SharedPipeline = Arc<OrchestrationPipeline>;
