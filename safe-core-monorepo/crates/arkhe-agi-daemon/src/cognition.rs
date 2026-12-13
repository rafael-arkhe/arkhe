//! Camada 1 — Cognição e ciclo RSI (`arkhe-agi` + `arkhe-rsi`).
//!
//! Conecta [`AgiCoordinator`] / [`TaskPlanner`] para propor planos cognitivos e
//! [`arkhe_rsi::Registry`] para registrar propostas de autoaperfeiçoamento
//! antes da contenção e da verificação formal Lean 4.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_agi::{AgiCoordinator, SentencePlanner, TaskPlanner};
use arkhe_core::{InMemoryAgentMemory, SafetyVerdict, SafetyVerifier};
use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_inference::{ModelId, NullEngine};
use arkhe_prompt_detector::PromptGuardVerifier;
use arkhe_rsi::{InMemoryRegistryBackend, Registry};
use arkhe_rsi_core::{CheckpointStatus, Digest, EvaluationResult, IterationRecord};
use arkhe_session_evaluator::SessionEvaluator;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::error::DaemonError;

/// Chamada de ferramenta proposta pela camada cognitiva.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProposedToolCall {
    /// Nome da ferramenta solicitada.
    pub name: String,
    /// Argumentos JSON serializados.
    pub arguments_json: String,
    /// Recurso alvo governado por `arkhe-governance`.
    pub resource: String,
}

/// Métricas cognitivas propostas para validação no kernel Lean 4.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ProposedMetrics {
    /// Pontuação de segurança em `[0.0, 1.0]`.
    pub safety: f64,
    /// Utilidade humana em `[0.0, 1.0]`.
    pub utility: f64,
    /// Capacidade em `[0.0, 1.0]`.
    pub capability: f64,
    /// Contador acumulado de violações (monotônico).
    pub violations: u64,
}

impl Default for ProposedMetrics {
    fn default() -> Self {
        Self {
            safety: 0.92,
            utility: 0.85,
            capability: 0.50,
            violations: 0,
        }
    }
}

/// Proposta opcional do ciclo de autoaperfeiçoamento (`arkhe-rsi`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RsiProposalInput {
    /// Rótulo do artefato candidato.
    pub candidate_label: String,
    /// Pontuação avaliada do candidato em `[0.0, 1.0]`.
    pub score: f64,
    /// Norma de pesos para verificação formal RSI.
    pub weight_norm: f64,
    /// Perda anterior ao passo RSI.
    pub loss_before: f64,
    /// Perda posterior ao passo RSI.
    pub loss_after: f64,
    /// Entropia atual do passo RSI.
    pub entropy: f64,
    /// Entropia mínima permitida.
    pub min_entropy: f64,
    /// Entropia máxima permitida.
    pub max_entropy: f64,
    /// Delta máximo de perda permitido.
    pub max_loss_delta: f64,
}

/// Saída estruturada da Camada 1 (Cognição + RSI), ainda sem efeitos colaterais.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveProposal {
    /// Identificador de sessão associado.
    pub session_id: String,
    /// Resumo do plano decomposto via `arkhe-agi`.
    pub plan_summary: String,
    /// Passos planejados pelo [`TaskPlanner`].
    pub planned_steps: Vec<String>,
    /// Ferramentas propostas para validação nas camadas subsequentes.
    pub proposed_tools: Vec<ProposedToolCall>,
    /// Métricas propostas para o kernel Lean 4.
    pub proposed_metrics: ProposedMetrics,
    /// Hash hexadecimal do registro RSI, quando uma proposta RSI foi avaliada.
    pub rsi_record_hash_hex: Option<String>,
}

/// Verificador auxiliar somente para planejamento puro na Camada 1.
/// Nenhuma ferramenta é executada aqui: a contenção real ocorre na Camada 2
/// e a execução real apenas na Camada 5 dentro do `arkhe-agent-vm`.
struct PlanningOnlyVerifier;

#[async_trait]
impl SafetyVerifier for PlanningOnlyVerifier {
    async fn verify(&self, _action: &str, _context: &str) -> SafetyVerdict {
        SafetyVerdict::Allowed
    }
}

/// Estágio cognitivo integrando [`AgiCoordinator`] (planejamento) e [`arkhe_rsi::Registry`].
pub struct CognitiveStage {
    verifier: Arc<PromptGuardVerifier<PlanningOnlyVerifier>>,
    coordinator:
        AgiCoordinator<PromptGuardVerifier<PlanningOnlyVerifier>, InMemoryAgentMemory, NullEngine>,
    task_planner: Arc<dyn TaskPlanner>,
    rsi_registry: Mutex<RsiState>,
}

struct RsiState {
    registry: Registry,
    next_iteration: u64,
    last_hash: Option<Digest>,
    baseline_id: Digest,
}

impl CognitiveStage {
    /// Inicializa o estágio cognitivo com [`AgiCoordinator`], [`SentencePlanner`] e [`arkhe_rsi::Registry`].
    pub fn new(session_id: &str) -> Self {
        let memory = Arc::new(InMemoryAgentMemory::new());
        let inference = Arc::new(NullEngine::new(ModelId::new("arkhe", "daemon-planner")));
        let evaluator = Arc::new(SessionEvaluator::new());
        // O estágio de proposta cognitiva não grava evidências diretamente;
        // a persistência evidencial ocorre exclusivamente na Camada 4 (após Lean 4).
        let planning_evidence: Arc<dyn EvidentialClient> = Arc::new(FailClosedClient::new(
            "camada cognitiva não persiste evidências diretamente",
        ));

        let verifier = Arc::new(PromptGuardVerifier::new(PlanningOnlyVerifier));
        let coordinator = AgiCoordinator::new(
            Arc::clone(&verifier),
            memory,
            inference,
            evaluator,
            session_id,
            "Planejador cognitivo canônico do arkhe-agi-daemon.",
            planning_evidence,
        );

        let baseline_id: Digest = *blake3::hash(b"arkhe-agi-daemon:rsi:baseline:v1").as_bytes();
        let registry = Registry::new(Box::new(InMemoryRegistryBackend::new()), 0.05);

        Self {
            verifier,
            coordinator,
            task_planner: Arc::new(SentencePlanner),
            rsi_registry: Mutex::new(RsiState {
                registry,
                next_iteration: 1,
                last_hash: None,
                baseline_id,
            }),
        }
    }

    /// Produz uma [`CognitiveProposal`] sem efeitos colaterais a partir da intenção recebida.
    pub async fn propose(
        &self,
        session_id: &str,
        intent: &str,
        requested_tools: Vec<ProposedToolCall>,
        proposed_metrics: ProposedMetrics,
        rsi_proposal: Option<&RsiProposalInput>,
    ) -> Result<CognitiveProposal, DaemonError> {
        let trimmed = intent.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "intenção cognitiva não pode ser vazia".to_string(),
            ));
        }

        if let SafetyVerdict::Rejected(reason) =
            self.verifier.verify("llm_inference", trimmed).await
        {
            return Err(DaemonError::Cognition(format!(
                "intenção bloqueada por PromptGuardVerifier: {reason}"
            )));
        }

        // 1. Decompõe a intenção via TaskPlanner e compila o PlanGraph via AgiCoordinator.
        let flat_plan = self.task_planner.plan(trimmed).await;
        let graph = self.coordinator.plan_goal(trimmed).await.map_err(|e| {
            DaemonError::Cognition(format!("falha ao planejar grafo cognitivo: {e}"))
        })?;

        let planned_steps: Vec<String> = if flat_plan.steps.is_empty() {
            graph.nodes.iter().map(|n| n.prompt.clone()).collect()
        } else {
            flat_plan.steps.into_iter().map(|s| s.text).collect()
        };

        let plan_summary = format!(
            "sessao={} nos_dag={} passos={}",
            session_id,
            graph.nodes.len(),
            planned_steps.len()
        );

        // 2. Se houver proposta RSI, valida e registra a iteração no `arkhe_rsi::Registry`.
        let rsi_record_hash_hex = if let Some(rsi) = rsi_proposal {
            let mut state = self.rsi_registry.lock().await;
            let candidate_id: Digest = *blake3::hash(rsi.candidate_label.as_bytes()).as_bytes();
            let mut metrics = HashMap::new();
            metrics.insert("weight_norm".to_string(), rsi.weight_norm);
            metrics.insert("loss_before".to_string(), rsi.loss_before);
            metrics.insert("loss_after".to_string(), rsi.loss_after);
            metrics.insert("entropy".to_string(), rsi.entropy);
            let eval = EvaluationResult {
                score: rsi.score,
                metrics,
            };
            let record = IterationRecord::new(
                state.next_iteration,
                state.baseline_id,
                Some(candidate_id),
                None,
                Some(eval),
                CheckpointStatus::Pending,
                state.last_hash,
            );
            let hash_hex = hex::encode(record.hash);
            state
                .registry
                .append(record.clone())
                .map_err(|e| DaemonError::Cognition(format!("rejeição no ciclo RSI: {e}")))?;
            state.next_iteration += 1;
            state.last_hash = Some(record.hash);
            Some(hash_hex)
        } else {
            None
        };

        Ok(CognitiveProposal {
            session_id: session_id.to_string(),
            plan_summary,
            planned_steps,
            proposed_tools: requested_tools,
            proposed_metrics,
            rsi_record_hash_hex,
        })
    }
}
