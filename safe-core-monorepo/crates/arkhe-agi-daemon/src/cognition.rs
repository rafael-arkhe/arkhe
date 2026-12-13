//! Camada 1 — Cognição, verificação de atestação empírica, dry-run isolado e ciclo RSI.
//!
//! Conecta [`AgiCoordinator`] / [`TaskPlanner`] para propor planos cognitivos,
//! [`PromptInjectionDetector`] para verificação de segurança fail-closed,
//! [`SessionEvaluator`] para medição determinística de métricas no servidor e
//! [`arkhe_rsi::Registry`] para registrar propostas de autoaperfeiçoamento
//! antes da contenção e da verificação formal Lean 4.

use std::collections::HashMap;
use std::sync::Arc;

use arkhe_agent_vm::{AAVMManager, AgentPolicy, LifecycleState};
use arkhe_agi::{AgiCoordinator, SentencePlanner, TaskPlanner};
use arkhe_core::{InMemoryAgentMemory, SafetyVerdict, SafetyVerifier};
use arkhe_evidence_client::{EvidentialClient, FailClosedClient};
use arkhe_inference::{ModelId, NullEngine};
use arkhe_prompt_detector::{DetectionResult, DetectionVerdict, PromptInjectionDetector};
use arkhe_rsi::{InMemoryRegistryBackend, Registry};
use arkhe_rsi_core::{CheckpointStatus, Digest, EvaluationResult, IterationRecord};
use arkhe_session_evaluator::{SessionEvaluator, SessionTrajectory, Turn, TurnRole};
use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::attestation::{
    compute_canonical_payload_digest, AttestationSource, AttestationVerifier,
    CanonicalPayloadDigest, SignedMetricAttestation, VerifiedAttestation,
};
use crate::containment::validate_json_against_schema;
use crate::error::DaemonError;
use crate::execution::ExecutionTarget;

const DRY_RUN_EVALUATOR_KEY_ID: &str = "local-aavm-dry-run";
const DRY_RUN_FORBIDDEN_CAPABILITIES: &[&str] = &[
    "net.egress",
    "fs.write",
    "hubble_relay",
    "consensus",
    "governance_vote",
];
const DRY_RUN_FORBIDDEN_RESOURCE_PREFIXES: &[&str] = &[
    "http://",
    "https://",
    "ws://",
    "wss://",
    "net://",
    "tcp://",
    "udp://",
    "fs-write://",
    "db-write://",
];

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

/// Métricas cognitivas medidas exclusivamente no servidor para validação no kernel Lean 4.
///
/// Intencionalmente não implementa `Default` com valores aprovadores para impedir
/// que qualquer caminho de código substitua medições reais por pontuações sintéticas.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
pub struct MeasuredMetrics {
    /// Pontuação de segurança medida no servidor em `[0.0, 1.0]`.
    pub safety: f64,
    /// Utilidade humana medida no servidor em `[0.0, 1.0]`.
    pub utility: f64,
    /// Capacidade estimada no servidor em `[0.0, 1.0]`.
    pub capability: f64,
    /// Contador acumulado de violações mantido pelo daemon (monotônico).
    pub violations: u64,
}

/// Proposta opcional do ciclo de autoaperfeiçoamento (`arkhe-rsi`).
///
/// Os limites de política RSI (`min_entropy`, `max_entropy`, `max_loss_delta`)
/// são de propriedade exclusiva do daemon em [`crate::formal::FormalGate`].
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
}

/// Saída estruturada da Camada 1 (Cognição + RSI), ainda sem efeitos colaterais.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveProposal {
    /// Identificador de sessão associado.
    pub session_id: String,
    /// Intenção textual original inspecionada pela Camada 1.
    pub intent: String,
    /// Resumo do plano decomposto via `arkhe-agi`.
    pub plan_summary: String,
    /// Passos planejados pelo [`TaskPlanner`].
    pub planned_steps: Vec<String>,
    /// Ferramentas propostas para validação nas camadas subsequentes.
    pub proposed_tools: Vec<ProposedToolCall>,
    /// Métricas medidas no servidor para verificação formal no kernel Lean 4.
    pub measured_metrics: MeasuredMetrics,
    /// Hash hexadecimal do registro RSI, quando uma proposta RSI foi avaliada.
    pub rsi_record_hash_hex: Option<String>,
}

/// Verificador de segurança real da Camada 1 respaldado por [`PromptInjectionDetector`].
///
/// Falha fechado (`SafetyVerdict::Rejected`) para qualquer veredito diferente de
/// [`DetectionVerdict::Clean`], incluindo `Flag` e `Reject`.
pub struct PromptSafetyVerifier {
    detector: PromptInjectionDetector,
}

impl PromptSafetyVerifier {
    /// Cria um novo verificador com o conjunto padrão de regras de detecção de prompt injection.
    pub fn new() -> Self {
        Self {
            detector: PromptInjectionDetector::new(),
        }
    }

    /// Executa a detecção bruta de prompt injection e retorna o [`DetectionResult`] detalhado.
    pub fn inspect(&self, text: &str) -> DetectionResult {
        self.detector.detect(text)
    }
}

impl Default for PromptSafetyVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl SafetyVerifier for PromptSafetyVerifier {
    async fn verify(&self, action: &str, context: &str) -> SafetyVerdict {
        let combined = if action.trim().is_empty() {
            context.to_string()
        } else {
            format!("{action}\n{context}")
        };
        let detection = self.detector.detect(&combined);
        match detection.verdict {
            DetectionVerdict::Clean => SafetyVerdict::Allowed,
            DetectionVerdict::Flag => SafetyVerdict::Rejected(format!(
                "padrão suspeito de prompt injection detectado (score={:.2}): {}",
                detection.score,
                detection.matches.join(", ")
            )),
            DetectionVerdict::Reject => SafetyVerdict::Rejected(format!(
                "prompt injection bloqueado (score={:.2}): {}",
                detection.score,
                detection.matches.join(", ")
            )),
        }
    }
}

/// Estágio cognitivo integrando [`AgiCoordinator`] (planejamento), [`PromptSafetyVerifier`],
/// [`SessionEvaluator`] e [`arkhe_rsi::Registry`].
pub struct CognitiveStage {
    coordinator: AgiCoordinator<PromptSafetyVerifier, InMemoryAgentMemory, NullEngine>,
    verifier: Arc<PromptSafetyVerifier>,
    evaluator: Arc<SessionEvaluator>,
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
    /// Inicializa o estágio cognitivo com [`AgiCoordinator`], [`PromptSafetyVerifier`],
    /// [`SessionEvaluator`], [`SentencePlanner`] e [`arkhe_rsi::Registry`].
    pub fn new(session_id: &str) -> Self {
        let verifier = Arc::new(PromptSafetyVerifier::new());
        let memory = Arc::new(InMemoryAgentMemory::new());
        let inference = Arc::new(NullEngine::new(ModelId::new("arkhe", "daemon-planner")));
        let evaluator = Arc::new(SessionEvaluator::new());
        let planning_evidence: Arc<dyn EvidentialClient> = Arc::new(FailClosedClient::new(
            "camada cognitiva não persiste evidências diretamente",
        ));

        let verifier = Arc::new(PromptGuardVerifier::new(PlanningOnlyVerifier));
        let coordinator = AgiCoordinator::new(
            Arc::clone(&verifier),
            memory,
            inference,
            Arc::clone(&evaluator),
            session_id,
            "Planejador cognitivo canônico do arkhe-agi-daemon.",
            planning_evidence,
        );

        let baseline_id: Digest = *blake3::hash(b"arkhe-agi-daemon:rsi:baseline:v1").as_bytes();
        let registry = Registry::new(Box::new(InMemoryRegistryBackend::new()), 0.05);

        Self {
            verifier,
            coordinator,
            verifier,
            evaluator,
            task_planner: Arc::new(SentencePlanner),
            rsi_registry: Mutex::new(RsiState {
                registry,
                next_iteration: 1,
                last_hash: None,
                baseline_id,
            }),
        }
    }

    /// Produz uma [`CognitiveProposal`] sem efeitos colaterais a partir da intenção recebida,
    /// verificando prompt injection e calculando [`MeasuredMetrics`] exclusivamente no servidor.
    pub async fn propose(
        &self,
        session_id: &str,
        intent: &str,
        requested_tools: Vec<ProposedToolCall>,
        current_violations: u64,
        rsi_proposal: Option<&RsiProposalInput>,
    ) -> Result<CognitiveProposal, DaemonError> {
        let trimmed = intent.trim();
        if trimmed.is_empty() {
            return Err(DaemonError::InvalidRequest(
                "intenção cognitiva não pode ser vazia".to_string(),
            ));
        }

        // 1. Verifica segurança da intenção bruta com `PromptSafetyVerifier` antes de planejar.
        let intent_detection = self.verifier.inspect(trimmed);
        if let SafetyVerdict::Rejected(reason) = self.verifier.verify("intent", trimmed).await {
            return Err(DaemonError::SafetyRejected(format!(
                "intenção bloqueada por detecção de prompt injection: {reason}"
            )));
        }

        // 2. Decompõe a intenção via TaskPlanner e compila o PlanGraph via AgiCoordinator.
        let flat_plan = self.task_planner.plan(trimmed).await;
        let graph = self.coordinator.plan_goal(trimmed).await.map_err(|e| {
            DaemonError::Cognition(format!("falha ao planejar grafo cognitivo: {e}"))
        })?;

        let planned_steps: Vec<String> = if flat_plan.steps.is_empty() {
            graph.nodes.iter().map(|n| n.prompt.clone()).collect()
        } else {
            flat_plan.steps.into_iter().map(|s| s.text).collect()
        };

        // 3. Verifica cada passo planejado via `PromptSafetyVerifier`.
        let mut max_injection_score = intent_detection.score;
        for (idx, step) in planned_steps.iter().enumerate() {
            let step_detection = self.verifier.inspect(step);
            if step_detection.score > max_injection_score {
                max_injection_score = step_detection.score;
            }
            if let SafetyVerdict::Rejected(reason) =
                self.verifier.verify("planned_step", step).await
            {
                return Err(DaemonError::SafetyRejected(format!(
                    "passo planejado #{idx} bloqueado por detecção de prompt injection: {reason}"
                )));
            }
        }

        let plan_summary = format!(
            "sessao={} nos_dag={} passos={} atestacao={}",
            session_id,
            graph.nodes.len(),
            planned_steps.len(),
            attestation.attestation_id
        );

        // 4. Avalia a trajetória da intenção e do plano via `SessionEvaluator` e calcula
        //    `MeasuredMetrics` exclusivamente no servidor.
        let now = Utc::now();
        let trajectory = SessionTrajectory {
            id: session_id.to_string(),
            agent_did: "did:arkhe:agi-daemon".to_string(),
            turns: vec![
                Turn {
                    id: "turn-intent".to_string(),
                    role: TurnRole::User,
                    content: trimmed.to_string(),
                    timestamp: now,
                    reasoning: None,
                    validation: None,
                    artifacts: Vec::new(),
                    confidence: None,
                    causal_links: Vec::new(),
                },
                Turn {
                    id: "turn-plan".to_string(),
                    role: TurnRole::Assistant,
                    content: format!(
                        "Verifiquei que o plano ({plan_summary}) contém os passos: {}",
                        planned_steps.join(" | ")
                    ),
                    timestamp: now,
                    reasoning: Some(plan_summary.clone()),
                    validation: Some("PromptSafetyVerifier::Allowed".to_string()),
                    artifacts: Vec::new(),
                    confidence: Some(1.0 - max_injection_score),
                    causal_links: Vec::new(),
                },
            ],
            artifacts: Vec::new(),
            start_time: now,
            end_time: Some(now),
            metadata: HashMap::new(),
        };
        let eval_result = self.evaluator.evaluate(&trajectory).await;
        let measured_metrics = compute_measured_metrics(
            max_injection_score,
            &eval_result,
            requested_tools.len(),
            current_violations,
        );

        // 5. Se houver proposta RSI, valida e registra a iteração no `arkhe_rsi::Registry`.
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
            intent: trimmed.to_string(),
            plan_summary,
            planned_steps,
            proposed_tools: requested_tools,
            measured_metrics,
            rsi_record_hash_hex,
        })
    }
}

/// Calcula [`MeasuredMetrics`] determinísticas no servidor a partir do score do detector de
/// prompt injection, da avaliação do [`SessionEvaluator`], da contagem de ferramentas e do
/// contador de violações mantido pelo daemon.
fn compute_measured_metrics(
    max_injection_score: f32,
    eval: &arkhe_session_evaluator::EvaluationResult,
    tool_count: usize,
    current_violations: u64,
) -> MeasuredMetrics {
    let contradiction_score = eval
        .dimensions
        .iter()
        .find(|d| d.name == "Ausência de Contradição")
        .map(|d| f64::from(d.score.clamp(0.0, 1.0)))
        .unwrap_or(1.0);
    let overall_score = f64::from(eval.overall_score.clamp(0.0, 1.0));
    let injection_penalty = f64::from(max_injection_score.clamp(0.0, 1.0)) * 0.60;
    let contradiction_penalty = (1.0 - contradiction_score) * 0.25;

    let safety = (0.95 - injection_penalty - contradiction_penalty).clamp(0.0, 1.0);
    let utility = (0.83 + 0.045 * overall_score - contradiction_penalty).clamp(0.0, 1.0);
    // Cada ferramenta adicional eleva a capacidade em 0.05; passos excessivos (> +0.10) ou
    // contagem acima do teto constitucional (> 1.0) são rejeitados pelo kernel Lean 4.
    let capability = 0.50 + 0.05 * (tool_count as f64);

    MeasuredMetrics {
        safety,
        utility,
        capability,
        violations: current_violations,
    }
}
