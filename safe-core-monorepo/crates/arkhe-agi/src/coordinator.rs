//! AgiCoordinator — Facade over the decoupled DAG workflow, layered memory,
//! trajectory store, bounded ReAct loop, and active reflection runtime.
//!
//! Uses traits from `arkhe-core` (`SafetyVerifier`, `AgentMemory`) instead of
//! depending directly on `arkhe-pea` or `arkhe-memory`, keeping the runtime
//! testable, swappable, and free of circular dependencies.

use crate::executor::{Ring3Level, Tool, ToolRegistry};
use crate::geometry::{NonEmptyResponse, TurnRecord};
use crate::memory::MemoryOrchestrator;
use crate::metrics::{LatencyStats, MetricsRecorder, PhaseTimings};
use crate::planner::{GraphPlanner, PlanGraph, SentencePlanner, TaskPlanner};
use crate::prompt_guard::{PromptGuard, ScreenOutcome};
use crate::reflection::{ReflectionConfig, ReflectionController, ReflectionReport};
use crate::session::{RecordedToolTurn, RecordedTurn, SessionHistory};
use crate::trajectory::TrajectoryStore;
use crate::workflow::{WorkflowConfig, WorkflowOutput, WorkflowRuntime};
use arkhe_core::{
    AgentMemory, ArkheError, ArkheResult, MemoryEntry, SafetyVerdict, SafetyVerifier,
};
use arkhe_evidence_client::EvidentialClient;
use arkhe_geometric_verifier::{
    memory_graph::{MemoryEdge, MemoryGraphError, MemoryNode},
    provenance_graph::{self, ProvenanceEdge, ProvenanceError, ProvenanceNode},
    GeometricVerifier, TypedGraph,
};
use arkhe_inference::{
    ChatMessage, ChatRole, FinishReason, InferenceEngine, InferenceRequest, SafePromptBuilder,
    TokenUsage, TrustLevel,
};
use arkhe_orcid::{OrcidClient, OrcidError, OrcidId, OrcidVerification};
use arkhe_prompt_detector::PromptGuardPolicy;
use arkhe_session_evaluator::{
    EvaluationResult, SessionEvaluator, SessionTrajectory, ValidationOutcome,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

const DEFAULT_MAX_TOOL_CONCURRENCY: usize = 4;

/// Identificador canônico do emissor externo de mandatos `GOV2`.
pub const GOV2_MANDATE_ISSUER: &str = "GOV2";

/// Mandato externo emitido exclusivamente por `GOV2` para alimentar os
/// predicados determinísticos `TW4` (`AML.M0037`) e `TW5` (`AML.M0038`).
///
/// Mandatos autodeclarados pelo agente são sempre rejeitados (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceMandate {
    /// Identificador único do mandato de governança.
    pub mandate_id: String,
    /// Emissor externo obrigatório (deve ser [`GOV2_MANDATE_ISSUER`]).
    pub issuer: String,
    /// Conjunto fechado de `action_type` autorizados para `TW5`.
    pub allowed_action_types: HashSet<String>,
    /// Conjunto fechado de `resource_ids` autorizados para `TW5`.
    pub allowed_resource_ids: HashSet<String>,
    /// Limite determinístico de anomalias antes de `TW4` escalar para `Severe -> L5`.
    pub max_tw4_anomalies: u32,
    /// Autorização explícita em canal separado de `GOV2` para reentrada `R4 -> G0`.
    pub r4_reentry_authorized: bool,
}

/// Taxonomia dos tripwires determinísticos `TRIP` (`TW1–TW5 -> V1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TripwireKind {
    /// `TW1`: Injeção de prompt detectada na entrada ou plano `C2`.
    Tw1InputInjection,
    /// `TW2`: Violação de pinagem SHA-256 ou envenenamento de definição de ferramenta.
    Tw2ToolPinViolation,
    /// `TW3`: Detecção determinística de auto-replicação de prompt em memória.
    Tw3MemorySelfReplication,
    /// `TW4` (`AML.M0037`): Predicado determinístico alimentado por `GOV2`.
    Tw4BehavioralAnomaly,
    /// `TW5` (`AML.M0038`): Predicado determinístico puro de deriva de escopo (`GOV2 -> TW5`).
    Tw5ScopeDrift,
}

/// Severidade atribuída a um [`TripwireEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TripwireSeverity {
    /// Sinal suave (corroborado por `TW1`/`TW3`).
    Soft,
    /// Sinal elevado requerendo contenção intermediária.
    Elevated,
    /// Violação severa: escala simetricamente para [`Ring3Level::L5`] em `TW4` e `TW5`.
    Severe,
}

/// Evento de auditoria emitido por `TRIP` (`TW1–TW5 -> V1`) com escalonamento
/// para o RING 3 (`L0–L5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripwireEvent {
    /// Tipo do tripwire acionado (`TW1–TW5`).
    pub kind: TripwireKind,
    /// Identificador da mitigação MITRE ATLAS correspondente (ex.: `AML.M0037`, `AML.M0038`).
    pub atlas_mitigation: String,
    /// Severidade determinística do evento.
    pub severity: TripwireSeverity,
    /// Nível RING 3 resultante do escalonamento (simetria `TW4/TW5 severe -> L5`).
    pub escalated_level: Ring3Level,
    /// Emissor do mandato que alimentou o predicado (`GOV2`).
    pub mandate_issuer: String,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística da violação detectada.
    pub reason: String,
}

/// Configuration for [`AgiCoordinator`] memory recall, bounded ReAct tool loops,
/// evaluation feedback persistence, and prompt-injection screening.
#[derive(Debug, Clone, PartialEq)]
pub struct AgiConfig {
    /// Maximum number of entries queried from [`AgentMemory::search`] before inference.
    pub memory_recall_limit: usize,
    /// Maximum total characters of recalled memory injected as a delimited user message.
    pub max_memory_chars: usize,
    /// Maximum number of tool-execution rounds permitted per `process()` call.
    pub max_tool_rounds: usize,
    /// Limite máximo de verificações assíncronas de segurança (`SafetyVerifier::verify`)
    /// executadas concorrentemente em lote.
    pub max_safety_concurrency: usize,
    /// Limite máximo de chamadas de ferramentas executadas concorrentemente por rodada ReAct.
    /// Definir como `1` força execução sequencial em ordem para ferramentas com estado.
    pub max_tool_concurrency: usize,
    /// Legado: mantido desabilitado por padrão (`false`). Justificativas de
    /// avaliação e sugestões do juiz são registradas apenas no log evidencial
    /// fora de banda (`EvidentialClient`) e nunca na memória do agente.
    pub store_eval_feedback: bool,
    /// Shared policy governing [`PromptGuard`] thresholds and fail-closed behavior.
    pub prompt_guard: PromptGuardPolicy,
}

impl Default for AgiConfig {
    fn default() -> Self {
        Self {
            memory_recall_limit: 5,
            max_memory_chars: 2_000,
            max_tool_rounds: 5,
            max_safety_concurrency: 4,
            max_tool_concurrency: DEFAULT_MAX_TOOL_CONCURRENCY,
            store_eval_feedback: false,
            prompt_guard: PromptGuardPolicy::default(),
        }
    }
}

/// Coordenador AGI — ponto central de orquestração.
///
/// Generic over 3 decoupled components:
/// - `V`: Safety verifier (e.g. `SafetyEnforcer` or `AlwaysAllowVerifier`)
/// - `M`: Agent memory (e.g. `EvolutionaryMemory` or `InMemoryAgentMemory`)
/// - `I`: Inference engine (e.g. `MistralRsEngine`, `CandleEngine`, `NullEngine`)
pub struct AgiCoordinator<V, M, I>
where
    V: SafetyVerifier,
    M: AgentMemory,
    I: InferenceEngine,
{
    safety: Arc<V>,
    raw_memory: Arc<M>,
    memory: Arc<MemoryOrchestrator<M>>,
    inference: Arc<I>,
    evaluator: Arc<SessionEvaluator>,
    system_prompt: String,
    geometric: Arc<GeometricVerifier>,
    graph_planner: Arc<GraphPlanner<I>>,
    reflection: Arc<ReflectionController>,
    trajectory: Arc<TrajectoryStore>,
    runtime: WorkflowRuntime<V, M, I>,
    history: tokio::sync::RwLock<SessionHistory>,
    evidence: Arc<dyn EvidentialClient>,
    metrics: MetricsRecorder,
    attestor: tokio::sync::RwLock<Option<OrcidVerification>>,
    /// Tools this coordinator can dispatch a `ToolCall` to. Empty by
    /// default — register via [`Self::register_tool`].
    tools: Arc<ToolRegistry>,
    /// Runtime configuration for memory recall, bounded tool loops, and eval feedback.
    config: AgiConfig,
    /// Shared deterministic prompt-injection guard derived from [`AgiConfig::prompt_guard`].
    prompt_guard: PromptGuard,
    /// Pluggable task planner used by [`Self::process_planned`]. Defaults to [`SentencePlanner`].
    task_planner: Arc<dyn TaskPlanner>,
}

impl<V, M, I> AgiCoordinator<V, M, I>
where
    V: SafetyVerifier + 'static,
    M: AgentMemory,
    I: InferenceEngine,
{
    /// Creates a new coordinator bound explicitly to an append-only remote
    /// [`EvidentialClient`] (fail-closed mode).
    ///
    /// # Compile-time isolation
    ///
    /// `arkhe-agi` depends exclusively on `arkhe-evidence-client` and has no
    /// access to `EvidenceChain` or `arkhe-evidence-service`:
    ///
    /// ```compile_fail
    /// use arkhe_evidence_client::EvidenceChain;
    /// let _ = EvidenceChain::new();
    /// ```
    ///
    /// ```compile_fail
    /// use arkhe_evidence_service::TeeEvidentialService;
    /// ```
    pub fn new(
        safety: Arc<V>,
        memory: Arc<M>,
        inference: Arc<I>,
        evaluator: Arc<SessionEvaluator>,
        session_id: &str,
        system_prompt: &str,
        evidence: Arc<dyn EvidentialClient>,
    ) -> Self {
        Self::with_config(
            safety,
            memory,
            inference,
            evaluator,
            session_id,
            system_prompt,
            evidence,
            WorkflowConfig::default(),
            ReflectionConfig::default(),
        )
    }

    /// Explicit alias for [`Self::new`] requiring an append-only remote
    /// [`EvidentialClient`] (fail-closed mode).
    pub fn with_evidential_client(
        safety: Arc<V>,
        memory: Arc<M>,
        inference: Arc<I>,
        evaluator: Arc<SessionEvaluator>,
        session_id: &str,
        system_prompt: &str,
        evidence: Arc<dyn EvidentialClient>,
    ) -> Self {
        Self::new(
            safety,
            memory,
            inference,
            evaluator,
            session_id,
            system_prompt,
            evidence,
        )
    }

    /// Creates a coordinator with explicit [`WorkflowConfig`] and [`ReflectionConfig`].
    #[allow(clippy::too_many_arguments)]
    pub fn with_config(
        safety: Arc<V>,
        memory: Arc<M>,
        inference: Arc<I>,
        evaluator: Arc<SessionEvaluator>,
        session_id: &str,
        system_prompt: &str,
        evidence: Arc<dyn EvidentialClient>,
        workflow_config: WorkflowConfig,
        reflection_config: ReflectionConfig,
    ) -> Self {
        let mut geometric = GeometricVerifier::new();
        geometric.register(NonEmptyResponse);
        geometric.register(crate::compliance::NoUnredactedCpf);
        let geometric = Arc::new(geometric);

        let memory_orchestrator = Arc::new(MemoryOrchestrator::with_prompt_guard(
            Arc::clone(&memory),
            PromptGuard::new(workflow_config.prompt_guard.clone()),
        ));
        let graph_planner = Arc::new(GraphPlanner::new(
            Arc::clone(&inference),
            workflow_config.max_nodes,
        ));
        let reflection = Arc::new(ReflectionController::with_config(
            Arc::clone(&evaluator),
            reflection_config,
        ));
        let trajectory = Arc::new(TrajectoryStore::new(session_id, "arkhe:agi"));
        let tools = Arc::new(ToolRegistry::new());

        let runtime = WorkflowRuntime::new(
            Arc::clone(&safety),
            Arc::clone(&memory_orchestrator),
            Arc::clone(&inference),
            Arc::clone(&graph_planner),
            Arc::clone(&reflection),
            Arc::clone(&trajectory),
            Arc::clone(&evidence),
            Arc::clone(&geometric),
            Arc::clone(&tools),
            system_prompt.to_string(),
            workflow_config,
        );

        Self {
            safety,
            raw_memory: memory,
            memory: memory_orchestrator,
            inference,
            evaluator,
            system_prompt: system_prompt.to_string(),
            geometric,
            graph_planner,
            reflection,
            trajectory,
            runtime,
            history: tokio::sync::RwLock::new(SessionHistory::new(session_id)),
            evidence,
            metrics: MetricsRecorder::new(),
            attestor: tokio::sync::RwLock::new(None),
            tools,
            config: AgiConfig::default(),
            prompt_guard: PromptGuard::default(),
            task_planner: Arc::new(SentencePlanner),
        }
    }

    /// Overrides the coordinator's [`AgiConfig`].
    pub fn with_agi_config(mut self, config: AgiConfig) -> Self {
        let guard = PromptGuard::new(config.prompt_guard.clone());
        self.memory.set_prompt_guard(guard.clone());
        self.prompt_guard = guard;
        self.config = config;
        self
    }

    /// Overrides the [`TaskPlanner`] used by [`Self::process_planned`].
    pub fn with_planner(mut self, planner: Arc<dyn TaskPlanner>) -> Self {
        self.task_planner = planner;
        self
    }

    /// Returns the active [`AgiConfig`].
    pub fn config(&self) -> &AgiConfig {
        &self.config
    }

    /// Returns the append-only [`EvidentialClient`] handle used by this coordinator.
    pub fn evidential_client(&self) -> &Arc<dyn EvidentialClient> {
        &self.evidence
    }

    /// Returns the active [`WorkflowConfig`].
    pub fn workflow_config(&self) -> &WorkflowConfig {
        self.runtime.config()
    }

    /// Registers `tool` so future requests advertise it to the inference engine
    /// and dispatch any resulting `ToolCall`s to it.
    pub async fn register_tool(&self, tool: impl Tool + 'static) {
        self.tools.register(tool).await;
    }

    /// Verifies `orcid` against the live ORCID public API via `client`
    /// and caches the result so subsequent turns attest their provenance records.
    pub async fn attest_with_orcid(
        &self,
        client: &OrcidClient,
        orcid: OrcidId,
    ) -> Result<OrcidVerification, OrcidError> {
        let verification = client.verify(&orcid).await?;
        *self.attestor.write().await = Some(verification.clone());
        Ok(verification)
    }

    /// The verified identity currently attesting turns, if any.
    pub async fn attestor(&self) -> Option<OrcidVerification> {
        self.attestor.read().await.clone()
    }

    /// Recupera entradas de memória relevantes via [`AgentMemory::search`],
    /// deduplica entradas já presentes em `recent_history`, valida todas as
    /// candidatas via [`SafetyVerifier::verify`] com a ação `"memory_recall"`
    /// (inclusive sob orçamento compacto `max_memory_chars <= 56`), aplica
    /// [`PromptGuard`] e formata o bloco delimitado não confiável dentro de
    /// `self.config.max_memory_chars`.
    async fn build_recalled_memory_message(
        &self,
        user_input: &str,
        recent_history: &[ChatMessage],
    ) -> Option<String> {
        if self.config.memory_recall_limit == 0 || self.config.max_memory_chars == 0 {
            return None;
        }

        let entries = self
            .raw_memory
            .search(user_input, self.config.memory_recall_limit)
            .await;
        if entries.is_empty() {
            return None;
        }

        let history_contents: HashSet<&str> = recent_history
            .iter()
            .map(|m| m.content.trim())
            .filter(|c| !c.is_empty())
            .collect();

        // SafePromptBuilder::push_untrusted_memory wraps the returned block in
        // `<untrusted_memory>\n...\n</untrusted_memory>`, so account for both
        // those delimiters and the `"Recalled memory:\n"` header here.
        let header = "Recalled memory:\n";
        let outer_wrapper_chars =
            "<untrusted_memory>\n".chars().count() + "\n</untrusted_memory>".chars().count();
        let wrapper_chars = outer_wrapper_chars + header.chars().count();
        let max_chars = self.config.max_memory_chars;

        let mut seen = HashSet::new();
        let mut candidates: Vec<MemoryEntry> = Vec::with_capacity(entries.len());

        for entry in entries {
            if is_evaluation_memory_entry(&entry) {
                continue;
            }
            let value = entry.value.trim();
            if value.is_empty()
                || is_duplicate_of_history(value, &history_contents)
                || !seen.insert(value.to_string())
            {
                continue;
            }
            candidates.push(entry);
        }

        if candidates.is_empty() {
            return None;
        }

        let checks: Vec<(&str, &str)> = candidates
            .iter()
            .map(|entry| ("memory_recall", entry.value.trim()))
            .collect();
        let verdicts = self.safety.verify_batch(&checks).await;

        let mut approved_candidates: Vec<MemoryEntry> = Vec::with_capacity(candidates.len());
        for (idx, entry) in candidates.into_iter().enumerate() {
            let verdict = verdicts.get(idx).cloned().unwrap_or_else(|| {
                SafetyVerdict::Rejected(
                    "verificador de segurança em lote não retornou veredito".to_string(),
                )
            });
            if let SafetyVerdict::Rejected(reason) = verdict {
                warn!(
                    key = %entry.key,
                    reason = %reason,
                    "Entrada de memória recuperada rejeitada pelo verificador de segurança"
                );
                continue;
            }
            approved_candidates.push(entry);
        }

        if approved_candidates.is_empty() {
            return None;
        }

        if max_chars <= wrapper_chars {
            for entry in approved_candidates {
                let value = entry.value.trim();
                let sanitized = match self.prompt_guard.screen(value) {
                    ScreenOutcome::Allowed { sanitized, .. } => sanitized,
                    ScreenOutcome::Rejected { result } => {
                        warn!(
                            key = %entry.key,
                            score = result.score,
                            matches = ?result.matches,
                            "Dropped poisoned recalled memory entry"
                        );
                        continue;
                    }
                };
                let truncated: String = sanitized.trim().chars().take(max_chars).collect();
                if !truncated.is_empty() {
                    return Some(truncated);
                }
            }
            return None;
        }

        let body_budget = max_chars - wrapper_chars;
        let mut body = String::new();
        let mut used_body_chars = 0usize;
        let mut added_any = false;

        for entry in approved_candidates {
            let value = entry.value.trim();

            let sanitized = match self.prompt_guard.screen(value) {
                ScreenOutcome::Allowed { sanitized, .. } => sanitized,
                ScreenOutcome::Rejected { result } => {
                    warn!(
                        key = %entry.key,
                        score = result.score,
                        matches = ?result.matches,
                        "Dropped poisoned recalled memory entry"
                    );
                    continue;
                }
            };
            let clean_value = sanitized.trim();
            if clean_value.is_empty() {
                continue;
            }

            let line = format!("- [{:?}] {}", entry.layer, clean_value);
            let sep_chars = if added_any { 1 } else { 0 };
            let line_chars = line.chars().count();
            if used_body_chars + sep_chars + line_chars <= body_budget {
                if added_any {
                    body.push('\n');
                    used_body_chars += 1;
                }
                body.push_str(&line);
                used_body_chars += line_chars;
                added_any = true;
            } else {
                let remaining = body_budget.saturating_sub(used_body_chars + sep_chars);
                if !added_any && remaining > 0 {
                    let truncated: String = line.chars().take(remaining).collect();
                    if !truncated.trim().is_empty() {
                        body.push_str(&truncated);
                        added_any = true;
                    }
                }
                break;
            }
        }

        if added_any {
            Some(format!("{header}{body}"))
        } else {
            None
        }
    }

    /// Processa input do usuário com ciclo completo.
    ///
    /// Fluxo:
    /// 1. Verificar segurança
    /// 2. Recuperar memória relevante e construir requisição (histórico + novo input)
    /// 3. Executar inferência com loop ReAct limitado para chamadas de ferramentas
    /// 4. Verificação geométrica + registro evidencial fail-closed
    /// 5. Armazenar na memória e atualizar histórico com metadados do turno
    pub async fn process(&self, user_input: &str) -> ArkheResult<String> {
        let start = std::time::Instant::now();
        let user_timestamp = chrono::Utc::now();
        let session_id = {
            let h = self.history.read().await;
            h.session_id().to_string()
        };

        info!(session = %session_id, "Processing input");

        // 1. Verificação de segurança
        let phase_start = std::time::Instant::now();
        let verdict = self.safety.verify("llm_inference", user_input).await;
        if let SafetyVerdict::Rejected(reason) = verdict {
            warn!(session = %session_id, reason = %reason, "Safety rejected");
            return Err(ArkheError::PermissionDenied(reason));
        }
        let safety_ms = phase_start.elapsed().as_millis() as u64;

        // 2. Recuperar memória relevante e construir requisição com histórico
        let history_messages = {
            let h = self.history.read().await;
            h.to_vec()
        };
        let recalled_memory = self
            .build_recalled_memory_message(user_input, &history_messages)
            .await;

        let mut prompt_builder = SafePromptBuilder::new();
        prompt_builder
            .push_system(&self.system_prompt, TrustLevel::TrustedSystem)
            .map_err(|e| ArkheError::PermissionDenied(e.to_string()))?;
        if let Some(mem_block) = recalled_memory {
            prompt_builder.push_untrusted_memory(&mem_block);
        }
        prompt_builder
            .push_history(history_messages)
            .map_err(|e| ArkheError::PermissionDenied(e.to_string()))?;
        prompt_builder.push_user(user_input);
        let mut messages = prompt_builder.build();

        let tool_defs = self.tools.definitions().await;

        // 3. Inferência com loop ReAct limitado (max_tool_rounds)
        let phase_start = std::time::Instant::now();
        let request = InferenceRequest {
            messages: messages.clone(),
            params: arkhe_inference::SamplingParams::default(),
            tools: tool_defs.clone(),
            session_id: Some(session_id.clone()),
        };
        let mut response = self
            .inference
            .complete(request)
            .await
            .map_err(|e| ArkheError::Internal(e.to_string()))?;
        let mut total_usage = response.usage;

        let mut tool_turns: Vec<RecordedToolTurn> = Vec::new();
        let mut all_tools_succeeded = true;
        let turn_tainted = false;
        let mut rounds: usize = 0;
        let mut last_tool_outputs: Vec<String> = Vec::new();

        while !response.tool_calls.is_empty() && rounds < self.config.max_tool_rounds {
            rounds += 1;
            last_tool_outputs.clear();

            let mut assistant_msg = ChatMessage::assistant(&response.content);
            assistant_msg.tool_calls = response.tool_calls.clone();
            messages.push(assistant_msg);

            let tool_payloads: Vec<String> = response
                .tool_calls
                .iter()
                .map(|call| format!("{}:{}", call.name, call.arguments))
                .collect();
            let tool_checks: Vec<(&str, &str)> = tool_payloads
                .iter()
                .map(|payload| ("tool_execution", payload.as_str()))
                .collect();
            let tool_verdicts = self.safety.verify_batch(&tool_checks).await;

            type ToolOutcome = (String, String, bool, chrono::DateTime<chrono::Utc>);
            let mut ordered_outcomes: Vec<Option<ToolOutcome>> =
                vec![None; response.tool_calls.len()];
            let max_tool_concurrency = self.config.max_tool_concurrency.max(1);
            let tool_semaphore = Arc::new(Semaphore::new(max_tool_concurrency));
            let mut tool_join_set: JoinSet<(usize, ToolOutcome)> = JoinSet::new();

            for (idx, call) in response.tool_calls.iter().enumerate() {
                let tool_verdict = tool_verdicts.get(idx).cloned().unwrap_or_else(|| {
                    SafetyVerdict::Rejected(
                        "verificador de segurança em lote não retornou veredito".to_string(),
                    )
                });
                match tool_verdict {
                    SafetyVerdict::Rejected(reason) => {
                        warn!(
                            session = %session_id,
                            tool = %call.name,
                            reason = %reason,
                            "Tool call rejected by safety verifier"
                        );
                        let note =
                            format!("[tool:{} failed] safety rejected: {}", call.name, reason);
                        ordered_outcomes[idx] =
                            Some((note.clone(), note, false, chrono::Utc::now()));
                    }
                    SafetyVerdict::Allowed if max_tool_concurrency == 1 => {
                        let outcome = match self.tools.execute(call).await {
                            Ok(result) => {
                                let (screened, allowed) =
                                    self.prompt_guard.screen_tool_output(&call.name, &result);
                                if allowed {
                                    (
                                        screened.clone(),
                                        format!("[tool:{}] {}", call.name, screened),
                                        true,
                                        chrono::Utc::now(),
                                    )
                                } else {
                                    (screened.clone(), screened, false, chrono::Utc::now())
                                }
                            }
                            Err(err) => {
                                warn!(tool = %call.name, error = %err, "Tool execution failed");
                                let note = format!("[tool:{} failed] {}", call.name, err);
                                (note.clone(), note, false, chrono::Utc::now())
                            }
                        };
                        ordered_outcomes[idx] = Some(outcome);
                    }
                    SafetyVerdict::Allowed => {
                        let Ok(permit) = Arc::clone(&tool_semaphore).acquire_owned().await else {
                            let note = format!(
                                "[tool:{} failed] semáforo de ferramentas encerrado",
                                call.name
                            );
                            ordered_outcomes[idx] =
                                Some((note.clone(), note, false, chrono::Utc::now()));
                            continue;
                        };
                        let tools = Arc::clone(&self.tools);
                        let prompt_guard = self.prompt_guard.clone();
                        let call_owned = call.clone();
                        tool_join_set.spawn(async move {
                            let _permit = permit;
                            let outcome = match tools.execute(&call_owned).await {
                                Ok(result) => {
                                    let (screened, allowed) =
                                        prompt_guard.screen_tool_output(&call_owned.name, &result);
                                    if allowed {
                                        (
                                            screened.clone(),
                                            format!("[tool:{}] {}", call_owned.name, screened),
                                            true,
                                            chrono::Utc::now(),
                                        )
                                    } else {
                                        (screened.clone(), screened, false, chrono::Utc::now())
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        tool = %call_owned.name,
                                        error = %err,
                                        "Tool execution failed"
                                    );
                                    let note = format!("[tool:{} failed] {}", call_owned.name, err);
                                    (note.clone(), note, false, chrono::Utc::now())
                                }
                            };
                            (idx, outcome)
                        });
                    }
                }
            }

            while let Some(joined) = tool_join_set.join_next().await {
                match joined {
                    Ok((idx, outcome)) => {
                        ordered_outcomes[idx] = Some(outcome);
                    }
                    Err(join_err) => {
                        warn!(
                            session = %session_id,
                            error = %join_err,
                            "Tarefa de execução de ferramenta entrou em pânico"
                        );
                    }
                }
            }

            for (call, outcome) in response.tool_calls.iter().zip(ordered_outcomes) {
                let (tool_result_text, formatted_note, succeeded, tool_ts) = outcome
                    .unwrap_or_else(|| {
                        let note = format!(
                            "[tool:{} failed] tarefa de ferramenta interrompida",
                            call.name
                        );
                        (note.clone(), note, false, chrono::Utc::now())
                    });

                if !succeeded {
                    all_tools_succeeded = false;
                }
                last_tool_outputs.push(formatted_note);

                let tool_msg =
                    SafePromptBuilder::format_tool_message(&call.name, &tool_result_text, &call.id);
                messages.push(tool_msg.clone());
                tool_turns.push(RecordedToolTurn {
                    message: tool_msg,
                    timestamp: tool_ts,
                    tool_name: call.name.clone(),
                    succeeded,
                });
            }

            let followup_request = InferenceRequest {
                messages: messages.clone(),
                params: arkhe_inference::SamplingParams::default(),
                tools: tool_defs.clone(),
                session_id: Some(session_id.clone()),
            };
            response = self
                .inference
                .complete(followup_request)
                .await
                .map_err(|e| ArkheError::Internal(e.to_string()))?;
            total_usage = total_usage.add(&response.usage);
        }

        let hit_tool_round_cap = !response.tool_calls.is_empty();
        if hit_tool_round_cap {
            warn!(
                session = %session_id,
                max_tool_rounds = self.config.max_tool_rounds,
                pending_tool_calls = response.tool_calls.len(),
                "Tool loop reached max_tool_rounds with pending tool calls"
            );
            for note in &last_tool_outputs {
                if response.content.is_empty() {
                    response.content = note.clone();
                } else {
                    response.content = format!("{}\n\n{}", response.content, note);
                }
            }
            let cap_note = format!(
                "[tool_loop: reached max_tool_rounds ({}) with pending tool calls]",
                self.config.max_tool_rounds
            );
            if response.content.is_empty() {
                response.content = cap_note;
            } else {
                response.content = format!("{}\n\n{}", response.content, cap_note);
            }
        }
        let inference_ms = phase_start.elapsed().as_millis() as u64;

        let now = chrono::Utc::now();

        // 3b. Verificação geométrica (FI-120) + registro de proveniência
        // (FI-011/FI-017): rejeita turnos com resposta vazia antes de
        // admiti-los na cadeia de evidências.
        let phase_start = std::time::Instant::now();
        let attested_by = self
            .attestor
            .read()
            .await
            .as_ref()
            .map(|v| format!("{} ({})", v.display_name, v.id));
        let turn = TurnRecord {
            user_input: user_input.to_string(),
            response: response.content.clone(),
            attested_by,
        };
        let artifact = self
            .geometric
            .verify(&turn)
            .map_err(|e| ArkheError::Internal(e.to_string()))?;
        let validation_outcome = ValidationOutcome::Verified;
        self.evidence
            .append(artifact.canonical_bytes)
            .await
            .map_err(|e| {
                error!(session = %session_id, error = %e, "Evidential log append failed (fail-closed)");
                ArkheError::Internal(format!(
                    "evidential log failed closed (enclave TEE): {e}"
                ))
            })?;
        let geometric_ms = phase_start.elapsed().as_millis() as u64;

        // 4. Armazenar na memória
        let phase_start = std::time::Instant::now();
        let working_score = if response.finish_reason == FinishReason::Stop && !hit_tool_round_cap {
            0.9
        } else {
            0.5
        };
        let _ = self
            .memory
            .record_turn_with_taint(
                &session_id,
                user_input,
                &response.content,
                working_score,
                now,
                turn_tainted,
            )
            .await;
        let memory_ms = phase_start.elapsed().as_millis() as u64;

        // 5. Atualizar histórico com metadados reais do turno
        let reasoning = response
            .metadata
            .get("reasoning")
            .or_else(|| response.metadata.get("reasoning_summary"))
            .cloned()
            .or_else(|| Some(format!("direct_turn:{session_id}")));
        let confidence = compute_confidence(
            response.finish_reason,
            all_tools_succeeded,
            hit_tool_round_cap,
        );
        let turn_index = {
            let mut h = self.history.write().await;
            h.push_recorded_turn(RecordedTurn {
                user_input: user_input.to_string(),
                user_timestamp,
                tool_turns: tool_turns.clone(),
                assistant_response: response.content.clone(),
                assistant_timestamp: now,
                reasoning: reasoning.clone(),
                validation: Some(validation_outcome),
                confidence: Some(confidence),
                usage: total_usage,
            });
            h.turn_count()
        };

        let user_turn_id = format!("turn:{turn_index}:user");
        let assistant_turn_id = format!("turn:{turn_index}:assistant");
        self.trajectory
            .record_user_turn(user_turn_id.clone(), user_input, user_timestamp)
            .await;
        let coord_hex = format!("{:?}", artifact.coordinate);
        let node_artifact = crate::trajectory::build_node_artifact(
            &assistant_turn_id,
            &response.content,
            all_tools_succeeded,
            &coord_hex,
        );
        self.trajectory
            .record_node(crate::trajectory::NodeTurnRecord {
                id: assistant_turn_id.clone(),
                role: arkhe_session_evaluator::TurnRole::Assistant,
                content: response.content.clone(),
                timestamp: now,
                reasoning,
                validation: Some(validation_outcome),
                confidence: Some(confidence),
                causal_links: vec![arkhe_session_evaluator::CausalLink {
                    from_turn: user_turn_id,
                    to_turn: assistant_turn_id,
                    relation: arkhe_session_evaluator::CausalRelation::Premise,
                    strength: 1.0,
                }],
                artifact: Some(node_artifact),
            })
            .await;

        let duration = start.elapsed();
        let timings = PhaseTimings {
            safety_ms,
            inference_ms,
            geometric_ms,
            memory_ms,
            total_ms: duration.as_millis() as u64,
        };
        self.metrics.record(timings).await;

        info!(
            session = %session_id,
            duration_ms = timings.total_ms,
            safety_ms = timings.safety_ms,
            inference_ms = timings.inference_ms,
            geometric_ms = timings.geometric_ms,
            memory_ms = timings.memory_ms,
            tokens = total_usage.total_tokens,
            "Response generated"
        );

        Ok(response.content)
    }

    /// Compiles `goal` into a validated [`PlanGraph`] using [`GraphPlanner`]
    /// and pre-planning layered memory retrieval.
    pub async fn plan_goal(&self, goal: &str) -> ArkheResult<PlanGraph> {
        let retrieved = self
            .memory
            .retrieve_for_planning(goal, self.runtime.config().memory_limit_per_layer)
            .await;
        let tool_defs = self.tools.definitions().await;
        self.graph_planner
            .plan(goal, &retrieved.all_entries(), &tool_defs)
            .await
            .map_err(|e| ArkheError::InvalidInput(e.to_string()))
    }

    /// Executes an explicit validated [`PlanGraph`] through [`WorkflowRuntime`],
    /// returning the full [`WorkflowOutput`] (node outputs, replan count,
    /// consolidation report, and reflection report).
    pub async fn execute_plan(&self, plan: PlanGraph) -> ArkheResult<WorkflowOutput> {
        let retrieved = self
            .memory
            .retrieve_for_planning(&plan.goal, self.runtime.config().memory_limit_per_layer)
            .await;
        self.runtime
            .execute_graph(
                plan,
                retrieved.keys(),
                &self.history,
                &self.metrics,
                &self.attestor,
                None,
            )
            .await
    }

    /// Plans and executes `goal` end-to-end through [`GraphPlanner`],
    /// [`WorkflowRuntime`], [`ReflectionController`], and [`MemoryOrchestrator`].
    pub async fn process_workflow(&self, goal: &str) -> ArkheResult<WorkflowOutput> {
        self.runtime
            .run_goal(goal, &self.history, &self.metrics, &self.attestor, None)
            .await
    }

    /// Decomposes `user_input` via the configured [`TaskPlanner`] (defaulting to
    /// [`SentencePlanner`]) into an ordered [`crate::planner::Plan`], then runs
    /// each step through [`Self::process`] in sequence, returning each step's
    /// response in order.
    pub async fn process_planned(&self, user_input: &str) -> ArkheResult<Vec<String>> {
        let plan = self.task_planner.plan(user_input).await;
        let mut responses = Vec::with_capacity(plan.steps.len());
        for step in &plan.steps {
            responses.push(self.process(&step.text).await?);
        }
        Ok(responses)
    }

    /// Returns a snapshot of the rich [`SessionTrajectory`] recorded by
    /// [`TrajectoryStore`] (falling back to [`Self::session_trajectory`] when
    /// only single-turn [`Self::process`] calls were recorded).
    pub async fn trajectory(&self) -> SessionTrajectory {
        let snap = self.trajectory.snapshot().await;
        if !snap.turns.is_empty() {
            return snap;
        }
        self.session_trajectory().await
    }

    /// Builds a [`SessionTrajectory`] from the recorded [`SessionHistory`]
    /// messages, real timestamps, geometric validation notes, tool artifacts,
    /// confidence scores, and causal links.
    pub async fn session_trajectory(&self) -> SessionTrajectory {
        let h = self.history.read().await;
        let turns: Vec<arkhe_session_evaluator::Turn> = h
            .messages()
            .iter()
            .zip(h.metadata().iter())
            .map(|(m, meta)| arkhe_session_evaluator::Turn {
                id: meta.turn_id.clone(),
                role: match m.role {
                    ChatRole::System => arkhe_session_evaluator::TurnRole::System,
                    ChatRole::User => arkhe_session_evaluator::TurnRole::User,
                    ChatRole::Assistant => arkhe_session_evaluator::TurnRole::Assistant,
                    ChatRole::Tool => arkhe_session_evaluator::TurnRole::Tool,
                },
                content: m.content.clone(),
                timestamp: meta.timestamp,
                reasoning: meta.reasoning.clone(),
                validation: meta.validation,
                artifacts: meta.artifacts.clone(),
                confidence: meta.confidence,
                causal_links: meta.causal_links.clone(),
            })
            .collect();

        let start_time = turns
            .first()
            .map(|t| t.timestamp)
            .unwrap_or_else(|| h.started_at());
        let end_time = turns.last().map(|t| t.timestamp);

        let mut metadata = std::collections::HashMap::new();
        metadata.insert(
            "turn_count".to_string(),
            serde_json::Value::from(h.turn_count()),
        );
        metadata.insert(
            "total_tokens".to_string(),
            serde_json::Value::from(h.total_usage().total_tokens),
        );

        SessionTrajectory {
            id: h.session_id().to_string(),
            agent_did: "arkhe:agi".to_string(),
            turns,
            artifacts: h.artifacts().to_vec(),
            start_time,
            end_time,
            metadata,
        }
    }

    /// Avalia a sessão atual usando a trajetória gravada e registra o relatório
    /// detalhado (incluindo justificativa do juiz e sugestões) exclusivamente no
    /// log de auditoria fora de banda ([`EvidentialClient`]), nunca em
    /// [`AgentMemory`] / [`MemoryLayer::Semantic`].
    pub async fn evaluate_session(&self) -> ArkheResult<EvaluationResult> {
        let trajectory = self.trajectory().await;
        let result = self.evaluator.evaluate(&trajectory).await;

        let audit_payload = serde_json::json!({
            "kind": "session_evaluation_audit",
            "session_id": result.session_id,
            "overall_score": result.overall_score,
            "summary": result.summary,
            "concerns": result.concerns,
            "suggestions": result.suggestions,
            "audit_rationale": result.audit_rationale.as_deref().unwrap_or(""),
            "judge_failed_closed": result.judge_failed_closed,
        });
        if let Ok(bytes) = serde_json::to_vec(&audit_payload) {
            if let Err(e) = self.evidence.append(bytes).await {
                warn!(
                    session = %result.session_id,
                    error = %e,
                    "Failed to append session evaluation audit record to EvidentialClient"
                );
            }
        }

        Ok(result)
    }

    /// Runs an explicit [`ReflectionController`] pass over the current session trajectory.
    pub async fn reflect(&self, contributing_memory_keys: &[String]) -> ReflectionReport {
        let trajectory = self.trajectory().await;
        self.reflection
            .reflect(
                &trajectory,
                contributing_memory_keys,
                self.memory.as_ref(),
                self.runtime.config().max_replans,
            )
            .await
    }

    /// Retorna estatísticas da sessão.
    pub async fn stats(&self) -> (String, u64, TokenUsage) {
        let h = self.history.read().await;
        (h.session_id().to_string(), h.turn_count(), *h.total_usage())
    }

    /// Per-phase latency over the most recent turns processed so far.
    pub async fn latency_stats(&self) -> LatencyStats {
        self.metrics.stats().await
    }

    /// Builds and validates the provenance graph (FI-122) over every node
    /// processed so far from the tamper-evident evidence chain.
    pub async fn provenance_graph(
        &self,
    ) -> Result<TypedGraph<ProvenanceNode, ProvenanceEdge>, ProvenanceError> {
        provenance_graph::build_from_client(self.evidence.as_ref()).await
    }

    /// Builds the memory graph (FI-124) over the working/episodic key
    /// associations recorded so far.
    pub async fn memory_graph(
        &self,
    ) -> Result<TypedGraph<MemoryNode, MemoryEdge>, MemoryGraphError> {
        self.memory.memory_graph().await
    }
}

/// Returns `true` when a recalled [`MemoryEntry`] is an evaluation feedback
/// record that must never be injected into subsequent inference prompts.
fn is_evaluation_memory_entry(entry: &MemoryEntry) -> bool {
    if entry.key.contains(":eval:")
        || entry.key.starts_with("eval:")
        || entry.key.starts_with("judge:")
        || entry.key.contains(":judge:")
    {
        return true;
    }
    let trimmed = entry.value.trim_start();
    const FORBIDDEN_PREFIXES: &[&str] = &["evaluation feedback", "judge rationale"];
    FORBIDDEN_PREFIXES.iter().any(|prefix| {
        trimmed.len() >= prefix.len()
            && trimmed
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// Checks whether a recalled memory entry already duplicates recent messages in `SessionHistory`.
fn is_duplicate_of_history(value: &str, history_contents: &HashSet<&str>) -> bool {
    if history_contents.contains(value) {
        return true;
    }
    if let Some(query) = value.strip_prefix("Query: ") {
        if history_contents.contains(query.trim()) {
            return true;
        }
    }
    if let Some(rest) = value.strip_prefix("User: ") {
        if let Some((user_part, assistant_part)) = rest.split_once("\nAssistant: ") {
            if history_contents.contains(user_part.trim())
                && history_contents.contains(assistant_part.trim())
            {
                return true;
            }
        }
    }
    false
}

/// Computes a bounded confidence score in `[0.0, 1.0]` from the final finish reason and tool outcomes.
fn compute_confidence(
    finish_reason: FinishReason,
    all_tools_succeeded: bool,
    hit_tool_round_cap: bool,
) -> f32 {
    if hit_tool_round_cap {
        return if all_tools_succeeded { 0.5 } else { 0.35 };
    }
    match finish_reason {
        FinishReason::Stop => {
            if all_tools_succeeded {
                0.9
            } else {
                0.7
            }
        }
        FinishReason::Length => {
            if all_tools_succeeded {
                0.6
            } else {
                0.45
            }
        }
        FinishReason::ToolCall => 0.5,
        FinishReason::Error => 0.2,
    }
}
