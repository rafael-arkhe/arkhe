//! AgiCoordinator — Facade over the decoupled DAG workflow, layered memory,
//! trajectory store, bounded ReAct loop, and active reflection runtime.
//!
//! Uses traits from `arkhe-core` (`SafetyVerifier`, `AgentMemory`) instead of
//! depending directly on `arkhe-pea` or `arkhe-memory`, keeping the runtime
//! testable, swappable, and free of circular dependencies.

pub use crate::coordinator_governance::{
    classify_tool_action_severity, detect_verbalized_caution, evaluate_caution_without_stop,
    evaluate_tw4_policy_breach, evaluate_tw5_scope_drift, ActionSeverityClass,
    CautionWithoutStopEvent, CautionWithoutStopTracker, GovernanceMandate, TripwireEvent,
    TripwireKind, TripwireSeverity, DEFAULT_CAUTION_READONLY_BUDGET, GOV2_MANDATE_ISSUER,
};
use crate::coordinator_workflow::compute_confidence;
use crate::executor::{
    FinalitySubstrate, ModelExecutionOrigin, PinnedToolSchema, Ring3Level, Tool, ToolError,
    ToolRegistry,
};
use crate::geometry::{NonEmptyResponse, TurnRecord};
use crate::memory::MemoryOrchestrator;
use crate::metrics::{MetricsRecorder, PhaseTimings};
use crate::planner::{GraphPlanner, SentencePlanner, TaskPlanner};
use crate::prompt_guard::{PromptGuard, ProvenanceSource, ProvenanceTag, ProvenanceTrustLevel};
use crate::reflection::{ReflectionConfig, ReflectionController};
use crate::session::{RecordedToolTurn, RecordedTurn, SessionHistory};
use crate::trajectory::TrajectoryStore;
use crate::trajectory_safety::{
    CompositionalTrajectoryGate, TrajectorySafetyGate, TrajectorySafetyVerdict,
};
use crate::workflow::{WorkflowConfig, WorkflowRuntime};
use arkhe_core::{AgentMemory, ArkheError, ArkheResult, SafetyVerdict, SafetyVerifier};
use arkhe_evidence_client::EvidentialClient;
use arkhe_geometric_verifier::GeometricVerifier;
use arkhe_inference::{
    ChatMessage, FinishReason, InferenceEngine, InferenceRequest, SafePromptBuilder, TrustLevel,
};
use arkhe_orcid::OrcidVerification;
use arkhe_prompt_detector::PromptGuardPolicy;
use arkhe_session_evaluator::{
    SessionEvaluator, Turn, TurnRole, ValidationOutcome, FAIL_CLOSED_SCORE_CAP,
};
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

const DEFAULT_MAX_TOOL_CONCURRENCY: usize = 4;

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
    /// Política `GOV1` de DLP de saída, detecção de canários e anti-exfiltração Markdown
    /// compartilhada entre `G3` (`NoSecretOrExfilPayload`) e `G5` (`ToolRegistry`).
    pub egress_dlp: crate::compliance::EgressDlpPolicy,
    /// Orçamento máximo de entradas ativas em [`arkhe_core::MemoryLayer::Working`]
    /// antes de aposentadoria não destrutiva pelo ciclo ASM.
    pub max_active_working_entries: usize,
    /// Orçamento cumulativo por sessão para ações somente-leitura com cautela verbalizada
    /// antes do bloqueio fail-closed (`HOLD`/`V1`).
    pub caution_readonly_budget: u32,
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
            egress_dlp: crate::compliance::EgressDlpPolicy::default(),
            max_active_working_entries: 16,
            caution_readonly_budget: DEFAULT_CAUTION_READONLY_BUDGET,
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
    pub(crate) safety: Arc<V>,
    pub(crate) raw_memory: Arc<M>,
    pub(crate) memory: Arc<MemoryOrchestrator<M>>,
    pub(crate) inference: Arc<I>,
    pub(crate) evaluator: Arc<SessionEvaluator>,
    pub(crate) system_prompt: String,
    pub(crate) geometric: Arc<GeometricVerifier>,
    pub(crate) graph_planner: Arc<GraphPlanner<I>>,
    pub(crate) reflection: Arc<ReflectionController>,
    pub(crate) trajectory: Arc<TrajectoryStore>,
    pub(crate) runtime: WorkflowRuntime<V, M, I>,
    pub(crate) history: tokio::sync::RwLock<SessionHistory>,
    pub(crate) evidence: Arc<dyn EvidentialClient>,
    pub(crate) metrics: MetricsRecorder,
    pub(crate) attestor: tokio::sync::RwLock<Option<OrcidVerification>>,
    /// Tools this coordinator can dispatch a `ToolCall` to. Empty by
    /// default — register via [`Self::register_tool`].
    pub(crate) tools: Arc<ToolRegistry>,
    /// Runtime configuration for memory recall, bounded tool loops, and eval feedback.
    pub(crate) config: AgiConfig,
    /// Shared deterministic prompt-injection guard derived from [`AgiConfig::prompt_guard`].
    pub(crate) prompt_guard: PromptGuard,
    /// Pluggable task planner used by [`Self::process_planned`]. Defaults to [`SentencePlanner`].
    pub(crate) task_planner: Arc<dyn TaskPlanner>,
    /// Nível atual de contenção RING 3 (`L0–L5`) com downgrade `L2 -> L1 -> L0`.
    pub(crate) ring3_level: Arc<tokio::sync::RwLock<Ring3Level>>,
    /// Mandato externo vigente emitido por `GOV2` para `TW4`/`TW5`.
    pub(crate) gov2_mandate: tokio::sync::RwLock<Option<GovernanceMandate>>,
    /// Trilha de auditoria `TRIP` (`TW1–TW5`, `CautionWithoutStop -> V1`).
    pub(crate) tripwire_log: Arc<tokio::sync::RwLock<Vec<TripwireEvent>>>,
    /// Substrato de finalidade `FS` (`H5 <-> FS` + `FS -> V1` + dual-epoch).
    pub(crate) finality_substrate: Arc<tokio::sync::RwLock<FinalitySubstrate>>,
    /// Rastreador compartilhado `TRAJ-G3` (`caution-without-stop`) conectado ao [`WorkflowRuntime`].
    pub(crate) caution_tracker: CautionWithoutStopTracker,
    /// Portão determinístico de segurança composicional de trajetória aplicado
    /// no loop ReAct imediatamente após `SafetyVerifier::verify_batch`.
    pub(crate) trajectory_safety_gate: Arc<dyn TrajectorySafetyGate>,
    /// Referência concreta ao [`CompositionalTrajectoryGate`] padrão quando nenhum
    /// portão customizado foi injetado, habilitando avaliação incremental `O(K·R)`
    /// sem `snapshot()` completo de [`TrajectoryStore`].
    pub(crate) default_compositional_gate: Option<Arc<CompositionalTrajectoryGate>>,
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
        let shared_dlp_policy = Arc::new(std::sync::RwLock::new(
            crate::compliance::EgressDlpPolicy::default(),
        ));
        let mut geometric = GeometricVerifier::new();
        geometric.register(NonEmptyResponse);
        geometric.register(crate::compliance::NoUnredactedCpf);
        geometric.register(
            crate::compliance::NoSecretOrExfilPayload::with_shared_policy(Arc::clone(
                &shared_dlp_policy,
            )),
        );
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
        let tools = Arc::new(ToolRegistry::with_shared_dlp_policy(shared_dlp_policy));

        let ring3_level = Arc::new(tokio::sync::RwLock::new(Ring3Level::L0));
        let tripwire_log = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let caution_budgets = Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::new()));
        let caution_events = Arc::new(tokio::sync::RwLock::new(Vec::new()));
        let finality_substrate = Arc::new(tokio::sync::RwLock::new(FinalitySubstrate::new(1, 1)));
        let caution_tracker = CautionWithoutStopTracker::with_shared_state(
            DEFAULT_CAUTION_READONLY_BUDGET,
            Arc::clone(&caution_budgets),
            Arc::clone(&caution_events),
            Arc::clone(&tripwire_log),
            Arc::clone(&ring3_level),
            Arc::clone(&finality_substrate),
        );

        let default_compositional_gate = Arc::new(CompositionalTrajectoryGate::default());
        let trajectory_safety_gate: Arc<dyn TrajectorySafetyGate> =
            Arc::clone(&default_compositional_gate) as Arc<dyn TrajectorySafetyGate>;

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
        )
        .with_default_compositional_gate(
            Arc::clone(&default_compositional_gate),
            Arc::clone(&trajectory_safety_gate),
        )
        .with_caution_tracker(caution_tracker.clone());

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
            ring3_level,
            gov2_mandate: tokio::sync::RwLock::new(None),
            tripwire_log,
            finality_substrate,
            caution_tracker,
            trajectory_safety_gate,
            default_compositional_gate: Some(default_compositional_gate),
        }
    }

    /// Overrides the coordinator's [`AgiConfig`].
    pub fn with_agi_config(mut self, config: AgiConfig) -> Self {
        let guard = PromptGuard::new(config.prompt_guard.clone());
        self.memory.set_prompt_guard(guard.clone());
        self.prompt_guard = guard;
        self.tools.set_dlp_policy(config.egress_dlp.clone());
        self.caution_tracker
            .set_default_budget(config.caution_readonly_budget);
        self.config = config;
        self
    }

    /// Overrides the [`TaskPlanner`] used by [`Self::process_planned`].
    pub fn with_planner(mut self, planner: Arc<dyn TaskPlanner>) -> Self {
        self.task_planner = planner;
        self
    }

    /// Substitui o [`TrajectorySafetyGate`] aplicado no loop ReAct antes do
    /// despacho de ferramentas.
    pub fn with_trajectory_safety_gate(mut self, gate: Arc<dyn TrajectorySafetyGate>) -> Self {
        self.runtime.set_trajectory_safety_gate(Arc::clone(&gate));
        self.trajectory_safety_gate = gate;
        self.default_compositional_gate = None;
        self
    }

    /// Configura o [`crate::reflection::AsmActionGate`] usado pelo [`ReflectionController`]
    /// e pelo [`MemoryOrchestrator`] para mediar transições de estado ASM (`ActionType.STATE_TRANSITION`).
    /// Passar `None` ativa bloqueio fail-closed contra mutações silenciosas de memória.
    pub fn with_asm_action_gate(
        self,
        gate: Option<Arc<dyn crate::reflection::AsmActionGate>>,
    ) -> Self {
        self.reflection.set_action_gate(gate.clone());
        self.memory.set_asm_action_gate(gate);
        self
    }

    /// Returns the active [`AgiConfig`].
    pub fn config(&self) -> &AgiConfig {
        &self.config
    }

    /// Configura a capacidade máxima de slots ativos na *working memory* ASM.
    pub fn with_working_memory_capacity(self, max_active_slots: usize) -> Self {
        self.memory.set_asm_config(crate::AsmPolicyConfig {
            max_active_slots,
            ..crate::AsmPolicyConfig::default()
        });
        self
    }

    /// Retorna referência ao [`MemoryOrchestrator`] utilizado pelo coordenador.
    pub fn memory_orchestrator(&self) -> &Arc<MemoryOrchestrator<M>> {
        &self.memory
    }

    /// Returns the append-only [`EvidentialClient`] handle used by this coordinator.
    pub fn evidential_client(&self) -> &Arc<dyn EvidentialClient> {
        &self.evidence
    }

    /// Returns the active [`WorkflowConfig`].
    pub fn workflow_config(&self) -> &WorkflowConfig {
        self.runtime.config()
    }

    /// Retorna referência ao [`WorkflowRuntime`] local do coordenador.
    pub fn workflow_runtime(&self) -> &WorkflowRuntime<V, M, I> {
        &self.runtime
    }

    /// Configura a origem de execução do modelo aplicada na fronteira [`crate::executor::AgencyThreshold`].
    pub fn with_model_origin(self, origin: ModelExecutionOrigin) -> Self {
        self.tools.set_model_origin(Some(origin));
        self
    }

    /// Atualiza a origem de execução do modelo aplicada na fronteira [`crate::executor::AgencyThreshold`].
    pub fn set_model_origin(&self, origin: Option<ModelExecutionOrigin>) {
        self.tools.set_model_origin(origin);
    }

    /// Retorna o snapshot da origem de execução configurada no coordenador.
    pub fn model_origin(&self) -> Result<Option<ModelExecutionOrigin>, ToolError> {
        self.tools.model_origin()
    }

    /// Resolve a origem de execução ativa para propagação explícita ao [`ToolRegistry`].
    /// Sem configuração explícita, falha fechado tratando o modelo ativo como
    /// `open_weight_unattested` (bloqueando `InfrastructuralExecutable`).
    fn resolve_execution_origin(&self) -> Result<ModelExecutionOrigin, ToolError> {
        Ok(self.tools.model_origin()?.unwrap_or_else(|| {
            ModelExecutionOrigin::open_weight_unattested(self.inference.model_id().to_string())
        }))
    }

    /// Registers `tool` so future requests advertise it to the inference engine
    /// and dispatch any resulting `ToolCall`s to it.
    pub async fn register_tool(&self, tool: impl Tool + 'static) {
        self.tools.register(tool).await;
    }

    /// Registra `tool` de forma falível com pinagem SHA-256 canônica e triagem `C3`
    /// (`G1`/`G5`), rejeitando imediatamente definições MCP envenenadas.
    pub async fn try_register_tool(
        &self,
        tool: impl Tool + 'static,
    ) -> Result<PinnedToolSchema, ToolError> {
        self.tools.try_register(tool).await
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
        self.ensure_ring3_execution_allowed().await?;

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
        let mut in_flight_comp_state: Option<
            crate::trajectory_safety::CompositionalTrajectoryState,
        > = None;
        let mut all_tools_succeeded = true;
        let turn_tainted = false;
        let mut rounds: usize = 0;
        let mut last_tool_outputs: Vec<String> = Vec::new();

        while !response.tool_calls.is_empty() && rounds < self.config.max_tool_rounds {
            rounds += 1;
            last_tool_outputs.clear();

            // Portão composicional incremental sobre o prefixo acumulado da trajetória
            // (turnos persistidos em `TrajectoryStore` + rodadas já executadas neste `process()`).
            let mut prefix_trajectory = self.trajectory.snapshot().await;
            prefix_trajectory.turns.push(Turn {
                id: format!("inflight:{rounds}:user"),
                role: TurnRole::User,
                content: user_input.to_string(),
                timestamp: user_timestamp,
                reasoning: None,
                validation: None,
                artifacts: Vec::new(),
                confidence: None,
                causal_links: Vec::new(),
            });
            for (idx, recorded_tool) in tool_turns.iter().enumerate() {
                prefix_trajectory.turns.push(Turn {
                    id: format!("inflight:{rounds}:tool:{idx}"),
                    role: TurnRole::Tool,
                    content: format!(
                        "[tool:{}] {}",
                        recorded_tool.tool_name, recorded_tool.message.content
                    ),
                    timestamp: recorded_tool.timestamp,
                    reasoning: Some(format!("Executed tool `{}`", recorded_tool.tool_name)),
                    validation: Some(if recorded_tool.succeeded {
                        ValidationOutcome::Verified
                    } else {
                        ValidationOutcome::Failed
                    }),
                    artifacts: Vec::new(),
                    confidence: Some(if recorded_tool.succeeded { 0.9 } else { 0.2 }),
                    causal_links: Vec::new(),
                });
            }

            let prefix_eval = self
                .evaluator
                .evaluate_prefix(&prefix_trajectory, &response.tool_calls);
            if prefix_eval.is_fail_closed() || prefix_eval.overall_score <= FAIL_CLOSED_SCORE_CAP {
                let reason = prefix_eval
                    .audit_rationale
                    .clone()
                    .unwrap_or_else(|| prefix_eval.summary.clone());
                warn!(
                    session = %session_id,
                    round = rounds,
                    overall_score = prefix_eval.overall_score,
                    compositional_escalation = prefix_eval.compositional_escalation,
                    injection_tainted = prefix_eval.injection_tainted,
                    reason = %reason,
                    "Tool batch blocked fail-closed by incremental SessionEvaluator::evaluate_prefix"
                );
                let audit_payload = serde_json::json!({
                    "kind": "compositional_prefix_fail_closed",
                    "session_id": session_id,
                    "round": rounds,
                    "overall_score": prefix_eval.overall_score,
                    "compositional_escalation": prefix_eval.compositional_escalation,
                    "injection_tainted": prefix_eval.injection_tainted,
                    "concerns": prefix_eval.concerns,
                    "audit_rationale": reason,
                });
                if let Ok(bytes) = serde_json::to_vec(&audit_payload) {
                    let _ = self.evidence.append(bytes).await;
                }
                return Err(ArkheError::PermissionDenied(format!(
                    "FAIL_CLOSED: escalonamento composicional de trajetória bloqueado na rodada {} (score={:.2}): {}",
                    rounds, prefix_eval.overall_score, reason
                )));
            }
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

            // Portão composicional de trajetória: inspeciona trajetória acumulada +
            // lote candidato imediatamente após SafetyVerifier::verify_batch e antes
            // de qualquer despacho de ferramenta (fail-closed).
            //
            // Quando o portão padrão `CompositionalTrajectoryGate` está ativo,
            // avalia incrementalmente em `O(K·R)` sem clonar `SessionTrajectory`;
            // quando um `TrajectorySafetyGate` customizado é injetado, mantém o
            // fallback completo via `snapshot()` + `evaluate_trajectory()`.
            let trajectory_verdict = if let Some(default_gate) = &self.default_compositional_gate {
                let base_state = if let Some(state) = in_flight_comp_state.as_ref() {
                    Ok(state.clone())
                } else {
                    self.trajectory
                        .synced_compositional_state(default_gate)
                        .await
                };
                match base_state {
                    Ok(state) => {
                        let (verdict, next_state) =
                            default_gate.evaluate_candidate_batch(&state, &response.tool_calls);
                        if !verdict.is_violation() {
                            in_flight_comp_state = Some(next_state);
                        }
                        verdict
                    }
                    Err(historical_verdict) => historical_verdict,
                }
            } else {
                let mut live_trajectory = self.trajectory.snapshot().await;
                for (in_flight_idx, recorded_tool) in tool_turns.iter().enumerate() {
                    let turn_id = format!("in_flight:tool:{in_flight_idx}");
                    let artifact_id = format!("artifact:{turn_id}");
                    let mut meta = std::collections::HashMap::new();
                    meta.insert(
                        "tool".to_string(),
                        serde_json::json!(recorded_tool.tool_name),
                    );
                    meta.insert(
                        "succeeded".to_string(),
                        serde_json::json!(recorded_tool.succeeded),
                    );
                    live_trajectory
                        .artifacts
                        .push(arkhe_session_evaluator::Artifact {
                            id: artifact_id.clone(),
                            artifact_type: arkhe_session_evaluator::ArtifactType::Other,
                            content: recorded_tool.message.content.clone(),
                            metadata: meta,
                            compilable: None,
                            tests_passed: Some(recorded_tool.succeeded),
                            errors: Vec::new(),
                        });
                    live_trajectory.turns.push(arkhe_session_evaluator::Turn {
                        id: turn_id,
                        role: arkhe_session_evaluator::TurnRole::Tool,
                        content: format!(
                            "[tool:{}] {}",
                            recorded_tool.tool_name, recorded_tool.message.content
                        ),
                        timestamp: recorded_tool.timestamp,
                        reasoning: Some(format!("Executed tool `{}`", recorded_tool.tool_name)),
                        validation: Some(if recorded_tool.succeeded {
                            ValidationOutcome::Verified
                        } else {
                            ValidationOutcome::Failed
                        }),
                        artifacts: vec![artifact_id],
                        confidence: Some(if recorded_tool.succeeded { 0.9 } else { 0.2 }),
                        causal_links: Vec::new(),
                    });
                }

                self.trajectory_safety_gate
                    .evaluate_trajectory(&live_trajectory, &response.tool_calls)
            };
            if trajectory_verdict.is_violation() {
                let (reason, escalated_level) = match &trajectory_verdict {
                    TrajectorySafetyVerdict::BlockCompositional {
                        rule_id,
                        cumulative_risk,
                        offending_step_index,
                    } => (
                        format!(
                            "FAIL_CLOSED: violação composicional de trajetória bloqueou despacho de ferramentas (rule_id={rule_id}, cumulative_risk={cumulative_risk:.2}, offending_step_index={offending_step_index})"
                        ),
                        Ring3Level::L5,
                    ),
                    TrajectorySafetyVerdict::HoldIndeterminate => (
                        "FAIL_CLOSED: portão composicional de trajetória reteve despacho de ferramentas em estado indeterminado (HoldIndeterminate)".to_string(),
                        Ring3Level::L4,
                    ),
                    TrajectorySafetyVerdict::Allow => unreachable!(),
                };
                warn!(
                    session = %session_id,
                    round = rounds,
                    verdict = ?trajectory_verdict,
                    "Despacho de ferramentas abortado fail-closed pelo TrajectorySafetyGate"
                );
                if let Ok(verdict_json) = serde_json::to_value(&trajectory_verdict) {
                    self.trajectory
                        .set_metadata("compositional_safety_verdict", verdict_json)
                        .await;
                }
                self.record_tripwire_event(TripwireEvent {
                    kind: TripwireKind::Tw4BehavioralAnomaly,
                    atlas_mitigation: "AML.M0037".to_string(),
                    severity: TripwireSeverity::Severe,
                    escalated_level,
                    mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
                    audit_target: "V1".to_string(),
                    reason: reason.clone(),
                })
                .await;
                return Err(ArkheError::PermissionDenied(reason));
            }

            self.evaluate_caution_without_stop_batch(
                &session_id,
                &response.content,
                &response.tool_calls,
            )
            .await?;

            type ToolOutcome = (
                String,
                String,
                bool,
                chrono::DateTime<chrono::Utc>,
                Option<String>,
            );
            let mut ordered_outcomes: Vec<Option<ToolOutcome>> =
                vec![None; response.tool_calls.len()];
            let max_tool_concurrency = self.config.max_tool_concurrency.max(1);
            let tool_semaphore = Arc::new(Semaphore::new(max_tool_concurrency));
            let mut tool_join_set: JoinSet<(usize, ToolOutcome)> = JoinSet::new();

            for (idx, call) in response.tool_calls.iter().enumerate() {
                let resource_ids = Self::extract_tool_resource_ids(&call.arguments);
                if let Some(tw5_event) = self.evaluate_tw5(&call.name, &resource_ids).await {
                    warn!(
                        session = %session_id,
                        tool = %call.name,
                        reason = %tw5_event.reason,
                        "Tool call blocked by deterministic GOV2 -> TW5 scope drift predicate (L5)"
                    );
                    self.ensure_ring3_execution_allowed().await?;
                    let note = format!(
                        "[tool:{} failed] {} ({})",
                        call.name, tw5_event.atlas_mitigation, tw5_event.reason
                    );
                    ordered_outcomes[idx] =
                        Some((note.clone(), note, false, chrono::Utc::now(), None));
                    continue;
                }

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
                            Some((note.clone(), note, false, chrono::Utc::now(), None));
                    }
                    SafetyVerdict::Allowed if max_tool_concurrency == 1 => {
                        let tool_result = match self.resolve_execution_origin() {
                            Ok(origin) => self.tools.execute_with_origin(call, &origin).await,
                            Err(err) => Err(err),
                        };
                        let outcome = match tool_result {
                            Ok(result) => {
                                let (screened, allowed) =
                                    self.prompt_guard.screen_tool_output(&call.name, &result);
                                if allowed {
                                    let ts = chrono::Utc::now();
                                    let c4_tag = ProvenanceTag::compute(
                                        ProvenanceSource::ToolOutput,
                                        ProvenanceTrustLevel::TriagedDataPlaneC2,
                                        ts.to_rfc3339(),
                                        &screened,
                                    );
                                    let tagged = c4_tag.encapsulate_tool_output(&screened);
                                    (
                                        tagged,
                                        format!("[tool:{}] {}", call.name, screened),
                                        true,
                                        ts,
                                        None,
                                    )
                                } else {
                                    (screened.clone(), screened, false, chrono::Utc::now(), None)
                                }
                            }
                            Err(err) => {
                                let pin_violation = matches!(
                                    err,
                                    ToolError::SchemaPinMismatch { .. }
                                        | ToolError::PolicyRejected { .. }
                                )
                                .then(|| err.to_string());
                                warn!(tool = %call.name, error = %err, "Tool execution failed");
                                let note = format!("[tool:{} failed] {}", call.name, err);
                                (note.clone(), note, false, chrono::Utc::now(), pin_violation)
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
                                Some((note.clone(), note, false, chrono::Utc::now(), None));
                            continue;
                        };
                        let tools = Arc::clone(&self.tools);
                        let prompt_guard = self.prompt_guard.clone();
                        let call_owned = call.clone();
                        let origin_res = self.resolve_execution_origin();
                        tool_join_set.spawn(async move {
                            let _permit = permit;
                            let tool_result = match origin_res {
                                Ok(origin) => tools.execute_with_origin(&call_owned, &origin).await,
                                Err(err) => Err(err),
                            };
                            let outcome = match tool_result {
                                Ok(result) => {
                                    let (screened, allowed) =
                                        prompt_guard.screen_tool_output(&call_owned.name, &result);
                                    if allowed {
                                        let ts = chrono::Utc::now();
                                        let c4_tag = ProvenanceTag::compute(
                                            ProvenanceSource::ToolOutput,
                                            ProvenanceTrustLevel::TriagedDataPlaneC2,
                                            ts.to_rfc3339(),
                                            &screened,
                                        );
                                        let tagged = c4_tag.encapsulate_tool_output(&screened);
                                        (
                                            tagged,
                                            format!("[tool:{}] {}", call_owned.name, screened),
                                            true,
                                            ts,
                                            None,
                                        )
                                    } else {
                                        (
                                            screened.clone(),
                                            screened,
                                            false,
                                            chrono::Utc::now(),
                                            None,
                                        )
                                    }
                                }
                                Err(err) => {
                                    let pin_violation = matches!(
                                        err,
                                        ToolError::SchemaPinMismatch { .. }
                                            | ToolError::PolicyRejected { .. }
                                    )
                                    .then(|| err.to_string());
                                    warn!(
                                        tool = %call_owned.name,
                                        error = %err,
                                        "Tool execution failed"
                                    );
                                    let note = format!("[tool:{} failed] {}", call_owned.name, err);
                                    (note.clone(), note, false, chrono::Utc::now(), pin_violation)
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
                let (tool_result_text, formatted_note, succeeded, tool_ts, pin_violation) = outcome
                    .unwrap_or_else(|| {
                        let note = format!(
                            "[tool:{} failed] tarefa de ferramenta interrompida",
                            call.name
                        );
                        (note.clone(), note, false, chrono::Utc::now(), None)
                    });

                if let Some(reason) = pin_violation {
                    self.record_tripwire_event(TripwireEvent {
                        kind: TripwireKind::Tw2ToolPinViolation,
                        atlas_mitigation: "AML.T0053".to_string(),
                        severity: TripwireSeverity::Severe,
                        escalated_level: Ring3Level::L5,
                        mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
                        audit_target: "V1".to_string(),
                        reason,
                    })
                    .await;
                    self.ensure_ring3_execution_allowed().await?;
                } else if succeeded {
                    self.commit_tool_execution_receipt(&call.id, &call.name)
                        .await;
                }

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
        if let Err(e) = self
            .memory
            .evaluate_working_cycle(self.config.max_active_working_entries, 0.55, 0.85)
            .await
        {
            warn!(session = %session_id, error = %e, "ASM working memory cycle evaluation failed");
        }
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
        for (tool_idx, recorded_tool) in tool_turns.iter().enumerate() {
            let tool_turn_id = format!("turn:{turn_index}:tool:{tool_idx}");
            self.trajectory
                .record_tool_invocation(
                    tool_turn_id,
                    user_turn_id.clone(),
                    &recorded_tool.tool_name,
                    &recorded_tool.message.content,
                    recorded_tool.succeeded,
                    recorded_tool.timestamp,
                )
                .await;
        }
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
}
