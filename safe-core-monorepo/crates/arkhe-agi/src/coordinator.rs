//! AgiCoordinator — Facade over the decoupled DAG workflow, layered memory,
//! trajectory store, and active reflection runtime.
//!
//! Uses traits from `arkhe-core` (`SafetyVerifier`, `AgentMemory`) instead of
//! depending directly on `arkhe-pea` or `arkhe-memory`, keeping the runtime
//! testable, swappable, and free of circular dependencies.

use crate::executor::{Tool, ToolRegistry};
use crate::geometry::NonEmptyResponse;
use crate::memory::MemoryOrchestrator;
use crate::metrics::{LatencyStats, MetricsRecorder};
use crate::planner::{GraphPlanner, PlanGraph};
use crate::reflection::{ReflectionConfig, ReflectionController, ReflectionReport};
use crate::session::SessionHistory;
use crate::trajectory::TrajectoryStore;
use crate::workflow::{WorkflowConfig, WorkflowOutput, WorkflowRuntime};
use arkhe_core::{AgentMemory, ArkheError, ArkheResult, SafetyVerifier};
use arkhe_evidence_client::EvidentialClient;
use arkhe_geometric_verifier::{
    memory_graph::{MemoryEdge, MemoryGraphError, MemoryNode},
    provenance_graph::{self, ProvenanceEdge, ProvenanceError, ProvenanceNode},
    GeometricVerifier, TypedGraph,
};
use arkhe_inference::InferenceEngine;
use arkhe_orcid::{OrcidClient, OrcidError, OrcidId, OrcidVerification};
use arkhe_session_evaluator::{EvaluationResult, SessionEvaluator, SessionTrajectory};
use std::sync::Arc;

/// Central AGI coordinator facade over [`GraphPlanner`], [`WorkflowRuntime`],
/// [`MemoryOrchestrator`], [`TrajectoryStore`], and [`ReflectionController`].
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
    memory: Arc<MemoryOrchestrator<M>>,
    planner: Arc<GraphPlanner<I>>,
    reflection: Arc<ReflectionController>,
    trajectory: Arc<TrajectoryStore>,
    runtime: WorkflowRuntime<V, M, I>,
    history: tokio::sync::RwLock<SessionHistory>,
    evidence: Arc<dyn EvidentialClient>,
    metrics: MetricsRecorder,
    attestor: tokio::sync::RwLock<Option<OrcidVerification>>,
    tools: Arc<ToolRegistry>,
}

impl<V, M, I> AgiCoordinator<V, M, I>
where
    V: SafetyVerifier,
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

        let memory_orchestrator = Arc::new(MemoryOrchestrator::new(memory));
        let planner = Arc::new(GraphPlanner::new(
            Arc::clone(&inference),
            workflow_config.max_nodes,
        ));
        let reflection = Arc::new(ReflectionController::with_config(
            evaluator,
            reflection_config,
        ));
        let trajectory = Arc::new(TrajectoryStore::new(session_id, "arkhe:agi"));
        let tools = Arc::new(ToolRegistry::new());

        let runtime = WorkflowRuntime::new(
            safety,
            Arc::clone(&memory_orchestrator),
            inference,
            Arc::clone(&planner),
            Arc::clone(&reflection),
            Arc::clone(&trajectory),
            Arc::clone(&evidence),
            geometric,
            Arc::clone(&tools),
            system_prompt.to_string(),
            workflow_config,
        );

        Self {
            memory: memory_orchestrator,
            planner,
            reflection,
            trajectory,
            runtime,
            history: tokio::sync::RwLock::new(SessionHistory::new(session_id)),
            evidence,
            metrics: MetricsRecorder::new(),
            attestor: tokio::sync::RwLock::new(None),
            tools,
        }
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

    /// Processes a single user input through the workflow runtime using a
    /// deterministic single-node DAG with safety, geometric verification,
    /// fail-closed evidential logging, layered memory retrieval, and iterative
    /// tool dispatch.
    pub async fn process(&self, user_input: &str) -> ArkheResult<String> {
        let plan = PlanGraph::single_node(user_input);
        let mut single_turn_cfg = self.runtime.config().clone();
        single_turn_cfg.max_replans = 0;
        single_turn_cfg.enable_reflection = false;
        single_turn_cfg.enable_consolidation = false;
        single_turn_cfg.strict_tool_errors = false;

        let output = self
            .runtime
            .execute_graph(
                plan,
                Vec::new(),
                &self.history,
                &self.metrics,
                &self.attestor,
                Some(single_turn_cfg),
            )
            .await?;

        Ok(output.final_response)
    }

    /// Compiles `goal` into a validated [`PlanGraph`] using [`GraphPlanner`]
    /// and pre-planning layered memory retrieval.
    pub async fn plan_goal(&self, goal: &str) -> ArkheResult<PlanGraph> {
        let retrieved = self
            .memory
            .retrieve_for_planning(goal, self.runtime.config().memory_limit_per_layer)
            .await;
        let tool_defs = self.tools.definitions().await;
        self.planner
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

    /// Plans `user_input` via [`GraphPlanner`] and executes the resulting DAG
    /// via [`WorkflowRuntime`], returning each executed node's output in order.
    pub async fn process_planned(&self, user_input: &str) -> ArkheResult<Vec<String>> {
        let mut cfg = self.runtime.config().clone();
        cfg.enable_reflection = false;
        let output = self
            .runtime
            .run_goal(
                user_input,
                &self.history,
                &self.metrics,
                &self.attestor,
                Some(cfg),
            )
            .await?;
        Ok(output.node_outputs.into_iter().map(|r| r.output).collect())
    }

    /// Returns a snapshot of the rich [`SessionTrajectory`] recorded by [`TrajectoryStore`].
    pub async fn trajectory(&self) -> SessionTrajectory {
        self.trajectory.snapshot().await
    }

    /// Evaluates the current session's rich [`SessionTrajectory`] via [`SessionEvaluator`].
    pub async fn evaluate_session(&self) -> ArkheResult<EvaluationResult> {
        let trajectory = self.trajectory.snapshot().await;
        Ok(self.reflection.evaluator().evaluate(&trajectory).await)
    }

    /// Runs an explicit [`ReflectionController`] pass over the current session trajectory.
    pub async fn reflect(&self, contributing_memory_keys: &[String]) -> ReflectionReport {
        let trajectory = self.trajectory.snapshot().await;
        self.reflection
            .reflect(
                &trajectory,
                contributing_memory_keys,
                self.memory.as_ref(),
                self.runtime.config().max_replans,
            )
            .await
    }

    /// Returns `(session_id, turn_count, total_usage)`.
    pub async fn stats(&self) -> (String, u64, arkhe_inference::TokenUsage) {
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
