//! Orquestração de memória, commit de recibos de ferramentas, planejamento e execução
//! de workflows, trajetória de sessão, avaliação, reflexão e helpers puros do
//! [`AgiCoordinator`].

use crate::coordinator::AgiCoordinator;
use crate::executor::{DualTeeAttestation, FormalAnchorBinding, ReceiptSignatureChain};
use crate::metrics::LatencyStats;
use crate::planner::PlanGraph;
use crate::prompt_guard::{ProvenanceSource, ProvenanceTag, ProvenanceTrustLevel, ScreenOutcome};
use crate::reflection::ReflectionReport;
use crate::workflow::WorkflowOutput;
use arkhe_core::{
    AgentMemory, ArkheError, ArkheResult, MemoryEntry, SafetyVerdict, SafetyVerifier,
};
use arkhe_geometric_verifier::{
    memory_graph::{MemoryEdge, MemoryGraphError, MemoryNode},
    provenance_graph::{self, ProvenanceEdge, ProvenanceError, ProvenanceNode},
    TypedGraph,
};
use arkhe_inference::{ChatMessage, ChatRole, FinishReason, InferenceEngine, TokenUsage};
use arkhe_session_evaluator::{EvaluationResult, SessionTrajectory};
use std::collections::HashSet;
use tracing::warn;

impl<V, M, I> AgiCoordinator<V, M, I>
where
    V: SafetyVerifier + 'static,
    M: AgentMemory,
    I: InferenceEngine,
{
    /// Recupera entradas de memória relevantes via [`AgentMemory::search`],
    /// deduplica entradas já presentes em `recent_history`, valida todas as
    /// candidatas via [`SafetyVerifier::verify`] com a ação `"memory_recall"`
    /// (inclusive sob orçamento compacto `max_memory_chars <= 56`), aplica
    /// [`crate::prompt_guard::PromptGuard`] e formata o bloco delimitado não
    /// confiável dentro de `self.config.max_memory_chars`.
    pub(crate) async fn build_recalled_memory_message(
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
                        self.record_memory_rejection_tripwire(&entry.key, &result.matches)
                            .await;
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
                    self.record_memory_rejection_tripwire(&entry.key, &result.matches)
                        .await;
                    continue;
                }
            };
            let clean_value = sanitized.trim();
            if clean_value.is_empty() {
                continue;
            }

            let c4_tag = ProvenanceTag::compute(
                ProvenanceSource::EpisodicMemory,
                ProvenanceTrustLevel::TriagedDataPlaneC2,
                entry.timestamp.to_rfc3339(),
                clean_value,
            );
            let tagged_line = format!(
                "- [{:?}] {} {}",
                entry.layer,
                c4_tag.format_compact_prefix(),
                clean_value
            );
            let fallback_line = format!("- [{:?}] {}", entry.layer, clean_value);
            let sep_chars = if added_any { 1 } else { 0 };
            let line = if used_body_chars + sep_chars + tagged_line.chars().count() <= body_budget {
                tagged_line
            } else {
                fallback_line
            };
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

    pub(crate) async fn commit_tool_execution_receipt(&self, call_id: &str, tool_name: &str) {
        let Some(pinned) = self.tools.pinned_schema(tool_name).await else {
            return;
        };
        let handle_id = format!("tool:{call_id}:{tool_name}");
        if self.begin_tool_handle(&handle_id).await.is_err() {
            return;
        }
        let (policy_epoch, safety_plane_epoch) = self.tools.epochs();
        let mtace = DualTeeAttestation {
            mtace_root_id: "mtace:root:arkhe-ring0".to_string(),
            h4_enclave_measurement: "h4:tee-measurement-verified".to_string(),
            fs_enclave_measurement: "fs:tee-measurement-verified".to_string(),
            dual_tee_verified: true,
        };
        let v0_anchor = FormalAnchorBinding {
            v0_proof_hash: "v0:lean4:action-gate-proof".to_string(),
            gov4_gate_id: "gov4:action-gate-promotion".to_string(),
            h5_anchor_digest: format!("h5:{handle_id}"),
            anchored: true,
        };
        let mut receipt = ReceiptSignatureChain::issue(
            handle_id,
            tool_name,
            pinned.canonical_sha256,
            policy_epoch,
            safety_plane_epoch,
            mtace,
            v0_anchor,
        );
        let _ = self.verify_and_consume_receipt(&mut receipt).await;
    }

    /// Compiles `goal` into a validated [`PlanGraph`] using [`crate::planner::GraphPlanner`]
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

    /// Executes an explicit validated [`PlanGraph`] through [`crate::workflow::WorkflowRuntime`],
    /// returning the full [`WorkflowOutput`] (node outputs, replan count,
    /// consolidation report, and reflection report).
    pub async fn execute_plan(&self, plan: PlanGraph) -> ArkheResult<WorkflowOutput> {
        self.ensure_ring3_execution_allowed().await?;
        let ring3_level = self.ring3_level().await;
        let retrieved = self
            .memory
            .retrieve_for_planning(&plan.goal, self.runtime.config().memory_limit_per_layer)
            .await;
        self.runtime
            .execute_graph_with_safety(
                plan,
                retrieved.keys(),
                &self.history,
                &self.metrics,
                &self.attestor,
                None,
                std::sync::Arc::clone(&self.trajectory_safety_gate),
                ring3_level,
            )
            .await
    }

    /// Plans and executes `goal` end-to-end through [`crate::planner::GraphPlanner`],
    /// [`crate::workflow::WorkflowRuntime`], [`crate::reflection::ReflectionController`],
    /// and [`crate::memory::MemoryOrchestrator`].
    pub async fn process_workflow(&self, goal: &str) -> ArkheResult<WorkflowOutput> {
        self.ensure_ring3_execution_allowed().await?;
        let ring3_level = self.ring3_level().await;
        self.runtime
            .run_goal_with_safety(
                goal,
                &self.history,
                &self.metrics,
                &self.attestor,
                None,
                std::sync::Arc::clone(&self.trajectory_safety_gate),
                ring3_level,
            )
            .await
    }

    /// Decomposes `user_input` via the configured [`crate::planner::TaskPlanner`] (defaulting to
    /// [`crate::planner::SentencePlanner`]) into an ordered [`crate::planner::Plan`], then runs
    /// each step through [`Self::process`] in sequence, returning each step's
    /// response in order.
    pub async fn process_planned(&self, user_input: &str) -> ArkheResult<Vec<String>> {
        self.ensure_ring3_execution_allowed().await?;
        let plan = self.task_planner.plan(user_input).await;
        let mut responses = Vec::with_capacity(plan.steps.len());
        for step in &plan.steps {
            responses.push(self.process(&step.text).await?);
        }
        Ok(responses)
    }

    /// Retorna quantas vezes [`crate::trajectory::TrajectoryStore::snapshot`] foi
    /// invocado nesta sessão (usado para validar que o loop ReAct não realiza
    /// clones completos da trajetória).
    pub fn trajectory_snapshot_count(&self) -> usize {
        self.trajectory.snapshot_count()
    }

    /// Returns a snapshot of the rich [`SessionTrajectory`] recorded by
    /// [`crate::trajectory::TrajectoryStore`] (falling back to [`Self::session_trajectory`] when
    /// only single-turn [`Self::process`] calls were recorded).
    pub async fn trajectory(&self) -> SessionTrajectory {
        let snap = self.trajectory.snapshot().await;
        if !snap.turns.is_empty() {
            return snap;
        }
        let mut fallback = self.session_trajectory().await;
        for (key, value) in snap.metadata {
            fallback.metadata.insert(key, value);
        }
        fallback
    }

    /// Builds a [`SessionTrajectory`] from the recorded [`crate::session::SessionHistory`]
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
    /// log de auditoria fora de banda ([`arkhe_evidence_client::EvidentialClient`]), nunca em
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

    /// Runs an explicit [`crate::reflection::ReflectionController`] pass over the current session trajectory.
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
pub(crate) fn compute_confidence(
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
