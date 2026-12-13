//! Active reflection controller feeding evaluation scores back into memory and planning.
//!
//! [`ReflectionController`] invokes [`SessionEvaluator::evaluate`] on the rich
//! [`SessionTrajectory`] maintained by [`crate::trajectory::TrajectoryStore`].
//! When [`EvaluationResult::overall_score`] falls below the configured threshold,
//! it down-ranks contributing [`arkhe_core::MemoryEntry`] records and, if replan
//! budget remains, signals a bounded corrective replan.

use crate::memory::MemoryOrchestrator;
use arkhe_core::AgentMemory;
use arkhe_session_evaluator::{EvaluationResult, SessionEvaluator, SessionTrajectory};
use std::sync::Arc;

/// Configuration thresholds for [`ReflectionController`].
#[derive(Debug, Clone)]
pub struct ReflectionConfig {
    /// Minimum acceptable `EvaluationResult::overall_score` in `[0.0, 1.0]`.
    pub min_score_threshold: f32,
    /// Node confidence below which mid-workflow reflection is triggered.
    pub low_confidence_threshold: f32,
    /// Score delta applied to contributing memory entries when evaluation is below threshold.
    pub memory_penalty: f32,
    /// Score delta applied to contributing memory entries when evaluation is high quality.
    pub memory_boost: f32,
    /// Whether low evaluation scores may request a bounded corrective replan.
    pub allow_replan: bool,
}

impl Default for ReflectionConfig {
    fn default() -> Self {
        Self {
            min_score_threshold: 0.5,
            low_confidence_threshold: 0.6,
            memory_penalty: -0.2,
            memory_boost: 0.05,
            allow_replan: true,
        }
    }
}

/// Decision emitted by [`ReflectionController::reflect`].
#[derive(Debug, Clone, PartialEq)]
pub enum ReflectionAction {
    /// Trajectory quality met or exceeded the configured threshold.
    Accept,
    /// Trajectory scored below threshold and contributing memories were down-ranked.
    DownrankMemory {
        /// Keys whose scores were reduced.
        keys: Vec<String>,
        /// Penalty delta applied.
        delta: f32,
    },
    /// Trajectory scored below threshold and a bounded corrective replan should run.
    TriggerReplan {
        /// Summary reason derived from evaluation concerns.
        reason: String,
        /// Actionable suggestions from [`SessionEvaluator`].
        suggestions: Vec<String>,
    },
}

/// Full outcome of a reflection pass.
#[derive(Debug, Clone)]
pub struct ReflectionReport {
    /// Underlying [`SessionEvaluator`] result.
    pub evaluation: EvaluationResult,
    /// Feedback action chosen by the controller.
    pub action: ReflectionAction,
    /// `(key, new_score)` pairs updated in [`AgentMemory`].
    pub updated_memory_keys: Vec<(String, f32)>,
}

/// Evaluates trajectories and translates scores into memory updates and replanning triggers.
pub struct ReflectionController {
    evaluator: Arc<SessionEvaluator>,
    config: ReflectionConfig,
}

impl ReflectionController {
    /// Creates a new controller with default [`ReflectionConfig`].
    pub fn new(evaluator: Arc<SessionEvaluator>) -> Self {
        Self {
            evaluator,
            config: ReflectionConfig::default(),
        }
    }

    /// Creates a new controller with explicit [`ReflectionConfig`].
    pub fn with_config(evaluator: Arc<SessionEvaluator>, config: ReflectionConfig) -> Self {
        Self { evaluator, config }
    }

    /// Returns the active [`ReflectionConfig`].
    pub fn config(&self) -> &ReflectionConfig {
        &self.config
    }

    /// Returns a reference to the underlying [`SessionEvaluator`].
    pub fn evaluator(&self) -> &Arc<SessionEvaluator> {
        &self.evaluator
    }

    /// Returns `true` when a node's confidence is below [`ReflectionConfig::low_confidence_threshold`].
    pub fn should_reflect_node(&self, confidence: f32) -> bool {
        confidence < self.config.low_confidence_threshold
    }

    /// Evaluates `trajectory`, updates contributing memory scores, and decides
    /// whether to accept, down-rank memory, or trigger a corrective replan.
    pub async fn reflect<M: AgentMemory>(
        &self,
        trajectory: &SessionTrajectory,
        contributing_memory_keys: &[String],
        memory: &MemoryOrchestrator<M>,
        replans_remaining: usize,
    ) -> ReflectionReport {
        let evaluation = self.evaluator.evaluate(trajectory).await;

        if evaluation.overall_score < self.config.min_score_threshold {
            let updated_memory_keys = memory
                .adjust_scores(contributing_memory_keys, self.config.memory_penalty)
                .await;

            let action = if self.config.allow_replan && replans_remaining > 0 {
                let reason = if evaluation.concerns.is_empty() {
                    format!(
                        "overall score {:.2} below threshold {:.2}",
                        evaluation.overall_score, self.config.min_score_threshold
                    )
                } else {
                    evaluation.concerns.join("; ")
                };
                ReflectionAction::TriggerReplan {
                    reason,
                    suggestions: evaluation.suggestions.clone(),
                }
            } else {
                ReflectionAction::DownrankMemory {
                    keys: updated_memory_keys.iter().map(|(k, _)| k.clone()).collect(),
                    delta: self.config.memory_penalty,
                }
            };

            return ReflectionReport {
                evaluation,
                action,
                updated_memory_keys,
            };
        }

        let updated_memory_keys = if evaluation.overall_score >= 0.8
            && !contributing_memory_keys.is_empty()
            && self.config.memory_boost > 0.0
        {
            memory
                .adjust_scores(contributing_memory_keys, self.config.memory_boost)
                .await
        } else {
            Vec::new()
        };

        ReflectionReport {
            evaluation,
            action: ReflectionAction::Accept,
            updated_memory_keys,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trajectory::{NodeTurnRecord, TrajectoryStore};
    use arkhe_core::{InMemoryAgentMemory, MemoryEntry, MemoryLayer};
    use arkhe_session_evaluator::TurnRole;
    use chrono::Utc;

    #[tokio::test]
    async fn low_score_downranks_memory_and_requests_replan_when_budget_available() {
        let mem = Arc::new(InMemoryAgentMemory::new());
        mem.store(MemoryEntry {
            key: "mem-1".into(),
            value: "unverified premise".into(),
            score: 0.8,
            layer: MemoryLayer::Semantic,
            timestamp: Utc::now(),
            tainted: false,
        })
        .await
        .unwrap();
        let orchestrator = MemoryOrchestrator::new(Arc::clone(&mem));

        let store = TrajectoryStore::new("reflect-1", "arkhe:agi");
        store
            .record_node(NodeTurnRecord {
                id: "n0".into(),
                role: TurnRole::Assistant,
                content: "short answer".into(),
                timestamp: Utc::now(),
                reasoning: None,
                validation: None,
                confidence: Some(0.4),
                causal_links: Vec::new(),
                artifact: None,
            })
            .await;

        let controller = ReflectionController::with_config(
            Arc::new(SessionEvaluator::new()),
            ReflectionConfig {
                min_score_threshold: 0.9,
                memory_penalty: -0.25,
                allow_replan: true,
                ..ReflectionConfig::default()
            },
        );

        let traj = store.snapshot().await;
        let report = controller
            .reflect(&traj, &["mem-1".into()], &orchestrator, 1)
            .await;

        assert!(matches!(
            report.action,
            ReflectionAction::TriggerReplan { .. }
        ));
        assert!((mem.get("mem-1").await.unwrap().score - 0.55).abs() < 1e-5);

        // When no replan budget remains, action becomes DownrankMemory.
        let report2 = controller
            .reflect(&traj, &["mem-1".into()], &orchestrator, 0)
            .await;
        assert!(matches!(
            report2.action,
            ReflectionAction::DownrankMemory { .. }
        ));
    }
}
