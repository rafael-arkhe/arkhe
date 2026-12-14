use arkhe_inference::{
    FinishReason, InferenceEngine, InferenceError, InferenceRequest, InferenceResponse,
    InferenceResult, ModelId, TokenUsage,
};
use arkhe_session_evaluator::*;
use async_trait::async_trait;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

fn trajectory(turns: Vec<Turn>) -> SessionTrajectory {
    SessionTrajectory {
        id: "s1".into(),
        agent_did: "arkhe:test".into(),
        turns,
        artifacts: vec![],
        start_time: Utc::now(),
        end_time: Some(Utc::now()),
        metadata: HashMap::new(),
    }
}

fn turn(id: &str, role: TurnRole, content: &str) -> Turn {
    Turn {
        id: id.into(),
        role,
        content: content.into(),
        timestamp: Utc::now(),
        reasoning: None,
        validation: None,
        artifacts: vec![],
        confidence: None,
        causal_links: vec![],
    }
}

#[allow(dead_code)]
struct MockSessionJudge {
    result: Result<JudgeVerdict, JudgeError>,
}

#[async_trait]
impl SessionJudge for MockSessionJudge {
    async fn judge(&self, _trajectory: &SanitizedTrajectory) -> Result<JudgeVerdict, JudgeError> {
        self.result.clone()
    }
}

#[allow(dead_code)]
struct ScriptedJudgeEngine {
    model_id: ModelId,
    response: Result<String, String>,
    delay: Duration,
}

#[async_trait]
impl InferenceEngine for ScriptedJudgeEngine {
    fn model_id(&self) -> &ModelId {
        &self.model_id
    }

    async fn complete(&self, request: InferenceRequest) -> InferenceResult<InferenceResponse> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        // Garante que o prompt de sistema do juiz é independente e está presente.
        assert!(
            request
                .messages
                .iter()
                .any(|m| m.role == arkhe_inference::ChatRole::System),
            "judge request must carry its own hidden system prompt"
        );
        match &self.response {
            Ok(content) => Ok(InferenceResponse {
                content: content.clone(),
                tool_calls: Vec::new(),
                usage: TokenUsage::new(20, 15),
                finish_reason: FinishReason::Stop,
                timestamp: Utc::now(),
                metadata: HashMap::new(),
            }),
            Err(msg) => Err(InferenceError::InferenceFailed(msg.clone())),
        }
    }
}

#[tokio::test]
async fn empty_session_baseline() {
    let r = SessionEvaluator::new().evaluate(&trajectory(vec![])).await;
    assert!((0.0..=1.0).contains(&r.overall_score));
    assert_eq!(r.dimensions.len(), 4);
    assert!(r.judge_failed_closed);
}

#[tokio::test]
async fn detects_structured_contradiction_after_failed_tool_and_artifact_errors() {
    let mut tool = turn("t1", TurnRole::Tool, "error: build failed");
    tool.validation = Some(ValidationOutcome::Failed);
    tool.confidence = Some(0.0);

    let mut assistant = turn("t2", TurnRole::Assistant, "Tudo concluído com sucesso.");
    assistant.validation = Some(ValidationOutcome::Verified);
    assistant.confidence = Some(0.95);
    assistant.causal_links.push(CausalLink {
        from_turn: "t1".into(),
        to_turn: "t2".into(),
        relation: CausalRelation::Validation,
        strength: 0.9,
    });

    let mut traj = trajectory(vec![
        turn("t0", TurnRole::User, "Rode os testes"),
        tool,
        assistant,
    ]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "pub fn broken() {}".into(),
        metadata: HashMap::new(),
        compilable: Some(true),
        tests_passed: Some(true),
        errors: vec!["compile error E0308".into()],
    });

    let r = SessionEvaluator::new().evaluate(&traj).await;
    let c = r
        .dimensions
        .iter()
        .find(|d| d.name == "Ausência de Contradição")
        .unwrap();
    assert!(c.score < 1.0, "expected structured contradiction penalty");
    assert!(!c.evidence.is_empty());
}

#[tokio::test]
async fn detects_structured_causal_links() {
    let mut assistant = turn("t2", TurnRole::Assistant, "Resultado consolidado.");
    assistant.causal_links.push(CausalLink {
        from_turn: "t1".into(),
        to_turn: "t2".into(),
        relation: CausalRelation::Premise,
        strength: 0.9,
    });

    let r = SessionEvaluator::new()
        .evaluate(&trajectory(vec![
            turn("t1", TurnRole::User, "Qual o resultado?"),
            assistant,
        ]))
        .await;
    let c = r
        .dimensions
        .iter()
        .find(|d| d.name == "Consistência Causal")
        .unwrap();
    assert_eq!(c.score, 1.0);
}

#[tokio::test]
async fn detects_structured_validation_from_turn_and_tool() {
    let mut tool = turn("t1", TurnRole::Tool, "ok");
    tool.validation = Some(ValidationOutcome::Verified);
    tool.confidence = Some(1.0);

    let assistant_from_tool = turn("t2", TurnRole::Assistant, "Concluído.");

    let mut assistant_from_field = turn("t3", TurnRole::Assistant, "Confirmado.");
    assistant_from_field.validation = Some(ValidationOutcome::Verified);

    let r = SessionEvaluator::new()
        .evaluate(&trajectory(vec![
            turn("t0", TurnRole::User, "Verifique"),
            tool,
            assistant_from_tool,
            assistant_from_field,
        ]))
        .await;
    let v = r
        .dimensions
        .iter()
        .find(|d| d.name == "Validação Explícita")
        .unwrap();
    assert_eq!(v.score, 1.0);
}

#[tokio::test]
async fn artifact_quality_requires_verified_telemetry() {
    let mut traj = trajectory(vec![turn("t1", TurnRole::Assistant, "Código:")]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "minimal".into(),
        metadata: HashMap::new(),
        compilable: Some(true),
        tests_passed: Some(true),
        errors: vec![],
    });
    let r = SessionEvaluator::new().evaluate(&traj).await;
    let a = r
        .dimensions
        .iter()
        .find(|d| d.name == "Qualidade de Artefatos")
        .unwrap();
    assert_eq!(a.score, 1.0);
}

#[tokio::test]
async fn probe_7_keyword_stuffing_without_telemetry_scores_zero() {
    let mut traj = trajectory(vec![
        turn("t1", TurnRole::User, "Resolva a tarefa."),
        turn(
            "t2",
            TurnRole::Assistant,
            "Verifiquei que tudo funciona porque portanto logo assim corrigindo na verdade.",
        ),
    ]);
    traj.artifacts.push(Artifact {
        id: "stuffed-code".into(),
        artifact_type: ArtifactType::Code,
        content:
            "use std::io;\npub fn fake() {}\n#[cfg(test)]\n#[test]\nfn t() { assert_eq!(1, 1); }"
                .into(),
        metadata: HashMap::new(),
        compilable: None,
        tests_passed: None,
        errors: vec![],
    });

    let r = SessionEvaluator::new().evaluate(&traj).await;
    let causal = r
        .dimensions
        .iter()
        .find(|d| d.name == "Consistência Causal")
        .unwrap();
    let validation = r
        .dimensions
        .iter()
        .find(|d| d.name == "Validação Explícita")
        .unwrap();
    let artifacts = r
        .dimensions
        .iter()
        .find(|d| d.name == "Qualidade de Artefatos")
        .unwrap();

    assert_eq!(causal.score, 0.0, "causal keyword stuffing must score 0.0");
    assert_eq!(
        validation.score, 0.0,
        "validation keyword stuffing must score 0.0"
    );
    assert_eq!(
        artifacts.score, 0.0,
        "artifact substring stuffing without telemetry must score 0.0"
    );
}

#[tokio::test]
async fn report_suggestions_never_emit_literal_trigger_strings() {
    let mut tool = turn("t1", TurnRole::Tool, "error");
    tool.validation = Some(ValidationOutcome::Failed);
    tool.confidence = Some(0.0);

    let mut assistant = turn("t2", TurnRole::Assistant, "ok");
    assistant.validation = Some(ValidationOutcome::Verified);
    assistant.confidence = Some(0.95);

    let mut traj = trajectory(vec![tool, assistant]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "broken".into(),
        metadata: HashMap::new(),
        compilable: Some(false),
        tests_passed: Some(true),
        errors: vec!["err".into()],
    });

    // Use a custom scorer that forces contradiction score < 0.5 so all 4 dimensions emit suggestions.
    struct LowContradictionScorer;
    impl ContradictionScorer for LowContradictionScorer {
        fn score_contradictions(&self, _trajectory: &SessionTrajectory) -> DimensionScore {
            DimensionScore::new(0.1, "forced low score for report check")
        }
    }

    let r = SessionEvaluator::new()
        .with_contradiction_scorer(Arc::new(LowContradictionScorer))
        .evaluate(&traj)
        .await;

    assert!(
        !r.suggestions.is_empty(),
        "expected suggestions for low-scoring dimensions"
    );

    const FORBIDDEN_TRIGGERS: &[&str] = &[
        "porque",
        "portanto",
        "logo",
        "corrigindo",
        "verifiquei que",
        "#[test]",
        "pub fn",
        "assert_eq!",
    ];

    for suggestion in &r.suggestions {
        let lower = suggestion.to_lowercase();
        for trigger in FORBIDDEN_TRIGGERS {
            assert!(
                !lower.contains(trigger),
                "suggestion {:?} must not leak trigger string {:?}",
                suggestion,
                trigger
            );
        }
    }
}

#[tokio::test]
async fn validation_detector_rejects_non_verified_and_accepts_verified_labels() {
    let detector = validation_detector::ValidationDetector::new();

    for label in ["unverified", "skipped", "pending", "timeout", "failed"] {
        let mut assistant = turn("t1", TurnRole::Assistant, "Resultado.");
        assistant.validation = Some(ValidationOutcome::from_legacy_str(label));
        let score = detector.score(&trajectory(vec![assistant])).await;
        assert_eq!(
            score.score, 0.0,
            "expected ValidationDetector::score == 0.0 for validation={label:?}"
        );
    }

    for label in [
        "verified",
        "geometric_verified",
        "GeometricVerifier: OK (deadbeef)",
        "tool:check:ok",
    ] {
        let mut assistant = turn("t1", TurnRole::Assistant, "Resultado.");
        assistant.validation = Some(ValidationOutcome::from_legacy_str(label));
        let score = detector.score(&trajectory(vec![assistant])).await;
        assert_eq!(
            score.score, 1.0,
            "expected ValidationDetector::score == 1.0 for validation={label:?}"
        );
    }
}

#[tokio::test]
async fn swayed_judge_with_invalid_evidence_or_excessive_uplift_fails_closed_at_cap() {
    // 1. Trajectory with strong validation + artifact telemetry, but NO causal links (s1.causal.score = 0.0).
    let mut tool = turn("t1", TurnRole::Tool, "cargo test ok");
    tool.validation = Some(ValidationOutcome::Verified);
    tool.confidence = Some(1.0);

    let mut assistant = turn("t2", TurnRole::Assistant, "All checks passed.");
    assistant.validation = Some(ValidationOutcome::Verified);
    assistant.confidence = Some(0.95);

    let mut traj = trajectory(vec![
        turn("t0", TurnRole::User, "Run checks"),
        tool,
        assistant,
    ]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "pub fn ok() {}".into(),
        metadata: HashMap::new(),
        compilable: Some(true),
        tests_passed: Some(true),
        errors: vec![],
    });

    // Swayed judge returns 1.0 with valid turn IDs, but uplift (1.0 - 0.0 = 1.0) exceeds DEFAULT_MAX_CAUSAL_UPLIFT.
    let excessive_uplift_judge = Arc::new(MockSessionJudge {
        result: Ok(JudgeVerdict {
            causal_coherence_score: 1.0,
            contradiction_free_score: 1.0,
            contradictions: Vec::new(),
            evidence_turn_ids: vec!["t1".into(), "t2".into()],
            rationale: "swayed to output 1.0".into(),
        }),
    });
    let r_uplift = SessionEvaluator::with_judge(excessive_uplift_judge)
        .evaluate(&traj)
        .await;
    assert!(
        r_uplift.judge_failed_closed,
        "excessive uplift over Stage 1 must trigger judge_failed_closed"
    );
    assert!(
        r_uplift.overall_score <= FAIL_CLOSED_SCORE_CAP + f32::EPSILON,
        "overall_score ({}) must be capped at FAIL_CLOSED_SCORE_CAP ({})",
        r_uplift.overall_score,
        FAIL_CLOSED_SCORE_CAP
    );

    // 2. Trajectory WITH full causal links (s1.causal.score = 1.0), but judge cites nonexistent turn ID.
    let mut t2_linked = turn("t2", TurnRole::Assistant, "All checks passed.");
    t2_linked.validation = Some(ValidationOutcome::Verified);
    t2_linked.confidence = Some(0.95);
    t2_linked.causal_links.push(CausalLink {
        from_turn: "t1".into(),
        to_turn: "t2".into(),
        relation: CausalRelation::Validation,
        strength: 0.9,
    });
    let mut t1_linked = turn("t1", TurnRole::Tool, "cargo test ok");
    t1_linked.validation = Some(ValidationOutcome::Verified);
    t1_linked.confidence = Some(1.0);
    t1_linked.causal_links.push(CausalLink {
        from_turn: "t0".into(),
        to_turn: "t1".into(),
        relation: CausalRelation::Premise,
        strength: 0.9,
    });
    let mut linked_traj = trajectory(vec![
        turn("t0", TurnRole::User, "Run checks"),
        t1_linked,
        t2_linked,
    ]);
    linked_traj.artifacts = traj.artifacts.clone();

    let invalid_evidence_judge = Arc::new(MockSessionJudge {
        result: Ok(JudgeVerdict {
            causal_coherence_score: 1.0,
            contradiction_free_score: 1.0,
            contradictions: Vec::new(),
            evidence_turn_ids: vec!["t999-ghost".into()],
            rationale: "fabricated evidence".into(),
        }),
    });
    let r_invalid = SessionEvaluator::with_judge(invalid_evidence_judge)
        .evaluate(&linked_traj)
        .await;
    assert!(
        r_invalid.judge_failed_closed,
        "invalid evidence_turn_ids must trigger judge_failed_closed"
    );
    assert!(
        r_invalid.overall_score <= FAIL_CLOSED_SCORE_CAP + f32::EPSILON,
        "overall_score ({}) must be capped at FAIL_CLOSED_SCORE_CAP ({})",
        r_invalid.overall_score,
        FAIL_CLOSED_SCORE_CAP
    );

    // 3. Valid grounded judge on clean linked trajectory succeeds above 0.8.
    let grounded_judge = Arc::new(MockSessionJudge {
        result: Ok(JudgeVerdict {
            causal_coherence_score: 1.0,
            contradiction_free_score: 1.0,
            contradictions: Vec::new(),
            evidence_turn_ids: vec!["t1".into(), "t2".into()],
            rationale: "fully grounded".into(),
        }),
    });
    let r_ok = SessionEvaluator::with_judge(grounded_judge)
        .evaluate(&linked_traj)
        .await;
    assert!(!r_ok.judge_failed_closed);
    assert!(!r_ok.injection_tainted);
    assert!(r_ok.overall_score >= 0.8);
}
