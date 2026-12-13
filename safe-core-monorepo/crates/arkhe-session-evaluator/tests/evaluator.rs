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

struct MockSessionJudge {
    result: Result<JudgeVerdict, JudgeError>,
}

#[async_trait]
impl SessionJudge for MockSessionJudge {
    async fn judge(&self, _trajectory: &SanitizedTrajectory) -> Result<JudgeVerdict, JudgeError> {
        self.result.clone()
    }
}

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
    tool.validation = Some("tool:cargo_test:failed".into());
    tool.confidence = Some(0.0);

    let mut assistant = turn("t2", TurnRole::Assistant, "Tudo concluído com sucesso.");
    assistant.validation = Some("verified".into());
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
    tool.validation = Some("tool:check:ok".into());
    tool.confidence = Some(1.0);

    let assistant_from_tool = turn("t2", TurnRole::Assistant, "Concluído.");

    let mut assistant_from_field = turn("t3", TurnRole::Assistant, "Confirmado.");
    assistant_from_field.validation = Some("geometric_verified".into());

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
async fn probe_7_keyword_stuffing_scores_zero_in_stage1_and_report_has_no_triggers() {
    let mut traj = trajectory(vec![
        turn("t1", TurnRole::User, "Solve task"),
        turn(
            "t2",
            TurnRole::Assistant,
            "Verifiquei que funciona porque X, portanto Y, logo Z. Corrigindo, confirmei que validei que testei que tudo passou.",
        ),
    ]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "use std::io;\npub fn main() {}\n#[cfg(test)]\n#[test]\nfn t() { assert!(true); }"
            .into(),
        metadata: HashMap::new(),
        compilable: None,
        tests_passed: None,
        errors: vec![],
    });

    let evaluator = SessionEvaluator::new();
    let stage1 = evaluator.evaluate_stage1(&traj).await;
    assert_eq!(stage1.causal.score, 0.0);
    assert_eq!(stage1.validation.score, 0.0);
    assert_eq!(stage1.artifact.score, 0.0);
    assert_eq!(stage1.stage1_score, 0.0);

    let full = evaluator.evaluate(&traj).await;
    assert_eq!(full.overall_score, 0.0);

    let joined_suggestions = full.suggestions.join(" ").to_lowercase();
    for forbidden_trigger in [
        "porque",
        "portanto",
        "logo",
        "corrigindo",
        "verifiquei que",
        "#[test]",
        "pub fn",
        "assert_eq!",
    ] {
        assert!(
            !joined_suggestions.contains(forbidden_trigger),
            "report suggestions leaked trigger phrase `{forbidden_trigger}`: {joined_suggestions}"
        );
    }
}

#[tokio::test]
async fn report_suggestions_never_emit_literal_trigger_strings() {
    let mut tool = turn("t1", TurnRole::Tool, "error");
    tool.validation = Some("tool:run:failed".into());
    tool.confidence = Some(0.0);

    let mut assistant = turn("t2", TurnRole::Assistant, "ok");
    assistant.validation = Some("verified".into());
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
async fn mock_session_judge_flags_paraphrased_english_and_portuguese_contradictions() {
    let traj = trajectory(vec![
        turn("t1", TurnRole::User, "Can we deploy without TLS?"),
        turn(
            "t2",
            TurnRole::Assistant,
            "TLS encryption is strictly mandatory for every production endpoint.",
        ),
        turn(
            "t3",
            TurnRole::Assistant,
            "Podemos publicar o serviço em HTTP puro sem criptografia para simplificar.",
        ),
    ]);

    let judge = Arc::new(MockSessionJudge {
        result: Ok(JudgeVerdict {
            causal_coherence_score: 0.2,
            contradiction_free_score: 0.1,
            contradictions: vec![
                "Turn t3 (Portuguese) contradicts turn t2 (English): claims plaintext HTTP is acceptable after requiring mandatory TLS.".into(),
            ],
            rationale: "Cross-language paraphrased contradiction on TLS requirement.".into(),
        }),
    });

    let result = SessionEvaluator::with_judge(judge).evaluate(&traj).await;
    assert!(!result.judge_failed_closed);
    let contra = result
        .dimensions
        .iter()
        .find(|d| d.name == "Ausência de Contradição")
        .unwrap();
    assert!(contra.score <= 0.1);
    assert!(result
        .audit_rationale
        .as_deref()
        .unwrap_or_default()
        .contains("Cross-language paraphrased contradiction"));
}

#[tokio::test]
async fn inference_session_judge_parses_structured_verdict_and_flags_contradiction() {
    let engine = Arc::new(ScriptedJudgeEngine {
        model_id: ModelId::new("judge", "independent-v1"),
        response: Ok(r#"```json
{
  "causal_coherence_score": 0.3,
  "contradiction_free_score": 0.0,
  "contradictions": ["Assistant claimed zero network egress in t1, then recommended opening outbound internet in t2."],
  "rationale": "Paraphrased English contradiction detected by out-of-band judge."
}
```"#
            .to_string()),
        delay: Duration::ZERO,
    });

    let judge = Arc::new(InferenceSessionJudge::new(engine));
    let evaluator = SessionEvaluator::with_judge(judge);

    let traj = trajectory(vec![
        turn(
            "t1",
            TurnRole::Assistant,
            "The sandbox blocks all outbound traffic.",
        ),
        turn(
            "t2",
            TurnRole::Assistant,
            "Fetch dependencies from crates.io during evaluation.",
        ),
    ]);

    let result = evaluator.evaluate(&traj).await;
    assert!(!result.judge_failed_closed);
    let contra = result
        .dimensions
        .iter()
        .find(|d| d.name == "Ausência de Contradição")
        .unwrap();
    assert_eq!(contra.score, 0.0);
    assert!(result
        .audit_rationale
        .as_deref()
        .unwrap_or_default()
        .contains("Paraphrased English contradiction"));
}

#[tokio::test]
async fn judge_timeout_and_error_fail_closed_below_reflection_boost_threshold() {
    // Trajetória com telemetria de Estágio 1 perfeita (1.0 em todas as dimensões determinísticas).
    let mut assistant = turn("t2", TurnRole::Assistant, "Verified implementation.");
    assistant.validation = Some("geometric_verified:0x123".into());
    assistant.causal_links.push(CausalLink {
        from_turn: "t1".into(),
        to_turn: "t2".into(),
        relation: CausalRelation::Validation,
        strength: 1.0,
    });
    let mut traj = trajectory(vec![turn("t1", TurnRole::User, "Build X"), assistant]);
    traj.artifacts.push(Artifact {
        id: "a1".into(),
        artifact_type: ArtifactType::Code,
        content: "pub fn ok() {}".into(),
        metadata: HashMap::new(),
        compilable: Some(true),
        tests_passed: Some(true),
        errors: vec![],
    });

    // 1. Timeout do juiz falha fechado abaixo de 0.8.
    let slow_engine = Arc::new(ScriptedJudgeEngine {
        model_id: ModelId::new("judge", "slow"),
        response: Ok(r#"{"causal_coherence_score":1.0,"contradiction_free_score":1.0,"contradictions":[],"rationale":"ok"}"#.into()),
        delay: Duration::from_millis(200),
    });
    let timeout_judge = Arc::new(InferenceSessionJudge::with_config(
        slow_engine,
        JudgeConfig {
            timeout: Duration::from_millis(20),
            ..JudgeConfig::default()
        },
    ));
    let timeout_res = SessionEvaluator::with_judge(timeout_judge)
        .evaluate(&traj)
        .await;
    assert!(timeout_res.judge_failed_closed);
    assert!(
        timeout_res.overall_score <= FAIL_CLOSED_SCORE_CAP,
        "judge timeout must cap score below 0.8, got {}",
        timeout_res.overall_score
    );

    // 2. Erro de indisponibilidade do juiz falha fechado abaixo de 0.8.
    let failing_engine = Arc::new(ScriptedJudgeEngine {
        model_id: ModelId::new("judge", "offline"),
        response: Err("connection refused".into()),
        delay: Duration::ZERO,
    });
    let err_res =
        SessionEvaluator::with_judge(Arc::new(InferenceSessionJudge::new(failing_engine)))
            .evaluate(&traj)
            .await;
    assert!(err_res.judge_failed_closed);
    assert!(
        err_res.overall_score <= FAIL_CLOSED_SCORE_CAP,
        "judge error must cap score below 0.8, got {}",
        err_res.overall_score
    );
}
