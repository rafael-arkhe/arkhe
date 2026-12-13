use arkhe_session_evaluator::*;
use chrono::Utc;

fn make_trajectory(turns: Vec<Turn>) -> SessionTrajectory {
    SessionTrajectory {
        id: "test-session".to_string(),
        agent_did: "arkhe:test-agent".to_string(),
        turns,
        artifacts: Vec::new(),
        start_time: Utc::now(),
        end_time: Some(Utc::now()),
        metadata: std::collections::HashMap::new(),
    }
}

fn make_turn(id: &str, role: TurnRole, content: &str) -> Turn {
    Turn {
        id: id.to_string(),
        role,
        content: content.to_string(),
        timestamp: Utc::now(),
        reasoning: None,
        validation: None,
        artifacts: Vec::new(),
        confidence: None,
        causal_links: Vec::new(),
    }
}

#[tokio::test]
async fn empty_session_gets_baseline_score() {
    let evaluator = SessionEvaluator::new();
    let trajectory = make_trajectory(Vec::new());
    let result = evaluator.evaluate(&trajectory).await;

    assert!(result.overall_score >= 0.0);
    assert!(result.overall_score <= 1.0);
    assert_eq!(result.dimensions.len(), 4);
}

#[tokio::test]
async fn contradiction_detection_works() {
    let evaluator = SessionEvaluator::new();
    let mut tool_turn = make_turn("t1", TurnRole::Tool, "exit 1");
    tool_turn.validation = Some(ValidationOutcome::Failed);
    tool_turn.confidence = Some(0.0);

    let mut assistant_turn = make_turn("t2", TurnRole::Assistant, "Todos os testes passaram.");
    assistant_turn.validation = Some(ValidationOutcome::Verified);
    assistant_turn.confidence = Some(0.95);

    let trajectory = make_trajectory(vec![tool_turn, assistant_turn]);
    let result = evaluator.evaluate(&trajectory).await;

    let contradiction_dim = result
        .dimensions
        .iter()
        .find(|d| d.name == "Ausência de Contradição")
        .unwrap();

    assert!(
        contradiction_dim.score < 1.0,
        "Deveria detectar contradição estrutural após falha de ferramenta"
    );
}

#[tokio::test]
async fn causal_links_improve_score() {
    let evaluator = SessionEvaluator::new();
    let mut t2 = make_turn("t2", TurnRole::Assistant, "Conclusão intermediária.");
    t2.causal_links.push(CausalLink {
        from_turn: "t1".to_string(),
        to_turn: "t2".to_string(),
        relation: CausalRelation::Premise,
        strength: 0.9,
    });
    let mut t3 = make_turn("t3", TurnRole::Assistant, "Conclusão final.");
    t3.causal_links.push(CausalLink {
        from_turn: "t2".to_string(),
        to_turn: "t3".to_string(),
        relation: CausalRelation::Refinement,
        strength: 0.85,
    });

    let trajectory = make_trajectory(vec![make_turn("t1", TurnRole::User, "O que é X?"), t2, t3]);
    let result = evaluator.evaluate(&trajectory).await;

    let causal_dim = result
        .dimensions
        .iter()
        .find(|d| d.name == "Consistência Causal")
        .unwrap();

    assert!(
        causal_dim.score > 0.0,
        "Deveria pontuar vínculos causais estruturados"
    );
}

#[tokio::test]
async fn validation_detection_works() {
    let evaluator = SessionEvaluator::new();
    let mut t2 = make_turn("t2", TurnRole::Assistant, "Fiz X.");
    t2.validation = Some(ValidationOutcome::Verified);

    let trajectory = make_trajectory(vec![make_turn("t1", TurnRole::User, "Faça X."), t2]);
    let result = evaluator.evaluate(&trajectory).await;

    let val_dim = result
        .dimensions
        .iter()
        .find(|d| d.name == "Validação Explícita")
        .unwrap();

    assert!(
        val_dim.score > 0.0,
        "Deveria detectar validação estruturada"
    );
}

#[tokio::test]
async fn artifact_quality_score_works() {
    let evaluator = SessionEvaluator::new();
    let mut trajectory = make_trajectory(vec![
        make_turn("t1", TurnRole::User, "Escreva código."),
        make_turn("t2", TurnRole::Assistant, "Aqui está:"),
    ]);
    trajectory.artifacts.push(Artifact {
        id: "a1".to_string(),
        artifact_type: ArtifactType::Code,
        content: "pub fn main() {}".to_string(),
        metadata: std::collections::HashMap::new(),
        compilable: Some(true),
        tests_passed: Some(true),
        errors: Vec::new(),
    });

    let result = evaluator.evaluate(&trajectory).await;

    let art_dim = result
        .dimensions
        .iter()
        .find(|d| d.name == "Qualidade de Artefatos")
        .unwrap();

    assert!(
        art_dim.score > 0.5,
        "Artefato com compilação e testes verificados deve ter score alto"
    );
}

#[tokio::test]
async fn non_verified_validation_outcomes_score_zero() {
    let detector = validation_detector::ValidationDetector::new();

    for outcome in [
        ValidationOutcome::Unverified,
        ValidationOutcome::Skipped,
        ValidationOutcome::Pending,
        ValidationOutcome::TimedOut,
        ValidationOutcome::Failed,
    ] {
        let mut assistant = make_turn("t1", TurnRole::Assistant, "Resposta.");
        assistant.validation = Some(outcome);
        let traj = make_trajectory(vec![assistant]);
        let score = detector.score(&traj).await;
        assert_eq!(
            score.score, 0.0,
            "ValidationOutcome::{outcome:?} must score 0.0"
        );

        let sanitized = SanitizedTrajectory::from_trajectory(&traj, 1000);
        assert!(
            !sanitized.turns[0].has_validation_telemetry,
            "ValidationOutcome::{outcome:?} must not set has_validation_telemetry"
        );
    }

    let mut verified = make_turn("t2", TurnRole::Assistant, "Verificado.");
    verified.validation = Some(ValidationOutcome::Verified);
    let traj = make_trajectory(vec![verified]);
    let score = detector.score(&traj).await;
    assert_eq!(score.score, 1.0);
    let sanitized = SanitizedTrajectory::from_trajectory(&traj, 1000);
    assert!(sanitized.turns[0].has_validation_telemetry);
}

#[test]
fn legacy_json_validation_strings_deserialize_to_typed_outcomes() {
    let cases = [
        ("verified", ValidationOutcome::Verified),
        ("geometric_verified", ValidationOutcome::Verified),
        (
            "GeometricVerifier: OK (deadbeef)",
            ValidationOutcome::Verified,
        ),
        ("tool:check:ok", ValidationOutcome::Verified),
        ("tool:cargo_test:failed", ValidationOutcome::Failed),
        ("unverified", ValidationOutcome::Unverified),
        ("skipped", ValidationOutcome::Skipped),
        ("pending", ValidationOutcome::Pending),
        ("timeout", ValidationOutcome::TimedOut),
        ("timed_out", ValidationOutcome::TimedOut),
        ("unknown_custom_status", ValidationOutcome::Unverified),
    ];

    for (raw, expected) in cases {
        let json = serde_json::json!({
            "id": "t1",
            "role": "Assistant",
            "content": "hello",
            "timestamp": "2026-01-01T00:00:00Z",
            "reasoning": null,
            "validation": raw,
            "artifacts": [],
            "confidence": null,
            "causal_links": []
        });
        let turn: Turn = serde_json::from_value(json).expect("legacy Turn JSON must deserialize");
        assert_eq!(
            turn.validation,
            Some(expected),
            "legacy string {raw:?} deserialized unexpectedly"
        );
    }
}
