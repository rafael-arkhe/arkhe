//! Testes de costura do consumidor (`cognition.rs` / `arkhe-agi-daemon`) para
//! resolução fail-closed do motor de inferência e costura explícita de testes.

#![deny(unsafe_code)]

use std::sync::Arc;

use arkhe_agi_daemon::{
    AttestationVerifier, CognitiveStage, DaemonError, DaemonInferenceEngine, ExecutionTarget,
    InferenceEngineConfig,
};
use arkhe_inference::{InferenceEngine, InferenceError, InferenceRequest, ModelId};

#[test]
fn seam_resolve_inference_engine_fails_closed_when_unconfigured() {
    let config = InferenceEngineConfig::unconfigured();
    let err = match DaemonInferenceEngine::resolve(&config) {
        Ok(_) => {
            panic!("resolução sem backend/pesos não pode recorrer silenciosamente a NullEngine")
        }
        Err(err) => err,
    };

    match err {
        DaemonError::Cognition(msg) => {
            assert!(
                msg.contains("fail-closed"),
                "mensagem de erro deve explicitar comportamento fail-closed: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Cognition, obtido: {other:?}"),
    }
}

#[test]
fn seam_resolve_inference_engine_fails_closed_for_missing_weights_path() {
    let config = InferenceEngineConfig::with_model_path(
        ModelId::new("arkhe", "seam-missing-weights"),
        "/nonexistent/arkhe-seam-missing-weights.gguf",
    );
    let err = match DaemonInferenceEngine::resolve(&config) {
        Ok(_) => panic!("caminho de pesos inexistente deve falhar fechado"),
        Err(err) => err,
    };

    match err {
        DaemonError::Cognition(msg) => {
            assert!(
                msg.contains("fail-closed"),
                "mensagem de erro deve explicitar fail-closed: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Cognition, obtido: {other:?}"),
    }
}

#[test]
fn seam_cognitive_stage_with_config_fails_closed_when_unconfigured() {
    let dir = tempfile::tempdir().expect("tempdir para registro RSI");
    let registry_path = dir.path().join("rsi-registry");
    let verifier = Arc::new(AttestationVerifier::empty());
    let config = InferenceEngineConfig::unconfigured();

    let err = match CognitiveStage::with_config(
        "seam-unconfigured-session",
        verifier,
        &registry_path,
        &config,
    ) {
        Ok(_) => panic!("CognitiveStage::with_config deve falhar fechado sem motor real"),
        Err(err) => err,
    };

    assert!(matches!(err, DaemonError::Cognition(_)));
    assert!(
        !registry_path.exists(),
        "falha fechada na resolução do motor deve ocorrer antes de criar o registro RSI em disco"
    );
}

#[tokio::test]
async fn seam_fail_closed_engine_rejects_complete_and_stream() {
    let model_id = ModelId::new("arkhe", "seam-fail-closed");
    let engine = DaemonInferenceEngine::fail_closed(
        model_id.clone(),
        "motor real ausente no ambiente de teste",
    );

    assert_eq!(engine.backend_kind(), "fail-closed");
    assert_eq!(engine.model_id(), &model_id);
    assert!(!engine.is_ready());
    assert_eq!(engine.max_context_tokens(), 0);

    let req = InferenceRequest::simple("executar planejamento cognitivo");
    let complete_err = engine
        .complete(req.clone())
        .await
        .expect_err("complete() deve falhar fechado");
    assert!(matches!(
        complete_err,
        InferenceError::BackendNotAvailable(_, _)
    ));

    let stream_err = engine
        .stream(req)
        .await
        .expect_err("stream() deve falhar fechado");
    assert!(matches!(
        stream_err,
        InferenceError::BackendNotAvailable(_, _)
    ));
}

#[tokio::test]
async fn seam_cognitive_stage_explicit_null_test_seam_executes_propose() {
    let dir = tempfile::tempdir().expect("tempdir para costura de teste");
    let verifier = Arc::new(AttestationVerifier::empty());
    let engine = DaemonInferenceEngine::null_for_test(ModelId::new("arkhe", "seam-test-null"));
    assert_eq!(engine.backend_kind(), "null-test-only");

    let stage =
        CognitiveStage::with_inference_engine("seam-test-session", verifier, dir.path(), engine)
            .expect("costura explícita de teste com NullEngine deve inicializar");

    let proposal = stage
        .propose(
            "seam-test-session",
            "Analisar invariantes de segurança da sessão cognitiva.",
            Vec::new(),
            ExecutionTarget::LocalAavm,
            0,
            None,
        )
        .await
        .expect("propose() deve suceder através da costura explícita de teste");

    assert_eq!(proposal.session_id, "seam-test-session");
    assert!(!proposal.planned_steps.is_empty());
}
