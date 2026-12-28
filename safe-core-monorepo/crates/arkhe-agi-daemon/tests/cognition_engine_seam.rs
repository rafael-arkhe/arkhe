//! Testes de costura do consumidor (`cognition.rs` / `arkhe-agi-daemon`) para
//! resolução fail-closed do motor de inferência e costura explícita de testes.

#![deny(unsafe_code)]

use std::sync::Arc;

use arkhe_agi_daemon::{
    AttestationVerifier, CognitiveStage, DaemonError, DaemonInferenceEngine, ExecutionTarget,
    InferenceEngineConfig,
};
use arkhe_inference::{
    enforce_inference_request_agency, AllowedInterface, InferenceEngine, InferenceError,
    InferenceRequest, ModelId, OpenWeightBundleSpec,
};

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

#[test]
fn seam_resolve_rejects_missing_or_invalid_open_weight_bundle() {
    let weights_file = tempfile::NamedTempFile::new().expect("arquivo temporário de pesos");

    // 1. Bundle ausente deve ser rejeitado explicitamente por OpenWeightBundleSpec ausente (fail-closed).
    let missing_bundle_cfg = InferenceEngineConfig::with_model_path(
        ModelId::new("arkhe", "seam-missing-bundle"),
        weights_file.path(),
    );
    let err = match DaemonInferenceEngine::resolve(&missing_bundle_cfg) {
        Ok(_) => panic!("resolve() sem OpenWeightBundleSpec deve falhar fechado"),
        Err(err) => err,
    };
    match err {
        DaemonError::Cognition(msg) => {
            assert!(
                msg.contains("OpenWeightBundleSpec ausente") && msg.contains("fail-closed"),
                "erro deve indicar ausência de OpenWeightBundleSpec fail-closed: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Cognition, obtido: {other:?}"),
    }

    // 2. Bundle com provenance vazia deve falhar em bundle.validate() (fail-closed).
    let invalid_provenance_cfg = InferenceEngineConfig::with_model_path(
        ModelId::new("arkhe", "seam-invalid-provenance"),
        weights_file.path(),
    )
    .with_open_weight_bundle(OpenWeightBundleSpec {
        provenance: "   ".to_string(),
        integrity_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
            .to_string(),
        allowed_interface: AllowedInterface::AdvisoryOnly,
    });
    let err = match DaemonInferenceEngine::resolve(&invalid_provenance_cfg) {
        Ok(_) => panic!("resolve() com provenance vazia deve falhar fechado"),
        Err(err) => err,
    };
    match err {
        DaemonError::Cognition(msg) => {
            assert!(
                msg.contains("OpenWeightBundleSpec inválido") && msg.contains("provenance"),
                "erro deve indicar provenance inválida: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Cognition, obtido: {other:?}"),
    }

    // 3. Bundle com SHA-256 zerado/inválido deve falhar em bundle.validate() (fail-closed).
    let invalid_hash_cfg = InferenceEngineConfig::with_model_path(
        ModelId::new("arkhe", "seam-invalid-hash"),
        weights_file.path(),
    )
    .with_open_weight_bundle(OpenWeightBundleSpec {
        provenance: "hf://arkhe/open-weight@rev:deadbeef".to_string(),
        integrity_hash: "0".repeat(64),
        allowed_interface: AllowedInterface::AdvisoryOnly,
    });
    let err = match DaemonInferenceEngine::resolve(&invalid_hash_cfg) {
        Ok(_) => panic!("resolve() com integrity_hash nulo deve falhar fechado"),
        Err(err) => err,
    };
    match err {
        DaemonError::Cognition(msg) => {
            assert!(
                msg.contains("OpenWeightBundleSpec inválido") && msg.contains("integrity_hash"),
                "erro deve indicar integrity_hash inválido: {msg}"
            );
        }
        other => panic!("esperado DaemonError::Cognition, obtido: {other:?}"),
    }

    // 4. build_open_weight_bundle aplica AdvisoryOnly por padrão quando allowed_interface é omitido.
    let built = InferenceEngineConfig::build_open_weight_bundle(
        Some("hf://arkhe/open-weight@rev:deadbeef"),
        Some("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"),
        None,
    )
    .expect("build_open_weight_bundle válido deve suceder")
    .expect("bundle preenchido deve retornar Some");
    assert_eq!(built.allowed_interface, AllowedInterface::AdvisoryOnly);
}

#[test]
fn seam_advisory_only_request_with_tools_is_rejected_fail_closed() {
    let valid_sha256 =
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string();

    let advisory = OpenWeightBundleSpec {
        provenance: "hf://arkhe/daemon-planner@rev:advisory".to_string(),
        integrity_hash: valid_sha256.clone(),
        allowed_interface: AllowedInterface::AdvisoryOnly,
    };
    let readonly = OpenWeightBundleSpec {
        provenance: "hf://arkhe/daemon-planner@rev:readonly".to_string(),
        integrity_hash: valid_sha256.clone(),
        allowed_interface: AllowedInterface::ReadOnlyQuery,
    };
    let executable = OpenWeightBundleSpec {
        provenance: "hf://arkhe/daemon-planner@rev:tee".to_string(),
        integrity_hash: valid_sha256,
        allowed_interface: AllowedInterface::ExecutableWithTee,
    };

    // AdvisoryOnly e ReadOnlyQuery rejeitam request.tools com AdvisoryOnlyViolation.
    assert!(matches!(
        enforce_inference_request_agency(Some(&advisory), false, true),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));
    assert!(matches!(
        enforce_inference_request_agency(Some(&readonly), false, true),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));
    assert!(matches!(
        enforce_inference_request_agency(Some(&advisory), true, true),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));

    // Sem tools na requisição, AdvisoryOnly e ReadOnlyQuery passam quando tools_enabled=false.
    enforce_inference_request_agency(Some(&advisory), false, false)
        .expect("AdvisoryOnly sem tools deve ser aceito");
    enforce_inference_request_agency(Some(&readonly), false, false)
        .expect("ReadOnlyQuery sem tools deve ser aceito");

    // ExecutableWithTee só aceita request.tools quando tools_enabled=true.
    assert!(matches!(
        enforce_inference_request_agency(Some(&executable), false, true),
        Err(InferenceError::AdvisoryOnlyViolation(_))
    ));
    enforce_inference_request_agency(Some(&executable), true, true)
        .expect("ExecutableWithTee com tools_enabled=true deve permitir request.tools");
}
