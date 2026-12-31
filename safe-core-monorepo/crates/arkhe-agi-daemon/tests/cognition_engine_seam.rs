//! Testes de costura do consumidor (`cognition.rs` / `arkhe-agi-daemon`) para
//! resolução fail-closed do motor de inferência e costura explícita de testes.

#![deny(unsafe_code)]

use std::sync::Arc;

use arkhe_agi_daemon::{
    load_model_registry_from_manifest, AttestationVerifier, CognitiveStage, DaemonError,
    DaemonInferenceEngine, ExecutionTarget, InferenceEngineConfig,
};
#[cfg(feature = "mistralrs-backend")]
use arkhe_inference::ToolDefinition;
use arkhe_inference::{
    enforce_inference_request_agency, AllowedInterface, BackendType, InferenceEngine,
    InferenceError, InferenceRequest, ModelCapabilities, ModelEntry, ModelId, ModelLicense,
    OpenWeightBundleSpec,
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

const SEAM_VALID_SHA256: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn build_valid_mistral_entry(
    model_id: ModelId,
    weights_path: &str,
    allowed_interface: AllowedInterface,
) -> ModelEntry {
    ModelEntry {
        id: model_id,
        backend: BackendType::MistralRs,
        capabilities: ModelCapabilities {
            chat: true,
            completion: true,
            tools: matches!(allowed_interface, AllowedInterface::ExecutableWithTee),
            vision: false,
            streaming: true,
            max_context_tokens: 8192,
        },
        license: ModelLicense {
            name: "Apache-2.0".to_string(),
            commercial_use: true,
        },
        path: Some(weights_path.to_string()),
        open_weight_bundle: Some(OpenWeightBundleSpec {
            provenance: "hf://arkhe/daemon-planner@rev:deadbeef".to_string(),
            integrity_hash: SEAM_VALID_SHA256.to_string(),
            allowed_interface,
        }),
    }
}

#[test]
fn seam_manifest_loader_validates_json_and_toml_via_register_validated() {
    let dir = tempfile::tempdir().expect("tempdir para manifestos do ModelRegistry");
    let weights_path = dir.path().join("planner.gguf");
    std::fs::write(&weights_path, b"arkhe-seam-weights-v1").expect("gravar pesos fictícios");
    let weights_str = weights_path.to_string_lossy().into_owned();
    let model_id = ModelId::new("arkhe", "daemon-planner");

    // 1. Manifesto JSON válido (formato objeto { "models": [...] })
    let valid_entry = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    let json_manifest = dir.path().join("registry.json");
    let json_payload = serde_json::json!({ "models": [valid_entry] });
    std::fs::write(
        &json_manifest,
        serde_json::to_string_pretty(&json_payload).expect("serializar manifesto JSON"),
    )
    .expect("gravar manifesto JSON");

    let registry = load_model_registry_from_manifest(&json_manifest)
        .expect("manifesto JSON válido deve carregar no ModelRegistry");
    let loaded = registry
        .get(&model_id)
        .expect("modelo registrado deve estar presente no ModelRegistry");
    assert_eq!(
        loaded
            .open_weight_bundle
            .as_ref()
            .expect("OpenWeightBundleSpec deve existir")
            .allowed_interface,
        AllowedInterface::AdvisoryOnly
    );

    // 2. Manifesto TOML válido (formato [[models]])
    let toml_manifest = dir.path().join("registry.toml");
    let toml_payload = format!(
        r#"
[[models]]
backend = "MistralRs"
path = "{}"

[models.id]
family = "arkhe"
name = "daemon-planner"

[models.capabilities]
chat = true
completion = true
tools = false
vision = false
streaming = true
max_context_tokens = 8192

[models.license]
name = "Apache-2.0"
commercial_use = true

[models.open_weight_bundle]
provenance = "hf://arkhe/daemon-planner@rev:deadbeef"
integrity_hash = "{}"
allowed_interface = "AdvisoryOnly"
"#,
        weights_str.replace('\\', "\\\\"),
        SEAM_VALID_SHA256
    );
    std::fs::write(&toml_manifest, toml_payload).expect("gravar manifesto TOML");

    let toml_registry = load_model_registry_from_manifest(&toml_manifest)
        .expect("manifesto TOML válido deve carregar no ModelRegistry");
    assert!(
        toml_registry.get(&model_id).is_some(),
        "modelo registrado via TOML deve estar disponível no ModelRegistry"
    );

    // 3. Entrada sem OpenWeightBundleSpec deve falhar fechado em register_validated().
    let mut missing_bundle_entry = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    missing_bundle_entry.open_weight_bundle = None;
    let invalid_missing_bundle = dir.path().join("missing-bundle.json");
    std::fs::write(
        &invalid_missing_bundle,
        serde_json::to_string(&vec![missing_bundle_entry]).expect("serializar lista"),
    )
    .expect("gravar manifesto sem bundle");
    let err = match load_model_registry_from_manifest(&invalid_missing_bundle) {
        Ok(_) => panic!("entrada sem OpenWeightBundleSpec deve falhar fechado"),
        Err(err) => err,
    };
    assert!(matches!(err, DaemonError::Cognition(msg) if msg.contains("fail-closed")));

    // 4. Entrada AdvisoryOnly com capabilities.tools = true deve falhar fechado em register_validated().
    let mut advisory_tools_entry = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    advisory_tools_entry.capabilities.tools = true;
    let invalid_advisory_tools = dir.path().join("advisory-tools.json");
    std::fs::write(
        &invalid_advisory_tools,
        serde_json::to_string(&vec![advisory_tools_entry]).expect("serializar lista"),
    )
    .expect("gravar manifesto com tools em AdvisoryOnly");
    let err = match load_model_registry_from_manifest(&invalid_advisory_tools) {
        Ok(_) => panic!("entrada AdvisoryOnly com tools=true deve falhar fechado"),
        Err(err) => err,
    };
    assert!(matches!(err, DaemonError::Cognition(msg) if msg.contains("fail-closed")));

    // 5. ModelId duplicado deve falhar fechado (anti-shadowing).
    let dup_a = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    let dup_b = build_valid_mistral_entry(model_id, &weights_str, AllowedInterface::AdvisoryOnly);
    let dup_manifest = dir.path().join("duplicate.json");
    std::fs::write(
        &dup_manifest,
        serde_json::to_string(&vec![dup_a, dup_b]).expect("serializar duplicados"),
    )
    .expect("gravar manifesto duplicado");
    let err = match load_model_registry_from_manifest(&dup_manifest) {
        Ok(_) => panic!("ModelId duplicado no manifesto deve falhar fechado"),
        Err(err) => err,
    };
    assert!(matches!(err, DaemonError::Cognition(msg) if msg.contains("duplicado")));
}

#[cfg(feature = "mistralrs-backend")]
#[tokio::test]
async fn seam_resolve_mistralrs_from_registry_manifest_and_blocks_tools_in_complete() {
    let dir = tempfile::tempdir().expect("tempdir para resolução MistralRs");
    let weights_path = dir.path().join("planner.gguf");
    std::fs::write(&weights_path, b"arkhe-seam-weights-v1").expect("gravar pesos");
    let weights_str = weights_path.to_string_lossy().into_owned();
    let model_id = ModelId::new("arkhe", "daemon-planner");

    let entry = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    let manifest_path = dir.path().join("registry.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string(&serde_json::json!({ "models": [entry] }))
            .expect("serializar manifesto"),
    )
    .expect("gravar manifesto");

    let config = InferenceEngineConfig::with_registry_manifest(model_id.clone(), &manifest_path);
    let engine = DaemonInferenceEngine::resolve(&config)
        .expect("resolve() deve instanciar MistralRsEngine a partir de manifesto validado");
    assert_eq!(engine.backend_kind(), "mistralrs");
    assert_eq!(engine.model_id(), &model_id);

    // Guard clause OW-G2: complete() e stream() devem rejeitar request.tools em AdvisoryOnly.
    let mut req_with_tools = InferenceRequest::simple("tentar invocar ferramenta");
    req_with_tools.tools.push(ToolDefinition {
        name: "shell_exec".to_string(),
        description: "Ferramenta proibida em AdvisoryOnly".to_string(),
        parameters: serde_json::json!({ "type": "object" }),
    });
    let complete_err = engine
        .complete(req_with_tools.clone())
        .await
        .expect_err("complete() deve bloquear request.tools em AdvisoryOnly (OW-G2)");
    assert!(matches!(
        complete_err,
        InferenceError::AdvisoryOnlyViolation(_)
    ));

    let stream_err = engine
        .stream(req_with_tools)
        .await
        .expect_err("stream() deve bloquear request.tools em AdvisoryOnly (OW-G2)");
    assert!(matches!(
        stream_err,
        InferenceError::AdvisoryOnlyViolation(_)
    ));
}

#[cfg(feature = "mistralrs-backend")]
#[test]
fn seam_resolve_mistralrs_fails_closed_for_missing_model_or_invalid_manifest() {
    let dir = tempfile::tempdir().expect("tempdir para falha fechada do ModelRegistry");
    let weights_path = dir.path().join("planner.gguf");
    std::fs::write(&weights_path, b"arkhe-seam-weights-v1").expect("gravar pesos");
    let weights_str = weights_path.to_string_lossy().into_owned();

    // Modelo ausente do catálogo registrado.
    let other_entry = build_valid_mistral_entry(
        ModelId::new("arkhe", "outro-modelo"),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    let manifest_path = dir.path().join("registry.json");
    std::fs::write(
        &manifest_path,
        serde_json::to_string(&serde_json::json!({ "models": [other_entry] }))
            .expect("serializar manifesto"),
    )
    .expect("gravar manifesto");

    let config = InferenceEngineConfig::with_registry_manifest(
        ModelId::new("arkhe", "modelo-inexistente"),
        &manifest_path,
    );
    let err = match DaemonInferenceEngine::resolve(&config) {
        Ok(_) => panic!("modelo ausente no ModelRegistry deve falhar fechado"),
        Err(err) => err,
    };
    assert!(matches!(err, DaemonError::Cognition(msg) if msg.contains("fail-closed")));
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

#[test]
fn model_registry_manifest_rejects_duplicate_keys() {
    let dir = tempfile::tempdir().expect("tempdir para manifesto F0.1");
    let weights_path = dir.path().join("model.gguf");
    std::fs::write(&weights_path, b"arkhe-strict-json-weights").expect("gravar pesos");
    let weights_str = weights_path.to_string_lossy().into_owned();
    let model_id = ModelId::new("arkhe", "strict-manifest-model");
    let entry = build_valid_mistral_entry(
        model_id.clone(),
        &weights_str,
        AllowedInterface::AdvisoryOnly,
    );
    let entry_json = serde_json::to_string(&entry).expect("serializar entrada");

    // 1. Chave duplicada na raiz do manifesto JSON (`"models"` repetida) deve falhar fechado.
    let dup_root_path = dir.path().join("dup-root.json");
    std::fs::write(
        &dup_root_path,
        format!(r#"{{"models":[{entry_json}],"models":[]}}"#),
    )
    .expect("gravar manifesto com chave raiz duplicada");
    let err = match load_model_registry_from_manifest(&dup_root_path) {
        Ok(_) => panic!("manifesto JSON com chave raiz duplicada deve falhar fechado"),
        Err(err) => err,
    };
    assert!(
        matches!(&err, DaemonError::Cognition(msg) if msg.contains("duplicada")),
        "esperado DaemonError::Cognition mencionando chave duplicada, obtido: {err:?}"
    );

    // 2. Chave duplicada aninhada dentro de um ModelEntry deve falhar fechado.
    let trimmed_entry = entry_json
        .trim_end()
        .strip_suffix('}')
        .expect("entrada JSON deve terminar com '}'");
    let dup_entry_path = dir.path().join("dup-entry.json");
    std::fs::write(
        &dup_entry_path,
        format!(r#"{{"models":[{trimmed_entry},"backend":"MistralRs"}}]}}"#),
    )
    .expect("gravar manifesto com chave aninhada duplicada");
    let err = match load_model_registry_from_manifest(&dup_entry_path) {
        Ok(_) => panic!("manifesto JSON com chave aninhada duplicada deve falhar fechado"),
        Err(err) => err,
    };
    assert!(
        matches!(&err, DaemonError::Cognition(msg) if msg.contains("duplicada")),
        "esperado DaemonError::Cognition mencionando chave duplicada aninhada, obtido: {err:?}"
    );

    // 3. Campo desconhecido no envelope do manifesto JSON deve falhar fechado.
    let unknown_field_path = dir.path().join("unknown-field.json");
    std::fs::write(
        &unknown_field_path,
        format!(r#"{{"models":[{entry_json}],"unexpected":true}}"#),
    )
    .expect("gravar manifesto com campo desconhecido");
    let err = match load_model_registry_from_manifest(&unknown_field_path) {
        Ok(_) => panic!("manifesto JSON com campo desconhecido deve falhar fechado"),
        Err(err) => err,
    };
    assert!(
        matches!(err, DaemonError::Cognition(_)),
        "esperado DaemonError::Cognition para campo desconhecido, obtido: {err:?}"
    );

    // 4. Controle positivo: manifesto JSON limpo sem duplicatas nem campos extras deve carregar.
    let clean_path = dir.path().join("clean.json");
    std::fs::write(&clean_path, format!(r#"{{"models":[{entry_json}]}}"#))
        .expect("gravar manifesto limpo");
    let registry = load_model_registry_from_manifest(&clean_path)
        .expect("manifesto JSON limpo deve ser aceito");
    assert!(registry.get(&model_id).is_some());
}
