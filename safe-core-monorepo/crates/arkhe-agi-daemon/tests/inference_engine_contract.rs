//! Suíte parametrizada de contrato para [`InferenceEngine`] em `arkhe-agi-daemon`.
//!
//! Valida:
//! - o contrato de inferência pronta (`model_id`, `is_ready`, `max_context_tokens`,
//!   `complete` e `stream`) contra [`NullEngine`] (e [`MistralRsEngine`] quando
//!   compilado com `--features mistralrs-backend` e `ARKHE_TEST_MISTRALRS_MODEL_PATH`);
//! - o contrato determinístico fail-closed quando o backend ou os pesos do modelo
//!   estão ausentes ou indisponíveis.

#![deny(unsafe_code)]
#![allow(unexpected_cfgs)]

use arkhe_inference::{
    FinishReason, InferenceEngine, InferenceError, InferenceRequest, InferenceResponse,
    InferenceResult, ModelId, NullEngine, StreamChunk,
};
use async_trait::async_trait;
use tokio::sync::mpsc;

/// Motor determinístico fail-closed usado pelo contrato quando nenhum backend real
/// ou arquivo de pesos está disponível.
struct UnconfiguredFailClosedEngine {
    model_id: ModelId,
    reason: String,
}

impl UnconfiguredFailClosedEngine {
    fn new(model_id: ModelId, reason: impl Into<String>) -> Self {
        Self {
            model_id,
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl InferenceEngine for UnconfiguredFailClosedEngine {
    fn model_id(&self) -> &ModelId {
        &self.model_id
    }

    async fn complete(&self, _request: InferenceRequest) -> InferenceResult<InferenceResponse> {
        Err(InferenceError::BackendNotAvailable(
            self.reason.clone(),
            "mistralrs-backend".to_string(),
        ))
    }

    async fn stream(
        &self,
        _request: InferenceRequest,
    ) -> InferenceResult<mpsc::Receiver<StreamChunk>> {
        Err(InferenceError::BackendNotAvailable(
            self.reason.clone(),
            "mistralrs-backend".to_string(),
        ))
    }

    fn is_ready(&self) -> bool {
        false
    }

    fn max_context_tokens(&self) -> u32 {
        0
    }
}

fn sample_request() -> InferenceRequest {
    InferenceRequest::with_system(
        "Você é o planejador cognitivo canônico do Arkhe.",
        "Resuma o objetivo de verificação formal em uma frase.",
    )
}

/// Contrato parametrizado para qualquer [`InferenceEngine`] pronto para inferência.
async fn run_ready_inference_engine_contract<E: InferenceEngine>(
    engine: &E,
    expected_model_id: &ModelId,
) {
    assert_eq!(engine.model_id(), expected_model_id);
    assert!(
        engine.is_ready(),
        "motor pronto deve reportar is_ready() == true"
    );
    assert!(
        engine.max_context_tokens() > 0,
        "motor pronto deve reportar max_context_tokens() > 0"
    );

    let response = engine
        .complete(sample_request())
        .await
        .expect("complete() deve suceder em motor pronto");
    assert!(
        !response.content.trim().is_empty(),
        "resposta de complete() não pode ser vazia"
    );
    assert_eq!(response.finish_reason, FinishReason::Stop);
    assert!(
        response.usage.total_tokens > 0,
        "contagem total de tokens deve ser positiva"
    );

    let mut rx = engine
        .stream(sample_request())
        .await
        .expect("stream() deve suceder em motor pronto");
    let mut chunks = Vec::new();
    while let Some(chunk) = rx.recv().await {
        chunks.push(chunk);
    }
    assert!(
        !chunks.is_empty(),
        "stream() deve emitir ao menos um StreamChunk"
    );
    assert!(
        chunks.last().and_then(|c| c.finish_reason).is_some(),
        "último StreamChunk deve conter finish_reason preenchido"
    );
}

/// Contrato parametrizado para qualquer [`InferenceEngine`] em modo fail-closed
/// (backend não compilado ou pesos indisponíveis).
async fn run_fail_closed_inference_engine_contract<E: InferenceEngine>(
    engine: &E,
    expected_model_id: &ModelId,
) {
    assert_eq!(engine.model_id(), expected_model_id);
    assert!(
        !engine.is_ready(),
        "motor indisponível/fail-closed deve reportar is_ready() == false"
    );

    let complete_err = engine
        .complete(sample_request())
        .await
        .expect_err("complete() deve falhar fechado quando backend/pesos estão indisponíveis");
    assert!(
        matches!(
            complete_err,
            InferenceError::BackendNotAvailable(_, _)
                | InferenceError::LoadFailed(_)
                | InferenceError::ModelNotFound(_)
                | InferenceError::NotReady { .. }
        ),
        "erro de complete() deve ser fail-closed determinístico, obtido: {complete_err:?}"
    );

    let stream_err = engine
        .stream(sample_request())
        .await
        .expect_err("stream() deve falhar fechado quando backend/pesos estão indisponíveis");
    assert!(
        matches!(
            stream_err,
            InferenceError::BackendNotAvailable(_, _)
                | InferenceError::LoadFailed(_)
                | InferenceError::ModelNotFound(_)
                | InferenceError::NotReady { .. }
        ),
        "erro de stream() deve ser fail-closed determinístico, obtido: {stream_err:?}"
    );
}

#[tokio::test]
async fn contract_null_engine_satisfies_ready_contract() {
    let model_id = ModelId::new("arkhe", "contract-null");
    let engine = NullEngine::new(model_id.clone());
    run_ready_inference_engine_contract(&engine, &model_id).await;
}

#[tokio::test]
async fn contract_fail_closed_engine_rejects_complete_and_stream() {
    let model_id = ModelId::new("arkhe", "contract-fail-closed");
    let engine = UnconfiguredFailClosedEngine::new(
        model_id.clone(),
        "motor de inferência real indisponível (fail-closed)",
    );
    run_fail_closed_inference_engine_contract(&engine, &model_id).await;
}

#[cfg(feature = "mistralrs-backend")]
#[tokio::test]
async fn contract_mistralrs_engine_missing_weights_fails_closed() {
    use arkhe_inference::mistralrs_backend::MistralRsEngine;
    use arkhe_inference::{
        AllowedInterface, BackendType, ModelCapabilities, ModelEntry, ModelLicense,
        OpenWeightBundleSpec,
    };

    let model_id = ModelId::new("arkhe", "contract-mistralrs-missing");
    let missing_path = "/nonexistent/arkhe-missing-weights.gguf".to_string();
    let missing_entry = ModelEntry {
        id: model_id.clone(),
        backend: BackendType::MistralRs,
        capabilities: ModelCapabilities::default(),
        license: ModelLicense {
            name: "MIT".to_string(),
            commercial_use: true,
        },
        path: Some(missing_path),
        open_weight_bundle: Some(OpenWeightBundleSpec {
            provenance: "hf://arkhe/contract-mistralrs-missing@rev:deadbeef".to_string(),
            integrity_hash: "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
                .to_string(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        }),
    };
    let engine = MistralRsEngine::from_registry_entry(&missing_entry)
        .expect("ModelEntry válido deve construir MistralRsEngine antes de load()");
    run_fail_closed_inference_engine_contract(&engine, &model_id).await;

    if let Ok(weights_path) = std::env::var("ARKHE_TEST_MISTRALRS_MODEL_PATH") {
        if !weights_path.trim().is_empty() {
            if let Ok(expected_sha256) = std::env::var("ARKHE_TEST_MISTRALRS_MODEL_SHA256") {
                let real_id = ModelId::new("arkhe", "contract-mistralrs-real");
                let real_entry = ModelEntry {
                    id: real_id.clone(),
                    backend: BackendType::MistralRs,
                    capabilities: ModelCapabilities::default(),
                    license: ModelLicense {
                        name: "MIT".to_string(),
                        commercial_use: true,
                    },
                    path: Some(weights_path),
                    open_weight_bundle: Some(OpenWeightBundleSpec {
                        provenance: "local://arkhe-test-mistralrs@verified".to_string(),
                        integrity_hash: expected_sha256,
                        allowed_interface: AllowedInterface::AdvisoryOnly,
                    }),
                };
                let real_engine = MistralRsEngine::from_registry_entry(&real_entry)
                    .expect("ModelEntry real válido deve construir MistralRsEngine");
                real_engine.load().await.expect(
                    "carregamento de pesos reais configurados em ARKHE_TEST_MISTRALRS_MODEL_PATH",
                );
                run_ready_inference_engine_contract(&real_engine, &real_id).await;
            }
        }
    }
}
