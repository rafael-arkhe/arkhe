#![cfg(feature = "gguf-backend")]

use crate::*;
use async_trait::async_trait;
use std::path::PathBuf;
use tracing::warn;

pub struct GGUFEngine {
    model_id: ModelId,
    path: PathBuf,
    loaded: bool,
    open_weight_bundle: Option<OpenWeightBundleSpec>,
}

impl GGUFEngine {
    pub fn new(model_id: ModelId, path: PathBuf) -> Self {
        Self {
            model_id,
            path,
            loaded: false,
            open_weight_bundle: None,
        }
    }

    /// Vincula a especificação canônica `OpenWeightBundleSpec` para verificação fail-closed em `load()`.
    pub fn with_open_weight_bundle(mut self, bundle: OpenWeightBundleSpec) -> Self {
        self.open_weight_bundle = Some(bundle);
        self
    }

    pub fn from_registry_entry(entry: &ModelEntry) -> InferenceResult<Self> {
        entry.validate()?;
        let path = entry.path.clone().ok_or_else(|| {
            InferenceError::LoadFailed("ModelEntry sem path configurado para GGUFEngine".into())
        })?;
        let bundle = entry.open_weight_bundle.clone().ok_or_else(|| {
            InferenceError::IntegrityViolation(
                "ModelEntry sem OpenWeightBundleSpec para GGUFEngine".into(),
            )
        })?;
        Ok(Self::new(entry.id.clone(), PathBuf::from(path)).with_open_weight_bundle(bundle))
    }

    pub async fn load(&mut self) -> InferenceResult<()> {
        if self.loaded {
            return Ok(());
        }
        verify_open_weight_bundle_on_load(&self.path, self.open_weight_bundle.as_ref(), false)?;
        warn!("GGUF backend is a stub — integrate llama-cpp-2 API here");
        self.loaded = true;
        Ok(())
    }
}

#[async_trait]
impl InferenceEngine for GGUFEngine {
    fn model_id(&self) -> &ModelId {
        &self.model_id
    }
    async fn complete(&self, _req: InferenceRequest) -> InferenceResult<InferenceResponse> {
        if !self.loaded {
            return Err(InferenceError::NotReady {
                model_id: self.model_id.clone(),
            });
        }
        Err(InferenceError::Internal(
            "GGUF stub — implement with llama-cpp-2".into(),
        ))
    }
    fn is_ready(&self) -> bool {
        self.loaded
    }
}
