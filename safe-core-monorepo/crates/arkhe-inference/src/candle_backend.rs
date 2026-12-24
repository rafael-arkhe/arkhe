#![cfg(feature = "candle-backend")]

use crate::*;
use async_trait::async_trait;
use std::path::PathBuf;
use tracing::warn;

pub struct CandleEngine {
    model_id: ModelId,
    path: PathBuf,
    loaded: bool,
    provenance: Option<String>,
    integrity_hash: Option<String>,
    is_open_weight: bool,
    allowed_interface: AgencyThreshold,
}

impl CandleEngine {
    pub fn new(model_id: ModelId, path: PathBuf) -> Self {
        Self {
            model_id,
            path,
            loaded: false,
            provenance: None,
            integrity_hash: None,
            is_open_weight: true,
            allowed_interface: AgencyThreshold::AdvisoryOnly,
        }
    }

    pub fn with_bundle_verification(
        mut self,
        provenance: String,
        integrity_hash: String,
        is_open_weight: bool,
        allowed_interface: AgencyThreshold,
    ) -> Self {
        self.provenance = Some(provenance);
        self.integrity_hash = Some(integrity_hash);
        self.is_open_weight = is_open_weight;
        self.allowed_interface = allowed_interface;
        self
    }

    pub fn from_registry_entry(entry: &ModelEntry) -> InferenceResult<Self> {
        entry.validate()?;
        let path = entry.path.clone().ok_or_else(|| {
            InferenceError::LoadFailed("ModelEntry sem path configurado para CandleEngine".into())
        })?;
        Ok(
            Self::new(entry.id.clone(), PathBuf::from(path)).with_bundle_verification(
                entry.provenance.clone(),
                entry.integrity_hash.clone(),
                entry.is_open_weight,
                entry.allowed_interface,
            ),
        )
    }

    pub async fn load(&mut self) -> InferenceResult<()> {
        if self.loaded {
            return Ok(());
        }
        verify_model_file_integrity(
            &self.path,
            self.provenance.as_deref(),
            self.integrity_hash.as_deref(),
            self.is_open_weight,
            self.allowed_interface,
        )?;
        // ✅ M2: usa candle_transformers::models::gemma, não quantized_gemma3
        warn!("Candle backend is a stub — integrate candle-transformers::models::gemma here");
        self.loaded = true;
        Ok(())
    }
}

#[async_trait]
impl InferenceEngine for CandleEngine {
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
            "Candle stub — implement with candle-transformers".into(),
        ))
    }
    fn is_ready(&self) -> bool {
        self.loaded
    }
}
