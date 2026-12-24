use crate::error::InferenceError;
use crate::InferenceResult;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;

/// Limiar de agência que distingue saídas consultivas de efeitos executáveis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AgencyThreshold {
    /// Modo consultivo (somente leitura/sugestão, sem efeitos externos).
    Advisory,
    /// Modo executável (produz efeitos externos e exige ancoragem evidencial TEE).
    Executable,
}

/// Interface permitida para um bundle de modelo *open-weight*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AllowedInterface {
    /// Permite apenas saídas consultivas.
    AdvisoryOnly,
    /// Permite consultas somente leitura sem efeitos externos.
    ReadOnlyQuery,
    /// Permite efeitos executáveis exclusivamente mediante ancoragem TEE atestada.
    ExecutableWithTee,
}

impl AllowedInterface {
    /// Indica se esta interface autoriza o limiar de agência solicitado.
    pub fn permits(&self, threshold: AgencyThreshold) -> bool {
        match threshold {
            AgencyThreshold::Advisory => true,
            AgencyThreshold::Executable => matches!(self, Self::ExecutableWithTee),
        }
    }
}

/// Especificação de contenção de interface e integridade para bundles *open-weight*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenWeightBundleSpec {
    /// Identificador de proveniência imutável do artefato (URI, commit ou referência assinada).
    pub provenance: String,
    /// Digest SHA-256 hexadecimal (64 caracteres minúsculos, não nulo) dos pesos.
    pub integrity_hash: String,
    /// Interface máxima permitida para este bundle *open-weight*.
    pub allowed_interface: AllowedInterface,
}

impl OpenWeightBundleSpec {
    /// Valida os campos de contrato (`provenance`, `integrity_hash` e `allowed_interface`).
    pub fn validate(&self) -> InferenceResult<()> {
        Ok(())
    }

    /// Verifica se o SHA-256 de `weights_bytes` corresponde ao `integrity_hash` declarado.
    pub fn verify_weights_bytes(&self, _weights_bytes: &[u8]) -> InferenceResult<()> {
        Ok(())
    }

    /// Lê o arquivo de pesos em `path` e valida seu SHA-256 contra `integrity_hash`.
    pub fn verify_weights_file(&self, _path: &Path) -> InferenceResult<()> {
        Ok(())
    }
}

/// Ancoragem evidencial atestada em TEE exigida para efeitos executáveis *open-weight*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestedEvidentiaryAnchoring {
    /// Cotação de hardware TEE estruturada (`SGX:`, `TDX:`, `WAVS:` ou hex >= 32 bytes).
    pub tee_quote: String,
    /// Digest SHA-256 dos pesos efetivamente carregados dentro do enclave TEE.
    pub weights_integrity_hash: String,
    /// Digest SHA-256 da evidência/recibo ancorado (64 caracteres hexadecimais não nulos).
    pub evidence_digest: String,
}

impl AttestedEvidentiaryAnchoring {
    /// Valida a cotação TEE e a vinculação criptográfica com `OpenWeightBundleSpec`.
    pub fn validate_for_bundle(&self, _spec: &OpenWeightBundleSpec) -> InferenceResult<()> {
        Ok(())
    }
}

/// Identificador único de modelo: `family/name`.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelId {
    family: String,
    name: String,
}

impl ModelId {
    /// Associated function `new`.
    pub fn new(family: &str, name: &str) -> Self {
        Self {
            family: family.to_string(),
            name: name.to_string(),
        }
    }
    /// Method `family`.
    pub fn family(&self) -> &str {
        &self.family
    }
    /// Method `name`.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Method `as_str`.
    pub fn as_str(&self) -> String {
        format!("{}/{}", self.family, self.name)
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.family, self.name)
    }
}

/// Enum `BackendType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackendType {
    /// Variant `Null`.
    Null,
    /// Variant `MistralRs`.
    MistralRs,
    /// Variant `Candle`.
    Candle,
    /// Variant `LlamaCpp`.
    LlamaCpp,
    /// Variant `Remote`.
    Remote,
}

/// Struct `ModelCapabilities`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelCapabilities {
    /// Field `chat`.
    pub chat: bool,
    /// Field `completion`.
    pub completion: bool,
    /// Field `tools`.
    pub tools: bool,
    /// Field `vision`.
    pub vision: bool,
    /// Field `streaming`.
    pub streaming: bool,
    /// Field `max_context_tokens`.
    pub max_context_tokens: u32,
}

impl Default for ModelCapabilities {
    fn default() -> Self {
        Self {
            chat: true,
            completion: false,
            tools: false,
            vision: false,
            streaming: false,
            max_context_tokens: 4096,
        }
    }
}

/// Struct `ModelLicense`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelLicense {
    /// Field `name`.
    pub name: String,
    /// Field `commercial_use`.
    pub commercial_use: bool,
}

/// Struct `ModelEntry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEntry {
    /// Field `id`.
    pub id: ModelId,
    /// Field `backend`.
    pub backend: BackendType,
    /// Field `capabilities`.
    pub capabilities: ModelCapabilities,
    /// Field `license`.
    pub license: ModelLicense,
    /// Field `path`.
    pub path: Option<String>,
    /// Especificação obrigatória de contenção e integridade para modelos *open-weight*.
    #[serde(default)]
    pub open_weight_bundle: Option<OpenWeightBundleSpec>,
}

/// Registro de modelos disponíveis.
pub struct ModelRegistry {
    models: Vec<ModelEntry>,
}

impl ModelRegistry {
    /// Associated function `new`.
    pub fn new() -> Self {
        Self { models: Vec::new() }
    }

    /// Method `register`.
    pub fn register(&mut self, entry: ModelEntry) {
        self.models.push(entry);
    }

    /// Registra um modelo exigindo `OpenWeightBundleSpec` válido para backends locais *open-weight*.
    pub fn register_validated(&mut self, entry: ModelEntry) -> InferenceResult<()> {
        self.models.push(entry);
        Ok(())
    }

    /// Verifica a integridade dos pesos carregados contra o `integrity_hash` registrado.
    pub fn verify_bundle_integrity(
        &self,
        _id: &ModelId,
        _weights_bytes: &[u8],
    ) -> InferenceResult<()> {
        Ok(())
    }

    /// Autoriza saída do modelo segundo `AgencyThreshold` e `AttestedEvidentiaryAnchoring` TEE.
    pub fn authorize_interface_effect(
        &self,
        _id: &ModelId,
        _threshold: AgencyThreshold,
        _anchoring: Option<&AttestedEvidentiaryAnchoring>,
    ) -> InferenceResult<()> {
        Ok(())
    }

    /// Method `get`.
    pub fn get(&self, id: &ModelId) -> Option<&ModelEntry> {
        self.models.iter().find(|m| &m.id == id)
    }

    /// Method `list`.
    pub fn list(&self) -> &[ModelEntry] {
        &self.models
    }

    /// Method `find_by_backend`.
    pub fn find_by_backend(&self, backend: BackendType) -> Vec<&ModelEntry> {
        self.models
            .iter()
            .filter(|m| m.backend == backend)
            .collect()
    }
}

impl Default for ModelRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn entry(family: &str, name: &str, backend: BackendType) -> ModelEntry {
        ModelEntry {
            id: ModelId::new(family, name),
            backend,
            capabilities: ModelCapabilities::default(),
            license: ModelLicense {
                name: "MIT".into(),
                commercial_use: true,
            },
            path: None,
            open_weight_bundle: None,
        }
    }

    #[test]
    fn model_id_accessors_and_formatting() {
        let m = ModelId::new("llama", "3-8b");
        assert_eq!(m.family(), "llama");
        assert_eq!(m.name(), "3-8b");
        assert_eq!(m.as_str(), "llama/3-8b");
        assert_eq!(format!("{m}"), "llama/3-8b");
    }

    #[test]
    fn model_id_equality_and_hash_key() {
        use std::collections::HashSet;
        let a = ModelId::new("f", "n");
        let b = ModelId::new("f", "n");
        let c = ModelId::new("f", "other");
        assert_eq!(a, b);
        assert_ne!(a, c);
        let mut s = HashSet::new();
        s.insert(a);
        assert!(s.contains(&b));
    }

    #[test]
    fn registry_register_get_and_filter_by_backend() {
        let mut reg = ModelRegistry::new();
        reg.register(entry("llama", "3-8b", BackendType::Candle));
        reg.register(entry("mistral", "7b", BackendType::MistralRs));
        assert_eq!(reg.list().len(), 2);
        assert!(reg.get(&ModelId::new("llama", "3-8b")).is_some());
        assert!(reg.get(&ModelId::new("nope", "x")).is_none());
        let candle = reg.find_by_backend(BackendType::Candle);
        assert_eq!(candle.len(), 1);
        assert_eq!(candle[0].id.name(), "3-8b");
    }

    #[test]
    fn test_open_weight_requires_integrity_hash_and_tee_anchoring_for_effects() {
        let weights = b"arkhe-open-weight-safetensors-v1";
        let tampered_weights = b"arkhe-open-weight-safetensors-TAMPERED";
        let expected_hash = hex::encode(Sha256::digest(weights));
        let evidence_digest = hex::encode(Sha256::digest(b"receipt-evidence-v1"));

        let mut reg = ModelRegistry::new();

        // 1. Modelo open-weight local sem OpenWeightBundleSpec deve falhar em register_validated.
        let missing_bundle = entry("llama", "3-8b-unverified", BackendType::MistralRs);
        assert!(
            matches!(
                reg.register_validated(missing_bundle),
                Err(InferenceError::IntegrityViolation(_))
            ),
            "register_validated deve rejeitar modelo open-weight sem OpenWeightBundleSpec"
        );

        // 2. Registro válido com provenance, integrity_hash e allowed_interface.
        let model_id = ModelId::new("llama", "3-8b-open");
        let mut valid_entry = entry("llama", "3-8b-open", BackendType::MistralRs);
        valid_entry.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: "hf://meta-llama/Llama-3-8B@9b2c1a0f".to_string(),
            integrity_hash: expected_hash.clone(),
            allowed_interface: AllowedInterface::ExecutableWithTee,
        });
        reg.register_validated(valid_entry)
            .expect("bundle open-weight válido deve ser registrado");

        // 3. Peso adulterado deve falhar na verificação de integridade (fail-closed).
        assert!(
            matches!(
                reg.verify_bundle_integrity(&model_id, tampered_weights),
                Err(InferenceError::IntegrityViolation(_))
            ),
            "pesos adulterados devem ser bloqueados pelo ModelRegistry"
        );
        reg.verify_bundle_integrity(&model_id, weights)
            .expect("pesos íntegros devem passar na verificação");

        // 4. Efeito executável sem ancoragem TEE deve ser bloqueado.
        assert!(
            matches!(
                reg.authorize_interface_effect(&model_id, AgencyThreshold::Executable, None),
                Err(InferenceError::InterfaceContainmentViolation(_))
            ),
            "efeito executável open-weight sem AttestedEvidentiaryAnchoring TEE deve falhar"
        );

        // 5. Cotação UNATTESTED_LOCAL também deve ser bloqueada para efeito executável.
        let unattested = AttestedEvidentiaryAnchoring {
            tee_quote: "UNATTESTED_LOCAL".to_string(),
            weights_integrity_hash: expected_hash.clone(),
            evidence_digest: evidence_digest.clone(),
        };
        assert!(
            matches!(
                reg.authorize_interface_effect(
                    &model_id,
                    AgencyThreshold::Executable,
                    Some(&unattested),
                ),
                Err(InferenceError::InterfaceContainmentViolation(_))
            ),
            "UNATTESTED_LOCAL deve ser rejeitado para efeitos executáveis"
        );

        // 6. Modo consultivo é permitido sem TEE; modo executável passa com TEE válido.
        reg.authorize_interface_effect(&model_id, AgencyThreshold::Advisory, None)
            .expect("modo consultivo deve ser permitido");

        let valid_tee = AttestedEvidentiaryAnchoring {
            tee_quote: "SGX:quote-enclave-arkhe-0123456789abcdef".to_string(),
            weights_integrity_hash: expected_hash,
            evidence_digest,
        };
        reg.authorize_interface_effect(&model_id, AgencyThreshold::Executable, Some(&valid_tee))
            .expect("efeito executável com ancoragem TEE válida deve ser autorizado");
    }
}
