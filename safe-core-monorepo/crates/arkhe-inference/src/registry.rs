use crate::error::InferenceError;
use crate::InferenceResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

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

/// Limiar de agência permitido para um modelo registrado.
///
/// Modelos *open-weight* são travados exclusivamente em [`AgencyThreshold::AdvisoryOnly`],
/// vedando qualquer efeito executável ou mediação via TEE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgencyThreshold {
    /// Apenas consultivo: saída nunca pode disparar efeitos executáveis.
    #[default]
    AdvisoryOnly,
    /// Execução condicionada aos portões completos do ActionGate.
    GatedExecution,
}

impl AgencyThreshold {
    /// Retorna `true` quando o limiar restringe o modelo ao modo `ADVISORY_ONLY`.
    pub const fn is_advisory_only(self) -> bool {
        matches!(self, Self::AdvisoryOnly)
    }

    /// Retorna `true` apenas quando efeitos executáveis são permitidos sob gate.
    pub const fn allows_effects(self) -> bool {
        matches!(self, Self::GatedExecution)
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
    /// Origem/proveniência obrigatória e auditável do artefato (URI, commit ou atestação).
    pub provenance: String,
    /// Digest SHA-256 (64 caracteres hexadecimais minúsculos não nulos) dos pesos/artefato.
    pub integrity_hash: String,
    /// Indica se o modelo é *open-weight* (travado exclusivamente em `ADVISORY_ONLY`).
    pub is_open_weight: bool,
    /// Limiar de agência permitido para este modelo.
    pub allowed_interface: AgencyThreshold,
}

fn validate_provenance(provenance: &str) -> InferenceResult<()> {
    let trimmed = provenance.trim();
    if trimmed.is_empty() {
        return Err(InferenceError::RegistryValidationFailed(
            "provenance obrigatório e não pode ser vazio".into(),
        ));
    }
    let lowered = trimmed.to_ascii_lowercase();
    if matches!(
        lowered.as_str(),
        "todo" | "tbd" | "n/a" | "none" | "unknown" | "placeholder"
    ) {
        return Err(InferenceError::RegistryValidationFailed(format!(
            "provenance placeholder inválido: '{trimmed}'"
        )));
    }
    Ok(())
}

fn validate_integrity_hash(integrity_hash: &str) -> InferenceResult<String> {
    let cleaned = integrity_hash.trim();
    let hex_part = cleaned.strip_prefix("0x").unwrap_or(cleaned);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(InferenceError::RegistryValidationFailed(
            "integrity_hash deve ser SHA-256 hexadecimal minúsculo de 64 caracteres".into(),
        ));
    }
    if hex_part.bytes().all(|b| b == b'0') {
        return Err(InferenceError::RegistryValidationFailed(
            "integrity_hash não pode ser nulo (todos zeros)".into(),
        ));
    }
    Ok(hex_part.to_string())
}

fn validate_open_weight_interface(
    is_open_weight: bool,
    allowed_interface: AgencyThreshold,
) -> InferenceResult<()> {
    if is_open_weight && !allowed_interface.is_advisory_only() {
        return Err(InferenceError::AdvisoryOnlyViolation(
            "modelos open-weight são travados exclusivamente em ADVISORY_ONLY (sem mediação TEE executável)"
                .into(),
        ));
    }
    Ok(())
}

impl ModelEntry {
    /// Valida em modo fail-closed `provenance`, `integrity_hash` e a trava `ADVISORY_ONLY`
    /// para modelos *open-weight*.
    pub fn validate(&self) -> InferenceResult<()> {
        validate_provenance(&self.provenance)?;
        validate_integrity_hash(&self.integrity_hash)?;
        validate_open_weight_interface(self.is_open_weight, self.allowed_interface)?;
        if self.allowed_interface.is_advisory_only() && self.capabilities.tools {
            return Err(InferenceError::AdvisoryOnlyViolation(
                "modelos em modo ADVISORY_ONLY não podem expor capacidade de tools/efeitos".into(),
            ));
        }
        Ok(())
    }
}

/// Verifica proveniência, limiar de agência (`ADVISORY_ONLY` obrigatório para *open-weight*)
/// e integridade SHA-256 do arquivo de pesos antes do carregamento por qualquer backend local.
pub fn verify_model_file_integrity(
    path: &Path,
    provenance: Option<&str>,
    integrity_hash: Option<&str>,
    is_open_weight: bool,
    allowed_interface: AgencyThreshold,
) -> InferenceResult<()> {
    let prov = provenance.ok_or_else(|| {
        InferenceError::LoadFailed(
            "provenance ausente: carregamento de modelo bloqueado (fail-closed)".into(),
        )
    })?;
    validate_provenance(prov).map_err(|e| InferenceError::LoadFailed(e.to_string()))?;

    let expected_raw = integrity_hash.ok_or_else(|| {
        InferenceError::LoadFailed(
            "integrity_hash ausente: carregamento de modelo bloqueado (fail-closed)".into(),
        )
    })?;
    let expected_hex = validate_integrity_hash(expected_raw)
        .map_err(|e| InferenceError::LoadFailed(e.to_string()))?;

    validate_open_weight_interface(is_open_weight, allowed_interface)?;

    if !path.exists() {
        return Err(InferenceError::LoadFailed(format!(
            "Not found: {}",
            path.display()
        )));
    }

    let mut file = File::open(path).map_err(|e| {
        InferenceError::LoadFailed(format!("Falha ao abrir '{}': {e}", path.display()))
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| {
            InferenceError::LoadFailed(format!("Falha ao ler '{}': {e}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual_hex = hex::encode(hasher.finalize());
    if actual_hex != expected_hex {
        return Err(InferenceError::LoadFailed(format!(
            "integrity_hash mismatch para '{}': esperado {expected_hex}, obtido {actual_hex}",
            path.display()
        )));
    }
    Ok(())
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

    /// Registra um modelo após validar `provenance`, `integrity_hash` e `allowed_interface` (fail-closed).
    pub fn register(&mut self, entry: ModelEntry) -> InferenceResult<()> {
        entry.validate()?;
        self.models.push(entry);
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
    use std::io::Write;
    use tempfile::NamedTempFile;

    const VALID_HASH: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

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
            provenance: "hf://meta-llama/Llama-3-8B@rev:deadbeef".into(),
            integrity_hash: VALID_HASH.into(),
            is_open_weight: true,
            allowed_interface: AgencyThreshold::AdvisoryOnly,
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
        reg.register(entry("llama", "3-8b", BackendType::Candle))
            .expect("valid open-weight ADVISORY_ONLY entry must register");
        reg.register(entry("mistral", "7b", BackendType::MistralRs))
            .expect("valid open-weight ADVISORY_ONLY entry must register");
        assert_eq!(reg.list().len(), 2);
        assert!(reg.get(&ModelId::new("llama", "3-8b")).is_some());
        assert!(reg.get(&ModelId::new("nope", "x")).is_none());
        let candle = reg.find_by_backend(BackendType::Candle);
        assert_eq!(candle.len(), 1);
        assert_eq!(candle[0].id.name(), "3-8b");
    }

    #[test]
    fn registry_rejects_missing_provenance_and_invalid_integrity_hash() {
        let mut reg = ModelRegistry::new();

        let mut no_prov = entry("llama", "no-prov", BackendType::Candle);
        no_prov.provenance = "   ".into();
        assert!(matches!(
            reg.register(no_prov),
            Err(InferenceError::RegistryValidationFailed(_))
        ));

        let mut zero_hash = entry("llama", "zero-hash", BackendType::Candle);
        zero_hash.integrity_hash = "0".repeat(64);
        assert!(matches!(
            reg.register(zero_hash),
            Err(InferenceError::RegistryValidationFailed(_))
        ));

        let mut short_hash = entry("llama", "short-hash", BackendType::Candle);
        short_hash.integrity_hash = "abcd".into();
        assert!(matches!(
            reg.register(short_hash),
            Err(InferenceError::RegistryValidationFailed(_))
        ));

        assert!(reg.list().is_empty());
    }

    #[test]
    fn registry_locks_open_weight_exclusively_to_advisory_only() {
        let mut reg = ModelRegistry::new();

        let mut open_weight_exec = entry("llama", "exec-attempt", BackendType::MistralRs);
        open_weight_exec.is_open_weight = true;
        open_weight_exec.allowed_interface = AgencyThreshold::GatedExecution;
        assert!(matches!(
            reg.register(open_weight_exec),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));

        let mut open_weight_tools = entry("llama", "tools-attempt", BackendType::MistralRs);
        open_weight_tools.capabilities.tools = true;
        assert!(matches!(
            reg.register(open_weight_tools),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));

        assert!(reg.list().is_empty());
    }

    #[test]
    fn verify_model_file_integrity_checks_hash_provenance_and_advisory_only() {
        let mut tmp = NamedTempFile::new().expect("create temp weights file");
        tmp.write_all(b"open-weight-gguf-payload").expect("write");
        let expected_hash = hex::encode(Sha256::digest(b"open-weight-gguf-payload"));

        // Valid open-weight bundle in ADVISORY_ONLY mode succeeds.
        verify_model_file_integrity(
            tmp.path(),
            Some("hf://arkhe/open-weight@sha256"),
            Some(&expected_hash),
            true,
            AgencyThreshold::AdvisoryOnly,
        )
        .expect("matching SHA-256 and ADVISORY_ONLY must succeed");

        // Tampered hash fails closed.
        assert!(matches!(
            verify_model_file_integrity(
                tmp.path(),
                Some("hf://arkhe/open-weight@sha256"),
                Some(VALID_HASH),
                true,
                AgencyThreshold::AdvisoryOnly,
            ),
            Err(InferenceError::LoadFailed(_))
        ));

        // Missing provenance fails closed.
        assert!(matches!(
            verify_model_file_integrity(
                tmp.path(),
                None,
                Some(&expected_hash),
                true,
                AgencyThreshold::AdvisoryOnly,
            ),
            Err(InferenceError::LoadFailed(_))
        ));

        // Open-weight attempting GatedExecution fails closed with AdvisoryOnlyViolation.
        assert!(matches!(
            verify_model_file_integrity(
                tmp.path(),
                Some("hf://arkhe/open-weight@sha256"),
                Some(&expected_hash),
                true,
                AgencyThreshold::GatedExecution,
            ),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
    }
}
