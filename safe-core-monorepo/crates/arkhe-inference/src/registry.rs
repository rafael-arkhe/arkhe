use crate::error::InferenceError;
use crate::InferenceResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

const FORBIDDEN_PLACEHOLDERS: &[&str] = &[
    "todo",
    "tbd",
    "n/a",
    "none",
    "unknown",
    "placeholder",
    "dummy",
    "mock",
    "changeme",
];
const TEE_QUOTE_PREFIXES: &[&str] = &["SGX:", "TDX:", "WAVS:"];
const UNATTESTED_LOCAL_QUOTE: &str = "UNATTESTED_LOCAL";

fn is_valid_non_zero_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        && value.bytes().any(|b| b != b'0')
}

fn is_forbidden_placeholder(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    FORBIDDEN_PLACEHOLDERS.contains(&lower.as_str())
}

fn is_valid_tee_quote(raw: &str) -> bool {
    let quote = raw.trim();
    if quote.is_empty() || quote.eq_ignore_ascii_case(UNATTESTED_LOCAL_QUOTE) {
        return false;
    }
    for prefix in TEE_QUOTE_PREFIXES {
        if let Some(rest) = quote.strip_prefix(prefix) {
            if rest.trim().len() >= 8 {
                return true;
            }
        }
    }
    if let Some(hex_body) = quote
        .strip_prefix("0x")
        .or_else(|| quote.strip_prefix("0X"))
    {
        return hex_body.len() >= 64
            && hex_body.len().is_multiple_of(2)
            && hex_body.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Limiar de agência que distingue saídas consultivas de efeitos executáveis.
///
/// Modelos *open-weight* no registro são travados em [`AgencyThreshold::AdvisoryOnly`]
/// por padrão; efeitos executáveis exigem portões completos do ActionGate e ancoragem TEE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgencyThreshold {
    /// Apenas consultivo (somente leitura/sugestão, sem efeitos externos).
    #[default]
    #[serde(alias = "Advisory")]
    AdvisoryOnly,
    /// Execução condicionada aos portões completos do ActionGate / ancoragem evidencial TEE.
    #[serde(alias = "Executable")]
    GatedExecution,
}

#[allow(non_upper_case_globals)]
impl AgencyThreshold {
    /// Alias de compatibilidade para [`AgencyThreshold::AdvisoryOnly`].
    pub const Advisory: Self = Self::AdvisoryOnly;
    /// Alias de compatibilidade para [`AgencyThreshold::GatedExecution`].
    pub const Executable: Self = Self::GatedExecution;

    /// Retorna `true` quando o limiar restringe o modelo ao modo `ADVISORY_ONLY`.
    pub const fn is_advisory_only(self) -> bool {
        matches!(self, Self::AdvisoryOnly)
    }

    /// Retorna `true` apenas quando efeitos executáveis são permitidos sob gate.
    pub const fn allows_effects(self) -> bool {
        matches!(self, Self::GatedExecution)
    }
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
            AgencyThreshold::AdvisoryOnly => true,
            AgencyThreshold::GatedExecution => matches!(self, Self::ExecutableWithTee),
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
        let provenance = self.provenance.trim();
        if provenance.is_empty() || is_forbidden_placeholder(provenance) {
            return Err(InferenceError::IntegrityViolation(
                "provenance do bundle open-weight ausente ou placeholder proibido".to_string(),
            ));
        }
        if !is_valid_non_zero_sha256_hex(&self.integrity_hash) {
            return Err(InferenceError::IntegrityViolation(
                "integrity_hash deve ser SHA-256 hexadecimal minúsculo (64 chars) não nulo"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Verifica se o SHA-256 de `weights_bytes` corresponde ao `integrity_hash` declarado.
    pub fn verify_weights_bytes(&self, weights_bytes: &[u8]) -> InferenceResult<()> {
        self.validate()?;
        let actual = hex::encode(Sha256::digest(weights_bytes));
        if actual != self.integrity_hash {
            return Err(InferenceError::IntegrityViolation(format!(
                "divergência de integrity_hash: esperado {}, calculado {actual}",
                self.integrity_hash
            )));
        }
        Ok(())
    }

    /// Lê o arquivo de pesos em `path` e valida seu SHA-256 contra `integrity_hash`.
    pub fn verify_weights_file(&self, path: &Path) -> InferenceResult<()> {
        self.validate()?;
        let bytes = std::fs::read(path).map_err(|err| {
            InferenceError::LoadFailed(format!(
                "falha ao ler arquivo de pesos '{}' para verificação de integridade: {err}",
                path.display()
            ))
        })?;
        self.verify_weights_bytes(&bytes)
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
    pub fn validate_for_bundle(&self, spec: &OpenWeightBundleSpec) -> InferenceResult<()> {
        spec.validate()?;
        if !is_valid_tee_quote(&self.tee_quote) {
            return Err(InferenceError::InterfaceContainmentViolation(
                "efeito executável exige cotação TEE atestada (SGX/TDX/WAVS); UNATTESTED_LOCAL é bloqueado"
                    .to_string(),
            ));
        }
        if !is_valid_non_zero_sha256_hex(&self.evidence_digest) {
            return Err(InferenceError::InterfaceContainmentViolation(
                "evidence_digest da ancoragem TEE deve ser SHA-256 hexadecimal não nulo"
                    .to_string(),
            ));
        }
        if !is_valid_non_zero_sha256_hex(&self.weights_integrity_hash)
            || self.weights_integrity_hash != spec.integrity_hash
        {
            return Err(InferenceError::IntegrityViolation(format!(
                "weights_integrity_hash da ancoragem TEE ({}) diverge do integrity_hash do bundle ({})",
                self.weights_integrity_hash, spec.integrity_hash
            )));
        }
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
    /// Origem/proveniência obrigatória e auditável do artefato (URI, commit ou atestação).
    pub provenance: String,
    /// Digest SHA-256 (64 caracteres hexadecimais minúsculos não nulos) dos pesos/artefato.
    pub integrity_hash: String,
    /// Indica se o modelo é *open-weight* (travado exclusivamente em `ADVISORY_ONLY`).
    pub is_open_weight: bool,
    /// Limiar de agência permitido para este modelo.
    pub allowed_interface: AgencyThreshold,
    /// Especificação obrigatória de contenção e integridade para modelos *open-weight*.
    #[serde(default)]
    pub open_weight_bundle: Option<OpenWeightBundleSpec>,
}

fn validate_provenance(provenance: &str) -> InferenceResult<()> {
    let trimmed = provenance.trim();
    if trimmed.is_empty() {
        return Err(InferenceError::RegistryValidationFailed(
            "provenance obrigatório e não pode ser vazio".into(),
        ));
    }
    if is_forbidden_placeholder(trimmed) {
        return Err(InferenceError::RegistryValidationFailed(format!(
            "provenance placeholder inválido: '{trimmed}'"
        )));
    }
    Ok(())
}

fn validate_integrity_hash(integrity_hash: &str) -> InferenceResult<String> {
    let cleaned = integrity_hash.trim();
    let hex_part = cleaned.strip_prefix("0x").unwrap_or(cleaned);
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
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
    /// Valida em modo fail-closed `provenance`, `integrity_hash`, a trava `ADVISORY_ONLY`
    /// para modelos *open-weight* e a igualdade estrita com `open_weight_bundle` quando presente.
    pub fn validate(&self) -> InferenceResult<()> {
        validate_provenance(&self.provenance)?;
        let normalized_hash = validate_integrity_hash(&self.integrity_hash)?;
        validate_open_weight_interface(self.is_open_weight, self.allowed_interface)?;
        if self.allowed_interface.is_advisory_only() && self.capabilities.tools {
            return Err(InferenceError::AdvisoryOnlyViolation(
                "modelos em modo ADVISORY_ONLY não podem expor capacidade de tools/efeitos".into(),
            ));
        }
        if let Some(ref spec) = self.open_weight_bundle {
            spec.validate()?;
            if self.provenance != spec.provenance {
                return Err(InferenceError::IntegrityViolation(format!(
                    "provenance do ModelEntry ('{}') diverge do open_weight_bundle ('{}')",
                    self.provenance, spec.provenance
                )));
            }
            if normalized_hash != spec.integrity_hash || self.integrity_hash != spec.integrity_hash
            {
                return Err(InferenceError::IntegrityViolation(format!(
                    "integrity_hash do ModelEntry ('{}') diverge do open_weight_bundle ('{}')",
                    self.integrity_hash, spec.integrity_hash
                )));
            }
            if !spec.allowed_interface.permits(self.allowed_interface) {
                return Err(InferenceError::InterfaceContainmentViolation(format!(
                    "allowed_interface do open_weight_bundle ({:?}) é incompatível com o limiar do ModelEntry ({:?})",
                    spec.allowed_interface, self.allowed_interface
                )));
            }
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

    /// Registra um modelo exigindo `entry.validate()` e `OpenWeightBundleSpec` válido
    /// (em igualdade estrita com os campos de `ModelEntry`) para backends locais *open-weight*.
    pub fn register_validated(&mut self, entry: ModelEntry) -> InferenceResult<()> {
        entry.validate()?;
        let is_open_weight_backend = matches!(
            entry.backend,
            BackendType::MistralRs | BackendType::Candle | BackendType::LlamaCpp
        );
        if entry.open_weight_bundle.is_none() && is_open_weight_backend {
            return Err(InferenceError::IntegrityViolation(format!(
                "modelo open-weight '{}' exige OpenWeightBundleSpec com provenance, integrity_hash e allowed_interface",
                entry.id
            )));
        }
        self.models.push(entry);
        Ok(())
    }

    /// Verifica a integridade dos pesos carregados contra o `integrity_hash` registrado.
    pub fn verify_bundle_integrity(
        &self,
        id: &ModelId,
        weights_bytes: &[u8],
    ) -> InferenceResult<()> {
        let entry = self
            .get(id)
            .ok_or_else(|| InferenceError::ModelNotFound(id.as_str()))?;
        let spec = entry.open_weight_bundle.as_ref().ok_or_else(|| {
            InferenceError::IntegrityViolation(format!(
                "modelo '{}' não possui OpenWeightBundleSpec registrado",
                id
            ))
        })?;
        spec.verify_weights_bytes(weights_bytes)
    }

    /// Autoriza saída do modelo segundo `AgencyThreshold` e `AttestedEvidentiaryAnchoring` TEE.
    pub fn authorize_interface_effect(
        &self,
        id: &ModelId,
        threshold: AgencyThreshold,
        anchoring: Option<&AttestedEvidentiaryAnchoring>,
    ) -> InferenceResult<()> {
        let entry = self
            .get(id)
            .ok_or_else(|| InferenceError::ModelNotFound(id.as_str()))?;
        let is_open_weight_backend = matches!(
            entry.backend,
            BackendType::MistralRs | BackendType::Candle | BackendType::LlamaCpp
        );
        match entry.open_weight_bundle.as_ref() {
            Some(spec) => {
                spec.validate()?;
                if !spec.allowed_interface.permits(threshold) {
                    return Err(InferenceError::InterfaceContainmentViolation(format!(
                        "interface {:?} do modelo '{}' bloqueia limiar de agência {:?}",
                        spec.allowed_interface, id, threshold
                    )));
                }
                if threshold == AgencyThreshold::Executable {
                    let anchor = anchoring.ok_or_else(|| {
                        InferenceError::InterfaceContainmentViolation(format!(
                            "efeito executável do modelo open-weight '{}' exige AttestedEvidentiaryAnchoring TEE",
                            id
                        ))
                    })?;
                    anchor.validate_for_bundle(spec)?;
                }
                Ok(())
            }
            None if is_open_weight_backend && threshold == AgencyThreshold::Executable => {
                Err(InferenceError::InterfaceContainmentViolation(format!(
                    "modelo open-weight '{}' sem OpenWeightBundleSpec não pode executar efeitos",
                    id
                )))
            }
            None => Ok(()),
        }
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
        valid_entry.provenance = "hf://meta-llama/Llama-3-8B@9b2c1a0f".to_string();
        valid_entry.integrity_hash = expected_hash.clone();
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

    #[test]
    fn open_weight_advisory_only_and_tampered_file_are_blocked() {
        let dir = tempfile::tempdir().expect("tempdir deve ser criado");
        let weights_path = dir.path().join("model.gguf");
        let original = b"open-weight-gguf-payload-v1";
        std::fs::write(&weights_path, original).expect("gravar pesos");
        let expected_hash = hex::encode(Sha256::digest(original));
        let evidence_digest = hex::encode(Sha256::digest(b"evidence-v2"));

        let spec = OpenWeightBundleSpec {
            provenance: "oci://registry.arkhe.local/models/gemma:v1@sha256:abc".to_string(),
            integrity_hash: expected_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        spec.verify_weights_file(&weights_path)
            .expect("arquivo íntegro deve ser aceito");

        // Adulterar arquivo em disco deve bloquear carregamento fail-closed.
        std::fs::write(&weights_path, b"tampered-gguf-payload").expect("adulterar pesos");
        assert!(matches!(
            spec.verify_weights_file(&weights_path),
            Err(InferenceError::IntegrityViolation(_))
        ));

        // Mesmo com cotação TEE válida, AdvisoryOnly bloqueia AgencyThreshold::Executable.
        let mut reg = ModelRegistry::new();
        let model_id = ModelId::new("gemma", "2b-advisory");
        let mut advisory_entry = entry("gemma", "2b-advisory", BackendType::Candle);
        advisory_entry.provenance = spec.provenance.clone();
        advisory_entry.integrity_hash = spec.integrity_hash.clone();
        advisory_entry.open_weight_bundle = Some(spec);
        reg.register_validated(advisory_entry)
            .expect("registro advisory válido");
        let tee = AttestedEvidentiaryAnchoring {
            tee_quote: "TDX:quote-enclave-arkhe-fedcba9876543210".to_string(),
            weights_integrity_hash: expected_hash,
            evidence_digest,
        };
        assert!(matches!(
            reg.authorize_interface_effect(&model_id, AgencyThreshold::Executable, Some(&tee)),
            Err(InferenceError::InterfaceContainmentViolation(_))
        ));
    }

    #[test]
    fn register_validated_rejects_mismatched_bundle_fields() {
        let mut reg = ModelRegistry::new();
        let bundle_hash = hex::encode(Sha256::digest(b"canonical-open-weights-v1"));
        let canonical_provenance = "hf://meta-llama/Llama-3-8B@rev:canonical01";

        // 1. Divergência de provenance entre ModelEntry e open_weight_bundle deve falhar fechado.
        let mut mismatched_prov = entry("llama", "prov-mismatch", BackendType::MistralRs);
        mismatched_prov.provenance = "hf://meta-llama/Llama-3-8B@rev:other99".into();
        mismatched_prov.integrity_hash = bundle_hash.clone();
        mismatched_prov.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: canonical_provenance.into(),
            integrity_hash: bundle_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        assert!(
            matches!(
                reg.register_validated(mismatched_prov),
                Err(InferenceError::IntegrityViolation(_))
            ),
            "register_validated deve rejeitar divergência de provenance com open_weight_bundle"
        );

        // 2. Divergência de integrity_hash entre ModelEntry e open_weight_bundle deve falhar fechado.
        let mut mismatched_hash = entry("llama", "hash-mismatch", BackendType::Candle);
        mismatched_hash.provenance = canonical_provenance.into();
        mismatched_hash.integrity_hash = VALID_HASH.into();
        mismatched_hash.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: canonical_provenance.into(),
            integrity_hash: bundle_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        assert!(
            matches!(
                reg.register_validated(mismatched_hash),
                Err(InferenceError::IntegrityViolation(_))
            ),
            "register_validated deve rejeitar divergência de integrity_hash com open_weight_bundle"
        );

        // 3. Incompatibilidade de interface (GatedExecution em ModelEntry vs AdvisoryOnly no bundle).
        let mut mismatched_iface = entry("llama", "iface-mismatch", BackendType::LlamaCpp);
        mismatched_iface.is_open_weight = false;
        mismatched_iface.allowed_interface = AgencyThreshold::GatedExecution;
        mismatched_iface.provenance = canonical_provenance.into();
        mismatched_iface.integrity_hash = bundle_hash.clone();
        mismatched_iface.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: canonical_provenance.into(),
            integrity_hash: bundle_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        assert!(
            matches!(
                reg.register_validated(mismatched_iface),
                Err(InferenceError::InterfaceContainmentViolation(_))
            ),
            "register_validated deve rejeitar allowed_interface incompatível com open_weight_bundle"
        );

        // 4. Violação de entry.validate() (tools habilitado em ADVISORY_ONLY) deve ser barrada mesmo com bundle sincronizado.
        let mut advisory_with_tools = entry("llama", "tools-violation", BackendType::MistralRs);
        advisory_with_tools.provenance = canonical_provenance.into();
        advisory_with_tools.integrity_hash = bundle_hash.clone();
        advisory_with_tools.capabilities.tools = true;
        advisory_with_tools.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: canonical_provenance.into(),
            integrity_hash: bundle_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        assert!(
            matches!(
                reg.register_validated(advisory_with_tools),
                Err(InferenceError::AdvisoryOnlyViolation(_))
            ),
            "register_validated deve invocar entry.validate() e barrar tools em ADVISORY_ONLY"
        );

        assert!(reg.list().is_empty());

        // 5. Campos estritamente sincronizados e válidos passam em register_validated.
        let mut synced = entry("llama", "synced-ok", BackendType::MistralRs);
        synced.provenance = canonical_provenance.into();
        synced.integrity_hash = bundle_hash.clone();
        synced.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: canonical_provenance.into(),
            integrity_hash: bundle_hash,
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        reg.register_validated(synced)
            .expect("entrada com campos estritamente sincronizados ao bundle deve registrar");
        assert_eq!(reg.list().len(), 1);
    }
}
