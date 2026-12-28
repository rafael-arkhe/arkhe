use crate::error::InferenceError;
use crate::InferenceResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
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

    /// Converte esta interface no [`AgencyThreshold`] efetivo correspondente.
    pub const fn agency_threshold(self) -> AgencyThreshold {
        match self {
            Self::AdvisoryOnly | Self::ReadOnlyQuery => AgencyThreshold::AdvisoryOnly,
            Self::ExecutableWithTee => AgencyThreshold::GatedExecution,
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

impl BackendType {
    /// Retorna `true` para backends locais que executam pesos *open-weight*.
    pub const fn is_open_weight_local(self) -> bool {
        matches!(self, Self::MistralRs | Self::Candle | Self::LlamaCpp)
    }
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
    /// Especificação canônica única (OW-G1) de proveniência, integridade e interface permitida.
    /// Obrigatória para backends locais *open-weight* (`MistralRs`, `Candle`, `LlamaCpp`).
    #[serde(default)]
    pub open_weight_bundle: Option<OpenWeightBundleSpec>,
}

impl ModelEntry {
    /// Valida em modo fail-closed o contrato canônico OW-G1 (`OpenWeightBundleSpec`).
    ///
    /// Backends locais *open-weight* exigem `open_weight_bundle: Some(spec)` válido.
    /// Quando `allowed_interface` não permite execução (`AdvisoryOnly` / `ReadOnlyQuery`),
    /// `capabilities.tools` deve ser `false`.
    pub fn validate(&self) -> InferenceResult<()> {
        match self.open_weight_bundle.as_ref() {
            Some(spec) => {
                spec.validate()?;
                if !spec.allowed_interface.permits(AgencyThreshold::GatedExecution)
                    && self.capabilities.tools
                {
                    return Err(InferenceError::AdvisoryOnlyViolation(
                        "modelos em modo ADVISORY_ONLY não podem expor capacidade de tools/efeitos"
                            .into(),
                    ));
                }
                Ok(())
            }
            None if self.backend.is_open_weight_local() => Err(InferenceError::IntegrityViolation(
                format!(
                    "modelo open-weight '{}' exige OpenWeightBundleSpec com provenance, integrity_hash e allowed_interface",
                    self.id
                ),
            )),
            None => Ok(()),
        }
    }
}

/// Verificação canônica única (OW-G1) no carregamento de qualquer backend local *open-weight*
/// (`MistralRsEngine`, `CandleEngine`, `GGUFEngine`).
///
/// Valida em um único caminho fail-closed (sem ramo `else` divergente):
/// 1. Presença obrigatória de [`OpenWeightBundleSpec`];
/// 2. `provenance`, `integrity_hash` e `allowed_interface` via [`OpenWeightBundleSpec::validate`];
/// 3. Consistência entre `tools_enabled` e `allowed_interface` (`AdvisoryOnly` / `ReadOnlyQuery`
///    bloqueiam `tools_enabled == true`);
/// 4. Integridade SHA-256 em disco do arquivo em `path` contra `spec.integrity_hash`.
pub fn verify_open_weight_bundle_on_load(
    path: &Path,
    bundle: Option<&OpenWeightBundleSpec>,
    tools_enabled: bool,
) -> InferenceResult<()> {
    let spec = bundle.ok_or_else(|| {
        InferenceError::IntegrityViolation(
            "OpenWeightBundleSpec ausente: carregamento de modelo open-weight bloqueado (fail-closed)"
                .into(),
        )
    })?;
    spec.validate()?;
    if tools_enabled
        && !spec
            .allowed_interface
            .permits(AgencyThreshold::GatedExecution)
    {
        return Err(InferenceError::AdvisoryOnlyViolation(format!(
            "interface {:?} não permite carregamento com tools/efeitos habilitados",
            spec.allowed_interface
        )));
    }
    spec.verify_weights_file(path)
}

/// Portão fail-closed de agência em tempo de inferência (O(1) em tempo e espaço).
///
/// Valida, antes de qualquer serialização de mensagens ou envio de ferramentas ao motor:
/// 1. Presença obrigatória de [`OpenWeightBundleSpec`] (`None` -> `IntegrityViolation`);
/// 2. Coerência entre `tools_enabled` e `bundle.allowed_interface.permits(AgencyThreshold::GatedExecution)`;
/// 3. Rejeição imediata com [`InferenceError::AdvisoryOnlyViolation`] quando `has_request_tools`
///    é `true` e `!tools_enabled` ou a interface permitida não autoriza `GatedExecution`.
pub fn enforce_inference_request_agency(
    bundle: Option<&OpenWeightBundleSpec>,
    tools_enabled: bool,
    has_request_tools: bool,
) -> InferenceResult<()> {
    let spec = bundle.ok_or_else(|| {
        InferenceError::IntegrityViolation(
            "OpenWeightBundleSpec ausente: inferência open-weight bloqueada (fail-closed)".into(),
        )
    })?;
    let interface_permits_tools = spec
        .allowed_interface
        .permits(AgencyThreshold::GatedExecution);
    if tools_enabled && !interface_permits_tools {
        return Err(InferenceError::AdvisoryOnlyViolation(format!(
            "interface {:?} não permite inferência com tools/efeitos habilitados",
            spec.allowed_interface
        )));
    }
    if has_request_tools && (!tools_enabled || !interface_permits_tools) {
        return Err(InferenceError::AdvisoryOnlyViolation(format!(
            "requisição com tools rejeitada (fail-closed): tools_enabled={tools_enabled}, allowed_interface={:?}",
            spec.allowed_interface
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

    /// Registra um modelo após validar o contrato canônico [`OpenWeightBundleSpec`] (fail-closed).
    pub fn register(&mut self, entry: ModelEntry) -> InferenceResult<()> {
        self.register_validated(entry)
    }

    /// Registra um modelo exigindo [`OpenWeightBundleSpec`] válido para backends locais *open-weight*.
    pub fn register_validated(&mut self, entry: ModelEntry) -> InferenceResult<()> {
        entry.validate()?;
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
        let is_open_weight_backend = entry.backend.is_open_weight_local();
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
            open_weight_bundle: Some(OpenWeightBundleSpec {
                provenance: "hf://meta-llama/Llama-3-8B@rev:deadbeef".into(),
                integrity_hash: VALID_HASH.into(),
                allowed_interface: AllowedInterface::AdvisoryOnly,
            }),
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
        no_prov.open_weight_bundle.as_mut().unwrap().provenance = "   ".into();
        assert!(matches!(
            reg.register(no_prov),
            Err(InferenceError::IntegrityViolation(_))
        ));

        let mut zero_hash = entry("llama", "zero-hash", BackendType::Candle);
        zero_hash
            .open_weight_bundle
            .as_mut()
            .unwrap()
            .integrity_hash = "0".repeat(64);
        assert!(matches!(
            reg.register(zero_hash),
            Err(InferenceError::IntegrityViolation(_))
        ));

        let mut short_hash = entry("llama", "short-hash", BackendType::Candle);
        short_hash
            .open_weight_bundle
            .as_mut()
            .unwrap()
            .integrity_hash = "abcd".into();
        assert!(matches!(
            reg.register(short_hash),
            Err(InferenceError::IntegrityViolation(_))
        ));

        assert!(reg.list().is_empty());
    }

    #[test]
    fn registry_locks_open_weight_exclusively_to_advisory_only() {
        let mut reg = ModelRegistry::new();

        let mut missing_bundle = entry("llama", "missing-bundle", BackendType::MistralRs);
        missing_bundle.open_weight_bundle = None;
        assert!(matches!(
            reg.register(missing_bundle),
            Err(InferenceError::IntegrityViolation(_))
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
    fn verify_open_weight_bundle_on_load_checks_hash_provenance_and_advisory_only() {
        let mut tmp = NamedTempFile::new().expect("create temp weights file");
        tmp.write_all(b"open-weight-gguf-payload").expect("write");
        let expected_hash = hex::encode(Sha256::digest(b"open-weight-gguf-payload"));

        let valid_bundle = OpenWeightBundleSpec {
            provenance: "hf://arkhe/open-weight@sha256".into(),
            integrity_hash: expected_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };

        // Valid open-weight bundle in ADVISORY_ONLY mode without tools succeeds.
        verify_open_weight_bundle_on_load(tmp.path(), Some(&valid_bundle), false)
            .expect("matching SHA-256 and ADVISORY_ONLY must succeed");

        // Missing bundle fails closed.
        assert!(matches!(
            verify_open_weight_bundle_on_load(tmp.path(), None, false),
            Err(InferenceError::IntegrityViolation(_))
        ));

        // Tampered hash fails closed.
        let tampered_bundle = OpenWeightBundleSpec {
            provenance: "hf://arkhe/open-weight@sha256".into(),
            integrity_hash: VALID_HASH.into(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        assert!(matches!(
            verify_open_weight_bundle_on_load(tmp.path(), Some(&tampered_bundle), false),
            Err(InferenceError::IntegrityViolation(_))
        ));

        // Missing provenance fails closed.
        let missing_prov = OpenWeightBundleSpec {
            provenance: "   ".into(),
            integrity_hash: expected_hash,
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        assert!(matches!(
            verify_open_weight_bundle_on_load(tmp.path(), Some(&missing_prov), false),
            Err(InferenceError::IntegrityViolation(_))
        ));

        // AdvisoryOnly attempting tools enabled fails closed with AdvisoryOnlyViolation.
        assert!(matches!(
            verify_open_weight_bundle_on_load(tmp.path(), Some(&valid_bundle), true),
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
        let mut missing_bundle = entry("llama", "3-8b-unverified", BackendType::MistralRs);
        missing_bundle.open_weight_bundle = None;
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
    fn register_validated_rejects_divergent_allowed_interface_and_backend_enforces_single_bundle() {
        let dir = tempfile::tempdir().expect("tempdir deve ser criado");
        let weights_path = dir.path().join("open-weight-single-source.gguf");
        let payload = b"arkhe-ow-g1-canonical-weights-v1";
        std::fs::write(&weights_path, payload).expect("gravar pesos");
        let expected_hash = hex::encode(Sha256::digest(payload));

        let mut reg = ModelRegistry::new();

        // 1. register() e register_validated() convergem no mesmo validador OpenWeightBundleSpec:
        //    rejeitam divergência entre allowed_interface consultivo e capabilities.tools == true.
        let mut divergent = entry("llama", "3-8b-divergent", BackendType::MistralRs);
        divergent.capabilities.tools = true;
        divergent.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: "hf://meta-llama/Llama-3-8B@rev:deadbeef".into(),
            integrity_hash: expected_hash.clone(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        });
        assert!(
            matches!(
                reg.register_validated(divergent.clone()),
                Err(InferenceError::AdvisoryOnlyViolation(_))
            ),
            "register_validated deve rejeitar tools=true em bundle AdvisoryOnly"
        );
        assert!(
            matches!(
                reg.register(divergent),
                Err(InferenceError::AdvisoryOnlyViolation(_))
            ),
            "register deve convergir com register_validated no mesmo validador"
        );

        // 2. ReadOnlyQuery também não pode habilitar tools/efeitos.
        let mut readonly_tools = entry("gemma", "2b-readonly-tools", BackendType::Candle);
        readonly_tools.capabilities.tools = true;
        readonly_tools.open_weight_bundle = Some(OpenWeightBundleSpec {
            provenance: "hf://google/gemma-2b@rev:12345678".into(),
            integrity_hash: expected_hash.clone(),
            allowed_interface: AllowedInterface::ReadOnlyQuery,
        });
        assert!(matches!(
            reg.register_validated(readonly_tools),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));

        // 3. Helper único de carregamento de backend valida arquivo + provenance + allowed_interface
        //    sem ramo else divergente.
        let valid_bundle = OpenWeightBundleSpec {
            provenance: "hf://meta-llama/Llama-3-8B@rev:deadbeef".into(),
            integrity_hash: expected_hash,
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        assert!(matches!(
            verify_open_weight_bundle_on_load(&weights_path, None, false),
            Err(InferenceError::IntegrityViolation(_))
        ));
        assert!(matches!(
            verify_open_weight_bundle_on_load(&weights_path, Some(&valid_bundle), true),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
        verify_open_weight_bundle_on_load(&weights_path, Some(&valid_bundle), false)
            .expect("carregamento com bundle único íntegro e tools=false deve suceder");

        // Adulterar o arquivo em disco bloqueia o carregamento mesmo com bundle configurado.
        std::fs::write(&weights_path, b"corrupted-payload").expect("corromper arquivo");
        assert!(matches!(
            verify_open_weight_bundle_on_load(&weights_path, Some(&valid_bundle), false),
            Err(InferenceError::IntegrityViolation(_))
        ));
    }

    #[test]
    fn enforce_inference_request_agency_blocks_missing_bundle_and_unauthorized_tools() {
        let advisory = OpenWeightBundleSpec {
            provenance: "hf://arkhe/advisory@rev:1".into(),
            integrity_hash: VALID_HASH.into(),
            allowed_interface: AllowedInterface::AdvisoryOnly,
        };
        let readonly = OpenWeightBundleSpec {
            provenance: "hf://arkhe/readonly@rev:1".into(),
            integrity_hash: VALID_HASH.into(),
            allowed_interface: AllowedInterface::ReadOnlyQuery,
        };
        let executable = OpenWeightBundleSpec {
            provenance: "hf://arkhe/exec@rev:1".into(),
            integrity_hash: VALID_HASH.into(),
            allowed_interface: AllowedInterface::ExecutableWithTee,
        };

        // Bundle ausente falha fechado com IntegrityViolation.
        assert!(matches!(
            enforce_inference_request_agency(None, false, false),
            Err(InferenceError::IntegrityViolation(_))
        ));
        assert!(matches!(
            enforce_inference_request_agency(None, false, true),
            Err(InferenceError::IntegrityViolation(_))
        ));

        // AdvisoryOnly e ReadOnlyQuery permitem requisições sem tools quando tools_enabled=false.
        enforce_inference_request_agency(Some(&advisory), false, false)
            .expect("AdvisoryOnly sem tools deve ser permitido");
        enforce_inference_request_agency(Some(&readonly), false, false)
            .expect("ReadOnlyQuery sem tools deve ser permitido");

        // AdvisoryOnly e ReadOnlyQuery rejeitam request.tools ou tools_enabled=true.
        assert!(matches!(
            enforce_inference_request_agency(Some(&advisory), false, true),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
        assert!(matches!(
            enforce_inference_request_agency(Some(&advisory), true, false),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
        assert!(matches!(
            enforce_inference_request_agency(Some(&readonly), false, true),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
        assert!(matches!(
            enforce_inference_request_agency(Some(&readonly), true, true),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));

        // ExecutableWithTee ainda rejeita tools quando capabilities.tools=false.
        assert!(matches!(
            enforce_inference_request_agency(Some(&executable), false, true),
            Err(InferenceError::AdvisoryOnlyViolation(_))
        ));
        // ExecutableWithTee com tools_enabled=false e sem tools na requisição é permitido.
        enforce_inference_request_agency(Some(&executable), false, false)
            .expect("ExecutableWithTee sem tools na requisição deve ser permitido");
        // ExecutableWithTee com tools_enabled=true e tools na requisição é permitido.
        enforce_inference_request_agency(Some(&executable), true, true)
            .expect("ExecutableWithTee com tools habilitados deve ser permitido");
    }
}
