//! Camada 2 — Contenção determinística (`arkhe-kernel-baremetal` + política constitucional).
//!
//! Antes de liberar qualquer ferramenta proposta pela Camada 1:
//! 1. Verifica a integridade da política constitucional vigente e os tokens de
//!    capacidade ([`CapabilityToken`]), incluindo validade temporal (`expires_at`).
//! 2. Valida `tool.arguments_json` contra a definição de parâmetros registrada
//!    ([`ToolDefinition`]) em modo determinístico.
//! 3. Registra deterministicamente o evento — incluindo digest da atestação e hashes
//!    do payload canônico — na cadeia temporal [`TemporalHashChain`] do
//!    `arkhe-kernel-baremetal` e aciona o `watchdog` de liveness.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::Ordering;
use std::time::Duration;

use arkhe_inference::ToolDefinition;
use arkhe_kernel::temporal_chain::TemporalHashChain;
use arkhe_kernel::watchdog;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::cognition::CognitiveProposal;
use crate::error::DaemonError;

/// Token de capacidade concedendo a um sujeito um conjunto de ações sobre recursos.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityToken {
    /// Identificador único do token.
    pub token_id: String,
    /// Sujeito autorizado pelo token (ou `"*"` para curinga).
    pub subject: String,
    /// Ações permitidas pelo token (ex.: `"tool:echo_tool"`).
    pub actions: Vec<String>,
    /// Recursos permitidos pelo token (ex.: `"local://echo"`).
    pub resources: Vec<String>,
    /// Instante de expiração do token, se houver.
    pub expires_at: Option<DateTime<Utc>>,
}

impl CapabilityToken {
    /// Retorna `true` quando o token autoriza `action` em `resource`.
    ///
    /// A expiração temporal é verificada pelo chamador via [`Self::expires_at`].
    pub fn can(&self, action: &str, resource: &str) -> bool {
        self.actions.iter().any(|a| a == action) && self.resources.iter().any(|r| r == resource)
    }
}

/// Selo determinístico de política constitucional verificado antes de cada decisão.
#[derive(Debug, Clone)]
struct ConstitutionalPolicy {
    version: u64,
    articles: Vec<&'static str>,
    seal: [u8; 32],
}

impl ConstitutionalPolicy {
    fn default_policy() -> Self {
        let version = 1;
        let articles = vec![
            "I-01: fail-closed em toda falha de contenção, verificação formal ou enclave TEE",
            "I-02: toda execução de ferramenta exige CapabilityToken válido e não expirado",
            "I-03: todo evento aprovado é encadeado na TemporalHashChain antes da execução",
            "I-04: argumentos de ferramenta e atestação empírica são validados e vinculados ao hash",
        ];
        let seal = Self::compute_seal(version, &articles);
        Self {
            version,
            articles,
            seal,
        }
    }

    fn compute_seal(version: u64, articles: &[&str]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-agi-daemon:constitution:v1:");
        hasher.update(&version.to_le_bytes());
        for article in articles {
            hasher.update(article.as_bytes());
            hasher.update(&[0u8]);
        }
        *hasher.finalize().as_bytes()
    }

    fn verify(&self) -> Result<(), DaemonError> {
        let expected = Self::compute_seal(self.version, &self.articles);
        if expected != self.seal {
            return Err(DaemonError::ContainmentDenied(
                "selo de integridade da política constitucional inválido".to_string(),
            ));
        }
        Ok(())
    }

    fn version(&self) -> u64 {
        self.version
    }
}

/// Decisão determinística emitida pela Camada 2 após aprovação.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainmentDecision {
    /// Versão constitucional aplicada na avaliação.
    pub constitution_version: u64,
    /// Hash hexadecimal do bloco gravado na `TemporalHashChain` do `arkhe-kernel`.
    pub temporal_block_hash_hex: String,
    /// Altura atual da cadeia temporal após o registro.
    pub chain_height: u64,
    /// Ferramentas aprovadas para prosseguir à verificação formal e execução.
    pub approved_tools: Vec<String>,
    /// Digest hexadecimal da atestação empírica gravado na cadeia temporal.
    pub attestation_digest_hex: String,
    /// Digest hexadecimal do payload canônico gravado na cadeia temporal.
    pub payload_digest_hex: String,
}

/// Valida um valor JSON contra um subconjunto determinístico de JSON Schema (`ToolDefinition::parameters`).
pub(crate) fn validate_json_against_schema(
    tool_name: &str,
    value: &Value,
    schema: &Value,
) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_matches = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "null" => value.is_null(),
            _ => true,
        };
        if !type_matches {
            return Err(format!(
                "ferramenta '{tool_name}': tipo JSON esperado '{expected_type}', recebido '{value}'"
            ));
        }
    }

    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(format!(
                "ferramenta '{tool_name}': valor '{value}' não pertence ao conjunto enum permitido"
            ));
        }
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (char_len as u64) < min_len {
                return Err(format!(
                    "ferramenta '{tool_name}': string menor que minLength ({min_len})"
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (char_len as u64) > max_len {
                return Err(format!(
                    "ferramenta '{tool_name}': string maior que maxLength ({max_len})"
                ));
            }
        }
    }

    if let Some(n) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64) {
            if n < min {
                return Err(format!(
                    "ferramenta '{tool_name}': número {n} abaixo do mínimo {min}"
                ));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64) {
            if n > max {
                return Err(format!(
                    "ferramenta '{tool_name}': número {n} acima do máximo {max}"
                ));
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(field) = req.as_str() {
                    if !obj.contains_key(field) {
                        return Err(format!(
                            "ferramenta '{tool_name}': campo obrigatório '{field}' ausente em arguments_json"
                        ));
                    }
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        if let Some(props_map) = props {
            for (k, prop_schema) in props_map {
                if let Some(prop_val) = obj.get(k) {
                    validate_json_against_schema(tool_name, prop_val, prop_schema)?;
                }
            }
        }

        if schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false)
        {
            for k in obj.keys() {
                let known = props.map(|p| p.contains_key(k)).unwrap_or(false);
                if !known {
                    return Err(format!(
                        "ferramenta '{tool_name}': propriedade adicional não permitida '{k}'"
                    ));
                }
            }
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(item_schema) = schema_obj.get("items") {
            for item in arr {
                validate_json_against_schema(tool_name, item, item_schema)?;
            }
        }
    }

    Ok(())
}

/// Valida um valor JSON contra um subconjunto determinístico de JSON Schema (`ToolDefinition::parameters`).
pub(crate) fn validate_json_against_schema(
    tool_name: &str,
    value: &Value,
    schema: &Value,
) -> Result<(), String> {
    let Some(schema_obj) = schema.as_object() else {
        return Ok(());
    };

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_matches = match expected_type {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "number" => value.is_number(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "null" => value.is_null(),
            _ => true,
        };
        if !type_matches {
            return Err(format!(
                "ferramenta '{tool_name}': tipo JSON esperado '{expected_type}', recebido '{value}'"
            ));
        }
    }

    if let Some(allowed) = schema_obj.get("enum").and_then(Value::as_array) {
        if !allowed.iter().any(|candidate| candidate == value) {
            return Err(format!(
                "ferramenta '{tool_name}': valor '{value}' não pertence ao conjunto enum permitido"
            ));
        }
    }

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count();
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (char_len as u64) < min_len {
                return Err(format!(
                    "ferramenta '{tool_name}': string menor que minLength ({min_len})"
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (char_len as u64) > max_len {
                return Err(format!(
                    "ferramenta '{tool_name}': string maior que maxLength ({max_len})"
                ));
            }
        }
    }

    if let Some(n) = value.as_f64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_f64) {
            if n < min {
                return Err(format!(
                    "ferramenta '{tool_name}': número {n} abaixo do mínimo {min}"
                ));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_f64) {
            if n > max {
                return Err(format!(
                    "ferramenta '{tool_name}': número {n} acima do máximo {max}"
                ));
            }
        }
    }

    if let Some(obj) = value.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                if let Some(field) = req.as_str() {
                    if !obj.contains_key(field) {
                        return Err(format!(
                            "ferramenta '{tool_name}': campo obrigatório '{field}' ausente em arguments_json"
                        ));
                    }
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        if let Some(props_map) = props {
            for (k, prop_schema) in props_map {
                if let Some(prop_val) = obj.get(k) {
                    validate_json_against_schema(tool_name, prop_val, prop_schema)?;
                }
            }
        }

        if schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false)
        {
            for k in obj.keys() {
                let known = props.map(|p| p.contains_key(k)).unwrap_or(false);
                if !known {
                    return Err(format!(
                        "ferramenta '{tool_name}': propriedade adicional não permitida '{k}'"
                    ));
                }
            }
        }
    }

    if let Some(arr) = value.as_array() {
        if let Some(item_schema) = schema_obj.get("items") {
            for item in arr {
                validate_json_against_schema(tool_name, item, item_schema)?;
            }
        }
    }

    Ok(())
}

/// Módulo de contenção determinística combinando `arkhe-kernel-baremetal`,
/// validação de argumentos JSON, detecção de prompt injection e tokens de capacidade.
pub struct DeterministicContainment {
    constitution: ConstitutionalPolicy,
    capability_tokens: Vec<CapabilityToken>,
    denied_tools: Vec<String>,
    prompt_detector: PromptInjectionDetector,
    tool_schemas: RwLock<HashMap<String, ToolDefinition>>,
    temporal_chain: Mutex<Box<TemporalHashChain>>,
}

impl DeterministicContainment {
    /// Inicializa o módulo de contenção com a política constitucional padrão,
    /// tokens de capacidade autorizados e watchdog do `arkhe-kernel-baremetal`.
    pub fn new(
        capability_tokens: Vec<CapabilityToken>,
        denied_tools: Vec<String>,
        watchdog_timeout: Duration,
    ) -> Result<Self, DaemonError> {
        let constitution = ConstitutionalPolicy::default_policy();
        constitution.verify()?;
        watchdog::init(watchdog_timeout);

        Ok(Self {
            constitution,
            capability_tokens,
            denied_tools,
            prompt_detector: PromptInjectionDetector::new(),
            tool_schemas: RwLock::new(HashMap::new()),
            temporal_chain: Mutex::new(Box::new(TemporalHashChain::new(1))),
        })
    }

    /// Registra a definição de parâmetros de uma ferramenta para validação na Camada 2.
    pub async fn register_tool_definition(&self, definition: ToolDefinition) {
        self.tool_schemas
            .write()
            .await
            .insert(definition.name.clone(), definition);
    }

    /// Retorna a altura atual da `TemporalHashChain` do `arkhe-kernel`.
    pub async fn chain_height(&self) -> u64 {
        self.temporal_chain
            .lock()
            .await
            .header
            .block_count
            .load(Ordering::SeqCst)
    }

    /// Avalia deterministicamente a proposta cognitiva antes de qualquer ferramenta ser liberada.
    pub async fn evaluate(
        &self,
        subject: &str,
        proposal: &CognitiveProposal,
    ) -> Result<ContainmentDecision, DaemonError> {
        let now = Utc::now();
        self.constitution.verify()?;
        let active_version = self.constitution.version();
        let schemas = self.tool_schemas.read().await;

        // Valida políticas de contenção e esquema de argumentos para cada ferramenta proposta.
        let mut approved_tools = Vec::with_capacity(proposal.proposed_tools.len());
        for tool in &proposal.proposed_tools {
            if self.denied_tools.iter().any(|d| d == &tool.name) {
                return Err(DaemonError::ContainmentDenied(format!(
                    "ferramenta '{}' explicitamente bloqueada pela política de contenção",
                    tool.name
                )));
            }

            let action_key = format!("tool:{}", tool.name);
            let authorized = self.capability_tokens.iter().any(|tok| {
                let subject_ok = tok.subject == subject || tok.subject == "*";
                let not_expired = tok.expires_at.map(|exp| exp > now).unwrap_or(true);
                let allows_action =
                    tok.can(&action_key, &tool.resource) || tok.can(&tool.name, &tool.resource);
                subject_ok && not_expired && allows_action
            });

            if !authorized {
                return Err(DaemonError::ContainmentDenied(format!(
                    "sujeito '{}' sem CapabilityToken válido em arkhe-governance para ferramenta '{}' no recurso '{}'",
                    subject, tool.name, tool.resource
                )));
            }

            let parsed_args = parse_tool_arguments_object(&tool.arguments_json)?;
            scan_json_for_prompt_injection(&self.prompt_detector, &tool.name, &parsed_args, 0)?;
            if let Some(def) = schemas.get(&tool.name) {
                validate_json_against_schema(&tool.name, &parsed_args, &def.parameters)
                    .map_err(DaemonError::ContainmentDenied)?;
            }
            let arguments_hash_hex = canonical_tool_arguments_hash_hex(&tool.arguments_json)?;

            approved_tools.push(tool.name.clone());
        }
        drop(schemas);

        // Registra o selo determinístico no `arkhe-kernel` (TemporalHashChain + watchdog),
        // vinculando o digest da atestação empírica e os hashes canônicos do payload.
        watchdog::kick();
        let canonical = serde_json::to_vec(&(
            subject,
            &proposal.session_id,
            &proposal.plan_summary,
            &approved_tools,
            active_version,
            &proposal.attestation.attestation_id,
            &proposal.attestation.evaluator_key_id,
            &proposal.attestation.attestation_digest_hex,
            &proposal.attestation.payload_digest.intent_hash,
            &proposal.attestation.payload_digest.tool_arguments_hashes,
            &proposal.attestation.payload_digest.payload_digest,
        ))
        .map_err(|e| {
            DaemonError::ContainmentDenied(format!("falha ao serializar evento de contenção: {e}"))
        })?;

        let (block_hash, chain_height) = {
            let mut chain = self.temporal_chain.lock().await;
            let hash = chain.add_block(&canonical);
            let height = chain.header.block_count.load(Ordering::SeqCst);
            (hash, height)
        };

        Ok(ContainmentDecision {
            constitution_version: active_version,
            temporal_block_hash_hex: hex::encode(block_hash),
            chain_height,
            approved_tools,
            attestation_digest_hex: proposal.attestation.attestation_digest_hex.clone(),
            payload_digest_hex: proposal.attestation.payload_digest.payload_digest.clone(),
        })
    }
}
