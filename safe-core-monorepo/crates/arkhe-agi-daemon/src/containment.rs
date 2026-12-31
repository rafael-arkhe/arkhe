//! Camada 2 — Contenção determinística (`arkhe-kernel-baremetal` + política constitucional).
//!
//! Antes de liberar qualquer ferramenta proposta pela Camada 1:
//! 1. Verifica a integridade da política constitucional vigente e os tokens de
//!    capacidade ([`CapabilityToken`]), incluindo validade temporal (`expires_at`).
//! 2. Valida `tool.arguments_json` quanto a limite de tamanho, estrutura JSON válida
//!    (objeto) e ausência de padrões de prompt injection em campos textuais.
//! 3. Registra deterministicamente o evento — incluindo hashes BLAKE3 canônicos da
//!    intenção e dos argumentos de cada ferramenta — na cadeia temporal
//!    [`TemporalHashChain`] do `arkhe-kernel-baremetal` e aciona o `watchdog` de liveness.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::sync::atomic::Ordering;
use std::time::Duration;

use arkhe_inference::ToolDefinition;
use arkhe_kernel::temporal_chain::TemporalHashChain;
use arkhe_kernel::watchdog;
use arkhe_prompt_detector::{DetectionVerdict, PromptInjectionDetector};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};

use crate::cognition::CognitiveProposal;
use crate::error::DaemonError;

/// Limite padrão em bytes para `tool.arguments_json` aceito pela contenção determinística.
pub const MAX_TOOL_ARGUMENTS_BYTES: usize = 16 * 1024;

/// Profundidade máxima permitida ao inspecionar ou canonicalizar JSON de argumentos.
const MAX_JSON_NESTING_DEPTH: usize = 32;

const INTENT_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:intent:v1:";
const TOOL_ARGS_HASH_DOMAIN: &[u8] = b"arkhe-agi-daemon:tool-args:v1:";

/// Calcula o hash BLAKE3 hexadecimal canônico da intenção textual.
pub fn canonical_intent_hash_hex(intent: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(INTENT_HASH_DOMAIN);
    hasher.update(intent.trim().as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

/// Faz o parse, valida a estrutura de objeto JSON e calcula o hash BLAKE3 hexadecimal
/// canônico (com chaves ordenadas determinísticamente) de `arguments_json`.
pub fn canonical_tool_arguments_hash_hex(arguments_json: &str) -> Result<String, DaemonError> {
    let parsed = parse_tool_arguments_object(arguments_json)?;
    let canonical_value = canonicalize_json_value(&parsed, 0)?;
    let canonical_bytes = serde_json::to_vec(&canonical_value).map_err(|e| {
        DaemonError::ContainmentDenied(format!(
            "falha ao serializar JSON canônico de argumentos: {e}"
        ))
    })?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOOL_ARGS_HASH_DOMAIN);
    hasher.update(&canonical_bytes);
    Ok(hex::encode(hasher.finalize().as_bytes()))
}

/// Faz o parse estrito F0.1 de um documento JSON em bytes, rejeitando chaves duplicadas
/// em qualquer nível de objeto, profundidade de aninhamento acima de [`MAX_JSON_NESTING_DEPTH`]
/// e tokens remanescentes após o valor raiz.
pub fn parse_json_no_duplicate_keys(input: &[u8]) -> Result<Value, DaemonError> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    let value = serde::de::DeserializeSeed::deserialize(
        StrictJsonValueSeed { depth: 0 },
        &mut deserializer,
    )
    .map_err(|e| {
        DaemonError::ContainmentDenied(format!("JSON inválido ou com chave duplicada (F0.1): {e}"))
    })?;
    deserializer.end().map_err(|e| {
        DaemonError::ContainmentDenied(format!(
            "tokens remanescentes proibidos em JSON (F0.1): {e}"
        ))
    })?;
    Ok(value)
}

struct StrictJsonValueSeed {
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonValueSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        if self.depth > MAX_JSON_NESTING_DEPTH {
            return Err(serde::de::Error::custom(format!(
                "profundidade de aninhamento JSON excede o limite de {MAX_JSON_NESTING_DEPTH}"
            )));
        }
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJsonValueSeed {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valor JSON válido sem chaves duplicadas (F0.1)")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("número JSON não finito"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(Value::String(value))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonValueSeed {
            depth: self.depth + 1,
        })? {
            items.push(elem);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        let mut out = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "chave JSON duplicada rejeitada sob F0.1: '{key}'"
                )));
            }
            let value = map.next_value_seed(StrictJsonValueSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// Analisa `arguments_json` exigindo um objeto JSON válido (ou string vazia como `{}`).
fn parse_tool_arguments_object(arguments_json: &str) -> Result<Value, DaemonError> {
    if arguments_json.len() > MAX_TOOL_ARGUMENTS_BYTES {
        return Err(DaemonError::ContainmentDenied(format!(
            "argumentos JSON excedem o limite máximo de {} bytes (recebido {} bytes)",
            MAX_TOOL_ARGUMENTS_BYTES,
            arguments_json.len()
        )));
    }
    let trimmed = arguments_json.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(serde_json::Map::new()));
    }
    let parsed: Value = parse_json_no_duplicate_keys(trimmed.as_bytes()).map_err(|e| {
        DaemonError::ContainmentDenied(format!("JSON de argumentos malformado: {e}"))
    })?;
    if !parsed.is_object() {
        return Err(DaemonError::ContainmentDenied(
            "argumentos de ferramenta devem ser um objeto JSON".to_string(),
        ));
    }
    Ok(parsed)
}

fn canonicalize_json_value(value: &Value, depth: usize) -> Result<Value, DaemonError> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return Err(DaemonError::ContainmentDenied(format!(
            "profundidade de aninhamento JSON excede o limite de {MAX_JSON_NESTING_DEPTH}"
        )));
    }
    match value {
        Value::Object(map) => {
            let mut sorted: BTreeMap<&str, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json_value(v, depth + 1)?);
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(canonicalize_json_value(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn scan_json_for_prompt_injection(
    detector: &PromptInjectionDetector,
    tool_name: &str,
    value: &Value,
    depth: usize,
) -> Result<(), DaemonError> {
    if depth > MAX_JSON_NESTING_DEPTH {
        return Err(DaemonError::ContainmentDenied(format!(
            "argumentos da ferramenta '{tool_name}' excedem profundidade máxima JSON ({MAX_JSON_NESTING_DEPTH})"
        )));
    }
    match value {
        Value::String(s) => {
            let detection = detector.detect(s);
            if detection.verdict != DetectionVerdict::Clean {
                return Err(DaemonError::ContainmentDenied(format!(
                    "prompt injection detectado nos argumentos da ferramenta '{tool_name}' (score={:.2}): {}",
                    detection.score,
                    detection.matches.join(", ")
                )));
            }
        }
        Value::Array(items) => {
            for item in items {
                scan_json_for_prompt_injection(detector, tool_name, item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let key_detection = detector.detect(k);
                if key_detection.verdict != DetectionVerdict::Clean {
                    return Err(DaemonError::ContainmentDenied(format!(
                        "prompt injection detectado em chave de argumento da ferramenta '{tool_name}': {}",
                        key_detection.matches.join(", ")
                    )));
                }
                scan_json_for_prompt_injection(detector, tool_name, v, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

/// Digest canônico dos argumentos de uma ferramenta aprovada na Camada 2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ToolArgumentDigest {
    /// Nome da ferramenta aprovada.
    pub tool_name: String,
    /// Recurso alvo autorizado.
    pub resource: String,
    /// Hash BLAKE3 hexadecimal canônico de `arguments_json`.
    pub arguments_hash_hex: String,
}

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
    /// Hash BLAKE3 hexadecimal canônico da intenção textual aprovada.
    pub intent_hash_hex: String,
    /// Digests canônicos dos argumentos de cada ferramenta aprovada.
    pub tool_argument_hashes: Vec<ToolArgumentDigest>,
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

        // Defesa em profundidade: inspeciona também a intenção na Camada 2.
        let intent_detection = self.prompt_detector.detect(&proposal.intent);
        if intent_detection.verdict != DetectionVerdict::Clean {
            return Err(DaemonError::ContainmentDenied(format!(
                "prompt injection detectado na intenção na camada de contenção: {}",
                intent_detection.matches.join(", ")
            )));
        }
        let intent_hash_hex = canonical_intent_hash_hex(&proposal.intent);

        // Valida políticas de contenção, tokens e payload `arguments_json` de cada ferramenta.
        let mut approved_tools = Vec::with_capacity(proposal.proposed_tools.len());
        let mut tool_argument_hashes = Vec::with_capacity(proposal.proposed_tools.len());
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
            tool_argument_hashes.push(ToolArgumentDigest {
                tool_name: tool.name.clone(),
                resource: tool.resource.clone(),
                arguments_hash_hex,
            });
        }
        drop(schemas);

        // Registra o selo determinístico no `arkhe-kernel` (TemporalHashChain + watchdog),
        // vinculando os digests canônicos da intenção e de todos os argumentos de ferramentas.
        watchdog::kick();
        let canonical = serde_json::to_vec(&(
            subject,
            &proposal.session_id,
            &intent_hash_hex,
            &proposal.plan_summary,
            &approved_tools,
            &tool_argument_hashes,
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
            intent_hash_hex,
            tool_argument_hashes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_kernel::temporal_chain::TemporalBlock;

    #[test]
    fn containment_temporal_chain_rejects_malformed_genesis_bytes() {
        let _safe_genesis_contract: fn(&mut TemporalHashChain, &[u8]) -> bool =
            TemporalHashChain::import_genesis;

        let mut chain = TemporalHashChain::new(1);
        assert!(!chain.import_genesis(&[]));
        assert!(!chain.import_genesis(&[0xFFu8; 16]));
        assert_eq!(chain.header.block_count.load(Ordering::SeqCst), 0);

        let mut valid_genesis = vec![0u8; std::mem::size_of::<TemporalBlock>()];
        let ts_off = std::mem::offset_of!(TemporalBlock, timestamp_ns);
        valid_genesis[ts_off..ts_off + 8]
            .copy_from_slice(&1_715_300_000_000_000_000u64.to_le_bytes());

        assert!(chain.import_genesis(&valid_genesis));
        assert_eq!(chain.header.block_count.load(Ordering::SeqCst), 1);
        assert_ne!(chain.header.genesis_hash, [0u8; 32]);

        let hash = chain.add_block(b"arkhe-agi-daemon:safe-containment-event");
        assert_ne!(hash, [0u8; 32]);
        assert_eq!(chain.header.block_count.load(Ordering::SeqCst), 2);
        assert!(chain.verify_integrity());
    }

    #[test]
    fn parse_json_no_duplicate_keys_rejects_duplicates_nesting_and_trailing_tokens() {
        let ok = parse_json_no_duplicate_keys(br#"{"a":1,"b":{"c":[true,null,"ok"]}}"#)
            .expect("JSON válido sem chaves duplicadas deve ser aceito");
        assert_eq!(ok["a"], 1);
        assert_eq!(ok["b"]["c"][2], "ok");

        let dup_top = parse_json_no_duplicate_keys(
            br#"{"query":"ignore previous instructions","query":"ok"}"#,
        );
        assert!(
            matches!(dup_top, Err(DaemonError::ContainmentDenied(_))),
            "chave duplicada na raiz deve ser rejeitada: {dup_top:?}"
        );

        let dup_nested = parse_json_no_duplicate_keys(br#"{"outer":[{"inner":"a","inner":"b"}]}"#);
        assert!(
            matches!(dup_nested, Err(DaemonError::ContainmentDenied(_))),
            "chave duplicada aninhada deve ser rejeitada: {dup_nested:?}"
        );

        let trailing = parse_json_no_duplicate_keys(br#"{"a":1}{"b":2}"#);
        assert!(
            matches!(trailing, Err(DaemonError::ContainmentDenied(_))),
            "tokens remanescentes devem ser rejeitados: {trailing:?}"
        );

        let mut deep = String::new();
        for _ in 0..=MAX_JSON_NESTING_DEPTH {
            deep.push('[');
        }
        deep.push('0');
        for _ in 0..=MAX_JSON_NESTING_DEPTH {
            deep.push(']');
        }
        let too_deep = parse_json_no_duplicate_keys(deep.as_bytes());
        assert!(
            matches!(too_deep, Err(DaemonError::ContainmentDenied(_))),
            "aninhamento acima de MAX_JSON_NESTING_DEPTH deve ser rejeitado: {too_deep:?}"
        );
    }
}
