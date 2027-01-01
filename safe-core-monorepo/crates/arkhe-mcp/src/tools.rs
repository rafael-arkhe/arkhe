//! As ferramentas do servidor: o que cada uma recebe, o que devolve, e a que
//! função **real** do `arkhe-verify` ela delega.
//!
//! # Por que este módulo não conhece o `rmcp`
//!
//! As funções daqui são Rust comum: recebem os argumentos já desserializados e
//! devolvem um [`ToolOutcome`]. O acoplamento com o protocolo MCP fica inteiro
//! em [`crate::server`]. A consequência prática é que os testes deste módulo
//! exercitam as ferramentas **diretamente**, sem um cliente MCP vivo.
//!
//! # As codificações são as do core
//!
//! Nada de novo é inventado aqui: **base64** para o que é arbitrário (payload,
//! folha, mensagem) e **hex** para o que é de tamanho fixo ou curto (digest,
//! assinatura, chave, raiz, prova) — exatamente a convenção documentada em
//! `arkhe_verify::encoding`, e os decodificadores usados são os de lá
//! ([`decode_base64`], [`decode_hex`]), não uma segunda implementação.
//!
//! O trust root é o único campo com uma diferença de forma: o core o interpreta
//! a partir de um JSON (um array de chaves em hex), e aqui ele chega como um
//! `Vec<String>` — que é serializado de volta àquela forma antes de
//! [`arkhe_verify::TrustRoot::parse`] rodar. A forma do core é preservada; o que
//! muda é só não obrigar quem chama a escapar JSON dentro de JSON.

use arkhe_core::strict_json::{parse_json_value_no_duplicate_keys, StrictJsonError};
use arkhe_prompt_detector::{PromptGuardPolicy, PromptInjectionDetector};
use serde::Serialize;
use serde_json::{json, Map, Value};

use arkhe_verify::encoding::{decode_base64, decode_hex};
use arkhe_verify::{CryptoSuite, TrustRoot};

/// Os argumentos de `arkhe_verify_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct Sha256Args {
    /// O payload, em base64 standard (com padding).
    pub payload_b64: String,
    /// O digest SHA-256 declarado para o payload, em hex (aceita `0x` e
    /// maiúsculas/minúsculas).
    pub expected_hex: String,
}

/// Os argumentos de `arkhe_verify_signature`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct SignatureArgs {
    /// A mensagem assinada, em base64 standard.
    pub message_b64: String,
    /// A assinatura Ed25519 (64 bytes) ou ML-DSA-65 (3309 bytes) da mensagem, em hex.
    pub signature_hex: String,
    /// A chave pública Ed25519 (32 bytes) ou ML-DSA-65 (1952 bytes) do signatário, em hex.
    pub public_key_hex: String,
    /// Suíte criptográfica opcional (`"v1-classic"` ou `"v2-pqc"`). Quando omitida,
    /// é inferida pelo tamanho da chave pública.
    #[serde(default)]
    pub suite: String,
    /// As chaves públicas em que a verificação confia, em hex. Um array vazio é
    /// válido e não confia em nada.
    pub trust_root: Vec<String>,
}

/// Os argumentos de `arkhe_verify_ml_dsa_65`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct MlDsa65SignatureArgs {
    /// A mensagem assinada, em base64 standard.
    pub message_b64: String,
    /// A assinatura ML-DSA-65 (FIPS 204, 3309 bytes) da mensagem, em hex.
    pub signature_hex: String,
    /// A chave pública ML-DSA-65 (1952 bytes) do signatário, em hex.
    pub public_key_hex: String,
    /// As chaves públicas em que a verificação confia, em hex (Ed25519 ou ML-DSA-65).
    pub trust_root: Vec<String>,
    /// Contexto FIPS 204 opcional em hex (vazio por padrão, equivalente a `&[]`).
    #[serde(default)]
    pub fips204_context_hex: String,
}

/// Os argumentos de `arkhe_verify_signature_for_suite`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct SuiteSignatureArgs {
    /// Suíte criptográfica (`"v1-classic"` para Ed25519 ou `"v2-pqc"` para ML-DSA-65).
    pub suite: String,
    /// A mensagem assinada, em base64 standard.
    pub message_b64: String,
    /// A assinatura da mensagem, em hex.
    pub signature_hex: String,
    /// A chave pública do signatário, em hex (32 bytes para Ed25519, 1952 bytes para ML-DSA-65).
    pub public_key_hex: String,
    /// As chaves públicas em que a verificação confia, em hex.
    pub trust_root: Vec<String>,
}

/// Os argumentos de `arkhe_verify_inclusion`.
///
/// Os nomes dos campos são os da função delegada
/// ([`arkhe_verify::verify_inclusion`] recebe `leaf_index` e `tree_size`). No
/// documento de atestação os mesmos valores aparecem como `merkle_leaf_index` e
/// `merkle_tree_size` — são os dois vocabulários do core para os mesmos dois
/// números, e esta ferramenta usa o da função que chama.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct InclusionArgs {
    /// A folha original, em base64 — os bytes que foram incluídos na árvore (o
    /// prefixo `0x00` do RFC 6962 é aplicado dentro do core).
    pub leaf_b64: String,
    /// A posição da folha na árvore (0-based).
    pub leaf_index: u64,
    /// O número de folhas da árvore a que `root_hex` pertence.
    pub tree_size: u64,
    /// A prova de inclusão: os digests irmãos concatenados, em hex (n × 32
    /// bytes).
    pub proof_hex: String,
    /// A raiz Merkle RFC 6962 conhecida, em hex.
    pub root_hex: String,
}

/// Os argumentos de `arkhe_verify_consistency`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct ConsistencyArgs {
    /// Tamanho da árvore anterior.
    pub first_size: u64,
    /// Tamanho da árvore posterior.
    pub second_size: u64,
    /// Raiz anterior em hex.
    pub first_root_hex: String,
    /// Raiz posterior em hex.
    pub second_root_hex: String,
    /// Prova de consistência RFC 6962 em hex (hashes concatenados).
    pub proof_hex: String,
}

/// Os argumentos de `arkhe_verify_rekor_set`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct RekorSetArgs {
    /// Corpo da entrada em base64.
    pub body: String,
    /// Timestamp de integração (segundos desde a época Unix).
    pub integrated_time: u64,
    /// Identificador do log em hex.
    pub log_id: String,
    /// Posição da entrada no log.
    pub log_index: u64,
    /// Assinatura `signedEntryTimestamp` em base64.
    pub signed_entry_timestamp_b64: String,
    /// Chave pública do log (Ed25519 ou ML-DSA-65) em hex.
    pub log_public_key_hex: String,
    /// Suíte criptográfica (`"v1-classic"` ou `"v2-pqc"`).
    #[serde(default)]
    pub suite: String,
    /// Chaves públicas confiáveis do log, em hex.
    pub trust_root: Vec<String>,
}

/// Os argumentos de `arkhe_verify_attestation`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
pub struct AttestationArgs {
    /// O documento de atestação, como JSON. O formato **é** a interface do
    /// pipeline do core: os quatro estágios leem os campos daqui, e é o mesmo
    /// documento que a página do `arkhe-verify-wasm` envia.
    pub attestation_json: String,
    /// As chaves públicas em que a verificação confia, em hex (32 bytes cada).
    pub trust_root: Vec<String>,
}

/// O que uma ferramenta devolve, antes de virar resposta MCP.
///
/// Os dois casos são a distinção central deste crate: ver a seção "Duas
/// espécies de 'não passou'" na documentação do [`crate`]. Um
/// [`ToolOutcome::Report`] **é** o relatório do `arkhe-verify` serializado sem
/// tradução — nenhum campo é renomeado, achatado ou reinterpretado por esta
/// crate, para que a forma que o agente vê seja a mesma que a casca nativa
/// documenta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOutcome {
    /// A verificação **rodou** e produziu um relatório do `arkhe-verify`.
    ///
    /// Isto inclui os vereditos negativos: uma prova que não fecha é um
    /// resultado — `ok: false`, com a causa e os dados no relatório.
    Report(Value),
    /// A verificação **não rodou**: os argumentos não puderam ser
    /// interpretados, e não existe relatório para algo que não foi verificado.
    Invalid(Value),
}

impl ToolOutcome {
    /// `true` se a verificação rodou, independentemente do veredito.
    ///
    /// É `false` só para [`ToolOutcome::Invalid`] — um relatório reprovado
    /// devolve `true`, porque um veredito negativo é um resultado.
    pub fn ran(&self) -> bool {
        matches!(self, Self::Report(_))
    }

    /// O JSON devolvido, com o relatório ou com a causa da rejeição.
    pub fn value(&self) -> &Value {
        match self {
            Self::Report(value) | Self::Invalid(value) => value,
        }
    }

    /// Aplica um [`UpstreamResponseSanitizer`] em modo fail-closed sobre este resultado.
    pub fn sanitize_with(self, sanitizer: &dyn UpstreamResponseSanitizer) -> Self {
        sanitizer.sanitize_outcome(self)
    }
}

/// Limite máximo de caracteres por campo textual inspecionado em respostas MCP upstream.
pub const MAX_MCP_RESPONSE_TEXT_CHARS: usize = 32_000;
/// Profundidade máxima de aninhamento JSON permitida na inspeção de respostas MCP upstream.
pub const MAX_MCP_RESPONSE_DEPTH: usize = 32;

/// Códigos de erro fail-closed padronizados pelo perfil `ARKHE-F0.1-STRICT-PARSING-PROFILE-v0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserRejectionCode {
    /// Candidato JSON malformado ou truncado (erro de sintaxe).
    Syntax,
    /// Chave duplicada ou colisão Unicode NFC detectada.
    DuplicateKey,
    /// Profundidade de aninhamento JSON acima do teto permitido.
    MaxDepth,
    /// Tokens remanescentes proibidos após objeto/array JSON raiz.
    TrailingData,
    /// Literal numérico não-finito proibido (`NaN`, `Infinity`, `-Infinity`, etc.).
    NonFiniteNumber,
    /// Falha de desserialização estrita F0.1.
    Deserialization,
    /// Bloco ou conteúdo MCP não suportado na fronteira do sanitizador.
    UnsupportedContent,
}

impl ParserRejectionCode {
    /// Código canônico `PARSER_REJECTED_*`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "PARSER_REJECTED_SYNTAX",
            Self::DuplicateKey => "PARSER_REJECTED_DUPLICATE_KEY",
            Self::MaxDepth => "PARSER_REJECTED_MAX_DEPTH",
            Self::TrailingData => "PARSER_REJECTED_TRAILING_DATA",
            Self::NonFiniteNumber => "PARSER_REJECTED_NON_FINITE_NUMBER",
            Self::Deserialization => "PARSER_REJECTED_DESERIALIZATION",
            Self::UnsupportedContent => "PARSER_REJECTED_UNSUPPORTED_CONTENT",
        }
    }

    /// Motivo curto estável correspondente ao código de rejeição.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Syntax => "invalid_json_candidate",
            Self::DuplicateKey => "duplicate_key",
            Self::MaxDepth => "max_depth_exceeded",
            Self::TrailingData => "trailing_data",
            Self::NonFiniteNumber => "non_finite_number",
            Self::Deserialization => "deserialization",
            Self::UnsupportedContent => "unsupported_content",
        }
    }
}

/// Rejeição estruturada fail-closed emitida pela máquina de estados F0.1.
///
/// Nunca ecoa o conteúdo bruto do payload malicioso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserRejection {
    /// Estado de classificação que originou a rejeição (`INVALID_JSON_CANDIDATE` ou `UNSUPPORTED_CONTENT`).
    pub state: &'static str,
    /// Código padronizado `PARSER_REJECTED_*`.
    pub code: ParserRejectionCode,
    /// Campo ou posição do bloco rejeitado (ex.: `content[0].text` ou `content[0]`).
    pub field: String,
    /// Limite máximo de profundidade quando aplicável (`PARSER_REJECTED_MAX_DEPTH`).
    pub max_depth: Option<usize>,
}

impl ParserRejection {
    /// Converte a rejeição em payload JSON estruturado fail-closed sem ecoar o payload bruto.
    pub fn to_value(&self) -> Value {
        let mut payload = Map::new();
        payload.insert("ok".to_string(), Value::Bool(false));
        payload.insert(
            "stage".to_string(),
            Value::String("upstream_response".to_string()),
        );
        payload.insert("state".to_string(), Value::String(self.state.to_string()));
        payload.insert(
            "code".to_string(),
            Value::String(self.code.as_str().to_string()),
        );
        payload.insert(
            "error".to_string(),
            Value::String(self.code.as_str().to_string()),
        );
        payload.insert(
            "reason".to_string(),
            Value::String(self.code.reason().to_string()),
        );
        payload.insert("field".to_string(), Value::String(self.field.clone()));
        if let Some(max_depth) = self.max_depth {
            payload.insert("max_depth".to_string(), json!(max_depth));
        }
        Value::Object(payload)
    }
}

/// Máquina de estados explícita de classificação de payload na fronteira de
/// sanitização MCP upstream (`ARKHE-F0.1-STRICT-PARSING-PROFILE-v0.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamPayloadClassification {
    /// Payload textual interpretado com sucesso como JSON estrito sob F0.1 (`VALID_JSON`).
    ValidJson(Value),
    /// Payload textual comum legítimo, não-JSON e não candidato JSON inválido (`PLAIN_TEXT`).
    PlainText,
    /// Candidato JSON inválido ou rejeitado pelo parser estrito F0.1 (`INVALID_JSON_CANDIDATE`).
    InvalidJsonCandidate(ParserRejection),
    /// Bloco ou conteúdo não suportado na fronteira do sanitizador (`UNSUPPORTED_CONTENT`).
    UnsupportedContent(ParserRejection),
}

impl UpstreamPayloadClassification {
    /// Nome canônico do estado conforme `ARKHE-F0.1-STRICT-PARSING-PROFILE-v0.1`.
    pub const fn state_name(&self) -> &'static str {
        match self {
            Self::ValidJson(_) => "VALID_JSON",
            Self::PlainText => "PLAIN_TEXT",
            Self::InvalidJsonCandidate(_) => "INVALID_JSON_CANDIDATE",
            Self::UnsupportedContent(_) => "UNSUPPORTED_CONTENT",
        }
    }

    /// Constrói a classificação fail-closed `UNSUPPORTED_CONTENT` para blocos não suportados.
    pub fn unsupported_content(field: &str) -> Self {
        Self::UnsupportedContent(ParserRejection {
            state: "UNSUPPORTED_CONTENT",
            code: ParserRejectionCode::UnsupportedContent,
            field: field.to_string(),
            max_depth: None,
        })
    }
}

/// Middleware fail-closed para validação e sanitização de respostas JSON-RPC upstream
/// antes da entrega ao cliente/agente MCP.
pub trait UpstreamResponseSanitizer: Send + Sync + std::fmt::Debug {
    /// Valida e sanitiza um campo textual individual de uma resposta upstream.
    ///
    /// Retorna `Ok(String)` com o texto sanitizado ou `Err(Value)` com um payload
    /// estruturado de rejeição fail-closed (sem ecoar o texto malicioso).
    fn sanitize_text(&self, field: &str, text: &str) -> Result<String, Value>;

    /// Valida e sanitiza recursivamente um valor JSON de resposta upstream.
    ///
    /// Retorna `Ok(Value)` com chaves e strings sanitizadas ou `Err(Value)` com
    /// payload estruturado de rejeição fail-closed.
    fn sanitize_json(&self, value: Value) -> Result<Value, Value>;

    /// Classifica deterministicamente um payload textual upstream segundo a
    /// máquina de estados `ARKHE-F0.1-STRICT-PARSING-PROFILE-v0.1` com
    /// profundidade máxima [`MAX_MCP_RESPONSE_DEPTH`].
    fn classify_text_payload(&self, field: &str, raw: &str) -> UpstreamPayloadClassification {
        classify_upstream_payload(field, raw, MAX_MCP_RESPONSE_DEPTH)
    }

    /// Tenta interpretar `raw` como JSON estrito (AACA-F0.1) e sanitizá-lo
    /// recursivamente via [`Self::sanitize_json`].
    ///
    /// - Retorna `Ok(Some(Value))` quando `raw` é `VALID_JSON` e foi sanitizado.
    /// - Retorna `Ok(None)` exclusivamente quando `raw` é `PLAIN_TEXT` legítimo
    ///   (nunca quando for candidato JSON inválido), permitindo que o chamador
    ///   delegue a [`Self::sanitize_text`].
    /// - Retorna `Err(Value)` em modo fail-closed com código `PARSER_REJECTED_*`
    ///   quando `raw` é `INVALID_JSON_CANDIDATE` ou `UNSUPPORTED_CONTENT`, ou
    ///   quando rejeitado por [`Self::sanitize_json`].
    fn sanitize_json_str(&self, field: &str, raw: &str) -> Result<Option<Value>, Value> {
        match self.classify_text_payload(field, raw) {
            UpstreamPayloadClassification::ValidJson(parsed) => {
                self.sanitize_json(parsed).map(Some)
            }
            UpstreamPayloadClassification::PlainText => Ok(None),
            UpstreamPayloadClassification::InvalidJsonCandidate(rejection)
            | UpstreamPayloadClassification::UnsupportedContent(rejection) => {
                Err(rejection.to_value())
            }
        }
    }

    /// Valida e sanitiza um [`ToolOutcome`] em modo fail-closed.
    fn sanitize_outcome(&self, outcome: ToolOutcome) -> ToolOutcome {
        match outcome {
            ToolOutcome::Report(value) => match self.sanitize_json(value) {
                Ok(sanitized) => ToolOutcome::Report(sanitized),
                Err(err_payload) => ToolOutcome::Invalid(err_payload),
            },
            ToolOutcome::Invalid(value) => match self.sanitize_json(value) {
                Ok(sanitized) => ToolOutcome::Invalid(sanitized),
                Err(err_payload) => ToolOutcome::Invalid(err_payload),
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct JsonGuardSpec<'a> {
    stage: Option<&'a str>,
    too_large_error: &'a str,
    nesting_error: &'a str,
    max_text_chars: usize,
    max_depth: usize,
}

fn build_guard_error(spec: JsonGuardSpec<'_>, mut payload: Map<String, Value>) -> Value {
    if let Some(stage) = spec.stage {
        payload.insert("ok".to_string(), Value::Bool(false));
        payload.insert("stage".to_string(), Value::String(stage.to_string()));
    }
    Value::Object(payload)
}

fn sanitize_text_with_spec(
    policy: &PromptGuardPolicy,
    spec: JsonGuardSpec<'_>,
    field: &str,
    text: &str,
) -> Result<String, Value> {
    let chars = text.chars().count();
    if chars > spec.max_text_chars {
        let mut payload = Map::new();
        payload.insert(
            "error".to_string(),
            Value::String(spec.too_large_error.to_string()),
        );
        payload.insert("field".to_string(), Value::String(field.to_string()));
        payload.insert("chars".to_string(), json!(chars));
        payload.insert("max_chars".to_string(), json!(spec.max_text_chars));
        return Err(build_guard_error(spec, payload));
    }
    if !policy.enabled {
        return Ok(text.to_string());
    }
    let detector = PromptInjectionDetector::shared();
    let detection =
        detector.detect_with_thresholds(text, policy.flag_threshold, policy.reject_threshold);
    if policy.should_reject(detection.verdict) {
        let mut payload = Map::new();
        payload.insert(
            "error".to_string(),
            Value::String("prompt_injection_blocked".to_string()),
        );
        payload.insert("field".to_string(), Value::String(field.to_string()));
        payload.insert(
            "verdict".to_string(),
            Value::String(format!("{:?}", detection.verdict)),
        );
        payload.insert("score".to_string(), json!(detection.score));
        payload.insert("matches".to_string(), json!(detection.matches));
        return Err(build_guard_error(spec, payload));
    }
    Ok(detector.sanitize(text))
}

fn sanitize_json_with_spec(
    policy: &PromptGuardPolicy,
    spec: JsonGuardSpec<'_>,
    path: &str,
    value: Value,
    depth: usize,
) -> Result<Value, Value> {
    if depth > spec.max_depth {
        let mut payload = Map::new();
        payload.insert(
            "error".to_string(),
            Value::String(spec.nesting_error.to_string()),
        );
        payload.insert("field".to_string(), Value::String(path.to_string()));
        payload.insert("max_depth".to_string(), json!(spec.max_depth));
        return Err(build_guard_error(spec, payload));
    }
    match value {
        Value::String(s) => sanitize_text_with_spec(policy, spec, path, &s).map(Value::String),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                out.push(sanitize_json_with_spec(
                    policy,
                    spec,
                    &item_path,
                    item,
                    depth + 1,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(obj) => {
            let mut out = Map::with_capacity(obj.len());
            for (k, v) in obj {
                let key_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                let sanitized_key = sanitize_text_with_spec(policy, spec, &key_path, &k)?;
                let sanitized_val = sanitize_json_with_spec(policy, spec, &key_path, v, depth + 1)?;
                out.insert(sanitized_key, sanitized_val);
            }
            Ok(Value::Object(out))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value),
    }
}

/// Inspeciona recursivamente os argumentos MCP recebidos em modo fail-closed,
/// reutilizando o mesmo motor [`PromptInjectionDetector::shared`] sem duplicar regras.
pub(crate) fn inspect_mcp_argument_map(
    arguments: Option<&Map<String, Value>>,
    max_text_chars: usize,
    max_depth: usize,
) -> Result<(), Value> {
    let Some(map) = arguments else {
        return Ok(());
    };
    let policy = PromptGuardPolicy::default();
    let spec = JsonGuardSpec {
        stage: None,
        too_large_error: "input_too_large",
        nesting_error: "argument_nesting_exceeded",
        max_text_chars,
        max_depth,
    };
    for (key, value) in map {
        sanitize_text_with_spec(&policy, spec, "argument_key", key)?;
        sanitize_json_with_spec(&policy, spec, key, value.clone(), 0)?;
    }
    Ok(())
}

/// Implementação canônica de [`UpstreamResponseSanitizer`] baseada em
/// [`PromptInjectionDetector::shared`] e [`PromptGuardPolicy`] de `arkhe-prompt-detector`.
#[derive(Debug, Clone)]
pub struct PromptDetectorResponseSanitizer {
    policy: PromptGuardPolicy,
    max_text_chars: usize,
    max_depth: usize,
}

impl Default for PromptDetectorResponseSanitizer {
    fn default() -> Self {
        Self::new()
    }
}

impl PromptDetectorResponseSanitizer {
    /// Cria o sanitizador padrão em modo fail-closed (`PromptGuardPolicy::default`).
    pub fn new() -> Self {
        Self {
            policy: PromptGuardPolicy::default(),
            max_text_chars: MAX_MCP_RESPONSE_TEXT_CHARS,
            max_depth: MAX_MCP_RESPONSE_DEPTH,
        }
    }

    /// Cria o sanitizador com uma [`PromptGuardPolicy`] explícita.
    pub fn with_policy(policy: PromptGuardPolicy) -> Self {
        Self {
            policy,
            max_text_chars: MAX_MCP_RESPONSE_TEXT_CHARS,
            max_depth: MAX_MCP_RESPONSE_DEPTH,
        }
    }

    /// Ajusta o limite máximo de caracteres por campo textual inspecionado.
    pub fn with_max_text_chars(mut self, max_text_chars: usize) -> Self {
        self.max_text_chars = max_text_chars;
        self
    }

    /// Ajusta a profundidade máxima de aninhamento JSON permitida.
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth;
        self
    }

    fn guard_spec(&self) -> JsonGuardSpec<'static> {
        JsonGuardSpec {
            stage: Some("upstream_response"),
            too_large_error: "response_too_large",
            nesting_error: "response_nesting_exceeded",
            max_text_chars: self.max_text_chars,
            max_depth: self.max_depth,
        }
    }
}

fn is_standalone_non_finite_literal(trimmed: &str) -> bool {
    matches!(
        trimmed,
        "NaN" | "-NaN" | "+NaN" | "Infinity" | "-Infinity" | "+Infinity"
    )
}

fn is_json_token_boundary(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b':' | b',' | b'[' | b'{' | b']' | b'}')
}

fn contains_unquoted_non_finite_literal(raw: &str) -> bool {
    const LITERALS: [&[u8]; 6] = [
        b"-Infinity",
        b"+Infinity",
        b"Infinity",
        b"-NaN",
        b"+NaN",
        b"NaN",
    ];
    let bytes = raw.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        let rest = &bytes[i..];
        let mut matched_len = None;
        for lit in LITERALS {
            if rest.starts_with(lit) {
                let left_ok = i == 0 || is_json_token_boundary(bytes[i - 1]);
                let end = i + lit.len();
                let right_ok = end == bytes.len() || is_json_token_boundary(bytes[end]);
                if left_ok && right_ok {
                    matched_len = Some(lit.len());
                    break;
                }
            }
        }
        if matched_len.is_some() {
            return true;
        }
        i += 1;
    }
    false
}

/// Classifica deterministicamente um payload textual upstream segundo o perfil
/// normativo `ARKHE-F0.1-STRICT-PARSING-PROFILE-v0.1`.
///
/// Regras fail-closed:
/// - `VALID_JSON`: `parse_json_value_no_duplicate_keys` sucede dentro de `max_depth`.
/// - `INVALID_JSON_CANDIDATE`: nunca degrada para `PLAIN_TEXT` / `sanitize_text`.
///   Cobre `DuplicateKey` (inclusive NFC), `MaxDepthExceeded`, `TrailingData` em
///   objetos/arrays, `Deserialization`, literais não-finitos (`NaN`, `Infinity`,
///   `-Infinity`, standalone ou embutidos em objetos/arrays) e qualquer candidato
///   iniciado por `{` ou `[` com sintaxe inválida/truncada.
/// - `PLAIN_TEXT`: apenas texto comum legítimo que não é candidato JSON inválido.
pub fn classify_upstream_payload(
    field: &str,
    raw: &str,
    max_depth: usize,
) -> UpstreamPayloadClassification {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return UpstreamPayloadClassification::PlainText;
    }
    if is_standalone_non_finite_literal(trimmed) {
        return UpstreamPayloadClassification::InvalidJsonCandidate(ParserRejection {
            state: "INVALID_JSON_CANDIDATE",
            code: ParserRejectionCode::NonFiniteNumber,
            field: field.to_string(),
            max_depth: None,
        });
    }

    let is_structured_json_candidate = trimmed.starts_with(['{', '[']);

    match parse_json_value_no_duplicate_keys(raw.as_bytes(), max_depth) {
        Ok(parsed) => UpstreamPayloadClassification::ValidJson(parsed),
        Err(StrictJsonError::Syntax(_)) => {
            if is_structured_json_candidate {
                let code = if contains_unquoted_non_finite_literal(trimmed) {
                    ParserRejectionCode::NonFiniteNumber
                } else {
                    ParserRejectionCode::Syntax
                };
                UpstreamPayloadClassification::InvalidJsonCandidate(ParserRejection {
                    state: "INVALID_JSON_CANDIDATE",
                    code,
                    field: field.to_string(),
                    max_depth: None,
                })
            } else {
                UpstreamPayloadClassification::PlainText
            }
        }
        Err(StrictJsonError::TrailingData(_)) if !is_structured_json_candidate => {
            UpstreamPayloadClassification::PlainText
        }
        Err(err) => {
            let (code, limit) = match err {
                StrictJsonError::DuplicateKey { .. } => (ParserRejectionCode::DuplicateKey, None),
                StrictJsonError::MaxDepthExceeded { max_depth } => {
                    (ParserRejectionCode::MaxDepth, Some(max_depth))
                }
                StrictJsonError::TrailingData(_) => (ParserRejectionCode::TrailingData, None),
                StrictJsonError::Deserialization(_) => (ParserRejectionCode::Deserialization, None),
                StrictJsonError::Syntax(_) => unreachable!("Syntax tratado acima"),
            };
            UpstreamPayloadClassification::InvalidJsonCandidate(ParserRejection {
                state: "INVALID_JSON_CANDIDATE",
                code,
                field: field.to_string(),
                max_depth: limit,
            })
        }
    }
}

impl UpstreamResponseSanitizer for PromptDetectorResponseSanitizer {
    fn sanitize_text(&self, field: &str, text: &str) -> Result<String, Value> {
        sanitize_text_with_spec(&self.policy, self.guard_spec(), field, text)
    }

    fn sanitize_json(&self, value: Value) -> Result<Value, Value> {
        sanitize_json_with_spec(&self.policy, self.guard_spec(), "", value, 0)
    }

    fn classify_text_payload(&self, field: &str, raw: &str) -> UpstreamPayloadClassification {
        classify_upstream_payload(field, raw, self.max_depth)
    }
}

/// Confere que `SHA-256(payload)` é o digest declarado.
///
/// Delega a [`arkhe_verify::verify_sha256`]. Um `expected_hex` malformado não é
/// rejeitado aqui: a função do core o reporta como veredito reprovado e devolve
/// o digest calculado de qualquer forma, porque o digest existe mesmo quando o
/// declarado não é hex. Rejeitado aqui é só o `payload_b64` que não decodifica —
/// sem os bytes não há o que digerir.
pub fn verify_sha256(args: Sha256Args) -> ToolOutcome {
    let payload = match decode_base64(&args.payload_b64) {
        Ok(payload) => payload,
        Err(err) => return invalid("payload_b64", &err.to_string()),
    };

    report(&arkhe_verify::verify_sha256(&payload, &args.expected_hex))
}

/// Confere uma assinatura Ed25519 **e** que a chave está no trust root.
///
/// Delega a [`arkhe_verify::verify_signature`]. O trust root é interpretado por
/// [`TrustRoot::parse`] — o parser do core —, então um trust root malformado
/// (chave que não é hex, ou que não tem 32 bytes) é uma rejeição de entrada: a
/// fachada nativa recebe um trust root já tipado, e um valor malformado não tem
/// como chegar a uma verificação.
pub fn verify_signature(args: SignatureArgs) -> ToolOutcome {
    let message = match decode_base64(&args.message_b64) {
        Ok(message) => message,
        Err(err) => return invalid("message_b64", &err.to_string()),
    };

    let signature = match decode_hex(&args.signature_hex) {
        Ok(signature) => signature,
        Err(err) => return invalid("signature_hex", &err.to_string()),
    };

    // O core lê o trust root de um JSON; o `Vec<String>` recebido é
    // serializado para exatamente aquela forma antes de `parse`.
    let trust_root_json = match serde_json::to_string(&args.trust_root) {
        Ok(json) => json,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    let trust_root = match TrustRoot::parse(&trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    let result = match args.suite.trim() {
        "" => {
            arkhe_verify::verify_signature(&message, &signature, &args.public_key_hex, &trust_root)
        }
        "v1-classic" => arkhe_verify::verify_signature_for_suite(
            CryptoSuite::V1Classic,
            &message,
            &signature,
            &args.public_key_hex,
            &trust_root,
        ),
        "v2-pqc" => arkhe_verify::verify_signature_for_suite(
            CryptoSuite::V2Pqc,
            &message,
            &signature,
            &args.public_key_hex,
            &trust_root,
        ),
        other => {
            return invalid(
                "suite",
                &format!(
                    "suíte criptográfica não suportada: `{other}` (use `v1-classic` ou `v2-pqc`)"
                ),
            );
        }
    };

    report(&result)
}

/// Confere uma assinatura ML-DSA-65 (FIPS 204) **e** que a chave está no trust root.
///
/// Delega a [`arkhe_verify::verify_ml_dsa_65`] (ou
/// [`arkhe_verify::verify_ml_dsa_65_with_context`] quando `fips204_context_hex`
/// não for vazio), que por sua vez delegam ao core `arkhe-verify-wasm`.
pub fn verify_ml_dsa_65(args: MlDsa65SignatureArgs) -> ToolOutcome {
    let message = match decode_base64(&args.message_b64) {
        Ok(message) => message,
        Err(err) => return invalid("message_b64", &err.to_string()),
    };

    let signature = match decode_hex(&args.signature_hex) {
        Ok(signature) => signature,
        Err(err) => return invalid("signature_hex", &err.to_string()),
    };

    let trust_root_json = match serde_json::to_string(&args.trust_root) {
        Ok(json) => json,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    let trust_root = match TrustRoot::parse(&trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    if args.fips204_context_hex.is_empty() {
        report(&arkhe_verify::verify_ml_dsa_65(
            &message,
            &signature,
            &args.public_key_hex,
            &trust_root,
        ))
    } else {
        let context = match decode_hex(&args.fips204_context_hex) {
            Ok(context) => context,
            Err(err) => return invalid("fips204_context_hex", &err.to_string()),
        };
        report(&arkhe_verify::verify_ml_dsa_65_with_context(
            &message,
            &signature,
            &args.public_key_hex,
            &trust_root,
            &context,
        ))
    }
}

/// Confere uma assinatura despachando pela suíte criptográfica declarada
/// (`"v1-classic"` ou `"v2-pqc"`), delegando a
/// [`arkhe_verify::verify_signature_for_suite`].
pub fn verify_signature_for_suite(args: SuiteSignatureArgs) -> ToolOutcome {
    let suite = match args.suite.as_str() {
        "v1-classic" => arkhe_verify::CryptoSuite::V1Classic,
        "v2-pqc" => arkhe_verify::CryptoSuite::V2Pqc,
        other => return invalid("suite", &format!("suíte desconhecida: {other}")),
    };

    let message = match decode_base64(&args.message_b64) {
        Ok(message) => message,
        Err(err) => return invalid("message_b64", &err.to_string()),
    };

    let signature = match decode_hex(&args.signature_hex) {
        Ok(signature) => signature,
        Err(err) => return invalid("signature_hex", &err.to_string()),
    };

    let trust_root_json = match serde_json::to_string(&args.trust_root) {
        Ok(json) => json,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    let trust_root = match TrustRoot::parse(&trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    report(&arkhe_verify::verify_signature_for_suite(
        suite,
        &message,
        &signature,
        &args.public_key_hex,
        &trust_root,
    ))
}

/// Confere uma prova de inclusão Merkle RFC 6962 contra uma raiz conhecida.
///
/// Delega a [`arkhe_verify::verify_inclusion`]. A prova é a concatenação crua
/// dos digests irmãos em hex; a folha vai em base64, porque é arbitrária.
pub fn verify_inclusion(args: InclusionArgs) -> ToolOutcome {
    let leaf = match decode_base64(&args.leaf_b64) {
        Ok(leaf) => leaf,
        Err(err) => return invalid("leaf_b64", &err.to_string()),
    };

    let proof = match decode_hex(&args.proof_hex) {
        Ok(proof) => proof,
        Err(err) => return invalid("proof_hex", &err.to_string()),
    };

    report(&arkhe_verify::verify_inclusion(
        &leaf,
        args.leaf_index,
        args.tree_size,
        &proof,
        &args.root_hex,
    ))
}

/// O pipeline completo — as quatro verificações compostas — sobre um documento
/// de atestação.
///
/// Delega a [`arkhe_verify::verify_attestation`], que é a função do core para o
/// pipeline: ela avalia os quatro estágios **independentemente** e reporta cada
/// um, então uma atestação que falha só no quórum volta com `quorum: false` e os
/// outros três `true`.
///
/// É por aqui que o quórum de witnesses é verificado: o documento traz os
/// witnesses e o `quorum_threshold`, e o pipeline chama o quórum do core. Não há
/// ferramenta separada de quórum — ver "Por que o quórum não tem ferramenta
/// própria" na documentação do [`crate`] para a escolha e o que ela custa.
///
/// Um documento que não é JSON **não** é rejeitado aqui: o core o reporta como
/// atestação reprovada nos quatro estágios mais a causa, porque o formato JSON é
/// a interface do pipeline e a fachada nativa não o reinterpreta.
pub fn verify_attestation(args: AttestationArgs) -> ToolOutcome {
    let trust_root_json = match serde_json::to_string(&args.trust_root) {
        Ok(json) => json,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    let trust_root = match TrustRoot::parse(&trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };

    report(&arkhe_verify::verify_attestation(
        &args.attestation_json,
        &trust_root,
    ))
}

/// Confere uma prova de consistência Merkle RFC 6962 delegando a [`arkhe_verify::verify_consistency`].
pub fn verify_consistency(args: ConsistencyArgs) -> ToolOutcome {
    let proof = match decode_hex(&args.proof_hex) {
        Ok(proof) => proof,
        Err(err) => return invalid("proof_hex", &err.to_string()),
    };
    report(&arkhe_verify::verify_consistency(
        args.first_size,
        args.second_size,
        &args.first_root_hex,
        &args.second_root_hex,
        &proof,
    ))
}

/// Confere um Rekor `signedEntryTimestamp` (SET) delegando a [`arkhe_verify::verify_rekor_set`].
pub fn verify_rekor_set(args: RekorSetArgs) -> ToolOutcome {
    let suite = match args.suite.as_str() {
        "" | "v1-classic" => arkhe_verify::CryptoSuite::V1Classic,
        "v2-pqc" => arkhe_verify::CryptoSuite::V2Pqc,
        other => return invalid("suite", &format!("suíte desconhecida: {other}")),
    };
    let trust_root_json = match serde_json::to_string(&args.trust_root) {
        Ok(json) => json,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };
    let trust_root = match TrustRoot::parse(&trust_root_json) {
        Ok(trust_root) => trust_root,
        Err(err) => return invalid("trust_root", &err.to_string()),
    };
    let input = arkhe_verify::RekorSetInput {
        body: args.body,
        integrated_time: args.integrated_time,
        log_id: args.log_id,
        log_index: args.log_index,
        signed_entry_timestamp_b64: args.signed_entry_timestamp_b64,
        log_public_key_hex: args.log_public_key_hex,
        suite,
    };
    report(&arkhe_verify::verify_rekor_set(&input, &trust_root))
}

/// Serializa um relatório do `arkhe-verify` sem traduzir nada.
///
/// A falha de serialização é inalcançável para os quatro relatórios concretos
/// (todos são `Serialize` derivado de campos simples), mas não é `unwrap()`: se
/// ela acontecesse, seria uma entrada que não produziu relatório — o mesmo caso
/// de [`ToolOutcome::Invalid`].
fn report<T: Serialize>(report: &T) -> ToolOutcome {
    match serde_json::to_value(report) {
        Ok(value) => ToolOutcome::Report(value),
        Err(err) => invalid("report", &err.to_string()),
    }
}

/// Uma rejeição de entrada, na forma que o agente lê.
///
/// O campo `stage` existe para que uma rejeição não seja confundida com um
/// veredito: os relatórios do `arkhe-verify` também têm `ok`, então
/// `{"ok": false, "stage": "input"}` diz que a verificação **não rodou**,
/// enquanto `{"ok": false}` com os campos do relatório diz que ela rodou e
/// reprovou.
pub(crate) fn invalid(field: &str, cause: &str) -> ToolOutcome {
    ToolOutcome::Invalid(json!({
        "ok": false,
        "stage": "input",
        "field": field,
        "error": cause,
    }))
}

// --- Contrato do Sidecar MCP Sandboxed (`browser.*`) -------------------------

pub use crate::tools_browser::{
    browser_tool_schemas, validate_browser_host, validate_browser_ip, BrowserClickArgs,
    BrowserExtractDomArgs, BrowserFillArgs, BrowserNavigateArgs, BrowserSandboxConfig,
    BROWSER_TOOL_NAMES, DEFAULT_BROWSER_MAX_CONCURRENT_SESSIONS,
    DEFAULT_BROWSER_MAX_RESPONSE_BYTES, DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
    DEFAULT_BROWSER_SESSION_TTL_MS,
};

#[cfg(test)]
mod tests {
    use super::*;

    use arkhe_verify::encoding::encode_hex;
    use ed25519_dalek::{Signer, SigningKey};

    // --- fixtures -----------------------------------------------------------

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public_hex(seed: u8) -> String {
        encode_hex(signing_key(seed).verifying_key().as_bytes())
    }

    fn base64_encode(bytes: &[u8]) -> String {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        STANDARD.encode(bytes)
    }

    /// O digest da fixture, calculado com o `sha2` do teste — **não** pelo
    /// `arkhe-verify`.
    ///
    /// Não é preciosismo: montar a atestação com a mesma função que a verifica
    /// faria a fixture confirmar o que a própria implementação produz. O
    /// `arkhe-verify` não reexporta `sha256_bytes` na raiz (o core o tem, a
    /// fachada não), então o caminho independente também é o mais direto.
    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        encode_hex(&Sha256::digest(bytes))
    }

    // --- leitura do valor devolvido -----------------------------------------
    //
    // Os `Value` são indexados por nome de campo e os acessores abaixo falham
    // alto quando o campo não tem o tipo esperado: se o `arkhe-verify` mudasse a
    // forma de um relatório, o teste diria *isso*, em vez de comparar `Null`
    // silenciosamente.

    fn boolean(value: &Value, field: &str) -> bool {
        value[field]
            .as_bool()
            .expect("campo booleano ausente no valor")
    }

    fn text<'a>(value: &'a Value, field: &str) -> &'a str {
        value[field]
            .as_str()
            .expect("campo textual ausente no valor")
    }

    /// Uma prova de inclusão **de verdade** de uma árvore de 5 folhas, com a
    /// mesma `ct-merkle` que o core usa.
    fn inclusion_fixture() -> (Vec<u8>, u64, u64, Vec<u8>, String) {
        use ct_merkle::mem_backed_tree::MemoryBackedTree;
        use sha2::Sha256;

        let leaves: Vec<Vec<u8>> = (0..5)
            .map(|index| format!("artifact-{index}").into_bytes())
            .collect();
        let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
        for leaf in &leaves {
            tree.push(leaf.clone());
        }
        let proof = tree.prove_inclusion(2).as_bytes().to_vec();
        let root = encode_hex(&arkhe_verify::merkle_root_from_leaves(&leaves));
        (leaves[2].clone(), 2, 5, proof, root)
    }

    /// Uma atestação que passa nos quatro estágios.
    ///
    /// O *subject* é montado pelo próprio core
    /// ([`arkhe_verify::attestation_subject`]), assinado por chaves
    /// determinísticas, e depois a atestação é remontada com as assinaturas. O
    /// mesmo caminho que o `arkhe-verify` usa nos testes dele: o core define o
    /// que se assina, e o teste assina exatamente aquilo.
    fn passing_attestation() -> (String, Vec<String>) {
        let (leaf, leaf_index, tree_size, proof, root) = inclusion_fixture();

        let doc = |signature_hex: &str, witnesses: Value| {
            json!({
                "payload_b64": base64_encode(&leaf),
                "payload_sha256_hex": sha256_hex(&leaf),
                "merkle_leaf_index": leaf_index,
                "merkle_tree_size": tree_size,
                "merkle_proof_hex": encode_hex(&proof),
                "merkle_root_hex": root,
                "signer_public_key_hex": public_hex(1),
                "signature_hex": signature_hex,
                "witnesses": witnesses,
                "quorum_threshold": 2,
            })
            .to_string()
        };

        let subject = arkhe_verify::attestation_subject(&doc("", json!([]))).expect("subject");
        let signer_signature = encode_hex(&signing_key(1).sign(&subject).to_bytes());
        let witnesses = json!([
            {
                "public_key_hex": public_hex(2),
                "signature_hex": encode_hex(&signing_key(2).sign(&subject).to_bytes()),
            },
            {
                "public_key_hex": public_hex(3),
                "signature_hex": encode_hex(&signing_key(3).sign(&subject).to_bytes()),
            },
        ]);

        (
            doc(&signer_signature, witnesses),
            vec![public_hex(1), public_hex(2), public_hex(3)],
        )
    }

    // --- sha256 -------------------------------------------------------------

    #[test]
    fn sha256_verifies_a_known_answer_vector() {
        // SHA-256("abc"), o vetor clássico de FIPS 180-4.
        let outcome = verify_sha256(Sha256Args {
            payload_b64: base64_encode(b"abc"),
            expected_hex: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                .to_string(),
        });

        assert!(outcome.ran(), "a verificação rodou");
        let value = outcome.value();
        assert!(boolean(value, "ok"));
        assert_eq!(
            text(value, "computed_hex"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(value["error"].is_null());
    }

    #[test]
    fn a_wrong_digest_is_a_report_and_not_a_rejection() {
        let outcome = verify_sha256(Sha256Args {
            payload_b64: base64_encode(b"abc"),
            expected_hex: "00".repeat(32),
        });

        assert!(
            outcome.ran(),
            "um veredito negativo é um resultado: a verificação rodou"
        );
        let value = outcome.value();
        assert!(!boolean(value, "ok"));
        assert!(
            value.get("stage").is_none(),
            "sem `stage`: isto é um relatório, não uma rejeição de entrada"
        );
        assert!(
            value["computed_hex"].is_string(),
            "o digest calculado vem junto do veredito"
        );
    }

    #[test]
    fn a_payload_that_is_not_base64_is_rejected_before_any_verification() {
        let outcome = verify_sha256(Sha256Args {
            payload_b64: "!!! isto não é base64 !!!".to_string(),
            expected_hex: "00".repeat(32),
        });

        assert!(!outcome.ran(), "não há verificação sem os bytes");
        let value = outcome.value();
        assert!(!boolean(value, "ok"));
        assert_eq!(text(value, "stage"), "input");
        assert_eq!(text(value, "field"), "payload_b64");
        assert!(!text(value, "error").is_empty());
    }

    // --- signature ----------------------------------------------------------

    #[test]
    fn signature_accepts_a_trusted_key() {
        let message = b"arkhe-os: subject under signature";
        let outcome = verify_signature(SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: encode_hex(&signing_key(1).sign(message).to_bytes()),
            public_key_hex: public_hex(1),
            trust_root: vec![public_hex(1), public_hex(2)],
            suite: String::new(),
        });

        assert!(outcome.ran());
        let value = outcome.value();
        assert!(boolean(value, "ok"), "erro: {}", value["error"]);
        assert!(boolean(value, "trusted"));
    }

    #[test]
    fn signature_accepts_ml_dsa_65_via_v2_pqc_and_rejects_unknown_suite() {
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x55u8; 32]);
        let pk_hex = encode_hex(&pk.to_bytes());
        let message = b"arkhe-mcp: ml-dsa-65 verification";
        let sig = sk
            .sign_deterministic(message, b"arkhe-hybrid-pqc-v1")
            .expect("assinatura ml-dsa-65");

        let outcome = verify_signature(SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: encode_hex(&sig),
            public_key_hex: pk_hex.clone(),
            trust_root: vec![pk_hex.clone()],
            suite: "v2-pqc".to_string(),
        });
        assert!(outcome.ran());
        let value = outcome.value();
        assert!(boolean(value, "ok"), "erro: {}", value["error"]);
        assert!(boolean(value, "trusted"));

        let bad_suite = verify_signature(SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: encode_hex(&sig),
            public_key_hex: pk_hex.clone(),
            trust_root: vec![pk_hex],
            suite: "v99-invalida".to_string(),
        });
        assert!(!bad_suite.ran());
        assert_eq!(text(bad_suite.value(), "stage"), "input");
        assert_eq!(text(bad_suite.value(), "field"), "suite");
    }

    #[test]
    fn signature_reports_an_untrusted_key_without_rejecting_the_call() {
        let message = b"arkhe-os: subject under signature";
        let outcome = verify_signature(SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: encode_hex(&signing_key(9).sign(message).to_bytes()),
            public_key_hex: public_hex(9),
            trust_root: vec![public_hex(1)],
            suite: String::new(),
        });

        assert!(
            outcome.ran(),
            "a assinatura confere; quem falhou foi a confiança"
        );
        let value = outcome.value();
        assert!(!boolean(value, "ok"));
        assert!(
            !boolean(value, "trusted"),
            "o relatório separa `trusted` do veredito — é o que o booleano da casca wasm perde"
        );
        assert!(text(value, "error").contains("trust root"));
    }

    #[test]
    fn a_malformed_trust_root_is_rejected_before_any_verification() {
        let message = b"x";
        let outcome = verify_signature(SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: encode_hex(&signing_key(1).sign(message).to_bytes()),
            public_key_hex: public_hex(1),
            // Uma chave de 3 bytes: o `TrustRoot` do core exige 32 (Ed25519) ou 1952 (ML-DSA-65).
            trust_root: vec!["abc".to_string()],
            suite: String::new(),
        });

        assert!(!outcome.ran());
        let value = outcome.value();
        assert_eq!(text(value, "stage"), "input");
        assert_eq!(text(value, "field"), "trust_root");
    }

    #[test]
    fn ml_dsa_65_and_suite_tools_verify_valid_and_reject_invalid_suite() {
        let message = b"arkhe-mcp: ml-dsa-65 subject";
        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[19u8; 32]);
        let pk_hex = encode_hex(&pk.to_bytes());
        let sig = sk
            .sign_deterministic(message, b"arkhe-hybrid-pqc-v1")
            .expect("sign");
        let sig_hex = encode_hex(&sig);

        let direct = verify_ml_dsa_65(MlDsa65SignatureArgs {
            message_b64: base64_encode(message),
            signature_hex: sig_hex.clone(),
            public_key_hex: pk_hex.clone(),
            trust_root: vec![pk_hex.clone()],
            fips204_context_hex: String::new(),
        });
        assert!(direct.ran());
        assert!(boolean(direct.value(), "ok"));
        assert!(boolean(direct.value(), "trusted"));

        let suite_ok = verify_signature_for_suite(SuiteSignatureArgs {
            suite: "v2-pqc".to_string(),
            message_b64: base64_encode(message),
            signature_hex: sig_hex.clone(),
            public_key_hex: pk_hex.clone(),
            trust_root: vec![pk_hex.clone()],
        });
        assert!(suite_ok.ran());
        assert!(boolean(suite_ok.value(), "ok"));

        let suite_bad = verify_signature_for_suite(SuiteSignatureArgs {
            suite: "unknown-suite".to_string(),
            message_b64: base64_encode(message),
            signature_hex: sig_hex,
            public_key_hex: pk_hex.clone(),
            trust_root: vec![pk_hex],
        });
        assert!(!suite_bad.ran());
        assert_eq!(text(suite_bad.value(), "field"), "suite");
    }

    // --- inclusion ----------------------------------------------------------

    #[test]
    fn inclusion_verifies_a_real_proof() {
        let (leaf, leaf_index, tree_size, proof, root) = inclusion_fixture();
        let outcome = verify_inclusion(InclusionArgs {
            leaf_b64: base64_encode(&leaf),
            leaf_index,
            tree_size,
            proof_hex: encode_hex(&proof),
            root_hex: root.clone(),
        });

        assert!(outcome.ran());
        let value = outcome.value();
        assert!(boolean(value, "ok"), "erro: {}", value["error"]);
        assert_eq!(value["leaf_index"].as_u64(), Some(leaf_index));
        assert_eq!(value["tree_size"].as_u64(), Some(tree_size));
        assert_eq!(text(value, "root_hex"), root);
    }

    #[test]
    fn inclusion_reports_a_tampered_proof_as_a_negative_verdict() {
        let (leaf, leaf_index, tree_size, mut proof, root) = inclusion_fixture();
        proof[0] ^= 0x01;

        let outcome = verify_inclusion(InclusionArgs {
            leaf_b64: base64_encode(&leaf),
            leaf_index,
            tree_size,
            proof_hex: encode_hex(&proof),
            root_hex: root.clone(),
        });

        assert!(outcome.ran(), "a prova foi verificada; ela é que não fecha");
        let value = outcome.value();
        assert!(!boolean(value, "ok"));
        assert_eq!(
            text(value, "root_hex"),
            root,
            "o relatório ecoa a raiz pedida"
        );
        assert!(value["error"].is_string());
    }

    #[test]
    fn an_odd_length_proof_hex_is_rejected() {
        let (leaf, leaf_index, tree_size, _proof, root) = inclusion_fixture();
        let outcome = verify_inclusion(InclusionArgs {
            leaf_b64: base64_encode(&leaf),
            leaf_index,
            tree_size,
            proof_hex: "abc".to_string(),
            root_hex: root,
        });

        assert!(!outcome.ran());
        assert_eq!(text(outcome.value(), "field"), "proof_hex");
    }

    // --- attestation --------------------------------------------------------

    #[test]
    fn attestation_runs_the_whole_pipeline_and_all_four_stages_pass() {
        let (attestation_json, trust_root) = passing_attestation();
        let outcome = verify_attestation(AttestationArgs {
            attestation_json,
            trust_root,
        });

        assert!(outcome.ran());
        let value = outcome.value();
        assert!(boolean(value, "ok"), "erro: {}", value["error"]);
        assert!(boolean(value, "sha256"));
        assert!(boolean(value, "signature"));
        assert!(boolean(value, "inclusion"));
        assert!(boolean(value, "quorum"), "o quórum roda dentro do pipeline");
    }

    #[test]
    fn attestation_without_witnesses_fails_only_the_quorum_stage() {
        let (attestation_json, trust_root) = passing_attestation();
        let mut stripped: Value = serde_json::from_str(&attestation_json).expect("parse");
        stripped["witnesses"] = json!([]);

        let outcome = verify_attestation(AttestationArgs {
            attestation_json: stripped.to_string(),
            trust_root,
        });

        let value = outcome.value();
        assert!(
            !boolean(value, "ok"),
            "sem quórum o pipeline reprova — mas só ele"
        );
        assert!(boolean(value, "sha256"));
        assert!(boolean(value, "signature"));
        assert!(boolean(value, "inclusion"));
        assert!(!boolean(value, "quorum"));
    }

    #[test]
    fn a_malformed_attestation_document_is_the_cores_report_not_this_crates() {
        // O caso que a fronteira não intercepta, de propósito: o formato JSON do
        // documento **é** a interface do pipeline, e quem o interpreta é o core.
        let outcome = verify_attestation(AttestationArgs {
            attestation_json: "isto não é json".to_string(),
            trust_root: vec![public_hex(1)],
        });

        assert!(
            outcome.ran(),
            "o core reporta a atestação malformada; ele não a rejeita na fronteira"
        );
        let value = outcome.value();
        assert!(!boolean(value, "ok"));
        assert!(!boolean(value, "sha256"));
        assert!(!boolean(value, "signature"));
        assert!(!boolean(value, "inclusion"));
        assert!(!boolean(value, "quorum"));
        assert!(text(value, "error").contains("JSON"));
    }

    #[test]
    fn an_unknown_field_in_the_attestation_is_not_a_rejection() {
        // Um campo desconhecido não é rejeição de fronteira MCP: o core roda e
        // retorna veredito estruturado `ok: false` com erro de desserialização
        // estrita (`deny_unknown_fields`, F0.1).
        let (attestation_json, trust_root) = passing_attestation();
        let mut doc: Value = serde_json::from_str(&attestation_json).expect("parse");
        doc["campo_que_ninguem_le"] = json!("ignorado");

        let outcome = verify_attestation(AttestationArgs {
            attestation_json: doc.to_string(),
            trust_root,
        });

        assert!(outcome.ran());
        assert!(!boolean(outcome.value(), "ok"));
        assert!(text(outcome.value(), "error").contains("unknown field"));
    }

    // --- a forma da rejeição ------------------------------------------------

    #[test]
    fn a_rejection_is_distinguishable_from_a_negative_verdict() {
        let rejected = verify_sha256(Sha256Args {
            payload_b64: "não é base64".to_string(),
            expected_hex: "00".to_string(),
        });
        let negative = verify_sha256(Sha256Args {
            payload_b64: base64_encode(b"abc"),
            expected_hex: "00".repeat(32),
        });

        assert_eq!(text(rejected.value(), "stage"), "input");
        assert!(negative.value().get("stage").is_none());
        assert_eq!(
            boolean(rejected.value(), "ok"),
            boolean(negative.value(), "ok")
        );
        assert!(!rejected.ran());
        assert!(negative.ran());
    }

    #[test]
    fn consistency_tool_verifies_valid_rfc6962_proof_and_rejects_tampering() {
        use ct_merkle::mem_backed_tree::MemoryBackedTree;
        use sha2::Sha256;

        let leaves: Vec<Vec<u8>> = (0..6)
            .map(|index| format!("consistency-leaf-{index}").into_bytes())
            .collect();
        let mut tree = MemoryBackedTree::<Sha256, Vec<u8>>::new();
        for leaf in &leaves[..3] {
            tree.push(leaf.clone());
        }
        let first_root = encode_hex(tree.root().as_bytes().as_slice());
        for leaf in &leaves[3..] {
            tree.push(leaf.clone());
        }
        let second_root = encode_hex(tree.root().as_bytes().as_slice());
        let proof = tree.prove_consistency(3).as_bytes().to_vec();

        let ok_outcome = verify_consistency(ConsistencyArgs {
            first_size: 3,
            second_size: 6,
            first_root_hex: first_root.clone(),
            second_root_hex: second_root.clone(),
            proof_hex: encode_hex(&proof),
        });
        assert!(ok_outcome.ran());
        assert!(boolean(ok_outcome.value(), "ok"));

        let mut bad_proof = proof;
        bad_proof[0] ^= 0xFF;
        let bad_outcome = verify_consistency(ConsistencyArgs {
            first_size: 3,
            second_size: 6,
            first_root_hex: first_root,
            second_root_hex: second_root,
            proof_hex: encode_hex(&bad_proof),
        });
        assert!(bad_outcome.ran());
        assert!(!boolean(bad_outcome.value(), "ok"));
    }

    #[test]
    fn rekor_set_tool_verifies_valid_and_rejects_tampered_set() {
        let body = base64_encode(b"set-leaf");
        let canonical = format!(
            r#"{{"body":"{}","integratedTime":1700000100,"logID":"log01","logIndex":7}}"#,
            body
        );
        let sig = signing_key(1).sign(canonical.as_bytes()).to_bytes();

        let ok_outcome = verify_rekor_set(RekorSetArgs {
            body: body.clone(),
            integrated_time: 1_700_000_100,
            log_id: "log01".to_string(),
            log_index: 7,
            signed_entry_timestamp_b64: base64_encode(&sig),
            log_public_key_hex: public_hex(1),
            suite: "v1-classic".to_string(),
            trust_root: vec![public_hex(1)],
        });
        assert!(ok_outcome.ran());
        assert!(boolean(ok_outcome.value(), "ok"));

        let bad_outcome = verify_rekor_set(RekorSetArgs {
            body,
            integrated_time: 1_700_000_101,
            log_id: "log01".to_string(),
            log_index: 7,
            signed_entry_timestamp_b64: base64_encode(&sig),
            log_public_key_hex: public_hex(1),
            suite: "v1-classic".to_string(),
            trust_root: vec![public_hex(1)],
        });
        assert!(bad_outcome.ran());
        assert!(!boolean(bad_outcome.value(), "ok"));
    }

    // --- contrato browser.* e BrowserSandboxConfig --------------------------

    #[test]
    fn browser_sandbox_config_rejects_empty_wildcards_and_zero_limits() {
        assert!(BrowserSandboxConfig::new(vec![], 2, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["*".to_string()], 2, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["*.example.com".to_string()], 2, 5_000).is_err());
        assert!(
            BrowserSandboxConfig::new(vec!["https://example.com".to_string()], 2, 5_000).is_err()
        );
        assert!(BrowserSandboxConfig::new(vec!["169.254.169.254".to_string()], 2, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 2, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["example.com".to_string()], 0, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["example.com".to_string()], 2, 0).is_err());
        assert!(
            BrowserSandboxConfig::new(vec!["example.com".to_string()], 2, 5_000)
                .expect("config válida")
                .with_max_response_bytes(0)
                .is_err()
        );
    }

    #[test]
    fn browser_sandbox_config_enforces_allowlist_and_anti_ssrf_rules() {
        let cfg = BrowserSandboxConfig {
            allowed_domains: vec!["127.0.0.1".to_string()],
            max_concurrent_sessions: 2,
            session_ttl_ms: 5_000,
            max_response_bytes: DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
            allow_loopback_for_tests: false,
        }
        .with_allow_loopback_for_tests(true)
        .expect("config válida");

        let ok = cfg
            .validate_url("http://127.0.0.1:8080/portal/index.html")
            .expect("URL na allowlist deve passar");
        assert_eq!(ok.host_str(), Some("127.0.0.1"));

        // Domínio fora da allowlist e ataques SSRF (alinhados ao FetchUrlTool)
        for bad_url in [
            "https://evil.example.com/exfil",
            "http://169.254.169.254/latest/meta-data/",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "http://user:pass@127.0.0.1:8080/",
            "http://127.0.0.1:8080/../secret",
            "http://127.0.0.1:8080/%2e%2e/secret",
            "http://127.0.0.1:8080/foo\\bar",
            "http://127.0.0.1:8080/a//b",
            "http://127.0.0.1:8080/\nX-Header: 1",
        ] {
            assert!(
                cfg.validate_url(bad_url).is_err(),
                "URL maliciosa ou fora da allowlist deveria ser rejeitada: {bad_url}"
            );
        }
    }

    #[test]
    fn browser_tool_schemas_are_strict_and_reject_unknown_fields() {
        let schemas = browser_tool_schemas();
        for name in BROWSER_TOOL_NAMES {
            let schema = schemas
                .get(name)
                .unwrap_or_else(|| panic!("schema ausente para `{name}`"));
            assert_eq!(
                schema.get("additionalProperties").and_then(Value::as_bool),
                Some(false),
                "schema de `{name}` deve declarar additionalProperties=false"
            );
            assert!(
                schema
                    .get("properties")
                    .and_then(Value::as_object)
                    .is_some(),
                "schema de `{name}` deve declarar properties"
            );
        }

        // Campos desconhecidos são rejeitados na desserialização fail-closed.
        let extra = json!({
            "session_id": "sess-1",
            "url": "http://127.0.0.1:8080/",
            "extra_field": true
        });
        assert!(serde_json::from_value::<BrowserNavigateArgs>(extra).is_err());
    }

    // --- máquina de estados F0.1 (WP-02) ------------------------------------

    #[test]
    fn classify_upstream_payload_enforces_f01_state_machine_and_fail_closed_codes() {
        let sanitizer = PromptDetectorResponseSanitizer::default();

        // VALID_JSON
        let valid = classify_upstream_payload(
            "content[0].text",
            r#"{"status":"ok","items":[1,2]}"#,
            MAX_MCP_RESPONSE_DEPTH,
        );
        assert_eq!(valid.state_name(), "VALID_JSON");
        assert!(matches!(valid, UpstreamPayloadClassification::ValidJson(_)));
        assert!(sanitizer
            .sanitize_json_str("content[0].text", r#"{"status":"ok"}"#)
            .expect("JSON válido")
            .is_some());

        // PLAIN_TEXT (inclusive texto iniciado por número como status HTTP)
        for plain in ["relatório verificado", "200 OK - concluído", "   "] {
            let classified =
                classify_upstream_payload("content[0].text", plain, MAX_MCP_RESPONSE_DEPTH);
            assert_eq!(classified.state_name(), "PLAIN_TEXT");
            assert!(matches!(
                classified,
                UpstreamPayloadClassification::PlainText
            ));
            assert_eq!(
                sanitizer
                    .sanitize_json_str("content[0].text", plain)
                    .expect("texto comum não deve falhar"),
                None
            );
        }

        // INVALID_JSON_CANDIDATE: JSON truncado `{` e `[` nunca degrada para Ok(None)
        for truncated in [r#"{"a":1"#, r#"[1, 2"#] {
            let err = sanitizer
                .sanitize_json_str("content[0].text", truncated)
                .expect_err("JSON truncado deve rejeitar fail-closed");
            assert_eq!(err["state"], "INVALID_JSON_CANDIDATE");
            assert_eq!(err["code"], "PARSER_REJECTED_SYNTAX");
            assert_eq!(err["error"], "PARSER_REJECTED_SYNTAX");
        }

        // INVALID_JSON_CANDIDATE: NaN / Infinity / -Infinity standalone e embutidos
        for non_finite in [
            "NaN",
            "Infinity",
            "-Infinity",
            r#"{"v":NaN}"#,
            r#"[Infinity,-Infinity]"#,
        ] {
            let err = sanitizer
                .sanitize_json_str("content[0].text", non_finite)
                .expect_err("literal não-finito deve rejeitar fail-closed");
            assert_eq!(err["state"], "INVALID_JSON_CANDIDATE");
            assert_eq!(err["code"], "PARSER_REJECTED_NON_FINITE_NUMBER");
            assert_eq!(err["error"], "PARSER_REJECTED_NON_FINITE_NUMBER");
        }

        // INVALID_JSON_CANDIDATE: DuplicateKey (inclusive colisão NFC)
        let dup_err = sanitizer
            .sanitize_json_str("content[0].text", "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}")
            .expect_err("colisão NFC deve rejeitar fail-closed");
        assert_eq!(dup_err["code"], "PARSER_REJECTED_DUPLICATE_KEY");

        // INVALID_JSON_CANDIDATE: MaxDepthExceeded (> 32)
        let over = format!(
            "{}1{}",
            "[".repeat(MAX_MCP_RESPONSE_DEPTH + 1),
            "]".repeat(MAX_MCP_RESPONSE_DEPTH + 1)
        );
        let depth_err = sanitizer
            .sanitize_json_str("content[0].text", &over)
            .expect_err("profundidade acima de 32 deve rejeitar fail-closed");
        assert_eq!(depth_err["code"], "PARSER_REJECTED_MAX_DEPTH");
        assert_eq!(depth_err["max_depth"], MAX_MCP_RESPONSE_DEPTH);

        // INVALID_JSON_CANDIDATE: TrailingData após objeto/array
        let trail_err = sanitizer
            .sanitize_json_str("content[0].text", r#"{"a":1}{"b":2}"#)
            .expect_err("TrailingData deve rejeitar fail-closed");
        assert_eq!(trail_err["code"], "PARSER_REJECTED_TRAILING_DATA");

        // UNSUPPORTED_CONTENT
        let unsupported = UpstreamPayloadClassification::unsupported_content("content[0]");
        assert_eq!(unsupported.state_name(), "UNSUPPORTED_CONTENT");
        match unsupported {
            UpstreamPayloadClassification::UnsupportedContent(rej) => {
                let val = rej.to_value();
                assert_eq!(val["state"], "UNSUPPORTED_CONTENT");
                assert_eq!(val["code"], "PARSER_REJECTED_UNSUPPORTED_CONTENT");
                assert_eq!(val["error"], "PARSER_REJECTED_UNSUPPORTED_CONTENT");
            }
            other => panic!("esperava UnsupportedContent, obtive {other:?}"),
        }
    }
}
