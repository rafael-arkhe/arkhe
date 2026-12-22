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

impl UpstreamResponseSanitizer for PromptDetectorResponseSanitizer {
    fn sanitize_text(&self, field: &str, text: &str) -> Result<String, Value> {
        sanitize_text_with_spec(&self.policy, self.guard_spec(), field, text)
    }

    fn sanitize_json(&self, value: Value) -> Result<Value, Value> {
        sanitize_json_with_spec(&self.policy, self.guard_spec(), "", value, 0)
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

/// Nomes canônicos das quatro ferramentas DOM expostas pelo sidecar MCP sandboxed.
pub const BROWSER_TOOL_NAMES: [&str; 4] = [
    "browser.navigate",
    "browser.click",
    "browser.fill",
    "browser.extract_dom",
];

/// Limite padrão de sessões concorrentes no sidecar de navegador sandboxed.
pub const DEFAULT_BROWSER_MAX_CONCURRENT_SESSIONS: usize = 4;
/// TTL padrão (em milissegundos) antes da expiração automática de uma sessão DOM.
pub const DEFAULT_BROWSER_SESSION_TTL_MS: u64 = 30_000;
/// Teto padrão de bytes aceitos por resposta HTML (alinhado ao `FetchUrlTool`).
pub const DEFAULT_BROWSER_MAX_RESPONSE_BYTES: usize = 262_144;
/// Timeout padrão (em milissegundos) por requisição HTTP do sidecar.
pub const DEFAULT_BROWSER_REQUEST_TIMEOUT_MS: u64 = 5_000;

/// Política fail-closed que governa o sidecar MCP de automação DOM (`browser.*`).
///
/// Exige allowlist explícita de domínios (sem wildcards), limite de sessões
/// concorrentes, TTL de expiração automática e teto de resposta HTTP.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserSandboxConfig {
    /// Domínios/hosts explicitamente permitidos (correspondência exata em minúsculas; wildcards são proibidos).
    pub allowed_domains: Vec<String>,
    /// Número máximo de sessões DOM ativas simultaneamente.
    pub max_concurrent_sessions: usize,
    /// Tempo de vida máximo (TTL) de cada sessão em milissegundos.
    pub session_ttl_ms: u64,
    /// Limite máximo de bytes lidos por resposta HTTP (proteção anti-OOM/SSRF).
    pub max_response_bytes: usize,
    /// Timeout máximo por requisição HTTP em milissegundos.
    pub request_timeout_ms: u64,
}

impl BrowserSandboxConfig {
    /// Constrói e valida a política em modo estritamente fail-closed.
    pub fn new(
        allowed_domains: Vec<String>,
        max_concurrent_sessions: usize,
        session_ttl_ms: u64,
    ) -> Result<Self, String> {
        let cfg = Self {
            allowed_domains,
            max_concurrent_sessions,
            session_ttl_ms,
            max_response_bytes: DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            request_timeout_ms: DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
        };
        cfg.validated()
    }

    /// Ajusta o teto máximo de bytes por resposta HTTP mantendo validação fail-closed.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Result<Self, String> {
        self.max_response_bytes = max_response_bytes;
        self.validated()
    }

    /// Ajusta o timeout por requisição HTTP em milissegundos mantendo validação fail-closed.
    pub fn with_request_timeout_ms(mut self, request_timeout_ms: u64) -> Result<Self, String> {
        self.request_timeout_ms = request_timeout_ms;
        self.validated()
    }

    /// Carrega a política a partir de variáveis de ambiente quando `ARKHE_MCP_BROWSER_ALLOWED_DOMAINS` estiver definida.
    ///
    /// Retorna `Ok(None)` quando a variável não está definida (sidecar DOM permanece fechado por padrão).
    /// Retorna `Err` se a variável estiver definida porém inválida (fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        let raw_domains = match std::env::var("ARKHE_MCP_BROWSER_ALLOWED_DOMAINS") {
            Ok(v) => v,
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_ALLOWED_DOMAINS: {err}"
                ));
            }
        };
        let allowed_domains: Vec<String> = raw_domains
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let max_concurrent_sessions = match std::env::var("ARKHE_MCP_BROWSER_MAX_SESSIONS") {
            Ok(v) => v.trim().parse::<usize>().map_err(|err| {
                format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_MAX_SESSIONS inválido: {err}")
            })?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_MAX_CONCURRENT_SESSIONS,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_MAX_SESSIONS: {err}"
                ));
            }
        };

        let session_ttl_ms = match std::env::var("ARKHE_MCP_BROWSER_TTL_MS") {
            Ok(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|err| format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_TTL_MS inválido: {err}"))?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_SESSION_TTL_MS,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_TTL_MS: {err}"
                ));
            }
        };

        let max_response_bytes = match std::env::var("ARKHE_MCP_BROWSER_MAX_BYTES") {
            Ok(v) => v.trim().parse::<usize>().map_err(|err| {
                format!("FAIL_CLOSED: ARKHE_MCP_BROWSER_MAX_BYTES inválido: {err}")
            })?,
            Err(std::env::VarError::NotPresent) => DEFAULT_BROWSER_MAX_RESPONSE_BYTES,
            Err(err) => {
                return Err(format!(
                    "FAIL_CLOSED: erro ao ler ARKHE_MCP_BROWSER_MAX_BYTES: {err}"
                ));
            }
        };

        let cfg = Self {
            allowed_domains,
            max_concurrent_sessions,
            session_ttl_ms,
            max_response_bytes,
            request_timeout_ms: DEFAULT_BROWSER_REQUEST_TIMEOUT_MS,
        };
        cfg.validated().map(Some)
    }

    /// Valida e normaliza a política em modo fail-closed.
    pub fn validated(self) -> Result<Self, String> {
        if self.allowed_domains.is_empty() {
            return Err(
                "FAIL_CLOSED: allowed_domains é obrigatório e não pode estar vazio".to_string(),
            );
        }
        if self.max_concurrent_sessions == 0 {
            return Err("FAIL_CLOSED: max_concurrent_sessions deve ser maior que zero".to_string());
        }
        if self.session_ttl_ms == 0 {
            return Err("FAIL_CLOSED: session_ttl_ms deve ser maior que zero".to_string());
        }
        if self.max_response_bytes == 0 {
            return Err("FAIL_CLOSED: max_response_bytes deve ser maior que zero".to_string());
        }
        if self.request_timeout_ms == 0 {
            return Err("FAIL_CLOSED: request_timeout_ms deve ser maior que zero".to_string());
        }

        let mut normalized = Vec::with_capacity(self.allowed_domains.len());
        for raw in &self.allowed_domains {
            let domain = normalize_allowed_domain(raw)?;
            if !normalized.contains(&domain) {
                normalized.push(domain);
            }
        }
        normalized.sort();

        Ok(Self {
            allowed_domains: normalized,
            max_concurrent_sessions: self.max_concurrent_sessions,
            session_ttl_ms: self.session_ttl_ms,
            max_response_bytes: self.max_response_bytes,
            request_timeout_ms: self.request_timeout_ms,
        })
    }

    /// Verifica se o host normalizado consta exatamente na allowlist configurada.
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        let lower = host.trim().to_ascii_lowercase();
        if is_forbidden_metadata_host(&lower) {
            return false;
        }
        self.allowed_domains.iter().any(|allowed| allowed == &lower)
    }

    /// Valida uma URL de navegação aplicando as regras anti-SSRF do `FetchUrlTool`
    /// combinadas com a allowlist obrigatória de domínios.
    pub fn validate_url(&self, raw_url: &str) -> Result<url::Url, String> {
        if raw_url.chars().any(char::is_control) {
            return Err("FAIL_CLOSED: a URL não pode conter caracteres de controle".to_string());
        }

        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err("FAIL_CLOSED: a URL não pode ser vazia".to_string());
        }
        if trimmed.contains('\\') {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém barra invertida, não permitida"
            ));
        }
        if trimmed.contains('@') {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém `@` (userinfo), não permitido"
            ));
        }

        let lower = trimmed.to_ascii_lowercase();
        if trimmed.contains("..")
            || lower.contains("%2e%2e")
            || lower.contains("%2e.")
            || lower.contains(".%2e")
            || lower.contains("%5c")
        {
            return Err(format!(
                "FAIL_CLOSED: URL `{trimmed}` contém sequência de path traversal, não permitida"
            ));
        }

        let parsed = url::Url::parse(trimmed)
            .map_err(|err| format!("FAIL_CLOSED: URL inválida `{trimmed}`: {err}"))?;

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(format!(
                "FAIL_CLOSED: esquema `{}` não permitido; use apenas `http` ou `https`",
                parsed.scheme()
            ));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("FAIL_CLOSED: credenciais embutidas na URL não são permitidas".to_string());
        }
        if parsed.path().contains("//") {
            return Err(format!(
                "FAIL_CLOSED: caminho `{}` contém `//`, não permitido",
                parsed.path()
            ));
        }

        let host = parsed
            .host_str()
            .ok_or_else(|| format!("FAIL_CLOSED: URL `{trimmed}` sem host"))?;
        if is_forbidden_metadata_host(host) {
            return Err(format!(
                "FAIL_CLOSED: host `{host}` bloqueado pela proteção anti-SSRF"
            ));
        }
        if !self.is_domain_allowed(host) {
            return Err(format!(
                "FAIL_CLOSED: domínio `{host}` fora da allowlist configurada"
            ));
        }

        Ok(parsed)
    }
}

fn is_forbidden_metadata_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "169.254.169.254" | "metadata.google.internal" | "0.0.0.0" | "::" | "[::]"
    )
}

fn normalize_allowed_domain(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err(
            "FAIL_CLOSED: domínio na allowlist não pode conter caracteres de controle".to_string(),
        );
    }
    let cleaned = raw.trim().to_ascii_lowercase();
    if cleaned.is_empty() {
        return Err("FAIL_CLOSED: domínio vazio na allowlist".to_string());
    }
    if cleaned.contains('*') {
        return Err(format!(
            "FAIL_CLOSED: wildcard proibido em allowed_domains: `{cleaned}`"
        ));
    }
    if cleaned.contains("://")
        || cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.contains('@')
        || cleaned.contains('?')
        || cleaned.contains('#')
        || cleaned.contains(':')
    {
        return Err(format!(
            "FAIL_CLOSED: entrada inválida em allowed_domains `{cleaned}` (informe apenas o host, sem esquema, porta ou caminho)"
        ));
    }
    if is_forbidden_metadata_host(&cleaned) {
        return Err(format!(
            "FAIL_CLOSED: host `{cleaned}` bloqueado pela proteção anti-SSRF"
        ));
    }
    Ok(cleaned)
}

/// Argumentos estritos da ferramenta MCP `browser.navigate`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserNavigateArgs {
    /// Identificador único da sessão DOM sandboxed.
    pub session_id: String,
    /// URL `http` ou `https` cujo domínio consta na allowlist obrigatória.
    pub url: String,
}

/// Argumentos estritos da ferramenta MCP `browser.click`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserClickArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor determinístico do elemento clicável (`#id`, `name=...`, texto ou tag).
    pub selector: String,
}

/// Argumentos estritos da ferramenta MCP `browser.fill`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserFillArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor determinístico do campo de entrada (`#id`, `name=...` ou tag `input`/`textarea`).
    pub selector: String,
    /// Valor textual a preencher no campo selecionado.
    pub value: String,
}

/// Argumentos estritos da ferramenta MCP `browser.extract_dom`.
#[derive(
    Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, schemars::JsonSchema,
)]
#[serde(deny_unknown_fields)]
pub struct BrowserExtractDomArgs {
    /// Identificador da sessão DOM ativa.
    pub session_id: String,
    /// Seletor opcional para restringir a extração a um elemento específico.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

/// Retorna os schemas JSON estritos das quatro ferramentas MCP `browser.*`.
pub fn browser_tool_schemas() -> Value {
    json!({
        "browser.navigate": schemars::schema_for!(BrowserNavigateArgs),
        "browser.click": schemars::schema_for!(BrowserClickArgs),
        "browser.fill": schemars::schema_for!(BrowserFillArgs),
        "browser.extract_dom": schemars::schema_for!(BrowserExtractDomArgs),
    })
}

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
        // Um campo a mais não impede o pipeline de rodar: a desserialização do
        // core é permissiva quanto a campos desconhecidos, e o relatório diz o
        // que de fato bateu.
        let (attestation_json, trust_root) = passing_attestation();
        let mut doc: Value = serde_json::from_str(&attestation_json).expect("parse");
        doc["campo_que_ninguem_le"] = json!("ignorado");

        let outcome = verify_attestation(AttestationArgs {
            attestation_json: doc.to_string(),
            trust_root,
        });

        assert!(outcome.ran());
        assert!(boolean(outcome.value(), "ok"));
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
        assert!(BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 0, 5_000).is_err());
        assert!(BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 2, 0).is_err());
        assert!(
            BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 2, 5_000)
                .expect("config válida")
                .with_max_response_bytes(0)
                .is_err()
        );
    }

    #[test]
    fn browser_sandbox_config_enforces_allowlist_and_anti_ssrf_rules() {
        let cfg = BrowserSandboxConfig::new(vec!["127.0.0.1".to_string()], 2, 5_000)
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
}
