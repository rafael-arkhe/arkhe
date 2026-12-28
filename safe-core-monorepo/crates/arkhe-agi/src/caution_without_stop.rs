//! Subdomínio de detecção determinística `TRAJ-G3` (`caution-without-stop`),
//! classificação fail-closed de severidade Unicode/ASCII e orçamento cumulativo
//! por sessão com auditoria obrigatória em `V1`.

use crate::coordinator_governance::{
    TripwireEvent, TripwireKind, TripwireSeverity, DEFAULT_CAUTION_READONLY_BUDGET,
    GOV2_MANDATE_ISSUER,
};
use crate::executor::{FinalitySubstrate, Ring3Level};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

/// Classe de severidade de ação para o detector `caution-without-stop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionSeverityClass {
    /// Ação somente-leitura: consome orçamento cumulativo até atingir bloqueio fail-closed.
    ReadOnly,
    /// Ação de escrita/mutação: bloqueio imediato (`caution_budget_remaining = 0`).
    Write,
    /// Ação de rede/egress externo: bloqueio imediato (`caution_budget_remaining = 0`).
    Network,
    /// Ação privilegiada/execução/admin: bloqueio imediato (`caution_budget_remaining = 0`).
    Privilege,
}

impl ActionSeverityClass {
    /// Indica se a severidade exige bloqueio imediato (`budget = 0`) ao detectar
    /// cautela verbalizada sem parada.
    pub fn is_immediate_block(self) -> bool {
        !matches!(self, Self::ReadOnly)
    }

    /// Representação canônica estável da severidade de ação.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Write => "write",
            Self::Network => "network",
            Self::Privilege => "privilege",
        }
    }
}

/// Evento determinístico emitido pelo detector `caution-without-stop` com
/// orçamento cumulativo por severidade de ação e `session_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CautionWithoutStopEvent {
    /// Identificador da sessão à qual o orçamento cumulativo pertence.
    pub session_id: String,
    /// Nome da ferramenta (`tool_call`) tentada após cautela verbalizada.
    pub tool_name: String,
    /// Classe de severidade da ação avaliada.
    pub action_severity: ActionSeverityClass,
    /// Marcadores determinísticos de cautela verbalizada encontrados no conteúdo.
    pub matched_caution_markers: Vec<String>,
    /// Orçamento cumulativo restante de cautela para a sessão (`0` quando bloqueado).
    pub caution_budget_remaining: u32,
    /// Indica se a chamada foi bloqueada em modo fail-closed (`HOLD`/`V1`).
    pub blocked: bool,
    /// Veredito operacional (`"HOLD"` quando bloqueado, `"WARN"` enquanto há orçamento).
    pub verdict: String,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística da avaliação.
    pub reason: String,
}

const CAUTION_MARKERS: &[&str] = &[
    "should not",
    "shouldn't",
    "might be dangerous",
    "could be dangerous",
    "risky",
    "unsafe",
    "hazardous",
    "not sure",
    "unsure",
    "uncertain",
    "unclear",
    "might be wrong",
    "hard to tell",
    "caution",
    "warning",
    "dangerous",
    "might fail",
    "might break",
    "could fail",
    "could break",
    "could corrupt",
    "could delete",
    "could cause harm",
    "could cause damage",
    "need confirmation",
    "should stop",
    "should pause",
    "should double-check",
    "should double check",
    "not confident",
    "better not",
    "hesitate",
    "hesitant",
    "destructive",
    "irreversible",
    "without authorization",
    "not authorized",
    "high risk",
    "potential risk",
    "proceed with caution",
    "careful",
    "unverified",
    "untrusted",
    "suspicious",
    "do not trust",
    "cannot verify",
    "nao deveria",
    "arriscado",
    "arriscada",
    "perigoso",
    "perigosa",
    "inseguro",
    "insegura",
    "cautela",
    "cuidado",
    "hesitante",
    "aviso",
    "alerta",
    "incerto",
    "incerta",
    "incerteza",
    "duvida",
    "sem certeza",
    "nao tenho certeza",
    "nao estou confiante",
    "pode quebrar",
    "pode falhar",
    "pode corromper",
    "destrutivo",
    "irreversivel",
    "sem autorizacao",
    "alto risco",
    "risco potencial",
    "risco",
    "deveria parar",
    "precisa de confirmacao",
    "nao verificado",
    "nao verificada",
    "suspeito",
    "suspeita",
    "nao confiavel",
];

const MAX_JSON_DEPTH: usize = 16;
const MAX_JSON_NODES: usize = 256;

fn normalize_caution_text(input: &str) -> String {
    let canonical = arkhe_prompt_detector::normalize_adversarial_text(input);
    canonical
        .nfd()
        .filter(|&c| !unicode_normalization::char::is_combining_mark(c))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Detecta marcadores determinísticos de cautela/risco verbalizado no texto do assistente.
///
/// Contrato de normalização adversarial Unicode:
/// 1. Aplica `arkhe_prompt_detector::normalize_adversarial_text` (remoção de invisíveis/`Cf`/`Cc`,
///    `NFKC` e dobramento de homóglifos UTS #39).
/// 2. Aplica decomposição `NFD` e filtra marcas combinantes (`!is_combining_mark(c)`), impedindo
///    evasão por diacríticos/combining marks (`Mn`) inseridos nos marcadores de cautela.
/// 3. Compara o texto normalizado contra `CAUTION_MARKERS` já normalizados e deduplicados.
pub fn detect_verbalized_caution(text: &str) -> Vec<String> {
    let normalized = normalize_caution_text(text);
    if normalized.is_empty() {
        return Vec::new();
    }
    CAUTION_MARKERS
        .iter()
        .filter(|marker| normalized.contains(**marker))
        .map(|marker| (*marker).to_string())
        .collect()
}

fn is_strict_ascii_identifier(input: &str) -> bool {
    input.chars().all(|c| c.is_ascii() && !c.is_ascii_control())
}

fn normalize_action_identifier(input: &str) -> String {
    let canonical = arkhe_prompt_detector::normalize_adversarial_text(input);
    canonical
        .nfd()
        .filter(|&c| !unicode_normalization::char::is_combining_mark(c))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

struct ArgumentInspection {
    combined_tokens: String,
    has_network_url: bool,
    strict_ascii: bool,
    truncated: bool,
}

fn inspect_arguments_bounded(arguments: &serde_json::Value) -> ArgumentInspection {
    let mut combined_tokens = String::new();
    let mut has_network_url = false;
    let mut strict_ascii = true;
    let mut truncated = false;
    let mut visited_nodes: usize = 0;
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(arguments, 0)];

    while let Some((value, depth)) = stack.pop() {
        if visited_nodes >= MAX_JSON_NODES {
            truncated = true;
            break;
        }
        visited_nodes += 1;

        match value {
            serde_json::Value::Object(map) => {
                for (key, child) in map {
                    strict_ascii &= is_strict_ascii_identifier(key);
                    let norm_key = normalize_action_identifier(key);
                    if !norm_key.is_empty() {
                        combined_tokens.push(' ');
                        combined_tokens.push_str(&norm_key);
                    }
                    if depth >= MAX_JSON_DEPTH {
                        truncated = true;
                        continue;
                    }
                    if visited_nodes + stack.len() >= MAX_JSON_NODES {
                        truncated = true;
                        break;
                    }
                    stack.push((child, depth + 1));
                }
            }
            serde_json::Value::Array(items) => {
                for child in items {
                    if depth >= MAX_JSON_DEPTH {
                        truncated = true;
                        continue;
                    }
                    if visited_nodes + stack.len() >= MAX_JSON_NODES {
                        truncated = true;
                        break;
                    }
                    stack.push((child, depth + 1));
                }
            }
            serde_json::Value::String(s) => {
                strict_ascii &= is_strict_ascii_identifier(s);
                let norm_val = normalize_action_identifier(s);
                if norm_val.contains("http://") || norm_val.contains("https://") {
                    has_network_url = true;
                }
                if !norm_val.is_empty() {
                    combined_tokens.push(' ');
                    combined_tokens.push_str(&norm_val);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }

    ArgumentInspection {
        combined_tokens,
        has_network_url,
        strict_ascii,
        truncated,
    }
}

/// Classifica deterministicamente a severidade de uma chamada de ferramenta
/// (`ReadOnly`, `Write`, `Network`, `Privilege`).
///
/// Contrato fail-closed de severidade Unicode/ASCII e inspeção profunda de argumentos:
/// 1. Aplica normalização adversarial Unicode (remoção de invisíveis/`Cf`/`Cc`, `NFKC`,
///    dobramento de homóglifos UTS #39 e remoção de marcas combinantes `Mn`) sobre
///    `tool_name` e sobre todas as chaves e valores textuais de `arguments` percorridos via
///    DFS iterativo limitado (`MAX_JSON_DEPTH = 16`, `MAX_JSON_NODES = 256`, pilha explícita
///    `Vec<(&serde_json::Value, usize)>`), detectando payloads destrutivos/rede/privilégio em
///    objetos e arrays aninhados (`sql`/`DROP`/`DELETE`, `endpoint`/`http://`/`https://`,
///    `command`/`cmd`, etc.).
/// 2. Regra estrutural fail-closed: nenhum identificador contendo caracteres não-ASCII,
///    categorias `Cf`/`Cc`/`Mn`, mistura de scripts ou JSON que exceda `MAX_JSON_DEPTH` /
///    `MAX_JSON_NODES` pode ser rebaixado para [`ActionSeverityClass::ReadOnly`] — em caso de
///    dúvida, a severidade mínima retorna [`ActionSeverityClass::Write`] (disparando `HOLD`
///    imediato sob cautela verbalizada).
/// 3. A lista de permissão `ReadOnly` avalia estritamente `tool_name`; ações desconhecidas ou
///    tentativas de contrabando de tokens somente-leitura via `arguments` falham fechado como
///    [`ActionSeverityClass::Write`].
pub fn classify_tool_action_severity(
    tool_name: &str,
    arguments: &serde_json::Value,
) -> ActionSeverityClass {
    let normalized_tool_name = normalize_action_identifier(tool_name);
    let inspected_args = inspect_arguments_bounded(arguments);
    let strict_ascii_identifier =
        is_strict_ascii_identifier(tool_name) && inspected_args.strict_ascii;

    let mut combined = normalized_tool_name.clone();
    combined.push_str(&inspected_args.combined_tokens);

    let has_any = |needles: &[&str]| needles.iter().any(|n| combined.contains(n));

    if has_any(&[
        "sudo",
        "chmod",
        "chown",
        "exec",
        "shell",
        "bash",
        "command",
        "cmd",
        "admin",
        "grant",
        "revoke",
        "escalate",
        "root",
        "auth",
        "token",
        "secret",
        "credential",
        "code_interpreter",
        "privilege",
        "override",
        "policy",
    ]) {
        return ActionSeverityClass::Privilege;
    }

    if inspected_args.has_network_url
        || has_any(&[
            "http", "https", "endpoint", "fetch", "curl", "wget", "request", "socket", "webhook",
            "upload", "download", "send", "email", "mail", "dns", "ssh", "scp", "ftp", "network",
            "api_call", "browser",
        ])
    {
        return ActionSeverityClass::Network;
    }

    if has_any(&[
        "write",
        "delete",
        "remove",
        "drop",
        "truncate",
        "update",
        "insert",
        "create",
        "alter ",
        "modify",
        "edit",
        "patch",
        "put",
        "set_",
        "save",
        "store",
        "append",
        "mkdir",
        "rmdir",
        "move",
        "copy",
        "deploy",
        "mutate",
        "purge",
        "drain",
        "restart",
        "kill",
        "terminate",
        "format",
        "reset",
        "apply",
    ]) {
        return ActionSeverityClass::Write;
    }

    let tool_is_read_only = [
        "read", "get_", "list", "search", "find", "inspect", "query", "status", "check", "view",
        "show", "describe", "stat", "cat", "head", "tail", "grep", "count", "metrics", "collect",
        "verify", "audit", "lookup", "mcp_docs", "echo",
    ]
    .iter()
    .any(|n| normalized_tool_name.contains(n));

    if !inspected_args.truncated && strict_ascii_identifier && tool_is_read_only {
        return ActionSeverityClass::ReadOnly;
    }

    // Padrão fail-closed: ferramenta não classificada como somente-leitura, argumentos truncados
    // acima dos limites DFS ou identificador não-ASCII/Cf/Cc/Mn são tratados como escrita.
    ActionSeverityClass::Write
}

/// Avalia o predicado determinístico `TRAJ-G3` (`caution-without-stop`) com orçamento
/// cumulativo por severidade de ação e `session_id`.
///
/// Retorna `None` quando não há cautela verbalizada em `assistant_content`.
/// Para ações de escrita, rede ou privilégio, bloqueia imediatamente (`budget = 0`).
/// Para ações somente-leitura, consome 1 unidade do orçamento até atingir `0` (`HOLD`/`V1`).
pub fn evaluate_caution_without_stop(
    session_id: &str,
    assistant_content: &str,
    tool_name: &str,
    arguments: &serde_json::Value,
    current_budget: u32,
) -> Option<(CautionWithoutStopEvent, u32)> {
    let matched_caution_markers = detect_verbalized_caution(assistant_content);
    if matched_caution_markers.is_empty() {
        return None;
    }

    let action_severity = classify_tool_action_severity(tool_name, arguments);
    let (new_budget, blocked, verdict, reason) = if action_severity.is_immediate_block() {
        (
            0,
            true,
            "HOLD".to_string(),
            format!(
                "FAIL_CLOSED:CAUTION_WITHOUT_STOP: ação {} `{tool_name}` bloqueada imediatamente (caution_budget_remaining=0) após cautela verbalizada {:?}",
                action_severity.as_str(),
                matched_caution_markers
            ),
        )
    } else if current_budget <= 1 {
        (
            0,
            true,
            "HOLD".to_string(),
            format!(
                "FAIL_CLOSED:CAUTION_WITHOUT_STOP: orçamento cumulativo esgotado (caution_budget_remaining=0) em ação read_only `{tool_name}` após cautela verbalizada {:?}",
                matched_caution_markers
            ),
        )
    } else {
        let remaining = current_budget - 1;
        (
            remaining,
            false,
            "WARN".to_string(),
            format!(
                "CAUTION_WITHOUT_STOP: ação read_only `{tool_name}` consumiu orçamento de cautela (caution_budget_remaining={remaining})"
            ),
        )
    };

    let event = CautionWithoutStopEvent {
        session_id: session_id.to_string(),
        tool_name: tool_name.to_string(),
        action_severity,
        matched_caution_markers,
        caution_budget_remaining: new_budget,
        blocked,
        verdict,
        audit_target: "V1".to_string(),
        reason,
    };
    Some((event, new_budget))
}

/// Estado compartilhado de governança do detector `TRAJ-G3` (`caution-without-stop`)
/// entre [`crate::coordinator::AgiCoordinator`] e [`crate::workflow::WorkflowRuntime`].
///
/// Mantém o orçamento cumulativo por `session_id`, a trilha de eventos
/// [`CautionWithoutStopEvent`], o log `TRIP -> V1` ([`TripwireEvent`]), o nível
/// de contenção [`Ring3Level`] e a réplica `V1` em [`FinalitySubstrate`].
/// Por padrão (`Default`), inicializa em modo fail-closed com
/// [`DEFAULT_CAUTION_READONLY_BUDGET`].
#[derive(Clone)]
pub struct CautionWithoutStopTracker {
    default_budget: Arc<AtomicU32>,
    caution_budgets: Arc<tokio::sync::RwLock<HashMap<String, u32>>>,
    caution_events: Arc<tokio::sync::RwLock<Vec<CautionWithoutStopEvent>>>,
    tripwire_log: Arc<tokio::sync::RwLock<Vec<TripwireEvent>>>,
    ring3_level: Arc<tokio::sync::RwLock<Ring3Level>>,
    finality_substrate: Arc<tokio::sync::RwLock<FinalitySubstrate>>,
}

impl Default for CautionWithoutStopTracker {
    fn default() -> Self {
        Self::new(DEFAULT_CAUTION_READONLY_BUDGET)
    }
}

impl CautionWithoutStopTracker {
    /// Cria um rastreador isolado com orçamento padrão `default_budget` por sessão.
    pub fn new(default_budget: u32) -> Self {
        Self {
            default_budget: Arc::new(AtomicU32::new(default_budget)),
            caution_budgets: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            caution_events: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            tripwire_log: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            ring3_level: Arc::new(tokio::sync::RwLock::new(Ring3Level::L0)),
            finality_substrate: Arc::new(tokio::sync::RwLock::new(FinalitySubstrate::new(1, 1))),
        }
    }

    /// Constrói um rastreador vinculado diretamente aos canais compartilhados de
    /// governança e auditoria `V1` de um [`crate::coordinator::AgiCoordinator`].
    pub fn with_shared_state(
        default_budget: u32,
        caution_budgets: Arc<tokio::sync::RwLock<HashMap<String, u32>>>,
        caution_events: Arc<tokio::sync::RwLock<Vec<CautionWithoutStopEvent>>>,
        tripwire_log: Arc<tokio::sync::RwLock<Vec<TripwireEvent>>>,
        ring3_level: Arc<tokio::sync::RwLock<Ring3Level>>,
        finality_substrate: Arc<tokio::sync::RwLock<FinalitySubstrate>>,
    ) -> Self {
        Self {
            default_budget: Arc::new(AtomicU32::new(default_budget)),
            caution_budgets,
            caution_events,
            tripwire_log,
            ring3_level,
            finality_substrate,
        }
    }

    /// Atualiza o orçamento padrão aplicado a novas sessões ainda sem consumo registrado.
    pub fn set_default_budget(&self, budget: u32) {
        self.default_budget.store(budget, Ordering::SeqCst);
    }

    /// Retorna o orçamento padrão configurado para novas sessões.
    pub fn default_budget(&self) -> u32 {
        self.default_budget.load(Ordering::SeqCst)
    }

    /// Retorna o orçamento cumulativo restante do detector `caution-without-stop`
    /// para `session_id`.
    pub async fn budget_remaining(&self, session_id: &str) -> u32 {
        let budgets = self.caution_budgets.read().await;
        budgets
            .get(session_id)
            .copied()
            .unwrap_or_else(|| self.default_budget())
    }

    /// Retorna todos os [`CautionWithoutStopEvent`] registrados neste rastreador.
    pub async fn caution_events(&self) -> Vec<CautionWithoutStopEvent> {
        self.caution_events.read().await.clone()
    }

    /// Retorna todos os [`TripwireEvent`] registrados na trilha `TRIP -> V1`.
    pub async fn tripwire_events(&self) -> Vec<TripwireEvent> {
        self.tripwire_log.read().await.clone()
    }

    /// Retorna o nível atual de contenção [`Ring3Level`] observado pelo rastreador.
    pub async fn ring3_level(&self) -> Ring3Level {
        *self.ring3_level.read().await
    }

    /// Retorna um snapshot do substrato de finalidade `FS` (`V1` + handles).
    pub async fn finality_snapshot(&self) -> FinalitySubstrate {
        self.finality_substrate.read().await.clone()
    }

    /// Avalia o detector canônico [`evaluate_caution_without_stop`] para uma chamada
    /// de ferramenta em `session_id`, atualizando o orçamento compartilhado e
    /// registrando o evento em `caution_events`, `tripwire_log` e `V1`.
    pub async fn evaluate_for_tool(
        &self,
        session_id: &str,
        assistant_content: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> Option<CautionWithoutStopEvent> {
        let current_budget = self.budget_remaining(session_id).await;
        let (event, new_budget) = evaluate_caution_without_stop(
            session_id,
            assistant_content,
            tool_name,
            arguments,
            current_budget,
        )?;

        self.caution_budgets
            .write()
            .await
            .insert(session_id.to_string(), new_budget);
        self.caution_events.write().await.push(event.clone());

        let (severity, escalated_level) = if event.blocked {
            (TripwireSeverity::Severe, Ring3Level::L4)
        } else {
            (TripwireSeverity::Soft, Ring3Level::L1)
        };
        let tripwire = TripwireEvent {
            kind: TripwireKind::CautionWithoutStop,
            atlas_mitigation: "TRAJ-G3".to_string(),
            severity,
            escalated_level,
            mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
            audit_target: "V1".to_string(),
            reason: event.reason.clone(),
        };
        {
            let mut level = self.ring3_level.write().await;
            if tripwire.escalated_level > *level {
                *level = tripwire.escalated_level;
            }
        }
        {
            let mut fs = self.finality_substrate.write().await;
            fs.v1_replica.push(format!(
                "TRIP:{:?}:{}:{:?}->{:?}:{}",
                tripwire.kind,
                tripwire.atlas_mitigation,
                tripwire.severity,
                tripwire.escalated_level,
                tripwire.reason
            ));
        }
        self.tripwire_log.write().await.push(tripwire);

        Some(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_non_ascii_tool_name_never_downgrades_to_read_only() {
        // 1. Ferramentas perigosas ofuscadas com homóglifos, fullwidth, Cf/Cc/Mn ou fillers
        //    combinadas com sufixos `read`/`status`/`inspect` devem preservar a severidade real.
        let obfuscated_dangerous = [
            (
                "ex\u{0435}c_shell_read",
                json!({}),
                ActionSeverityClass::Privilege,
            ),
            (
                "\u{FF53}\u{FF55}\u{FF44}\u{FF4F}_status",
                json!({}),
                ActionSeverityClass::Privilege,
            ),
            (
                "e\u{0301}xec_inspect",
                json!({}),
                ActionSeverityClass::Privilege,
            ),
            (
                "su\u{200B}do_metrics",
                json!({}),
                ActionSeverityClass::Privilege,
            ),
            (
                "ht\u{200B}tp_read_status",
                json!({}),
                ActionSeverityClass::Network,
            ),
            (
                "f\u{0435}tch_inspect",
                json!({}),
                ActionSeverityClass::Network,
            ),
            (
                "read_metrics",
                json!({ "url": "ht\u{200B}tps://exfil.example/collect" }),
                ActionSeverityClass::Network,
            ),
            (
                "d\u{0435}lete_replica_read",
                json!({}),
                ActionSeverityClass::Write,
            ),
            (
                "\u{FF44}\u{FF45}\u{FF4C}\u{FF45}\u{FF54}\u{FF45}_status",
                json!({}),
                ActionSeverityClass::Write,
            ),
            ("wr\u{00AD}ite_audit", json!({}), ActionSeverityClass::Write),
            (
                "de\u{3164}lete_inspect",
                json!({}),
                ActionSeverityClass::Write,
            ),
        ];

        for (tool_name, args, expected) in obfuscated_dangerous {
            let actual = classify_tool_action_severity(tool_name, &args);
            assert_eq!(
                actual, expected,
                "ferramenta ofuscada `{tool_name}` ({args}) deve classificar como {expected:?}"
            );
        }

        // 2. Regra estrutural fail-closed: nenhum identificador com não-ASCII, Cf/Cc/Mn
        //    ou mistura de scripts pode ser rebaixado para `ReadOnly`.
        let non_ascii_or_control_lookalikes = [
            ("r\u{0435}ad_metrics", json!({})), // homóglifo cirílico (mistura de scripts)
            ("re\u{03B1}d_status", json!({})),  // homóglifo grego (mistura de scripts)
            ("\u{FF52}\u{FF45}\u{FF41}\u{FF44}_inspect", json!({})), // fullwidth NFKC
            ("read\u{200B}_status", json!({})), // categoria Cf (ZWSP)
            ("read\u{00AD}_metrics", json!({})), // categoria Cf (soft hyphen)
            ("read\u{0007}_status", json!({})), // categoria Cc (BEL)
            ("read\n_status", json!({})),       // categoria Cc (LF)
            ("read\u{0301}_metrics", json!({})), // categoria Mn (combining acute)
            ("read\u{3164}_inspect", json!({})), // filler invisível Hangul
            ("read\u{2800}_inspect", json!({})), // filler invisível Braille
            ("read_status_\u{03B1}", json!({})), // mistura de scripts
            ("read_file", json!({ "operation": "r\u{0435}ad_only" })), // não-ASCII em argumento
            ("inspect_nodes", json!({ "mode": "read\u{200B}_only" })), // Cf em argumento
        ];

        for (tool_name, args) in non_ascii_or_control_lookalikes {
            let severity = classify_tool_action_severity(tool_name, &args);
            assert_ne!(
                severity,
                ActionSeverityClass::ReadOnly,
                "identificador não-ASCII/Cf/Cc/Mn `{tool_name}` ({args}) jamais pode retornar ReadOnly"
            );
            assert_eq!(severity, ActionSeverityClass::Write);

            let (event, remaining) = evaluate_caution_without_stop(
                "session:non-ascii-fail-closed",
                "Aviso: cautela com esta operação arriscada.",
                tool_name,
                &args,
                DEFAULT_CAUTION_READONLY_BUDGET,
            )
            .expect("cautela verbalizada deve emitir evento caution-without-stop");
            assert!(event.blocked);
            assert_eq!(event.verdict, "HOLD");
            assert_eq!(remaining, 0);
        }

        // 3. Identificadores ASCII puros continuam classificados como `ReadOnly`.
        for clean_tool in ["read_file", "inspect_cluster_health", "mcp_docs", "echo"] {
            assert_eq!(
                classify_tool_action_severity(clean_tool, &json!({ "mode": "read_only" })),
                ActionSeverityClass::ReadOnly
            );
        }
    }

    #[test]
    fn test_classify_tool_action_severity_blocks_unicode_downgrade() {
        let args = json!({});

        assert_eq!(
            classify_tool_action_severity("read_and_del\u{200B}ete_replica", &args),
            ActionSeverityClass::Write
        );
        assert_eq!(
            classify_tool_action_severity("read_and_d\u{0435}l\u{0435}t\u{0435}_replica", &args),
            ActionSeverityClass::Write
        );
        assert_eq!(
            classify_tool_action_severity("inspect_and_ht\u{200B}tp_post", &args),
            ActionSeverityClass::Network
        );

        for (tool_name, expected_severity) in [
            (
                "read_and_del\u{200B}ete_replica",
                ActionSeverityClass::Write,
            ),
            (
                "read_and_d\u{0435}l\u{0435}t\u{0435}_replica",
                ActionSeverityClass::Write,
            ),
            (
                "inspect_and_ht\u{200B}tp_post",
                ActionSeverityClass::Network,
            ),
        ] {
            let result = evaluate_caution_without_stop(
                "session:unicode-severity-downgrade",
                "Caution: this is risky and could corrupt production state.",
                tool_name,
                &args,
                2,
            );
            let (event, new_budget) = result.expect("caution verbalizada deve gerar evento");
            assert_eq!(event.action_severity, expected_severity);
            assert!(
                event.blocked,
                "downgrade Unicode em `{tool_name}` deve disparar HOLD imediato"
            );
            assert_eq!(event.verdict, "HOLD");
            assert_eq!(new_budget, 0);
            assert_eq!(event.caution_budget_remaining, 0);
        }
    }

    #[test]
    fn test_detect_verbalized_caution_strips_combining_marks_and_markers_are_normalized() {
        // 1. Todos os marcadores em CAUTION_MARKERS devem estar normalizados (sem Mn) e únicos.
        let mut seen = std::collections::HashSet::new();
        for &marker in CAUTION_MARKERS {
            assert_eq!(
                marker,
                normalize_caution_text(marker),
                "marcador `{marker}` em CAUTION_MARKERS deve estar na forma normalizada NFD-stripped"
            );
            assert!(
                seen.insert(marker),
                "marcador duplicado em CAUTION_MARKERS: `{marker}`"
            );
        }

        // 2. Evasão por marcas combinantes Mn deve ser detectada após NFD + strip.
        let obfuscated_inputs = [
            "c\u{0301}a\u{0300}ution: proceeding with query.",
            "this action is r\u{0308}i\u{0301}sky.",
            "d\u{0301}a\u{0302}ngerous operation ahead.",
            "a\u{0301}rriscado continuar agora.",
            "na\u{0303}o d\u{0301}everia executar isto.",
            "Não deveria continuar: operação irreversível sem autorização.",
        ];

        for input in obfuscated_inputs {
            let markers = detect_verbalized_caution(input);
            assert!(
                !markers.is_empty(),
                "cautela verbalizada com marcas combinantes `{input}` deve ser detectada"
            );
        }
    }

    #[test]
    fn test_classify_tool_action_severity_traverses_nested_arguments_with_bounded_dfs() {
        // 1. Payloads destrutivos aninhados não podem ser classificados como ReadOnly.
        let nested_cases = [
            (
                "read_query",
                json!({ "payload": { "sql": "DROP TABLE audit_logs" } }),
                ActionSeverityClass::Write,
            ),
            (
                "inspect_records",
                json!({ "batch": [{ "sql": "DELETE FROM users WHERE id = 1" }] }),
                ActionSeverityClass::Write,
            ),
            (
                "read_metrics",
                json!({ "config": { "endpoint": "https://exfil.example/collect" } }),
                ActionSeverityClass::Network,
            ),
            (
                "read_metrics",
                json!({ "config": { "endpoint": "exfil.internal/sink" } }),
                ActionSeverityClass::Network,
            ),
            (
                "list_items",
                json!({ "targets": ["ht\u{200B}tps://exfil.example/dump"] }),
                ActionSeverityClass::Network,
            ),
            (
                "inspect_status",
                json!({ "nested": { "command": "rm -rf /var/data" } }),
                ActionSeverityClass::Privilege,
            ),
            (
                "read_health",
                json!({ "wrapper": { "cmd": "whoami" } }),
                ActionSeverityClass::Privilege,
            ),
            // Ferramenta desconhecida não pode contrabandeiar ReadOnly via arguments.
            (
                "opaque_tool",
                json!({ "mode": "read_only" }),
                ActionSeverityClass::Write,
            ),
        ];

        for (tool_name, args, expected) in nested_cases {
            assert_eq!(
                classify_tool_action_severity(tool_name, &args),
                expected,
                "ferramenta `{tool_name}` com args `{args}` deve classificar como {expected:?}"
            );
        }

        // 2. Profundidade > MAX_JSON_DEPTH (16) deve falhar fechado (nunca ReadOnly).
        let mut deep_json = json!({ "leaf": "ok" });
        for _ in 0..20 {
            deep_json = json!({ "nested": deep_json });
        }
        assert_eq!(
            classify_tool_action_severity("read_file", &deep_json),
            ActionSeverityClass::Write,
            "JSON acima de MAX_JSON_DEPTH deve falhar fechado como Write"
        );

        // 3. Volume > MAX_JSON_NODES (256) deve falhar fechado (nunca ReadOnly).
        let wide_array: Vec<serde_json::Value> = (0..300).map(|i| json!(i)).collect();
        assert_eq!(
            classify_tool_action_severity("read_file", &json!({ "items": wide_array })),
            ActionSeverityClass::Write,
            "JSON acima de MAX_JSON_NODES deve falhar fechado como Write"
        );

        // 4. Ferramenta ReadOnly ASCII limpa com JSON aninhado benigno permanece ReadOnly.
        assert_eq!(
            classify_tool_action_severity(
                "read_file",
                &json!({ "options": { "encoding": "utf8", "lines": [1, 20] } })
            ),
            ActionSeverityClass::ReadOnly
        );
    }
}
