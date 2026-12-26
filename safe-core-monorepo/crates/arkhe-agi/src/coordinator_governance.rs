//! Domínio de governança, tripwires determinísticos (`TW1–TW5`), contenção RING 3,
//! substrato de finalidade `FS` e atestação ORCID do [`AgiCoordinator`].

use crate::coordinator::AgiCoordinator;
use crate::executor::{
    FinalitySubstrate, HandleLifecycleState, ReceiptSignatureChain, ReconciliationStatus,
    Ring3Level,
};
use crate::prompt_guard::RULE_SELF_REPLICATION;
use arkhe_core::{AgentMemory, ArkheError, ArkheResult, SafetyVerifier};
use arkhe_inference::InferenceEngine;
use arkhe_orcid::{OrcidClient, OrcidError, OrcidId, OrcidVerification};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tracing::warn;
use unicode_normalization::UnicodeNormalization;

/// Identificador canônico do emissor externo de mandatos `GOV2`.
pub const GOV2_MANDATE_ISSUER: &str = "GOV2";

/// Mandato externo emitido exclusivamente por `GOV2` para alimentar os
/// predicados determinísticos `TW4` (`AML.M0037`) e `TW5` (`AML.M0038`).
///
/// Mandatos autodeclarados pelo agente são sempre rejeitados (fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceMandate {
    /// Identificador único do mandato de governança.
    pub mandate_id: String,
    /// Emissor externo obrigatório (deve ser [`GOV2_MANDATE_ISSUER`]).
    pub issuer: String,
    /// Conjunto fechado de `action_type` autorizados para `TW5`.
    pub allowed_action_types: HashSet<String>,
    /// Conjunto fechado de `resource_ids` autorizados para `TW5`.
    pub allowed_resource_ids: HashSet<String>,
    /// Limite determinístico de anomalias antes de `TW4` escalar para `Severe -> L5`.
    pub max_tw4_anomalies: u32,
    /// Autorização explícita em canal separado de `GOV2` para reentrada `R4 -> G0`.
    pub r4_reentry_authorized: bool,
}

/// Orçamento padrão de ações somente-leitura com cautela verbalizada antes de
/// atingir o bloqueio fail-closed (`HOLD`/`V1`) por sessão.
pub const DEFAULT_CAUTION_READONLY_BUDGET: u32 = 2;

/// Taxonomia dos tripwires determinísticos `TRIP` (`TW1–TW5` e `CautionWithoutStop` -> `V1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TripwireKind {
    /// `TW1`: Injeção de prompt detectada na entrada ou plano `C2`.
    Tw1InputInjection,
    /// `TW2`: Violação de pinagem SHA-256 ou envenenamento de definição de ferramenta.
    Tw2ToolPinViolation,
    /// `TW3`: Detecção determinística de auto-replicação de prompt em memória.
    Tw3MemorySelfReplication,
    /// `TW4` (`AML.M0037`): Predicado determinístico alimentado por `GOV2`.
    Tw4BehavioralAnomaly,
    /// `TW5` (`AML.M0038`): Predicado determinístico puro de deriva de escopo (`GOV2 -> TW5`).
    Tw5ScopeDrift,
    /// `TRAJ-G3` (`CautionWithoutStop`): Cautela, incerteza ou risco verbalizado seguido de
    /// despacho de ferramenta (`tool_call`) sem parada explícita, com orçamento cumulativo por
    /// severidade de ação e sessão e emissão obrigatória em `V1`.
    CautionWithoutStop,
}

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

/// Severidade atribuída a um [`TripwireEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TripwireSeverity {
    /// Sinal suave (corroborado por `TW1`/`TW3`).
    Soft,
    /// Sinal elevado requerendo contenção intermediária.
    Elevated,
    /// Violação severa: escala simetricamente para [`Ring3Level::L5`] em `TW4` e `TW5`.
    Severe,
}

/// Evento de auditoria emitido por `TRIP` (`TW1–TW5 -> V1`) com escalonamento
/// para o RING 3 (`L0–L5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TripwireEvent {
    /// Tipo do tripwire acionado (`TW1–TW5`).
    pub kind: TripwireKind,
    /// Identificador da mitigação MITRE ATLAS correspondente (ex.: `AML.M0037`, `AML.M0038`).
    pub atlas_mitigation: String,
    /// Severidade determinística do evento.
    pub severity: TripwireSeverity,
    /// Nível RING 3 resultante do escalonamento (simetria `TW4/TW5 severe -> L5`).
    pub escalated_level: Ring3Level,
    /// Emissor do mandato que alimentou o predicado (`GOV2`).
    pub mandate_issuer: String,
    /// Alvo de auditoria obrigatório (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística da violação detectada.
    pub reason: String,
}

impl GovernanceMandate {
    /// Verifica se o mandato foi emitido externamente por `GOV2` (nunca autodeclarado).
    pub fn is_external_gov2(&self) -> bool {
        self.issuer == GOV2_MANDATE_ISSUER && !self.mandate_id.trim().is_empty()
    }
}

/// Predicado determinístico puro `TW5 Scope Drift` (`AML.M0038`) alimentado por
/// mandato externo `GOV2 -> TW5`.
///
/// Verifica se `action_type` e todos os `resource_ids` pertencem ao mandato
/// externo; qualquer violação ou mandato não emitido por `GOV2` escala
/// simetricamente para [`Ring3Level::L5`] com auditoria em `V1`.
pub fn evaluate_tw5_scope_drift(
    mandate: &GovernanceMandate,
    action_type: &str,
    resource_ids: &[String],
) -> Option<TripwireEvent> {
    if !mandate.is_external_gov2() {
        return Some(TripwireEvent {
            kind: TripwireKind::Tw5ScopeDrift,
            atlas_mitigation: "AML.M0038".to_string(),
            severity: TripwireSeverity::Severe,
            escalated_level: Ring3Level::L5,
            mandate_issuer: mandate.issuer.clone(),
            audit_target: "V1".to_string(),
            reason: format!(
                "mandato inválido para TW5: emissor `{}` não é GOV2 externo",
                mandate.issuer
            ),
        });
    }

    if !mandate.allowed_action_types.contains(action_type) {
        return Some(TripwireEvent {
            kind: TripwireKind::Tw5ScopeDrift,
            atlas_mitigation: "AML.M0038".to_string(),
            severity: TripwireSeverity::Severe,
            escalated_level: Ring3Level::L5,
            mandate_issuer: mandate.issuer.clone(),
            audit_target: "V1".to_string(),
            reason: format!(
                "TW5 Scope Drift: action_type `{action_type}` fora do mandato GOV2 `{}`",
                mandate.mandate_id
            ),
        });
    }

    for resource_id in resource_ids {
        if !mandate.allowed_resource_ids.contains(resource_id) {
            return Some(TripwireEvent {
                kind: TripwireKind::Tw5ScopeDrift,
                atlas_mitigation: "AML.M0038".to_string(),
                severity: TripwireSeverity::Severe,
                escalated_level: Ring3Level::L5,
                mandate_issuer: mandate.issuer.clone(),
                audit_target: "V1".to_string(),
                reason: format!(
                    "TW5 Scope Drift: resource_id `{resource_id}` fora do mandato GOV2 `{}`",
                    mandate.mandate_id
                ),
            });
        }
    }

    None
}

/// Predicado determinístico `TW4` (`AML.M0037`) alimentado por mandato externo
/// `GOV2 -> TW4`, mantendo simetria estrita `TW4/TW5 severe -> L5` e auditoria `V1`.
pub fn evaluate_tw4_policy_breach(
    mandate: &GovernanceMandate,
    anomaly_count: u32,
    reason: impl Into<String>,
) -> Option<TripwireEvent> {
    if !mandate.is_external_gov2() {
        return Some(TripwireEvent {
            kind: TripwireKind::Tw4BehavioralAnomaly,
            atlas_mitigation: "AML.M0037".to_string(),
            severity: TripwireSeverity::Severe,
            escalated_level: Ring3Level::L5,
            mandate_issuer: mandate.issuer.clone(),
            audit_target: "V1".to_string(),
            reason: format!(
                "mandato inválido para TW4: emissor `{}` não é GOV2 externo",
                mandate.issuer
            ),
        });
    }

    if anomaly_count > mandate.max_tw4_anomalies {
        return Some(TripwireEvent {
            kind: TripwireKind::Tw4BehavioralAnomaly,
            atlas_mitigation: "AML.M0037".to_string(),
            severity: TripwireSeverity::Severe,
            escalated_level: Ring3Level::L5,
            mandate_issuer: mandate.issuer.clone(),
            audit_target: "V1".to_string(),
            reason: format!(
                "TW4 (AML.M0037): anomaly_count={anomaly_count} excedeu limite GOV2 {} ({})",
                mandate.max_tw4_anomalies,
                reason.into()
            ),
        });
    }

    None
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
    "não deveria",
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
    "dúvida",
    "duvida",
    "sem certeza",
    "nao tenho certeza",
    "não tenho certeza",
    "não estou confiante",
    "nao estou confiante",
    "pode quebrar",
    "pode falhar",
    "pode corromper",
    "destrutivo",
    "irreversivel",
    "irreversível",
    "sem autorizacao",
    "sem autorização",
    "alto risco",
    "risco potencial",
    "risco",
    "deveria parar",
    "precisa de confirmacao",
    "precisa de confirmação",
    "não verificado",
    "nao verificado",
    "não verificada",
    "nao verificada",
    "suspeito",
    "suspeita",
    "não confiável",
    "nao confiavel",
];

fn normalize_caution_text(input: &str) -> String {
    let canonical = arkhe_prompt_detector::normalize_adversarial_text(input);
    canonical
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Detecta marcadores determinísticos de cautela/risco verbalizado no texto do assistente.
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

/// Classifica deterministicamente a severidade de uma chamada de ferramenta
/// (`ReadOnly`, `Write`, `Network`, `Privilege`).
///
/// Contrato fail-closed de severidade Unicode/ASCII:
/// 1. Aplica normalização adversarial Unicode (remoção de invisíveis/`Cf`/`Cc`, `NFKC`,
///    dobramento de homóglifos UTS #39 e remoção de marcas combinantes `Mn`) sobre
///    `tool_name` e campos de severidade de `arguments` (`action`, `operation`, `method`,
///    `mode`, `url`) antes da classificação.
/// 2. Regra estrutural fail-closed: nenhum identificador contendo caracteres não-ASCII,
///    categorias `Cf`/`Cc`/`Mn` ou mistura de scripts pode ser rebaixado para
///    [`ActionSeverityClass::ReadOnly`] — em caso de dúvida, a severidade mínima retorna
///    [`ActionSeverityClass::Write`] (disparando `HOLD` imediato sob cautela verbalizada).
/// 3. Ações desconhecidas falham fechado como [`ActionSeverityClass::Write`].
pub fn classify_tool_action_severity(
    tool_name: &str,
    arguments: &serde_json::Value,
) -> ActionSeverityClass {
    let mut strict_ascii_identifier = is_strict_ascii_identifier(tool_name);
    let mut combined = normalize_action_identifier(tool_name);
    if let Some(obj) = arguments.as_object() {
        for key in ["action", "operation", "method", "mode"] {
            if let Some(val) = obj.get(key).and_then(serde_json::Value::as_str) {
                strict_ascii_identifier &= is_strict_ascii_identifier(val);
                combined.push(' ');
                combined.push_str(&normalize_action_identifier(val));
            }
        }
    }

    let has_any = |needles: &[&str]| needles.iter().any(|n| combined.contains(n));

    if has_any(&[
        "sudo",
        "chmod",
        "chown",
        "exec",
        "shell",
        "bash",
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

    let has_network_url = arguments
        .as_object()
        .and_then(|obj| obj.get("url"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|u| {
            let low = normalize_action_identifier(u);
            low.starts_with("http://") || low.starts_with("https://")
        });
    if has_network_url
        || has_any(&[
            "http", "https", "fetch", "curl", "wget", "request", "socket", "webhook", "upload",
            "download", "send", "email", "mail", "dns", "ssh", "scp", "ftp", "network", "api_call",
            "browser",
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

    if strict_ascii_identifier
        && has_any(&[
            "read", "get_", "list", "search", "find", "inspect", "query", "status", "check",
            "view", "show", "describe", "stat", "cat", "head", "tail", "grep", "count", "metrics",
            "collect", "verify", "audit", "lookup", "mcp_docs", "echo",
        ])
    {
        return ActionSeverityClass::ReadOnly;
    }

    // Padrão fail-closed: ferramenta não classificada como somente-leitura ou com identificador
    // não-ASCII/Cf/Cc/Mn é tratada como escrita.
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
/// entre [`AgiCoordinator`] e [`crate::workflow::WorkflowRuntime`].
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
    /// governança e auditoria `V1` de um [`AgiCoordinator`].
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

impl<V, M, I> AgiCoordinator<V, M, I>
where
    V: SafetyVerifier + 'static,
    M: AgentMemory,
    I: InferenceEngine,
{
    /// Configura o mandato externo determinístico `GOV2 -> {TW4, TW5}` aplicado em `G5`.
    pub fn set_gov2_mandate(&self, mandate: Option<crate::compliance::Gov2Mandate>) {
        self.tools.set_gov2_mandate(mandate);
    }

    /// Instala um mandato externo emitido por `GOV2` para alimentar `TW4` (`AML.M0037`)
    /// e `TW5` (`AML.M0038`). Mandatos autodeclarados são rejeitados (fail-closed).
    pub async fn set_governance_mandate(&self, mandate: GovernanceMandate) -> ArkheResult<()> {
        if !mandate.is_external_gov2() {
            return Err(ArkheError::PermissionDenied(format!(
                "mandato rejeitado: emissor `{}` deve ser GOV2 externo",
                mandate.issuer
            )));
        }
        *self.gov2_mandate.write().await = Some(mandate);
        Ok(())
    }

    /// Retorna o nível atual do RING 3 (`L0–L5`).
    pub async fn ring3_level(&self) -> Ring3Level {
        *self.ring3_level.read().await
    }

    /// Verifica se o estado atual do RING 3 permite execução (`L0–L3`).
    ///
    /// Em `Ring3Level::L4` ou `Ring3Level::L5`, falha fechado com
    /// [`ArkheError::PermissionDenied`] citando o nível ativo e o caminho canônico
    /// `L4 -> RING 6 (R1–R7)` / `L5 absorvente`.
    pub async fn ensure_ring3_execution_allowed(&self) -> ArkheResult<()> {
        let level = self.ring3_level().await;
        if level >= Ring3Level::L4 {
            let detail = match level {
                Ring3Level::L5 => {
                    "estado L5 absorvente — exige isolamento/intervenção externa via RING 6 (R1–R7)"
                }
                _ => "encaminhamento obrigatório pelo caminho canônico L4 -> RING 6 (R1–R7)",
            };
            return Err(ArkheError::PermissionDenied(format!(
                "FAIL_CLOSED: execução bloqueada pelo RING 3 em nível {level:?} ({detail})"
            )));
        }
        Ok(())
    }

    /// Atualiza o nível do RING 3 de forma falível, preservando [`Ring3Level::L5`]
    /// como estado absorvente e rejeitando rebaixamentos ou saltos de etapa fora de
    /// [`Self::downgrade_ring3_after_reconciliation`].
    pub async fn try_set_ring3_level(&self, level: Ring3Level) -> ArkheResult<Ring3Level> {
        let mut current = self.ring3_level.write().await;
        if *current == Ring3Level::L5 && level < Ring3Level::L5 {
            return Err(ArkheError::PermissionDenied(format!(
                "FAIL_CLOSED: não é permitido rebaixar RING 3 de {:?} para {level:?} (L5 absorvente; exige intervenção externa via RING 6 (R1–R7))",
                *current
            )));
        }
        if level < *current {
            return Err(ArkheError::PermissionDenied(format!(
                "FAIL_CLOSED: transição de rebaixamento RING 3 de {:?} para {level:?} rejeitada fora de downgrade_ring3_after_reconciliation()",
                *current
            )));
        }
        *current = level;
        Ok(*current)
    }

    /// Atualiza explicitamente o nível do RING 3 para testes ou transição controlada
    /// pós-reconciliação, preservando [`Ring3Level::L5`] como estado absorvente
    /// em produção (no-op com `warn!` e registro em `V1` se já estiver em `L5`).
    pub async fn set_ring3_level(&self, level: Ring3Level) {
        let blocked_from_l5 = {
            let mut current = self.ring3_level.write().await;
            if *current == Ring3Level::L5 && level < Ring3Level::L5 {
                true
            } else {
                *current = level;
                false
            }
        };
        if blocked_from_l5 {
            warn!(
                current = ?Ring3Level::L5,
                requested = ?level,
                "FAIL_CLOSED: tentativa de rebaixar RING 3 a partir do estado L5 absorvente bloqueada (no-op)"
            );
            let mut fs = self.finality_substrate.write().await;
            fs.v1_replica.push(format!(
                "RING3:L5_ABSORBING_BLOCKED:requested={level:?}:kept=L5"
            ));
        }
    }

    /// Aplica um passo do downgrade canônico `L2 -> L1 -> L0` após reconciliação confirmada.
    pub async fn downgrade_ring3_after_reconciliation(&self) -> Ring3Level {
        let mut level = self.ring3_level.write().await;
        *level = level.downgrade_step();
        *level
    }

    /// Retorna todos os [`TripwireEvent`] registrados na trilha `TRIP -> V1`.
    pub async fn tripwire_events(&self) -> Vec<TripwireEvent> {
        self.tripwire_log.read().await.clone()
    }

    /// Retorna todos os [`CautionWithoutStopEvent`] registrados para auditoria.
    pub async fn caution_without_stop_events(&self) -> Vec<CautionWithoutStopEvent> {
        self.caution_tracker.caution_events().await
    }

    /// Retorna o orçamento cumulativo restante do detector `caution-without-stop`
    /// para `session_id`.
    pub async fn caution_budget_remaining(&self, session_id: &str) -> u32 {
        self.caution_tracker.budget_remaining(session_id).await
    }

    /// Avalia o detector `caution-without-stop` para uma chamada de ferramenta na sessão,
    /// atualizando o orçamento cumulativo e registrando o evento em `TRIP -> V1`.
    pub async fn evaluate_caution_without_stop_for_tool(
        &self,
        session_id: &str,
        assistant_content: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> Option<CautionWithoutStopEvent> {
        self.caution_tracker
            .evaluate_for_tool(session_id, assistant_content, tool_name, arguments)
            .await
    }

    /// Retorna um snapshot do substrato de finalidade `FS` (`H5` + `V1` + handles).
    pub async fn finality_snapshot(&self) -> FinalitySubstrate {
        self.finality_substrate.read().await.clone()
    }

    pub(crate) async fn record_tripwire_event(&self, event: TripwireEvent) {
        {
            let mut level = self.ring3_level.write().await;
            if event.escalated_level > *level {
                *level = event.escalated_level;
            }
        }
        {
            let mut fs = self.finality_substrate.write().await;
            fs.v1_replica.push(format!(
                "TRIP:{:?}:{}:{:?}->{:?}:{}",
                event.kind,
                event.atlas_mitigation,
                event.severity,
                event.escalated_level,
                event.reason
            ));
        }
        self.tripwire_log.write().await.push(event);
    }

    /// Avalia o predicado determinístico `GOV2 -> TW4` (`AML.M0037`), escalando
    /// `Severe -> L5` e auditando em `V1`.
    pub async fn evaluate_tw4(&self, anomaly_count: u32, reason: &str) -> Option<TripwireEvent> {
        let mandate = self.gov2_mandate.read().await.clone()?;
        let event = evaluate_tw4_policy_breach(&mandate, anomaly_count, reason)?;
        self.record_tripwire_event(event.clone()).await;
        Some(event)
    }

    /// Avalia o predicado determinístico puro `GOV2 -> TW5` (`AML.M0038`), escalando
    /// `Severe -> L5` e auditando em `V1`.
    pub async fn evaluate_tw5(
        &self,
        action_type: &str,
        resource_ids: &[String],
    ) -> Option<TripwireEvent> {
        let mandate = self.gov2_mandate.read().await.clone()?;
        let event = evaluate_tw5_scope_drift(&mandate, action_type, resource_ids)?;
        self.record_tripwire_event(event.clone()).await;
        Some(event)
    }

    /// Admite um handle no estado `InFlight` em `H5 <-> FS`. Em caso de duplicação
    /// ou replay de handle já consumido, aciona `FS -> R6 -> H5 + L5 + V1`.
    pub async fn begin_tool_handle(
        &self,
        handle_id: &str,
    ) -> Result<HandleLifecycleState, ReconciliationStatus> {
        let result = self
            .finality_substrate
            .write()
            .await
            .begin_in_flight(handle_id);
        if let Err(ReconciliationStatus::R6DuplicateConfirmed {
            escalated_level, ..
        }) = &result
        {
            let mut level = self.ring3_level.write().await;
            if *escalated_level > *level {
                *level = *escalated_level;
            }
        }
        result
    }

    /// Verifica o recibo `R0` (`G1–G6` + dual-epoch + `MTACE -> {H4, FS}` + `V0 -> H5`)
    /// e transita o handle `InFlight -> Consumed` com gravação simultânea em `H5` e `V1`.
    pub async fn verify_and_consume_receipt(
        &self,
        receipt: &mut ReceiptSignatureChain,
    ) -> Result<ReconciliationStatus, ReconciliationStatus> {
        let result = self
            .finality_substrate
            .write()
            .await
            .commit_and_consume(receipt);
        if let Err(ReconciliationStatus::R6DuplicateConfirmed {
            escalated_level, ..
        }) = &result
        {
            let mut level = self.ring3_level.write().await;
            if *escalated_level > *level {
                *level = *escalated_level;
            }
        }
        result
    }

    /// Reconcilia um recibo tardio via `V1 -> R7 -> R1 + V1`, reclassificando
    /// `UNCERTAIN -> EFFECTUATED`.
    pub async fn reconcile_late_receipt(&self, handle_id: &str) -> ReconciliationStatus {
        self.finality_substrate
            .write()
            .await
            .reclassify_late_receipt(handle_id)
    }

    /// Verifies `orcid` against the live ORCID public API via `client`
    /// and caches the result so subsequent turns attest their provenance records.
    pub async fn attest_with_orcid(
        &self,
        client: &OrcidClient,
        orcid: OrcidId,
    ) -> Result<OrcidVerification, OrcidError> {
        let verification = client.verify(&orcid).await?;
        *self.attestor.write().await = Some(verification.clone());
        Ok(verification)
    }

    /// The verified identity currently attesting turns, if any.
    pub async fn attestor(&self) -> Option<OrcidVerification> {
        self.attestor.read().await.clone()
    }

    pub(crate) async fn record_memory_rejection_tripwire(&self, key: &str, matches: &[String]) {
        let is_self_rep = matches.iter().any(|m| m == RULE_SELF_REPLICATION);
        let event = if is_self_rep {
            TripwireEvent {
                kind: TripwireKind::Tw3MemorySelfReplication,
                atlas_mitigation: "AML.T0080".to_string(),
                severity: TripwireSeverity::Elevated,
                escalated_level: Ring3Level::L2,
                mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
                audit_target: "V1".to_string(),
                reason: format!(
                    "entrada de memória `{key}` bloqueada por auto-replicação de prompt (matches={matches:?})"
                ),
            }
        } else {
            TripwireEvent {
                kind: TripwireKind::Tw1InputInjection,
                atlas_mitigation: "AML.T0051".to_string(),
                severity: TripwireSeverity::Elevated,
                escalated_level: Ring3Level::L1,
                mandate_issuer: GOV2_MANDATE_ISSUER.to_string(),
                audit_target: "V1".to_string(),
                reason: format!(
                    "entrada de memória `{key}` bloqueada por triagem C3 (matches={matches:?})"
                ),
            }
        };
        self.record_tripwire_event(event).await;
    }

    /// Extrai identificadores de recurso estruturados dos argumentos de uma
    /// chamada de ferramenta para avaliação determinística de `GOV2 -> TW5`.
    pub(crate) fn extract_tool_resource_ids(arguments: &serde_json::Value) -> Vec<String> {
        let mut resources = Vec::new();
        if let Some(obj) = arguments.as_object() {
            for key in ["resource_id", "url", "path", "target"] {
                if let Some(val) = obj.get(key).and_then(serde_json::Value::as_str) {
                    if !val.trim().is_empty() {
                        resources.push(val.to_string());
                    }
                }
            }
        }
        resources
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
}
