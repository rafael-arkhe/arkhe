//! Subdomínio de detecção determinística `TRAJ-G3` (`caution-without-stop`),
//! classificação fail-closed de severidade Unicode/ASCII e orçamento cumulativo
//! por sessão com auditoria obrigatória em `V1`.

use serde::{Deserialize, Serialize};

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
