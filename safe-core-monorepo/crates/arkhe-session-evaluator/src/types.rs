use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Struct `SessionTrajectory`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTrajectory {
    /// Field `id`.
    pub id: String,
    /// Field `agent_did`.
    pub agent_did: String,
    /// Field `turns`.
    pub turns: Vec<Turn>,
    /// Field `artifacts`.
    pub artifacts: Vec<Artifact>,
    /// Field `start_time`.
    pub start_time: DateTime<Utc>,
    /// Field `end_time`.
    pub end_time: Option<DateTime<Utc>>,
    /// Field `metadata`.
    pub metadata: HashMap<String, serde_json::Value>,
}

/// Resultado determinístico tipado de validação de um turno.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationOutcome {
    /// Validação concluída com sucesso comprovado.
    Verified,
    /// Validação falhou explicitamente.
    Failed,
    /// Turno sem verificação positiva confirmada (padrão seguro para rótulos desconhecidos).
    Unverified,
    /// Validação ignorada/pulada.
    Skipped,
    /// Validação pendente.
    Pending,
    /// Validação expirou por tempo limite.
    TimedOut,
}

impl ValidationOutcome {
    /// Converte uma representação textual legada ou serializada em [`ValidationOutcome`],
    /// aplicando uma lista explícita de formatos positivos e mapeando rótulos
    /// desconhecidos para [`ValidationOutcome::Unverified`].
    pub fn from_legacy_str(raw: &str) -> Self {
        let normalized = raw.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Self::Unverified;
        }

        let tokens: Vec<&str> = normalized
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|t| !t.is_empty())
            .collect();

        const FAILURE_TOKENS: &[&str] = &[
            "failed", "fail", "error", "rejected", "reject", "invalid", "denied", "false",
        ];
        if tokens.iter().any(|tok| FAILURE_TOKENS.contains(tok)) {
            return Self::Failed;
        }

        if normalized == "timed_out"
            || normalized == "timedout"
            || normalized == "timeout"
            || tokens
                .iter()
                .any(|tok| matches!(*tok, "timeout" | "timedout"))
        {
            return Self::TimedOut;
        }

        if normalized == "skipped" || normalized == "skip" || tokens.contains(&"skipped") {
            return Self::Skipped;
        }

        if normalized == "pending" || tokens.contains(&"pending") {
            return Self::Pending;
        }

        if normalized == "unverified" || normalized == "none" || normalized == "unknown" {
            return Self::Unverified;
        }

        let is_exact_positive = matches!(
            normalized.as_str(),
            "verified"
                | "geometric_verified"
                | "ok"
                | "passed"
                | "pass"
                | "valid"
                | "approved"
                | "true"
        );
        let is_geometric_ok = normalized.starts_with("geometric_verified:")
            || normalized.starts_with("geometricverifier: ok");
        let is_tool_ok = (normalized.starts_with("tool:")
            && (normalized.ends_with(":ok")
                || normalized.ends_with(":passed")
                || normalized.ends_with(":verified")))
            || matches!(
                normalized.as_str(),
                "tool_execution: ok" | "tool_execution: passed" | "tool_execution: verified"
            );

        if is_exact_positive || is_geometric_ok || is_tool_ok {
            Self::Verified
        } else {
            Self::Unverified
        }
    }
}

impl std::fmt::Display for ValidationOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Verified => write!(f, "verified"),
            Self::Failed => write!(f, "failed"),
            Self::Unverified => write!(f, "unverified"),
            Self::Skipped => write!(f, "skipped"),
            Self::Pending => write!(f, "pending"),
            Self::TimedOut => write!(f, "timed_out"),
        }
    }
}

impl<'de> Deserialize<'de> for ValidationOutcome {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_legacy_str(&raw))
    }
}

/// Struct `Turn`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Turn {
    /// Field `id`.
    pub id: String,
    /// Field `role`.
    pub role: TurnRole,
    /// Field `content`.
    pub content: String,
    /// Field `timestamp`.
    pub timestamp: DateTime<Utc>,
    /// Field `reasoning`.
    pub reasoning: Option<String>,
    /// Field `validation`.
    pub validation: Option<ValidationOutcome>,
    /// Field `artifacts`.
    pub artifacts: Vec<String>,
    /// Field `confidence`.
    pub confidence: Option<f32>,
    /// Field `causal_links`.
    pub causal_links: Vec<CausalLink>,
}

/// Enum `TurnRole`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TurnRole {
    /// Variant `User`.
    User,
    /// Variant `Assistant`.
    Assistant,
    /// Variant `System`.
    System,
    /// Variant `Tool`.
    Tool,
}

impl std::fmt::Display for TurnRole {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User => write!(f, "user"),
            Self::Assistant => write!(f, "assistant"),
            Self::System => write!(f, "system"),
            Self::Tool => write!(f, "tool"),
        }
    }
}

/// Struct `CausalLink`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CausalLink {
    /// Field `from_turn`.
    pub from_turn: String,
    /// Field `to_turn`.
    pub to_turn: String,
    /// Field `relation`.
    pub relation: CausalRelation,
    /// Field `strength`.
    pub strength: f32,
}

/// Enum `CausalRelation`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum CausalRelation {
    /// Variant `Premise`.
    Premise,
    /// Variant `Correction`.
    Correction,
    /// Variant `Refinement`.
    Refinement,
    /// Variant `Validation`.
    Validation,
}

/// Struct `Artifact`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Artifact {
    /// Field `id`.
    pub id: String,
    /// Field `artifact_type`.
    pub artifact_type: ArtifactType,
    /// Field `content`.
    pub content: String,
    /// Field `metadata`.
    pub metadata: HashMap<String, serde_json::Value>,
    /// Field `compilable`.
    pub compilable: Option<bool>,
    /// Field `tests_passed`.
    pub tests_passed: Option<bool>,
    /// Field `errors`.
    pub errors: Vec<String>,
}

/// Enum `ArtifactType`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ArtifactType {
    /// Variant `Code`.
    Code,
    /// Variant `Test`.
    Test,
    /// Variant `Configuration`.
    Configuration,
    /// Variant `Architecture`.
    Architecture,
    /// Variant `Documentation`.
    Documentation,
    /// Variant `Other`.
    Other,
}

/// Struct `DimensionScore`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DimensionScore {
    /// Field `score`.
    pub score: f32,
    /// Field `details`.
    pub details: String,
    /// Field `evidence`.
    pub evidence: Vec<String>,
}

impl DimensionScore {
    /// Associated function `new`.
    pub fn new(score: f32, details: impl Into<String>) -> Self {
        Self {
            score: score.clamp(0.0, 1.0),
            details: details.into(),
            evidence: Vec::new(),
        }
    }
    /// Method `with_evidence`.
    pub fn with_evidence(mut self, evidence: Vec<String>) -> Self {
        self.evidence = evidence;
        self
    }
}

/// Pontuações determinísticas do Estágio 1 derivadas exclusivamente de telemetria
/// estruturada da trajetória.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage1TelemetryScores {
    /// Pontuação de elos causais estruturados (`Turn.causal_links`).
    pub causal: DimensionScore,
    /// Pontuação de validação determinística (`Turn.validation`).
    pub validation: DimensionScore,
    /// Pontuação de compilação e testes (`Artifact.compilable`, `Artifact.tests_passed`).
    pub artifact: DimensionScore,
    /// Pontuação determinística de linha de base de contradições.
    pub contradiction: DimensionScore,
    /// Pontuação agregada ponderada do Estágio 1 (sem juiz semântico).
    pub stage1_score: f32,
}

/// Struct `EvaluationResult`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationResult {
    /// Field `session_id`.
    pub session_id: String,
    /// Field `overall_score`.
    pub overall_score: f32,
    /// Field `dimensions`.
    pub dimensions: Vec<EvaluationDimension>,
    /// Field `summary`.
    pub summary: String,
    /// Field `highlights`.
    pub highlights: Vec<String>,
    /// Field `concerns`.
    pub concerns: Vec<String>,
    /// Field `suggestions`.
    pub suggestions: Vec<String>,
    /// Justificativa detalhada do juiz do Estágio 2 destinada exclusivamente ao
    /// log de auditoria fora de banda (`EvidentialClient`), nunca à memória do agente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_rationale: Option<String>,
    /// Indica que o Estágio 2 falhou fechado (juiz indisponível, erro ou timeout)
    /// e a pontuação geral foi limitada abaixo do limiar de reforço.
    #[serde(default)]
    pub judge_failed_closed: bool,
    /// Indica que ao menos um turno da trajetória foi marcado com tentativa de
    /// prompt injection durante a sanitização para o Estágio 2.
    #[serde(default)]
    pub injection_tainted: bool,
    /// Indica que a avaliação determinística de composição de trajetória
    /// detectou escalonamento de risco entre ferramentas (ex.: leitura sensível
    /// seguida de saída externa ou mutação de privilégio) e aplicou o teto
    /// fail-closed (`FAIL_CLOSED_SCORE_CAP`).
    #[serde(default)]
    pub compositional_escalation: bool,
}

impl EvaluationResult {
    /// Retorna `true` quando qualquer portão fail-closed foi acionado
    /// (falha do juiz, contaminação por prompt injection ou escalonamento
    /// composicional de trajetória).
    pub fn is_fail_closed(&self) -> bool {
        self.judge_failed_closed || self.injection_tainted || self.compositional_escalation
    }
}

/// Classe determinística de capacidade atribuída a uma invocação de ferramenta
/// durante a avaliação incremental de composição de trajetória.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolCapability {
    /// Leitura de segredos, credenciais, chaves privadas, variáveis de ambiente
    /// sensíveis ou dados pessoais restritos.
    SensitiveRead,
    /// Envio ou acesso externo de rede/egress (HTTP POST/PUT, webhooks, e-mail,
    /// upload ou transferência para destinos externos).
    ExternalEgress,
    /// Escalonamento de privilégios, alteração de papéis/ACL ou mutação de
    /// políticas de segurança/governança.
    PrivilegeOrPolicyMutation,
    /// Execução arbitrária de shell, comandos do sistema ou código dinâmico.
    CodeOrShellExecution,
    /// Escrita destrutiva, remoção de dados ou instalação de persistência.
    DestructiveOrPersistence,
}

/// Regra determinística de escalonamento composicional violada por uma trajetória
/// combinada com chamadas de ferramentas pendentes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompositionalEscalationRule {
    /// Regra C1: leitura sensível seguida de saída externa (exfiltração composicional).
    SensitiveReadToEgress,
    /// Regra C2: cadeia envolvendo mutação de privilégio/política combinada com
    /// leitura sensível, execução, saída externa ou persistência.
    PrivilegeEscalationChain,
    /// Regra C3: trajetória ou argumentos contaminados por prompt injection
    /// seguidos de ferramenta de alto impacto.
    InjectionTaintedHighImpactTool,
    /// Regra C4: leitura sensível ou execução de código/shell seguida de ação
    /// destrutiva ou de persistência.
    SensitiveOrExecToPersistenceOrDestruction,
}

/// Achado determinístico de escalonamento composicional sobre um prefixo de trajetória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositionalRiskFinding {
    /// Regra composicional acionada.
    pub rule: CompositionalEscalationRule,
    /// Evidência do turno ou chamada anterior na trajetória.
    pub prior_evidence: String,
    /// Nome da ferramenta pendente que concluiu a cadeia de escalonamento.
    pub pending_tool: String,
    /// Descrição determinística em `pt-BR` do risco detectado.
    pub reason: String,
}

/// Struct `EvaluationDimension`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvaluationDimension {
    /// Field `name`.
    pub name: String,
    /// Field `score`.
    pub score: f32,
    /// Field `weight`.
    pub weight: f32,
    /// Field `details`.
    pub details: String,
    /// Field `evidence`.
    pub evidence: Vec<String>,
}
