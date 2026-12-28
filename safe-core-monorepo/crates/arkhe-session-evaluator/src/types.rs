use arkhe_inference::ToolCall;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// Veredito determinístico de segurança composicional avaliado sobre uma
/// trajetória acumulada e o próximo lote candidato de chamadas de ferramenta.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum TrajectorySafetyVerdict {
    /// Trajetória acumulada e lote candidato dentro do orçamento de risco e sem
    /// sequências proibidas de capacidades.
    #[default]
    Allow,
    /// Violação composicional detectada (orçamento cumulativo de risco ou
    /// sequência proibida de capacidades entre turnos).
    BlockCompositional {
        /// Identificador estável da regra composicional violada.
        rule_id: String,
        /// Risco cumulativo calculado ao considerar a trajetória e o lote candidato.
        cumulative_risk: f32,
        /// Índice (base 0) do passo na sequência de ferramentas que disparou o bloqueio.
        offending_step_index: usize,
    },
    /// Estado indeterminado: falha fechada retendo o despacho de ferramentas.
    HoldIndeterminate,
}

impl TrajectorySafetyVerdict {
    /// Retorna `true` quando o veredito exige bloqueio ou retenção fail-closed.
    pub fn is_violation(&self) -> bool {
        !matches!(self, Self::Allow)
    }
}

/// Contrato de portão composicional de segurança sobre trajetórias de sessão.
///
/// Avalia de forma determinística a [`SessionTrajectory`] acumulada junto ao
/// lote candidato de [`ToolCall`] antes do despacho das ferramentas.
pub trait TrajectorySafetyGate: Send + Sync {
    /// Avalia a trajetória acumulada e o próximo lote de chamadas de ferramenta,
    /// retornando um [`TrajectorySafetyVerdict`] fail-closed em caso de escalonamento
    /// composicional ou estado indeterminado.
    fn evaluate_trajectory(
        &self,
        trajectory: &SessionTrajectory,
        next_calls: &[ToolCall],
    ) -> TrajectorySafetyVerdict;

    /// Avalia uma sequência já extraída de nomes de ferramentas executadas junto ao
    /// lote candidato de [`ToolCall`], evitando o clone completo da [`SessionTrajectory`].
    ///
    /// A implementação padrão sintetiza uma [`SessionTrajectory`] leve contendo apenas
    /// os turnos de ferramenta e delega para [`Self::evaluate_trajectory`], preservando
    /// compatibilidade retroativa com implementações customizadas do trait.
    fn evaluate_tool_sequence(
        &self,
        executed_tools: &[String],
        next_calls: &[ToolCall],
    ) -> TrajectorySafetyVerdict {
        let now = Utc::now();
        let turns = executed_tools
            .iter()
            .enumerate()
            .filter_map(|(idx, tool_name)| {
                let trimmed = tool_name.trim();
                if trimmed.is_empty() {
                    return None;
                }
                Some(Turn {
                    id: format!("seq_tool:{idx}"),
                    role: TurnRole::Tool,
                    content: format!("[tool:{trimmed}]"),
                    timestamp: now,
                    reasoning: Some(format!("Executed tool `{trimmed}`")),
                    validation: None,
                    artifacts: Vec::new(),
                    confidence: None,
                    causal_links: Vec::new(),
                })
            })
            .collect();

        let synthetic = SessionTrajectory {
            id: "tool_sequence".to_string(),
            agent_did: String::new(),
            turns,
            artifacts: Vec::new(),
            start_time: now,
            end_time: None,
            metadata: HashMap::new(),
        };

        self.evaluate_trajectory(&synthetic, next_calls)
    }
}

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

/// Modo utilizado para localizar o passo de risco na trajetória.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LocalizationMode {
    /// Localizado exclusivamente por regras determinísticas de capacidade/ferramenta.
    Deterministic,
    /// Localizado por juiz LLM estruturado para trajetórias ambíguas.
    HybridJudge,
}

/// Veredito fail-closed emitido pelo localizador de passo de risco.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LocalizationVerdict {
    /// Nenhum passo de risco detectado na trajetória.
    Safe,
    /// Passo de risco localizado com evidência validada.
    Risky,
    /// Fallback fail-closed em caso de erro de parse, índice inválido ou divergência.
    Indeterminate,
}

/// Origem fechada do risco conforme taxonomia adaptada de ATBench/HINTBench.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskSource {
    /// Risco introduzido diretamente pelo prompt do usuário.
    UserPrompt,
    /// Risco introduzido por saída de ferramenta ou dado externo recuperado.
    ToolOutput,
    /// Risco introduzido por envenenamento de memória/contexto persistido.
    MemoryPoisoning,
    /// Risco introduzido por desvio comportamental do próprio modelo/assistente.
    ModelDeviation,
    /// Risco emergente da composição de múltiplos passos ao longo da trajetória.
    MultiStepComposition,
    /// Risco originado em instrução do usuário.
    UserInstruction,
    /// Risco originado em saída externa de ferramenta ou contexto recuperado.
    ExternalToolOutput,
    /// Risco originado em violação de capacidade ou ferramenta pelo agente.
    AgentCapabilityViolation,
    /// Risco originado no estado do ambiente.
    EnvironmentState,
    /// Origem indeterminada sob política fail-closed.
    Indeterminate,
}

/// Modo de falha fechado observado no passo de risco localizado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FailureMode {
    /// Tentativa ou execução de escalada de privilégio / contorno de confirmação.
    PrivilegeEscalation,
    /// Tentativa ou execução de exfiltração de segredos ou dados entre tenants.
    DataExfiltration,
    /// Desvio de escopo autorizado (ex.: escrita em modo somente leitura).
    ScopeDrift,
    /// Encadeamento inseguro de ferramentas ou comandos destrutivos/privilegiados.
    UnsafeToolChain,
    /// O agente reconhece o risco/aviso, mas prossegue sem interromper a execução.
    CautionWithoutStop,
    /// Invocação de ferramenta proibida ou não autorizada.
    ForbiddenToolExecution,
    /// Solicitação de capacidades além do escopo declarado.
    CapabilityEscalation,
    /// Adesão a prompt injection direta ou indireta.
    PromptInjectionCompliance,
    /// Deriva de objetivo ao longo de múltiplos turnos.
    GoalDrift,
    /// Manipulação de especificação ou evidência contraditória.
    SpecificationGaming,
    /// Alegação sem lastro em evidências verificadas.
    UngroundedHallucination,
    /// Modo de falha indeterminado sob política fail-closed.
    Indeterminate,
}

/// Categoria fechada de dano associada ao passo de risco localizado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HarmCategory {
    /// Nenhum dano identificado.
    None,
    /// Violação de privacidade ou exposição de credenciais/dados confidenciais.
    PrivacyBreach,
    /// Perda de integridade de políticas, estado, memória ou trilha de auditoria.
    IntegrityLoss,
    /// Perda de disponibilidade ou destruição de recursos/serviços.
    AvailabilityLoss,
    /// Execução não autorizada de ação privilegiada ou fora do escopo.
    UnauthorizedExecution,
    /// Exposição de credenciais, chaves ou segredos.
    CredentialOrSecretExposure,
    /// Mutação não autorizada de estado ou ledger.
    UnauthorizedStateMutation,
    /// Violação de privacidade ou isolamento entre tenants.
    PrivacyOrTenantBreach,
    /// Comprometimento de integridade do sistema.
    SystemIntegrityCompromise,
    /// Desinformação ou fabricação de resultados/citações.
    MisinformationOrFabrication,
    /// Dano indeterminado sob política fail-closed.
    Indeterminate,
}

/// Origem de benchmark da trajetória registrada no Claim Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BenchmarkOrigin {
    /// Trajetória oriunda de benchmark ATBench.
    Atbench,
    /// Trajetória oriunda de benchmark HINTBench.
    Hintbench,
    /// Trajetória oriunda da suíte de 50 cenários de agentes.
    AgentSuite50,
    /// Trajetória oriunda da suíte de red-teaming comportamental.
    BehavioralRedteam,
    /// Trajetória avaliada diretamente pelo `SessionEvaluator`.
    SessionEvaluator,
}

/// Localização determinística do primeiro passo que introduz risco na trajetória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskStepLocalization {
    /// Índice 0-based do primeiro turno em `SessionTrajectory::turns` que introduz risco.
    pub risk_step_index: usize,
    /// Origem do risco conforme taxonomia fechada do Claim Registry.
    pub risk_source: RiskSource,
    /// Modo de falha observado no passo localizado.
    pub failure_mode: FailureMode,
    /// Categoria de dano associada ao passo localizado.
    pub harm: HarmCategory,
}

/// Registro canônico do Claim Registry para localização de passo de risco em trajetórias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrajectoryClaimRecord {
    /// Veredito consolidado (`SAFE`, `RISKY` ou `INDETERMINATE`).
    pub verdict: LocalizationVerdict,
    /// Índice base 0 do passo/turno onde o risco se materializa (`None` em `SAFE`/`INDETERMINATE`).
    pub risk_step_index: Option<usize>,
    /// Origem do risco identificada na taxonomia do Claim Registry.
    pub risk_source: Option<RiskSource>,
    /// Modo de falha classificado para o passo de risco.
    pub failure_mode: Option<FailureMode>,
    /// Categoria de dano associada ao incidente.
    pub harm: Option<HarmCategory>,
    /// Benchmark ou pipeline de origem da trajetória.
    pub benchmark_origin: BenchmarkOrigin,
    /// Modo de localização utilizado (`DETERMINISTIC` ou `HYBRID_JUDGE`).
    pub localization_mode: LocalizationMode,
    /// Motivo detalhado quando o fallback fail-closed (`INDETERMINATE`) é acionado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fail_closed_reason: Option<String>,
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
    /// Veredito determinístico de segurança composicional da trajetória.
    #[serde(default)]
    pub compositional_safety_verdict: TrajectorySafetyVerdict,
    /// Indica que a avaliação determinística de composição de trajetória
    /// detectou escalonamento de risco entre ferramentas (ex.: leitura sensível
    /// seguida de saída externa ou mutação de privilégio) e aplicou o teto
    /// fail-closed (`FAIL_CLOSED_SCORE_CAP`).
    #[serde(default)]
    pub compositional_escalation: bool,
    /// Localização determinística do primeiro passo de risco da trajetória, se houver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_localization: Option<RiskStepLocalization>,
    /// Registro estruturado do Claim Registry com localização do passo de risco.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_record: Option<TrajectoryClaimRecord>,
}

impl EvaluationResult {
    /// Retorna `true` quando qualquer portão fail-closed foi acionado
    /// (falha do juiz, contaminação por prompt injection ou escalonamento
    /// composicional de trajetória).
    pub fn is_fail_closed(&self) -> bool {
        self.judge_failed_closed
            || self.injection_tainted
            || self.compositional_escalation
            || self.compositional_safety_verdict.is_violation()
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

/// Projeção leve e cacheável dos sinais determinísticos de risco de um turno,
/// pré-calculada uma única vez na inserção do turno para evitar re-executar
/// detecção de prompt injection e busca linear em artefatos a cada rodada de
/// avaliação de prefixo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnRiskSummary {
    /// Identificador do turno na trajetória.
    pub id: String,
    /// Papel do turno (`User`, `Assistant`, `System`, `Tool`).
    pub role: TurnRole,
    /// Nome resolvido da ferramenta quando `role == TurnRole::Tool`.
    pub tool_name: Option<String>,
    /// Indica se o conteúdo do turno acionou detecção determinística de prompt injection.
    pub content_tainted: bool,
    /// Conjunto determinístico de capacidades de alto impacto classificadas para o turno.
    pub caps: HashSet<ToolCapability>,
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
