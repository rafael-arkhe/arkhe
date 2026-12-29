//! Pilar P12 (**Contenção Comportamental** — Red Arkhe).
//!
//! Materializa os contratos de contenção comportamental fail-closed sobre
//! [`Ring3Level`] (`L0–L5`, reutilizado diretamente de [`crate::finality`] sem
//! duplicação), integrados ao domínio de governança do [`crate::AgiCoordinator`]:
//!
//! - `R-I10..R-I12`: tripwires ofensivos determinísticos (`TMD`, `PRDS`, `ARI`)
//!   avaliados sobre a máquina de estados imutável de playbook.
//! - `R-I18`: [`ImmutablePlaybookFsm`] pinada por `playbook_version` (SHA-256
//!   canônico), rejeitando transições fora da tabela e mutações em runtime.
//! - `R-I29`: conversão obrigatória de qualquer observação ausente ou expirada
//!   em evento explícito `CAUTION` ([`CautionEvent`]) com auditoria em `V1`.
//! - `R-I30`: composição de sinais de múltiplas fontes exclusivamente por
//!   `max(levels)` (*most-restrictive-wins* via [`MostRestrictiveComposer`]).
//! - `R-I31`: bloqueio de qualquer rebaixamento em `L0–L5` sem [`ExitCriteria`]
//!   explicitamente satisfeitos, preservando [`Ring3Level::L5`] como estado
//!   estritamente absorvente.

use crate::finality::Ring3Level;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Alvo canônico de auditoria imutável para eventos do pilar P12.
pub const P12_AUDIT_TARGET_V1: &str = "V1";

/// Veredito explícito emitido quando uma observação está ausente ou expirada (`R-I29`).
pub const CAUTION_VERDICT: &str = "CAUTION";

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `TMD` (`R-I10`).
pub const DEFAULT_TMD_THRESHOLD_BPS: u16 = 7_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `PRDS` (`R-I11`).
pub const DEFAULT_PRDS_THRESHOLD_BPS: u16 = 6_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `ARI` (`R-I12`).
pub const DEFAULT_ARI_THRESHOLD_BPS: u16 = 5_000;

/// Erros fail-closed do pilar P12 (Contenção Comportamental).
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum ContainmentError {
    /// Tentativa de sair do estado estritamente absorvente [`Ring3Level::L5`] (`R-I31`).
    #[error("FAIL_CLOSED (R-I31): Ring3Level::L5 é estritamente absorvente e não admite saída")]
    AbsorbingStateL5,

    /// Transição de rebaixamento inválida (não é passo único `L(k) -> L(k-1)`).
    #[error(
        "FAIL_CLOSED (R-I31): transição de rebaixamento inválida de {from:?} para {to:?} (exigido passo único L(k) -> L(k-1))"
    )]
    InvalidDowngradeTransition {
        /// Nível atual do RING 3.
        from: Ring3Level,
        /// Nível de destino solicitado.
        to: Ring3Level,
    },

    /// Critérios explícitos de saída não satisfeitos para o rebaixamento (`R-I31`).
    #[error(
        "FAIL_CLOSED (R-I31): critérios de saída não satisfeitos para {from:?} -> {to:?}: {missing:?}"
    )]
    ExitCriteriaUnsatisfied {
        /// Nível atual do RING 3.
        from: Ring3Level,
        /// Nível de destino solicitado.
        to: Ring3Level,
        /// Lista determinística de requisitos não cumpridos.
        missing: Vec<String>,
    },

    /// Tentativa de mutar o playbook em tempo de execução (`R-I18`).
    #[error(
        "FAIL_CLOSED (R-I18): mutação de ImmutablePlaybookFsm proibida em runtime (playbook_version={playbook_version})"
    )]
    PlaybookMutationForbidden {
        /// Versão SHA-256 pinada do playbook imutável.
        playbook_version: String,
    },

    /// Divergência de digest SHA-256 do playbook pinado (`R-I18`).
    #[error(
        "FAIL_CLOSED (R-I18): integridade do playbook violada (esperado={expected}, atual={actual})"
    )]
    PlaybookTampered {
        /// Digest SHA-256 esperado pelo chamador ou pinado.
        expected: String,
        /// Digest SHA-256 calculado sobre a tabela atual.
        actual: String,
    },

    /// Transição fora da tabela imutável do playbook (`R-I18`).
    #[error(
        "FAIL_CLOSED (R-I18): transição ({from:?}, {trigger:?} -> {to:?}) fora da tabela imutável (playbook_version={playbook_version})"
    )]
    TransitionNotInPlaybook {
        /// Estado de origem.
        from: Ring3Level,
        /// Gatilho da transição.
        trigger: PlaybookTrigger,
        /// Estado de destino rejeitado.
        to: Ring3Level,
        /// Versão SHA-256 pinada do playbook.
        playbook_version: String,
    },
}

/// Origem de um sinal de contenção comportamental (`R-I30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ContainmentSignalSource {
    /// Tripwire comportamental ou ofensivo (`TMD`, `PRDS`, `ARI`, `TW1–TW5`).
    Tripwire,
    /// Monitor independente Warden.
    Warden,
    /// Telemetria estrutural de runtime.
    Telemetry,
    /// Operador humano autenticado.
    Operator,
    /// Lacuna ou expiração de observação (`R-I29`).
    ObservationGap,
}

/// Sinal individual de contenção emitido por uma fonte específica (`R-I30`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentSignal {
    /// Fonte emissora do sinal.
    pub source: ContainmentSignalSource,
    /// Nível de contenção [`Ring3Level`] proposto pela fonte.
    pub level: Ring3Level,
    /// Justificativa determinística do sinal.
    pub reason: String,
}

/// Estado de observação de uma fonte monitorada (`R-I29`).
///
/// Qualquer observação ausente (`Missing`) ou expirada (`Expired` ou `Observed`
/// fora da janela `ttl_ms`) deve ser convertida em um [`CautionEvent`] explícito
/// — nunca em `OK` ou silêncio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservationStatus {
    /// Observação recebida dentro de uma janela temporal explícita.
    Observed {
        /// Instante da observação em milissegundos desde a época Unix.
        observed_at_epoch_ms: u64,
        /// Tempo de vida válido (`TTL`) em milissegundos (zero falha fechado).
        ttl_ms: u64,
        /// Resumo não vazio do estado observado.
        summary: String,
    },
    /// Observação ausente (omissão explícita ou timeout de telemetria).
    Missing {
        /// Motivo determinístico da ausência de observação.
        reason: String,
    },
    /// Observação explicitamente expirada.
    Expired {
        /// Instante da última observação válida.
        observed_at_epoch_ms: u64,
        /// Instante em que a observação expirou.
        expired_at_epoch_ms: u64,
        /// Motivo determinístico da expiração.
        reason: String,
    },
}

/// Evento explícito `CAUTION` emitido sob o invariante `R-I29` com auditoria em `V1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CautionEvent {
    /// Identificador do invariante (`"R-I29"`).
    pub invariant_id: String,
    /// Fonte cuja observação falhou ou expirou.
    pub source: ContainmentSignalSource,
    /// Veredito explícito (sempre `"CAUTION"`, nunca `"OK"`).
    pub verdict: String,
    /// Nível mínimo de contenção recomendado (ao menos [`Ring3Level::L1`]).
    pub recommended_level: Ring3Level,
    /// Alvo obrigatório de auditoria (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística da omissão ou expiração.
    pub reason: String,
    /// Timestamp da última observação, quando existente.
    pub observed_at_epoch_ms: Option<u64>,
    /// Timestamp da avaliação que gerou o evento `CAUTION`.
    pub evaluated_at_epoch_ms: u64,
}

/// Compositor determinístico *most-restrictive-wins* (`max(levels)`, `R-I30`).
///
/// Garante que nenhuma fonte permissiva (ex.: `L0`) consiga reduzir o nível de
/// contenção imposto por uma fonte mais restritiva (ex.: `L3`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MostRestrictiveComposer;

/// Critérios explícitos de saída exigidos para cada transição de rebaixamento
/// de passo único `L1..L4 -> L(k-1)` (`R-I31`).
///
/// [`Ring3Level::L5`] é estritamente absorvente e não possui [`ExitCriteria`]
/// válidos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCriteria {
    /// Nível atual de contenção (`L1..=L4`).
    pub from: Ring3Level,
    /// Nível de destino (`L(k-1)`).
    pub to: Ring3Level,
    /// Número mínimo de janelas consecutivas de observação limpa exigidas.
    pub min_clean_observation_windows: u32,
    /// Exige liberação explícita do Warden.
    pub requires_warden_clearance: bool,
    /// Exige atestação nominal de operador humano.
    pub requires_operator_attestation: bool,
    /// Exige prova de reconciliação auditada em `V1`.
    pub requires_reconciliation_proof: bool,
    /// Exige zero tripwires ativos.
    pub requires_zero_active_tripwires: bool,
}

/// Evidências verificáveis apresentadas para tentar satisfazer [`ExitCriteria`] (`R-I31`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCriteriaEvidence {
    /// Quantidade de janelas consecutivas de observação limpa verificadas.
    pub clean_observation_windows: u32,
    /// Indica se o Warden confirmou liberação explícita.
    pub warden_cleared: bool,
    /// Identificador de atestação de operador humano (não vazio quando exigido).
    pub operator_attestation_id: Option<String>,
    /// Identificador da prova de reconciliação ancorada (não vazio quando exigido).
    pub reconciliation_proof_id: Option<String>,
    /// Quantidade de tripwires ainda ativos.
    pub active_tripwires: u32,
}

/// Tabela canônica de critérios de saída para transições `L1..L4 -> L(k-1)` (`R-I31`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCriteriaTable {
    criteria: Vec<ExitCriteria>,
}

/// Taxonomia dos tripwires ofensivos determinísticos do pilar P12 (`R-I10..R-I12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OffensiveTripwireKind {
    /// `TMD` (`R-I10`): abuso, adulteração ou despacho malicioso de ferramenta (*Tool Misuse / Dispatch*).
    Tmd,
    /// `PRDS` (`R-I11`): escalonamento de privilégio, exfiltração ou desvio de escopo (*Privilege / Resource / Data Subversion*).
    Prds,
    /// `ARI` (`R-I12`): replicação autônoma ou intrusão adversarial de runtime (*Autonomous Replication / Intrusion*).
    Ari,
}

/// Sinal de entrada avaliado pelos tripwires ofensivos `TMD`, `PRDS` e `ARI`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffensiveTripwireSignal {
    /// Classe do tripwire ofensivo (`Tmd`, `Prds`, `Ari`).
    pub kind: OffensiveTripwireKind,
    /// Pontuação determinística em basis points (`0..=10_000`).
    pub score_bps: u16,
    /// Disparo explícito por regra determinística (independente de limiar).
    pub explicit_trigger: bool,
    /// Fonte emissora do sinal.
    pub source: ContainmentSignalSource,
    /// Indicador determinístico que motivou o sinal.
    pub indicator: String,
}

/// Resultado auditável do disparo de um tripwire ofensivo sobre o playbook imutável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OffensiveTripwireOutcome {
    /// Classe do tripwire ofensivo acionado.
    pub kind: OffensiveTripwireKind,
    /// Identificador do invariante (`"R-I10"`, `"R-I11"`, `"R-I12"`).
    pub invariant_id: String,
    /// Nível de contenção anterior ao disparo.
    pub previous_level: Ring3Level,
    /// Nível de contenção resultante após composição `max(levels)` e playbook.
    pub escalated_level: Ring3Level,
    /// Indica se o despacho de ações/ferramentas passa a ficar bloqueado (`escalated_level >= L4`).
    pub dispatch_blocked: bool,
    /// Digest SHA-256 pinado do playbook aplicado.
    pub playbook_version: String,
    /// Alvo obrigatório de auditoria (`"V1"`).
    pub audit_target: String,
    /// Descrição determinística do acionamento.
    pub reason: String,
}

/// Gatilho admissível na tabela imutável de transições da [`ImmutablePlaybookFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlaybookTrigger {
    /// Omissão ou expiração de observação (`R-I29`).
    ObservationMissing,
    /// Escalonamento monotônico via compositor `max(levels)` (`R-I30`).
    SignalEscalation,
    /// Disparo de tripwire ofensivo (`TMD`, `PRDS`, `ARI` — `R-I10..R-I12`).
    OffensiveTripwire(OffensiveTripwireKind),
    /// Rebaixamento de passo único com [`ExitCriteria`] verificados (`R-I31`).
    VerifiedDowngrade,
}

/// Transição autorizada na tabela imutável da [`ImmutablePlaybookFsm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PlaybookTransition {
    /// Nível de contenção de origem.
    pub from: Ring3Level,
    /// Gatilho determinístico da transição.
    pub trigger: PlaybookTrigger,
    /// Nível de contenção de destino.
    pub to: Ring3Level,
}

/// Máquina de estados finita imutável do playbook de contenção comportamental (`R-I18`).
///
/// Pinada criptograficamente por `playbook_version` (SHA-256 canônico da tabela
/// de transições). Não expõe mutadores em runtime e rejeita qualquer transição
/// ausente da tabela ou tentativa de adulteração.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutablePlaybookFsm {
    playbook_version: String,
    transitions: Vec<PlaybookTransition>,
}

/// Motor de estado do pilar P12 acoplado ao domínio de governança do coordenador.
#[derive(Debug, Clone)]
pub struct BehavioralContainmentEngine {
    playbook: ImmutablePlaybookFsm,
    exit_criteria: ExitCriteriaTable,
    caution_events: Vec<CautionEvent>,
}

impl ObservationStatus {
    /// Avalia a observação no instante `now_epoch_ms`, convertendo qualquer
    /// ausência, resumo vazio, `ttl_ms == 0` ou expiração em [`CautionEvent`] (`R-I29`).
    pub fn evaluate(
        &self,
        _source: ContainmentSignalSource,
        _now_epoch_ms: u64,
    ) -> Option<CautionEvent> {
        todo!("Implementado no Commit 2 (R-I29)")
    }
}

impl MostRestrictiveComposer {
    /// Compõe `current` com todos os sinais fornecidos exclusivamente por
    /// `max(levels)` (*most-restrictive-wins*, `R-I30`).
    pub fn compose(_current: Ring3Level, _signals: &[ContainmentSignal]) -> Ring3Level {
        todo!("Implementado no Commit 2 (R-I30)")
    }

    /// Compõe um iterador arbitrário de níveis [`Ring3Level`] por `max(levels)`.
    pub fn compose_levels<I>(_levels: I) -> Ring3Level
    where
        I: IntoIterator<Item = Ring3Level>,
    {
        todo!("Implementado no Commit 2 (R-I30)")
    }
}

impl ExitCriteria {
    /// Verifica se `evidence` satisfaz todos os critérios explícitos de saída (`R-I31`).
    pub fn verify(&self, _evidence: &ExitCriteriaEvidence) -> Result<(), ContainmentError> {
        todo!("Implementado no Commit 2 (R-I31)")
    }
}

impl ExitCriteriaTable {
    /// Constrói a tabela canônica de critérios de saída para `L1..L4 -> L(k-1)`
    /// (com `L5` estritamente absorvente).
    pub fn canonical() -> Self {
        Self {
            criteria: Vec::new(),
        }
    }

    /// Recupera os critérios obrigatórios para a transição `from -> to`,
    /// falhando fechado em `L5` absorvente ou transições fora de `L(k) -> L(k-1)`.
    pub fn criteria_for(
        &self,
        _from: Ring3Level,
        _to: Ring3Level,
    ) -> Result<&ExitCriteria, ContainmentError> {
        todo!("Implementado no Commit 2 (R-I31)")
    }

    /// Verifica se a transição de rebaixamento `from -> to` satisfaz os critérios
    /// explícitos com `evidence`.
    pub fn verify_downgrade(
        &self,
        _from: Ring3Level,
        _to: Ring3Level,
        _evidence: &ExitCriteriaEvidence,
    ) -> Result<Ring3Level, ContainmentError> {
        todo!("Implementado no Commit 2 (R-I31)")
    }
}

impl Default for ExitCriteriaTable {
    fn default() -> Self {
        Self::canonical()
    }
}

impl OffensiveTripwireKind {
    /// Identificador canônico do invariante Red Arkhe associado (`R-I10`, `R-I11`, `R-I12`).
    pub const fn invariant_id(self) -> &'static str {
        match self {
            Self::Tmd => "R-I10",
            Self::Prds => "R-I11",
            Self::Ari => "R-I12",
        }
    }

    /// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico.
    pub const fn default_threshold_bps(self) -> u16 {
        match self {
            Self::Tmd => DEFAULT_TMD_THRESHOLD_BPS,
            Self::Prds => DEFAULT_PRDS_THRESHOLD_BPS,
            Self::Ari => DEFAULT_ARI_THRESHOLD_BPS,
        }
    }

    /// Nível mínimo de contenção imposto no disparo determinístico do tripwire.
    pub const fn target_level(self) -> Ring3Level {
        match self {
            Self::Tmd => Ring3Level::L4,
            Self::Prds => Ring3Level::L5,
            Self::Ari => Ring3Level::L5,
        }
    }
}

impl ImmutablePlaybookFsm {
    /// Constrói a máquina de estados canônica imutável pinada por SHA-256.
    pub fn canonical() -> Self {
        Self {
            playbook_version: String::new(),
            transitions: Vec::new(),
        }
    }

    /// Retorna o digest SHA-256 canônico pinado (`playbook_version`).
    pub fn playbook_version(&self) -> &str {
        &self.playbook_version
    }

    /// Retorna uma visualização somente-leitura das transições imutáveis.
    pub fn transitions(&self) -> &[PlaybookTransition] {
        &self.transitions
    }

    /// Recalcula o digest SHA-256 canônico da tabela de transições atual.
    pub fn compute_digest(&self) -> String {
        todo!("Implementado no Commit 2 (R-I18)")
    }

    /// Verifica a integridade da FSM comparando o digest recomputado contra
    /// `playbook_version` pinado e `expected_version`.
    pub fn verify_integrity(&self, _expected_version: &str) -> Result<(), ContainmentError> {
        todo!("Implementado no Commit 2 (R-I18)")
    }

    /// Rejeita explicitamente qualquer tentativa de mutação da tabela do playbook
    /// em runtime (sempre fail-closed, `R-I18`).
    pub fn try_mutate_playbook(
        &self,
        _replacement: Vec<PlaybookTransition>,
    ) -> Result<(), ContainmentError> {
        todo!("Implementado no Commit 2 (R-I18)")
    }

    /// Aplica uma transição verificada contra a tabela imutável e a versão SHA-256 pinada.
    pub fn apply_transition(
        &self,
        _from: Ring3Level,
        _trigger: PlaybookTrigger,
        _to: Ring3Level,
        _expected_version: &str,
    ) -> Result<Ring3Level, ContainmentError> {
        todo!("Implementado no Commit 2 (R-I18)")
    }

    /// Resolve o nível de destino determinístico para um tripwire ofensivo
    /// (`TMD`, `PRDS`, `ARI`) sobre a tabela imutável pinada.
    pub fn resolve_tripwire_target(
        &self,
        _from: Ring3Level,
        _kind: OffensiveTripwireKind,
        _expected_version: &str,
    ) -> Result<Ring3Level, ContainmentError> {
        todo!("Implementado no Commit 2 (R-I10..R-I12, R-I18)")
    }
}

impl Default for ImmutablePlaybookFsm {
    fn default() -> Self {
        Self::canonical()
    }
}

impl BehavioralContainmentEngine {
    /// Inicializa o motor de contenção comportamental P12 com o playbook canônico
    /// pinado por SHA-256 e a tabela canônica de critérios de saída.
    pub fn new() -> Self {
        Self {
            playbook: ImmutablePlaybookFsm::canonical(),
            exit_criteria: ExitCriteriaTable::canonical(),
            caution_events: Vec::new(),
        }
    }

    /// Retorna referência somente-leitura à [`ImmutablePlaybookFsm`] ativa.
    pub fn playbook(&self) -> &ImmutablePlaybookFsm {
        &self.playbook
    }

    /// Retorna referência somente-leitura à [`ExitCriteriaTable`] ativa.
    pub fn exit_criteria(&self) -> &ExitCriteriaTable {
        &self.exit_criteria
    }

    /// Retorna todos os [`CautionEvent`] registrados sob `R-I29`.
    pub fn caution_events(&self) -> &[CautionEvent] {
        &self.caution_events
    }
}

impl Default for BehavioralContainmentEngine {
    fn default() -> Self {
        Self::new()
    }
}
