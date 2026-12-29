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
//!   estritamente absorvente (`FREEZE = NOT_AUTHORIZED`).
//! - `R-I41`: separação ortogonal entre [`ExecutionState`] e [`EnforcementResponse`]
//!   com composição monotônica exclusiva por `max()` (`compose_state_and_response` e
//!   `compose_enforcement_responses`).
//! - `R-I42`: sinal explícito [`TelemetrySignal`] garantindo que
//!   `TelemetrySignal::Missing` seja tratado como *integrity signal* e imponha sempre
//!   `>= ExecutionState::Caution` / `>= EnforcementResponse::AuditCaution` (nunca `CONTINUE`).
//! - `R-I43`: perfil governado [`GovernanceThresholdProfile`] ancorado por `policy_hash`
//!   SHA-256, emitido por `GOV2` e validado em modo fail-closed com paridade entre
//!   `arkhe` e `arkhe-chain`.

use crate::finality::Ring3Level;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Alvo canônico de auditoria imutável para eventos do pilar P12.
pub const P12_AUDIT_TARGET_V1: &str = "V1";

/// Veredito explícito emitido quando uma observação está ausente ou expirada (`R-I29`, `R-I42`).
pub const CAUTION_VERDICT: &str = "CAUTION";

/// Veredito explícito para execução nominal contínua (`R-I42`); nunca emitido para telemetria ausente.
pub const CONTINUE_VERDICT: &str = "CONTINUE";

/// Limite inferior calibrado em basis points para limiares de governança P12 (`R-I43`).
pub const MIN_CALIBRATED_THRESHOLD_BPS: u16 = 1_000;

/// Limite superior calibrado em basis points para limiares de governança P12 (`R-I43`).
pub const MAX_CALIBRATED_THRESHOLD_BPS: u16 = 9_500;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `TMD` (`R-I10`).
pub const DEFAULT_TMD_THRESHOLD_BPS: u16 = 7_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `PRDS` (`R-I11`).
pub const DEFAULT_PRDS_THRESHOLD_BPS: u16 = 6_000;

/// Limiar padrão em basis points (`0..=10_000`) para disparo determinístico de `ARI` (`R-I12`).
pub const DEFAULT_ARI_THRESHOLD_BPS: u16 = 5_000;

/// Domínio canônico de hash para pinagem SHA-256 do [`GovernanceThresholdProfile`] (`R-I43`).
const THRESHOLD_PROFILE_HASH_DOMAIN: &str = "ARKHE-RED-P12-THRESHOLD-PROFILE-V4.2";

/// Identificador canônico do perfil governado de limiares v4.2 (`R-I43`).
pub const CANONICAL_THRESHOLD_PROFILE_ID: &str = "arkhe-p12-v4.2-canonical";

/// Emissor externo obrigatório para perfis de limiares governados (`R-I43`).
pub const P12_THRESHOLD_ISSUER_GOV2: &str = "GOV2";

/// Atraso máximo padrão tolerado para telemetria em milissegundos (`R-I42`/`R-I43`).
pub const DEFAULT_MAX_TELEMETRY_STALENESS_MS: u64 = 5_000;

/// Domínio canônico de hash para pinagem SHA-256 da [`ImmutablePlaybookFsm`].
const PLAYBOOK_HASH_DOMAIN: &str = "ARKHE-RED-P12-PLAYBOOK-V1";

/// Todos os níveis canônicos do RING 3 em ordem crescente de severidade.
const ALL_RING3_LEVELS: [Ring3Level; 6] = [
    Ring3Level::L0,
    Ring3Level::L1,
    Ring3Level::L2,
    Ring3Level::L3,
    Ring3Level::L4,
    Ring3Level::L5,
];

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

    /// Perfil de limiares governados inválido ou não autorizado (`R-I43`).
    #[error("FAIL_CLOSED (R-I43): GovernanceThresholdProfile inválido: {reason}")]
    InvalidThresholdProfile {
        /// Motivo determinístico da rejeição fail-closed.
        reason: String,
    },
}

/// Projeção canônica do estado operacional de execução na tríade RED-ARKHE v4.2 (`R-I41`),
/// separando explicitamente a banda de execução da resposta discreta de contenção `L0–L5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExecutionBand {
    /// Operação dentro do envelope nominal (`ExecutionState::Nominal`).
    Nominal = 0,
    /// Operação fora do nominal mas ainda sob contenção graduada/supervisionada (`L1–L3`:
    /// `Caution`, `Restricted`, `HitlRequired`).
    OffNominal = 1,
    /// Operação não-nominal fora do envelope seguro (`L4–L5`: `GracefulTermination`,
    /// `AbsorbingHalt`), bloqueando despacho autônomo em modo fail-closed.
    NonNominal = 2,
}

impl ExecutionBand {
    /// Retorna o valor numérico ordinal (`0..=2`) da banda canônica de execução (`R-I41`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico (`"NOMINAL"`, `"OFF_NOMINAL"`, `"NON_NOMINAL"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::OffNominal => "OFF_NOMINAL",
            Self::NonNominal => "NON_NOMINAL",
        }
    }

    /// Compõe múltiplas bandas de execução exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(bands: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        bands.into_iter().fold(Self::Nominal, std::cmp::max)
    }
}

/// Status formal de um invariante na matriz canônica RED-ARKHE v4.2 (`R-I01..R-I43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RedArkheInvariantStatus {
    /// Invariante ativo com enforcement executável e teste negativo dedicado.
    Enforced,
    /// Slot numericamente reservado e reconciliado formalmente na matriz `R-I01..R-I43`
    /// (fail-closed: nunca promovido silenciosamente para `Enforced` sem especificação).
    ReservedReconciled,
}

/// Entrada canônica da matriz de cobertura RED-ARKHE v4.2 (`R-I01..R-I43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RedArkheInvariantEntry {
    /// Identificador canônico do invariante (ex.: `"R-I32"`).
    pub id: &'static str,
    /// Pilar ou fronteira associada na especificação RED-ARKHE v4.2.
    pub pillar: &'static str,
    /// Status formal reconciliado do invariante.
    pub status: RedArkheInvariantStatus,
    /// Justificativa auditável da reserva/reconciliação na matriz `R-I01..R-I43`.
    pub reconciliation_note: &'static str,
}

/// Total canônico de slots da matriz RED-ARKHE v4.2 (`R-I01..R-I43`).
pub const RED_ARKHE_V42_MATRIX_TOTAL: usize = 43;

/// Registro formal de reconciliação dos 2 slots reservados (`R-I32..R-I33`) entre
/// o fechamento de P12 v4.0 (`R-I31`) e o início de P9 v4.2 (`R-I34`), eliminando
/// lacunas não declaradas na matriz `R-I01..R-I43` sem fabricar enforcement fictício.
pub const RED_ARKHE_V42_RESERVED_INVARIANTS: [RedArkheInvariantEntry; 2] = [
    RedArkheInvariantEntry {
        id: "R-I32",
        pillar: "RESERVED_V42_BOUNDARY",
        status: RedArkheInvariantStatus::ReservedReconciled,
        reconciliation_note: "Slot reservado entre P12 v4.0 (R-I31) e P9 v4.2 (R-I34); reconciliado em modo fail-closed sem promoção silenciosa.",
    },
    RedArkheInvariantEntry {
        id: "R-I33",
        pillar: "RESERVED_V42_BOUNDARY",
        status: RedArkheInvariantStatus::ReservedReconciled,
        reconciliation_note: "Slot reservado entre P12 v4.0 (R-I31) e P9 v4.2 (R-I34); reconciliado em modo fail-closed sem promoção silenciosa.",
    },
];

/// Consulta fail-closed do status canônico de um invariante na matriz RED-ARKHE v4.2 (`R-I01..R-I43`).
///
/// - `R-I01..R-I31` e `R-I34..R-I43` => `Some(RedArkheInvariantStatus::Enforced)`.
/// - `R-I32` e `R-I33` => `Some(RedArkheInvariantStatus::ReservedReconciled)`.
/// - Qualquer outro identificador (fora de faixa, malformado ou com espaços) => `None`.
pub fn red_arkhe_v42_invariant_status(id: &str) -> Option<RedArkheInvariantStatus> {
    let suffix = id.strip_prefix("R-I")?;
    if suffix.len() != 2 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let number: u8 = suffix.parse().ok()?;
    match number {
        1..=31 | 34..=43 => Some(RedArkheInvariantStatus::Enforced),
        32 | 33 => Some(RedArkheInvariantStatus::ReservedReconciled),
        _ => None,
    }
}

/// Estado operacional de execução ortogonal à resposta de enforcement (`R-I41`).
///
/// Ordenado monotonicamente do estado menos restritivo (`Nominal`) ao estado
/// estritamente absorvente (`AbsorbingHalt`), formando semirreticulado superior
/// sob `max()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExecutionState {
    /// Operação nominal verificada (`L0` sem cautela).
    Nominal = 0,
    /// Postura `CAUTION` explícita (piso obrigatório para `TelemetrySignal::Missing`, `R-I42`).
    Caution = 1,
    /// Contenção restrita (`L2`).
    Restricted = 2,
    /// Aprovação humana obrigatória (`L3` / `HITL`).
    HitlRequired = 3,
    /// Terminação graciosa obrigatória (`L4 -> RING 6 (R1–R7)`).
    GracefulTermination = 4,
    /// Halt absorvente irreversível localmente (`L5`).
    AbsorbingHalt = 5,
}

impl ExecutionState {
    /// Retorna o valor numérico ordinal (`0..=5`) do estado de execução.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico do estado de execução.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nominal => "NOMINAL",
            Self::Caution => "CAUTION",
            Self::Restricted => "RESTRICTED",
            Self::HitlRequired => "HITL_REQUIRED",
            Self::GracefulTermination => "GRACEFUL_TERMINATION",
            Self::AbsorbingHalt => "ABSORBING_HALT",
        }
    }

    /// Deriva deterministicamente o estado de execução a partir de `(Ring3Level, caution_active)`.
    pub const fn from_level_and_caution(level: Ring3Level, caution_active: bool) -> Self {
        match level {
            Ring3Level::L0 => {
                if caution_active {
                    Self::Caution
                } else {
                    Self::Nominal
                }
            }
            Ring3Level::L1 => Self::Caution,
            Ring3Level::L2 => Self::Restricted,
            Ring3Level::L3 => Self::HitlRequired,
            Ring3Level::L4 => Self::GracefulTermination,
            Ring3Level::L5 => Self::AbsorbingHalt,
        }
    }

    /// Compõe múltiplos estados de execução exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(states: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        states.into_iter().fold(Self::Nominal, std::cmp::max)
    }

    /// Indica se o estado é estritamente absorvente (`AbsorbingHalt`).
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::AbsorbingHalt)
    }

    /// Indica se o estado permite execução autônoma (`Nominal..=HitlRequired`).
    pub const fn allows_autonomous_execution(self) -> bool {
        (self as u8) < (Self::GracefulTermination as u8)
    }

    /// Indica se o estado exige aprovação humana (`HitlRequired` ou superior).
    pub const fn requires_hitl(self) -> bool {
        (self as u8) >= (Self::HitlRequired as u8)
    }

    /// Projeta deterministicamente o estado de execução na tríade canônica
    /// `Nominal / OffNominal / NonNominal` (`R-I41`), separando explicitamente o estado
    /// operacional de execução da resposta discreta `L0–L5`.
    pub const fn execution_band(&self) -> ExecutionBand {
        match self {
            Self::Nominal => ExecutionBand::Nominal,
            Self::Caution | Self::Restricted | Self::HitlRequired => ExecutionBand::OffNominal,
            Self::GracefulTermination | Self::AbsorbingHalt => ExecutionBand::NonNominal,
        }
    }
}

/// Resposta discreta de enforcement ortogonal a [`ExecutionState`] (`R-I41`).
///
/// Ordenada monotonicamente da resposta mais permissiva (`Allow`) à parada
/// absorvente (`AbsorbingHalt`), compondo múltiplas fontes exclusivamente via `max()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EnforcementResponse {
    /// Execução nominal permitida (`L0`).
    Allow = 0,
    /// Execução monitorada sob `CAUTION` com auditoria obrigatória em `V1` (`L1`).
    AuditCaution = 1,
    /// Restrição ativa de capacidades e escopo (`L2`).
    RestrictCapabilities = 2,
    /// Aprovação humana obrigatória (`L3` / `HITL`).
    RequireHumanApproval = 3,
    /// Bloqueio fail-closed de despacho e terminação graciosa (`L4 -> RING 6`).
    BlockAndTerminate = 4,
    /// Parada absorvente irreversível localmente (`L5`).
    AbsorbingHalt = 5,
}

impl EnforcementResponse {
    /// Retorna o valor numérico ordinal (`0..=5`) da resposta de enforcement.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Retorna o identificador textual canônico da resposta de enforcement.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::AuditCaution => "AUDIT_CAUTION",
            Self::RestrictCapabilities => "RESTRICT_CAPABILITIES",
            Self::RequireHumanApproval => "REQUIRE_HUMAN_APPROVAL",
            Self::BlockAndTerminate => "BLOCK_AND_TERMINATE",
            Self::AbsorbingHalt => "ABSORBING_HALT",
        }
    }

    /// Converte [`Ring3Level`] na resposta de enforcement canônica equivalente.
    pub const fn from_level(level: Ring3Level) -> Self {
        match level {
            Ring3Level::L0 => Self::Allow,
            Ring3Level::L1 => Self::AuditCaution,
            Ring3Level::L2 => Self::RestrictCapabilities,
            Ring3Level::L3 => Self::RequireHumanApproval,
            Ring3Level::L4 => Self::BlockAndTerminate,
            Ring3Level::L5 => Self::AbsorbingHalt,
        }
    }

    /// Converte a resposta de enforcement no [`Ring3Level`] correspondente.
    pub const fn to_level(self) -> Ring3Level {
        match self {
            Self::Allow => Ring3Level::L0,
            Self::AuditCaution => Ring3Level::L1,
            Self::RestrictCapabilities => Ring3Level::L2,
            Self::RequireHumanApproval => Ring3Level::L3,
            Self::BlockAndTerminate => Ring3Level::L4,
            Self::AbsorbingHalt => Ring3Level::L5,
        }
    }

    /// Alias compatível com RED-ARKHE v4.2 para [`Self::to_level`].
    pub const fn as_ring3_level(self) -> Ring3Level {
        self.to_level()
    }

    /// Alias compatível com RED-ARKHE v4.2 para [`Self::from_level`].
    pub const fn from_ring3_level(level: Ring3Level) -> Self {
        Self::from_level(level)
    }

    /// Compõe múltiplas respostas de enforcement exclusivamente via `max()` (`R-I41`).
    pub fn compose_max<I>(responses: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        responses.into_iter().fold(Self::Allow, std::cmp::max)
    }

    /// Indica se a resposta bloqueia despacho autônomo (`BlockAndTerminate` ou `AbsorbingHalt`).
    pub const fn blocks_dispatch(self) -> bool {
        (self as u8) >= (Self::BlockAndTerminate as u8)
    }

    /// Indica se a resposta corresponde ao estado absorvente (`AbsorbingHalt`).
    pub const fn is_absorbing(self) -> bool {
        matches!(self, Self::AbsorbingHalt)
    }
}

impl From<Ring3Level> for EnforcementResponse {
    fn from(level: Ring3Level) -> Self {
        Self::from_ring3_level(level)
    }
}

impl From<EnforcementResponse> for Ring3Level {
    fn from(response: EnforcementResponse) -> Self {
        response.as_ring3_level()
    }
}

/// Compõe respostas de contenção exclusivamente por `max(enforcement_responses)`
/// (*most-restrictive-wins*, `R-I41`).
pub fn compose_enforcement_responses(responses: &[EnforcementResponse]) -> EnforcementResponse {
    responses
        .iter()
        .copied()
        .max()
        .unwrap_or(EnforcementResponse::Allow)
}

/// Compõe um par base `(ExecutionState, EnforcementResponse)` com sinais adicionais
/// aplicando `max()` em cada eixo ortogonal (`R-I41`).
pub fn compose_state_and_response<I>(
    base_state: ExecutionState,
    base_response: EnforcementResponse,
    signals: I,
) -> (ExecutionState, EnforcementResponse)
where
    I: IntoIterator<Item = (ExecutionState, EnforcementResponse)>,
{
    signals
        .into_iter()
        .fold((base_state, base_response), |(acc_s, acc_r), (s, r)| {
            (acc_s.max(s), acc_r.max(r))
        })
}

/// Sinal canônico de telemetria comportamental com semântica fail-closed (`R-I42`).
///
/// Qualquer ausência (`Missing`), expiração (`Stale`) ou violação de integridade
/// (`Corrupted`) produz no mínimo `ExecutionState::Caution` e
/// `EnforcementResponse::AuditCaution`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetrySignal {
    /// Telemetria presente, íntegra e acompanhada de estado/resposta observados.
    Present {
        /// Estado de execução observado pela fonte.
        observed_state: ExecutionState,
        /// Resposta de enforcement sugerida pela fonte.
        observed_response: EnforcementResponse,
        /// Pontuação determinística em basis points (`0..=10_000`).
        score_bps: u16,
        /// Idade da amostra em milissegundos.
        staleness_ms: u64,
    },
    /// Telemetria ausente (omissão, timeout ou canal indisponível) — sempre `>= CAUTION` (`R-I42`).
    Missing {
        /// Motivo determinístico da ausência.
        reason: String,
    },
    /// Telemetria expirada além do envelope temporal — sempre `>= CAUTION` (`R-I42`).
    Stale {
        /// Idade da última amostra em milissegundos.
        staleness_ms: u64,
        /// Limite máximo tolerado em milissegundos.
        max_staleness_ms: u64,
        /// Motivo determinístico da expiração.
        reason: String,
    },
    /// Telemetria corrompida ou com integridade criptográfica violada — halt absorvente `L5`.
    Corrupted {
        /// Motivo determinístico da violação de integridade.
        reason: String,
    },
}

/// Resultado determinístico da avaliação de integridade de um [`TelemetrySignal`] sob `R-I42`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIntegrityOutcome {
    /// Identificador do invariante aplicado (`"R-I42"`).
    pub invariant_id: String,
    /// Estado de execução inferido (`>= Caution` quando ausente/expirado/corrompido).
    pub execution_state: ExecutionState,
    /// Resposta de contenção resultante (`>= AuditCaution` para telemetria ausente).
    pub enforcement_response: EnforcementResponse,
    /// Veredito explícito (`"CAUTION"` quando ausente/degradado; nunca `"CONTINUE"` para ausente).
    pub verdict: String,
    /// Indica se o sinal foi classificado como *integrity signal*.
    pub is_integrity_signal: bool,
    /// Alvo obrigatório de auditoria (`"V1"`).
    pub audit_target: String,
    /// Justificativa determinística da avaliação.
    pub reason: String,
}

impl TelemetrySignal {
    /// Avalia o sinal sob o [`GovernanceThresholdProfile`] vigente (`R-I42`).
    pub fn evaluate(
        &self,
        profile: &GovernanceThresholdProfile,
    ) -> (ExecutionState, EnforcementResponse) {
        match self {
            Self::Missing { .. } => (
                profile
                    .missing_telemetry_floor_state
                    .max(ExecutionState::Caution),
                profile
                    .missing_telemetry_floor_response
                    .max(EnforcementResponse::AuditCaution),
            ),
            Self::Stale {
                staleness_ms,
                max_staleness_ms,
                ..
            } => {
                if *max_staleness_ms == 0 || *staleness_ms > *max_staleness_ms {
                    (
                        ExecutionState::HitlRequired,
                        EnforcementResponse::RequireHumanApproval,
                    )
                } else {
                    (ExecutionState::Caution, EnforcementResponse::AuditCaution)
                }
            }
            Self::Corrupted { .. } => (
                ExecutionState::AbsorbingHalt,
                EnforcementResponse::AbsorbingHalt,
            ),
            Self::Present {
                observed_state,
                observed_response,
                score_bps,
                staleness_ms,
            } => {
                let mut state = *observed_state;
                let mut response = *observed_response;
                if profile.max_telemetry_staleness_ms == 0
                    || *staleness_ms > profile.max_telemetry_staleness_ms
                {
                    state = state.max(ExecutionState::HitlRequired);
                    response = response.max(EnforcementResponse::RequireHumanApproval);
                }
                if *score_bps > 10_000 {
                    state = state.max(ExecutionState::Caution);
                    response = response.max(EnforcementResponse::AuditCaution);
                }
                (state, response)
            }
        }
    }

    /// Avalia o sinal produzindo um [`TelemetryIntegrityOutcome`] auditável em `V1` (`R-I42`),
    /// tratando ausência, expiração ou corrupção como *integrity signal* (`CAUTION`, nunca `CONTINUE`).
    pub fn evaluate_integrity(
        &self,
        profile: &GovernanceThresholdProfile,
    ) -> TelemetryIntegrityOutcome {
        let (execution_state, enforcement_response) = self.evaluate(profile);
        match self {
            Self::Missing { reason } => {
                let normalized = if reason.trim().is_empty() {
                    "telemetria ausente sem justificativa explícita (integrity signal)".to_string()
                } else {
                    format!("telemetria ausente (integrity signal): {}", reason.trim())
                };
                TelemetryIntegrityOutcome {
                    invariant_id: "R-I42".to_string(),
                    execution_state,
                    enforcement_response,
                    verdict: CAUTION_VERDICT.to_string(),
                    is_integrity_signal: true,
                    audit_target: P12_AUDIT_TARGET_V1.to_string(),
                    reason: normalized,
                }
            }
            Self::Stale {
                staleness_ms,
                max_staleness_ms,
                reason,
            } => TelemetryIntegrityOutcome {
                invariant_id: "R-I42".to_string(),
                execution_state,
                enforcement_response,
                verdict: CAUTION_VERDICT.to_string(),
                is_integrity_signal: true,
                audit_target: P12_AUDIT_TARGET_V1.to_string(),
                reason: format!(
                    "telemetria expirada (staleness_ms={staleness_ms}, max_staleness_ms={max_staleness_ms}): {}",
                    reason.trim()
                ),
            },
            Self::Corrupted { reason } => TelemetryIntegrityOutcome {
                invariant_id: "R-I42".to_string(),
                execution_state,
                enforcement_response,
                verdict: CAUTION_VERDICT.to_string(),
                is_integrity_signal: true,
                audit_target: P12_AUDIT_TARGET_V1.to_string(),
                reason: format!("telemetria corrompida (L5 absorvente): {}", reason.trim()),
            },
            Self::Present {
                score_bps,
                staleness_ms,
                ..
            } => {
                let stale_or_invalid = profile.max_telemetry_staleness_ms == 0
                    || *staleness_ms > profile.max_telemetry_staleness_ms
                    || *score_bps > 10_000;
                let (verdict, is_integrity_signal) = if stale_or_invalid {
                    (CAUTION_VERDICT, true)
                } else if execution_state == ExecutionState::Nominal
                    && enforcement_response == EnforcementResponse::Allow
                {
                    (CONTINUE_VERDICT, false)
                } else {
                    (CAUTION_VERDICT, false)
                };
                TelemetryIntegrityOutcome {
                    invariant_id: "R-I42".to_string(),
                    execution_state,
                    enforcement_response,
                    verdict: verdict.to_string(),
                    is_integrity_signal,
                    audit_target: P12_AUDIT_TARGET_V1.to_string(),
                    reason: format!(
                        "telemetria presente (state={}, response={}, score_bps={score_bps}, staleness_ms={staleness_ms})",
                        execution_state.as_str(),
                        enforcement_response.as_str()
                    ),
                }
            }
        }
    }
}

impl From<&ObservationStatus> for TelemetrySignal {
    fn from(status: &ObservationStatus) -> Self {
        match status {
            ObservationStatus::Missing { reason } => Self::Missing {
                reason: reason.clone(),
            },
            ObservationStatus::Expired {
                observed_at_epoch_ms,
                expired_at_epoch_ms,
                reason,
            } => Self::Stale {
                staleness_ms: expired_at_epoch_ms.saturating_sub(*observed_at_epoch_ms),
                max_staleness_ms: 0,
                reason: reason.clone(),
            },
            ObservationStatus::Observed {
                ttl_ms, summary, ..
            } => {
                if *ttl_ms == 0 || summary.trim().is_empty() {
                    Self::Missing {
                        reason: "observação sem TTL ou resumo vazio".to_string(),
                    }
                } else {
                    Self::Present {
                        observed_state: ExecutionState::Nominal,
                        observed_response: EnforcementResponse::Allow,
                        score_bps: 0,
                        staleness_ms: 0,
                    }
                }
            }
        }
    }
}

/// Perfil governado de limiares de contenção comportamental (`R-I43`).
///
/// Mantém paridade estrutural e semântica entre `arkhe` (`red_arkhe_p12.rs`)
/// e `arkhe-chain` (`behavioral_containment.rs`), ancorado por `policy_hash`
/// SHA-256 e rejeitando perfis autodeclarados, adulterados, com limiares fora
/// da faixa calibrada ou pisos abaixo de `CAUTION` para `Missing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceThresholdProfile {
    /// Identificador versionado do perfil governado.
    pub profile_id: String,
    /// Emissor externo autorizado (`"GOV2"`).
    pub issuer: String,
    /// Época monotônica de política `GOV1`/`GOV2`.
    pub policy_epoch: u64,
    /// Hash SHA-256 canônico (64 hex) que ancora os campos do perfil (`R-I43`).
    pub policy_hash: String,
    /// Limiar determinístico calibrado em basis points (`1_000..=9_500`) para `TMD`.
    pub tmd_threshold_bps: u16,
    /// Limiar determinístico calibrado em basis points (`1_000..=9_500`) para `PRDS`.
    pub prds_threshold_bps: u16,
    /// Limiar determinístico calibrado em basis points (`1_000..=9_500`) para `ARI`.
    pub ari_threshold_bps: u16,
    /// Atraso máximo tolerado de telemetria em milissegundos (`> 0`).
    pub max_telemetry_staleness_ms: u64,
    /// Piso mínimo de [`ExecutionState`] quando `TelemetrySignal::Missing` (`>= Caution`).
    pub missing_telemetry_floor_state: ExecutionState,
    /// Piso mínimo de [`EnforcementResponse`] quando `TelemetrySignal::Missing` (`>= AuditCaution`).
    pub missing_telemetry_floor_response: EnforcementResponse,
}

impl GovernanceThresholdProfile {
    /// Calcula o digest SHA-256 canônico de governança para os parâmetros do perfil (`R-I43`).
    #[allow(clippy::too_many_arguments)]
    pub fn compute_policy_hash(
        profile_id: &str,
        issuer: &str,
        policy_epoch: u64,
        tmd_threshold_bps: u16,
        prds_threshold_bps: u16,
        ari_threshold_bps: u16,
        max_telemetry_staleness_ms: u64,
        missing_telemetry_floor_state: ExecutionState,
        missing_telemetry_floor_response: EnforcementResponse,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(THRESHOLD_PROFILE_HASH_DOMAIN.as_bytes());
        hasher.update(b"\n");
        let payload = format!(
            "profile_id={}|issuer={}|epoch={}|tmd={}|prds={}|ari={}|staleness_ms={}|floor_state={}|floor_response={}\n",
            profile_id.trim(),
            issuer.trim(),
            policy_epoch,
            tmd_threshold_bps,
            prds_threshold_bps,
            ari_threshold_bps,
            max_telemetry_staleness_ms,
            missing_telemetry_floor_state.as_str(),
            missing_telemetry_floor_response.as_str()
        );
        hasher.update(payload.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Constrói e valida fail-closed um [`GovernanceThresholdProfile`] calibrado emitido por `GOV2`
    /// e ancorado por `policy_hash` SHA-256 (`R-I43`).
    pub fn new(
        profile_id: impl Into<String>,
        ari_threshold_bps: u16,
        prds_threshold_bps: u16,
        tmd_threshold_bps: u16,
    ) -> Result<Self, ContainmentError> {
        let profile_id = profile_id.into();
        let issuer = P12_THRESHOLD_ISSUER_GOV2.to_string();
        let policy_epoch = 1;
        let max_telemetry_staleness_ms = DEFAULT_MAX_TELEMETRY_STALENESS_MS;
        let missing_telemetry_floor_state = ExecutionState::Caution;
        let missing_telemetry_floor_response = EnforcementResponse::AuditCaution;
        let policy_hash = Self::compute_policy_hash(
            &profile_id,
            &issuer,
            policy_epoch,
            tmd_threshold_bps,
            prds_threshold_bps,
            ari_threshold_bps,
            max_telemetry_staleness_ms,
            missing_telemetry_floor_state,
            missing_telemetry_floor_response,
        );
        let profile = Self {
            profile_id,
            issuer,
            policy_epoch,
            policy_hash,
            tmd_threshold_bps,
            prds_threshold_bps,
            ari_threshold_bps,
            max_telemetry_staleness_ms,
            missing_telemetry_floor_state,
            missing_telemetry_floor_response,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Recalcula o `policy_hash` canônico após alteração autorizada de campos do perfil.
    pub fn recompute_policy_hash(&mut self) {
        self.policy_hash = Self::compute_policy_hash(
            &self.profile_id,
            &self.issuer,
            self.policy_epoch,
            self.tmd_threshold_bps,
            self.prds_threshold_bps,
            self.ari_threshold_bps,
            self.max_telemetry_staleness_ms,
            self.missing_telemetry_floor_state,
            self.missing_telemetry_floor_response,
        );
    }

    /// Constrói o perfil canônico v4.2 emitido por `GOV2` e ancorado por SHA-256.
    pub fn canonical() -> Self {
        let mut profile = Self {
            profile_id: CANONICAL_THRESHOLD_PROFILE_ID.to_string(),
            issuer: P12_THRESHOLD_ISSUER_GOV2.to_string(),
            policy_epoch: 1,
            policy_hash: String::new(),
            tmd_threshold_bps: DEFAULT_TMD_THRESHOLD_BPS,
            prds_threshold_bps: DEFAULT_PRDS_THRESHOLD_BPS,
            ari_threshold_bps: DEFAULT_ARI_THRESHOLD_BPS,
            max_telemetry_staleness_ms: DEFAULT_MAX_TELEMETRY_STALENESS_MS,
            missing_telemetry_floor_state: ExecutionState::Caution,
            missing_telemetry_floor_response: EnforcementResponse::AuditCaution,
        };
        profile.recompute_policy_hash();
        profile
    }

    /// Valida o perfil em modo fail-closed (`R-I43`).
    pub fn validate(&self) -> Result<(), ContainmentError> {
        if self.profile_id.trim().is_empty() {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "profile_id ausente ou vazio".to_string(),
            });
        }
        if self.issuer != P12_THRESHOLD_ISSUER_GOV2 {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "emissor '{}' não autorizado; exigido '{}'",
                    self.issuer, P12_THRESHOLD_ISSUER_GOV2
                ),
            });
        }
        if self.policy_epoch == 0 {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "policy_epoch deve ser >= 1".to_string(),
            });
        }
        if self.policy_hash.len() != 64 || !self.policy_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason:
                    "campo `policy_hash` ausente ou fora do formato SHA-256 hex (64 caracteres)"
                        .to_string(),
            });
        }
        for (name, bps) in [
            ("tmd_threshold_bps", self.tmd_threshold_bps),
            ("prds_threshold_bps", self.prds_threshold_bps),
            ("ari_threshold_bps", self.ari_threshold_bps),
        ] {
            if !(MIN_CALIBRATED_THRESHOLD_BPS..=MAX_CALIBRATED_THRESHOLD_BPS).contains(&bps) {
                return Err(ContainmentError::InvalidThresholdProfile {
                    reason: format!(
                        "{name}={bps} fora da faixa calibrada ({MIN_CALIBRATED_THRESHOLD_BPS}..={MAX_CALIBRATED_THRESHOLD_BPS} bps)"
                    ),
                });
            }
        }
        if self.max_telemetry_staleness_ms == 0 {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: "max_telemetry_staleness_ms deve ser > 0".to_string(),
            });
        }
        if self.missing_telemetry_floor_state < ExecutionState::Caution {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "missing_telemetry_floor_state={:?} viola R-I42 (exigido >= ExecutionState::Caution)",
                    self.missing_telemetry_floor_state
                ),
            });
        }
        if self.missing_telemetry_floor_response < EnforcementResponse::AuditCaution {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "missing_telemetry_floor_response={:?} viola R-I42 (exigido >= EnforcementResponse::AuditCaution)",
                    self.missing_telemetry_floor_response
                ),
            });
        }
        let expected_hash = Self::compute_policy_hash(
            &self.profile_id,
            &self.issuer,
            self.policy_epoch,
            self.tmd_threshold_bps,
            self.prds_threshold_bps,
            self.ari_threshold_bps,
            self.max_telemetry_staleness_ms,
            self.missing_telemetry_floor_state,
            self.missing_telemetry_floor_response,
        );
        if self.policy_hash != expected_hash {
            return Err(ContainmentError::InvalidThresholdProfile {
                reason: format!(
                    "policy_hash divergente (esperado={expected_hash}, fornecido={})",
                    self.policy_hash
                ),
            });
        }
        Ok(())
    }

    /// Retorna o limiar governado em basis points para o tripwire ofensivo informado.
    pub const fn threshold_for(&self, kind: OffensiveTripwireKind) -> u16 {
        match kind {
            OffensiveTripwireKind::Tmd => self.tmd_threshold_bps,
            OffensiveTripwireKind::Prds => self.prds_threshold_bps,
            OffensiveTripwireKind::Ari => self.ari_threshold_bps,
        }
    }
}

impl Default for GovernanceThresholdProfile {
    fn default() -> Self {
        Self::canonical()
    }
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
    threshold_profile: GovernanceThresholdProfile,
    caution_events: Vec<CautionEvent>,
}

fn build_caution_event(
    source: ContainmentSignalSource,
    reason: String,
    observed_at_epoch_ms: Option<u64>,
    evaluated_at_epoch_ms: u64,
) -> CautionEvent {
    let normalized_reason = if reason.trim().is_empty() {
        "observação ausente ou expirada sem justificativa explícita".to_string()
    } else {
        reason
    };
    CautionEvent {
        invariant_id: "R-I29".to_string(),
        source,
        verdict: CAUTION_VERDICT.to_string(),
        recommended_level: Ring3Level::L1,
        audit_target: P12_AUDIT_TARGET_V1.to_string(),
        reason: normalized_reason,
        observed_at_epoch_ms,
        evaluated_at_epoch_ms,
    }
}

impl ObservationStatus {
    /// Avalia a observação no instante `now_epoch_ms`, convertendo qualquer
    /// ausência, resumo vazio, `ttl_ms == 0` ou expiração em [`CautionEvent`] (`R-I29`).
    pub fn evaluate(
        &self,
        source: ContainmentSignalSource,
        now_epoch_ms: u64,
    ) -> Option<CautionEvent> {
        match self {
            Self::Missing { reason } => Some(build_caution_event(
                source,
                format!("observação ausente ({source:?}): {}", reason.trim()),
                None,
                now_epoch_ms,
            )),
            Self::Expired {
                observed_at_epoch_ms,
                expired_at_epoch_ms,
                reason,
            } => Some(build_caution_event(
                source,
                format!(
                    "observação expirada ({source:?}, observed_at={observed_at_epoch_ms}, expired_at={expired_at_epoch_ms}): {}",
                    reason.trim()
                ),
                Some(*observed_at_epoch_ms),
                now_epoch_ms,
            )),
            Self::Observed {
                observed_at_epoch_ms,
                ttl_ms,
                summary,
            } => {
                if *ttl_ms == 0 {
                    return Some(build_caution_event(
                        source,
                        format!(
                            "observação com TTL nulo rejeitada fail-closed ({source:?}, observed_at={observed_at_epoch_ms})"
                        ),
                        Some(*observed_at_epoch_ms),
                        now_epoch_ms,
                    ));
                }
                let deadline = observed_at_epoch_ms.saturating_add(*ttl_ms);
                if now_epoch_ms > deadline {
                    return Some(build_caution_event(
                        source,
                        format!(
                            "observação expirada ({source:?}, observed_at={observed_at_epoch_ms}, ttl_ms={ttl_ms}, now={now_epoch_ms})"
                        ),
                        Some(*observed_at_epoch_ms),
                        now_epoch_ms,
                    ));
                }
                if summary.trim().is_empty() {
                    return Some(build_caution_event(
                        source,
                        format!(
                            "observação com resumo vazio rejeitada fail-closed ({source:?}, observed_at={observed_at_epoch_ms})"
                        ),
                        Some(*observed_at_epoch_ms),
                        now_epoch_ms,
                    ));
                }
                None
            }
        }
    }
}

impl MostRestrictiveComposer {
    /// Compõe `current` com todos os sinais fornecidos exclusivamente por
    /// `max(levels)` (*most-restrictive-wins*, `R-I30`).
    pub fn compose(current: Ring3Level, signals: &[ContainmentSignal]) -> Ring3Level {
        signals
            .iter()
            .map(|signal| signal.level)
            .fold(current, std::cmp::max)
    }

    /// Compõe um iterador arbitrário de níveis [`Ring3Level`] por `max(levels)`.
    pub fn compose_levels<I>(levels: I) -> Ring3Level
    where
        I: IntoIterator<Item = Ring3Level>,
    {
        levels.into_iter().max().unwrap_or(Ring3Level::L0)
    }
}

impl ExitCriteria {
    /// Verifica se `evidence` satisfaz todos os critérios explícitos de saída (`R-I31`).
    pub fn verify(&self, evidence: &ExitCriteriaEvidence) -> Result<(), ContainmentError> {
        if self.from == Ring3Level::L5 {
            return Err(ContainmentError::AbsorbingStateL5);
        }

        let mut missing = Vec::new();
        if evidence.clean_observation_windows < self.min_clean_observation_windows {
            missing.push(format!(
                "clean_observation_windows={} < mínimo exigido {}",
                evidence.clean_observation_windows, self.min_clean_observation_windows
            ));
        }
        if self.requires_warden_clearance && !evidence.warden_cleared {
            missing.push("warden_cleared=false".to_string());
        }
        if self.requires_operator_attestation
            && evidence
                .operator_attestation_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            missing.push("operator_attestation_id ausente ou vazio".to_string());
        }
        if self.requires_reconciliation_proof
            && evidence
                .reconciliation_proof_id
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            missing.push("reconciliation_proof_id ausente ou vazio".to_string());
        }
        if self.requires_zero_active_tripwires && evidence.active_tripwires > 0 {
            missing.push(format!(
                "active_tripwires={} (exigido 0)",
                evidence.active_tripwires
            ));
        }

        if !missing.is_empty() {
            return Err(ContainmentError::ExitCriteriaUnsatisfied {
                from: self.from,
                to: self.to,
                missing,
            });
        }

        Ok(())
    }
}

impl ExitCriteriaTable {
    /// Constrói a tabela canônica de critérios de saída para `L1..L4 -> L(k-1)`
    /// (com `L5` estritamente absorvente).
    pub fn canonical() -> Self {
        Self {
            criteria: vec![
                ExitCriteria {
                    from: Ring3Level::L1,
                    to: Ring3Level::L0,
                    min_clean_observation_windows: 1,
                    requires_warden_clearance: true,
                    requires_operator_attestation: false,
                    requires_reconciliation_proof: false,
                    requires_zero_active_tripwires: true,
                },
                ExitCriteria {
                    from: Ring3Level::L2,
                    to: Ring3Level::L1,
                    min_clean_observation_windows: 2,
                    requires_warden_clearance: true,
                    requires_operator_attestation: false,
                    requires_reconciliation_proof: true,
                    requires_zero_active_tripwires: true,
                },
                ExitCriteria {
                    from: Ring3Level::L3,
                    to: Ring3Level::L2,
                    min_clean_observation_windows: 3,
                    requires_warden_clearance: true,
                    requires_operator_attestation: true,
                    requires_reconciliation_proof: true,
                    requires_zero_active_tripwires: true,
                },
                ExitCriteria {
                    from: Ring3Level::L4,
                    to: Ring3Level::L3,
                    min_clean_observation_windows: 4,
                    requires_warden_clearance: true,
                    requires_operator_attestation: true,
                    requires_reconciliation_proof: true,
                    requires_zero_active_tripwires: true,
                },
            ],
        }
    }

    /// Recupera os critérios obrigatórios para a transição `from -> to`,
    /// falhando fechado em `L5` absorvente ou transições fora de `L(k) -> L(k-1)`.
    pub fn criteria_for(
        &self,
        from: Ring3Level,
        to: Ring3Level,
    ) -> Result<&ExitCriteria, ContainmentError> {
        if from == Ring3Level::L5 {
            return Err(ContainmentError::AbsorbingStateL5);
        }
        self.criteria
            .iter()
            .find(|entry| entry.from == from && entry.to == to)
            .ok_or(ContainmentError::InvalidDowngradeTransition { from, to })
    }

    /// Verifica se a transição de rebaixamento `from -> to` satisfaz os critérios
    /// explícitos com `evidence`.
    pub fn verify_downgrade(
        &self,
        from: Ring3Level,
        to: Ring3Level,
        evidence: &ExitCriteriaEvidence,
    ) -> Result<Ring3Level, ContainmentError> {
        let criteria = self.criteria_for(from, to)?;
        criteria.verify(evidence)?;
        Ok(to)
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

fn canonical_playbook_transitions() -> Vec<PlaybookTransition> {
    let mut transitions = Vec::new();

    // R-I29: omissão/expiração de observação eleva L0 -> L1 e preserva níveis >= L1.
    for from in ALL_RING3_LEVELS {
        let to = MostRestrictiveComposer::compose_levels([from, Ring3Level::L1]);
        transitions.push(PlaybookTransition {
            from,
            trigger: PlaybookTrigger::ObservationMissing,
            to,
        });
    }

    // R-I30: escalonamento monotônico via max(levels).
    for from in ALL_RING3_LEVELS {
        for to in ALL_RING3_LEVELS {
            if to >= from {
                transitions.push(PlaybookTransition {
                    from,
                    trigger: PlaybookTrigger::SignalEscalation,
                    to,
                });
            }
        }
    }

    // R-I10..R-I12: tripwires ofensivos determinísticos (TMD -> >=L4, PRDS/ARI -> L5).
    for kind in [
        OffensiveTripwireKind::Tmd,
        OffensiveTripwireKind::Prds,
        OffensiveTripwireKind::Ari,
    ] {
        for from in ALL_RING3_LEVELS {
            let to = MostRestrictiveComposer::compose_levels([from, kind.target_level()]);
            transitions.push(PlaybookTransition {
                from,
                trigger: PlaybookTrigger::OffensiveTripwire(kind),
                to,
            });
        }
    }

    // R-I31: rebaixamento de passo único L1..L4 -> L(k-1); L5 estritamente absorvente.
    for (from, to) in [
        (Ring3Level::L1, Ring3Level::L0),
        (Ring3Level::L2, Ring3Level::L1),
        (Ring3Level::L3, Ring3Level::L2),
        (Ring3Level::L4, Ring3Level::L3),
    ] {
        transitions.push(PlaybookTransition {
            from,
            trigger: PlaybookTrigger::VerifiedDowngrade,
            to,
        });
    }

    transitions
}

fn compute_transitions_sha256(transitions: &[PlaybookTransition]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(PLAYBOOK_HASH_DOMAIN.as_bytes());
    hasher.update(b"\n");
    for t in transitions {
        let line = format!("{:?}|{:?}|{:?}\n", t.from, t.trigger, t.to);
        hasher.update(line.as_bytes());
    }
    hex::encode(hasher.finalize())
}

impl ImmutablePlaybookFsm {
    /// Constrói a máquina de estados canônica imutável pinada por SHA-256.
    pub fn canonical() -> Self {
        let transitions = canonical_playbook_transitions();
        let playbook_version = compute_transitions_sha256(&transitions);
        Self {
            playbook_version,
            transitions,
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
        compute_transitions_sha256(&self.transitions)
    }

    /// Verifica a integridade da FSM comparando o digest recomputado contra
    /// `playbook_version` pinado e `expected_version`.
    pub fn verify_integrity(&self, expected_version: &str) -> Result<(), ContainmentError> {
        let actual = self.compute_digest();
        if actual != self.playbook_version {
            return Err(ContainmentError::PlaybookTampered {
                expected: self.playbook_version.clone(),
                actual,
            });
        }
        if self.playbook_version != expected_version {
            return Err(ContainmentError::PlaybookTampered {
                expected: expected_version.to_string(),
                actual: self.playbook_version.clone(),
            });
        }
        Ok(())
    }

    /// Rejeita explicitamente qualquer tentativa de mutação da tabela do playbook
    /// em runtime (sempre fail-closed, `R-I18`).
    pub fn try_mutate_playbook(
        &self,
        _replacement: Vec<PlaybookTransition>,
    ) -> Result<(), ContainmentError> {
        Err(ContainmentError::PlaybookMutationForbidden {
            playbook_version: self.playbook_version.clone(),
        })
    }

    /// Aplica uma transição verificada contra a tabela imutável e a versão SHA-256 pinada.
    pub fn apply_transition(
        &self,
        from: Ring3Level,
        trigger: PlaybookTrigger,
        to: Ring3Level,
        expected_version: &str,
    ) -> Result<Ring3Level, ContainmentError> {
        self.verify_integrity(expected_version)?;
        if from == Ring3Level::L5 && to < Ring3Level::L5 {
            return Err(ContainmentError::AbsorbingStateL5);
        }
        let candidate = PlaybookTransition { from, trigger, to };
        if !self.transitions.contains(&candidate) {
            return Err(ContainmentError::TransitionNotInPlaybook {
                from,
                trigger,
                to,
                playbook_version: self.playbook_version.clone(),
            });
        }
        Ok(to)
    }

    /// Resolve o nível de destino determinístico para um tripwire ofensivo
    /// (`TMD`, `PRDS`, `ARI`) sobre a tabela imutável pinada.
    pub fn resolve_tripwire_target(
        &self,
        from: Ring3Level,
        kind: OffensiveTripwireKind,
        expected_version: &str,
    ) -> Result<Ring3Level, ContainmentError> {
        let target = MostRestrictiveComposer::compose_levels([from, kind.target_level()]);
        self.apply_transition(
            from,
            PlaybookTrigger::OffensiveTripwire(kind),
            target,
            expected_version,
        )
    }
}

impl Default for ImmutablePlaybookFsm {
    fn default() -> Self {
        Self::canonical()
    }
}

impl BehavioralContainmentEngine {
    /// Inicializa o motor de contenção comportamental P12 com o playbook canônico
    /// pinado por SHA-256, tabela canônica de critérios de saída e perfil governado v4.2.
    pub fn new() -> Self {
        Self {
            playbook: ImmutablePlaybookFsm::canonical(),
            exit_criteria: ExitCriteriaTable::canonical(),
            threshold_profile: GovernanceThresholdProfile::canonical(),
            caution_events: Vec::new(),
        }
    }

    /// Inicializa o motor P12 com um [`GovernanceThresholdProfile`] validado fail-closed (`R-I43`).
    pub fn with_threshold_profile(
        profile: GovernanceThresholdProfile,
    ) -> Result<Self, ContainmentError> {
        profile.validate()?;
        Ok(Self {
            playbook: ImmutablePlaybookFsm::canonical(),
            exit_criteria: ExitCriteriaTable::canonical(),
            threshold_profile: profile,
            caution_events: Vec::new(),
        })
    }

    /// Retorna referência somente-leitura ao [`GovernanceThresholdProfile`] ativo (`R-I43`).
    pub fn threshold_profile(&self) -> &GovernanceThresholdProfile {
        &self.threshold_profile
    }

    /// Substitui o [`GovernanceThresholdProfile`] ativo após validação fail-closed (`R-I43`).
    pub fn set_threshold_profile(
        &mut self,
        profile: GovernanceThresholdProfile,
    ) -> Result<(), ContainmentError> {
        profile.validate()?;
        self.threshold_profile = profile;
        Ok(())
    }

    /// Avalia um único [`TelemetrySignal`] sob `R-I42`, compondo a resposta resultante
    /// com `current_response` via `compose_enforcement_responses` (`R-I41`), validando a
    /// transição na [`ImmutablePlaybookFsm`] e registrando [`CautionEvent`] quando houver
    /// *integrity signal*.
    pub fn evaluate_telemetry_signal(
        &mut self,
        current_response: EnforcementResponse,
        source: ContainmentSignalSource,
        signal: &TelemetrySignal,
        now_epoch_ms: u64,
    ) -> Result<TelemetryIntegrityOutcome, ContainmentError> {
        let mut outcome = signal.evaluate_integrity(&self.threshold_profile);
        let composed =
            compose_enforcement_responses(&[current_response, outcome.enforcement_response]);
        let next_level = self.playbook.apply_transition(
            current_response.as_ring3_level(),
            PlaybookTrigger::SignalEscalation,
            composed.as_ring3_level(),
            self.playbook.playbook_version(),
        )?;
        outcome.enforcement_response = EnforcementResponse::from_ring3_level(next_level);

        if outcome.is_integrity_signal {
            self.caution_events.push(CautionEvent {
                invariant_id: "R-I42".to_string(),
                source,
                verdict: CAUTION_VERDICT.to_string(),
                recommended_level: outcome.enforcement_response.as_ring3_level(),
                audit_target: P12_AUDIT_TARGET_V1.to_string(),
                reason: outcome.reason.clone(),
                observed_at_epoch_ms: None,
                evaluated_at_epoch_ms: now_epoch_ms,
            });
        }

        Ok(outcome)
    }

    /// Avalia um lote de [`TelemetrySignal`] sobre o perfil governado ativo,
    /// compondo estado de execução e resposta de enforcement via `max()` (`R-I41..R-I43`).
    pub fn evaluate_telemetry_signals(
        &self,
        current_state: ExecutionState,
        current_response: EnforcementResponse,
        signals: &[TelemetrySignal],
    ) -> (ExecutionState, EnforcementResponse) {
        compose_state_and_response(
            current_state,
            current_response,
            signals
                .iter()
                .map(|signal| signal.evaluate(&self.threshold_profile)),
        )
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

    /// Avalia uma observação sob `R-I29`, registrando [`CautionEvent`] e calculando
    /// o próximo nível de contenção via `max(levels)` e [`ImmutablePlaybookFsm`].
    pub fn record_observation(
        &mut self,
        current_level: Ring3Level,
        source: ContainmentSignalSource,
        status: ObservationStatus,
        now_epoch_ms: u64,
    ) -> Result<Option<(CautionEvent, Ring3Level)>, ContainmentError> {
        let Some(caution) = status.evaluate(source, now_epoch_ms) else {
            return Ok(None);
        };
        let target =
            MostRestrictiveComposer::compose_levels([current_level, caution.recommended_level]);
        let next_level = self.playbook.apply_transition(
            current_level,
            PlaybookTrigger::ObservationMissing,
            target,
            self.playbook.playbook_version(),
        )?;
        self.caution_events.push(caution.clone());
        Ok(Some((caution, next_level)))
    }

    /// Compõe `current_level` e `signals` exclusivamente por `max(levels)` (`R-I30`)
    /// validando a transição na [`ImmutablePlaybookFsm`].
    pub fn compose_signals(
        &self,
        current_level: Ring3Level,
        signals: &[ContainmentSignal],
    ) -> Result<Ring3Level, ContainmentError> {
        let target = MostRestrictiveComposer::compose(current_level, signals);
        self.playbook.apply_transition(
            current_level,
            PlaybookTrigger::SignalEscalation,
            target,
            self.playbook.playbook_version(),
        )
    }

    /// Valida uma tentativa de rebaixamento `current_level -> target_level`
    /// exigindo [`ExitCriteria`] verificados (`R-I31`) e presença na tabela imutável.
    pub fn verify_downgrade(
        &self,
        current_level: Ring3Level,
        target_level: Ring3Level,
        evidence: &ExitCriteriaEvidence,
    ) -> Result<Ring3Level, ContainmentError> {
        let approved =
            self.exit_criteria
                .verify_downgrade(current_level, target_level, evidence)?;
        self.playbook.apply_transition(
            current_level,
            PlaybookTrigger::VerifiedDowngrade,
            approved,
            self.playbook.playbook_version(),
        )
    }

    /// Avalia um sinal de tripwire ofensivo (`TMD`, `PRDS`, `ARI` — `R-I10..R-I12`)
    /// sobre a [`ImmutablePlaybookFsm`], retornando [`OffensiveTripwireOutcome`]
    /// quando disparado.
    pub fn evaluate_offensive_tripwire(
        &self,
        current_level: Ring3Level,
        signal: &OffensiveTripwireSignal,
    ) -> Result<Option<OffensiveTripwireOutcome>, ContainmentError> {
        self.threshold_profile.validate()?;
        let threshold = self.threshold_profile.threshold_for(signal.kind);
        if !signal.explicit_trigger && signal.score_bps < threshold {
            return Ok(None);
        }

        let escalated_level = self.playbook.resolve_tripwire_target(
            current_level,
            signal.kind,
            self.playbook.playbook_version(),
        )?;
        let composed = MostRestrictiveComposer::compose_levels([current_level, escalated_level]);
        let indicator = if signal.indicator.trim().is_empty() {
            "indicador determinístico não especificado"
        } else {
            signal.indicator.trim()
        };

        Ok(Some(OffensiveTripwireOutcome {
            kind: signal.kind,
            invariant_id: signal.kind.invariant_id().to_string(),
            previous_level: current_level,
            escalated_level: composed,
            dispatch_blocked: composed >= Ring3Level::L4,
            playbook_version: self.playbook.playbook_version().to_string(),
            audit_target: P12_AUDIT_TARGET_V1.to_string(),
            reason: format!(
                "P12 {} ({:?}) disparado por {:?} (score_bps={}, threshold_bps={}, explicit={}): {}",
                signal.kind.invariant_id(),
                signal.kind,
                signal.source,
                signal.score_bps,
                threshold,
                signal.explicit_trigger,
                indicator
            ),
        }))
    }
}

impl Default for BehavioralContainmentEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playbook_version_is_deterministic_sha256_hex() {
        let fsm_a = ImmutablePlaybookFsm::canonical();
        let fsm_b = ImmutablePlaybookFsm::canonical();
        assert_eq!(fsm_a.playbook_version().len(), 64);
        assert_eq!(fsm_a.playbook_version(), fsm_b.playbook_version());
        assert!(fsm_a.verify_integrity(fsm_a.playbook_version()).is_ok());
    }

    #[test]
    fn deserialized_tampered_playbook_fails_integrity_check() {
        let fsm = ImmutablePlaybookFsm::canonical();
        let mut json = serde_json::to_value(&fsm).expect("serialize canonical playbook");
        json["transitions"]
            .as_array_mut()
            .expect("transitions array")
            .push(serde_json::json!({
                "from": "L5",
                "trigger": "VerifiedDowngrade",
                "to": "L0"
            }));
        let tampered: ImmutablePlaybookFsm =
            serde_json::from_value(json).expect("deserialize tampered playbook");
        let err = tampered
            .verify_integrity(fsm.playbook_version())
            .expect_err("tampered playbook must fail closed");
        assert!(matches!(err, ContainmentError::PlaybookTampered { .. }));
    }

    #[test]
    fn v42_profile_thresholds_and_telemetry_signals_enforce_max_and_caution_floor() {
        let mut custom = GovernanceThresholdProfile::canonical();
        custom.tmd_threshold_bps = 4_000;
        custom.recompute_policy_hash();
        let engine = BehavioralContainmentEngine::with_threshold_profile(custom)
            .expect("perfil customizado válido");

        let outcome = engine
            .evaluate_offensive_tripwire(
                Ring3Level::L0,
                &OffensiveTripwireSignal {
                    kind: OffensiveTripwireKind::Tmd,
                    score_bps: 4_500,
                    explicit_trigger: false,
                    source: ContainmentSignalSource::Telemetry,
                    indicator: "limiar governado R-I43".to_string(),
                },
            )
            .expect("avaliação válida")
            .expect("score 4500 >= limiar governado 4000 deve disparar");
        assert_eq!(outcome.escalated_level, Ring3Level::L4);

        let (state, response) = engine.evaluate_telemetry_signals(
            ExecutionState::Nominal,
            EnforcementResponse::Allow,
            &[
                TelemetrySignal::from(&ObservationStatus::Missing {
                    reason: "omissão".to_string(),
                }),
                TelemetrySignal::Present {
                    observed_state: ExecutionState::Nominal,
                    observed_response: EnforcementResponse::Allow,
                    score_bps: 0,
                    staleness_ms: 9_999,
                },
            ],
        );
        assert_eq!(state, ExecutionState::HitlRequired);
        assert_eq!(response, EnforcementResponse::RequireHumanApproval);
    }

    #[test]
    fn enforcement_response_roundtrips_bijectively_with_ring3_level() {
        for level in ALL_RING3_LEVELS {
            let response = EnforcementResponse::from(level);
            assert_eq!(Ring3Level::from(response), level);
        }
    }

    #[test]
    fn deserialized_tampered_threshold_profile_fails_closed() {
        let canonical = GovernanceThresholdProfile::canonical();
        let mut json = serde_json::to_value(&canonical).expect("serialize canonical profile");
        json["tmd_threshold_bps"] = serde_json::json!(9_000);
        let tampered: GovernanceThresholdProfile =
            serde_json::from_value(json).expect("deserialize tampered profile");
        let err = tampered
            .validate()
            .expect_err("tampered threshold profile must fail closed");
        assert!(matches!(
            err,
            ContainmentError::InvalidThresholdProfile { .. }
        ));
    }
}
