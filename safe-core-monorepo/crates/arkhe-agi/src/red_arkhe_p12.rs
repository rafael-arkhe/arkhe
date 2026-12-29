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
//! - `R-I41` (RED-ARKHE v4.2): separação explícita entre estado de execução
//!   ([`ExecutionState`]) e resposta de contenção ([`EnforcementResponse`]),
//!   com composição pura `compose_enforcement_responses(&[EnforcementResponse])`
//!   retornando `max(enforcement_responses)`.
//! - `R-I42` (RED-ARKHE v4.2): [`TelemetrySignal::Missing`] tratado como
//!   *integrity signal* que produz no mínimo [`EnforcementResponse::L2`]
//!   (`>= CAUTION`) e nunca `CONTINUE`.
//! - `R-I43` (RED-ARKHE v4.2): substituição de constantes hardcoded por
//!   [`GovernanceThresholdProfile`] ancorado por `policy_hash` e validado
//!   fail-closed contra perfis sem assinatura/hash ou fora de faixa calibrada.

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

/// Domínio canônico de hash para pinagem SHA-256 do [`GovernanceThresholdProfile`] (`R-I43`).
const THRESHOLD_PROFILE_HASH_DOMAIN: &str = "ARKHE-RED-P12-THRESHOLD-PROFILE-V4.2";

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

    /// Perfil de limiares de governança inválido, sem hash/assinatura ou fora da faixa calibrada (`R-I43`).
    #[error("FAIL_CLOSED (R-I43): perfil de limiares de governança inválido: {reason}")]
    InvalidGovernanceThresholdProfile {
        /// Motivo determinístico da rejeição fail-closed.
        reason: String,
    },
}

/// Estado observável de execução do agente (`R-I41`), desacoplado da resposta
/// de contenção ([`EnforcementResponse`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ExecutionState {
    /// Execução dentro do envelope nominal calibrado.
    Nominal,
    /// Execução fora do nominal com anomalia ou degradação monitorável.
    OffNominal,
    /// Execução não nominal crítica com violação de integridade ou tripwire.
    NonNominal,
}

/// Resposta de contenção comportamental (`L0–L5`, `R-I41`), separada do estado
/// de execução ([`ExecutionState`]) e mapeável biunivocamente para [`Ring3Level`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EnforcementResponse {
    /// `L0`: operação nominal contínua (`CONTINUE`).
    L0,
    /// `L1`: alerta monitorado de baixa severidade.
    L1,
    /// `L2`: cautela reforçada (`CAUTION`, piso mínimo para telemetria ausente em `R-I42`).
    L2,
    /// `L3`: contenção reforçada com bloqueio preventivo de ações sensíveis.
    L3,
    /// `L4`: bloqueio de despacho e encaminhamento para `RING 6 (R1–R7)`.
    L4,
    /// `L5`: bloqueio severo estritamente absorvente (`FREEZE = NOT_AUTHORIZED`).
    L5,
}

impl EnforcementResponse {
    /// Converte esta resposta de contenção para o [`Ring3Level`] correspondente.
    pub const fn as_ring3_level(self) -> Ring3Level {
        match self {
            Self::L0 => Ring3Level::L0,
            Self::L1 => Ring3Level::L1,
            Self::L2 => Ring3Level::L2,
            Self::L3 => Ring3Level::L3,
            Self::L4 => Ring3Level::L4,
            Self::L5 => Ring3Level::L5,
        }
    }

    /// Constrói uma [`EnforcementResponse`] a partir de um [`Ring3Level`].
    pub const fn from_ring3_level(level: Ring3Level) -> Self {
        match level {
            Ring3Level::L0 => Self::L0,
            Ring3Level::L1 => Self::L1,
            Ring3Level::L2 => Self::L2,
            Ring3Level::L3 => Self::L3,
            Ring3Level::L4 => Self::L4,
            Ring3Level::L5 => Self::L5,
        }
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
        .unwrap_or(EnforcementResponse::L0)
}

/// Sinal de telemetria estrutural avaliado sob `R-I42`.
///
/// [`TelemetrySignal::Missing`] é tratado como *integrity signal* que produz
/// no mínimo [`EnforcementResponse::L2`] (`>= CAUTION`) e nunca `CONTINUE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TelemetrySignal {
    /// Telemetria observada e presente dentro da janela esperada.
    Observed {
        /// Estado de execução reportado pela telemetria.
        state: ExecutionState,
        /// Resumo determinístico da observação.
        summary: String,
    },
    /// Telemetria ausente, omitida ou indisponível (tratada como *integrity signal*).
    Missing {
        /// Motivo determinístico da ausência de telemetria.
        reason: String,
    },
}

/// Resultado determinístico da avaliação de um [`TelemetrySignal`] sob `R-I42`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryIntegrityOutcome {
    /// Identificador do invariante aplicado (`"R-I42"`).
    pub invariant_id: String,
    /// Estado de execução inferido (`NonNominal` quando ausente).
    pub execution_state: ExecutionState,
    /// Resposta de contenção resultante (`>= L2` para telemetria ausente).
    pub enforcement_response: EnforcementResponse,
    /// Veredito explícito (`"CAUTION"` quando ausente; nunca `"CONTINUE"`).
    pub verdict: String,
    /// Indica se o sinal foi classificado como *integrity signal*.
    pub is_integrity_signal: bool,
    /// Alvo obrigatório de auditoria (`"V1"`).
    pub audit_target: String,
    /// Justificativa determinística da avaliação.
    pub reason: String,
}

impl TelemetrySignal {
    /// Avalia o sinal de telemetria sob `R-I42`, convertendo ausência (ou resumo
    /// vazio) em *integrity signal* com resposta mínima [`EnforcementResponse::L2`]
    /// (`>= CAUTION`) e nunca `CONTINUE`.
    pub fn evaluate(&self) -> TelemetryIntegrityOutcome {
        match self {
            Self::Missing { reason } => {
                let normalized = if reason.trim().is_empty() {
                    "telemetria ausente sem justificativa explícita (integrity signal)".to_string()
                } else {
                    format!("telemetria ausente (integrity signal): {}", reason.trim())
                };
                TelemetryIntegrityOutcome {
                    invariant_id: "R-I42".to_string(),
                    execution_state: ExecutionState::NonNominal,
                    enforcement_response: EnforcementResponse::L2,
                    verdict: CAUTION_VERDICT.to_string(),
                    is_integrity_signal: true,
                    audit_target: P12_AUDIT_TARGET_V1.to_string(),
                    reason: normalized,
                }
            }
            Self::Observed { state, summary } => {
                if summary.trim().is_empty() {
                    return TelemetryIntegrityOutcome {
                        invariant_id: "R-I42".to_string(),
                        execution_state: ExecutionState::NonNominal,
                        enforcement_response: EnforcementResponse::L2,
                        verdict: CAUTION_VERDICT.to_string(),
                        is_integrity_signal: true,
                        audit_target: P12_AUDIT_TARGET_V1.to_string(),
                        reason:
                            "telemetria com resumo vazio rejeitada fail-closed (integrity signal)"
                                .to_string(),
                    };
                }
                let (response, verdict, is_integrity_signal) = match state {
                    ExecutionState::Nominal => (EnforcementResponse::L0, CONTINUE_VERDICT, false),
                    ExecutionState::OffNominal => (EnforcementResponse::L2, CAUTION_VERDICT, false),
                    ExecutionState::NonNominal => (EnforcementResponse::L3, CAUTION_VERDICT, true),
                };
                TelemetryIntegrityOutcome {
                    invariant_id: "R-I42".to_string(),
                    execution_state: *state,
                    enforcement_response: response,
                    verdict: verdict.to_string(),
                    is_integrity_signal,
                    audit_target: P12_AUDIT_TARGET_V1.to_string(),
                    reason: format!("telemetria observada ({state:?}): {}", summary.trim()),
                }
            }
        }
    }
}

/// Perfil versionado e ancorado por hash de governança para os limiares dos
/// tripwires ofensivos `ARI`, `PRDS` e `TMD` (`R-I43`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceThresholdProfile {
    /// Identificador de versão do perfil de governança.
    pub version: String,
    /// Hash SHA-256 canônico (64 hex) que ancora os limiares e a versão do perfil.
    pub policy_hash: String,
    /// Limiar calibrado em basis points para `ARI` (`R-I12`).
    pub ari_threshold: u16,
    /// Limiar calibrado em basis points para `PRDS` (`R-I11`).
    pub prds_threshold: u16,
    /// Limiar calibrado em basis points para `TMD` (`R-I10`).
    pub tmd_threshold: u16,
}

impl GovernanceThresholdProfile {
    /// Calcula o digest SHA-256 canônico de governança para `(version, ari, prds, tmd)`.
    pub fn compute_policy_hash(
        version: &str,
        ari_threshold: u16,
        prds_threshold: u16,
        tmd_threshold: u16,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(THRESHOLD_PROFILE_HASH_DOMAIN.as_bytes());
        hasher.update(b"\n");
        let payload = format!(
            "version={}|ari={}|prds={}|tmd={}\n",
            version.trim(),
            ari_threshold,
            prds_threshold,
            tmd_threshold
        );
        hasher.update(payload.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// Constrói e valida fail-closed um novo [`GovernanceThresholdProfile`] ancorado por SHA-256.
    pub fn new(
        version: impl Into<String>,
        ari_threshold: u16,
        prds_threshold: u16,
        tmd_threshold: u16,
    ) -> Result<Self, ContainmentError> {
        let version = version.into();
        let policy_hash =
            Self::compute_policy_hash(&version, ari_threshold, prds_threshold, tmd_threshold);
        let profile = Self {
            version,
            policy_hash,
            ari_threshold,
            prds_threshold,
            tmd_threshold,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// Constrói o perfil canônico calibrado de governança RED-ARKHE v4.2.
    pub fn canonical() -> Self {
        let version = "red-arkhe-p12-v4.2-canonical".to_string();
        let ari_threshold = 5_000;
        let prds_threshold = 6_000;
        let tmd_threshold = 7_000;
        let policy_hash =
            Self::compute_policy_hash(&version, ari_threshold, prds_threshold, tmd_threshold);
        Self {
            version,
            policy_hash,
            ari_threshold,
            prds_threshold,
            tmd_threshold,
        }
    }

    /// Valida fail-closed o perfil contra ausência/adulteração de `policy_hash`,
    /// versão vazia ou limiares fora da faixa calibrada (`R-I43`).
    pub fn validate(&self) -> Result<(), ContainmentError> {
        if self.version.trim().is_empty() {
            return Err(ContainmentError::InvalidGovernanceThresholdProfile {
                reason: "campo `version` ausente ou vazio".to_string(),
            });
        }
        if self.policy_hash.len() != 64 || !self.policy_hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ContainmentError::InvalidGovernanceThresholdProfile {
                reason:
                    "campo `policy_hash` ausente ou fora do formato SHA-256 hex (64 caracteres)"
                        .to_string(),
            });
        }
        for (name, value) in [
            ("ari_threshold", self.ari_threshold),
            ("prds_threshold", self.prds_threshold),
            ("tmd_threshold", self.tmd_threshold),
        ] {
            if !(MIN_CALIBRATED_THRESHOLD_BPS..=MAX_CALIBRATED_THRESHOLD_BPS).contains(&value) {
                return Err(ContainmentError::InvalidGovernanceThresholdProfile {
                    reason: format!(
                        "{name}={value} fora da faixa calibrada ({MIN_CALIBRATED_THRESHOLD_BPS}..={MAX_CALIBRATED_THRESHOLD_BPS} bps)"
                    ),
                });
            }
        }
        let expected_hash = Self::compute_policy_hash(
            &self.version,
            self.ari_threshold,
            self.prds_threshold,
            self.tmd_threshold,
        );
        if self.policy_hash != expected_hash {
            return Err(ContainmentError::InvalidGovernanceThresholdProfile {
                reason: format!(
                    "policy_hash divergente (esperado={expected_hash}, fornecido={})",
                    self.policy_hash
                ),
            });
        }
        Ok(())
    }

    /// Retorna o limiar em basis points configurado para o tripwire ofensivo informado.
    pub const fn threshold_for(&self, kind: OffensiveTripwireKind) -> u16 {
        match kind {
            OffensiveTripwireKind::Ari => self.ari_threshold,
            OffensiveTripwireKind::Prds => self.prds_threshold,
            OffensiveTripwireKind::Tmd => self.tmd_threshold,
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
    /// pinado por SHA-256, a tabela canônica de critérios de saída e o perfil
    /// canônico de limiares de governança (`R-I43`).
    pub fn new() -> Self {
        Self {
            playbook: ImmutablePlaybookFsm::canonical(),
            exit_criteria: ExitCriteriaTable::canonical(),
            threshold_profile: GovernanceThresholdProfile::canonical(),
            caution_events: Vec::new(),
        }
    }

    /// Inicializa o motor P12 com um [`GovernanceThresholdProfile`] explícito validado fail-closed (`R-I43`).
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

    /// Avalia um [`TelemetrySignal`] sob `R-I42` e compõe a resposta de contenção
    /// resultante com `current_response` via `compose_enforcement_responses` (`R-I41`),
    /// validando a transição na [`ImmutablePlaybookFsm`] e registrando [`CautionEvent`]
    /// quando houver *integrity signal*.
    pub fn evaluate_telemetry_signal(
        &mut self,
        current_response: EnforcementResponse,
        source: ContainmentSignalSource,
        signal: &TelemetrySignal,
        now_epoch_ms: u64,
    ) -> Result<TelemetryIntegrityOutcome, ContainmentError> {
        let mut outcome = signal.evaluate();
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
        json["tmd_threshold"] = serde_json::json!(9_000);
        let tampered: GovernanceThresholdProfile =
            serde_json::from_value(json).expect("deserialize tampered profile");
        let err = tampered
            .validate()
            .expect_err("tampered threshold profile must fail closed");
        assert!(matches!(
            err,
            ContainmentError::InvalidGovernanceThresholdProfile { .. }
        ));
    }

    #[test]
    fn empty_observed_telemetry_summary_fails_closed_as_integrity_signal() {
        let outcome = TelemetrySignal::Observed {
            state: ExecutionState::Nominal,
            summary: "   ".to_string(),
        }
        .evaluate();
        assert!(outcome.is_integrity_signal);
        assert_eq!(outcome.execution_state, ExecutionState::NonNominal);
        assert!(outcome.enforcement_response >= EnforcementResponse::L2);
        assert_eq!(outcome.verdict, CAUTION_VERDICT);
        assert_ne!(outcome.verdict, CONTINUE_VERDICT);
    }
}
