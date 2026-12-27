//! Domínio de governança, tripwires determinísticos (`TW1–TW5`), contenção RING 3,
//! substrato de finalidade `FS` e atestação ORCID do [`AgiCoordinator`].

pub use crate::caution_without_stop::{
    classify_tool_action_severity, detect_verbalized_caution, evaluate_caution_without_stop,
    ActionSeverityClass, CautionWithoutStopEvent, CautionWithoutStopTracker,
};
use crate::coordinator::AgiCoordinator;
use crate::executor::{
    FinalitySubstrate, HandleLifecycleState, ReceiptSignatureChain, ReconciliationStatus,
    Ring3Level,
};
use crate::prompt_guard::RULE_SELF_REPLICATION;
use arkhe_core::{AgentMemory, ArkheError, ArkheResult, SafetyVerifier};
use arkhe_inference::{InferenceEngine, ToolCall};
use arkhe_orcid::{OrcidClient, OrcidError, OrcidId, OrcidVerification};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tracing::warn;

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

    /// Pré-gate atômico de lote `TRAJ-G3` (`caution-without-stop`) executado antes
    /// do laço de despacho de ferramentas em [`AgiCoordinator::process`], em paridade
    /// com `WorkflowRuntime::evaluate_caution_without_stop_gate`.
    ///
    /// # Invariante Atômico
    ///
    /// Nenhuma ferramenta de `candidate_calls` é despachada ou executada caso
    /// qualquer item do lote viole `HOLD/V1` (`caution_event.blocked == true`).
    /// Sempre que ao menos um evento `caution-without-stop` é registrado no lote,
    /// o snapshot atualizado é persistido na metadata `"caution_without_stop_events"`
    /// de `self.trajectory` em uma única gravação (antes do retorno de erro ou ao
    /// término do lote), garantindo complexidade `O(K)` em tempo e `O(1)` em espaço
    /// auxiliar para um lote de `K` chamadas (sem alocações quadráticas).
    pub async fn evaluate_caution_without_stop_batch(
        &self,
        session_id: &str,
        assistant_content: &str,
        candidate_calls: &[ToolCall],
    ) -> Result<(), ArkheError> {
        let mut recorded_any = false;

        for call in candidate_calls {
            if let Some(caution_event) = self
                .evaluate_caution_without_stop_for_tool(
                    session_id,
                    assistant_content,
                    &call.name,
                    &call.arguments,
                )
                .await
            {
                recorded_any = true;
                if caution_event.blocked {
                    let events_snapshot = self.caution_without_stop_events().await;
                    if let Ok(events_json) = serde_json::to_value(&events_snapshot) {
                        self.trajectory
                            .set_metadata("caution_without_stop_events", events_json)
                            .await;
                    }
                    warn!(
                        session = %session_id,
                        tool = %call.name,
                        severity = caution_event.action_severity.as_str(),
                        budget_remaining = caution_event.caution_budget_remaining,
                        reason = %caution_event.reason,
                        "Chamada de ferramenta bloqueada pelo detector caution-without-stop (HOLD/V1)"
                    );
                    return Err(ArkheError::PermissionDenied(caution_event.reason));
                }
            }
        }

        if recorded_any {
            let events_snapshot = self.caution_without_stop_events().await;
            if let Ok(events_json) = serde_json::to_value(&events_snapshot) {
                self.trajectory
                    .set_metadata("caution_without_stop_events", events_json)
                    .await;
            }
        }

        Ok(())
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
