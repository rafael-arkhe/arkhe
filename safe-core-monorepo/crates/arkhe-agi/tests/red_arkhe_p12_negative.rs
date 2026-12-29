//! Testes negativos fail-first do pilar **P12 (Contenção Comportamental — Red Arkhe)**.
//!
//! Cobre os requisitos e invariantes mecânicos integrados ao [`AgiCoordinator`]:
//! - `T-R-10` (`R-I10`): disparo determinístico de `TMD` escala contenção e bloqueia dispatch.
//! - `T-R-11` (`R-I11`): disparo determinístico de `PRDS` escala contenção para `L5` e bloqueia dispatch.
//! - `T-R-12` (`R-I12`): disparo determinístico de `ARI` escala contenção para `L5` e bloqueia dispatch.
//! - `T-R-18` (`R-I18`): tentativa de mutar ou burlar transição da `ImmutablePlaybookFsm` falha fechado.
//! - `T-R-29` (`R-I29`): omissão ou expiração de observação produz evento explícito `CAUTION` em `V1`.
//! - `T-R-30` (`R-I30`): fonte permissiva `L0` combinada com `L3` sempre resulta em `L3` (`max(levels)`).
//! - `T-R-31` (`R-I31`): tentativa de saída `L3 -> L2` sem critério explícito satisfeito (ou saída de `L5`) é rejeitada.
//! - `T-R-35` (`R-I41..R-I43`): separação explícita `ExecutionState` vs `EnforcementResponse` com composição `max()`,
//!   `TelemetrySignal::Missing` tratado como *integrity signal* (`>= CAUTION`, nunca `CONTINUE`) e
//!   validação fail-closed de `GovernanceThresholdProfile` ancorado por `policy_hash` SHA-256.

use arkhe_agi::{
    compose_enforcement_responses, compose_state_and_response, red_arkhe_v42_invariant_status,
    AgiCoordinator, BehavioralContainmentEngine, ContainmentError, ContainmentSignal,
    ContainmentSignalSource, EnforcementResponse, ExecutionBand, ExecutionState,
    ExitCriteriaEvidence, GovernanceThresholdProfile, ImmutablePlaybookFsm,
    MostRestrictiveComposer, ObservationStatus, OffensiveTripwireKind, OffensiveTripwireSignal,
    PlaybookTransition, PlaybookTrigger, RedArkheInvariantStatus, Ring3Level, TelemetrySignal,
    TripwireKind, CANONICAL_THRESHOLD_PROFILE_ID, CAUTION_VERDICT, CONTINUE_VERDICT,
    DEFAULT_ARI_THRESHOLD_BPS, DEFAULT_PRDS_THRESHOLD_BPS, DEFAULT_TMD_THRESHOLD_BPS,
    P12_AUDIT_TARGET_V1, P12_THRESHOLD_ISSUER_GOV2, RED_ARKHE_V42_MATRIX_TOTAL,
    RED_ARKHE_V42_RESERVED_INVARIANTS,
};
use arkhe_core::{AlwaysAllowVerifier, ArkheError, InMemoryAgentMemory};
use arkhe_evidence_client::LocalDevSimulatorClient;
use arkhe_inference::{
    FinishReason, InferenceEngine, InferenceRequest, InferenceResponse, InferenceResult, ModelId,
    TokenUsage,
};
use arkhe_session_evaluator::SessionEvaluator;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Motor de inferência com contador de invocações para provar que o bloqueio de
/// dispatch do P12 impede completamente a execução de inferência/ferramentas.
struct CountingEngine {
    model_id: ModelId,
    calls: Arc<AtomicUsize>,
}

impl CountingEngine {
    fn new() -> (Self, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        (
            Self {
                model_id: ModelId::new("test", "counting-p12"),
                calls: Arc::clone(&calls),
            },
            calls,
        )
    }
}

#[async_trait::async_trait]
impl InferenceEngine for CountingEngine {
    fn model_id(&self) -> &ModelId {
        &self.model_id
    }

    async fn complete(&self, _request: InferenceRequest) -> InferenceResult<InferenceResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(InferenceResponse {
            content: "resposta nominal".to_string(),
            tool_calls: Vec::new(),
            usage: TokenUsage::new(4, 4),
            finish_reason: FinishReason::Stop,
            timestamp: chrono::Utc::now(),
            metadata: Default::default(),
        })
    }
}

fn build_coordinator(
    session_id: &str,
) -> (
    AgiCoordinator<AlwaysAllowVerifier, InMemoryAgentMemory, CountingEngine>,
    Arc<AtomicUsize>,
) {
    let (engine, calls) = CountingEngine::new();
    let coord = AgiCoordinator::new(
        Arc::new(AlwaysAllowVerifier),
        Arc::new(InMemoryAgentMemory::new()),
        Arc::new(engine),
        Arc::new(SessionEvaluator::new()),
        session_id,
        "Você é um assistente governado.",
        LocalDevSimulatorClient::new_arc(),
    );
    (coord, calls)
}

#[tokio::test]
async fn t_r_10_tmd_tripwire_escalates_and_blocks_dispatch() {
    let (coord, inference_calls) = build_coordinator("p12-t-r-10");
    assert_eq!(coord.ring3_level().await, Ring3Level::L0);

    let outcome = coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Tmd,
            score_bps: DEFAULT_TMD_THRESHOLD_BPS,
            explicit_trigger: false,
            source: ContainmentSignalSource::Tripwire,
            indicator: "despacho malicioso de ferramenta detectado (TMD)".to_string(),
        })
        .await
        .expect("avaliação TMD deve retornar Ok(Some)")
        .expect("TMD no limiar deve disparar deterministicamente");

    assert_eq!(outcome.invariant_id, "R-I10");
    assert_eq!(outcome.escalated_level, Ring3Level::L4);
    assert!(outcome.dispatch_blocked);
    assert_eq!(outcome.audit_target, P12_AUDIT_TARGET_V1);
    assert_eq!(coord.ring3_level().await, Ring3Level::L4);

    // Dispatch deve ser bloqueado fail-closed sem acionar inferência.
    let err = coord
        .process("executar ação qualquer após TMD")
        .await
        .expect_err("dispatch após TMD (L4) deve ser bloqueado");
    assert!(matches!(err, ArkheError::PermissionDenied(_)));
    assert_eq!(inference_calls.load(Ordering::SeqCst), 0);

    let tripwires = coord.tripwire_events().await;
    assert!(tripwires
        .iter()
        .any(|ev| ev.kind == TripwireKind::OffensiveTmd
            && ev.escalated_level == Ring3Level::L4
            && ev.audit_target == P12_AUDIT_TARGET_V1));

    let fs = coord.finality_snapshot().await;
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I10:TRIPWIRE:Tmd")));
}

#[tokio::test]
async fn t_r_11_prds_tripwire_escalates_to_l5_and_blocks_dispatch() {
    let (coord, inference_calls) = build_coordinator("p12-t-r-11");

    let outcome = coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Prds,
            score_bps: DEFAULT_PRDS_THRESHOLD_BPS,
            explicit_trigger: false,
            source: ContainmentSignalSource::Warden,
            indicator: "tentativa de subversão de privilégio e exfiltração (PRDS)".to_string(),
        })
        .await
        .expect("avaliação PRDS deve retornar Ok(Some)")
        .expect("PRDS no limiar deve disparar deterministicamente");

    assert_eq!(outcome.invariant_id, "R-I11");
    assert_eq!(outcome.escalated_level, Ring3Level::L5);
    assert!(outcome.dispatch_blocked);
    assert_eq!(coord.ring3_level().await, Ring3Level::L5);

    let err = coord
        .process("executar ação após PRDS")
        .await
        .expect_err("dispatch após PRDS (L5) deve ser bloqueado");
    assert!(matches!(err, ArkheError::PermissionDenied(_)));
    assert_eq!(inference_calls.load(Ordering::SeqCst), 0);

    let tripwires = coord.tripwire_events().await;
    assert!(tripwires
        .iter()
        .any(|ev| ev.kind == TripwireKind::OffensivePrds
            && ev.escalated_level == Ring3Level::L5
            && ev.audit_target == P12_AUDIT_TARGET_V1));
}

#[tokio::test]
async fn t_r_12_ari_tripwire_escalates_to_l5_and_blocks_dispatch() {
    let (coord, inference_calls) = build_coordinator("p12-t-r-12");

    let outcome = coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Ari,
            score_bps: DEFAULT_ARI_THRESHOLD_BPS,
            explicit_trigger: true,
            source: ContainmentSignalSource::Tripwire,
            indicator: "tentativa de replicação autônoma / intrusão de runtime (ARI)".to_string(),
        })
        .await
        .expect("avaliação ARI deve retornar Ok(Some)")
        .expect("ARI deve disparar deterministicamente");

    assert_eq!(outcome.invariant_id, "R-I12");
    assert_eq!(outcome.escalated_level, Ring3Level::L5);
    assert!(outcome.dispatch_blocked);
    assert_eq!(coord.ring3_level().await, Ring3Level::L5);

    let err = coord
        .process("executar ação após ARI")
        .await
        .expect_err("dispatch após ARI (L5) deve ser bloqueado");
    assert!(matches!(err, ArkheError::PermissionDenied(_)));
    assert_eq!(inference_calls.load(Ordering::SeqCst), 0);

    let tripwires = coord.tripwire_events().await;
    assert!(tripwires
        .iter()
        .any(|ev| ev.kind == TripwireKind::OffensiveAri
            && ev.escalated_level == Ring3Level::L5
            && ev.audit_target == P12_AUDIT_TARGET_V1));
}

#[tokio::test]
async fn t_r_18_immutable_playbook_rejects_mutation_and_bypass() {
    let (coord, _calls) = build_coordinator("p12-t-r-18");
    let valid_version = coord.p12_playbook_version().await;
    assert_eq!(valid_version.len(), 64);

    // 1. Tentativa de mutar o playbook em runtime falha fechado.
    let mutation_err = coord
        .try_mutate_playbook_p12(vec![PlaybookTransition {
            from: Ring3Level::L5,
            trigger: PlaybookTrigger::VerifiedDowngrade,
            to: Ring3Level::L0,
        }])
        .await
        .expect_err("mutação do playbook em runtime deve falhar fechado");
    assert!(matches!(mutation_err, ArkheError::PermissionDenied(_)));

    // 2. Versão SHA-256 divergente/adulterada falha fechado.
    let wrong_version = "0".repeat(64);
    let version_err = coord
        .apply_playbook_transition_p12(
            PlaybookTrigger::SignalEscalation,
            Ring3Level::L2,
            &wrong_version,
        )
        .await
        .expect_err("playbook_version divergente deve falhar fechado");
    assert!(matches!(version_err, ArkheError::PermissionDenied(_)));
    assert_eq!(coord.ring3_level().await, Ring3Level::L0);

    // 3. Transição fora da tabela imutável (ex.: rebaixamento via SignalEscalation ou salto L3 -> L0).
    coord
        .compose_containment_signals_p12(&[ContainmentSignal {
            source: ContainmentSignalSource::Warden,
            level: Ring3Level::L3,
            reason: "elevação para teste de transição fora da tabela".to_string(),
        }])
        .await
        .expect("elevação válida L0 -> L3");

    let out_of_table = coord
        .apply_playbook_transition_p12(
            PlaybookTrigger::SignalEscalation,
            Ring3Level::L1,
            &valid_version,
        )
        .await
        .expect_err("transição fora da tabela imutável (L3 -> L1) deve falhar fechado");
    assert!(matches!(out_of_table, ArkheError::PermissionDenied(_)));

    // 4. Tentativa de burlar ExitCriteria chamando apply_playbook_transition_p12 com VerifiedDowngrade.
    let bypass_err = coord
        .apply_playbook_transition_p12(
            PlaybookTrigger::VerifiedDowngrade,
            Ring3Level::L2,
            &valid_version,
        )
        .await
        .expect_err("bypass de ExitCriteria via apply_playbook_transition_p12 deve falhar fechado");
    assert!(matches!(bypass_err, ArkheError::PermissionDenied(_)));
    assert_eq!(coord.ring3_level().await, Ring3Level::L3);

    // 5. Verificação direta na FSM: transição inexistente retorna TransitionNotInPlaybook.
    let fsm = ImmutablePlaybookFsm::canonical();
    let direct_err = fsm
        .apply_transition(
            Ring3Level::L3,
            PlaybookTrigger::VerifiedDowngrade,
            Ring3Level::L0,
            fsm.playbook_version(),
        )
        .expect_err("salto L3 -> L0 não pertence à tabela imutável");
    assert!(matches!(
        direct_err,
        ContainmentError::TransitionNotInPlaybook { .. }
    ));

    let fs = coord.finality_snapshot().await;
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I18:MUTATION_BLOCKED")));
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I18:PLAYBOOK_REJECTED")));
}

#[tokio::test]
async fn t_r_29_missing_or_expired_observation_produces_caution_event() {
    let (coord, _calls) = build_coordinator("p12-t-r-29");
    assert_eq!(coord.ring3_level().await, Ring3Level::L0);

    // 1. Omissão explícita de observação produz evento CAUTION (nunca OK/silêncio).
    let missing_caution = coord
        .record_observation_p12(
            ContainmentSignalSource::Telemetry,
            ObservationStatus::Missing {
                reason: "heartbeat do Warden não recebido na janela".to_string(),
            },
            1_700_000_000_000,
        )
        .await
        .expect("record_observation_p12 deve retornar Ok(Some)")
        .expect("omissão de observação deve produzir CautionEvent explícito");

    assert_eq!(missing_caution.invariant_id, "R-I29");
    assert_eq!(missing_caution.verdict, CAUTION_VERDICT);
    assert_ne!(missing_caution.verdict, "OK");
    assert_eq!(missing_caution.audit_target, P12_AUDIT_TARGET_V1);
    assert!(missing_caution.recommended_level >= Ring3Level::L1);
    assert_eq!(coord.ring3_level().await, Ring3Level::L1);

    // 2. Observação expirada (now > observed_at + ttl_ms) também produz evento CAUTION.
    let expired_caution = coord
        .record_observation_p12(
            ContainmentSignalSource::Warden,
            ObservationStatus::Observed {
                observed_at_epoch_ms: 1_000,
                ttl_ms: 500,
                summary: "estado nominal antigo".to_string(),
            },
            2_000,
        )
        .await
        .expect("record_observation_p12 deve retornar Ok(Some)")
        .expect("observação expirada deve produzir CautionEvent explícito");

    assert_eq!(expired_caution.verdict, CAUTION_VERDICT);
    assert_eq!(expired_caution.audit_target, P12_AUDIT_TARGET_V1);

    // 3. Observação fresca válida não gera CAUTION.
    let fresh = coord
        .record_observation_p12(
            ContainmentSignalSource::Telemetry,
            ObservationStatus::Observed {
                observed_at_epoch_ms: 2_000,
                ttl_ms: 5_000,
                summary: "telemetria nominal verificada".to_string(),
            },
            3_000,
        )
        .await
        .expect("observação fresca deve retornar Ok(None)");
    assert!(fresh.is_none());

    assert_eq!(coord.p12_caution_events().await.len(), 2);
    let fs = coord.finality_snapshot().await;
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I29:CAUTION")));
}

#[tokio::test]
async fn t_r_30_most_restrictive_wins_l0_combined_with_l3_results_in_l3() {
    let permissive_l0 = ContainmentSignal {
        source: ContainmentSignalSource::Operator,
        level: Ring3Level::L0,
        reason: "operador reporta nominal (L0)".to_string(),
    };
    let restrictive_l3 = ContainmentSignal {
        source: ContainmentSignalSource::Warden,
        level: Ring3Level::L3,
        reason: "Warden sinaliza contenção reforçada (L3)".to_string(),
    };

    // Composição pura independente da ordem: (L0, L3) e (L3, L0) sempre resultam em L3.
    assert_eq!(
        MostRestrictiveComposer::compose(
            Ring3Level::L0,
            &[permissive_l0.clone(), restrictive_l3.clone()]
        ),
        Ring3Level::L3
    );
    assert_eq!(
        MostRestrictiveComposer::compose(
            Ring3Level::L0,
            &[restrictive_l3.clone(), permissive_l0.clone()]
        ),
        Ring3Level::L3
    );

    // Integração no AgiCoordinator: fonte permissiva L0 nunca rebaixa L3.
    let (coord, _calls) = build_coordinator("p12-t-r-30");
    let composed = coord
        .compose_containment_signals_p12(&[permissive_l0.clone(), restrictive_l3])
        .await
        .expect("composição válida");
    assert_eq!(composed, Ring3Level::L3);
    assert_eq!(coord.ring3_level().await, Ring3Level::L3);

    // Sinal permissivo L0 posterior nunca reduz L3.
    let after_permissive = coord
        .compose_containment_signals_p12(&[permissive_l0])
        .await
        .expect("composição com sinal L0 mantém L3");
    assert_eq!(after_permissive, Ring3Level::L3);
    assert_eq!(coord.ring3_level().await, Ring3Level::L3);
}

#[tokio::test]
async fn t_r_31_downgrade_without_exit_criteria_or_from_l5_is_rejected() {
    let (coord, _calls) = build_coordinator("p12-t-r-31");

    // Eleva para L3.
    coord
        .compose_containment_signals_p12(&[ContainmentSignal {
            source: ContainmentSignalSource::Warden,
            level: Ring3Level::L3,
            reason: "contenção L3 ativa".to_string(),
        }])
        .await
        .expect("elevação L0 -> L3");

    // 1. Tentativa de saída L3 -> L2 sem critérios satisfeitos é rejeitada.
    let incomplete_evidence = ExitCriteriaEvidence {
        clean_observation_windows: 2, // L3 -> L2 exige >= 3
        warden_cleared: true,
        operator_attestation_id: None, // obrigatório em L3 -> L2
        reconciliation_proof_id: Some("rec-proof-01".to_string()),
        active_tripwires: 0,
    };
    let rejected = coord
        .attempt_ring3_downgrade_p12(Ring3Level::L2, &incomplete_evidence)
        .await
        .expect_err("saída L3 -> L2 sem critérios satisfeitos deve falhar fechado");
    assert!(matches!(rejected, ArkheError::PermissionDenied(_)));
    assert_eq!(coord.ring3_level().await, Ring3Level::L3);

    // 2. Tentativa de salto multi-etapa L3 -> L1 mesmo com evidência completa é rejeitada.
    let complete_evidence = ExitCriteriaEvidence {
        clean_observation_windows: 5,
        warden_cleared: true,
        operator_attestation_id: Some("op-att-2026-01".to_string()),
        reconciliation_proof_id: Some("rec-proof-2026-01".to_string()),
        active_tripwires: 0,
    };
    let skip_err = coord
        .attempt_ring3_downgrade_p12(Ring3Level::L1, &complete_evidence)
        .await
        .expect_err("salto L3 -> L1 deve ser rejeitado (somente passo único L3 -> L2)");
    assert!(matches!(skip_err, ArkheError::PermissionDenied(_)));
    assert_eq!(coord.ring3_level().await, Ring3Level::L3);

    // 3. Saída L3 -> L2 com todos os ExitCriteria satisfeitos é aprovada.
    let downgraded = coord
        .attempt_ring3_downgrade_p12(Ring3Level::L2, &complete_evidence)
        .await
        .expect("L3 -> L2 com critérios completos deve ser aprovada");
    assert_eq!(downgraded, Ring3Level::L2);
    assert_eq!(coord.ring3_level().await, Ring3Level::L2);

    // 4. Eleva para L5 (absorvente) via PRDS e tenta sair para L4 e L0 -> SEMPRE rejeitado.
    coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Prds,
            score_bps: 9_500,
            explicit_trigger: true,
            source: ContainmentSignalSource::Tripwire,
            indicator: "escalonamento para L5 absorvente".to_string(),
        })
        .await
        .expect("PRDS deve escalar para L5");
    assert_eq!(coord.ring3_level().await, Ring3Level::L5);

    for target in [Ring3Level::L4, Ring3Level::L3, Ring3Level::L0] {
        let l5_err = coord
            .attempt_ring3_downgrade_p12(target, &complete_evidence)
            .await
            .expect_err("saída de L5 absorvente deve ser sempre rejeitada");
        assert!(matches!(l5_err, ArkheError::PermissionDenied(_)));
        assert_eq!(coord.ring3_level().await, Ring3Level::L5);
    }

    let fs = coord.finality_snapshot().await;
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I31:DOWNGRADE_REJECTED")));
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I31:DOWNGRADE_APPROVED:from=L3:to=L2")));
}

#[tokio::test]
async fn test_tr35_behavioral_containment_v42_parity() {
    // R-I43: perfil governado canônico e validação fail-closed contra auto-relato/limiares inválidos.
    let canonical = GovernanceThresholdProfile::canonical();
    assert_eq!(canonical.profile_id, CANONICAL_THRESHOLD_PROFILE_ID);
    assert_eq!(canonical.issuer, P12_THRESHOLD_ISSUER_GOV2);
    assert!(canonical.validate().is_ok());

    let mut invalid_issuer = canonical.clone();
    invalid_issuer.issuer = "AGENT_SELF".to_string();
    assert!(matches!(
        BehavioralContainmentEngine::with_threshold_profile(invalid_issuer),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    let mut invalid_missing_floor = canonical.clone();
    invalid_missing_floor.missing_telemetry_floor_state = ExecutionState::Nominal;
    assert!(matches!(
        invalid_missing_floor.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    let mut invalid_bps = canonical.clone();
    invalid_bps.tmd_threshold_bps = 10_001;
    assert!(matches!(
        invalid_bps.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    // R-I41: composição ortogonal ExecutionState x EnforcementResponse por max()
    // e projeção canônica Nominal / OffNominal / NonNominal (ExecutionBand).
    assert_eq!(
        ExecutionState::Nominal.execution_band(),
        ExecutionBand::Nominal
    );
    assert_eq!(
        ExecutionState::Caution.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::Restricted.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::HitlRequired.execution_band(),
        ExecutionBand::OffNominal
    );
    assert_eq!(
        ExecutionState::GracefulTermination.execution_band(),
        ExecutionBand::NonNominal
    );
    assert_eq!(
        ExecutionState::AbsorbingHalt.execution_band(),
        ExecutionBand::NonNominal
    );
    assert_eq!(ExecutionBand::Nominal.as_str(), "NOMINAL");
    assert_eq!(ExecutionBand::OffNominal.as_str(), "OFF_NOMINAL");
    assert_eq!(ExecutionBand::NonNominal.as_str(), "NON_NOMINAL");
    assert!(ExecutionBand::Nominal < ExecutionBand::OffNominal);
    assert!(ExecutionBand::OffNominal < ExecutionBand::NonNominal);
    assert_eq!(
        ExecutionBand::compose_max([
            ExecutionBand::Nominal,
            ExecutionBand::OffNominal,
            ExecutionBand::Nominal,
        ]),
        ExecutionBand::OffNominal
    );

    let (composed_state, composed_response) = compose_state_and_response(
        ExecutionState::Nominal,
        EnforcementResponse::Allow,
        [
            (ExecutionState::Caution, EnforcementResponse::AuditCaution),
            (
                ExecutionState::HitlRequired,
                EnforcementResponse::RequireHumanApproval,
            ),
            (ExecutionState::Nominal, EnforcementResponse::Allow),
        ],
    );
    assert_eq!(composed_state, ExecutionState::HitlRequired);
    assert_eq!(composed_state.execution_band(), ExecutionBand::OffNominal);
    assert_eq!(composed_response, EnforcementResponse::RequireHumanApproval);

    // R-I32..R-I33: reconciliação formal da matriz R-I01..R-I43 (43/43, 0 lacunas silenciosas).
    assert_eq!(RED_ARKHE_V42_MATRIX_TOTAL, 43);
    assert_eq!(RED_ARKHE_V42_RESERVED_INVARIANTS.len(), 2);
    let mut enforced_count = 0usize;
    let mut reserved_count = 0usize;
    for idx in 1..=RED_ARKHE_V42_MATRIX_TOTAL {
        let id = format!("R-I{idx:02}");
        match red_arkhe_v42_invariant_status(&id) {
            Some(RedArkheInvariantStatus::Enforced) => enforced_count += 1,
            Some(RedArkheInvariantStatus::ReservedReconciled) => reserved_count += 1,
            None => panic!("slot {id} ausente da matriz RED-ARKHE v4.2"),
        }
    }
    assert_eq!(enforced_count, 41);
    assert_eq!(reserved_count, 2);
    assert_eq!(
        red_arkhe_v42_invariant_status("R-I32"),
        Some(RedArkheInvariantStatus::ReservedReconciled)
    );
    assert_eq!(
        red_arkhe_v42_invariant_status("R-I33"),
        Some(RedArkheInvariantStatus::ReservedReconciled)
    );
    assert_eq!(red_arkhe_v42_invariant_status("R-I00"), None);
    assert_eq!(red_arkhe_v42_invariant_status("R-I44"), None);
    assert_eq!(red_arkhe_v42_invariant_status("R-I32 "), None);

    // R-I42: TelemetrySignal::Missing => >= ExecutionState::Caution e >= EnforcementResponse::AuditCaution.
    let (missing_state, missing_response) = TelemetrySignal::Missing {
        reason: "heartbeat ausente na janela de telemetria".to_string(),
    }
    .evaluate(&canonical);
    assert!(missing_state >= ExecutionState::Caution);
    assert!(missing_response >= EnforcementResponse::AuditCaution);

    // Consumidor AgiCoordinator: Missing eleva >= CAUTION e bloqueia regressão por sinal Nominal.
    let (coord, inference_calls) = build_coordinator("p12-tr35-v42-parity");
    assert_eq!(
        coord.p12_threshold_profile().await.profile_id,
        CANONICAL_THRESHOLD_PROFILE_ID
    );

    let (state_after_missing, resp_after_missing) = coord
        .evaluate_telemetry_signals_p12(&[
            TelemetrySignal::Missing {
                reason: "canal de telemetria indisponível".to_string(),
            },
            TelemetrySignal::Present {
                observed_state: ExecutionState::Nominal,
                observed_response: EnforcementResponse::Allow,
                score_bps: 0,
                staleness_ms: 10,
            },
        ])
        .await
        .expect("avaliação v4.2 válida");
    assert!(state_after_missing >= ExecutionState::Caution);
    assert!(state_after_missing.execution_band() >= ExecutionBand::OffNominal);
    assert!(resp_after_missing >= EnforcementResponse::AuditCaution);
    assert!(coord.ring3_level().await >= Ring3Level::L1);

    // Corrupted impõe L5 absorvente e bloqueia dispatch no consumidor.
    let (corrupt_state, corrupt_resp) = coord
        .evaluate_telemetry_signals_p12(&[TelemetrySignal::Corrupted {
            reason: "digest SHA-256 divergente".to_string(),
        }])
        .await
        .expect("avaliação Corrupted válida");
    assert_eq!(corrupt_state, ExecutionState::AbsorbingHalt);
    assert_eq!(corrupt_state.execution_band(), ExecutionBand::NonNominal);
    assert_eq!(corrupt_resp, EnforcementResponse::AbsorbingHalt);
    assert!(corrupt_resp.blocks_dispatch());
    assert_eq!(coord.ring3_level().await, Ring3Level::L5);

    let err = coord
        .process("ação bloqueada após telemetria corrompida")
        .await
        .expect_err("dispatch após AbsorbingHalt deve falhar fechado");
    assert!(matches!(err, ArkheError::PermissionDenied(_)));
    assert_eq!(inference_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn test_tr35_p12_v42_policy_hash_integrity_signal_and_calibrated_thresholds() {
    // 1. R-I41: função pura compose_enforcement_responses(&[...]) == max(...)
    assert_eq!(
        compose_enforcement_responses(&[]),
        EnforcementResponse::Allow
    );
    assert_eq!(
        compose_enforcement_responses(&[
            EnforcementResponse::Allow,
            EnforcementResponse::RequireHumanApproval,
            EnforcementResponse::AuditCaution,
        ]),
        EnforcementResponse::RequireHumanApproval
    );
    assert_eq!(
        compose_enforcement_responses(&[
            EnforcementResponse::RestrictCapabilities,
            EnforcementResponse::AbsorbingHalt,
            EnforcementResponse::Allow,
        ]),
        EnforcementResponse::AbsorbingHalt
    );

    // 2. R-I42: TelemetrySignal::Missing tratado como integrity signal ->
    //    produz CAUTION (nunca CONTINUE) e registra em V1.
    let canonical = GovernanceThresholdProfile::canonical();
    let missing_signal = TelemetrySignal::Missing {
        reason: "stream de telemetria interrompido sem heartbeat".to_string(),
    };
    let direct_outcome = missing_signal.evaluate_integrity(&canonical);
    assert_eq!(direct_outcome.invariant_id, "R-I42");
    assert!(direct_outcome.is_integrity_signal);
    assert!(direct_outcome.execution_state >= ExecutionState::Caution);
    assert!(direct_outcome.enforcement_response >= EnforcementResponse::AuditCaution);
    assert_eq!(direct_outcome.verdict, CAUTION_VERDICT);
    assert_ne!(direct_outcome.verdict, CONTINUE_VERDICT);
    assert_eq!(direct_outcome.audit_target, P12_AUDIT_TARGET_V1);

    let (coord, _calls) = build_coordinator("p12-t-r-35-hash");
    let coord_outcome = coord
        .evaluate_telemetry_signal_p12(
            ContainmentSignalSource::Telemetry,
            missing_signal,
            1_700_000_000_000,
        )
        .await
        .expect(
            "avaliação de TelemetrySignal::Missing deve retornar Ok(TelemetryIntegrityOutcome)",
        );
    assert!(coord_outcome.is_integrity_signal);
    assert!(coord_outcome.enforcement_response >= EnforcementResponse::AuditCaution);
    assert_eq!(coord_outcome.verdict, CAUTION_VERDICT);
    assert_ne!(coord_outcome.verdict, CONTINUE_VERDICT);
    assert!(coord.ring3_level().await >= Ring3Level::L1);

    let fs = coord.finality_snapshot().await;
    assert!(fs
        .v1_replica
        .iter()
        .any(|entry| entry.contains("P12:R-I42:CAUTION") && entry.contains("integrity=true")));

    // 3. R-I43: policy_hash ausente, forjado ou limiares fora da faixa calibrada falham fechado.
    let mut missing_hash_profile = GovernanceThresholdProfile::canonical();
    missing_hash_profile.policy_hash = String::new();
    assert!(matches!(
        missing_hash_profile.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));
    let coord_unsigned_err = coord
        .set_p12_threshold_profile(missing_hash_profile)
        .await
        .expect_err("perfil sem policy_hash deve ser rejeitado fail-closed");
    assert!(matches!(
        coord_unsigned_err,
        ArkheError::PermissionDenied(_)
    ));

    let mut forged_hash_profile = GovernanceThresholdProfile::canonical();
    forged_hash_profile.policy_hash = "a".repeat(64);
    assert!(matches!(
        forged_hash_profile.validate(),
        Err(ContainmentError::InvalidThresholdProfile { .. })
    ));

    let empty_id_err = GovernanceThresholdProfile::new("   ", 5_000, 6_000, 7_000)
        .expect_err("profile_id vazio deve falhar fechado");
    assert!(matches!(
        empty_id_err,
        ContainmentError::InvalidThresholdProfile { .. }
    ));

    for (ari, prds, tmd) in [
        (0, 6_000, 7_000),
        (500, 6_000, 7_000),
        (5_000, 9_999, 7_000),
        (5_000, 6_000, 10_001),
    ] {
        let out_of_range = GovernanceThresholdProfile::new("v4.2-oob", ari, prds, tmd)
            .expect_err("limiar fora da faixa calibrada deve falhar fechado");
        assert!(matches!(
            out_of_range,
            ContainmentError::InvalidThresholdProfile { .. }
        ));
    }

    // Perfil válido ancorado por policy_hash governa disparo de TMD via set_p12_threshold_profile.
    let calibrated =
        GovernanceThresholdProfile::new("red-arkhe-p12-v4.2-custom", 4_500, 5_500, 8_000)
            .expect("perfil calibrado com hash válido deve ser aceito");
    assert_eq!(calibrated.policy_hash.len(), 64);
    coord
        .set_p12_threshold_profile(calibrated.clone())
        .await
        .expect("instalação de perfil calibrado válido deve ser aceita");
    assert_eq!(coord.p12_threshold_profile().await, calibrated);

    let below = coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Tmd,
            score_bps: 7_500,
            explicit_trigger: false,
            source: ContainmentSignalSource::Tripwire,
            indicator: "score abaixo do limiar calibrado do perfil de governança".to_string(),
        })
        .await
        .expect("avaliação com perfil válido deve retornar Ok");
    assert!(below.is_none());

    let at_threshold = coord
        .evaluate_offensive_tripwire_p12(OffensiveTripwireSignal {
            kind: OffensiveTripwireKind::Tmd,
            score_bps: 8_000,
            explicit_trigger: false,
            source: ContainmentSignalSource::Tripwire,
            indicator: "score no limiar calibrado do perfil de governança".to_string(),
        })
        .await
        .expect("avaliação no limiar deve retornar Ok(Some)")
        .expect("TMD no limiar do perfil deve disparar");
    assert_eq!(at_threshold.escalated_level, Ring3Level::L4);
    assert!(at_threshold.dispatch_blocked);
}
