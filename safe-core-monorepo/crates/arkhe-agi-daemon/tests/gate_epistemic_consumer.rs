//! Testes de contrato no crate consumidor (`arkhe-agi-daemon`) para o acoplamento
//! fail-closed de `τ` e `HumanBoundary` em `arkhe-orchestrator-gate`.
//!
//! Guardrail "Se eu deletar isto, qual teste falha?":
//! - Se o check de `τ` (`LabeledClaim` / `evaluate_epistemic_tau`) ou a consulta à
//!   `HumanBoundary` forem removidos ou virarem no-op no gate, os controles negativos
//!   deste consumidor falham imediatamente ao permitir execução indevida ou ao omitir
//!   metadados canônicos no recibo `ML-DSA-65`.

use arkhe_core::canonical_receipt::SignedCanonicalReceipt;
use arkhe_epistemic::{
    BoundaryDecision, ConsentScope, EpistemicError, EvidenceKind, EvidenceRef, FixedClock,
    HumanBoundary, ImpactLevel, ImputationPoint, LabeledClaim, OperatorId, RawClaim,
    StrictConsentBoundary, Tau,
};
use arkhe_orchestrator_gate::{
    sign_decision_receipt, verify_decision_receipt, BoundaryOutcome, EpistemicBoundaryInput,
    GateAudit, GateDecision, GateDecisionReceiptPayload, GateVerdict, RecordError, RejectReason,
};
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey};

const VALID_SHA256: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// Executor mínimo no consumidor `arkhe-agi-daemon`: só incrementa `executed_actions`
/// e emite recibo canônico `ML-DSA-65` se `GateAudit::try_record` autorizar.
fn execute_gated_daemon_action<B: HumanBoundary>(
    audit: &mut GateAudit<FixedClock>,
    boundary: &mut B,
    signing_key: &MlDsa65PrivateKey,
    executed_actions: &mut u64,
    window_id: u64,
    epistemic: EpistemicBoundaryInput,
) -> Result<SignedCanonicalReceipt<GateDecisionReceiptPayload>, RecordError> {
    let evaluation = audit.try_record(
        window_id,
        GateVerdict::Verified,
        [0.9517, 1.0, 0.96],
        epistemic,
        boundary,
    )?;
    assert_eq!(evaluation.decision, GateDecision::Allow);
    *executed_actions += 1;
    Ok(sign_decision_receipt(&evaluation, signing_key)
        .expect("recibo canônico de decisão aprovada deve assinar"))
}

struct EscalatingOperatorBoundary;

impl HumanBoundary for EscalatingOperatorBoundary {
    type Error = EpistemicError;

    fn request_consent(
        &mut self,
        _operator: &OperatorId,
        _claim: &LabeledClaim,
        point: &ImputationPoint,
        _scope: &ConsentScope,
        now: u64,
    ) -> Result<BoundaryDecision, Self::Error> {
        Ok(BoundaryDecision::Escalated {
            imputation: point.clone(),
            reason: "aguardando comitê de segurança humano".to_string(),
            decided_at: now,
        })
    }

    fn impute(
        &mut self,
        _operator: &OperatorId,
        _point: &ImputationPoint,
        _now: u64,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[test]
fn daemon_consumer_executa_acao_somente_com_tau_confirmado_human_boundary_e_recibo_mldsa65() {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x44u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut boundary = StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    let ev = EvidenceRef::new(
        "artifact://arkhe-agi-daemon/attestation.json",
        VALID_SHA256,
        1_700_000_150,
        EvidenceKind::AuditRecord,
    )
    .unwrap();
    let claim = RawClaim::new("ação do daemon verificada e atestada")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    let input = EpistemicBoundaryInput {
        claim,
        operator: OperatorId::new("op:daemon-lead").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-exec-1",
            "arkhe-agi-daemon",
            "execução confinada pós-atestação",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::Critical,
        )
        .unwrap(),
    };

    let receipt = execute_gated_daemon_action(
        &mut audit,
        &mut boundary,
        &sk,
        &mut executed_actions,
        10,
        input,
    )
    .expect("ação com Tau::Confirmado e HumanBoundary aprovada deve executar");

    assert_eq!(executed_actions, 1);
    assert_eq!(audit.ledger().entries().len(), 1);
    assert_eq!(audit.epistemic_log().len(), 1);
    assert_eq!(boundary.imputations().len(), 1);

    verify_decision_receipt(&receipt, &pk.to_bytes()).expect("recibo ML-DSA-65 válido");
    assert_eq!(receipt.payload.tau, Tau::Confirmado);
    assert_eq!(receipt.payload.boundary_outcome, BoundaryOutcome::Approved);
    assert_eq!(receipt.payload.operator_id, "op:daemon-lead");
    assert_eq!(receipt.payload.audit_seq, Some(0));
}

#[test]
fn daemon_consumer_bloqueia_execucao_se_tau_for_hipotese_ou_nao_encontrado_controle_negativo() {
    let (_pk, sk) = keygen_ml_dsa_65_from_seed(&[0x45u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut boundary = StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    for claim in [
        RawClaim::new("hipótese não comprovada")
            .unwrap()
            .hypothesize(),
        RawClaim::new("sem evidência encontrada")
            .unwrap()
            .mark_not_found(),
    ] {
        let input = EpistemicBoundaryInput {
            claim,
            operator: OperatorId::new("op:daemon-lead").unwrap(),
            imputation: ImputationPoint::new(
                "ip-daemon-neg-tau",
                "arkhe-agi-daemon",
                "controle negativo τ",
            )
            .unwrap(),
            scope: ConsentScope::new(
                "execute_intent",
                "aavm:sandbox-01",
                1_700_000_900,
                ImpactLevel::Low,
            )
            .unwrap(),
        };

        let err = execute_gated_daemon_action(
            &mut audit,
            &mut boundary,
            &sk,
            &mut executed_actions,
            11,
            input,
        )
        .unwrap_err();
        assert_eq!(
            err,
            RecordError::Gate(RejectReason::EpistemicTauInsufficient)
        );
    }

    assert_eq!(
        executed_actions, 0,
        "nenhuma ação pode executar sem disciplina τ satisfeita"
    );
    assert!(audit.ledger().entries().is_empty());
    assert!(audit.epistemic_log().is_empty());
    assert!(boundary.imputations().is_empty());
}

#[test]
fn daemon_consumer_bloqueia_execucao_quando_human_boundary_nega_ou_escalona_controle_negativo() {
    let (_pk, sk) = keygen_ml_dsa_65_from_seed(&[0x46u8; 32]);
    let mut audit = GateAudit::with_clock(FixedClock::new(1_700_000_200));
    let mut strict_boundary =
        StrictConsentBoundary::new(vec![OperatorId::new("op:daemon-lead").unwrap()]);
    let mut executed_actions = 0u64;

    let ev = EvidenceRef::new(
        "artifact://arkhe-agi-daemon/attestation.json",
        VALID_SHA256,
        1_700_000_150,
        EvidenceKind::FormalProof,
    )
    .unwrap();
    let claim = RawClaim::new("ação confirmada mas sem consentimento")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    // Negação por operador não autorizado.
    let denied_input = EpistemicBoundaryInput {
        claim: claim.clone(),
        operator: OperatorId::new("op:nao-autorizado").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-neg-hb",
            "arkhe-agi-daemon",
            "controle negativo HumanBoundary",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::High,
        )
        .unwrap(),
    };
    let err_denied = execute_gated_daemon_action(
        &mut audit,
        &mut strict_boundary,
        &sk,
        &mut executed_actions,
        12,
        denied_input,
    )
    .unwrap_err();
    assert_eq!(
        err_denied,
        RecordError::Gate(RejectReason::HumanBoundaryDenied)
    );

    // Escalonamento pendente deve bloquear fail-closed.
    let mut escalating_boundary = EscalatingOperatorBoundary;
    let esc_input = EpistemicBoundaryInput {
        claim,
        operator: OperatorId::new("op:daemon-lead").unwrap(),
        imputation: ImputationPoint::new(
            "ip-daemon-esc-hb",
            "arkhe-agi-daemon",
            "controle negativo escalonamento",
        )
        .unwrap(),
        scope: ConsentScope::new(
            "execute_intent",
            "aavm:sandbox-01",
            1_700_000_900,
            ImpactLevel::Critical,
        )
        .unwrap(),
    };
    let err_esc = execute_gated_daemon_action(
        &mut audit,
        &mut escalating_boundary,
        &sk,
        &mut executed_actions,
        13,
        esc_input,
    )
    .unwrap_err();
    assert_eq!(
        err_esc,
        RecordError::Gate(RejectReason::HumanBoundaryEscalated)
    );

    assert_eq!(
        executed_actions, 0,
        "nenhuma ação pode executar quando HumanBoundary nega ou escalona"
    );
    assert!(audit.ledger().entries().is_empty());
    assert!(audit.epistemic_log().is_empty());
    assert!(strict_boundary.imputations().is_empty());
}
