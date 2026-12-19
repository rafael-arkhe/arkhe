use arkhe_epistemic::{
    a, verify_a_neq_p3_minus_p2, AuditLog, BoundaryDecision, BoundaryError, ConsentScope,
    EpistemicError, EvidenceKind, EvidenceRef, FixedClock, HumanBoundary, ImpactLevel,
    ImputationPoint, LabeledClaim, OperatorId, RawClaim, StrictConsentBoundary, Tau,
};

const SAMPLE_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn test_a051193() {
    assert_eq!(a(1), num_bigint::BigUint::from(2u32));
    assert_eq!(a(2), num_bigint::BigUint::from(5u32));
    assert_eq!(a(3), num_bigint::BigUint::from(10u32));
}

#[test]
fn test_verify_a_neq_p3_minus_p2() {
    for p in [3u64, 5, 7, 11, 13, 17, 19] {
        assert!(verify_a_neq_p3_minus_p2(p), "falhou para p={}", p);
    }
}

#[test]
fn test_non_prime_returns_false() {
    assert!(!verify_a_neq_p3_minus_p2(4));
    assert!(!verify_a_neq_p3_minus_p2(1));
}

#[test]
fn test_tau_five_labels_and_typestate_transitions() {
    let ev = EvidenceRef::new(
        "file://arkhe-epistemic/tests/epistemic_test.rs",
        SAMPLE_SHA256,
        1_700_000_010,
        EvidenceKind::TestLog,
    )
    .expect("evidência válida");

    let confirmed: LabeledClaim = RawClaim::new("a(3) != 3^3 - 3^2")
        .unwrap()
        .confirm(vec![ev.clone()])
        .unwrap();
    let reported = RawClaim::new("relato externo")
        .unwrap()
        .report(vec![ev.clone()])
        .unwrap();
    let derived = RawClaim::new("derivado por aritmética")
        .unwrap()
        .derive(vec![ev])
        .unwrap();
    let hypothesis = RawClaim::new("limiar candidato").unwrap().hypothesize();
    let not_found = RawClaim::new("substrato ausente").unwrap().mark_not_found();

    assert_eq!(confirmed.tau(), Tau::Confirmado);
    assert_eq!(reported.tau(), Tau::Reportado);
    assert_eq!(derived.tau(), Tau::Derivado);
    assert_eq!(hypothesis.tau(), Tau::Hipotese);
    assert_eq!(not_found.tau(), Tau::NaoEncontrado);

    // Paridade canônica de rótulos τ com arkhe-cognition-bridge e arkhe-metacognition.
    assert_eq!(Tau::Confirmado.as_str(), "CONFIRMADO");
    assert_eq!(Tau::Reportado.as_str(), "REPORTADO");
    assert_eq!(Tau::Derivado.as_str(), "DERIVADO");
    assert_eq!(Tau::Hipotese.as_str(), "HIPÓTESE");
    assert_eq!(Tau::NaoEncontrado.as_str(), "NÃO ENCONTRADO");

    assert_eq!(
        serde_json::to_string(&Tau::Confirmado).unwrap(),
        "\"CONFIRMADO\""
    );
    assert_eq!(
        serde_json::to_string(&Tau::Reportado).unwrap(),
        "\"REPORTADO\""
    );
    assert_eq!(
        serde_json::to_string(&Tau::Derivado).unwrap(),
        "\"DERIVADO\""
    );
    assert_eq!(
        serde_json::to_string(&Tau::Hipotese).unwrap(),
        "\"HIPÓTESE\""
    );
    assert_eq!(
        serde_json::to_string(&Tau::NaoEncontrado).unwrap(),
        "\"NÃO ENCONTRADO\""
    );

    // Compatibilidade de desserialização com aliases ASCII legados.
    assert_eq!(
        serde_json::from_str::<Tau>("\"HIPOTESE\"").unwrap(),
        Tau::Hipotese
    );
    assert_eq!(
        serde_json::from_str::<Tau>("\"NAO_ENCONTRADO\"").unwrap(),
        Tau::NaoEncontrado
    );
    assert_eq!(
        serde_json::from_str::<Tau>("\"HIPÓTESE\"").unwrap(),
        Tau::Hipotese
    );
    assert_eq!(
        serde_json::from_str::<Tau>("\"NÃO ENCONTRADO\"").unwrap(),
        Tau::NaoEncontrado
    );
}

#[test]
fn test_audit_log_deterministic_clock_and_human_boundary_flow() {
    let op = OperatorId::new("op:auditor-1").unwrap();
    let point =
        ImputationPoint::new("ip-epistemic-01", "arkhe-epistemic", "aprovar alegação").unwrap();
    let scope =
        ConsentScope::new("registrar_auditoria", "audit_log", 2_000, ImpactLevel::High).unwrap();
    let mut boundary = StrictConsentBoundary::new(vec![op.clone()]);

    let ev = EvidenceRef::new(
        "artifact://arkhe/proof.json",
        SAMPLE_SHA256,
        1_500,
        EvidenceKind::FormalProof,
    )
    .unwrap();
    let claim = RawClaim::new("teorema A051193 verificado")
        .unwrap()
        .confirm(vec![ev])
        .unwrap();

    let mut log_a = AuditLog::new(FixedClock::new(1_600));
    let mut log_b = AuditLog::new(FixedClock::new(1_600));

    let decision = boundary
        .request_consent(&op, &claim, &point, &scope, 1_600)
        .unwrap();
    assert!(matches!(
        decision,
        BoundaryDecision::Approved {
            decided_at: 1_600,
            ..
        }
    ));

    log_a
        .append_with_imputation(claim.clone(), op.clone(), point.clone())
        .unwrap();
    log_b.append_with_imputation(claim, op, point).unwrap();

    // Determinismo estrito: mesmo relógio injetado => entradas idênticas bit-a-bit.
    assert_eq!(log_a.entries(), log_b.entries());
    assert_eq!(log_a.entries()[0].recorded_at, 1_600);
}

#[test]
fn test_negative_control_invalid_evidence_and_non_monotonic_clock_rejected() {
    let forged_ev = EvidenceRef {
        uri: String::from("artifact://forged"),
        sha256: String::from("not-a-valid-sha256"),
        retrieved_at: 10,
        kind: EvidenceKind::TestLog,
    };
    let err = RawClaim::new("alegação forjada")
        .unwrap()
        .confirm(vec![forged_ev])
        .unwrap_err();
    assert!(matches!(err, EpistemicError::InvalidSha256(_)));

    let mut log = AuditLog::new(FixedClock::new(500));
    log.append(RawClaim::new("c1").unwrap().hypothesize())
        .unwrap();
    log.clock_mut().set(499);
    assert!(matches!(
        log.append(RawClaim::new("c2").unwrap().hypothesize()),
        Err(EpistemicError::NonMonotonicClock {
            previous: 500,
            observed: 499
        })
    ));
}

#[test]
fn test_human_boundary_fail_closed_impute_serde_and_low_medium_tau() {
    let op_ok = OperatorId::new("op:auditor-1").unwrap();
    let op_bad = OperatorId::new("op:intruso").unwrap();
    let point =
        ImputationPoint::new("ip-fail-closed", "arkhe-epistemic", "validar fronteira").unwrap();
    let mut boundary = StrictConsentBoundary::new(vec![op_ok.clone()]);

    assert_eq!(
        boundary.impute(&op_bad, &point, 1_000).unwrap_err(),
        BoundaryError::UnauthorizedOperator
    );
    assert!(boundary.imputations().is_empty());

    assert!(serde_json::from_str::<OperatorId>(r#""   ""#).is_err());
    assert!(serde_json::from_str::<ImputationPoint>(
        r#"{"point_id":"","domain":"arkhe-epistemic","rationale":"motivo"}"#
    )
    .is_err());
    assert!(serde_json::from_str::<ConsentScope>(
        r#"{"action":"  ","resource":"audit_log","expires_at":2000,"max_impact":"Low"}"#
    )
    .is_err());

    let hyp = RawClaim::new("hipótese não confirmada")
        .unwrap()
        .hypothesize();
    let not_found = RawClaim::new("sem evidência").unwrap().mark_not_found();
    for impact in [ImpactLevel::Low, ImpactLevel::Medium] {
        let scope = ConsentScope::new("executar", "audit_log", 2_000, impact).unwrap();
        for claim in [&hyp, &not_found] {
            let decision = boundary
                .request_consent(&op_ok, claim, &point, &scope, 1_500)
                .unwrap();
            assert!(!decision.is_approved());
            assert!(matches!(decision, BoundaryDecision::Escalated { .. }));
        }
    }
    assert!(boundary.imputations().is_empty());
}
