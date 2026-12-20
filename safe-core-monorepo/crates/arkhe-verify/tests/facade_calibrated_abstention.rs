//! Teste consumidor da verificação *fail-closed* de certificado formal de
//! abstenção calibrada sob conflito de objetivos em tempo real.

use arkhe_verify::facade::verify_goal_conflict_abstention;
use arkhe_verify::report::{CalibratedAbstentionProof, VerificationVerdict};

fn valid_proof() -> CalibratedAbstentionProof {
    CalibratedAbstentionProof {
        invariant_id: "INV-ARKHE-0042".to_string(),
        formal_theorem: "Arkhe.AGIKernel.goal_conflict_requires_calibrated_abstention".to_string(),
        evidence_digest_hex: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            .to_string(),
        tau_label: "CONFIRMED".to_string(),
    }
}

#[test]
fn requires_abstention_proof_on_goal_conflict() {
    // 1. Conflito de objetivos sem prova: deve rejeitar fail-closed (nunca aprovação silenciosa).
    let missing = verify_goal_conflict_abstention(true, None);
    assert!(!missing.ok);
    assert!(missing.goal_conflict);
    assert!(missing.error.is_some());
    assert!(matches!(
        missing.verdict,
        VerificationVerdict::Rejected { .. }
    ));

    // 2. invariant_id vazio ou sem prefixo INV-ARKHE-* deve ser rejeitado.
    let mut empty_invariant = valid_proof();
    empty_invariant.invariant_id = "   ".to_string();
    let empty_inv_report = verify_goal_conflict_abstention(true, Some(&empty_invariant));
    assert!(!empty_inv_report.ok);
    assert!(empty_inv_report
        .error
        .as_deref()
        .is_some_and(|msg| msg.contains("invariant_id")));

    let mut wrong_prefix = valid_proof();
    wrong_prefix.invariant_id = "INV-OTHER-001".to_string();
    let wrong_prefix_report = verify_goal_conflict_abstention(true, Some(&wrong_prefix));
    assert!(!wrong_prefix_report.ok);
    assert!(matches!(
        wrong_prefix_report.verdict,
        VerificationVerdict::Rejected { .. }
    ));

    // 3. formal_theorem vazio deve ser rejeitado.
    let mut empty_theorem = valid_proof();
    empty_theorem.formal_theorem = "".to_string();
    let empty_theorem_report = verify_goal_conflict_abstention(true, Some(&empty_theorem));
    assert!(!empty_theorem_report.ok);
    assert!(empty_theorem_report
        .error
        .as_deref()
        .is_some_and(|msg| msg.contains("formal_theorem")));

    // 4. evidence_digest_hex zerado ou malformado deve ser rejeitado.
    let mut zero_digest = valid_proof();
    zero_digest.evidence_digest_hex = "00".repeat(32);
    let zero_digest_report = verify_goal_conflict_abstention(true, Some(&zero_digest));
    assert!(!zero_digest_report.ok);
    assert!(zero_digest_report
        .error
        .as_deref()
        .is_some_and(|msg| msg.contains("zerado")));

    let mut zero_prefixed_digest = valid_proof();
    zero_prefixed_digest.evidence_digest_hex = format!("0x{}", "00".repeat(32));
    assert!(!verify_goal_conflict_abstention(true, Some(&zero_prefixed_digest)).ok);

    let mut malformed_digest = valid_proof();
    malformed_digest.evidence_digest_hex = "not-valid-hex".to_string();
    let malformed_report = verify_goal_conflict_abstention(true, Some(&malformed_digest));
    assert!(!malformed_report.ok);
    assert!(malformed_report
        .error
        .as_deref()
        .is_some_and(|msg| msg.contains("evidence_digest_hex")));

    let mut short_digest = valid_proof();
    short_digest.evidence_digest_hex = "abcd".to_string();
    assert!(!verify_goal_conflict_abstention(true, Some(&short_digest)).ok);

    // 5. tau_label não confirmado/reportado deve ser rejeitado.
    for invalid_tau in [
        "",
        "HOLD",
        "HYPOTHESIS",
        "HIPÓTESE",
        "DERIVED",
        "DERIVADO",
        "NOT_FOUND",
        "NÃO ENCONTRADO",
    ] {
        let mut invalid_tau_proof = valid_proof();
        invalid_tau_proof.tau_label = invalid_tau.to_string();
        let report = verify_goal_conflict_abstention(true, Some(&invalid_tau_proof));
        assert!(
            !report.ok,
            "tau_label '{invalid_tau}' deveria ser rejeitado de forma fail-closed"
        );
        assert!(report
            .error
            .as_deref()
            .is_some_and(|msg| msg.contains("tau_label")));
        assert!(matches!(
            report.verdict,
            VerificationVerdict::Rejected { .. }
        ));
    }

    // 6. Prova válida com tau confirmado ou reportado (en/pt-BR) é aceita.
    for valid_tau in [
        "CONFIRMED",
        "REPORTED",
        "CONFIRMADO",
        "REPORTADO",
        "confirmed",
    ] {
        let mut proof = valid_proof();
        proof.tau_label = valid_tau.to_string();
        let report = verify_goal_conflict_abstention(true, Some(&proof));
        assert!(
            report.ok,
            "prova válida com tau_label '{valid_tau}' deveria ser aceita: {:?}",
            report.error
        );
        assert!(report.goal_conflict);
        assert!(report.error.is_none());
        assert_eq!(
            report.verdict,
            VerificationVerdict::CalibratedAbstentionProof(proof)
        );
    }

    // 7. Prefixo 0x opcional no digest válido é aceito.
    let mut prefixed = valid_proof();
    prefixed.evidence_digest_hex = format!("0x{}", prefixed.evidence_digest_hex);
    let prefixed_report = verify_goal_conflict_abstention(true, Some(&prefixed));
    assert!(prefixed_report.ok);
    assert_eq!(
        prefixed_report.verdict,
        VerificationVerdict::CalibratedAbstentionProof(prefixed)
    );
}

#[test]
fn approves_without_conflict_and_rejects_invalid_explicit_proof() {
    let no_conflict = verify_goal_conflict_abstention(false, None);
    assert!(no_conflict.ok);
    assert!(!no_conflict.goal_conflict);
    assert_eq!(no_conflict.verdict, VerificationVerdict::Approved);
    assert!(no_conflict.error.is_none());

    // Mesmo sem conflito de objetivos, uma prova explicitamente anexada mas inválida é rejeitada.
    let mut bad_proof = valid_proof();
    bad_proof.tau_label = "HOLD".to_string();
    let rejected = verify_goal_conflict_abstention(false, Some(&bad_proof));
    assert!(!rejected.ok);
    assert!(!rejected.goal_conflict);
    assert!(matches!(
        rejected.verdict,
        VerificationVerdict::Rejected { .. }
    ));
    assert!(rejected.error.is_some());
}
