//! Testes de integração para deliberação plural por *bridging* (Domínio 7 — P-04).

use arkhe_reputation::{
    BridgingError, BridgingEvaluator, BridgingPolicy, OpinionGroup, Proposal, ReputationMatrix,
    ReputationScore, Voter,
};

fn build_matrix_with_two_groups() -> (ReputationMatrix, Vec<OpinionGroup>) {
    let mut matrix = ReputationMatrix::new();
    let mut group_a_members = Vec::new();
    let mut group_b_members = Vec::new();

    // Grupo A: 7 votantes (70% do eleitorado).
    for i in 0..7 {
        let id = format!("grupo-a-{i}");
        matrix.add_voter(ReputationScore::evaluate(&id, 0.9, 0.9, 0.9, 1.0, 0.0));
        group_a_members.push(id);
    }
    // Grupo B: 3 votantes (30% do eleitorado).
    for i in 0..3 {
        let id = format!("grupo-b-{i}");
        matrix.add_voter(ReputationScore::evaluate(&id, 0.9, 0.9, 0.9, 1.0, 0.0));
        group_b_members.push(id);
    }

    let groups = vec![
        OpinionGroup::new("cluster-a", "Bloco Majoritário A", group_a_members),
        OpinionGroup::new("cluster-b", "Bloco Minoritário B", group_b_members),
    ];

    (matrix, groups)
}

/// Guardrail #1 (P-04):
/// Prova que uma proposta com 70% de apoio concentrado em um único grupo é rejeitada
/// pelo critério de *bridging*, enquanto uma proposta com apoio transversal passa
/// preservando explicitamente o dissenso minoritário em `dissenting_groups`.
#[test]
fn polarizing_majority_fails_bridging_while_cross_group_statement_passes_and_preserves_dissent() {
    let (mut matrix, groups) = build_matrix_with_two_groups();
    let policy = BridgingPolicy::default();

    matrix.add_proposal(Proposal {
        id: "P-POLARIZADA".into(),
        description: "Proposta apoiada apenas pelo bloco de 70%".into(),
        expected_gain: 0.75,
    });
    matrix.add_proposal(Proposal {
        id: "P-TRANSVERSAL".into(),
        description: "Proposta com apoio transversal entre blocos e dissenso minoritário".into(),
        expected_gain: 0.85,
    });

    // P-POLARIZADA: 100% do Grupo A (7/10 = 70%) vota SIM; 100% do Grupo B (3/10 = 30%) vota NÃO.
    for i in 0..7 {
        matrix
            .vote(
                "P-POLARIZADA",
                Voter {
                    id: format!("grupo-a-{i}"),
                    reputation: 90.0,
                    support: true,
                    confidence: 1.0,
                },
            )
            .unwrap();
    }
    for i in 0..3 {
        matrix
            .vote(
                "P-POLARIZADA",
                Voter {
                    id: format!("grupo-b-{i}"),
                    reputation: 90.0,
                    support: false,
                    confidence: 1.0,
                },
            )
            .unwrap();
    }

    // P-TRANSVERSAL: Grupo A tem 5/7 SIM (2 dissidentes); Grupo B tem 2/3 SIM (1 dissidente).
    for i in 0..7 {
        matrix
            .vote(
                "P-TRANSVERSAL",
                Voter {
                    id: format!("grupo-a-{i}"),
                    reputation: 90.0,
                    support: i < 5,
                    confidence: 1.0,
                },
            )
            .unwrap();
    }
    for i in 0..3 {
        matrix
            .vote(
                "P-TRANSVERSAL",
                Voter {
                    id: format!("grupo-b-{i}"),
                    reputation: 90.0,
                    support: i < 2,
                    confidence: 1.0,
                },
            )
            .unwrap();
    }

    // Contraste: na governança majoritária simples, P-POLARIZADA teria 70% e passaria.
    let overall_polar = matrix.expected_support("P-POLARIZADA");
    assert!(
        (overall_polar - 0.7).abs() < 1e-9,
        "apoio global da proposta polarizada deve ser 70%, obtido {overall_polar}"
    );

    // Pelo critério P-04 de bridging, P-POLARIZADA deve ser REJEITADA (min_g support_g = 0.0).
    let polar_outcome = matrix
        .evaluate_bridging("P-POLARIZADA", &groups, &policy)
        .unwrap();
    assert!(polar_outcome.table_live);
    assert!(
        !polar_outcome.approved,
        "maioria polarizada de 70% em grupo único deve falhar no critério de bridging"
    );
    assert!(
        polar_outcome.bridging_score < 1e-9,
        "bridging_score deve ser 0.0 quando um grupo rejeita integralmente, obtido {}",
        polar_outcome.bridging_score
    );
    assert_eq!(polar_outcome.dissenting_groups.len(), 1);
    assert_eq!(polar_outcome.dissenting_groups[0].group_id, "cluster-b");
    assert_eq!(
        polar_outcome.dissenting_groups[0].dissenting_voter_ids,
        vec!["grupo-b-0", "grupo-b-1", "grupo-b-2"]
    );
    assert!(polar_outcome.dissenting_groups[0].minority_preserved);

    // P-TRANSVERSAL tem apoio >= 0.5 em ambos os grupos (5/7 ≈ 0.714 e 2/3 ≈ 0.667) -> PASSA.
    // Critério alinhado com `governance.rs`: média geométrica sqrt((5/7) * (2/3)) ≈ 0.69006556.
    let cross_outcome = matrix
        .evaluate_bridging("P-TRANSVERSAL", &groups, &policy)
        .unwrap();
    let expected_geom = ((5.0_f64 / 7.0) * (2.0_f64 / 3.0)).sqrt();
    assert!(cross_outcome.table_live);
    assert!(
        cross_outcome.approved,
        "proposta com apoio transversal entre grupos distintos deve passar"
    );
    assert!(
        (cross_outcome.bridging_score - expected_geom).abs() < 1e-9,
        "bridging_score geométrico esperado {expected_geom}, obtido {}",
        cross_outcome.bridging_score
    );

    // Paridade direta com `ReputationMatrix::compute_bridging_metrics` (`governance.rs`).
    for group in &groups {
        for member in &group.member_ids {
            matrix.assign_voter_group(member, &group.id).unwrap();
        }
    }
    let gov_metrics = matrix.compute_bridging_metrics("P-TRANSVERSAL").unwrap();
    let expected_bps = (cross_outcome.bridging_score * 10_000.0).round() as u16;
    assert_eq!(
        gov_metrics.bridging_score_bps, expected_bps,
        "bridging.rs e governance.rs devem produzir o mesmo bridging_score_bps"
    );
    // Consenso NÃO apaga dissenso: ambos os grupos com votantes contrários permanecem registrados.
    assert_eq!(
        cross_outcome.dissenting_groups.len(),
        2,
        "dissenso minoritário de ambos os grupos deve ser preservado"
    );
    assert_eq!(cross_outcome.dissenting_groups[0].group_id, "cluster-a");
    assert_eq!(
        cross_outcome.dissenting_groups[0].dissenting_voter_ids,
        vec!["grupo-a-5", "grupo-a-6"]
    );
    assert!(cross_outcome.dissenting_groups[0].minority_preserved);
    assert_eq!(cross_outcome.dissenting_groups[1].group_id, "cluster-b");
    assert_eq!(
        cross_outcome.dissenting_groups[1].dissenting_voter_ids,
        vec!["grupo-b-2"]
    );
    assert!(cross_outcome.dissenting_groups[1].minority_preserved);
}

#[test]
fn single_group_and_overlapping_voters_fail_closed() {
    let (mut matrix, groups) = build_matrix_with_two_groups();
    let policy = BridgingPolicy::default();
    matrix.add_proposal(Proposal {
        id: "P-CHECK".into(),
        description: "validação estrutural de partição".into(),
        expected_gain: 0.5,
    });

    // Apenas 1 grupo deve falhar com InsufficientGroups.
    let err_single = matrix.evaluate_bridging("P-CHECK", &groups[..1], &policy);
    assert_eq!(
        err_single,
        Err(BridgingError::InsufficientGroups {
            required: 2,
            found: 1,
        })
    );

    // Sobreposição de votante em dois grupos distintos (tentativa Sybil de duplicar voto entre clusters).
    let overlapping = vec![
        OpinionGroup::new(
            "cluster-a",
            "A",
            vec!["grupo-a-0".into(), "grupo-b-0".into()],
        ),
        OpinionGroup::new(
            "cluster-b",
            "B",
            vec!["grupo-b-0".into(), "grupo-b-1".into()],
        ),
    ];
    let err_overlap = matrix.evaluate_bridging("P-CHECK", &overlapping, &policy);
    assert_eq!(
        err_overlap,
        Err(BridgingError::OverlappingVoter {
            voter_id: "grupo-b-0".into(),
            first_group: "cluster-a".into(),
            second_group: "cluster-b".into(),
        })
    );
}

#[test]
fn invalid_policy_and_low_phi_table_fail_closed() {
    let mut matrix = ReputationMatrix::new();
    // Votantes com φ_C abaixo de 0.577350 (mesa não viva).
    matrix.add_voter(ReputationScore::evaluate("v1", 0.1, 0.1, 0.1, 0.0, 0.0));
    matrix.add_voter(ReputationScore::evaluate("v2", 0.1, 0.1, 0.1, 0.0, 0.0));
    matrix.add_proposal(Proposal {
        id: "P-LOW-PHI".into(),
        description: "mesa sem coerência constitucional".into(),
        expected_gain: 0.9,
    });
    for id in ["v1", "v2"] {
        matrix
            .vote(
                "P-LOW-PHI",
                Voter {
                    id: id.into(),
                    reputation: 50.0,
                    support: true,
                    confidence: 1.0,
                },
            )
            .unwrap();
    }
    let groups = vec![
        OpinionGroup::new("g1", "Grupo 1", vec!["v1".into()]),
        OpinionGroup::new("g2", "Grupo 2", vec!["v2".into()]),
    ];

    // Política com min_distinct_groups < 2 deve ser rejeitada.
    let bad_policy = BridgingPolicy {
        min_distinct_groups: 1,
        ..BridgingPolicy::default()
    };
    assert!(matches!(
        matrix.evaluate_bridging("P-LOW-PHI", &groups, &bad_policy),
        Err(BridgingError::InvalidPolicy(_))
    ));

    // Mesa com φ_C insuficiente não aprova mesmo com bridging_score == 1.0.
    let outcome = matrix
        .evaluate_bridging("P-LOW-PHI", &groups, &BridgingPolicy::default())
        .unwrap();
    assert!(!outcome.table_live);
    assert!(!outcome.approved);
    assert!((outcome.bridging_score - 1.0).abs() < 1e-9);
}
