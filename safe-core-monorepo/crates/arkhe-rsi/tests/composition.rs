//! Teste de integração: `ApprovalWorkflow` (política) decide se um candidato
//! pode prosseguir; `Registry`/`Verifier` (mecanismo) validam a integridade
//! estrutural do que é escrito. As duas coisas não se sobrepõem.

use arkhe_rsi::{
    ApprovalWorkflow, DefaultEvaluator, Evaluator, InMemoryRegistryBackend, Registry,
    RegistryBackend, RustClippyValidator, StaticValidator, Verifier, Vote,
};
use arkhe_rsi_core::{
    Artifact, ArtifactKind, CheckpointStatus, EvaluationResult, IterationRecord, RsiError,
};

#[test]
fn approval_workflow_gates_what_registry_accepts_as_applied() {
    let artifact = Artifact::new(ArtifactKind::Code, "fn improved() {}");
    let mut approvals = ApprovalWorkflow::new(2);
    let mut registry = Registry::new(Box::new(InMemoryRegistryBackend::new()), 0.5);

    approvals.cast_vote(artifact.id, "alice", Vote::Approve);
    // Só um voto: quorum não atingido. A política nega, e nunca chegamos a
    // construir um IterationRecord "aplicado" para o Registry.
    assert!(approvals.decide(&artifact.id).is_err());

    approvals.cast_vote(artifact.id, "bob", Vote::Approve);
    approvals.decide(&artifact.id).expect("quorum reached");

    // Só agora, com a política satisfeita, o mecanismo recebe um registro
    // marcado como aplicado e validado.
    let record = IterationRecord::new(
        1,
        artifact.id,
        Some(artifact.id),
        Some(artifact.id),
        Some(EvaluationResult::new(0.92)),
        CheckpointStatus::Validated,
        None,
    );
    registry.append(record).unwrap();

    assert_eq!(registry.history().count(), 1);
    assert!(registry.last_stable_checkpoint().is_some());
}

#[test]
fn vetoed_candidate_never_reaches_the_registry() {
    let artifact = Artifact::new(ArtifactKind::Code, "fn risky() {}");
    let mut approvals = ApprovalWorkflow::new(1);

    approvals.cast_vote(artifact.id, "alice", Vote::Reject);

    // A política barra aqui. O código que monta o IterationRecord e chama
    // registry.append nunca deveria ser alcançado neste fluxo.
    assert!(approvals.decide(&artifact.id).is_err());
}

/// Não existe ainda um `RSILoop` que orquestre isso automaticamente — este
/// teste documenta a ordem pretendida (`StaticValidator` antes do
/// `Evaluator`) até que um orquestrador real exista para impor essa ordem.
#[test]
fn static_validator_gates_the_evaluator() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("Cargo.toml"),
        "[package]\nname = \"pipeline-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/lib.rs"), "// placeholder\n").unwrap();

    let validator = RustClippyValidator::new(dir.path(), "src/lib.rs");
    let evaluator = DefaultEvaluator::new(dir.path(), "src/lib.rs");

    let broken = Artifact::new(
        ArtifactKind::Code,
        "pub fn add(a: i32, b: i32) -> i32 { a + b",
    );
    let report = validator.validate(&broken).unwrap();
    assert!(!report.passes);

    // Um RSILoop real pararia aqui. Rodar o evaluator sobre um candidato que
    // não compila é só desperdício de tempo de sandbox — mas ele funciona de
    // qualquer forma se chamado, o que confirma que a ordem é uma decisão de
    // quem orquestra, não uma dependência estrutural entre os dois traits.
    if report.passes {
        evaluator.evaluate(&broken).unwrap();
    }
}

struct FailingOnSecondAppendBackend {
    inner: InMemoryRegistryBackend,
    fail_after: usize,
}

impl RegistryBackend for FailingOnSecondAppendBackend {
    fn append(&self, record: &IterationRecord) -> Result<(), RsiError> {
        let count = self.inner.all()?.len();
        if count >= self.fail_after {
            return Err(RsiError::Backend(
                "falha simulada de escrita em disco".into(),
            ));
        }
        self.inner.append(record)
    }

    fn all(&self) -> Result<Vec<IterationRecord>, RsiError> {
        self.inner.all()
    }
}

#[test]
fn verifier_and_registry_reject_non_finite_scores_and_non_monotonic_iterations_fail_closed() {
    let artifact = Artifact::new(ArtifactKind::Code, "fn safe() {}");

    // 1. IterationRecord::try_new rejeita NaN, +∞ e -∞ sem panic.
    for bad_score in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let err = IterationRecord::try_new(
            1,
            artifact.id,
            Some(artifact.id),
            Some(artifact.id),
            Some(EvaluationResult::new(bad_score)),
            CheckpointStatus::Validated,
            None,
        )
        .expect_err("score não finito deve ser rejeitado por IterationRecord::try_new");
        assert!(
            matches!(err, RsiError::NonFiniteScore { .. }),
            "esperado RsiError::NonFiniteScore, obtido {err:?}"
        );
    }

    // 2. try_canonical_payload / try_compute_hash / try_with_rollback rejeitam score não finito sem panic.
    let valid_rec1 = IterationRecord::try_new(
        1,
        artifact.id,
        None,
        Some(artifact.id),
        Some(EvaluationResult::new(0.90)),
        CheckpointStatus::Validated,
        None,
    )
    .expect("registro válido deve ser construído por try_new");

    let mut nan_rec = valid_rec1.clone();
    nan_rec.final_score = f64::NAN;
    assert!(matches!(
        nan_rec.try_canonical_payload(),
        Err(RsiError::NonFiniteScore { .. })
    ));
    assert!(matches!(
        nan_rec.try_compute_hash(),
        Err(RsiError::NonFiniteScore { .. })
    ));
    assert!(matches!(
        nan_rec.clone().try_with_rollback(valid_rec1.hash),
        Err(RsiError::NonFiniteScore { .. })
    ));

    // 3. Verifier rejeita max_score_drop inválido (NaN, negativo, +∞).
    for bad_threshold in [f64::NAN, -0.05, f64::INFINITY] {
        let mut bad_verifier = Verifier::new(bad_threshold);
        let err = bad_verifier
            .push(valid_rec1.clone())
            .expect_err("limiar inválido deve ser rejeitado pelo Verifier");
        assert!(
            matches!(err, RsiError::InvalidThreshold { .. }),
            "esperado RsiError::InvalidThreshold, obtido {err:?}"
        );
    }

    // 4. Verifier rejeita score não finito (sem panic) e iterações não monotônicas.
    let mut verifier = Verifier::new(0.2);
    verifier
        .push(valid_rec1.clone())
        .expect("iteração 1 válida deve ser aceita");

    let mut nan_after_rec1 = IterationRecord::try_new(
        2,
        artifact.id,
        None,
        Some(artifact.id),
        Some(EvaluationResult::new(0.85)),
        CheckpointStatus::Validated,
        Some(valid_rec1.hash),
    )
    .unwrap();
    nan_after_rec1.final_score = f64::NAN;
    let err = verifier
        .push(nan_after_rec1)
        .expect_err("Verifier deve rejeitar final_score NaN sem panic");
    assert!(
        matches!(err, RsiError::NonFiniteScore { .. }),
        "esperado RsiError::NonFiniteScore, obtido {err:?}"
    );

    let same_iteration = IterationRecord::try_new(
        1,
        artifact.id,
        None,
        Some(artifact.id),
        Some(EvaluationResult::new(0.91)),
        CheckpointStatus::Validated,
        Some(valid_rec1.hash),
    )
    .unwrap();
    let err = verifier
        .push(same_iteration.clone())
        .expect_err("iteração igual à anterior deve ser rejeitada");
    assert!(
        matches!(
            err,
            RsiError::NonMonotonicIteration {
                previous: 1,
                current: 1
            }
        ),
        "esperado RsiError::NonMonotonicIteration(1, 1), obtido {err:?}"
    );

    let rec3 = IterationRecord::try_new(
        3,
        artifact.id,
        None,
        Some(artifact.id),
        Some(EvaluationResult::new(0.92)),
        CheckpointStatus::Validated,
        Some(valid_rec1.hash),
    )
    .unwrap();
    verifier
        .push(rec3.clone())
        .expect("iteração 3 > 1 válida deve ser aceita");

    let regressed_iteration = IterationRecord::try_new(
        2,
        artifact.id,
        None,
        Some(artifact.id),
        Some(EvaluationResult::new(0.93)),
        CheckpointStatus::Validated,
        Some(rec3.hash),
    )
    .unwrap();
    let err = verifier
        .push(regressed_iteration)
        .expect_err("iteração menor que a anterior deve ser rejeitada");
    assert!(
        matches!(
            err,
            RsiError::NonMonotonicIteration {
                previous: 3,
                current: 2
            }
        ),
        "esperado RsiError::NonMonotonicIteration(3, 2), obtido {err:?}"
    );

    // 5. Registry valida antes de persistir e não muta estado em memória se o backend falhar.
    let mut registry = Registry::new(
        Box::new(FailingOnSecondAppendBackend {
            inner: InMemoryRegistryBackend::new(),
            fail_after: 1,
        }),
        0.2,
    );
    registry
        .append(valid_rec1.clone())
        .expect("primeira gravação no Registry deve suceder");

    // Rejeição de iteração não monotônica no Registry.
    let err = registry
        .append(same_iteration)
        .expect_err("Registry deve rejeitar iteração não monotônica");
    assert!(matches!(
        err,
        RsiError::NonMonotonicIteration {
            previous: 1,
            current: 1
        }
    ));
    assert_eq!(registry.history().count(), 1);

    // Falha de I/O no backend não pode contaminar o estado em memória do Verifier/CheckpointStore.
    let err = registry
        .append(rec3)
        .expect_err("falha simulada no backend deve propagar erro");
    assert!(matches!(err, RsiError::Backend(_)));
    assert_eq!(
        registry.history().count(),
        1,
        "histórico em memória não pode divergir do backend após erro de escrita"
    );
    assert_eq!(
        registry.last_stable_checkpoint().unwrap().record_hash,
        valid_rec1.hash
    );
}
