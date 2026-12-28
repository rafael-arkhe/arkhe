//! Suíte parametrizada de contrato para implementações de [`RegistryBackend`].
//!
//! Executa as mesmas asserções comportamentais contra [`InMemoryRegistryBackend`]
//! e [`SledRegistryBackend`], garantindo paridade semântica antes da substituição
//! em produção.
//!
//! - **Premissa A**: `IterationRecord` implementa `Clone + Debug`, mas não
//!   implementa `PartialEq`; por isso a comparação de igualdade verifica os
//!   campos de identidade (`iteration`, `hash`) e os metadados estruturais do
//!   registro.
//! - **Premissa B**: `SledRegistryBackend::open` retorna `Result<Self, RsiError>`,
//!   onde `RsiError: Debug`, verificado estaticamente em tempo de compilação.

use arkhe_rsi::{InMemoryRegistryBackend, Registry, RegistryBackend, SledRegistryBackend};
use arkhe_rsi_core::{
    Artifact, ArtifactKind, CanonicalIterationRecordPayload, CheckpointStatus, Digest,
    EvaluationResult, IterationRecord, RsiError, ValidationReport,
};

fn assert_clone_and_debug<T: Clone + std::fmt::Debug>() {}
fn unwrap_with_debug_error<T, E: std::fmt::Debug>(res: Result<T, E>, context: &str) -> T {
    res.expect(context)
}

fn build_record(
    iteration: u64,
    content: &str,
    score: f64,
    previous_hash: Option<Digest>,
) -> IterationRecord {
    let artifact = Artifact::new(ArtifactKind::Code, content);
    IterationRecord::new(
        iteration,
        artifact.id,
        Some(artifact.id),
        Some(artifact.id),
        Some(EvaluationResult::new(score)),
        CheckpointStatus::Validated,
        previous_hash,
    )
}

/// Compara dois [`IterationRecord`] pelos campos de identidade (`iteration`,
/// `hash`) e pelos metadados estruturais persistidos (Premissa A: `IterationRecord`
/// não implementa `PartialEq`).
fn assert_record_matches(actual: &IterationRecord, expected: &IterationRecord) {
    assert_eq!(actual.iteration, expected.iteration);
    assert_eq!(actual.hash, expected.hash);
    assert_eq!(actual.baseline_id, expected.baseline_id);
    assert_eq!(actual.candidate_id, expected.candidate_id);
    assert_eq!(actual.applied_id, expected.applied_id);
    assert_eq!(actual.final_score.to_bits(), expected.final_score.to_bits());
    assert_eq!(actual.was_applied, expected.was_applied);
    assert_eq!(actual.checkpoint_status, expected.checkpoint_status);
    assert_eq!(actual.previous_hash, expected.previous_hash);
    assert_eq!(actual.timestamp_secs, expected.timestamp_secs);
    assert_eq!(actual.rollback_id, expected.rollback_id);
}

/// Contrato parametrizado exercitado contra qualquer [`RegistryBackend`].
///
/// Retorna os registros inseridos para verificações adicionais de persistência
/// (como reabertura em disco no caso de [`SledRegistryBackend`]).
fn run_registry_backend_contract<B: RegistryBackend>(backend: &B) -> Vec<IterationRecord> {
    assert_clone_and_debug::<IterationRecord>();

    // 1. Backend recém-criado inicia vazio.
    let initial = backend
        .all()
        .expect("leitura inicial do backend deve suceder");
    assert!(
        initial.is_empty(),
        "backend novo deve iniciar sem registros"
    );

    // 2. Append e leitura em ordem numérica (inclui iterações multi-byte para
    //    exercitar ordenação big-endian no sled: 1, 2, 10, 256).
    let rec1 = build_record(1, "fn v1() -> u32 { 1 }", 0.90, None);
    let rec2 = build_record(2, "fn v2() -> u32 { 2 }", 0.91, Some(rec1.hash));
    let rec10 = build_record(10, "fn v10() -> u32 { 10 }", 0.92, Some(rec2.hash));
    let rec256 = build_record(256, "fn v256() -> u32 { 256 }", 0.93, Some(rec10.hash));
    let expected = vec![rec1, rec2, rec10, rec256];

    for record in &expected {
        backend
            .append(record)
            .expect("append no RegistryBackend deve suceder");
    }

    let read_back = backend.all().expect("all() após appends deve suceder");
    assert_eq!(read_back.len(), expected.len());
    for (actual, exp) in read_back.iter().zip(expected.iter()) {
        assert_record_matches(actual, exp);
    }

    expected
}

#[test]
fn contract_in_memory() {
    let backend = InMemoryRegistryBackend::new();
    let expected = run_registry_backend_contract(&backend);

    // Revalidação via Registry::restore mantém a cadeia íntegra.
    let restored = Registry::restore(Box::new(backend), 0.5)
        .expect("Registry::restore deve aceitar cadeia válida em memória");
    let history: Vec<&IterationRecord> = restored.history().collect();
    assert_eq!(history.len(), expected.len());
    for (actual, exp) in history.iter().zip(expected.iter()) {
        assert_record_matches(actual, exp);
    }
}

#[test]
fn contract_sled() {
    // Premissa B: o tipo de erro retornado por SledRegistryBackend::open implementa Debug.
    let dir = tempfile::tempdir().expect("tempdir para SledRegistryBackend");
    let expected = {
        let backend = unwrap_with_debug_error(
            SledRegistryBackend::open(dir.path()),
            "abertura inicial do SledRegistryBackend",
        );
        run_registry_backend_contract(&backend)
    }; // fecha a instância do sled antes de reabrir

    // Verifica persistência e ordenação após reabertura do mesmo diretório.
    let reopened = unwrap_with_debug_error(
        SledRegistryBackend::open(dir.path()),
        "reabertura do SledRegistryBackend no mesmo diretório",
    );
    let persisted = reopened
        .all()
        .expect("leitura após reabertura do SledRegistryBackend");
    assert_eq!(persisted.len(), expected.len());
    for (actual, exp) in persisted.iter().zip(expected.iter()) {
        assert_record_matches(actual, exp);
    }

    // Revalidação completa da cadeia via Registry::restore sobre o backend reaberto.
    let restored = Registry::restore(Box::new(reopened), 0.5)
        .expect("Registry::restore deve revalidar histórico persistido em disco");
    let history: Vec<&IterationRecord> = restored.history().collect();
    assert_eq!(history.len(), expected.len());
    for (actual, exp) in history.iter().zip(expected.iter()) {
        assert_record_matches(actual, exp);
    }
}

macro_rules! assert_rejects_unknown_json_field {
    ($ty:ty, $value:expr, $label:expr) => {{
        let mut json =
            serde_json::to_value($value).expect("serialização JSON válida deve suceder");
        // Registros válidos continuam desserializando sem alteração de formato.
        let _: $ty = serde_json::from_value(json.clone())
            .unwrap_or_else(|e| panic!("{} válido falhou na desserialização: {e}", $label));

        json.as_object_mut()
            .expect("struct serializado deve ser um objeto JSON")
            .insert(
                "campo_desconhecido_f01".to_string(),
                serde_json::Value::Bool(true),
            );

        let res = serde_json::from_value::<$ty>(json);
        assert!(
            res.is_err(),
            "{} deve rejeitar campo JSON desconhecido (#[serde(deny_unknown_fields)])",
            $label
        );
    }};
}

#[test]
fn contract_sled_rejects_duplicate_iteration_and_unknown_json_fields() {
    let dir = tempfile::tempdir().expect("tempdir para SledRegistryBackend");
    let backend = unwrap_with_debug_error(
        SledRegistryBackend::open(dir.path()),
        "abertura do SledRegistryBackend",
    );

    let rec1 = build_record(1, "fn original() -> u32 { 1 }", 0.90, None);
    backend
        .append(&rec1)
        .expect("primeira gravação da iteração 1 deve suceder");

    // Tentativa de sobrescrita da mesma iteração deve falhar em modo fail-closed.
    let duplicate = build_record(1, "fn sobrescrito() -> u32 { 999 }", 0.10, None);
    let err = backend
        .append(&duplicate)
        .expect_err("iteração duplicada no SledRegistryBackend deve ser rejeitada");
    assert!(
        matches!(err, RsiError::DuplicateIteration(1)),
        "esperado RsiError::DuplicateIteration(1), obtido {err:?}"
    );

    // Registro original permanece intacto no disco.
    let persisted = backend
        .all()
        .expect("leitura do backend após rejeição de duplicata");
    assert_eq!(persisted.len(), 1);
    assert_record_matches(&persisted[0], &rec1);

    // Semântica JSON fechada F0.1 (#[serde(deny_unknown_fields)]) nos 5 structs de arkhe-rsi-core.
    let artifact = Artifact::new(ArtifactKind::Code, "fn main() {}");
    let evaluation = EvaluationResult::new(0.95).with_metric("loss", 0.05);
    let validation = ValidationReport::new("clippy", "rust");
    let canonical_payload: CanonicalIterationRecordPayload = rec1
        .try_canonical_payload()
        .expect("payload canônico válido deve suceder");

    assert_rejects_unknown_json_field!(Artifact, &artifact, "Artifact");
    assert_rejects_unknown_json_field!(EvaluationResult, &evaluation, "EvaluationResult");
    assert_rejects_unknown_json_field!(
        CanonicalIterationRecordPayload,
        &canonical_payload,
        "CanonicalIterationRecordPayload"
    );
    assert_rejects_unknown_json_field!(IterationRecord, &rec1, "IterationRecord");
    assert_rejects_unknown_json_field!(ValidationReport, &validation, "ValidationReport");
}
