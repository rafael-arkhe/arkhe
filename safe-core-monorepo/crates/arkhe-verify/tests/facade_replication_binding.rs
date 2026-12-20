//! Testes de integração da validação *fail-closed* de vínculo formal
//! (`formal_commit_hash` e `lean_artifact_sha256`) na fachada `arkhe-verify`.

use arkhe_verify::{verify_replication_bundle, ReplicationBindingInput};
use sha2::{Digest, Sha256};

const EXPECTED_COMMIT: &str = "a601420b1234567890abcdef1234567890abcdef";
const OTHER_COMMIT: &str = "fc67ecb199999999999999999999999999999999";
const LEAN_ARTIFACT_BYTES: &[u8] = b"theorem arkhe_fail_closed : True := trivial\n";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    arkhe_verify::encoding::encode_hex(&digest)
}

fn valid_input() -> ReplicationBindingInput {
    let lean_sha = sha256_hex(LEAN_ARTIFACT_BYTES);
    ReplicationBindingInput {
        expected_formal_commit_hash: EXPECTED_COMMIT.to_string(),
        bundle_formal_commit_hash: EXPECTED_COMMIT.to_string(),
        expected_lean_artifact_sha256: lean_sha.clone(),
        bundle_lean_artifact_sha256: lean_sha,
        lean_artifact_bytes: Some(LEAN_ARTIFACT_BYTES.to_vec()),
    }
}

#[test]
fn rejects_proof_bundle_with_mismatched_formal_commit() {
    let mut input = valid_input();
    input.bundle_formal_commit_hash = OTHER_COMMIT.to_string();

    let report = verify_replication_bundle(&input);

    assert!(!report.ok, "commit divergente deve falhar fechado");
    assert!(!report.formal_commit_matched);
    assert!(report.lean_artifact_matched);
    assert_eq!(report.expected_formal_commit_hash, EXPECTED_COMMIT);
    assert_eq!(report.bundle_formal_commit_hash, OTHER_COMMIT);
    let err = report.error.expect("deve retornar erro explícito");
    assert!(
        err.contains("formal_commit_hash"),
        "erro deve citar formal_commit_hash, obtido: {err}"
    );
}

#[test]
fn accepts_proof_bundle_with_matching_formal_commit_and_lean_artifact() {
    let mut input = valid_input();
    input.bundle_formal_commit_hash = EXPECTED_COMMIT.to_ascii_uppercase();
    input.bundle_lean_artifact_sha256 = input.bundle_lean_artifact_sha256.to_ascii_uppercase();

    let report = verify_replication_bundle(&input);

    assert!(report.ok, "erro inesperado: {:?}", report.error);
    assert!(report.formal_commit_matched);
    assert!(report.lean_artifact_matched);
    assert_eq!(
        report.computed_lean_artifact_sha256.as_deref(),
        Some(sha256_hex(LEAN_ARTIFACT_BYTES).as_str())
    );
    assert!(report.error.is_none());

    // Também aceita quando os bytes do artefato não são fornecidos, desde que
    // ambos os digests hex válidos coincidam exatamente.
    input.lean_artifact_bytes = None;
    let metadata_only = verify_replication_bundle(&input);
    assert!(
        metadata_only.ok,
        "erro inesperado: {:?}",
        metadata_only.error
    );
    assert!(metadata_only.computed_lean_artifact_sha256.is_none());
}

#[test]
fn rejects_proof_bundle_with_mismatched_lean_artifact_sha256() {
    let mut input = valid_input();
    input.bundle_lean_artifact_sha256 = "00".repeat(32);

    let report = verify_replication_bundle(&input);

    assert!(!report.ok);
    assert!(report.formal_commit_matched);
    assert!(!report.lean_artifact_matched);
    let err = report.error.expect("deve retornar erro explícito");
    assert!(
        err.contains("lean_artifact_sha256"),
        "erro deve citar lean_artifact_sha256, obtido: {err}"
    );
}

#[test]
fn rejects_proof_bundle_with_tampered_lean_artifact_bytes() {
    let mut input = valid_input();
    input.lean_artifact_bytes = Some(b"theorem arkhe_tampered : True := trivial\n".to_vec());

    let report = verify_replication_bundle(&input);

    assert!(!report.ok);
    assert!(report.formal_commit_matched);
    assert!(!report.lean_artifact_matched);
    assert_eq!(
        report.computed_lean_artifact_sha256.as_deref(),
        Some(sha256_hex(b"theorem arkhe_tampered : True := trivial\n").as_str())
    );
    let err = report.error.expect("deve retornar erro explícito");
    assert!(
        err.contains("artefato Lean"),
        "erro deve indicar adulteração dos bytes do artefato Lean, obtido: {err}"
    );
}

#[test]
fn rejects_missing_or_empty_binding_fields_fail_closed() {
    let mut missing_commit = valid_input();
    missing_commit.bundle_formal_commit_hash = "   ".to_string();
    let commit_report = verify_replication_bundle(&missing_commit);
    assert!(!commit_report.ok);
    assert!(!commit_report.formal_commit_matched);
    assert!(commit_report
        .error
        .expect("erro explícito")
        .contains("formal_commit_hash"));

    let mut missing_lean = valid_input();
    missing_lean.bundle_lean_artifact_sha256 = String::new();
    let lean_report = verify_replication_bundle(&missing_lean);
    assert!(!lean_report.ok);
    assert!(!lean_report.lean_artifact_matched);
    assert!(lean_report
        .error
        .expect("erro explícito")
        .contains("lean_artifact_sha256"));
}

#[test]
fn handles_malformed_inputs_without_panicking() {
    let utf8_40_bytes = "🔥".repeat(10);
    let malformed_commits = [
        "a601420b",                                   // prefixo curto (8 chars)
        "0xa601420b1234567890abcdef1234567890abcdef", // prefixo 0x proibido
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",   // não hex com 40 chars
        utf8_40_bytes.as_str(),                       // UTF-8 multibyte (40 bytes)
        " a601420b1234567890abcdef1234567890abcdef ", // espaços extras
    ];

    for bad_commit in malformed_commits {
        let mut input = valid_input();
        input.bundle_formal_commit_hash = bad_commit.to_string();
        let report = verify_replication_bundle(&input);
        assert!(
            !report.ok,
            "commit malformado deveria falhar: {bad_commit:?}"
        );
        assert!(!report.formal_commit_matched);
        assert!(report.error.is_some());

        // Contrato de relatório estruturado serializável em JSON.
        let json: serde_json::Value =
            serde_json::to_value(&report).expect("relatório deve serializar em JSON");
        assert_eq!(json["ok"], false);
        assert!(json["error"].is_string());
    }

    let mut bad_lean = valid_input();
    bad_lean.expected_lean_artifact_sha256 = "não-é-sha256".to_string();
    bad_lean.bundle_lean_artifact_sha256 = "0x".to_string();
    let report = verify_replication_bundle(&bad_lean);
    assert!(!report.ok);
    assert!(!report.lean_artifact_matched);
    assert!(
        report.computed_lean_artifact_sha256.is_some(),
        "digest calculado deve ser preservado mesmo quando o esperado é malformado"
    );
    assert!(report.error.is_some());
}
