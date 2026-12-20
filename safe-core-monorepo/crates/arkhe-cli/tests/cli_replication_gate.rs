//! Testes de integração do portão fail-closed `arkhe verify-replication`.
//!
//! Invoca o binário compilado `arkhe` sobre pacotes de replicação sintéticos
//! (válidos, adulterados, sem seeds, com schema inválido, custo inconsistente,
//! selo divergente e travessia de caminho) validando código de saída e JSON estruturado.

use std::fs;
use std::path::Path;
use std::process::Command;

use arkhe_verify::gguf::model_digest_reader;
use serde_json::{json, Value};

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

fn sha256_file(path: &Path) -> String {
    let f = fs::File::open(path).expect("abrir artefato para sha256");
    model_digest_reader(f).expect("calcular sha256")
}

fn write_valid_bundle(dir: &Path) -> (String, String) {
    let model_path = dir.join("model.bin");
    let harness_path = dir.join("harness.py");
    fs::write(&model_path, b"arkhe-model-weights-v1-deterministic").expect("gravar model.bin");
    fs::write(&harness_path, b"def run(seed):\n    return seed * 2\n").expect("gravar harness.py");

    let model_sha = sha256_file(&model_path);
    let harness_sha = sha256_file(&harness_path);
    let protocol_seal_sha = "a".repeat(64);

    let manifest = json!({
        "schema_version": "arkhe.replication.v1",
        "bundle_id": "repl-2026-001",
        "protocol_seal": {
            "protocol_id": "acal-ablation-v1",
            "version": "1.0.0",
            "seal_sha256": protocol_seal_sha,
        },
        "seeds": [42, 1337, 2026],
        "artifacts": [
            {
                "role": "model",
                "path": "model.bin",
                "sha256": model_sha,
                "bytes": fs::metadata(&model_path).unwrap().len(),
            },
            {
                "role": "harness",
                "path": "harness.py",
                "sha256": harness_sha,
                "bytes": fs::metadata(&harness_path).unwrap().len(),
            }
        ],
        "cost_accounting": {
            "currency": "USD",
            "compute_cost": 12.50,
            "storage_cost": 1.25,
            "network_cost": 0.75,
            "other_cost": 0.50,
            "total_cost": 15.00,
            "budget_limit": 25.00
        }
    });

    fs::write(
        dir.join("replication_manifest.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("gravar replication_manifest.json");

    (model_sha, protocol_seal_sha)
}

#[test]
fn cli_exits_nonzero_on_invalid_replication_bundle() {
    // Caso 1: artefato com hash adulterado após geração do manifesto.
    let tampered_dir = tempfile::tempdir().expect("tempdir tampered");
    write_valid_bundle(tampered_dir.path());
    fs::write(
        tampered_dir.path().join("model.bin"),
        b"ADULTERATED-MODEL-BYTES",
    )
    .expect("adulterar model.bin");

    let tampered_out = Command::new(arkhe_bin())
        .args(["verify-replication", tampered_dir.path().to_str().unwrap()])
        .output()
        .expect("executar arkhe verify-replication em pacote adulterado");

    assert_eq!(
        tampered_out.status.code(),
        Some(1),
        "esperado exit 1 para hash adulterado; stderr={}",
        String::from_utf8_lossy(&tampered_out.stderr)
    );
    let tampered_json: Value =
        serde_json::from_slice(&tampered_out.stdout).expect("stdout deve ser JSON estruturado");
    assert_eq!(tampered_json["ok"], false);
    assert_eq!(tampered_json["exit_code"], 1);
    let tampered_errors = tampered_json["errors"]
        .as_array()
        .expect("campo errors deve ser array");
    assert!(
        tampered_errors
            .iter()
            .any(|e| e["code"] == "artifact_hash_mismatch"),
        "esperado erro artifact_hash_mismatch em {tampered_json}"
    );

    // Caso 2: lista de seeds ausente/vazia.
    let no_seeds_dir = tempfile::tempdir().expect("tempdir no_seeds");
    write_valid_bundle(no_seeds_dir.path());
    let manifest_path = no_seeds_dir.path().join("replication_manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["seeds"] = json!([]);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let no_seeds_out = Command::new(arkhe_bin())
        .args([
            "verify-replication",
            manifest_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("executar arkhe verify-replication sem seeds");

    assert_eq!(no_seeds_out.status.code(), Some(1));
    let no_seeds_json: Value =
        serde_json::from_slice(&no_seeds_out.stdout).expect("stdout deve ser JSON estruturado");
    assert_eq!(no_seeds_json["ok"], false);
    assert_eq!(no_seeds_json["seeds_valid"], false);
    let no_seeds_errors = no_seeds_json["errors"]
        .as_array()
        .expect("campo errors deve ser array");
    assert!(
        no_seeds_errors.iter().any(|e| e["code"] == "missing_seeds"),
        "esperado erro missing_seeds em {no_seeds_json}"
    );
}

#[test]
fn cli_exits_zero_on_valid_replication_bundle() {
    let dir = tempfile::tempdir().expect("tempdir valid");
    let (_model_sha, seal_sha) = write_valid_bundle(dir.path());

    // Invocação de nível superior passando diretório.
    let out = Command::new(arkhe_bin())
        .args([
            "verify-replication",
            dir.path().to_str().unwrap(),
            "--expected-protocol-seal",
            &seal_sha,
            "--max-cost",
            "20.0",
        ])
        .output()
        .expect("executar arkhe verify-replication em pacote válido");

    assert_eq!(
        out.status.code(),
        Some(0),
        "esperado exit 0; stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("parse json válido");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["exit_code"], 0);
    assert_eq!(parsed["bundle_id"], "repl-2026-001");
    assert_eq!(parsed["protocol_seal_valid"], true);
    assert_eq!(parsed["seeds_valid"], true);
    assert_eq!(parsed["seeds_count"], 3);
    assert_eq!(parsed["artifacts_verified"], 2);
    assert_eq!(parsed["artifacts_total"], 2);
    assert_eq!(parsed["cost_accounting_valid"], true);
    assert_eq!(parsed["errors"].as_array().unwrap().len(), 0);

    // Invocação via namespace `arkhe verify replication` apontando para o arquivo JSON.
    let manifest_path = dir.path().join("replication_manifest.json");
    let ns_out = Command::new(arkhe_bin())
        .args(["verify", "replication", manifest_path.to_str().unwrap()])
        .output()
        .expect("executar arkhe verify replication");
    assert_eq!(ns_out.status.code(), Some(0));
    let ns_parsed: Value = serde_json::from_slice(&ns_out.stdout).expect("parse json namespace");
    assert_eq!(ns_parsed["ok"], true);
}

#[test]
fn cli_exits_two_on_missing_or_invalid_schema_manifest() {
    let dir = tempfile::tempdir().expect("tempdir schema");

    // Manifesto ausente -> exit 2.
    let missing_out = Command::new(arkhe_bin())
        .args(["verify-replication", dir.path().to_str().unwrap()])
        .output()
        .expect("executar em diretório sem manifesto");
    assert_eq!(missing_out.status.code(), Some(2));
    let missing_json: Value = serde_json::from_slice(&missing_out.stdout).expect("json missing");
    assert_eq!(missing_json["ok"], false);
    assert_eq!(missing_json["exit_code"], 2);
    assert_eq!(missing_json["errors"][0]["code"], "manifest_not_found");

    // Manifesto JSON inválido / campo desconhecido -> exit 2.
    let bad_manifest = dir.path().join("bad_manifest.json");
    fs::write(&bad_manifest, r#"{"schema_version": "v1", "extra": true}"#).unwrap();
    let bad_out = Command::new(arkhe_bin())
        .args(["verify-replication", bad_manifest.to_str().unwrap()])
        .output()
        .expect("executar em manifesto com schema inválido");
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).expect("json invalid schema");
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["exit_code"], 2);
    assert_eq!(bad_json["errors"][0]["code"], "invalid_manifest_schema");
}

#[test]
fn cli_rejects_cost_seal_duplicate_seed_and_path_traversal() {
    let dir = tempfile::tempdir().expect("tempdir violations");
    write_valid_bundle(dir.path());
    let manifest_path = dir.path().join("replication_manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();

    // Injeta múltiplas violações simultâneas para validar modo fail-closed completo.
    manifest["seeds"] = json!([42, 42]);
    manifest["cost_accounting"]["total_cost"] = json!(99.0);
    manifest["artifacts"].as_array_mut().unwrap().push(json!({
        "role": "escape",
        "path": "../outside.bin",
        "sha256": "b".repeat(64)
    }));
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let wrong_seal = "f".repeat(64);
    let out = Command::new(arkhe_bin())
        .args([
            "verify-replication",
            manifest_path.to_str().unwrap(),
            "--expected-protocol-seal",
            &wrong_seal,
            "--max-cost",
            "10.0",
        ])
        .output()
        .expect("executar arkhe verify-replication com violações");

    assert_eq!(out.status.code(), Some(1));
    let parsed: Value = serde_json::from_slice(&out.stdout).expect("json violations");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["protocol_seal_valid"], false);
    assert_eq!(parsed["seeds_valid"], false);
    assert_eq!(parsed["cost_accounting_valid"], false);

    let codes: Vec<&str> = parsed["errors"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["code"].as_str())
        .collect();
    for expected in [
        "duplicate_seed",
        "protocol_seal_mismatch",
        "unsafe_artifact_path",
        "cost_total_mismatch",
        "cost_budget_exceeded",
    ] {
        assert!(
            codes.contains(&expected),
            "esperado código `{expected}` em {codes:?}"
        );
    }
}
