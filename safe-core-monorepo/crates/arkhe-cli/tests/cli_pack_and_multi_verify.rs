//! Testes de integração ponta a ponta para `arkhe pack-ovb` e verificação
//! sequencial de múltiplos pacotes em `verify-ovb`, `verify-release` e
//! `verify-custody`.

use std::fs;
use std::process::Command;

use arkhe_verify::encoding::encode_hex;
use arkhe_verify::{LocalMlDsa65Signer, OvbSigner};
use arkhe_verify_wasm::cbor::{encode_canonical, CborValue};
use arkhe_verify_wasm::pqc::deterministic_mldsa65_secret_key_bytes;

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn cli_pack_ovb_real_artifacts_and_verify_passes_all_10_phases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let artifact_a = dir.path().join("app.bin");
    let artifact_b = dir.path().join("config.bin");
    let key_path = dir.path().join("signing.key");
    let trust_root_path = dir.path().join("trust-root.json");
    let out_ovb = dir.path().join("packed.ovb");

    fs::write(&artifact_a, b"real binary payload v1").expect("write artifact_a");
    fs::write(&artifact_b, b"real config payload v1").expect("write artifact_b");
    let sk_bytes = deterministic_mldsa65_secret_key_bytes(2026);
    fs::write(&key_path, sk_bytes).expect("write signing key");
    let pub_hex = LocalMlDsa65Signer::from_demo_seed(2026).public_key_hex();
    fs::write(&trust_root_path, format!("[\"{pub_hex}\"]")).expect("write trust root");

    // 1. Empacota 2 artefatos reais via `arkhe pack-ovb`
    let pack = Command::new(arkhe_bin())
        .args([
            "pack-ovb",
            "--artifact",
            artifact_a.to_str().unwrap(),
            "--artifact",
            artifact_b.to_str().unwrap(),
            "--signing-key",
            key_path.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run pack-ovb");
    assert_eq!(
        pack.status.code(),
        Some(0),
        "pack-ovb falhou: {}",
        String::from_utf8_lossy(&pack.stderr)
    );

    let trust_root_path = dir.path().join("trust-root.json");
    let pk_bytes = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&pk_bytes)))
        .expect("write trust root");

    // 2a. Verifica sem --trust-root -> fail closed (exit 2, --trust-root obrigatório)
    let verify_missing_root = Command::new(arkhe_bin())
        .args(["verify-ovb", out_ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run unanchored verify-ovb");
    assert_eq!(verify_missing_root.status.code(), Some(2));

    let verify_unanchored = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            out_ovb.to_str().unwrap(),
            "--allow-untrusted-signer",
            "--json",
        ])
        .output()
        .expect("run allow-untrusted-signer verify-ovb");
    assert_eq!(verify_unanchored.status.code(), Some(0));
    let unanchored_report: serde_json::Value =
        serde_json::from_slice(&verify_unanchored.stdout).expect("parse unanchored json");
    assert_eq!(unanchored_report["ok"], false);
    assert_eq!(unanchored_report["verdict_kind"], "untrusted_signer");

    // 2b. Verifica o pacote gerado com --trust-root -> exit 0, 10/10 fases aprovadas
    let verify = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            out_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify-ovb");
    assert_eq!(verify.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("parse single verify-ovb json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["verdict_kind"], "verified");
    assert_eq!(report["passed_phases"], 10);
    assert_eq!(report["total_phases"], 10);
    assert_eq!(report["metadata"]["receipt_count"], 2);
}

#[test]
fn cli_pack_ovb_with_custom_policy_and_error_exit_codes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let artifact = dir.path().join("release.tar");
    let key_path = dir.path().join("signing.key");
    let trust_root_path = dir.path().join("trust-root.json");
    let bad_key_path = dir.path().join("bad.key");
    let policy_path = dir.path().join("policy.cbor");
    let out_ovb = dir.path().join("custom-policy.ovb");

    fs::write(&artifact, b"release archive bytes").expect("write artifact");
    fs::write(&key_path, deterministic_mldsa65_secret_key_bytes(77)).expect("write key");
    let pub_hex = LocalMlDsa65Signer::from_demo_seed(77).public_key_hex();
    fs::write(&trust_root_path, format!("[\"{pub_hex}\"]")).expect("write trust root");
    fs::write(&bad_key_path, [0u8; 32]).expect("write bad key");

    let custom_policy = encode_canonical(&CborValue::Map(vec![
        (CborValue::Text("max_receipts".into()), CborValue::Uint(16)),
        (
            CborValue::Text("offline_only".into()),
            CborValue::Bool(true),
        ),
        (
            CborValue::Text("require_blake3".into()),
            CborValue::Bool(true),
        ),
        (
            CborValue::Text("require_mldsa65".into()),
            CborValue::Bool(true),
        ),
        (CborValue::Text("require_mmr".into()), CborValue::Bool(true)),
        (CborValue::Text("version".into()), CborValue::Uint(2)),
    ]));
    fs::write(&policy_path, custom_policy).expect("write policy");

    let pack_ok = Command::new(arkhe_bin())
        .args([
            "pack-ovb",
            "--artifact",
            artifact.to_str().unwrap(),
            "--signing-key",
            key_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run pack-ovb with custom policy");
    assert_eq!(pack_ok.status.code(), Some(0));

    let trust_root_path = dir.path().join("custom-trust-root.json");
    let pk_bytes = LocalMlDsa65Signer::from_demo_seed(77).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&pk_bytes)))
        .expect("write trust root");

    let verify = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            out_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify custom policy bundle");
    assert_eq!(verify.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("parse json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["passed_phases"], 10);

    // Chave de tamanho inválido -> exit code 2
    let pack_bad_key = Command::new(arkhe_bin())
        .args([
            "pack-ovb",
            "--artifact",
            artifact.to_str().unwrap(),
            "--signing-key",
            bad_key_path.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run pack-ovb with bad key");
    assert_eq!(pack_bad_key.status.code(), Some(2));
}

#[test]
fn cli_sequential_multi_bundle_verify_ndjson_and_exit_codes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let one_ovb = dir.path().join("one.ovb");
    let two_ovb = dir.path().join("two.ovb");
    let tampered_ovb = dir.path().join("tampered.ovb");
    let missing_ovb = dir.path().join("missing.ovb");
    let trust_root_path = dir.path().join("multi-trust-root.json");
    let keys: Vec<String> = [2026u64, 2027]
        .into_iter()
        .map(|s| LocalMlDsa65Signer::from_demo_seed(s).public_key_hex())
        .collect();
    fs::write(
        &trust_root_path,
        serde_json::to_string(&keys).expect("serialize keys"),
    )
    .expect("write trust root");

    // Cria dois pacotes válidos e um adulterado
    for (path, seed) in [(&one_ovb, "2026"), (&two_ovb, "2027")] {
        let export = Command::new(arkhe_bin())
            .args([
                "export-ovb",
                "--output",
                path.to_str().unwrap(),
                "--receipts",
                "4",
                "--seed",
                seed,
            ])
            .output()
            .expect("export-ovb");
        assert_eq!(export.status.code(), Some(0));
    }

    let tamper = Command::new(arkhe_bin())
        .args([
            "tamper-ovb",
            two_ovb.to_str().unwrap(),
            "--output",
            tampered_ovb.to_str().unwrap(),
            "--receipt",
            "1",
        ])
        .output()
        .expect("tamper-ovb");
    assert_eq!(tamper.status.code(), Some(0));

    let trust_root_path = dir.path().join("multi-trust-root.json");
    let trusted_keys: Vec<String> = [2026u64, 2027]
        .into_iter()
        .map(|seed| encode_hex(&LocalMlDsa65Signer::from_demo_seed(seed).public_key_bytes()))
        .collect();
    fs::write(
        &trust_root_path,
        serde_json::to_string(&trusted_keys).expect("serialize trust root"),
    )
    .expect("write multi trust root");

    // 1. Dois pacotes válidos em modo texto -> exit 0 e ambos os relatórios impressos
    let text_ok = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            one_ovb.to_str().unwrap(),
            two_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify-ovb two valid");
    assert_eq!(text_ok.status.code(), Some(0));
    let stdout_text = String::from_utf8_lossy(&text_ok.stdout);
    assert!(stdout_text.contains("one.ovb"));
    assert!(stdout_text.contains("two.ovb"));

    // 2. Dois pacotes válidos com --json -> 2 linhas NDJSON, exit 0
    let ndjson_ok = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            one_ovb.to_str().unwrap(),
            two_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify-ovb ndjson ok");
    assert_eq!(ndjson_ok.status.code(), Some(0));
    let ok_lines: Vec<&str> = std::str::from_utf8(&ndjson_ok.stdout)
        .expect("utf8")
        .lines()
        .collect();
    assert_eq!(ok_lines.len(), 2);
    for line in ok_lines {
        let v: serde_json::Value = serde_json::from_str(line).expect("parse ndjson line");
        assert_eq!(v["ok"], true);
        assert_eq!(v["passed_phases"], 10);
    }

    // 3. Um válido + um adulterado com --json -> 2 linhas NDJSON, exit 1
    let ndjson_mixed = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            one_ovb.to_str().unwrap(),
            tampered_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify-ovb ndjson mixed");
    assert_eq!(ndjson_mixed.status.code(), Some(1));
    let mixed_lines: Vec<&str> = std::str::from_utf8(&ndjson_mixed.stdout)
        .expect("utf8")
        .lines()
        .collect();
    assert_eq!(mixed_lines.len(), 2);
    let first: serde_json::Value = serde_json::from_str(mixed_lines[0]).expect("parse line 1");
    let second: serde_json::Value = serde_json::from_str(mixed_lines[1]).expect("parse line 2");
    assert_eq!(first["ok"], true);
    assert_eq!(second["ok"], false);

    // 4. Um pacote ausente -> exit 3 (erro de I/O)
    let missing = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            one_ovb.to_str().unwrap(),
            missing_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify-ovb missing");
    assert_eq!(missing.status.code(), Some(3));

    // 5. verify-release e verify-custody também aceitam múltiplos pacotes sequencialmente
    for subcmd in ["verify-release", "verify-custody"] {
        let out = Command::new(arkhe_bin())
            .args([
                subcmd,
                one_ovb.to_str().unwrap(),
                tampered_ovb.to_str().unwrap(),
                "--trust-root",
                trust_root_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run subcmd");
        assert_eq!(out.status.code(), Some(1), "{subcmd} deveria retornar 1");
        let lines: Vec<&str> = std::str::from_utf8(&out.stdout)
            .expect("utf8")
            .lines()
            .collect();
        assert_eq!(lines.len(), 2, "{subcmd} deveria emitir 2 linhas NDJSON");
    }
}
