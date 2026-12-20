//! End-to-end CLI integration tests for custom real-artifact `.ovb` export
//! (`--artifact`, `--signing-key`, `--embed-artifacts`, `--demo`) and batch
//! verification (`verify-ovb`, `verify-release`, `verify-custody`, `--fail-fast`).

use std::fs;
use std::process::Command;

use arkhe_verify::encoding::encode_hex;
use arkhe_verify::{generate_mldsa65_keypair, LocalMlDsa65Signer, OvbSigner};

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn cli_export_real_artifacts_verify_and_tamper_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pk_bytes, sk_bytes) = generate_mldsa65_keypair().expect("keygen");
    let trust_root_path = dir.path().join("release-trust-root.json");
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&pk_bytes)))
        .expect("write trust root");

    // Raw private key file and hex private key file
    let raw_key_path = dir.path().join("release.mldsa65.key");
    let hex_key_path = dir.path().join("release.mldsa65.hex");
    fs::write(&raw_key_path, sk_bytes).expect("write raw key");
    fs::write(&hex_key_path, format!("0x{}\n", encode_hex(&sk_bytes))).expect("write hex key");

    let artifact1 = dir.path().join("app-linux-x86_64.bin");
    let artifact2 = dir.path().join("sbom.spdx.json");
    fs::write(&artifact1, b"ELF-real-release-binary-payload-v2").expect("write artifact1");
    fs::write(&artifact2, b"{\"spdxVersion\":\"SPDX-2.3\"}").expect("write artifact2");

    let out_ovb = dir.path().join("release.ovb");
    let out_hex_ovb = dir.path().join("release-hex.ovb");
    let tampered_ovb = dir.path().join("release-tampered.ovb");

    // 1. Export with raw key + --embed-artifacts
    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            artifact1.to_str().unwrap(),
            "--artifact",
            artifact2.to_str().unwrap(),
            "--signing-key",
            raw_key_path.to_str().unwrap(),
            "--embed-artifacts",
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run custom export-ovb");
    assert_eq!(
        export.status.code(),
        Some(0),
        "custom export-ovb failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );
    let export_stdout = String::from_utf8_lossy(&export.stdout);
    assert!(export_stdout.contains("ID do pacote: blake3:"));
    assert!(export_stdout.contains("Raiz MMR:  mmr:"));

    // 2a. Verify custom bundle without --trust-root fails closed (exit 2, missing --trust-root)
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

    // 2b. Verify custom bundle with --trust-root passes all 10 phases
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
        serde_json::from_slice(&verify.stdout).expect("parse verify-ovb json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["verdict_kind"], "verified");
    assert_eq!(report["passed_phases"], 10);
    assert_eq!(report["total_phases"], 10);
    assert_eq!(report["metadata"]["receipt_count"], 2);

    // 3. Export with hex-encoded signing key (without embedding) also succeeds
    let export_hex = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            artifact1.to_str().unwrap(),
            "--signing-key",
            hex_key_path.to_str().unwrap(),
            "--output",
            out_hex_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run hex export-ovb");
    assert_eq!(export_hex.status.code(), Some(0));

    // 4. Tamper receipt in custom bundle -> Phase 5 and Phase 9 fail, exit code 1
    let tamper = Command::new(arkhe_bin())
        .args([
            "tamper-ovb",
            out_ovb.to_str().unwrap(),
            "--output",
            tampered_ovb.to_str().unwrap(),
            "--receipt",
            "0",
        ])
        .output()
        .expect("run tamper-ovb");
    assert_eq!(tamper.status.code(), Some(0));

    let verify_bad = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            tampered_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify-ovb on tampered custom bundle");
    assert_eq!(verify_bad.status.code(), Some(1));
    let bad_report: serde_json::Value =
        serde_json::from_slice(&verify_bad.stdout).expect("parse tampered json");
    assert_eq!(bad_report["ok"], false);
    assert_eq!(bad_report["phases"][4]["ok"], false); // Phase 5: File Integrity
    assert_eq!(bad_report["phases"][8]["ok"], false); // Phase 9: MMR Consistency
}

#[test]
fn cli_export_real_artifacts_fails_closed_on_missing_or_invalid_signing_key() {
    let dir = tempfile::tempdir().expect("tempdir");
    let artifact = dir.path().join("payload.bin");
    let bad_key = dir.path().join("bad.key");
    let out_ovb = dir.path().join("out.ovb");
    fs::write(&artifact, b"hello").expect("write artifact");
    fs::write(&bad_key, b"not-a-valid-mldsa65-key").expect("write bad key");

    // Missing --signing-key with --artifact -> exit code 2
    let missing_key = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            artifact.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run export-ovb without key");
    assert_eq!(missing_key.status.code(), Some(2));
    assert!(!out_ovb.exists());

    // Invalid --signing-key -> exit code 2
    let invalid_key = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            artifact.to_str().unwrap(),
            "--signing-key",
            bad_key.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run export-ovb with bad key");
    assert_eq!(invalid_key.status.code(), Some(2));
    assert!(!out_ovb.exists());

    // Combining --demo with --artifact -> exit code 2
    let conflict = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--demo",
            "--artifact",
            artifact.to_str().unwrap(),
            "--signing-key",
            bad_key.to_str().unwrap(),
            "--output",
            out_ovb.to_str().unwrap(),
        ])
        .output()
        .expect("run export-ovb with --demo and --artifact");
    assert_eq!(conflict.status.code(), Some(2));
}

#[test]
fn cli_batch_verify_ovb_release_custody_and_fail_fast() {
    let dir = tempfile::tempdir().expect("tempdir");
    let a_ovb = dir.path().join("a.ovb");
    let b_ovb = dir.path().join("b.ovb");
    let c_ovb = dir.path().join("c.ovb");
    let bad_ovb = dir.path().join("bad.ovb");
    let trust_root_path = dir.path().join("batch-trust-root.json");
    let batch_keys: Vec<String> = [101u64, 102, 103]
        .into_iter()
        .map(|s| LocalMlDsa65Signer::from_demo_seed(s).public_key_hex())
        .collect();
    fs::write(
        &trust_root_path,
        serde_json::to_string(&batch_keys).expect("serialize batch keys"),
    )
    .expect("write batch trust root");

    for (path, seed) in [(&a_ovb, "101"), (&b_ovb, "102"), (&c_ovb, "103")] {
        let out = Command::new(arkhe_bin())
            .args([
                "export-ovb",
                "--demo",
                "--output",
                path.to_str().unwrap(),
                "--receipts",
                "4",
                "--seed",
                seed,
            ])
            .output()
            .expect("export demo bundle");
        assert_eq!(out.status.code(), Some(0));
    }

    let tamper = Command::new(arkhe_bin())
        .args([
            "tamper-ovb",
            b_ovb.to_str().unwrap(),
            "--output",
            bad_ovb.to_str().unwrap(),
            "--receipt",
            "1",
        ])
        .output()
        .expect("tamper bundle");
    assert_eq!(tamper.status.code(), Some(0));

    let trust_root_path = dir.path().join("batch-trust-root.json");
    let trusted_keys: Vec<String> = [101u64, 102, 103]
        .into_iter()
        .map(|seed| encode_hex(&LocalMlDsa65Signer::from_demo_seed(seed).public_key_bytes()))
        .collect();
    fs::write(
        &trust_root_path,
        serde_json::to_string(&trusted_keys).expect("serialize trust root"),
    )
    .expect("write batch trust root");

    // 1. All pass with --trust-root -> exit 0, structured batch JSON
    let ok_batch = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            a_ovb.to_str().unwrap(),
            b_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("batch verify ok");
    assert_eq!(ok_batch.status.code(), Some(0));
    let ok_json: serde_json::Value =
        serde_json::from_slice(&ok_batch.stdout).expect("parse ok batch json");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["total"], 2);
    assert_eq!(ok_json["passed"], 2);
    assert_eq!(ok_json["failed"], 0);
    assert_eq!(ok_json["results"].as_array().unwrap().len(), 2);

    // 2. Mixed batch without --fail-fast -> evaluates all 3, exits 1
    let mixed_batch = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            a_ovb.to_str().unwrap(),
            bad_ovb.to_str().unwrap(),
            c_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("batch verify mixed");
    assert_eq!(mixed_batch.status.code(), Some(1));
    let mixed_json: serde_json::Value =
        serde_json::from_slice(&mixed_batch.stdout).expect("parse mixed batch json");
    assert_eq!(mixed_json["ok"], false);
    assert_eq!(mixed_json["total"], 3);
    assert_eq!(mixed_json["passed"], 2);
    assert_eq!(mixed_json["failed"], 1);
    assert_eq!(mixed_json["results"][0]["ok"], true);
    assert_eq!(mixed_json["results"][1]["ok"], false);
    assert_eq!(mixed_json["results"][2]["ok"], true);

    // 3. Mixed batch with --fail-fast -> stops immediately after bad.ovb (2 evaluated), exits 1
    let ff_batch = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            a_ovb.to_str().unwrap(),
            bad_ovb.to_str().unwrap(),
            c_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--fail-fast",
            "--format",
            "json",
        ])
        .output()
        .expect("batch verify fail-fast");
    assert_eq!(ff_batch.status.code(), Some(1));
    let ff_json: serde_json::Value =
        serde_json::from_slice(&ff_batch.stdout).expect("parse fail-fast batch json");
    assert_eq!(ff_json["ok"], false);
    assert_eq!(ff_json["total"], 2);
    assert_eq!(ff_json["passed"], 1);
    assert_eq!(ff_json["failed"], 1);
    assert_eq!(ff_json["results"].as_array().unwrap().len(), 2);

    // 4. verify-release and verify-custody batch parity
    let release_ok = Command::new(arkhe_bin())
        .args([
            "verify-release",
            a_ovb.to_str().unwrap(),
            c_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("verify-release batch");
    assert_eq!(release_ok.status.code(), Some(0));
    let rel_json: serde_json::Value =
        serde_json::from_slice(&release_ok.stdout).expect("parse verify-release json");
    assert_eq!(rel_json["ok"], true);
    assert_eq!(rel_json["total"], 2);

    let custody_ff = Command::new(arkhe_bin())
        .args([
            "verify-custody",
            a_ovb.to_str().unwrap(),
            bad_ovb.to_str().unwrap(),
            c_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--fail-fast",
            "--format",
            "json",
        ])
        .output()
        .expect("verify-custody batch fail-fast");
    assert_eq!(custody_ff.status.code(), Some(1));
    let cust_json: serde_json::Value =
        serde_json::from_slice(&custody_ff.stdout).expect("parse verify-custody json");
    assert_eq!(cust_json["ok"], false);
    assert_eq!(cust_json["total"], 2);
}
