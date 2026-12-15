//! End-to-end CLI tests verifying `.ovb` export, verification, tampering,
//! inspection, and BLAKE3 hashing via the `arkhe` binary.

use std::process::Command;

use arkhe_verify::encoding::encode_hex;
use arkhe_verify::{LocalMlDsa65Signer, OvbSigner};

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn cli_export_verify_tamper_and_inspect_ovb_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let valid_ovb = dir.path().join("demo.ovb");
    let tampered_ovb = dir.path().join("demo-tampered.ovb");
    let trust_root_path = dir.path().join("demo-trust-root.json");

    let demo_pk = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    std::fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&demo_pk)))
        .expect("write demo trust root");

    // 1. Export a real ML-DSA-65 signed 12-receipt .ovb bundle
    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--output",
            valid_ovb.to_str().unwrap(),
            "--receipts",
            "12",
            "--seed",
            "2026",
        ])
        .output()
        .expect("run export-ovb");
    assert!(
        export.status.success(),
        "export-ovb failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );

    // 2a. Verify valid .ovb WITHOUT --trust-root -> fail closed (exit 2, missing --trust-root)
    let verify_missing_root = Command::new(arkhe_bin())
        .args(["verify-ovb", valid_ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run unanchored verify-ovb");
    assert_eq!(verify_missing_root.status.code(), Some(2));

    // 2a'. With --allow-untrusted-signer -> structural verification runs and reports untrusted_signer
    let verify_unanchored = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            valid_ovb.to_str().unwrap(),
            "--allow-untrusted-signer",
            "--json",
        ])
        .output()
        .expect("run allow-untrusted-signer verify-ovb");
    assert_eq!(verify_unanchored.status.code(), Some(0));
    let unanchored_json: serde_json::Value =
        serde_json::from_slice(&verify_unanchored.stdout).expect("parse unanchored json");
    assert_eq!(unanchored_json["ok"], false);
    assert_eq!(unanchored_json["verdict_kind"], "untrusted_signer");
    assert_eq!(unanchored_json["passed_phases"], 8);
    assert_eq!(unanchored_json["total_phases"], 10);
    assert_eq!(unanchored_json["passed_checks"], 42);
    assert_eq!(unanchored_json["total_checks"], 45);

    // 2b. Verify valid .ovb WITH --trust-root -> exit 0, 10/10 phases, 45/45 checks
    let verify_ok = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            valid_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify-ovb");
    assert_eq!(verify_ok.status.code(), Some(0));
    let ok_json: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("parse verify-ovb json");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["verdict_kind"], "verified");
    assert_eq!(ok_json["passed_phases"], 10);
    assert_eq!(ok_json["total_phases"], 10);
    assert_eq!(ok_json["passed_checks"], 45);
    assert_eq!(ok_json["total_checks"], 45);

    // 3. Inspect .ovb -> exit 0 with metadata
    let inspect = Command::new(arkhe_bin())
        .args(["inspect-ovb", valid_ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run inspect-ovb");
    assert_eq!(inspect.status.code(), Some(0));
    let meta: serde_json::Value =
        serde_json::from_slice(&inspect.stdout).expect("parse inspect-ovb json");
    assert_eq!(meta["receipt_count"], 12);
    assert_eq!(meta["algorithm"], "ML-DSA-65 / BLAKE3");

    // 4. Tamper receipt #04 -> verify-ovb returns non-zero exit code (1)
    let tamper = Command::new(arkhe_bin())
        .args([
            "tamper-ovb",
            valid_ovb.to_str().unwrap(),
            "--output",
            tampered_ovb.to_str().unwrap(),
            "--receipt",
            "3",
        ])
        .output()
        .expect("run tamper-ovb");
    assert!(tamper.status.success());

    let verify_bad = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            tampered_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify-ovb on tampered");
    assert_eq!(verify_bad.status.code(), Some(1));
    let bad_json: serde_json::Value =
        serde_json::from_slice(&verify_bad.stdout).expect("parse tampered verify-ovb json");
    assert_eq!(bad_json["ok"], false);
    assert_eq!(bad_json["phases"][4]["ok"], false); // Phase 5: File Integrity
    assert_eq!(bad_json["phases"][8]["ok"], false); // Phase 9: MMR Consistency

    // 5. BLAKE3 subcommand
    let b3 = Command::new(arkhe_bin())
        .args(["blake3", valid_ovb.to_str().unwrap()])
        .output()
        .expect("run blake3");
    assert_eq!(b3.status.code(), Some(0));
    let b3_out = String::from_utf8_lossy(&b3.stdout);
    let digest = b3_out.split_whitespace().next().unwrap_or("");
    assert_eq!(digest.len(), 64);
}

#[test]
fn cli_keygen_declarative_manifest_export_and_trust_root_verify() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("signer.key");
    let pub_path = dir.path().join("signer.pub");
    let other_key_path = dir.path().join("other.key");
    let other_pub_path = dir.path().join("other.pub");
    let artifact_path = dir.path().join("release.bin");
    let manifest_path = dir.path().join("ovb-build.json");
    let bundle_path = dir.path().join("release.ovb");
    let trusted_root_path = dir.path().join("keys-trusted.json");
    let untrusted_root_path = dir.path().join("keys-other.json");

    std::fs::write(&artifact_path, b"arkhe-release-binary-v2").expect("write artifact");

    // 1. Generate two ML-DSA-65 keypairs
    let kg1 = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen 1");
    assert!(
        kg1.status.success(),
        "keygen 1 failed: {}",
        String::from_utf8_lossy(&kg1.stderr)
    );

    let kg2 = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            other_key_path.to_str().unwrap(),
            "--output-pub",
            other_pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen 2");
    assert!(kg2.status.success());

    let pub_hex = std::fs::read_to_string(&pub_path)
        .expect("read pub")
        .trim()
        .to_string();
    let other_pub_hex = std::fs::read_to_string(&other_pub_path)
        .expect("read other pub")
        .trim()
        .to_string();
    assert_eq!(pub_hex.len(), 1952 * 2);

    std::fs::write(&trusted_root_path, format!("[\"{pub_hex}\"]")).expect("write trusted root");
    std::fs::write(&untrusted_root_path, format!("[\"{other_pub_hex}\"]"))
        .expect("write other root");

    // 2. Write declarative ovb-build.json manifest
    let manifest_json = serde_json::json!({
        "policy": {
            "require_mldsa65": true,
            "require_blake3": true,
            "require_mmr": true,
            "max_receipts": 64,
            "offline_only": true
        },
        "artifacts": ["release.bin"],
        "receipts": [
            {
                "id": "REL-01",
                "sequence": 1,
                "event_type": "release.artifact",
                "artifact": "release.bin"
            }
        ]
    });
    std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest_json).unwrap(),
    )
    .expect("write manifest");

    // 3. Export signed .ovb bundle using declarative manifest and file: signer
    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--signer",
            &format!("file:{}", key_path.display()),
            "--output",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run export-ovb with manifest");
    assert!(
        export.status.success(),
        "export-ovb failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );

    // 4. Verify with trusted root -> exit 0, 10/10 phases
    let verify_trusted = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            bundle_path.to_str().unwrap(),
            "--trust-root",
            trusted_root_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run verify-ovb trusted");
    assert_eq!(verify_trusted.status.code(), Some(0));
    let trusted_json: serde_json::Value =
        serde_json::from_slice(&verify_trusted.stdout).expect("parse json");
    assert_eq!(trusted_json["ok"], true);
    assert_eq!(trusted_json["passed_phases"], 10);
    assert_eq!(trusted_json["total_phases"], 10);

    // 5. Verify with untrusted root -> exit 1 and untrusted signer error
    let verify_untrusted = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            bundle_path.to_str().unwrap(),
            "--trust-root",
            untrusted_root_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run verify-ovb untrusted");
    assert_eq!(verify_untrusted.status.code(), Some(1));
    let untrusted_json: serde_json::Value =
        serde_json::from_slice(&verify_untrusted.stdout).expect("parse untrusted json");
    assert_eq!(untrusted_json["ok"], false);
    assert_eq!(untrusted_json["phases"][2]["ok"], false);
    assert!(untrusted_json["error"]
        .as_str()
        .unwrap_or("")
        .contains("trust root"));
}

#[test]
fn cli_parallel_directory_verify_emits_valid_sarif_2_1_0_and_enforces_trust_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let dist_dir = dir.path().join("dist");
    std::fs::create_dir_all(&dist_dir).expect("mkdir dist");

    let key_a = dir.path().join("a.key");
    let pub_a = dir.path().join("a.pub");
    let key_b = dir.path().join("b.key");
    let pub_b = dir.path().join("b.pub");

    assert!(Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_a.to_str().unwrap(),
            "--output-pub",
            pub_a.to_str().unwrap(),
        ])
        .status()
        .expect("keygen a")
        .success());
    assert!(Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_b.to_str().unwrap(),
            "--output-pub",
            pub_b.to_str().unwrap(),
        ])
        .status()
        .expect("keygen b")
        .success());

    let pub_a_hex = std::fs::read_to_string(&pub_a)
        .expect("read pub_a")
        .trim()
        .to_string();
    let trust_root_path = dir.path().join("keys.json");
    std::fs::write(&trust_root_path, format!("[\"{pub_a_hex}\"]")).expect("write keys.json");

    // Create 3 trusted bundles in dist/ using --artifact + --signer
    for i in 1..=3 {
        let art = dir.path().join(format!("app-{i}.bin"));
        std::fs::write(&art, format!("payload-{i}")).expect("write art");
        let out = dist_dir.join(format!("bundle-{i}.ovb"));
        let status = Command::new(arkhe_bin())
            .args([
                "export-ovb",
                "--artifact",
                art.to_str().unwrap(),
                "--signer",
                key_a.to_str().unwrap(),
                "--output",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("export bundle");
        assert!(status.success());
    }

    // All 3 trusted -> exit 0, valid SARIF 2.1.0 with 0 results and 3 artifacts
    let sarif_ok = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            dist_dir.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--jobs",
            "4",
            "--format",
            "sarif",
        ])
        .output()
        .expect("verify-ovb sarif ok");
    assert_eq!(sarif_ok.status.code(), Some(0));
    let ok_doc: serde_json::Value =
        serde_json::from_slice(&sarif_ok.stdout).expect("parse sarif ok");
    assert_eq!(ok_doc["version"], "2.1.0");
    assert_eq!(
        ok_doc["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(ok_doc["runs"][0]["artifacts"].as_array().unwrap().len(), 3);
    assert_eq!(ok_doc["runs"][0]["results"].as_array().unwrap().len(), 0);
    assert_eq!(
        ok_doc["runs"][0]["invocations"][0]["executionSuccessful"],
        true
    );

    // Add 1 bundle signed by untrusted key_b into dist/
    let art_rogue = dir.path().join("rogue.bin");
    std::fs::write(&art_rogue, b"rogue-payload").expect("write rogue");
    let rogue_ovb = dist_dir.join("bundle-4-rogue.ovb");
    assert!(Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            art_rogue.to_str().unwrap(),
            "--signer",
            key_b.to_str().unwrap(),
            "--output",
            rogue_ovb.to_str().unwrap(),
        ])
        .status()
        .expect("export rogue")
        .success());

    // Verify directory in parallel -> exit 1, SARIF reports OVB003-TRUST for rogue bundle
    let sarif_fail = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            dist_dir.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--jobs",
            "4",
            "--format",
            "sarif",
        ])
        .output()
        .expect("verify-ovb sarif fail");
    assert_eq!(sarif_fail.status.code(), Some(1));
    let fail_doc: serde_json::Value =
        serde_json::from_slice(&sarif_fail.stdout).expect("parse sarif fail");
    assert_eq!(fail_doc["version"], "2.1.0");
    assert_eq!(
        fail_doc["runs"][0]["artifacts"].as_array().unwrap().len(),
        4
    );
    assert_eq!(
        fail_doc["runs"][0]["invocations"][0]["executionSuccessful"],
        false
    );
    let results = fail_doc["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["ruleId"], "OVB003-TRUST");

    // Verify aliases (verify-release and verify-custody) also support batch + --fail-fast + --format json
    let release_batch = Command::new(arkhe_bin())
        .args([
            "verify-release",
            dist_dir.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--jobs",
            "2",
            "--fail-fast",
            "--format",
            "json",
        ])
        .output()
        .expect("verify-release batch");
    assert_eq!(release_batch.status.code(), Some(1));
    let release_json: serde_json::Value =
        serde_json::from_slice(&release_batch.stdout).expect("parse release json");
    assert_eq!(release_json["ok"], false);
    assert!(release_json["failed"].as_u64().unwrap() >= 1);

    let custody_batch = Command::new(arkhe_bin())
        .args([
            "verify-custody",
            dist_dir.join("bundle-1.ovb").to_str().unwrap(),
            dist_dir.join("bundle-2.ovb").to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--jobs",
            "2",
            "--format",
            "json",
        ])
        .output()
        .expect("verify-custody batch");
    assert_eq!(custody_batch.status.code(), Some(0));
    let custody_json: serde_json::Value =
        serde_json::from_slice(&custody_batch.stdout).expect("parse custody json");
    assert_eq!(custody_json["ok"], true);
    assert_eq!(custody_json["passed"], 2);
}

#[test]
fn cli_help_and_errors_support_pt_br_and_en_us_locales() {
    let help_pt = Command::new(arkhe_bin())
        .env("ARKHE_LANG", "pt-BR")
        .arg("--help")
        .output()
        .expect("run --help pt-BR");
    assert_eq!(help_pt.status.code(), Some(0));
    let pt_stdout = String::from_utf8_lossy(&help_pt.stdout);
    assert!(
        pt_stdout.contains("Verificação offline de pacotes .ovb"),
        "expected pt-BR help, got:\n{pt_stdout}"
    );

    let help_en = Command::new(arkhe_bin())
        .env("ARKHE_LANG", "en-US")
        .arg("--help")
        .output()
        .expect("run --help en-US");
    assert_eq!(help_en.status.code(), Some(0));
    let en_stdout = String::from_utf8_lossy(&help_en.stdout);
    assert!(
        en_stdout.contains("Offline verification of .ovb bundles"),
        "expected en-US help, got:\n{en_stdout}"
    );

    let err_pt = Command::new(arkhe_bin())
        .env("ARKHE_LANG", "pt-BR")
        .args([
            "verify-ovb",
            "--allow-untrusted-signer",
            "/nonexistent/missing.ovb",
        ])
        .output()
        .expect("run missing verify-ovb pt-BR");
    assert_eq!(err_pt.status.code(), Some(2));
    let pt_stderr = String::from_utf8_lossy(&err_pt.stderr);
    assert!(
        pt_stderr.contains("não foi possível ler o pacote"),
        "expected pt-BR error, got:\n{pt_stderr}"
    );

    let err_en = Command::new(arkhe_bin())
        .env("ARKHE_LANG", "en-US")
        .args([
            "verify-ovb",
            "--allow-untrusted-signer",
            "/nonexistent/missing.ovb",
        ])
        .output()
        .expect("run missing verify-ovb en-US");
    assert_eq!(err_en.status.code(), Some(2));
    let en_stderr = String::from_utf8_lossy(&err_en.stderr);
    assert!(
        en_stderr.contains("could not read bundle"),
        "expected en-US error, got:\n{en_stderr}"
    );
}

#[test]
fn cli_verify_ovb_requires_trust_root_by_default_across_all_aliases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("forged.ovb");

    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--output",
            bundle.to_str().unwrap(),
            "--seed",
            "4242",
        ])
        .output()
        .expect("export forged.ovb");
    assert!(export.status.success());

    let bundle_str = bundle.to_str().unwrap();
    let commands: &[&[&str]] = &[
        &["verify-ovb", bundle_str],
        &["verify-release", bundle_str],
        &["verify-custody", bundle_str],
        &["verify", "ovb", bundle_str],
        &["verify", "release", bundle_str],
        &["verify", "custody", bundle_str],
    ];

    for args in commands {
        let out = Command::new(arkhe_bin())
            .args(*args)
            .output()
            .expect("run verify without trust-root");
        assert_eq!(
            out.status.code(),
            Some(2),
            "command {:?} should fail closed with exit 2 without --trust-root",
            args
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--trust-root"),
            "command {:?} stderr should mention --trust-root, got:\n{stderr}",
            args
        );
    }
}

#[test]
fn cli_verify_ovb_allow_untrusted_signer_emits_warning_and_rejects_tampering() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bundle = dir.path().join("untrusted.ovb");
    let tampered = dir.path().join("untrusted-tampered.ovb");

    let export = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--output",
            bundle.to_str().unwrap(),
            "--seed",
            "4242",
        ])
        .output()
        .expect("export untrusted.ovb");
    assert!(export.status.success());

    // Opt-in structural verification warns loudly on stderr and succeeds structurally
    let structural = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            "--allow-untrusted-signer",
            bundle.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-ovb --allow-untrusted-signer");
    assert_eq!(structural.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&structural.stderr);
    assert!(
        stderr.contains("--allow-untrusted-signer"),
        "expected prominent warning on stderr, got:\n{stderr}"
    );
    let stdout = String::from_utf8_lossy(&structural.stdout);
    assert!(
        stdout.contains("signatário NÃO autenticado"),
        "expected unanchored notice in text output, got:\n{stdout}"
    );

    // Tampered bundle still fails structural verification even with --allow-untrusted-signer
    let tamper = Command::new(arkhe_bin())
        .args([
            "tamper-ovb",
            bundle.to_str().unwrap(),
            "--output",
            tampered.to_str().unwrap(),
            "--receipt",
            "0",
        ])
        .output()
        .expect("tamper bundle");
    assert!(tamper.status.success());

    let tampered_verify = Command::new(arkhe_bin())
        .args([
            "verify-ovb",
            "--allow-untrusted-signer",
            tampered.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("verify tampered bundle");
    assert_eq!(tampered_verify.status.code(), Some(1));
}
