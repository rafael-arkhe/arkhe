//! End-to-end CLI tests verifying `.ovb` export, verification, tampering,
//! inspection, and BLAKE3 hashing via the `arkhe` binary.

use std::process::Command;

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn cli_export_verify_tamper_and_inspect_ovb_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let valid_ovb = dir.path().join("demo.ovb");
    let tampered_ovb = dir.path().join("demo-tampered.ovb");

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

    // 2. Verify valid .ovb -> exit 0, 10/10 phases, 44/44 checks
    let verify_ok = Command::new(arkhe_bin())
        .args(["verify-ovb", valid_ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run verify-ovb");
    assert_eq!(verify_ok.status.code(), Some(0));
    let ok_json: serde_json::Value =
        serde_json::from_slice(&verify_ok.stdout).expect("parse verify-ovb json");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["passed_phases"], 10);
    assert_eq!(ok_json["total_phases"], 10);
    assert_eq!(ok_json["passed_checks"], 44);
    assert_eq!(ok_json["total_checks"], 44);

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
        .args(["verify-ovb", tampered_ovb.to_str().unwrap(), "--json"])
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
