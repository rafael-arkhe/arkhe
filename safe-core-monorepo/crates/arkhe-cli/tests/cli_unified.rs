//! Integration tests for the unified `arkhe` CLI dispatcher:
//! - top-level namespaces (`verify`, `oracle`, `release`, `tui`)
//! - `arkhe-l10n` rendering in both `pt-BR` and `en-US`
//! - `arkhe release --help` documenting all four subcommands including `capture-trust-cosign`
//! - subprocess delegation for `oracle`, `release`, and `tui`
//! - zero-network offline `arkhe verify` namespace

use std::fs;
use std::process::Command;

use arkhe_verify::encoding::encode_hex;
use arkhe_verify::{LocalMlDsa65Signer, OvbSigner};

fn arkhe_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arkhe")
}

#[test]
fn top_level_help_lists_unified_namespaces_in_pt_br_and_en_us() {
    let pt = Command::new(arkhe_bin())
        .arg("--help")
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe --help in pt-BR");
    assert!(pt.status.success());
    let pt_out = String::from_utf8_lossy(&pt.stdout);
    for ns in ["verify", "oracle", "release", "tui"] {
        assert!(
            pt_out.contains(ns),
            "pt-BR help missing namespace `{ns}`:\n{pt_out}"
        );
    }
    assert!(
        pt_out.contains("CLI unificado"),
        "expected pt-BR localized description:\n{pt_out}"
    );

    let en = Command::new(arkhe_bin())
        .arg("--help")
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run arkhe --help in en-US");
    assert!(en.status.success());
    let en_out = String::from_utf8_lossy(&en.stdout);
    for ns in ["verify", "oracle", "release", "tui"] {
        assert!(
            en_out.contains(ns),
            "en-US help missing namespace `{ns}`:\n{en_out}"
        );
    }
    assert!(
        en_out.contains("Unified CLI"),
        "expected en-US localized description:\n{en_out}"
    );
    assert_ne!(pt_out, en_out);
}

#[test]
fn release_help_exposes_all_four_subcommands_in_both_locales() {
    for (lang, expected_marker) in [("pt-BR", "Cosign"), ("en-US", "Cosign")] {
        let out = Command::new(arkhe_bin())
            .args(["release", "--help"])
            .env("ARKHE_LANG", lang)
            .output()
            .expect("run arkhe release --help");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        for sub in [
            "capture-trust",
            "capture-trust-cosign",
            "verify-run",
            "inspect-local-abi",
        ] {
            assert!(
                stdout.contains(sub),
                "arkhe release --help ({lang}) missing `{sub}`:\n{stdout}"
            );
        }
        assert!(stdout.contains(expected_marker));
    }
}

#[test]
fn verify_namespace_works_offline_and_localizes_info() {
    let pt = Command::new(arkhe_bin())
        .args(["verify", "info"])
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe verify info in pt-BR");
    assert!(pt.status.success());
    assert!(String::from_utf8_lossy(&pt.stdout).contains("Núcleo unificado"));

    let en = Command::new(arkhe_bin())
        .args(["verify", "info"])
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run arkhe verify info in en-US");
    assert!(en.status.success());
    assert!(String::from_utf8_lossy(&en.stdout).contains("Unified core"));

    let dir = tempfile::tempdir().expect("tempdir");
    let ovb = dir.path().join("unified.ovb");
    let trust_root = dir.path().join("unified-trust-root.json");
    let pub_hex = LocalMlDsa65Signer::from_demo_seed(2026).public_key_hex();
    fs::write(&trust_root, format!("[\"{pub_hex}\"]")).expect("write trust root");
    let export = Command::new(arkhe_bin())
        .args(["verify", "export-ovb", "--output", ovb.to_str().unwrap()])
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run arkhe verify export-ovb");
    assert!(export.status.success());
    assert!(String::from_utf8_lossy(&export.stdout).contains("Exported .ovb bundle"));

    let verify_unanchored = Command::new(arkhe_bin())
        .args(["verify", "ovb", ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run unanchored arkhe verify ovb");
    assert_eq!(verify_unanchored.status.code(), Some(1));
    let unanchored_parsed: serde_json::Value =
        serde_json::from_slice(&verify_unanchored.stdout).expect("parse unanchored json");
    assert_eq!(unanchored_parsed["ok"], false);
    assert_eq!(unanchored_parsed["verdict_kind"], "untrusted_signer");

    let trust_root_path = dir.path().join("unified-trust-root.json");
    let demo_pk = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&demo_pk)))
        .expect("write trust root");

    let verify = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run arkhe verify ovb");
    assert_eq!(verify.status.code(), Some(0));
    let parsed: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("parse verify ovb json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["verdict_kind"], "verified");
}

#[cfg(unix)]
#[test]
fn oracle_release_and_tui_delegate_to_configured_helpers() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let stub = dir.path().join("echo_args.sh");
    fs::write(&stub, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").expect("write stub");
    let mut perms = fs::metadata(&stub).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&stub, perms).unwrap();

    // Oracle delegation
    let oracle = Command::new(arkhe_bin())
        .args([
            "oracle",
            "--oracle",
            "127.0.0.1:50051",
            "--json",
            "portal",
            "status",
        ])
        .env("ARKHE_ORACLE_HELPER", &stub)
        .output()
        .expect("run arkhe oracle portal status");
    assert!(oracle.status.success());
    let oracle_args: Vec<String> = String::from_utf8_lossy(&oracle.stdout)
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        oracle_args,
        vec!["--oracle", "127.0.0.1:50051", "--json", "portal", "status"]
    );

    // Release delegation
    let release = Command::new(arkhe_bin())
        .args([
            "release",
            "capture-trust-cosign",
            "/usr/bin/cosign",
            "/tmp/trust",
        ])
        .env("ARKHE_RELEASE_BIN", &stub)
        .output()
        .expect("run arkhe release capture-trust-cosign");
    assert!(release.status.success());
    let release_args: Vec<String> = String::from_utf8_lossy(&release.stdout)
        .lines()
        .map(String::from)
        .collect();
    assert_eq!(
        release_args,
        vec!["capture-trust-cosign", "/usr/bin/cosign", "/tmp/trust"]
    );

    // TUI delegation
    let tui = Command::new(arkhe_bin())
        .args(["tui", "--demo"])
        .env("ARKHE_TUI_BIN", &stub)
        .output()
        .expect("run arkhe tui");
    assert!(tui.status.success());
    assert_eq!(String::from_utf8_lossy(&tui.stdout).trim(), "--demo");
}

#[test]
fn missing_oracle_helper_returns_structured_json_error_when_json_flag_set() {
    let out = Command::new(arkhe_bin())
        .args([
            "oracle",
            "--helper-bin",
            "/nonexistent/arkhe-oracle-helper-missing",
            "--json",
            "portal",
            "status",
        ])
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run arkhe oracle with missing helper");
    assert_eq!(out.status.code(), Some(2));
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("parse structured json error");
    assert_eq!(parsed["ok"], false);
    assert!(parsed["error"]
        .as_str()
        .unwrap_or("")
        .contains("could not execute"));
}
