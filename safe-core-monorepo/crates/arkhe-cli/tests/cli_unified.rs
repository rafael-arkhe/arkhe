//! Integration tests for the unified `arkhe` CLI dispatcher:
//! - top-level namespaces (`verify`, `oracle`, `release`, `tui`)
//! - `arkhe-l10n` rendering in both `pt-BR` and `en-US`
//! - `arkhe release --help` documenting all four subcommands including `capture-trust-cosign`
//! - subprocess delegation for `oracle`, `release`, and `tui`
//! - zero-network offline `arkhe verify` namespace

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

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

    let verify_missing_root = Command::new(arkhe_bin())
        .args(["verify", "ovb", ovb.to_str().unwrap(), "--json"])
        .output()
        .expect("run unanchored arkhe verify ovb");
    assert_eq!(verify_missing_root.status.code(), Some(2));

    let verify_unanchored = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            ovb.to_str().unwrap(),
            "--allow-untrusted-signer",
            "--json",
        ])
        .output()
        .expect("run allow-untrusted-signer arkhe verify ovb");
    assert_eq!(verify_unanchored.status.code(), Some(0));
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
    assert_eq!(out.status.code(), Some(3));
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stderr).expect("parse structured json error");
    assert_eq!(parsed["schema_version"], "arkhe.cli.v1");
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["exit_code"], 3);
    assert_eq!(parsed["error_code"], "HELPER_EXECUTION_FAILED");
    assert!(parsed["message"]
        .as_str()
        .unwrap_or("")
        .contains("could not execute"));
}

#[test]
fn top_level_help_exposes_init_and_signing_commands_in_both_locales() {
    for lang in ["pt-BR", "en-US"] {
        let out = Command::new(arkhe_bin())
            .arg("--help")
            .env("ARKHE_LANG", lang)
            .output()
            .expect("run arkhe --help");
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        for cmd in ["init", "keygen", "pack-ovb", "export-ovb"] {
            assert!(
                stdout.contains(cmd),
                "arkhe --help ({lang}) missing visible command `{cmd}`:\n{stdout}"
            );
        }
    }
}

#[test]
fn init_initializes_trust_store_and_verify_falls_back_to_default_trust_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let arkhe_home = dir.path().join("arkhe-home");
    let key_path = dir.path().join("signer.key");
    let pub_path = dir.path().join("signer.pub");
    let other_key_path = dir.path().join("other.key");
    let other_pub_path = dir.path().join("other.pub");
    let artifact_path = dir.path().join("release.bin");
    let bundle_path = dir.path().join("signed.ovb");
    let explicit_tr_path = dir.path().join("explicit-trust-root.json");

    fs::write(&artifact_path, b"arkhe-init-test-payload").expect("write artifact");

    // Generate two keypairs
    for (k, p) in [(&key_path, &pub_path), (&other_key_path, &other_pub_path)] {
        let kg = Command::new(arkhe_bin())
            .args([
                "keygen",
                "--output-key",
                k.to_str().unwrap(),
                "--output-pub",
                p.to_str().unwrap(),
            ])
            .output()
            .expect("run keygen");
        assert_eq!(kg.status.code(), Some(0));
    }
    let other_pub_hex = fs::read_to_string(&other_pub_path)
        .expect("read other pub")
        .trim()
        .to_string();
    fs::write(&explicit_tr_path, format!("[\"{other_pub_hex}\"]")).expect("write explicit tr");

    // Export signed bundle using `arkhe verify export-ovb` with real signing flags
    let export = Command::new(arkhe_bin())
        .args([
            "verify",
            "export-ovb",
            "--artifact",
            artifact_path.to_str().unwrap(),
            "--signer",
            &format!("file:{}", key_path.display()),
            "--output",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .expect("run arkhe verify export-ovb with signing flags");
    assert_eq!(
        export.status.code(),
        Some(0),
        "verify export-ovb failed: {}",
        String::from_utf8_lossy(&export.stderr)
    );

    // 1. Initialize store from --trust-root (with other key)
    let init1 = Command::new(arkhe_bin())
        .args(["init", "--trust-root", explicit_tr_path.to_str().unwrap()])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run arkhe init --trust-root");
    assert_eq!(
        init1.status.code(),
        Some(0),
        "init failed: {}",
        String::from_utf8_lossy(&init1.stderr)
    );
    assert!(arkhe_home.join("trusted_root.json").exists());

    // 2. Re-running init without --force fails closed (exit 2)
    let init_dup = Command::new(arkhe_bin())
        .args(["init", "--public-key", pub_path.to_str().unwrap()])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run duplicate arkhe init");
    assert_eq!(init_dup.status.code(), Some(2));

    // 3. Re-running init with --public-key <file> --force overwrites with signer's key
    let init_force = Command::new(arkhe_bin())
        .args([
            "init",
            "--public-key",
            pub_path.to_str().unwrap(),
            "--force",
        ])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run arkhe init --force");
    assert_eq!(
        init_force.status.code(),
        Some(0),
        "init --force failed: {}",
        String::from_utf8_lossy(&init_force.stderr)
    );

    // 4. `arkhe verify ovb` without --trust-root falls back to $ARKHE_HOME/trusted_root.json
    let verify_default = Command::new(arkhe_bin())
        .args(["verify", "ovb", bundle_path.to_str().unwrap(), "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run verify ovb with default trust root");
    assert_eq!(
        verify_default.status.code(),
        Some(0),
        "verify with default trust root failed: {}",
        String::from_utf8_lossy(&verify_default.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&verify_default.stdout).expect("parse verify json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["verdict_kind"], "verified");

    // 5. `--allow-untrusted-signer` skips the initialized trust root
    let verify_untrusted = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            bundle_path.to_str().unwrap(),
            "--allow-untrusted-signer",
            "--json",
        ])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run verify ovb with --allow-untrusted-signer");
    assert_eq!(verify_untrusted.status.code(), Some(0));
    let untrusted_parsed: serde_json::Value =
        serde_json::from_slice(&verify_untrusted.stdout).expect("parse untrusted json");
    assert_eq!(untrusted_parsed["verdict_kind"], "untrusted_signer");

    // 6. `verify attestation` without --trust-root fails with exit 2 when no store is initialized,
    //    and loads the initialized store when ARKHE_HOME is set
    let att_path = dir.path().join("att.json");
    fs::write(&att_path, "{}").expect("write dummy attestation");
    let empty_home = dir.path().join("empty-home");
    let att_missing_tr = Command::new(arkhe_bin())
        .args([
            "verify",
            "attestation",
            att_path.to_str().unwrap(),
            "--json",
        ])
        .env("ARKHE_HOME", &empty_home)
        .output()
        .expect("run verify attestation without trust root");
    assert_eq!(att_missing_tr.status.code(), Some(2));

    let att_with_store = Command::new(arkhe_bin())
        .args([
            "verify",
            "attestation",
            att_path.to_str().unwrap(),
            "--json",
        ])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run verify attestation with initialized trust root");
    // Dummy JSON fails attestation verification (exit 1), NOT missing trust root (exit 2)
    assert_eq!(att_with_store.status.code(), Some(1));
}

#[test]
fn stdin_piping_works_for_ovb_hashes_and_gguf_and_rejects_duplicate_dash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ovb_path = dir.path().join("pipe.ovb");
    let trust_root_path = dir.path().join("pipe-tr.json");
    let data_path = dir.path().join("payload.bin");
    let gguf_path = dir.path().join("minimal.gguf");

    let demo_pk = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&demo_pk)))
        .expect("write trust root");

    let export = Command::new(arkhe_bin())
        .args([
            "verify",
            "export-ovb",
            "--output",
            ovb_path.to_str().unwrap(),
        ])
        .output()
        .expect("export ovb");
    assert_eq!(export.status.code(), Some(0));
    let ovb_bytes = fs::read(&ovb_path).expect("read ovb");

    // 1. OVB verification via `-` stdin
    let mut child = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            "-",
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify ovb -");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&ovb_bytes)
        .expect("write ovb to stdin");
    let out = child.wait_with_output().expect("wait verify ovb -");
    assert_eq!(out.status.code(), Some(0));
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse json");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["verdict_kind"], "verified");

    // 2. Reject multiple `-` arguments in verify ovb with EXIT_INPUT (2)
    let dup_dash = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            "-",
            "-",
            "--trust-root",
            trust_root_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify ovb - -");
    assert_eq!(dup_dash.status.code(), Some(2));

    // 3. BLAKE3 and SHA-256 via `-` stdin match disk file digests
    let payload = b"arkhe-stdin-hash-verification-payload";
    fs::write(&data_path, payload).expect("write payload");

    let b3_file = Command::new(arkhe_bin())
        .args(["verify", "blake3", data_path.to_str().unwrap()])
        .output()
        .expect("run blake3 file");
    assert_eq!(b3_file.status.code(), Some(0));
    let b3_file_hex = String::from_utf8_lossy(&b3_file.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    let mut b3_child = Command::new(arkhe_bin())
        .args(["verify", "blake3", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn blake3 -");
    b3_child
        .stdin
        .take()
        .unwrap()
        .write_all(payload)
        .expect("write stdin");
    let b3_stdin = b3_child.wait_with_output().expect("wait blake3 -");
    assert_eq!(b3_stdin.status.code(), Some(0));
    let b3_stdin_hex = String::from_utf8_lossy(&b3_stdin.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(b3_file_hex, b3_stdin_hex);

    let sha_file = Command::new(arkhe_bin())
        .args(["verify", "sha256", data_path.to_str().unwrap()])
        .output()
        .expect("run sha256 file");
    assert_eq!(sha_file.status.code(), Some(0));
    let sha_file_hex = String::from_utf8_lossy(&sha_file.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();

    let mut sha_child = Command::new(arkhe_bin())
        .args(["verify", "sha256", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn sha256 -");
    sha_child
        .stdin
        .take()
        .unwrap()
        .write_all(payload)
        .expect("write stdin");
    let sha_stdin = sha_child.wait_with_output().expect("wait sha256 -");
    assert_eq!(sha_stdin.status.code(), Some(0));
    let sha_stdin_hex = String::from_utf8_lossy(&sha_stdin.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string();
    assert_eq!(sha_file_hex, sha_stdin_hex);

    // 4. GGUF verify and inspect via `-` stdin
    let mut gguf_bytes = Vec::new();
    gguf_bytes.extend_from_slice(b"GGUF");
    gguf_bytes.extend_from_slice(&3u32.to_le_bytes()); // version 3
    gguf_bytes.extend_from_slice(&0u64.to_le_bytes()); // tensor_count = 0
    gguf_bytes.extend_from_slice(&0u64.to_le_bytes()); // kv_count = 0
    fs::write(&gguf_path, &gguf_bytes).expect("write minimal gguf");

    for subcmd in ["gguf", "inspect-gguf"] {
        let mut gguf_child = Command::new(arkhe_bin())
            .args(["verify", subcmd, "-", "--json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gguf stdin");
        gguf_child
            .stdin
            .take()
            .unwrap()
            .write_all(&gguf_bytes)
            .expect("write gguf to stdin");
        let gguf_out = gguf_child.wait_with_output().expect("wait gguf stdin");
        assert_eq!(
            gguf_out.status.code(),
            Some(0),
            "verify {subcmd} - failed: {}",
            String::from_utf8_lossy(&gguf_out.stderr)
        );
        let gguf_json: serde_json::Value =
            serde_json::from_slice(&gguf_out.stdout).expect("parse gguf json");
        assert_eq!(gguf_json["ok"], true);
        assert_eq!(gguf_json["header"]["version"], 3);
    }
}

#[test]
fn output_flag_writes_text_json_and_sarif_reports_to_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ovb_path = dir.path().join("report.ovb");
    let trust_root_path = dir.path().join("report-tr.json");
    let json_report_path = dir.path().join("report.json");
    let sarif_report_path = dir.path().join("report.sarif");
    let text_report_path = dir.path().join("report.txt");
    let inspect_report_path = dir.path().join("inspect.json");

    let demo_pk = LocalMlDsa65Signer::from_demo_seed(2026).public_key_bytes();
    fs::write(&trust_root_path, format!("[\"{}\"]", encode_hex(&demo_pk)))
        .expect("write trust root");

    let export = Command::new(arkhe_bin())
        .args([
            "verify",
            "export-ovb",
            "--output",
            ovb_path.to_str().unwrap(),
        ])
        .output()
        .expect("export ovb");
    assert_eq!(export.status.code(), Some(0));

    // JSON report via -o
    let out_json = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            ovb_path.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
            "-o",
            json_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify ovb -o json");
    assert_eq!(out_json.status.code(), Some(0));
    assert!(out_json.stdout.is_empty());
    let parsed_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_report_path).expect("read json report"))
            .expect("parse json report");
    assert_eq!(parsed_json["ok"], true);

    // SARIF report via --output
    let out_sarif = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            ovb_path.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--format",
            "sarif",
            "--output",
            sarif_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify ovb --output sarif");
    assert_eq!(out_sarif.status.code(), Some(0));
    assert!(out_sarif.stdout.is_empty());
    let parsed_sarif: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sarif_report_path).expect("read sarif report"))
            .expect("parse sarif report");
    assert_eq!(parsed_sarif["version"], "2.1.0");

    // Text report via -o
    let out_text = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            ovb_path.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "-o",
            text_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify ovb -o text");
    assert_eq!(out_text.status.code(), Some(0));
    assert!(out_text.stdout.is_empty());
    let text_contents = fs::read_to_string(&text_report_path).expect("read text report");
    assert!(text_contents.contains("PASS"));

    // Inspect OVB JSON report via -o
    let out_inspect = Command::new(arkhe_bin())
        .args([
            "verify",
            "inspect-ovb",
            ovb_path.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
            "-o",
            inspect_report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run inspect-ovb -o");
    assert_eq!(out_inspect.status.code(), Some(0));
    assert!(out_inspect.stdout.is_empty());
    let inspect_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&inspect_report_path).expect("read inspect report"),
    )
    .expect("parse inspect report");
    assert_eq!(inspect_json["receipt_count"], 12);
}

#[test]
fn completion_generates_scripts_for_supported_shells_and_omits_hidden_aliases() {
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = Command::new(arkhe_bin())
            .args(["completion", shell])
            .env("ARKHE_LANG", "pt-BR")
            .output()
            .unwrap_or_else(|e| panic!("run arkhe completion {shell}: {e}"));
        assert!(
            out.status.success(),
            "arkhe completion {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let script = String::from_utf8_lossy(&out.stdout);
        assert!(
            !script.trim().is_empty(),
            "arkhe completion {shell} produced empty output"
        );
        for visible in ["verify", "release", "init", "completion", "trust-root"] {
            assert!(
                script.contains(visible),
                "completion script for {shell} missing visible subcommand `{visible}`"
            );
        }
        for hidden in [
            "verify-ovb",
            "verify-gguf",
            "verify-release",
            "verify-custody",
        ] {
            assert!(
                !script.contains(hidden),
                "completion script for {shell} leaked hidden legacy alias `{hidden}`"
            );
        }
    }
}

#[test]
fn help_renders_localized_examples_across_commands_in_pt_br_and_en_us() {
    let cases: &[(&[&str], &str, &str)] = &[
        (&["--help"], "Exemplos:", "Examples:"),
        (&["verify", "--help"], "Exemplos:", "Examples:"),
        (&["release", "--help"], "Exemplos:", "Examples:"),
        (&["init", "--help"], "Exemplos:", "Examples:"),
        (&["completion", "--help"], "Exemplos:", "Examples:"),
        (&["trust-root", "--help"], "Exemplos:", "Examples:"),
    ];

    for (args, pt_marker, en_marker) in cases {
        let pt = Command::new(arkhe_bin())
            .args(*args)
            .env("ARKHE_LANG", "pt-BR")
            .output()
            .unwrap_or_else(|e| panic!("run arkhe {:?} (pt-BR): {e}", args));
        assert!(pt.status.success());
        let pt_out = String::from_utf8_lossy(&pt.stdout);
        assert!(
            pt_out.contains(pt_marker),
            "arkhe {:?} (pt-BR) missing `{pt_marker}`:\n{pt_out}",
            args
        );

        let en = Command::new(arkhe_bin())
            .args(*args)
            .env("ARKHE_LANG", "en-US")
            .output()
            .unwrap_or_else(|e| panic!("run arkhe {:?} (en-US): {e}", args));
        assert!(en.status.success());
        let en_out = String::from_utf8_lossy(&en.stdout);
        assert!(
            en_out.contains(en_marker),
            "arkhe {:?} (en-US) missing `{en_marker}`:\n{en_out}",
            args
        );
        assert_ne!(pt_out, en_out);
    }
}

#[test]
fn trust_root_inspect_list_and_add_manage_local_keys_and_profiles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let arkhe_home = dir.path().join("arkhe-home-missing");

    // 1. Missing $ARKHE_HOME / trusted_root.json: inspect fails with clear localized message (exit 3)
    let inspect_missing_pt = Command::new(arkhe_bin())
        .args(["trust-root", "inspect"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run trust-root inspect (missing, pt-BR)");
    assert_eq!(inspect_missing_pt.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&inspect_missing_pt.stderr)
        .contains("nenhum trust root encontrado"));

    let inspect_missing_json = Command::new(arkhe_bin())
        .args(["trust-root", "inspect", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root inspect --json (missing)");
    assert_eq!(inspect_missing_json.status.code(), Some(3));
    let missing_err_json: serde_json::Value =
        serde_json::from_slice(&inspect_missing_json.stderr).expect("parse missing inspect json");
    assert_eq!(missing_err_json["schema_version"], "arkhe.cli.v1");
    assert_eq!(missing_err_json["ok"], false);
    assert_eq!(missing_err_json["exit_code"], 3);
    assert_eq!(missing_err_json["error_code"], "FILE_NOT_FOUND");
    assert!(missing_err_json["message"]
        .as_str()
        .unwrap_or("")
        .contains("no trust root found"));

    // 2. List with missing $ARKHE_HOME / trusted_root.json / trust-roots/ succeeds with clear localized output
    let list_empty = Command::new(arkhe_bin())
        .args(["trust-root", "list"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root list (empty)");
    assert!(list_empty.status.success());
    let list_empty_out = String::from_utf8_lossy(&list_empty.stdout);
    assert!(list_empty_out.contains("not initialized"));
    assert!(list_empty_out.contains("none found"));

    // 3. Add a valid ML-DSA-65 public key (creates trusted_root.json)
    let mldsa_pk_hex = LocalMlDsa65Signer::from_demo_seed(2026).public_key_hex();
    let expected_mldsa_fp = format!(
        "{}…{}",
        &mldsa_pk_hex[..4],
        &mldsa_pk_hex[mldsa_pk_hex.len() - 4..]
    );
    let add_first = Command::new(arkhe_bin())
        .args(["trust-root", "add", "--public-key", &mldsa_pk_hex])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root add first key");
    assert!(
        add_first.status.success(),
        "trust-root add failed: {}",
        String::from_utf8_lossy(&add_first.stderr)
    );
    assert!(String::from_utf8_lossy(&add_first.stdout).contains("added 1 key(s) (1 total)"));

    // 4. Inspect text and --json report path, key count, and short fingerprint
    let inspect_text = Command::new(arkhe_bin())
        .args(["trust-root", "inspect"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root inspect");
    assert!(inspect_text.status.success());
    let inspect_text_out = String::from_utf8_lossy(&inspect_text.stdout);
    assert!(inspect_text_out.contains("trusted_root.json"));
    assert!(inspect_text_out.contains("1"));
    assert!(inspect_text_out.contains(&expected_mldsa_fp));

    let inspect_json = Command::new(arkhe_bin())
        .args(["trust-root", "inspect", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root inspect --json");
    assert!(inspect_json.status.success());
    let inspect_val: serde_json::Value =
        serde_json::from_slice(&inspect_json.stdout).expect("parse inspect json");
    assert_eq!(inspect_val["ok"], true);
    assert_eq!(inspect_val["key_count"], 1);
    assert_eq!(
        inspect_val["fingerprints"],
        serde_json::json!([expected_mldsa_fp])
    );

    // 5. Deduplicate existing key (with 0x prefix and uppercase)
    let prefixed_upper = format!("0x{}", mldsa_pk_hex.to_uppercase());
    let add_dup = Command::new(arkhe_bin())
        .args(["trust-root", "add", "--public-key", &prefixed_upper])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root add duplicate");
    assert!(add_dup.status.success());
    assert!(String::from_utf8_lossy(&add_dup.stdout).contains("already contains"));

    // 6. Add a second valid key (32-byte Ed25519 hex) via positional arg
    let ed25519_hex = encode_hex(&[0xab_u8; 32]);
    let add_second = Command::new(arkhe_bin())
        .args(["trust-root", "add", &ed25519_hex])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root add second key");
    assert!(add_second.status.success());
    assert!(String::from_utf8_lossy(&add_second.stdout).contains("added 1 key(s) (2 total)"));

    // 7. Reject invalid key length and preserve original trusted_root.json byte-for-byte
    let active_file = arkhe_home.join("trusted_root.json");
    let before_invalid = fs::read(&active_file).expect("read trusted_root.json before invalid add");
    let add_invalid = Command::new(arkhe_bin())
        .args(["trust-root", "add", "--public-key", "deadbeef"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root add invalid key");
    assert_eq!(add_invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&add_invalid.stderr).contains("invalid trust root"));
    let after_invalid = fs::read(&active_file).expect("read trusted_root.json after invalid add");
    assert_eq!(
        before_invalid, after_invalid,
        "failed trust-root add must preserve original file"
    );

    // 8. Enumerate profiles in $ARKHE_HOME/trust-roots/ via list and list --json
    let profiles_dir = arkhe_home.join("trust-roots");
    fs::create_dir_all(&profiles_dir).expect("create trust-roots dir");
    fs::write(
        profiles_dir.join("prod.json"),
        format!("[\"{mldsa_pk_hex}\"]\n"),
    )
    .expect("write prod profile");
    fs::write(
        profiles_dir.join("staging.json"),
        format!("[\"{ed25519_hex}\"]\n"),
    )
    .expect("write staging profile");

    let list_json = Command::new(arkhe_bin())
        .args(["trust-root", "list", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root list --json");
    assert!(list_json.status.success());
    let list_val: serde_json::Value =
        serde_json::from_slice(&list_json.stdout).expect("parse list json");
    assert_eq!(list_val["ok"], true);
    assert_eq!(list_val["active"]["exists"], true);
    assert_eq!(list_val["active"]["key_count"], 2);
    let profiles = list_val["profiles"].as_array().expect("profiles array");
    assert_eq!(profiles.len(), 2);
    assert_eq!(profiles[0]["name"], "prod");
    assert_eq!(profiles[0]["key_count"], 1);
    assert_eq!(profiles[1]["name"], "staging");
    assert_eq!(profiles[1]["key_count"], 1);
}

#[test]
fn trust_root_remove_and_use_rotate_keys_and_switch_profiles() {
    let dir = tempfile::tempdir().expect("tempdir");
    let arkhe_home = dir.path().join("arkhe-home");
    let active_file = arkhe_home.join("trusted_root.json");
    let profiles_dir = arkhe_home.join("trust-roots");
    fs::create_dir_all(&profiles_dir).expect("create trust-roots dir");

    let mldsa_pk_hex = LocalMlDsa65Signer::from_demo_seed(2027).public_key_hex();
    let mldsa_fp_unicode = format!(
        "{}…{}",
        &mldsa_pk_hex[..4],
        &mldsa_pk_hex[mldsa_pk_hex.len() - 4..]
    );
    let mldsa_fp_ascii = format!(
        "{}...{}",
        &mldsa_pk_hex[..4],
        &mldsa_pk_hex[mldsa_pk_hex.len() - 4..]
    );

    let ed25519_a_hex = encode_hex(&[0xaa_u8; 32]);
    let ed25519_a_fp = format!(
        "{}…{}",
        &ed25519_a_hex[..4],
        &ed25519_a_hex[ed25519_a_hex.len() - 4..]
    );

    // Two distinct 32-byte Ed25519 keys that share the same short fingerprint (1122…eeff)
    let mut ambig_a = [0x01_u8; 32];
    ambig_a[0] = 0x11;
    ambig_a[1] = 0x22;
    ambig_a[30] = 0xee;
    ambig_a[31] = 0xff;
    let ambig_a_hex = encode_hex(&ambig_a);

    let mut ambig_b = [0x02_u8; 32];
    ambig_b[0] = 0x11;
    ambig_b[1] = 0x22;
    ambig_b[30] = 0xee;
    ambig_b[31] = 0xff;
    let ambig_b_hex = encode_hex(&ambig_b);

    let slh_dsa_hex = encode_hex(&[0x55_u8; 32]);
    let slh_dsa_fp = format!(
        "{}…{}",
        &slh_dsa_hex[..4],
        &slh_dsa_hex[slh_dsa_hex.len() - 4..]
    );

    // Seed active trust root with plain hex entries + a typed SLH-DSA-SHA2-128s entry
    let initial_trust_root = serde_json::json!([
        mldsa_pk_hex,
        ed25519_a_hex,
        ambig_a_hex,
        ambig_b_hex,
        {
            "suite": "slh-dsa-sha2-128s",
            "public_key_hex": slh_dsa_hex,
        }
    ]);
    fs::write(
        &active_file,
        format!(
            "{}\n",
            serde_json::to_string_pretty(&initial_trust_root).expect("serialize initial root")
        ),
    )
    .expect("write active trusted_root.json");

    // 1. Ambiguous short fingerprint is rejected without modifying trusted_root.json
    let before_ambig = fs::read(&active_file).expect("read before ambiguous remove");
    let ambig_err = Command::new(arkhe_bin())
        .args(["trust-root", "remove", "--fingerprint", "1122...eeff"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run remove ambiguous fingerprint");
    assert_eq!(ambig_err.status.code(), Some(2));
    let ambig_stderr = String::from_utf8_lossy(&ambig_err.stderr);
    assert!(
        ambig_stderr.contains("matches 2 distinct keys"),
        "expected ambiguous fingerprint error, got: {ambig_stderr}"
    );
    assert_eq!(
        before_ambig,
        fs::read(&active_file).expect("read after ambiguous remove"),
        "ambiguous remove must preserve trusted_root.json byte-for-byte"
    );

    // 2. Missing key is rejected without modifying trusted_root.json
    let missing_key_hex = encode_hex(&[0x99_u8; 32]);
    let missing_err = Command::new(arkhe_bin())
        .args(["trust-root", "remove", "--public-key", &missing_key_hex])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run remove missing key");
    assert_eq!(missing_err.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&missing_err.stderr).contains("não encontrada"),
        "expected pt-BR key not found error"
    );
    assert_eq!(
        before_ambig,
        fs::read(&active_file).expect("read after missing key remove"),
        "missing key remove must preserve trusted_root.json byte-for-byte"
    );

    // 3. Remove one ambiguous key by full hex (via `rm` alias and 0x uppercase prefix)
    let rm_ambig_a = Command::new(arkhe_bin())
        .args([
            "trust-root",
            "rm",
            "--public-key",
            &format!("0x{}", ambig_a_hex.to_uppercase()),
        ])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root rm by hex");
    assert!(
        rm_ambig_a.status.success(),
        "trust-root rm failed: {}",
        String::from_utf8_lossy(&rm_ambig_a.stderr)
    );
    assert!(String::from_utf8_lossy(&rm_ambig_a.stdout).contains("removed 1 key(s) (4 remaining)"));

    // 4. Now 1122…eeff is unambiguous; remove the second key by Unicode fingerprint
    let rm_ambig_b = Command::new(arkhe_bin())
        .args(["trust-root", "remove", "--fingerprint", "1122…eeff"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root remove by unicode fingerprint");
    assert!(
        rm_ambig_b.status.success(),
        "trust-root remove by fingerprint failed: {}",
        String::from_utf8_lossy(&rm_ambig_b.stderr)
    );
    assert!(String::from_utf8_lossy(&rm_ambig_b.stdout).contains("removed 1 key(s) (3 remaining)"));

    // 5. Remove ML-DSA-65 key by ASCII fingerprint (`...`) and confirm typed SLH-DSA entry is preserved
    let rm_mldsa = Command::new(arkhe_bin())
        .args(["trust-root", "remove", "--fingerprint", &mldsa_fp_ascii])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root remove by ascii fingerprint");
    assert!(
        rm_mldsa.status.success(),
        "trust-root remove mldsa failed: {}",
        String::from_utf8_lossy(&rm_mldsa.stderr)
    );
    assert!(String::from_utf8_lossy(&rm_mldsa.stdout).contains("removed 1 key(s) (2 remaining)"));

    let raw_after_mldsa = fs::read_to_string(&active_file).expect("read active file");
    assert!(
        raw_after_mldsa.contains("slh-dsa-sha2-128s"),
        "typed suite entry must be preserved after removal: {raw_after_mldsa}"
    );

    // 6. Inspect --json reflects remaining Ed25519 + SLH-DSA keys
    let inspect_after_rm = Command::new(arkhe_bin())
        .args(["trust-root", "inspect", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root inspect --json after remove");
    assert!(inspect_after_rm.status.success());
    let inspect_val: serde_json::Value =
        serde_json::from_slice(&inspect_after_rm.stdout).expect("parse inspect json");
    assert_eq!(inspect_val["ok"], true);
    assert_eq!(inspect_val["key_count"], 2);
    assert_eq!(
        inspect_val["fingerprints"],
        serde_json::json!([ed25519_a_fp, slh_dsa_fp])
    );

    // 7. Removing the last remaining keys without --allow-empty fails closed without modifying disk
    let before_empty_fail = fs::read(&active_file).expect("read before empty fail");
    let rm_all_no_flag = Command::new(arkhe_bin())
        .args(["trust-root", "remove", &ed25519_a_hex, &slh_dsa_hex])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run remove all without --allow-empty");
    assert_eq!(rm_all_no_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&rm_all_no_flag.stderr).contains("--allow-empty"));
    assert_eq!(
        before_empty_fail,
        fs::read(&active_file).expect("read after empty fail"),
        "refused empty remove must preserve trusted_root.json byte-for-byte"
    );

    // 8. Removing all remaining keys WITH --allow-empty succeeds and writes []
    let rm_all_allowed = Command::new(arkhe_bin())
        .args([
            "trust-root",
            "remove",
            &ed25519_a_hex,
            &slh_dsa_hex,
            "--allow-empty",
        ])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run remove all with --allow-empty");
    assert!(
        rm_all_allowed.status.success(),
        "remove --allow-empty failed: {}",
        String::from_utf8_lossy(&rm_all_allowed.stderr)
    );
    assert!(
        String::from_utf8_lossy(&rm_all_allowed.stdout).contains("removed 2 key(s) (0 remaining)")
    );

    // 9. Create named profiles (prod, staging, broken) and switch between them with `use` / `switch`
    fs::write(
        profiles_dir.join("prod.json"),
        format!("[\"{mldsa_pk_hex}\"]\n"),
    )
    .expect("write prod profile");
    fs::write(
        profiles_dir.join("staging.json"),
        format!("[\"{ed25519_a_hex}\"]\n"),
    )
    .expect("write staging profile");
    fs::write(profiles_dir.join("broken.json"), "not valid json\n").expect("write broken profile");

    let use_prod = Command::new(arkhe_bin())
        .args(["trust-root", "use", "prod"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root use prod");
    assert!(
        use_prod.status.success(),
        "trust-root use prod failed: {}",
        String::from_utf8_lossy(&use_prod.stderr)
    );
    assert!(String::from_utf8_lossy(&use_prod.stdout).contains("Activated profile `prod`"));

    let inspect_prod = Command::new(arkhe_bin())
        .args(["trust-root", "inspect", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("inspect after use prod");
    assert!(inspect_prod.status.success());
    let prod_val: serde_json::Value =
        serde_json::from_slice(&inspect_prod.stdout).expect("parse prod inspect json");
    assert_eq!(prod_val["key_count"], 1);
    assert_eq!(
        prod_val["fingerprints"],
        serde_json::json!([mldsa_fp_unicode])
    );

    // 10. Switch to staging via `switch` alias (pt-BR)
    let switch_staging = Command::new(arkhe_bin())
        .args(["trust-root", "switch", "staging"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run trust-root switch staging");
    assert!(
        switch_staging.status.success(),
        "trust-root switch staging failed: {}",
        String::from_utf8_lossy(&switch_staging.stderr)
    );
    assert!(String::from_utf8_lossy(&switch_staging.stdout).contains("Perfil `staging` ativado"));

    let inspect_staging = Command::new(arkhe_bin())
        .args(["trust-root", "inspect", "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("inspect after switch staging");
    assert!(inspect_staging.status.success());
    let staging_val: serde_json::Value =
        serde_json::from_slice(&inspect_staging.stdout).expect("parse staging inspect json");
    assert_eq!(staging_val["key_count"], 1);
    assert_eq!(
        staging_val["fingerprints"],
        serde_json::json!([ed25519_a_fp])
    );

    // 11. Fail closed on missing profile, invalid JSON profile, and path traversal without touching disk
    let active_before_use_errors = fs::read(&active_file).expect("read active before use errors");

    let use_missing = Command::new(arkhe_bin())
        .args(["trust-root", "use", "nonexistent"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root use missing");
    assert_eq!(use_missing.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&use_missing.stderr).contains("profile `nonexistent` not found")
    );

    let use_broken = Command::new(arkhe_bin())
        .args(["trust-root", "use", "broken"])
        .env("ARKHE_HOME", &arkhe_home)
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run trust-root use broken");
    assert_eq!(use_broken.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&use_broken.stderr).contains("invalid trust root"));

    for bad_name in ["", "../evil", "nested/prod", r"nested\prod", ".."] {
        let use_bad = Command::new(arkhe_bin())
            .args(["trust-root", "use", bad_name])
            .env("ARKHE_HOME", &arkhe_home)
            .env("ARKHE_LANG", "en-US")
            .output()
            .expect("run trust-root use bad profile name");
        assert_eq!(
            use_bad.status.code(),
            Some(2),
            "bad profile name `{bad_name}` must fail closed"
        );
        assert!(
            String::from_utf8_lossy(&use_bad.stderr).contains("invalid profile name"),
            "expected invalid profile name error for `{bad_name}`"
        );
    }

    assert_eq!(
        active_before_use_errors,
        fs::read(&active_file).expect("read active after use errors"),
        "failed trust-root use calls must preserve trusted_root.json byte-for-byte"
    );
}

#[test]
fn test_keygen_refuses_overwrite_without_force() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("operator.key");
    let pub_path = dir.path().join("operator.pub");

    let first = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run initial arkhe keygen");
    assert!(
        first.status.success(),
        "initial keygen failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let orig_key_bytes = fs::read(&key_path).expect("read original private key");
    let orig_pub_bytes = fs::read(&pub_path).expect("read original public key");

    let second = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run duplicate arkhe keygen without --force");
    assert!(
        !second.status.success(),
        "second keygen without --force must fail closed"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("--force"),
        "stderr must guide operator to use --force: {stderr}"
    );
    assert!(
        stderr.contains(&key_path.display().to_string()),
        "stderr must mention conflicting key path: {stderr}"
    );
    assert_eq!(
        fs::read(&key_path).expect("read private key after refused overwrite"),
        orig_key_bytes,
        "existing private key must be preserved byte-for-byte"
    );
    assert_eq!(
        fs::read(&pub_path).expect("read public key after refused overwrite"),
        orig_pub_bytes,
        "existing public key must be preserved byte-for-byte"
    );

    // Colliding only on output-pub must also fail closed and not leave an orphaned private key.
    let fresh_key_path = dir.path().join("fresh.key");
    let pub_collision = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            fresh_key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen with colliding output-pub");
    assert!(
        !pub_collision.status.success(),
        "keygen with existing --output-pub without --force must fail closed"
    );
    let pub_stderr = String::from_utf8_lossy(&pub_collision.stderr);
    assert!(
        pub_stderr.contains("--force") && pub_stderr.contains(&pub_path.display().to_string()),
        "stderr must mention conflicting pub path and --force: {pub_stderr}"
    );
    assert!(
        !fresh_key_path.exists(),
        "failed keygen must not leave an orphaned private key on disk"
    );
    assert_eq!(
        fs::read(&pub_path).expect("read public key after pub collision"),
        orig_pub_bytes,
        "existing public key must remain untouched"
    );
}

#[test]
fn test_keygen_allows_overwrite_with_force() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key_path = dir.path().join("operator.key");
    let pub_path = dir.path().join("operator.pub");

    let first = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run initial arkhe keygen");
    assert!(
        first.status.success(),
        "initial keygen failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );

    let orig_key_bytes = fs::read(&key_path).expect("read original private key");
    let orig_pub_bytes = fs::read(&pub_path).expect("read original public key");

    let forced = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
            "--force",
        ])
        .output()
        .expect("run arkhe keygen --force");
    assert!(
        forced.status.success(),
        "keygen --force failed: {}",
        String::from_utf8_lossy(&forced.stderr)
    );

    let new_key_bytes = fs::read(&key_path).expect("read overwritten private key");
    let new_pub_bytes = fs::read(&pub_path).expect("read overwritten public key");
    assert_ne!(
        new_key_bytes, orig_key_bytes,
        "keygen --force must replace the private key"
    );
    assert_ne!(
        new_pub_bytes, orig_pub_bytes,
        "keygen --force must replace the public key"
    );

    let reloaded = LocalMlDsa65Signer::load_from_file(&key_path).expect("load overwritten key");
    assert_eq!(
        reloaded.public_key_hex(),
        String::from_utf8_lossy(&new_pub_bytes).trim(),
        "overwritten private and public keys must match"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "overwritten private key must keep mode 0600");
    }
}

#[test]
fn cli_json_errors_return_stable_error_code_and_exit_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let arkhe_home = dir.path().join("arkhe-home");
    let key_path = dir.path().join("signer.key");
    let pub_path = dir.path().join("signer.pub");
    let artifact_path = dir.path().join("artifact.bin");
    let valid_ovb = dir.path().join("valid.ovb");
    let tampered_ovb = dir.path().join("tampered.ovb");
    let packed_ovb = dir.path().join("packed.ovb");
    let trust_root_path = dir.path().join("trust_root.json");

    fs::write(&artifact_path, b"arkhe-json-contract-test-payload").expect("write artifact");

    // 1. Argumento inválido com `--json` -> exit 2 + CliJsonEnvelope válido (INVALID_ARGUMENTS)
    let invalid_flag = Command::new(arkhe_bin())
        .args(["verify", "ovb", "--flag-inexistente", "--json"])
        .output()
        .expect("run verify ovb with unknown flag and --json");
    assert_eq!(invalid_flag.status.code(), Some(2));
    let invalid_flag_json: serde_json::Value = serde_json::from_slice(&invalid_flag.stderr)
        .expect("invalid flag with --json must emit valid JSON on stderr");
    assert_eq!(invalid_flag_json["schema_version"], "arkhe.cli.v1");
    assert_eq!(invalid_flag_json["ok"], false);
    assert_eq!(invalid_flag_json["exit_code"], 2);
    assert_eq!(invalid_flag_json["error_code"], "INVALID_ARGUMENTS");
    assert!(
        !invalid_flag_json["message"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "message must be non-empty"
    );

    let missing_required = Command::new(arkhe_bin())
        .args(["keygen", "--json"])
        .output()
        .expect("run keygen missing required args with --json");
    assert_eq!(missing_required.status.code(), Some(2));
    let missing_req_json: serde_json::Value = serde_json::from_slice(&missing_required.stderr)
        .expect("missing required arg with --json must emit valid JSON on stderr");
    assert_eq!(missing_req_json["schema_version"], "arkhe.cli.v1");
    assert_eq!(missing_req_json["ok"], false);
    assert_eq!(missing_req_json["exit_code"], 2);
    assert_eq!(missing_req_json["error_code"], "INVALID_ARGUMENTS");

    // 2. Suporte a `--json` em subcomandos críticos (`keygen`, `init`, `export-ovb`, `pack-ovb`,
    //    `tamper-ovb`, `verify blake3`, `verify sha256`, `verify info`, `trust-root add/remove`)
    let keygen_out = Command::new(arkhe_bin())
        .args([
            "keygen",
            "--output-key",
            key_path.to_str().unwrap(),
            "--output-pub",
            pub_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run keygen --json");
    assert_eq!(keygen_out.status.code(), Some(0));
    let keygen_json: serde_json::Value =
        serde_json::from_slice(&keygen_out.stdout).expect("parse keygen --json");
    assert_eq!(keygen_json["schema_version"], "arkhe.cli.v1");
    assert_eq!(keygen_json["ok"], true);
    assert_eq!(keygen_json["exit_code"], 0);
    assert!(keygen_json["data"]["fingerprint"].is_string());

    let init_out = Command::new(arkhe_bin())
        .args(["init", "--public-key", pub_path.to_str().unwrap(), "--json"])
        .env("ARKHE_HOME", &arkhe_home)
        .output()
        .expect("run init --json");
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("parse init --json");
    assert_eq!(init_json["ok"], true);
    assert_eq!(init_json["exit_code"], 0);
    assert_eq!(init_json["data"]["key_count"], 1);

    let pub_hex = fs::read_to_string(&pub_path)
        .expect("read pub")
        .trim()
        .to_string();
    fs::write(&trust_root_path, format!("[\"{pub_hex}\"]")).expect("write trust root");

    let export_out = Command::new(arkhe_bin())
        .args([
            "export-ovb",
            "--artifact",
            artifact_path.to_str().unwrap(),
            "--signer",
            &format!("file:{}", key_path.display()),
            "--output",
            valid_ovb.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run export-ovb --json");
    assert_eq!(
        export_out.status.code(),
        Some(0),
        "export-ovb --json failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_json: serde_json::Value =
        serde_json::from_slice(&export_out.stdout).expect("parse export-ovb --json");
    assert_eq!(export_json["ok"], true);
    assert_eq!(export_json["exit_code"], 0);
    assert!(export_json["data"]["bundle_id"].is_string());

    let raw_key_path = dir.path().join("raw-signing.key");
    let raw_sk = arkhe_verify_wasm::pqc::deterministic_mldsa65_secret_key_bytes(2026);
    fs::write(&raw_key_path, raw_sk).expect("write raw signing key");

    let pack_out = Command::new(arkhe_bin())
        .args([
            "pack-ovb",
            "--artifact",
            artifact_path.to_str().unwrap(),
            "--signing-key",
            raw_key_path.to_str().unwrap(),
            "--output",
            packed_ovb.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run pack-ovb --json");
    assert_eq!(
        pack_out.status.code(),
        Some(0),
        "pack-ovb --json failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let pack_json: serde_json::Value =
        serde_json::from_slice(&pack_out.stdout).expect("parse pack-ovb --json");
    assert_eq!(pack_json["ok"], true);
    assert_eq!(pack_json["exit_code"], 0);

    let tamper_out = Command::new(arkhe_bin())
        .args([
            "verify",
            "tamper-ovb",
            valid_ovb.to_str().unwrap(),
            "--output",
            tampered_ovb.to_str().unwrap(),
            "--receipt",
            "1",
            "--json",
        ])
        .output()
        .expect("run tamper-ovb --json");
    assert_eq!(tamper_out.status.code(), Some(0));
    let tamper_json: serde_json::Value =
        serde_json::from_slice(&tamper_out.stdout).expect("parse tamper-ovb --json");
    assert_eq!(tamper_json["ok"], true);
    assert_eq!(tamper_json["data"]["receipt"], 1);

    for hash_cmd in ["blake3", "sha256"] {
        let out = Command::new(arkhe_bin())
            .args([
                "verify",
                hash_cmd,
                artifact_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run hash --json");
        assert_eq!(out.status.code(), Some(0));
        let val: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse hash --json");
        assert_eq!(val["ok"], true);
        assert_eq!(val["data"]["algorithm"], hash_cmd);
        assert_eq!(val["data"]["digest"].as_str().unwrap_or("").len(), 64);
    }

    let info_out = Command::new(arkhe_bin())
        .args(["verify", "info", "--json"])
        .output()
        .expect("run verify info --json");
    assert_eq!(info_out.status.code(), Some(0));
    let info_json: serde_json::Value =
        serde_json::from_slice(&info_out.stdout).expect("parse verify info --json");
    assert_eq!(info_json["ok"], true);
    assert!(info_json["data"]["version"].is_string());

    // 3. Falha de verificação com `--json` -> exit 1 + error_code VERIFICATION_FAILED
    let verify_fail = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            tampered_ovb.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify ovb on tampered bundle with --json");
    assert_eq!(verify_fail.status.code(), Some(1));
    let report_json: serde_json::Value =
        serde_json::from_slice(&verify_fail.stdout).expect("parse failed verification stdout");
    assert_eq!(report_json["ok"], false);
    let fail_env: serde_json::Value = serde_json::from_slice(&verify_fail.stderr)
        .expect("parse failed verification stderr envelope");
    assert_eq!(fail_env["schema_version"], "arkhe.cli.v1");
    assert_eq!(fail_env["ok"], false);
    assert_eq!(fail_env["exit_code"], 1);
    assert_eq!(fail_env["error_code"], "VERIFICATION_FAILED");

    // 4. Arquivo inexistente com `--json` -> exit 3 + error_code FILE_NOT_FOUND
    let missing_file = dir.path().join("nao-existe.ovb");
    let verify_missing = Command::new(arkhe_bin())
        .args([
            "verify",
            "ovb",
            missing_file.to_str().unwrap(),
            "--trust-root",
            trust_root_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run verify ovb on missing file with --json");
    assert_eq!(verify_missing.status.code(), Some(3));
    let missing_env: serde_json::Value =
        serde_json::from_slice(&verify_missing.stderr).expect("parse missing file stderr envelope");
    assert_eq!(missing_env["schema_version"], "arkhe.cli.v1");
    assert_eq!(missing_env["ok"], false);
    assert_eq!(missing_env["exit_code"], 3);
    assert_eq!(missing_env["error_code"], "FILE_NOT_FOUND");

    let blake3_missing = Command::new(arkhe_bin())
        .args(["verify", "blake3", missing_file.to_str().unwrap(), "--json"])
        .output()
        .expect("run verify blake3 on missing file with --json");
    assert_eq!(blake3_missing.status.code(), Some(3));
    let blake3_env: serde_json::Value = serde_json::from_slice(&blake3_missing.stderr)
        .expect("parse blake3 missing file stderr envelope");
    assert_eq!(blake3_env["schema_version"], "arkhe.cli.v1");
    assert_eq!(blake3_env["ok"], false);
    assert_eq!(blake3_env["exit_code"], 3);
    assert_eq!(blake3_env["error_code"], "FILE_NOT_FOUND");
}
