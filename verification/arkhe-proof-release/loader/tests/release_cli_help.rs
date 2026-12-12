use std::process::Command;

fn release_bin() -> &'static str {
    env!("CARGO_BIN_EXE_release")
}

#[test]
fn release_help_flags_document_all_four_subcommands() {
    for flag in ["--help", "-h", "help"] {
        let out = Command::new(release_bin())
            .arg(flag)
            .env("ARKHE_LANG", "en-US")
            .output()
            .expect("run release help");
        assert!(
            out.status.success(),
            "release {flag} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for subcmd in [
            "capture-trust",
            "capture-trust-cosign",
            "verify-run",
            "inspect-local-abi",
        ] {
            assert!(
                stdout.contains(subcmd),
                "release {flag} output missing `{subcmd}`:\n{stdout}"
            );
        }
    }
}

#[test]
fn release_usage_error_includes_capture_trust_cosign_and_localizes() {
    let pt = Command::new(release_bin())
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run release with no args (pt-BR)");
    assert!(!pt.status.success());
    let pt_err = String::from_utf8_lossy(&pt.stderr);
    assert!(pt_err.contains("capture-trust-cosign"), "pt-BR stderr: {pt_err}");
    assert!(pt_err.contains("Uso:"), "pt-BR stderr: {pt_err}");

    let en = Command::new(release_bin())
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run release with no args (en-US)");
    assert!(!en.status.success());
    let en_err = String::from_utf8_lossy(&en.stderr);
    assert!(en_err.contains("capture-trust-cosign"), "en-US stderr: {en_err}");
    assert!(en_err.contains("Usage:"), "en-US stderr: {en_err}");
}
