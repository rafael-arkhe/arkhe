use std::process::Command;

fn release_bin() -> &'static str {
    env!("CARGO_BIN_EXE_release")
}

#[test]
fn release_help_flags_exit_zero_and_document_all_subcommands() {
    for flag in ["--help", "-h", "help"] {
        let output = Command::new(release_bin())
            .arg(flag)
            .output()
            .expect("run release help");
        assert_eq!(
            output.status.code(),
            Some(0),
            "expected exit code 0 for `release {flag}`, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        for subcommand in [
            "capture-trust-cosign",
            "capture-trust",
            "verify-run",
            "inspect-local-abi",
        ] {
            assert!(
                stdout.contains(subcommand),
                "expected `{subcommand}` in `release {flag}` output:\n{stdout}"
            );
        }
    }
}

#[test]
fn release_invalid_usage_exits_nonzero_and_lists_all_subcommands() {
    let output = Command::new(release_bin())
        .arg("unknown-subcommand")
        .output()
        .expect("run release unknown-subcommand");
    assert_ne!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    for subcommand in [
        "capture-trust-cosign",
        "capture-trust",
        "verify-run",
        "inspect-local-abi",
    ] {
        assert!(
            stderr.contains(subcommand),
            "expected `{subcommand}` in usage error:\n{stderr}"
        );
    }
}
