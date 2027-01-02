"""Tests for Cargo path-filter validation in tools/scripts/validate_workflows.py."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "tools" / "scripts" / "validate_workflows.py"


def _load_validator_module():
    spec = importlib.util.spec_from_file_location("validate_workflows", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_transitive_cargo_deps_dev_and_workspace_detected(tmp_path: Path) -> None:
    mod = _load_validator_module()

    _write(
        tmp_path / "Cargo.toml",
        """
[workspace]
members = ["crates/app", "crates/mid", "crates/leaf", "crates/devutil"]

[workspace.dependencies]
leaf = { path = "crates/leaf" }
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "app" / "Cargo.toml",
        """
[package]
name = "app"
version = "0.1.0"

[dependencies]
mid = { path = "../mid" }

[dev-dependencies]
devutil = { path = "../devutil" }
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "mid" / "Cargo.toml",
        """
[package]
name = "mid"
version = "0.1.0"

[dependencies]
leaf-renamed = { package = "leaf", workspace = true }
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "leaf" / "Cargo.toml",
        """
[package]
name = "leaf"
version = "0.1.0"
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "devutil" / "Cargo.toml",
        """
[package]
name = "devutil"
version = "0.1.0"
""".lstrip(),
    )

    wf = tmp_path / ".github" / "workflows" / "ci.yml"
    _write(
        wf,
        """
name: CI
on:
  pull_request:
    paths:
      - "crates/app/**"
      - "crates/mid/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test -p app
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, wf)
    missing = [f.message for f in findings if f.rule == "missing-cargo-path-dependency"]
    assert any("crates/leaf/**" in msg for msg in missing)
    assert any("crates/devutil/**" in msg for msg in missing)

    # CLI must exit non-zero when a local path dependency is omitted.
    proc = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "crates/leaf/**" in proc.stdout
    assert "crates/devutil/**" in proc.stdout

    # Once all transitive local deps are added, CLI exits 0.
    _write(
        wf,
        """
name: CI
on:
  pull_request:
    paths:
      - "crates/app/**"
      - "crates/mid/**"
      - "crates/leaf/**"
      - "crates/devutil/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test -p app
""".lstrip(),
    )
    proc_ok = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0


def test_fixture_parity_and_nonexistent_watched_path(tmp_path: Path) -> None:
    mod = _load_validator_module()
    (tmp_path / "golden").mkdir(parents=True)
    (tmp_path / "crates" / "ok").mkdir(parents=True)

    wf = tmp_path / ".github" / "workflows" / "check.yml"
    _write(
        wf,
        """
name: Check
on:
  push:
    paths:
      - "crates/ok/**"
      - "golden/**"
      - "crates/deleted/**"
      - ".github/workflows/**"
      - ".gitmodules"
  pull_request:
    paths:
      - "crates/ok/**"
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, wf)
    rules = {(f.rule, f.message) for f in findings}
    assert any(r == "fixture-path-parity" and "golden/**" in m for r, m in rules)
    assert any(r == "nonexistent-watched-path" and "crates/deleted/**" in m for r, m in rules)
    assert not any(".github/workflows/**" in m or ".gitmodules" in m for _, m in rules)


def test_explicit_package_scoping_avoids_unrelated_crate_false_positives(tmp_path: Path) -> None:
    mod = _load_validator_module()
    _write(
        tmp_path / "crates" / "l10n" / "Cargo.toml",
        '[package]\nname = "l10n"\nversion = "0.1.0"\n',
    )
    _write(
        tmp_path / "crates" / "other" / "Cargo.toml",
        '[package]\nname = "other"\nversion = "0.1.0"\n[dependencies]\nhelper = { path = "../helper" }\n',
    )
    _write(
        tmp_path / "crates" / "helper" / "Cargo.toml",
        '[package]\nname = "helper"\nversion = "0.1.0"\n',
    )

    wf = tmp_path / ".github" / "workflows" / "l10n.yml"
    _write(
        wf,
        """
name: L10n
on:
  pull_request:
    paths:
      - "crates/l10n/**"
      - "crates/other/**"
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test -p l10n
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, wf)
    assert not [f for f in findings if f.rule == "missing-cargo-path-dependency"]


def test_runtime_directories_from_checkout_and_download_artifact(tmp_path: Path) -> None:
    mod = _load_validator_module()
    wf = tmp_path / ".github" / "workflows" / "runtime-dirs.yml"
    _write(
        wf,
        """
name: Runtime Dirs
on:
  workflow_dispatch:
jobs:
  download-and-run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: evidence
          path: adversarial-evidence
      - name: Verify checksums
        working-directory: adversarial-evidence
        run: sha256sum --check SHA256SUMS
  checkout-and-run:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          path: source
      - name: Run checked-out script
        run: python3 source/scripts/check_architecture_registry.py
  missing-still-caught:
    runs-on: ubuntu-latest
    steps:
      - name: Missing before checkout
        working-directory: not-yet-created
        run: python3 missing/script.py
      - uses: actions/checkout@v4
        with:
          path: not-yet-created
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, wf)
    rules_and_msgs = [(f.rule, f.message) for f in findings]
    assert not any("adversarial-evidence" in msg for _, msg in rules_and_msgs)
    assert not any(
        "source/scripts/check_architecture_registry.py" in msg for _, msg in rules_and_msgs
    )
    assert any(
        r == "missing-working-directory" and "not-yet-created" in m for r, m in rules_and_msgs
    )
    assert any(r == "missing-script" and "missing/script.py" in m for r, m in rules_and_msgs)


def test_non_suppressible_syntax_rules_cannot_be_baselined(tmp_path: Path) -> None:
    import json

    mod = _load_validator_module()

    # Check direct helper for all critical syntax rules and shellcheck parse errors
    for rule in ("yaml-syntax", "empty-workflow", "duplicate-key"):
        assert mod.is_non_suppressible(
            mod.Finding(file=".github/workflows/a.yml", rule=rule, message="broken")
        )
    for sc_code in ("SC1009", "SC1072", "SC1073"):
        assert mod.is_non_suppressible(
            mod.Finding(
                file=".github/workflows/a.yml",
                rule="actionlint:shellcheck",
                message=f"shellcheck reported issue in this script: {sc_code}:error:1:1: parse error",
            )
        )
    assert not mod.is_non_suppressible(
        mod.Finding(
            file=".github/workflows/a.yml",
            rule="actionlint:shellcheck",
            message="shellcheck reported issue in this script: SC2086:info:1:1: Double quote",
        )
    )

    # End-to-end CLI check: duplicate-key and empty-workflow must fail even when listed in baseline
    dup_wf = tmp_path / ".github" / "workflows" / "dup.yml"
    _write(
        dup_wf,
        """
name: Dup
on:
  workflow_dispatch:
concurrency:
  group: a
concurrency:
  group: b
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""".lstrip(),
    )
    empty_wf = tmp_path / ".github" / "workflows" / "empty.yml"
    _write(empty_wf, "   \n")

    baseline_path = tmp_path / ".github" / "workflow-lint-baseline.json"
    _write(
        baseline_path,
        json.dumps(
            {
                "schema_version": 1,
                "repository": "test",
                "entries": [
                    ".github/workflows/dup.yml|duplicate-key|Duplicate YAML mapping key 'concurrency'.",
                    ".github/workflows/empty.yml|empty-workflow|Workflow file is empty (0 bytes or whitespace-only).",
                ],
            }
        ),
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline_path),
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "[duplicate-key]" in proc.stdout
    assert "[empty-workflow]" in proc.stdout


def test_fail_on_stale_baseline_flag_and_report_schema(tmp_path: Path) -> None:
    import json

    wf = tmp_path / ".github" / "workflows" / "ok.yml"
    _write(
        wf,
        """
name: OK
on:
  workflow_dispatch:
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""".lstrip(),
    )

    stale_entry = ".github/workflows/old.yml|missing-script|Job 'old' references missing local script 'old.sh'."
    baseline_path = tmp_path / ".github" / "workflow-lint-baseline.json"
    _write(
        baseline_path,
        json.dumps({"schema_version": 1, "repository": "test", "entries": [stale_entry]}),
    )
    report_path = tmp_path / "report.json"

    # Strict stale-baseline mode fails and records stale_baseline_entries
    proc_fail = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline_path),
            "--fail-on-stale-baseline",
            "true",
            "--report-out",
            str(report_path),
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1
    assert stale_entry in proc_fail.stdout

    report = json.loads(report_path.read_text(encoding="utf-8"))
    for key in (
        "repository",
        "generated_at",
        "workflows_checked",
        "strict_files",
        "total_findings",
        "baselined_findings",
        "regressions",
        "baselined",
        "stale_baseline_entries",
        "expired_baseline_entries",
    ):
        assert key in report
    assert report["stale_baseline_entries"] == [stale_entry]

    # Non-strict stale-baseline mode exits 0
    proc_warn = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline_path),
            "--fail-on-stale-baseline",
            "false",
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_warn.returncode == 0


def test_baseline_v1_and_v2_parsing_and_validation(tmp_path: Path) -> None:
    import json

    import pytest

    mod = _load_validator_module()

    v1_path = tmp_path / "baseline-v1.json"
    _write(
        v1_path,
        json.dumps(
            {
                "schema_version": 1,
                "repository": "test-repo",
                "entries": [
                    ".github/workflows/ci.yml|missing-script|Job 'ci' references missing local script 'a.py'."
                ],
            }
        ),
    )
    v1_entries = mod.load_baseline(v1_path)
    assert len(v1_entries) == 1
    fp_v1 = next(iter(v1_entries))
    assert v1_entries[fp_v1].fingerprint == fp_v1
    assert v1_entries[fp_v1].expires_at is None
    assert not mod.is_entry_expired(v1_entries[fp_v1])

    v2_path = tmp_path / "baseline-v2.json"
    _write(
        v2_path,
        json.dumps(
            {
                "schema_version": 2,
                "repository": "test-repo",
                "entries": [
                    {
                        "fingerprint": ".github/workflows/ci.yml|missing-script|Job 'ci' references missing local script 'a.py'.",
                        "owner": "@rafael-arkhe",
                        "reason": "Deferred cleanup during release.",
                        "expires_at": "2099-01-01",
                    }
                ],
            }
        ),
    )
    v2_entries = mod.load_baseline(v2_path)
    assert len(v2_entries) == 1
    entry = next(iter(v2_entries.values()))
    assert entry.owner == "@rafael-arkhe"
    assert entry.reason == "Deferred cleanup during release."
    assert entry.expires_at == "2099-01-01"
    assert not mod.is_entry_expired(entry)

    invalid_v2 = tmp_path / "baseline-invalid.json"
    _write(
        invalid_v2,
        json.dumps(
            {
                "schema_version": 2,
                "entries": [
                    {
                        "fingerprint": "fp",
                        "owner": "@rafael-arkhe",
                        "reason": "Missing valid date",
                        "expires_at": "not-a-date",
                    }
                ],
            }
        ),
    )
    with pytest.raises(ValueError, match="expires_at"):
        mod.load_baseline(invalid_v2)


def test_stale_baseline_entry_rejected_and_reported(tmp_path: Path) -> None:
    import json

    wf = tmp_path / ".github" / "workflows" / "ok.yml"
    _write(
        wf,
        """
name: OK
on: [push]
jobs:
  ok:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
""".lstrip(),
    )
    stale_fp = ".github/workflows/ok.yml|missing-script|Job 'ok' references missing local script 'gone.py'."
    baseline = tmp_path / ".github" / "workflow-lint-baseline.json"
    _write(
        baseline,
        json.dumps(
            {
                "schema_version": 2,
                "repository": "test-repo",
                "entries": [
                    {
                        "fingerprint": stale_fp,
                        "owner": "@rafael-arkhe",
                        "reason": "Fixed in prior PR",
                        "expires_at": "2099-01-01",
                    }
                ],
            }
        ),
    )
    report_path = tmp_path / "report.json"

    proc_fail = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline),
            "--fail-on-stale-baseline",
            "true",
            "--report-out",
            str(report_path),
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1
    assert "stale baseline" in proc_fail.stdout.lower()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["stale_baseline_entries"] == [stale_fp]
    assert report["expired_baseline_entries"] == []

    # With --fail-on-stale-baseline false, stale entries emit a notice without failing.
    proc_notice = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline),
            "--fail-on-stale-baseline",
            "false",
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_notice.returncode == 0


def test_expired_baseline_entry_rejected_and_reported(tmp_path: Path) -> None:
    import json

    wf = tmp_path / ".github" / "workflows" / "missing.yml"
    _write(
        wf,
        """
name: Missing
on: [push]
jobs:
  run_script:
    runs-on: ubuntu-latest
    steps:
      - run: python3 scripts/missing.py
""".lstrip(),
    )
    fp = ".github/workflows/missing.yml|missing-script|Job 'run_script' references missing local script 'scripts/missing.py'."
    baseline = tmp_path / ".github" / "workflow-lint-baseline.json"
    _write(
        baseline,
        json.dumps(
            {
                "schema_version": 2,
                "repository": "test-repo",
                "entries": [
                    {
                        "fingerprint": fp,
                        "owner": "@rafael-arkhe",
                        "reason": "Temporary exception",
                        "expires_at": "2020-01-01",
                    }
                ],
            }
        ),
    )
    report_path = tmp_path / "report.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline),
            "--fail-on-stale-baseline",
            "true",
            "--report-out",
            str(report_path),
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "expired" in proc.stdout.lower()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["stale_baseline_entries"] == []
    assert len(report["expired_baseline_entries"]) == 1
    assert report["expired_baseline_entries"][0]["fingerprint"] == fp
    assert report["expired_baseline_entries"][0]["expires_at"] == "2020-01-01"
    # Expired entry must not suppress the live finding.
    assert len(report["regressions"]) == 1
    assert report["baselined_findings"] == 0


def test_yaml_syntax_and_empty_workflow_cannot_be_baselined(tmp_path: Path) -> None:
    import json

    empty_wf = tmp_path / ".github" / "workflows" / "empty.yml"
    _write(empty_wf, "")
    bad_yaml_wf = tmp_path / ".github" / "workflows" / "bad.yml"
    _write(bad_yaml_wf, "name: Bad\non: [push\n")

    mod = _load_validator_module()
    empty_findings = mod.validate_workflow_file(tmp_path, empty_wf)
    bad_findings = mod.validate_workflow_file(tmp_path, bad_yaml_wf)
    assert any(f.rule == "empty-workflow" for f in empty_findings)
    assert any(f.rule == "yaml-syntax" for f in bad_findings)

    baseline = tmp_path / ".github" / "workflow-lint-baseline.json"
    _write(
        baseline,
        json.dumps(
            {
                "schema_version": 2,
                "repository": "test-repo",
                "entries": [
                    {
                        "fingerprint": f.fingerprint(),
                        "owner": "@rafael-arkhe",
                        "reason": "Attempted bypass",
                        "expires_at": "2099-01-01",
                    }
                    for f in (*empty_findings, *bad_findings)
                ],
            }
        ),
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--baseline",
            str(baseline),
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert "empty-workflow" in proc.stdout
    assert "yaml-syntax" in proc.stdout


def test_extract_checkout_path_normalization() -> None:
    mod = _load_validator_module()

    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"path": ".adversarial-harness-tools"},
            }
        )
        == ".adversarial-harness-tools"
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "./external/arkhe/"},
            }
        )
        == "external/arkhe"
    )
    assert mod.extract_checkout_path({"uses": "actions/checkout@v4"}) is None
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "${{ inputs.tools_dir }}"},
            }
        )
        is None
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "../outside"},
            }
        )
        is None
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "/tmp/abs"},
            }
        )
        is None
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/setup-python@v5",
                "with": {"path": "source"},
            }
        )
        is None
    )


def test_sparse_checkout_cli_and_dynamic_paths(tmp_path: Path) -> None:
    mod = _load_validator_module()

    wf_ok = tmp_path / ".github" / "workflows" / "sparse-ok.yml"
    _write(
        wf_ok,
        """
name: Sparse Checkout OK
on: [push]
jobs:
  harness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: .adversarial-harness-tools
          sparse-checkout: tools/adversarial_harness
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: external/arkhe
      - run: python3 .adversarial-harness-tools/tools/adversarial_harness/run_harness.py
      - working-directory: external/arkhe/lean-llm-agi
        run: echo ok
""".lstrip(),
    )

    findings_ok = mod.validate_workflow_file(tmp_path, wf_ok)
    assert not [f for f in findings_ok if f.rule in {"missing-script", "missing-working-directory"}]

    proc_ok = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stdout

    # Out-of-order checkout, dynamic checkout path, and genuine missing script must still fail.
    wf_bad = tmp_path / ".github" / "workflows" / "sparse-bad.yml"
    _write(
        wf_bad,
        """
name: Sparse Checkout Bad
on: [push]
jobs:
  out-of-order:
    runs-on: ubuntu-latest
    steps:
      - run: python3 .late-tools/run.py
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: .late-tools
  outside-and-dynamic:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: .canonical-humanoid-spec
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: ${{ inputs.dynamic_dir }}
      - run: python3 .canonical-humanoid-spec/scripts/verify_spec_lock.py
      - run: python3 scripts/really_missing.py
""".lstrip(),
    )

    findings_bad = mod.validate_workflow_file(tmp_path, wf_bad)
    missing_msgs = [f.message for f in findings_bad if f.rule == "missing-script"]
    assert any(".late-tools/run.py" in msg for msg in missing_msgs)
    assert any("scripts/really_missing.py" in msg for msg in missing_msgs)
    assert not any(
        ".canonical-humanoid-spec/scripts/verify_spec_lock.py" in msg for msg in missing_msgs
    )

    proc_bad = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    assert ".late-tools/run.py" in proc_bad.stdout
    assert "scripts/really_missing.py" in proc_bad.stdout


def test_extract_checkout_path_handles_static_and_dynamic_inputs() -> None:
    mod = _load_validator_module()

    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"path": ".adversarial-harness-tools"},
            }
        )
        == ".adversarial-harness-tools"
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "with": {"path": "./.i18n-kit/"},
            }
        )
        == ".i18n-kit"
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "./external/arkhe/"},
            }
        )
        == "external/arkhe"
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout",
                "with": {"path": "source"},
            }
        )
        == "source"
    )
    # Dynamic expressions, non-checkout actions, missing/root/escaping paths return None.
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/checkout@v4",
                "with": {"path": "${{ inputs.checkout_dir }}"},
            }
        )
        is None
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/setup-python@v5",
                "with": {"path": "tools"},
            }
        )
        is None
    )
    assert (
        mod.extract_checkout_path(
            {
                "uses": "actions/download-artifact@v4",
                "with": {"path": "adversarial-evidence"},
            }
        )
        is None
    )
    assert mod.extract_checkout_path({"uses": "actions/checkout@v4"}) is None
    assert mod.extract_checkout_path({"uses": "actions/checkout@v4", "with": {"path": "."}}) is None
    assert (
        mod.extract_checkout_path({"uses": "actions/checkout@v4", "with": {"path": "../escape"}})
        is None
    )


def test_sparse_checkout_script_not_flagged_as_missing(tmp_path: Path) -> None:
    mod = _load_validator_module()

    ok_wf = tmp_path / ".github" / "workflows" / "sparse-ok.yml"
    _write(
        ok_wf,
        """
name: Sparse Checkout OK
on: [push]
jobs:
  harness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - name: Sparse checkout tools
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: .adversarial-harness-tools
          sparse-checkout: tools/adversarial_harness
      - name: Checkout external repo
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe
          path: external/arkhe
      - name: Run sparse-checked-out script
        run: python3 .adversarial-harness-tools/tools/adversarial_harness/run_harness.py
      - name: Run inside checked-out working directory
        working-directory: external/arkhe/lean-llm-agi
        run: echo ok
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, ok_wf)
    assert not [f for f in findings if f.rule in {"missing-script", "missing-working-directory"}]

    proc_ok = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stdout + proc_ok.stderr

    # Genuine missing scripts, scripts run before checkout, and scripts in other jobs must fail.
    bad_wf = tmp_path / ".github" / "workflows" / "sparse-bad.yml"
    _write(
        bad_wf,
        """
name: Sparse Checkout Bad
on: [push]
jobs:
  ordered:
    runs-on: ubuntu-latest
    steps:
      - name: Run before checkout
        run: python3 .i18n-kit/bin/early.py
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          repository: rafael-arkhe/arkhe-chain
          path: .i18n-kit
      - name: Run genuine missing script outside checkout prefix
        run: python3 scripts/definitely_missing.py
  other_job:
    runs-on: ubuntu-latest
    steps:
      - name: Run without checkout in this job
        run: node .i18n-kit/packages/i18n-kit/bin/arkhe-i18n.mjs
""".lstrip(),
    )

    bad_findings = mod.validate_workflow_file(tmp_path, bad_wf)
    missing_msgs = [f.message for f in bad_findings if f.rule == "missing-script"]
    assert any(".i18n-kit/bin/early.py" in m for m in missing_msgs)
    assert any("scripts/definitely_missing.py" in m for m in missing_msgs)
    assert any(".i18n-kit/packages/i18n-kit/bin/arkhe-i18n.mjs" in m for m in missing_msgs)

    proc_fail = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 1
    assert "scripts/definitely_missing.py" in proc_fail.stdout


def test_fix_paths_rewrites_cargo_deps_and_prunes_dead_paths(tmp_path: Path) -> None:
    mod = _load_validator_module()

    _write(
        tmp_path / "Cargo.toml",
        """
[workspace]
members = ["crates/app", "crates/mid", "crates/leaf"]
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "app" / "Cargo.toml",
        """
[package]
name = "app"
version = "0.1.0"

[dependencies]
mid = { path = "../mid" }
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "mid" / "Cargo.toml",
        """
[package]
name = "mid"
version = "0.1.0"

[dependencies]
leaf = { path = "../leaf" }
""".lstrip(),
    )
    _write(
        tmp_path / "crates" / "leaf" / "Cargo.toml",
        """
[package]
name = "leaf"
version = "0.1.0"
""".lstrip(),
    )

    wf = tmp_path / ".github" / "workflows" / "cargo-ci.yml"
    _write(
        wf,
        """
# Top-level workflow header comment must stay intact
name: Cargo CI

on:
  push:
    branches: [main]
    paths:
      # Keep this section comment
      - "crates/app/**" # inline comment preserved
      - "crates/deleted/**"
      - ".github/workflows/cargo-ci.yml"
  pull_request:
    paths:
      - 'crates/app/**'
      - 'crates/deleted/**'
      - '.github/workflows/cargo-ci.yml'

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test -p app
""".lstrip(),
    )

    proc_fix = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--fix-paths",
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fix.returncode == 0, proc_fix.stdout + proc_fix.stderr

    updated = wf.read_text(encoding="utf-8")
    assert "# Top-level workflow header comment must stay intact" in updated
    assert "# Keep this section comment" in updated
    assert "# inline comment preserved" in updated
    assert "crates/deleted/**" not in updated
    assert '      - "crates/leaf/**"' in updated
    assert '      - "crates/mid/**"' in updated
    assert "      - 'crates/leaf/**'" in updated
    assert "      - 'crates/mid/**'" in updated

    # Subsequent validation run must exit 0 with zero regressions.
    proc_check = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--repo-root", str(tmp_path), "--skip-actionlint"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_check.returncode == 0, proc_check.stdout + proc_check.stderr

    # Re-running fix_workflow_path_filters and --fix-paths must be idempotent (zero diff).
    assert mod.fix_workflow_path_filters(tmp_path, wf) is False
    proc_fix_again = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(tmp_path),
            "--fix-paths",
            "--skip-actionlint",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fix_again.returncode == 0
    assert wf.read_text(encoding="utf-8") == updated


def test_release_arkhe_pqc_core_uses_reusable_publish_and_cache() -> None:
    import yaml

    repo_root = Path(__file__).resolve().parents[1]
    wf_path = repo_root / ".github" / "workflows" / "release-arkhe-pqc-core.yml"
    workflow = yaml.safe_load(wf_path.read_text(encoding="utf-8"))

    assert workflow["permissions"] == {"contents": "read"}
    jobs = workflow["jobs"]

    # 1. test-and-package stages .crate archives and uploads arkhe-pqc-core-crates.
    test_steps = jobs["test-and-package"]["steps"]
    package_steps = [
        step
        for step in test_steps
        if isinstance(step.get("run"), str) and "cargo package --locked" in step["run"]
    ]
    assert len(package_steps) == 1
    package_run = package_steps[0]["run"]
    assert "dist/pqc-crates" in package_run
    assert "arkhe-pqc-core-${CRATE_VERSION}.crate" in package_run
    assert "arkhe-verify-primitives-${CRATE_VERSION}.crate" in package_run

    upload_steps = [
        step
        for step in test_steps
        if isinstance(step.get("uses"), str) and step["uses"].startswith("actions/upload-artifact@")
    ]
    assert len(upload_steps) == 1
    upload_with = upload_steps[0]["with"]
    assert upload_with["name"] == "arkhe-pqc-core-crates"
    assert upload_with["path"] == "dist/pqc-crates/"
    assert upload_with["if-no-files-found"] == "error"
    assert upload_with["retention-days"] == 30

    # 2. publish-crates caches Cargo artifacts with Swatinem/rust-cache after rust-toolchain.
    publish_steps = jobs["publish-crates"]["steps"]
    toolchain_idx = next(
        idx
        for idx, step in enumerate(publish_steps)
        if isinstance(step.get("uses"), str) and step["uses"].startswith("dtolnay/rust-toolchain@")
    )
    cache_indices = [
        idx
        for idx, step in enumerate(publish_steps)
        if isinstance(step.get("uses"), str) and step["uses"].startswith("Swatinem/rust-cache@")
    ]
    assert len(cache_indices) == 1
    assert cache_indices[0] > toolchain_idx
    assert publish_steps[cache_indices[0]]["with"]["workspaces"] == "."

    # 3. publish-github-release delegates to reusable-release-publish.yml under a non-PR tag guard.
    assert "publish-github-release" in jobs
    release_job = jobs["publish-github-release"]
    assert release_job["needs"] == ["test-and-package", "publish-crates"]
    release_if = release_job["if"]
    assert "github.event_name != 'pull_request'" in release_if
    assert "startsWith(github.ref, 'refs/tags/arkhe-pqc-core-v')" in release_if
    assert release_job["permissions"] == {
        "contents": "write",
        "id-token": "write",
        "attestations": "write",
    }
    assert release_job["uses"] == "./.github/workflows/reusable-release-publish.yml"
    assert release_job["with"] == {
        "artifact_pattern": "arkhe-pqc-core-crates",
        "release_tag": "${{ github.ref_name }}",
        "release_name": "arkhe-pqc-core v${{ needs.test-and-package.outputs.crate_version }}",
    }


def _load_reusable_release_publish_workflow() -> dict:
    import yaml

    repo_root = Path(__file__).resolve().parents[1]
    wf_path = repo_root / ".github" / "workflows" / "reusable-release-publish.yml"
    return yaml.safe_load(wf_path.read_text(encoding="utf-8"))


def _find_step_by_name(steps: list[dict], name: str) -> tuple[int, dict]:
    for idx, step in enumerate(steps):
        if step.get("name") == name:
            return idx, step
    raise AssertionError(f"Step {name!r} not found in reusable-release-publish.yml")


def test_reusable_release_publish_contract_inputs_and_step_ordering() -> None:
    import re

    workflow = _load_reusable_release_publish_workflow()
    on_block = workflow.get("on") or workflow.get(True)
    assert isinstance(on_block, dict)
    inputs = on_block["workflow_call"]["inputs"]

    assert inputs["require_default_branch"]["type"] == "boolean"
    assert inputs["require_default_branch"]["required"] is False
    assert inputs["require_default_branch"]["default"] is True

    assert inputs["allowed_branch"]["type"] == "string"
    assert inputs["allowed_branch"]["required"] is False
    assert inputs["allowed_branch"]["default"] == ""

    assert inputs["require_changelog_entry"]["type"] == "boolean"
    assert inputs["require_changelog_entry"]["required"] is False
    assert inputs["require_changelog_entry"]["default"] is True

    assert inputs["changelog_path"]["type"] == "string"
    assert inputs["changelog_path"]["required"] is False
    assert inputs["changelog_path"]["default"] == "CHANGELOG.md"

    steps = workflow["jobs"]["publish"]["steps"]
    validate_idx, _ = _find_step_by_name(steps, "Validate caller inputs")
    checkout_idx, checkout_step = _find_step_by_name(
        steps, "Checkout repository for release guards"
    )
    branch_idx, branch_step = _find_step_by_name(
        steps, "Enforce default branch guard (fail-closed)"
    )
    changelog_idx, changelog_step = _find_step_by_name(
        steps, "Enforce CHANGELOG.md entry (fail-closed)"
    )
    attest_idx = next(
        idx
        for idx, step in enumerate(steps)
        if isinstance(step.get("uses"), str)
        and step["uses"].startswith("actions/attest-build-provenance@")
    )
    publish_idx, _ = _find_step_by_name(steps, "Publish GitHub Release")

    assert re.match(r"^actions/checkout@[0-9a-f]{40}$", checkout_step["uses"])
    assert checkout_step["with"]["fetch-depth"] == 0
    assert checkout_step["with"]["persist-credentials"] is False
    assert "inputs.require_default_branch" in str(checkout_step.get("if", ""))
    assert "inputs.require_changelog_entry" in str(checkout_step.get("if", ""))
    assert "inputs.require_default_branch" in str(branch_step.get("if", ""))
    assert "inputs.require_changelog_entry" in str(changelog_step.get("if", ""))

    assert validate_idx < checkout_idx < branch_idx < attest_idx < publish_idx
    assert validate_idx < checkout_idx < changelog_idx < attest_idx < publish_idx


def test_reusable_release_publish_input_validation_guards() -> None:
    import os

    workflow = _load_reusable_release_publish_workflow()
    steps = workflow["jobs"]["publish"]["steps"]
    _, validate_step = _find_step_by_name(steps, "Validate caller inputs")
    validate_script = validate_step["run"]

    base_env = {
        **os.environ,
        "ARTIFACT_PATTERN": "release-*",
        "RELEASE_TAG": "v0.1.0",
        "OCI_IMAGE_NAME": "",
        "OCI_IMAGE_DIGEST": "",
        "CHECKSUM_FILENAME": "SHA256SUMS",
        "ALLOWED_BRANCH": "",
        "REQUIRE_CHANGELOG_ENTRY": "false",
        "CHANGELOG_PATH": "CHANGELOG.md",
    }

    for extra_env in ({}, {"ALLOWED_BRANCH": "main"}):
        ok_proc = subprocess.run(
            ["bash", "-c", validate_script],
            env={**base_env, **extra_env},
            capture_output=True,
            text=True,
            check=False,
        )
        assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

    for bad_key, bad_val in (
        ("ALLOWED_BRANCH", "../main"),
        ("ALLOWED_BRANCH", "/main"),
        ("ALLOWED_BRANCH", "main/"),
        ("ALLOWED_BRANCH", "a//b"),
        ("ALLOWED_BRANCH", "main.lock"),
        ("ALLOWED_BRANCH", "-main"),
        ("CHANGELOG_PATH", "../CHANGELOG.md"),
        ("CHANGELOG_PATH", "/etc/passwd"),
        ("CHANGELOG_PATH", "docs/"),
        ("CHANGELOG_PATH", "a//CHANGELOG.md"),
        ("CHANGELOG_PATH", "-CHANGELOG.md"),
    ):
        bad_proc = subprocess.run(
            ["bash", "-c", validate_script],
            env={**base_env, bad_key: bad_val},
            capture_output=True,
            text=True,
            check=False,
        )
        assert bad_proc.returncode != 0, f"{bad_key}={bad_val!r} deveria falhar fechado"
        assert "FAIL_CLOSED:" in bad_proc.stdout


def test_reusable_release_publish_default_branch_guard_behavior(tmp_path: Path) -> None:
    import os

    workflow = _load_reusable_release_publish_workflow()
    steps = workflow["jobs"]["publish"]["steps"]
    _, branch_step = _find_step_by_name(steps, "Enforce default branch guard (fail-closed)")
    script = branch_step["run"]

    repo = tmp_path / "repo"
    repo.mkdir()

    def _git(*args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    _git("init", "-b", "main")
    _git("config", "user.name", "Test")
    _git("config", "user.email", "test@example.com")
    _write(repo / "README.md", "v1\n")
    _git("add", "README.md")
    _git("commit", "-m", "initial")
    main_sha = _git("rev-parse", "HEAD")
    _git("update-ref", "refs/remotes/origin/main", main_sha)

    _git("checkout", "-b", "feature/off-main")
    _write(repo / "README.md", "feature\n")
    _git("add", "README.md")
    _git("commit", "-m", "off-main commit")
    feature_sha = _git("rev-parse", "HEAD")
    _git("update-ref", "refs/remotes/origin/feature/off-main", feature_sha)

    def _run_guard(extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = os.environ.copy()
        env.update(extra_env)
        return subprocess.run(
            ["bash", "-c", script],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Push/dispatch on default branch main passes.
    res_main = _run_guard(
        {
            "ALLOWED_BRANCH": "main",
            "DEFAULT_BRANCH": "main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_TYPE": "branch",
            "GITHUB_REF_NAME": "main",
            "GITHUB_SHA": main_sha,
        }
    )
    assert res_main.returncode == 0, res_main.stdout + res_main.stderr

    # 2. Tag pointing to commit on default branch passes.
    res_tag_ok = _run_guard(
        {
            "ALLOWED_BRANCH": "",
            "DEFAULT_BRANCH": "main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/tags/v1.0.0",
            "GITHUB_REF_TYPE": "tag",
            "GITHUB_REF_NAME": "v1.0.0",
            "GITHUB_SHA": main_sha,
        }
    )
    assert res_tag_ok.returncode == 0, res_tag_ok.stdout + res_tag_ok.stderr

    # 3. Non-default branch fails closed.
    res_wrong_branch = _run_guard(
        {
            "ALLOWED_BRANCH": "main",
            "DEFAULT_BRANCH": "main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/feature/off-main",
            "GITHUB_REF_TYPE": "branch",
            "GITHUB_REF_NAME": "feature/off-main",
            "GITHUB_SHA": feature_sha,
        }
    )
    assert res_wrong_branch.returncode == 1
    assert "FAIL_CLOSED:" in res_wrong_branch.stdout

    # 4. Tag on off-main commit fails closed.
    res_tag_off_main = _run_guard(
        {
            "ALLOWED_BRANCH": "main",
            "DEFAULT_BRANCH": "main",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/tags/v1.0.1",
            "GITHUB_REF_TYPE": "tag",
            "GITHUB_REF_NAME": "v1.0.1",
            "GITHUB_SHA": feature_sha,
        }
    )
    assert res_tag_off_main.returncode == 1
    assert "FAIL_CLOSED:" in res_tag_off_main.stdout

    # 5. Pull request event fails closed even if commit is on main.
    res_pr = _run_guard(
        {
            "ALLOWED_BRANCH": "main",
            "DEFAULT_BRANCH": "main",
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REF": "refs/pull/42/merge",
            "GITHUB_REF_TYPE": "branch",
            "GITHUB_REF_NAME": "42/merge",
            "GITHUB_SHA": main_sha,
        }
    )
    assert res_pr.returncode == 1
    assert "FAIL_CLOSED:" in res_pr.stdout


def test_reusable_release_publish_changelog_guard_behavior(tmp_path: Path) -> None:
    import os

    workflow = _load_reusable_release_publish_workflow()
    steps = workflow["jobs"]["publish"]["steps"]
    _, changelog_step = _find_step_by_name(steps, "Enforce CHANGELOG.md entry (fail-closed)")
    script = changelog_step["run"]

    def _run_changelog_guard(release_tag: str, changelog_path: str = "CHANGELOG.md"):
        env = os.environ.copy()
        env.update(
            {
                "RELEASE_TAG": release_tag,
                "CHANGELOG_PATH": changelog_path,
            }
        )
        return subprocess.run(
            ["bash", "-c", script],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # 1. Missing CHANGELOG.md fails closed.
    res_missing = _run_changelog_guard("v1.0.0")
    assert res_missing.returncode == 1
    assert "FAIL_CLOSED:" in res_missing.stdout

    # 2. Valid CHANGELOG.md with matching entries (semver and prefixed tag) passes.
    _write(
        tmp_path / "CHANGELOG.md",
        """# Changelog

## [v1.2.3] - 2026-12-29

### Adicionado
- Guarda fail-closed de branch padrão e changelog.

## [0.1.0-alpha.1] - 2026-12-20

### Adicionado
- Release inicial do verificador.

## [v2.0.0] - 2026-12-30

---
""",
    )
    res_ok_semver = _run_changelog_guard("v1.2.3")
    assert res_ok_semver.returncode == 0, res_ok_semver.stdout + res_ok_semver.stderr

    res_ok_prefixed = _run_changelog_guard("arkhe-verify-v0.1.0-alpha.1")
    assert res_ok_prefixed.returncode == 0, res_ok_prefixed.stdout + res_ok_prefixed.stderr

    # 3. Unlisted tag fails closed.
    res_unlisted = _run_changelog_guard("v9.9.9")
    assert res_unlisted.returncode == 1
    assert "FAIL_CLOSED:" in res_unlisted.stdout

    # 4. Empty section (only separator/whitespace) fails closed.
    res_empty = _run_changelog_guard("v2.0.0")
    assert res_empty.returncode == 1
    assert "FAIL_CLOSED:" in res_empty.stdout

    # 5. Symlinked changelog fails closed.
    symlink_path = tmp_path / "CHANGELOG-link.md"
    symlink_path.symlink_to(tmp_path / "CHANGELOG.md")
    res_symlink = _run_changelog_guard("v1.2.3", changelog_path="CHANGELOG-link.md")
    assert res_symlink.returncode == 1
    assert "FAIL_CLOSED:" in res_symlink.stdout


def test_safety_lease_pyo3_covers_all_local_cargo_path_dependencies() -> None:
    import yaml

    mod = _load_validator_module()
    repo_root = Path(__file__).resolve().parents[1]
    wf_rel = ".github/workflows/safety-lease-pyo3.yml"
    wf_path = repo_root / wf_rel

    cargo_graph = mod.load_cargo_graph(repo_root)
    core_crate = "safe-core-monorepo/crates/arkhe-safety-lease-core"
    py_crate = "safe-core-monorepo/crates/arkhe-safety-lease-py"
    pqc_crate = "safe-core-monorepo/crates/arkhe-pqc-core"

    assert core_crate in cargo_graph.transitive_deps
    assert py_crate in cargo_graph.transitive_deps
    assert pqc_crate in cargo_graph.transitive_deps[core_crate]
    assert pqc_crate in cargo_graph.transitive_deps[py_crate]

    workflow = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
    on_block = workflow.get("on") if "on" in workflow else workflow.get(True)
    assert isinstance(on_block, dict)
    pr_paths = on_block["pull_request"]["paths"]
    assert isinstance(pr_paths, list)

    for crate_dir in (core_crate, py_crate):
        for dep_dir in sorted(cargo_graph.transitive_deps[crate_dir]):
            assert mod._crate_dir_covered(dep_dir, pr_paths), (
                f"Dependência local Cargo '{dep_dir}/**' (exigida por '{crate_dir}') "
                f"ausente em pull_request.paths de {wf_rel}."
            )

    findings = mod.validate_workflow_file(repo_root, wf_path, cargo_graph=cargo_graph)
    missing_dep_findings = [f for f in findings if f.rule == "missing-cargo-path-dependency"]
    assert not missing_dep_findings, [f.message for f in missing_dep_findings]
    assert not findings, [f.fingerprint() for f in findings]

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--repo-root",
            str(repo_root),
            "--skip-actionlint",
            "--baseline",
            ".github/workflow-lint-baseline.json",
            "--fail-on-stale-baseline",
            "true",
            "--strict-files",
            wf_rel,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
