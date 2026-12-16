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
