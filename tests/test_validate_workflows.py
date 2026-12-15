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


def test_i18n_kit_checkout_script_is_skipped(tmp_path: Path) -> None:
    mod = _load_validator_module()
    wf = tmp_path / ".github" / "workflows" / "i18n.yml"
    _write(
        wf,
        """
name: i18n
on:
  workflow_dispatch:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - run: node .i18n-kit/packages/i18n-kit/bin/arkhe-i18n.mjs --check --repo-root .
""".lstrip(),
    )

    findings = mod.validate_workflow_file(tmp_path, wf)
    assert not [f for f in findings if f.rule == "missing-script"]
