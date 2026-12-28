"""Testes unitarios para tools/scripts/check_workflow_hygiene.py."""

from __future__ import annotations

import re
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workflow_hygiene as cwh  # noqa: E402


class CheckWorkflowHygieneTests(unittest.TestCase):
    def _audit_yaml(self, filename: str, content: str) -> list[cwh.Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / filename
            wf.write_text(content, encoding="utf-8")
            return cwh.audit_workflow_file(wf)

    def test_valid_pr_workflow_passes(self) -> None:
        wf = """\
name: CI
on:
  pull_request:
  push:
    branches: [main]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo ok
"""
        self.assertEqual(self._audit_yaml("ci.yml", wf), [])

    def test_missing_concurrency_fails(self) -> None:
        wf = """\
name: Missing Concurrency
on: [push, pull_request]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
"""
        findings = self._audit_yaml("no-conc.yml", wf)
        self.assertEqual([f.rule for f in findings], ["missing-concurrency"])

    def test_fail_fast_true_fails(self) -> None:
        wf = """\
name: Fail Fast True
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  matrix-job:
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: true
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - run: echo test
"""
        findings = self._audit_yaml("ff-true.yml", wf)
        self.assertEqual([f.rule for f in findings], ["matrix-fail-fast"])

    def test_multiplatform_matrix_missing_fail_fast_fails(self) -> None:
        wf = """\
name: Omitted Fail Fast
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  matrix-job:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo test
"""
        findings = self._audit_yaml("ff-omitted.yml", wf)
        self.assertEqual([f.rule for f in findings], ["matrix-fail-fast-missing"])

    def test_release_workflow_with_cancel_in_progress_true_fails(self) -> None:
        wf = """\
name: Release
on:
  push:
    tags:
      - "v*"
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  release:
    runs-on: ubuntu-latest
    steps:
      - run: echo release
"""
        findings = self._audit_yaml("release.yml", wf)
        self.assertEqual([f.rule for f in findings], ["release-cancel-in-progress"])

    def test_workflow_call_unprefixed_concurrency_group_fails(self) -> None:
        wf = """\
name: Reusable Guard
on:
  workflow_call:
  workflow_dispatch:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        findings = self._audit_yaml("reusable-guard.yml", wf)
        self.assertEqual([f.rule for f in findings], ["reusable-concurrency-collision"])

    def test_workflow_call_quoted_and_inline_unprefixed_concurrency_group_fails(self) -> None:
        wf = """\
name: Inline Reusable
on: [push, workflow_call]
concurrency:
  group: "${{ github.workflow }}-${{ github.ref }}"
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        findings = self._audit_yaml("inline-reusable.yml", wf)
        self.assertEqual([f.rule for f in findings], ["reusable-concurrency-collision"])

    def test_workflow_call_prefixed_concurrency_group_passes(self) -> None:
        wf_static_prefix = """\
name: Reusable Prefixed
on:
  workflow_call:
concurrency:
  group: reusable-ci-supply-chain-guard-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        wf_with_workflow_suffix = """\
name: Reusable Prefixed With Workflow
on:
  workflow_call:
concurrency:
  group: reusable-guard-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - run: echo audit
"""
        self.assertEqual(self._audit_yaml("reusable-prefixed.yml", wf_static_prefix), [])
        self.assertEqual(self._audit_yaml("reusable-prefixed-wf.yml", wf_with_workflow_suffix), [])

    def test_reusable_workflow_guard_wires_hygiene_checker(self) -> None:
        guard_path = REPO_ROOT / ".github" / "workflows" / "reusable-workflow-guard.yml"
        legacy_path = REPO_ROOT / ".github" / "workflows" / "reusable-workflow-hygiene.yml"
        legacy_caller = REPO_ROOT / ".github" / "workflows" / "workflow-hygiene.yml"

        self.assertTrue(guard_path.is_file(), f"Workflow ausente: {guard_path}")
        self.assertFalse(
            legacy_path.exists(),
            "reusable-workflow-hygiene.yml sem chamadores nao deve existir.",
        )
        self.assertFalse(
            legacy_caller.exists(),
            "workflow-hygiene.yml redundante nao deve existir apos incorporacao em reusable-workflow-guard.yml.",
        )

        lines = guard_path.read_text(encoding="utf-8").splitlines()

        sparse_entries: list[str] = []
        in_sparse = False
        sparse_indent = 0
        for raw in lines:
            cleaned = cwh._strip_comment(raw).rstrip()
            if not cleaned:
                continue
            indent = cwh._indent_of(cleaned)
            if in_sparse:
                if indent <= sparse_indent:
                    in_sparse = False
                else:
                    sparse_entries.append(cleaned.strip())
                    continue
            if re.match(r"^\s+sparse-checkout\s*:\s*\|", cleaned):
                in_sparse = True
                sparse_indent = indent

        self.assertIn(
            "tools/scripts/validate_workflows.py",
            sparse_entries,
            "sparse-checkout deve incluir tools/scripts/validate_workflows.py.",
        )
        self.assertIn(
            "tools/scripts/check_workflow_hygiene.py",
            sparse_entries,
            "sparse-checkout deve incluir tools/scripts/check_workflow_hygiene.py.",
        )

        exec_pattern = re.compile(
            r'^\s+python3\s+"?\$\{TOOL_ROOT\}/tools/scripts/check_workflow_hygiene\.py"?'
            r"\s+--workflows-dir\s+\.github/workflows\s*$"
        )
        has_hygiene_exec = any(
            exec_pattern.match(cwh._strip_comment(raw).rstrip()) for raw in lines
        )
        self.assertTrue(
            has_hygiene_exec,
            "reusable-workflow-guard.yml deve executar check_workflow_hygiene.py em modo estrito.",
        )

    def test_cargo_job_missing_rust_cache_fails(self) -> None:
        wf = """\
name: Uncached Cargo
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: dtolnay/rust-toolchain@e3de266d830a87de7ef0d2a8fd0427848d6e58f1
      - name: Run cargo test
        run: cargo test --workspace --locked
"""
        findings = self._audit_yaml("uncached-cargo.yml", wf)
        self.assertEqual([f.rule for f in findings], ["missing-rust-cache"])

    def test_cargo_job_with_unpinned_rust_cache_fails(self) -> None:
        wf = """\
name: Unpinned Rust Cache
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - uses: Swatinem/rust-cache@v2
      - run: cargo build --release --locked
"""
        findings = self._audit_yaml("unpinned-rust-cache.yml", wf)
        self.assertEqual([f.rule for f in findings], ["missing-rust-cache"])

    def test_cargo_job_with_cache_after_cargo_fails(self) -> None:
        wf = """\
name: Late Rust Cache
on: [push, pull_request]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  rust-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: cargo test --locked
      - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0
"""
        findings = self._audit_yaml("late-rust-cache.yml", wf)
        self.assertEqual([f.rule for f in findings], ["missing-rust-cache"])

    def test_cargo_job_with_pinned_rust_cache_passes(self) -> None:
        valid_cache_steps = [
            "uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0",
            "uses: ./.github/actions/setup-rust-ci",
            "uses: rafael-arkhe/arkhe/.github/actions/setup-rust-ci@6557b598a55d364db3ca9598356ed0f0039bf3db",
            "uses: ./.github/actions/setup-arkhe-python-env",
            "uses: mozilla-actions/sccache-action@fc920bf0ec8de6ee65d409111f7ec508035751ba",
            "uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9",
        ]
        for idx, cache_step in enumerate(valid_cache_steps):
            wf = f"""\
name: Cached Cargo {idx}
on: [push, pull_request]
concurrency:
  group: ${{{{ github.workflow }}}}-${{{{ github.ref }}}}
  cancel-in-progress: ${{{{ github.event_name == 'pull_request' }}}}
jobs:
  rust-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - {cache_step}
      - run: |
          cargo test --workspace --locked
"""
            with self.subTest(cache_step=cache_step):
                self.assertEqual(self._audit_yaml(f"cached-{idx}.yml", wf), [])

    def test_cargo_job_with_hermetic_cache_isolation_passes(self) -> None:
        wf = """\
name: Hermetic Eval
on:
  workflow_dispatch:
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: false
jobs:
  hermetic-eval:
    runs-on: ubuntu-latest
    env:
      ARKHE_HERMETIC_CACHE_ISOLATION: "1"
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: cargo test -p arkhe-rag --locked --offline
"""
        self.assertEqual(self._audit_yaml("hermetic.yml", wf), [])

    def test_missing_self_path_in_push_or_pr_fails(self) -> None:
        wf_push = """\
name: Push Missing Self Path
on:
  pull_request:
    paths:
      - "packages/i18n-kit/**"
      - ".github/workflows/i18n-kit.yml"
  push:
    branches: [main]
    paths:
      - "packages/i18n-kit/**"
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        findings_push = self._audit_yaml("i18n-kit.yml", wf_push)
        self.assertEqual([f.rule for f in findings_push], ["missing-self-path"])
        self.assertIn("push.paths", findings_push[0].message)
        self.assertIn(".github/workflows/i18n-kit.yml", findings_push[0].message)

        wf_pr_inline = """\
name: PR Inline Missing Self Path
on:
  pull_request:
    paths: ["src/**", "*.yml"]
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        findings_pr = self._audit_yaml("pr-inline.yml", wf_pr_inline)
        self.assertEqual([f.rule for f in findings_pr], ["missing-self-path"])
        self.assertIn("pull_request.paths", findings_pr[0].message)

        wf_negated = """\
name: Negated Self Path
on:
  push:
    paths:
      - ".github/workflows/**"
      - "!.github/workflows/negated.yml"
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: false
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        findings_neg = self._audit_yaml("negated.yml", wf_negated)
        self.assertEqual([f.rule for f in findings_neg], ["missing-self-path"])

    def test_self_path_exact_and_glob_patterns_pass(self) -> None:
        wf_exact = """\
name: Exact Self Path
on:
  pull_request:
    paths:
      - "packages/foo/**"
      - ".github/workflows/exact.yml"
  push:
    branches: [main]
    paths:
    - "packages/foo/**"
    - ".github/workflows/exact.yml"
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        self.assertEqual(self._audit_yaml("exact.yml", wf_exact), [])

        wf_glob = """\
name: Glob Self Path
on:
  pull_request:
    paths:
      - ".github/workflows/**"
  push:
    paths: ["**/*.yml"]
  workflow_dispatch:
    inputs:
      paths:
        description: "Optional paths input"
        required: false
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
        self.assertEqual(self._audit_yaml("glob.yml", wf_glob), [])

    def test_repo_workflows_pass_hygiene_including_rust_cache(self) -> None:
        workflows_dir = REPO_ROOT / ".github" / "workflows"
        checked, findings = cwh.audit_workflows_dir(workflows_dir)
        self.assertGreater(checked, 0)
        self.assertEqual(
            findings,
            [],
            msg="Violacoes de higiene em .github/workflows:\n"
            + "\n".join(f"  - [{f.rule}] {f.path.name}: {f.message}" for f in findings),
        )

    def test_dependabot_covers_active_ecosystems(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            (tmp_root / ".github" / "workflows").mkdir(parents=True)
            (tmp_root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: [push]\n", encoding="utf-8"
            )
            (tmp_root / "Cargo.toml").write_text("[workspace]\n", encoding="utf-8")
            (tmp_root / "pyproject.toml").write_text("[project]\nname = 'x'\n", encoding="utf-8")
            (tmp_root / "package.json").write_text("{}\n", encoding="utf-8")
            (tmp_root / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            (tmp_root / "go.mod").write_text("module example.com/x\n", encoding="utf-8")

            # Fixture negativa 1: dependabot.yml ausente deve falhar (fail-closed)
            missing_file_findings = cwh.audit_dependabot_ecosystems(tmp_root)
            self.assertEqual([f.rule for f in missing_file_findings], ["dependabot-missing"])

            # Fixture negativa 2: remove um ecossistema ativo (gomod) e exige falha fail-closed
            dependabot_missing_gomod = """\
version: 2
updates:
  - package-ecosystem: "github-actions"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      github-actions:
        patterns:
          - "*"
  - package-ecosystem: "cargo"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      cargo-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "pip"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      pip-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "npm"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      npm-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
  - package-ecosystem: "docker"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      docker-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
"""
            (tmp_root / ".github" / "dependabot.yml").write_text(
                dependabot_missing_gomod, encoding="utf-8"
            )
            missing_eco_findings = cwh.audit_dependabot_ecosystems(tmp_root)
            self.assertEqual(
                [f.rule for f in missing_eco_findings],
                ["dependabot-missing-ecosystem"],
            )
            self.assertIn("gomod", missing_eco_findings[0].message)

            # Fixture positiva: adicionando gomod com agrupamento semanal e limite <= 5 deve passar
            dependabot_complete = (
                dependabot_missing_gomod
                + """\
  - package-ecosystem: "gomod"
    directory: "/"
    schedule:
      interval: "weekly"
    open-pull-requests-limit: 5
    groups:
      gomod-minor:
        patterns:
          - "*"
        update-types:
          - "minor"
          - "patch"
"""
            )
            (tmp_root / ".github" / "dependabot.yml").write_text(
                dependabot_complete, encoding="utf-8"
            )
            self.assertEqual(cwh.audit_dependabot_ecosystems(tmp_root), [])

        # Contrato real do repositorio: todos os ecossistemas ativos de `arkhe` devem estar cobertos
        repo_findings = cwh.audit_dependabot_ecosystems(REPO_ROOT)
        self.assertEqual(
            repo_findings,
            [],
            msg="Violacoes em .github/dependabot.yml:\n"
            + "\n".join(f"  - [{f.rule}] {f.path.name}: {f.message}" for f in repo_findings),
        )


if __name__ == "__main__":
    unittest.main()
