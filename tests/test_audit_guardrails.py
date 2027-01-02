"""Unit tests for tools/scripts/audit_guardrails.py lint coverage checks."""

from __future__ import annotations

import io
import json
import os
import pickle
import struct
import subprocess
import sys
import tempfile
import unittest
from collections import OrderedDict
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails  # noqa: E402
import ci_supply_chain_guard  # noqa: E402
import guardrail_preflight  # noqa: E402


class TestAuditGuardrailsLintCoverage(unittest.TestCase):
    def _write(self, root: Path, rel: str, content: str) -> None:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def test_passes_when_foundry_and_js_packages_are_wired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "contracts/demo/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self._write(
                root, "contracts/demo/.solhint.json", '{"extends": "solhint:recommended"}\n'
            )
            self._write(
                root,
                "web/package.json",
                json.dumps(
                    {
                        "name": "@arkhe/web",
                        "scripts": {
                            "lint": "biome check --error-on-warnings .",
                            "typecheck": "tsc --noEmit",
                        },
                    }
                ),
            )
            self._write(
                root,
                ".github/workflows/foundry.yml",
                (
                    "jobs:\n"
                    "  demo:\n"
                    "    uses: ./.github/workflows/reusable-foundry-lint-and-test.yml\n"
                    "    with:\n"
                    "      working_directory: contracts/demo\n"
                ),
            )
            self._write(
                root,
                ".github/workflows/js.yml",
                (
                    "jobs:\n"
                    "  web:\n"
                    "    uses: ./.github/workflows/reusable-js-lint.yml\n"
                    "    with:\n"
                    "      working_directory: web\n"
                    "      lint_command: npm run lint\n"
                    "      typecheck_command: npm run typecheck\n"
                ),
            )
            self._write(
                root,
                ".pre-commit-config.yaml",
                (
                    "repos:\n"
                    "  - repo: local\n"
                    "    hooks:\n"
                    "      - id: foundry-fmt-demo\n"
                    "        name: fmt\n"
                    "        entry: bash -c 'cd contracts/demo && forge fmt --check'\n"
                    "        language: system\n"
                    "      - id: solhint-demo\n"
                    "        name: solhint\n"
                    "        entry: bash -c 'cd contracts/demo && solhint \"src/**/*.sol\"'\n"
                    "        language: system\n"
                    "      - id: web-lint\n"
                    "        name: web lint\n"
                    "        entry: npm --prefix web run lint\n"
                    "        language: system\n"
                    "      - id: web-typecheck\n"
                    "        name: web typecheck\n"
                    "        entry: npm --prefix web run typecheck\n"
                    "        language: system\n"
                ),
            )

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            self.assertEqual(findings, [])

    def test_fails_when_foundry_toml_is_unwired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "contracts/unwired/foundry.toml", '[profile.default]\nsrc = "src"\n')
            self._write(root, ".github/workflows/ci.yml", "name: CI\njobs: {}\n")
            self._write(root, ".pre-commit-config.yaml", "repos: []\n")

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            messages = "\n".join(f.message for f in findings)
            self.assertIn("contracts/unwired", messages)
            self.assertIn(".solhint.json", messages)
            self.assertIn("reusable-foundry-lint-and-test.yml", messages)

    def test_fails_when_package_json_lint_script_is_unwired(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "packages/unwired-ui/package.json",
                json.dumps(
                    {
                        "name": "@arkhe/unwired-ui",
                        "scripts": {"lint": "biome check --error-on-warnings ."},
                    }
                ),
            )
            self._write(root, ".github/workflows/ci.yml", "name: CI\njobs: {}\n")
            self._write(root, ".pre-commit-config.yaml", "repos: []\n")

            findings = audit_guardrails.validate_lint_coverage(
                root, ".github/workflows", ".pre-commit-config.yaml"
            )
            messages = "\n".join(f.message for f in findings)
            self.assertIn("packages/unwired-ui/package.json", messages)
            self.assertIn("reusable-js-lint.yml", messages)

    def _init_hub_repo(self, hub_root: Path) -> tuple[str, str]:
        """Create a minimal git repo with a merged main commit and an orphan side-branch commit."""

        def _git(*args: str) -> str:
            proc = subprocess.run(
                ["git", "-C", str(hub_root), *args],
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        _git("init", "-b", "main")
        _git("config", "user.email", "ci@arkhe.local")
        _git("config", "user.name", "Arkhe CI")
        self._write(hub_root, "README.md", "hub\n")
        _git("add", "README.md")
        _git("commit", "-m", "initial main commit")
        merged_sha = _git("rev-parse", "HEAD")

        _git("checkout", "-b", "unmerged-pr")
        self._write(hub_root, "orphan.txt", "pre-squash\n")
        _git("add", "orphan.txt")
        _git("commit", "-m", "pre-squash orphan commit")
        orphan_sha = _git("rev-parse", "HEAD")

        _git("checkout", "main")
        return merged_sha, orphan_sha

    def test_fails_when_hub_sha_is_orphan_or_yaml_has_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hub_root = base / "hub"
            hub_root.mkdir()
            _, orphan_sha = self._init_hub_repo(hub_root)

            spoke_root = base / "spoke"
            self._write(
                spoke_root,
                ".github/workflows/ptbr-governance.yml",
                (
                    "name: pt-BR Governance\n"
                    "jobs:\n"
                    "  ptbr-guard:\n"
                    f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{orphan_sha}\n"
                    "    with:\n"
                    "      glossary_ref: bf934663c24a79a98a0cbae56f98b40165807dde\n"
                    "      baseline_path: .github/ptbr-baseline.json\n"
                    f"      glossary_ref: {orphan_sha}\n"
                ),
            )

            self.assertFalse(
                audit_guardrails.verify_hub_sha_reachable(
                    orphan_sha, hub_repo_root=hub_root, hub_ref="main"
                )
            )

            pin_findings = audit_guardrails.validate_cross_repo_workflow_pins(
                spoke_root,
                ".github/workflows",
                hub_repo_root=hub_root,
                hub_ref="main",
            )
            self.assertTrue(
                any(f.category == "sha-pin" and orphan_sha in f.message for f in pin_findings),
                f"Expected sha-pin finding for orphan SHA, got: {pin_findings}",
            )

            dup_findings = audit_guardrails.validate_workflow_duplicate_keys(
                spoke_root,
                ".github/workflows",
            )
            self.assertTrue(
                any(
                    f.category == "yaml-duplicate-key" and "glossary_ref" in f.message
                    for f in dup_findings
                ),
                f"Expected yaml-duplicate-key finding for glossary_ref, got: {dup_findings}",
            )

    def test_passes_when_hub_sha_is_reachable_and_yaml_has_no_duplicate_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            hub_root = base / "hub"
            hub_root.mkdir()
            merged_sha, _ = self._init_hub_repo(hub_root)

            spoke_root = base / "spoke"
            self._write(
                spoke_root,
                ".github/workflows/ci.yml",
                (
                    "name: CI\n"
                    "jobs:\n"
                    "  ptbr-guard:\n"
                    f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml@{merged_sha}\n"
                    "    with:\n"
                    f"      glossary_ref: {merged_sha}\n"
                    "      baseline_path: .github/ptbr-baseline.json\n"
                    "  shell-check:\n"
                    "    runs-on: ubuntu-latest\n"
                    "    steps:\n"
                    "      - name: Step one\n"
                    "        run: |\n"
                    "          key: one\n"
                    "          key: two\n"
                    "      - name: Step two\n"
                    "        run: echo ok\n"
                ),
            )

            self.assertTrue(
                audit_guardrails.verify_hub_sha_reachable(
                    merged_sha, hub_repo_root=hub_root, hub_ref="main"
                )
            )
            self.assertEqual(
                audit_guardrails.validate_cross_repo_workflow_pins(
                    spoke_root,
                    ".github/workflows",
                    hub_repo_root=hub_root,
                    hub_ref="main",
                ),
                [],
            )
            self.assertEqual(
                audit_guardrails.validate_workflow_duplicate_keys(
                    spoke_root,
                    ".github/workflows",
                ),
                [],
            )


def _build_safetensors_bytes(header: dict[str, object], body: bytes) -> bytes:
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    return struct.pack("<Q", len(header_bytes)) + header_bytes + body


def test_model_artifact_scanner_blocks_malicious_pickle_opcodes_and_corrupt_safetensors() -> None:
    """Teste consumidor fail-closed: bloqueia opcodes pickle perigosos e `.safetensors` corrompidos."""

    class _ExploitSystem:
        def __reduce__(self) -> tuple[object, tuple[str]]:
            return (os.system, ("echo SHOULD_NEVER_EXECUTE",))

    class _ExploitPopen:
        def __reduce__(self) -> tuple[object, tuple[list[str]]]:
            return (subprocess.Popen, (["echo", "SHOULD_NEVER_EXECUTE"],))

    # 1) Pickle malicioso com GLOBAL + REDUCE (protocolo 2) deve ser bloqueado sem execução
    malicious_proto2 = pickle.dumps(_ExploitSystem(), protocol=2)
    verdict_p2 = ci_supply_chain_guard.scan_pickle_bytes(malicious_proto2)
    assert isinstance(verdict_p2, ci_supply_chain_guard.ArtifactScanVerdict)
    assert verdict_p2.artifact_format == "pickle"
    assert verdict_p2.safe is False
    assert "GLOBAL" in verdict_p2.blocked_opcodes
    assert "REDUCE" in verdict_p2.blocked_opcodes
    assert any(g.endswith(".system") for g in verdict_p2.disallowed_globals), verdict_p2
    assert verdict_p2.reasons

    # 2) Pickle malicioso com STACK_GLOBAL + REDUCE (protocolo 4) deve ser bloqueado sem execução
    malicious_proto4 = pickle.dumps(_ExploitPopen(), protocol=4)
    verdict_p4 = ci_supply_chain_guard.scan_pickle_bytes(malicious_proto4)
    assert verdict_p4.safe is False
    assert "STACK_GLOBAL" in verdict_p4.blocked_opcodes
    assert "REDUCE" in verdict_p4.blocked_opcodes
    assert "subprocess.Popen" in verdict_p4.disallowed_globals

    # 3) Pickle truncado/corrompido ou com bytes excedentes após STOP deve falhar fechado
    truncated_pickle = pickle.dumps({"weights": [1, 2, 3]}, protocol=4)[:-3]
    verdict_trunc = ci_supply_chain_guard.scan_pickle_bytes(truncated_pickle)
    assert verdict_trunc.safe is False
    assert verdict_trunc.reasons

    smuggled_pickle = pickle.dumps({"ok": 1}, protocol=4) + malicious_proto4
    verdict_smuggled = ci_supply_chain_guard.scan_pickle_bytes(smuggled_pickle)
    assert verdict_smuggled.safe is False

    # 4) Pickle benigno de dados puros é aceito; OrderedDict só é aceito quando autorizado
    benign_pickle = pickle.dumps({"weights": [1, 2, 3], "meta": "ok"}, protocol=4)
    verdict_benign = ci_supply_chain_guard.scan_pickle_bytes(benign_pickle)
    assert verdict_benign.safe is True
    assert verdict_benign.reasons == ()
    assert verdict_benign.blocked_opcodes == ()

    ordered_pickle = pickle.dumps(OrderedDict([("a", 1)]), protocol=4)
    assert ci_supply_chain_guard.scan_pickle_bytes(ordered_pickle).safe is False
    verdict_allowed = ci_supply_chain_guard.scan_pickle_bytes(
        ordered_pickle,
        allowed_globals=frozenset({("collections", "OrderedDict")}),
    )
    assert verdict_allowed.safe is True

    # 5) `.safetensors` válido com 2 tensores e __metadata__ deve passar
    valid_st = _build_safetensors_bytes(
        {
            "__metadata__": {"format": "pt"},
            "w1": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
            "w2": {"dtype": "I16", "shape": [2, 2], "data_offsets": [8, 16]},
        },
        b"\x00" * 16,
    )
    verdict_st_ok = ci_supply_chain_guard.scan_safetensors_bytes(valid_st)
    assert isinstance(verdict_st_ok, ci_supply_chain_guard.ArtifactScanVerdict)
    assert verdict_st_ok.artifact_format == "safetensors"
    assert verdict_st_ok.safe is True
    assert verdict_st_ok.tensor_count == 2
    assert verdict_st_ok.reasons == ()

    # 6) `.safetensors` com cabeçalho truncado, tamanho inválido ou JSON corrompido falha fechado
    assert ci_supply_chain_guard.scan_safetensors_bytes(b"\x04\x00").safe is False
    assert (
        ci_supply_chain_guard.scan_safetensors_bytes(struct.pack("<Q", 4096) + b"{}").safe is False
    )
    bad_json_body = b"{not-valid-json"
    assert (
        ci_supply_chain_guard.scan_safetensors_bytes(
            struct.pack("<Q", len(bad_json_body)) + bad_json_body
        ).safe
        is False
    )

    # 7) `.safetensors` com offsets fora do buffer, sobrepostos ou divergentes de shape*dtype falha fechado
    oob_st = _build_safetensors_bytes(
        {"w1": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}},
        b"\x00" * 8,
    )
    assert ci_supply_chain_guard.scan_safetensors_bytes(oob_st).safe is False

    overlap_st = _build_safetensors_bytes(
        {
            "w1": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
            "w2": {"dtype": "F32", "shape": [2], "data_offsets": [4, 12]},
        },
        b"\x00" * 12,
    )
    assert ci_supply_chain_guard.scan_safetensors_bytes(overlap_st).safe is False

    mismatch_st = _build_safetensors_bytes(
        {"w1": {"dtype": "F32", "shape": [3], "data_offsets": [0, 8]}},
        b"\x00" * 8,
    )
    assert ci_supply_chain_guard.scan_safetensors_bytes(mismatch_st).safe is False


class TestAuditGuardrailsPrTemplateParity(unittest.TestCase):
    """Testes consumidores fail-closed para paridade de .github/PULL_REQUEST_TEMPLATE.md."""

    def _write(self, root: Path, rel: str, content: str) -> None:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def _canonical_template(self) -> str:
        repo_root = Path(__file__).resolve().parents[1]
        return (repo_root / ".github" / "PULL_REQUEST_TEMPLATE.md").read_text(encoding="utf-8")

    def test_fails_closed_when_consumer_repo_omits_pr_template(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            report_path = root / "report.json"

            rc = audit_guardrails.main(
                [
                    "--repo-root",
                    str(root),
                    "--validate-precommit",
                    "false",
                    "--enforce-sha-pins",
                    "false",
                    "--validate-agents-jobs",
                    "false",
                    "--validate-toml",
                    "false",
                    "--validate-ci-parity",
                    "false",
                    "--validate-lint-coverage",
                    "false",
                    "--validate-pr-template",
                    "true",
                    "--report-out",
                    str(report_path),
                ]
            )
            self.assertEqual(rc, 1)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["status"], "fail")
            self.assertTrue(report["checks"]["validate_pr_template"])
            self.assertEqual(report["finding_count"], 1)
            self.assertEqual(report["findings"][0]["category"], "pr-template")
            self.assertEqual(report["findings"][0]["file"], ".github/PULL_REQUEST_TEMPLATE.md")

    def test_fails_closed_when_consumer_repo_omits_reversibility_and_antibias_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                ".github/PULL_REQUEST_TEMPLATE.md",
                "## Resumo\n\nDescreva as mudanças.\n\n## Testes\n\n- [ ] Unitários\n",
            )

            findings = audit_guardrails.validate_pr_template(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].category, "pr-template")
            self.assertIn(audit_guardrails.PR_TEMPLATE_DECISION_BLOCK_START, findings[0].message)

    def test_fails_closed_when_reversibility_or_antibias_clauses_are_removed_from_block(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                ".github/PULL_REQUEST_TEMPLATE.md",
                "\n".join(
                    [
                        "## Resumo",
                        "",
                        audit_guardrails.PR_TEMPLATE_DECISION_BLOCK_START,
                        "## Bloco Decisório",
                        "- Raio de impacto (blast radius): módulo X",
                        audit_guardrails.PR_TEMPLATE_DECISION_BLOCK_END,
                        "",
                    ]
                ),
            )

            findings = audit_guardrails.validate_pr_template(root)
            messages = "\n".join(f.message for f in findings)
            self.assertTrue(all(f.category == "pr-template" for f in findings))
            self.assertIn("reversibilidade", messages)
            self.assertIn("anti-viés", messages)

    def test_passes_with_canonical_hub_pr_template_and_real_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, ".github/PULL_REQUEST_TEMPLATE.md", self._canonical_template())
            self.assertEqual(audit_guardrails.validate_pr_template(root), [])

        repo_root = Path(__file__).resolve().parents[1]
        self.assertEqual(audit_guardrails.validate_pr_template(repo_root), [])


class TestGuardrailPreflightRuffFormat(unittest.TestCase):
    """Testes consumidores fail-closed para o 9º check obrigatório `ruff-format` no preflight."""

    def test_preflight_registers_ruff_format_as_ninth_mandatory_check(self) -> None:
        expected_step = (
            guardrail_preflight.RUFF_FORMAT_STEP_NAME,
            guardrail_preflight.RUFF_FORMAT_STEP_CMD,
        )
        self.assertEqual(expected_step, ("ruff-format", ["ruff", "format", "--check", "."]))
        self.assertEqual(len(guardrail_preflight.PREFLIGHT_STEPS), 9)
        self.assertIn(expected_step, guardrail_preflight.PREFLIGHT_STEPS)

    def test_preflight_propagates_nonzero_exit_when_ruff_format_fails(self) -> None:
        def _fake_run(
            cmd: list[str], cwd: Path | None = None, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            rc = 1 if cmd == guardrail_preflight.RUFF_FORMAT_STEP_CMD else 0
            return subprocess.CompletedProcess(args=cmd, returncode=rc)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(guardrail_preflight.subprocess, "run", side_effect=_fake_run),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = guardrail_preflight.main()

        self.assertNotEqual(rc, 0)
        self.assertEqual(rc, 1)
        self.assertIn("ruff-format", stderr_buf.getvalue())

    def test_preflight_fails_closed_when_ruff_binary_is_missing(self) -> None:
        def _fake_run(
            cmd: list[str], cwd: Path | None = None, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            if cmd == guardrail_preflight.RUFF_FORMAT_STEP_CMD:
                raise FileNotFoundError("ruff not found")
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(guardrail_preflight.subprocess, "run", side_effect=_fake_run),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = guardrail_preflight.main()

        self.assertNotEqual(rc, 0)
        self.assertIn("ruff-format", stderr_buf.getvalue())

    def test_preflight_succeeds_when_all_nine_checks_pass(self) -> None:
        def _fake_run(
            cmd: list[str], cwd: Path | None = None, check: bool = False
        ) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=cmd, returncode=0)

        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(guardrail_preflight.subprocess, "run", side_effect=_fake_run),
            redirect_stdout(stdout_buf),
            redirect_stderr(stderr_buf),
        ):
            rc = guardrail_preflight.main()

        self.assertEqual(rc, 0)
        self.assertIn("9 check(s)", stdout_buf.getvalue())
        self.assertEqual(stderr_buf.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
