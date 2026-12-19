"""Testes unitários para tools/scripts/ci_supply_chain_guard.py."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "ci_supply_chain_guard.py"
SPEC = importlib.util.spec_from_file_location("ci_supply_chain_guard", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
GUARD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GUARD
SPEC.loader.exec_module(GUARD)


class TestCiSupplyChainGuard(unittest.TestCase):
    def test_iter_workflow_files_includes_workflows_and_composite_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text("name: ci\n", encoding="utf-8")
            (wf_dir / "release.yaml").write_text("name: release\n", encoding="utf-8")

            act_a = root / ".github" / "actions" / "setup-rust-ci"
            act_a.mkdir(parents=True)
            (act_a / "action.yml").write_text("name: setup-rust-ci\n", encoding="utf-8")

            act_b = root / ".github" / "actions" / "nested" / "setup-py"
            act_b.mkdir(parents=True)
            (act_b / "action.yaml").write_text("name: setup-py\n", encoding="utf-8")

            found = [p.relative_to(root).as_posix() for p in GUARD.iter_workflow_files(root)]
            self.assertEqual(
                found,
                [
                    ".github/actions/nested/setup-py/action.yaml",
                    ".github/actions/setup-rust-ci/action.yml",
                    ".github/workflows/ci.yml",
                    ".github/workflows/release.yaml",
                ],
            )

    def test_mutable_tag_in_composite_action_fails_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            act_dir = root / ".github" / "actions" / "bad-action"
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: bad\nruns:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@v2\n",
                encoding="utf-8",
            )
            exit_code = GUARD.main(["--repo-root", str(root)])
            self.assertEqual(exit_code, 1)

    def test_sha_pinned_composite_action_passes_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            act_dir = root / ".github" / "actions" / "good-action"
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: good\nruns:\n  using: composite\n  steps:\n"
                "    - uses: Swatinem/rust-cache@d1527c8f67ef9af357290475d4af4b0fab8f12e0 # v2.9.3\n",
                encoding="utf-8",
            )
            exit_code = GUARD.main(["--repo-root", str(root)])
            self.assertEqual(exit_code, 0)

    def test_cross_repo_caller_requires_matching_explicit_ref(self) -> None:
        pinned_sha = "0473c2658a5c101b179b1953e9e64d0494598b8c"
        other_sha = "ae5c14f1c56092dd32eb2ad4d5bb98bb14ec49f6"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf_path = wf_dir / "ci-supply-chain-guard.yml"

            # (a) Missing explicit ref input must fail
            wf_path.write_text(
                "name: CI Supply Chain Guard\n"
                "on: pull_request\n"
                "jobs:\n"
                "  supply-chain-guard:\n"
                f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@{pinned_sha}\n"
                "    with:\n"
                "      artifact_name: report\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            self.assertTrue(
                any(f.rule == "missing-explicit-hub-ref" for f in findings),
                f"Expected missing-explicit-hub-ref finding, got: {findings}",
            )
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 1)

            # (b) Mismatched explicit ref input must fail
            wf_path.write_text(
                "name: CI Supply Chain Guard\n"
                "on: pull_request\n"
                "jobs:\n"
                "  supply-chain-guard:\n"
                f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@{pinned_sha}\n"
                "    with:\n"
                f"      guard_ref: {other_sha}\n"
                "      artifact_name: report\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            self.assertTrue(
                any(f.rule == "mismatched-explicit-hub-ref" for f in findings),
                f"Expected mismatched-explicit-hub-ref finding, got: {findings}",
            )
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 1)

            # (c) Matching explicit ref input (even with permissions between uses and with) must pass
            wf_path.write_text(
                "name: CI Supply Chain Guard\n"
                "on: pull_request\n"
                "jobs:\n"
                "  supply-chain-guard:\n"
                f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml@{pinned_sha} # main\n"
                "    permissions:\n"
                "      contents: read\n"
                "    with:\n"
                f"      guard_ref: {pinned_sha}\n"
                "      artifact_name: report\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            self.assertEqual(findings, [])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 0)

    def test_reusable_workflow_forbids_workflow_ref_checkout(self) -> None:
        checkout_sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            wf_path = wf_dir / "reusable-guard.yml"

            # (a) workflow_call using github.workflow_ref for hub checkout must fail
            wf_path.write_text(
                "name: Reusable Guard\n"
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      guard_ref:\n"
                "        type: string\n"
                '        default: ""\n'
                "jobs:\n"
                "  guard:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - id: resolve\n"
                "        env:\n"
                "          WORKFLOW_REF: ${{ github.workflow_ref }}\n"
                "        run: |\n"
                '          extracted="${WORKFLOW_REF##*@}"\n'
                '          echo "ref=${extracted}" >> "$GITHUB_OUTPUT"\n'
                f"      - uses: actions/checkout@{checkout_sha}\n"
                "        with:\n"
                "          repository: rafael-arkhe/arkhe\n"
                "          ref: ${{ steps.resolve.outputs.ref }}\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            self.assertTrue(
                any(f.rule == "workflow-ref-checkout" for f in findings),
                f"Expected workflow-ref-checkout finding, got: {findings}",
            )
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 1)

            # (b) workflow_call validating explicit 40-char SHA input without github.workflow_ref must pass
            wf_path.write_text(
                "name: Reusable Guard\n"
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      guard_ref:\n"
                "        type: string\n"
                '        default: ""\n'
                "jobs:\n"
                "  guard:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - id: resolve\n"
                "        env:\n"
                "          INPUT_GUARD_REF: ${{ inputs.guard_ref }}\n"
                "        run: |\n"
                '          if [[ ! "$INPUT_GUARD_REF" =~ ^[0-9a-f]{40}$ ]]; then exit 1; fi\n'
                '          echo "ref=${INPUT_GUARD_REF}" >> "$GITHUB_OUTPUT"\n'
                f"      - uses: actions/checkout@{checkout_sha}\n"
                "        with:\n"
                "          repository: rafael-arkhe/arkhe\n"
                "          ref: ${{ steps.resolve.outputs.ref }}\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            self.assertEqual(findings, [])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 0)

            # (c) non-workflow_call workflow using github.workflow_ref for OIDC identity must pass
            sign_path = wf_dir / "model-sign.yml"
            sign_path.write_text(
                "name: Model Sign\n"
                "on:\n"
                "  workflow_dispatch:\n"
                "jobs:\n"
                "  sign:\n"
                "    runs-on: ubuntu-latest\n"
                "    steps:\n"
                "      - env:\n"
                "          EXPECTED_IDENTITY: https://github.com/${{ github.workflow_ref }}\n"
                '        run: echo "$EXPECTED_IDENTITY"\n',
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, sign_path)
            self.assertEqual(findings, [])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 0)


if __name__ == "__main__":
    unittest.main()
