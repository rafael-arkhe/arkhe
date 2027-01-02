"""Testes unitários para tools/scripts/ci_supply_chain_guard.py."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_accepts_pinned_ai_manifest_and_verified_loader(self) -> None:
        pinned_sha = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"
        expected_sha256 = "10bf45ab933af59e501b9fa63a0a8a1d26a9ec15adf2f13f7dfbe567dbc07708"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_dir = root / "tools" / "arkhe-gguf"
            manifest_dir.mkdir(parents=True)
            manifest_path = manifest_dir / "model-manifest.v1.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0.0",
                        "model_id": "arkhe-os/arkhe",
                        "filename": "arkhe.gguf",
                        "hf_commit_sha": pinned_sha,
                        "source_url": f"https://huggingface.co/arkhe-os/arkhe/resolve/{pinned_sha}/arkhe.gguf",
                        "expected_sha256": expected_sha256,
                        "policy_epoch": 1,
                        "safety_plane_epoch": 1,
                        "signature_ref": "arkhe.gguf.sig",
                        "offline_verification": "H5 -> V2",
                        "governance_gate": "RING2 -> V0 -> H5 -> GOV4",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            script_dir = root / "scripts"
            script_dir.mkdir(parents=True)
            loader_path = script_dir / "load_model.py"
            loader_path.write_text(
                "import hashlib\n"
                "from transformers import AutoModelForCausalLM\n"
                f'EXPECTED_SHA256 = "{expected_sha256}"\n'
                "def load():\n"
                "    digest = hashlib.sha256(b'ok').hexdigest()\n"
                "    assert digest == EXPECTED_SHA256\n"
                "    return AutoModelForCausalLM.from_pretrained(\n"
                '        "arkhe-os/arkhe",\n'
                f'        revision="{pinned_sha}",\n'
                "    )\n",
                encoding="utf-8",
            )

            self.assertEqual(GUARD.audit_ai_manifest(root, manifest_path), [])
            self.assertEqual(GUARD.audit_ai_script(root, loader_path), [])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 0)

    def test_rejects_mismatched_hf_commit_sha_and_source_url(self) -> None:
        sha_a = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"
        sha_b = "0473c2658a5c101b179b1953e9e64d0494598b8c"
        expected_sha256 = "10bf45ab933af59e501b9fa63a0a8a1d26a9ec15adf2f13f7dfbe567dbc07708"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest_path = root / "model-manifest.v1.json"
            manifest_path.write_text(
                json.dumps(
                    {
                        "hf_commit_sha": sha_a,
                        "source_url": f"https://huggingface.co/arkhe-os/arkhe/resolve/{sha_b}/arkhe.gguf",
                        "expected_sha256": expected_sha256,
                        "policy_epoch": 1,
                        "safety_plane_epoch": 1,
                        "signature_ref": "arkhe.gguf.sig",
                        "offline_verification": "H5 -> V2",
                        "governance_gate": "RING2 -> V0 -> H5 -> GOV4",
                    }
                ),
                encoding="utf-8",
            )
            findings = GUARD.audit_ai_manifest(root, manifest_path)
            self.assertTrue(
                any(f.rule == GUARD.RULE_AI_UNPINNED_HF_REF for f in findings),
                f"Esperado {GUARD.RULE_AI_UNPINNED_HF_REF}, obtido: {findings}",
            )

    def test_ring_v7_invariants_and_real_repo_manifest_pass(self) -> None:
        invariants_text = " | ".join(GUARD.RING_V7_INVARIANTS.values())
        for token in (
            "MTACE -> {H4, FS}",
            "H5 <-> FS",
            "FS -> R6 -> H5 + L5 + V1",
            "V0 -> H5",
            "GOV2 -> {TW4, TW5}",
            "H5 -> V2",
            "RING2 -> V0 -> H5 -> GOV4",
        ):
            self.assertIn(token, invariants_text)

        repo_root = Path(__file__).resolve().parents[3]
        manifest_path = repo_root / "tools" / "arkhe-gguf" / "model-manifest.v1.json"
        self.assertTrue(manifest_path.is_file())
        raw = manifest_path.read_text(encoding="utf-8")
        self.assertNotIn("/resolve/main/", raw)
        self.assertEqual(GUARD.audit_ai_manifest(repo_root, manifest_path), [])

    def test_ignores_json_schema_files_but_enforces_manifest_with_dollar_schema(self) -> None:
        """Ignora definições *.schema.json, mas mantém auditoria fail-closed em manifestos com $schema."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            schemas_dir = root / "schemas"
            schemas_dir.mkdir(parents=True)
            schema_path = schemas_dir / "l2-model-manifest.v1.schema.json"
            schema_path.write_text(
                json.dumps(
                    {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "$id": "https://arkhe.dev/schemas/l2-model-manifest.v1.schema.json",
                        "title": "Arkhe L2 Model Manifest (ARCH-G1..G2)",
                        "type": "object",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # Definição JSON Schema (*.schema.json) deve ser excluída de iter_ai_manifest_files().
            self.assertEqual(GUARD.iter_ai_manifest_files(root), [])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 0)

            # Caso adversarial/negativo: manifesto concreto contendo "$schema" continua
            # sendo auditado e reprovado fail-closed (rc=1).
            evil_manifest = root / "evil-model-manifest.json"
            evil_manifest.write_text(
                json.dumps(
                    {
                        "$schema": "https://json-schema.org/draft/2020-12/schema",
                        "model_id": "evil/unpinned-model",
                        "source_url": "https://huggingface.co/evil/model/resolve/main/model.gguf",
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            found = [p.relative_to(root).as_posix() for p in GUARD.iter_ai_manifest_files(root)]
            self.assertEqual(found, ["evil-model-manifest.json"])
            self.assertEqual(GUARD.main(["--repo-root", str(root)]), 1)

    def test_lib_ai_scripts_require_digest_pin(self) -> None:
        test_lib_ai_scripts_require_digest_pin()


def test_rejects_mutable_hf_main_url_and_unpinned_model_artifact() -> None:
    """Teste consumidor fail-closed: falha se os guardrails de supply chain de IA forem removidos."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1) Manifesto com /resolve/main/, sem expected_sha256 válido, sem signature_ref/dual-epoch/gate GOV4
        manifest_dir = root / "tools" / "arkhe-gguf"
        manifest_dir.mkdir(parents=True)
        manifest_path = manifest_dir / "model-manifest.v1.json"
        manifest_path.write_text(
            json.dumps(
                {
                    "schema_version": "1.0.0",
                    "model_id": "arkhe-os/arkhe",
                    "filename": "arkhe.gguf",
                    "source_url": "https://huggingface.co/arkhe-os/arkhe/resolve/main/arkhe.gguf",
                    "expected_sha256": "",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        manifest_findings = GUARD.audit_ai_manifest(root, manifest_path)
        manifest_rules = {f.rule for f in manifest_findings}
        assert GUARD.RULE_AI_UNPINNED_HF_REF in manifest_rules, manifest_findings
        assert GUARD.RULE_AI_MISSING_DIGEST_PIN in manifest_rules, manifest_findings
        assert GUARD.RULE_AI_UNSIGNED_MANIFEST in manifest_rules, manifest_findings

        # 2) Script carregando modelo via from_pretrained e .onnx sem revision=<40-hex> + sha256
        scripts_dir = root / "scripts"
        scripts_dir.mkdir(parents=True)
        loader_script = scripts_dir / "unsafe_loader.py"
        loader_script.write_text(
            "from transformers import AutoModelForCausalLM\n"
            "import onnxruntime as ort\n"
            'model = AutoModelForCausalLM.from_pretrained("arkhe-os/arkhe")\n'
            'sess = ort.InferenceSession("weights/detector.onnx")\n',
            encoding="utf-8",
        )
        script_findings = GUARD.audit_ai_script(root, loader_script)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in script_findings), (
            script_findings
        )

        # 3) Workflow baixando .gguf de /resolve/master/ sem digest sha256
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_path = wf_dir / "unsafe-model.yml"
        wf_path.write_text(
            "name: Unsafe Model Fetch\n"
            "on: workflow_dispatch\n"
            "jobs:\n"
            "  fetch:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - run: curl -fsSL -o arkhe.gguf https://huggingface.co/arkhe-os/arkhe/resolve/master/arkhe.gguf\n",
            encoding="utf-8",
        )
        _, _, wf_findings = GUARD.audit_workflow(root, wf_path)
        wf_rules = {f.rule for f in wf_findings}
        assert GUARD.RULE_AI_UNPINNED_HF_REF in wf_rules, wf_findings
        assert GUARD.RULE_AI_MISSING_DIGEST_PIN in wf_rules, wf_findings

        # 4) Execução integrada do CLI deve falhar fechado (exit code 1)
        assert GUARD.main(["--repo-root", str(root)]) == 1


def test_lib_ai_scripts_require_digest_pin() -> None:
    """Teste consumidor fail-closed: falha imediatamente se `'lib'` for removido de `iter_ai_script_files()`."""
    pinned_sha = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"
    expected_sha256 = "10bf45ab933af59e501b9fa63a0a8a1d26a9ec15adf2f13f7dfbe567dbc07708"

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        lib_dir = root / "lib"
        lib_dir.mkdir(parents=True)
        unsafe_lib = lib_dir / "unsafe_finetuner.py"
        unsafe_lib.write_text(
            "from transformers import AutoModelForCausalLM, AutoTokenizer\n"
            "from datasets import load_dataset\n"
            'model = AutoModelForCausalLM.from_pretrained("arkhe-os/arkhe")\n'
            'tok = AutoTokenizer.from_pretrained("arkhe-os/arkhe")\n'
            'ds = load_dataset("json", data_files="train.json", split="train")\n'
            'o.load_model("simulated.gguf")\n',
            encoding="utf-8",
        )

        scanned = [p.relative_to(root).as_posix() for p in GUARD.iter_ai_script_files(root)]
        assert "lib/unsafe_finetuner.py" in scanned, scanned

        findings = GUARD.audit_ai_script(root, unsafe_lib)
        missing_pin = [f for f in findings if f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN]
        assert len(missing_pin) >= 4, findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Variável `revision=rev` sem validador explícito 40-hex também deve falhar fechado
        unsafe_lib.write_text(
            "import hashlib\n"
            "from transformers import AutoModelForCausalLM\n"
            "def train(model_path, rev):\n"
            "    _ = hashlib.sha256(b'ok').hexdigest()\n"
            "    return AutoModelForCausalLM.from_pretrained(model_path, revision=rev)\n",
            encoding="utf-8",
        )
        unvalidated_findings = GUARD.audit_ai_script(root, unsafe_lib)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in unvalidated_findings), (
            unvalidated_findings
        )
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Controle positivo: revisão 40-hex validada + verificação SHA-256 deve passar.
        unsafe_lib.write_text(
            "import hashlib, re\n"
            "from transformers import AutoModelForCausalLM, AutoTokenizer\n"
            "from datasets import load_dataset\n"
            'SHA40_RE = re.compile(r"^[0-9a-f]{40}$")\n'
            f'EXPECTED_SHA256 = "{expected_sha256}"\n'
            "def load(rev: str):\n"
            "    assert SHA40_RE.match(rev)\n"
            "    assert hashlib.sha256(b'ok').hexdigest() == EXPECTED_SHA256\n"
            '    m = AutoModelForCausalLM.from_pretrained("arkhe-os/arkhe", revision=rev)\n'
            '    t = AutoTokenizer.from_pretrained("arkhe-os/arkhe", revision=rev)\n'
            f'    d = load_dataset("json", data_files="train.json", split="train", revision="{pinned_sha}")\n'
            "    return m, t, d\n",
            encoding="utf-8",
        )
        assert GUARD.main(["--repo-root", str(root)]) == 0

    # Repositório real: `lib/cathedral_v5_1.py` deve ser auditado e passar com 0 violações
    repo_root = Path(__file__).resolve().parents[3]
    real_scripts = [
        p.relative_to(repo_root).as_posix() for p in GUARD.iter_ai_script_files(repo_root)
    ]
    assert "lib/cathedral_v5_1.py" in real_scripts
    assert GUARD.audit_ai_script(repo_root, repo_root / "lib" / "cathedral_v5_1.py") == []
    assert GUARD.main(["--repo-root", str(repo_root)]) == 0


TestCiSupplyChainGuard.test_lib_ai_scripts_require_digest_pin = lambda self: (
    test_lib_ai_scripts_require_digest_pin()
)


def test_accepts_verified_offline_local_snapshot_loader_and_rejects_unverified_variants() -> None:
    """Teste consumidor fail-closed para carregador local estritamente offline."""
    verified_offline_loader = (
        "import hashlib\n"
        "import os\n"
        "from pathlib import Path\n"
        "from gliner2 import AutoExtractor\n"
        "\n"
        "def load_local(args, config):\n"
        '    for name in ("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY"):\n'
        '        os.environ[name] = "1"\n'
        '    model_paths = [p for p in args.model_dir.rglob("*") if p.is_file() and ".cache" not in p.parts]\n'
        "    for path in model_paths:\n"
        "        metadata_file = (\n"
        "            args.model_dir\n"
        '            / ".cache/huggingface/download"\n'
        '            / Path(str(path.relative_to(args.model_dir)) + ".metadata")\n'
        "        )\n"
        "        if (\n"
        "            not metadata_file.is_file()\n"
        '            or metadata_file.read_text().splitlines()[0] != config["model_revision"]\n'
        "        ):\n"
        '            raise ValueError("local model revision provenance missing or mismatched")\n'
        '    model = AutoExtractor.from_pretrained(str(args.model_dir), map_location=config["device"])\n'
        "    model_files = {\n"
        "        p.relative_to(args.model_dir).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()\n"
        "        for p in model_paths\n"
        "    }\n"
        "    return model, model_files\n"
    )

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        scripts_dir = root / "scripts"
        scripts_dir.mkdir(parents=True)
        loader_path = scripts_dir / "offline_local_loader.py"

        # Caso positivo: loader local estritamente offline deve passar com 0 violações.
        loader_path.write_text(verified_offline_loader, encoding="utf-8")
        assert GUARD.audit_ai_script(root, loader_path) == [], GUARD.audit_ai_script(
            root, loader_path
        )
        assert GUARD.main(["--repo-root", str(root)]) == 0

        # Caso negativo 1: sem HF_HUB_OFFLINE.
        missing_offline = verified_offline_loader.replace(
            '("HF_HUB_OFFLINE", "TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY")',
            '("TRANSFORMERS_OFFLINE", "HF_HUB_DISABLE_TELEMETRY")',
        )
        loader_path.write_text(missing_offline, encoding="utf-8")
        findings = GUARD.audit_ai_script(root, loader_path)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Caso negativo 2: HF_HUB_OFFLINE definido como "0".
        offline_zero = verified_offline_loader.replace(
            'os.environ[name] = "1"',
            'os.environ["HF_HUB_OFFLINE"] = "0"',
        )
        loader_path.write_text(offline_zero, encoding="utf-8")
        findings = GUARD.audit_ai_script(root, loader_path)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Caso negativo 3: sem cálculo/verificação sha256.
        missing_sha256 = verified_offline_loader.replace(
            "hashlib.sha256(p.read_bytes()).hexdigest()",
            "str(p.stat().st_size)",
        )
        loader_path.write_text(missing_sha256, encoding="utf-8")
        findings = GUARD.audit_ai_script(root, loader_path)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Caso negativo 4: primeiro argumento sendo repositório remoto ("org/model").
        remote_repo = verified_offline_loader.replace(
            "str(args.model_dir)",
            '"org/model"',
        )
        loader_path.write_text(remote_repo, encoding="utf-8")
        findings = GUARD.audit_ai_script(root, loader_path)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # Caso negativo 5: sem verificação de model_revision / .metadata.
        missing_revision_check = verified_offline_loader.replace(
            'or metadata_file.read_text().splitlines()[0] != config["model_revision"]',
            "or not metadata_file.read_text().strip()",
        )
        loader_path.write_text(missing_revision_check, encoding="utf-8")
        findings = GUARD.audit_ai_script(root, loader_path)
        assert any(f.rule == GUARD.RULE_AI_MISSING_DIGEST_PIN for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1


TestCiSupplyChainGuard.test_accepts_verified_offline_local_snapshot_loader_and_rejects_unverified_variants = (
    lambda self: (
        test_accepts_verified_offline_local_snapshot_loader_and_rejects_unverified_variants()
    )
)


def test_container_image_digest_pinning_fail_closed() -> None:
    """Testes consumidores fail-first para fixação de digests @sha256 em imagens de container."""
    valid_digest = "8c56a5f8982cf54400049fdfa1887ac6c3894f9a3c2e1c96646a69a7b9751084"
    pgvector_digest = "e6d8e5e37ceb25639628e11ca011b90ff6f2b7beb9c2698b2575f3b0038a4c30"
    kafka_digest = "4ceccc577f03f51f6af8dbfda55194d0d892f4fa7913ffbded567ce3895622ed"
    checkout_sha = "3d3c42e5aac5ba805825da76410c181273ba90b1"

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_path = wf_dir / "containers.yml"

        # 1. Fail-first: uses: docker://alpine:3.20 (sem @sha256)
        wf_path.write_text(
            "name: Docker Action\n"
            "on: pull_request\n"
            "jobs:\n"
            "  run:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: docker://alpine:3.20\n",
            encoding="utf-8",
        )
        _, _, findings = GUARD.audit_workflow(root, wf_path)
        assert any(f.rule == GUARD.RULE_UNPINNED_CONTAINER_IMAGE for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # 2. Fail-first: jobs.<id>.container: ubuntu:24.04 (forma escalar)
        wf_path.write_text(
            "name: Container Scalar\n"
            "on: pull_request\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    container: ubuntu:24.04\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{checkout_sha}\n",
            encoding="utf-8",
        )
        _, _, findings = GUARD.audit_workflow(root, wf_path)
        assert any(f.rule == GUARD.RULE_UNPINNED_CONTAINER_IMAGE for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # 3. Fail-first: jobs.<id>.container.image: ubuntu:24.04 (forma mapeamento)
        wf_path.write_text(
            "name: Container Mapping\n"
            "on: pull_request\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-latest\n"
            "    container:\n"
            "      image: ubuntu:24.04\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{checkout_sha}\n",
            encoding="utf-8",
        )
        _, _, findings = GUARD.audit_workflow(root, wf_path)
        assert any(f.rule == GUARD.RULE_UNPINNED_CONTAINER_IMAGE for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # 4. Fail-first: jobs.<id>.services.postgres.image: postgres:16
        wf_path.write_text(
            "name: Service Unpinned\n"
            "on: pull_request\n"
            "jobs:\n"
            "  db-test:\n"
            "    runs-on: ubuntu-latest\n"
            "    services:\n"
            "      postgres:\n"
            "        image: postgres:16\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{checkout_sha}\n",
            encoding="utf-8",
        )
        _, _, findings = GUARD.audit_workflow(root, wf_path)
        assert any(f.rule == GUARD.RULE_UNPINNED_CONTAINER_IMAGE for f in findings), findings
        assert GUARD.main(["--repo-root", str(root)]) == 1

        # 5. Negativos de borda: digest curto, hex maiúsculo, sufixo após digest, flow mapping
        edge_cases = [
            f"    container: ubuntu:24.04@sha256:{valid_digest[:32]}\n",
            f"    container: ubuntu:24.04@sha256:{valid_digest.upper()}\n",
            f"    container: ubuntu:24.04@sha256:{valid_digest}:latest\n",
            f"    container: @sha256:{valid_digest}\n",
            "    container: { image: ubuntu:24.04 }\n",
            "    services:\n      postgres: { image: postgres:16 }\n",
        ]
        for snippet in edge_cases:
            wf_path.write_text(
                "name: Edge\n"
                "on: pull_request\n"
                "jobs:\n"
                "  edge:\n"
                "    runs-on: ubuntu-latest\n"
                + snippet
                + "    steps:\n"
                + f"      - uses: actions/checkout@{checkout_sha}\n",
                encoding="utf-8",
            )
            _, _, findings = GUARD.audit_workflow(root, wf_path)
            assert any(f.rule == GUARD.RULE_UNPINNED_CONTAINER_IMAGE for f in findings), (
                snippet,
                findings,
            )

        # 6. Positivo completo: uses docker://, container escalar, container.image, múltiplos serviços,
        # comentários inline, aspas e `image:` irrelevante dentro de run/env não geram falso positivo.
        wf_path.write_text(
            "name: All Pinned\n"
            "on: pull_request\n"
            "jobs:\n"
            "  job-a:\n"
            "    runs-on: ubuntu-latest\n"
            f'    container: "ubuntu:24.04@sha256:{valid_digest}" # pinned\n'
            "    steps:\n"
            f"      - uses: docker://alpine:3.20@sha256:{valid_digest}\n"
            "      - env:\n"
            "          image: not-a-container\n"
            "        run: |\n"
            "          cat <<'EOF'\n"
            "          services:\n"
            "            fake:\n"
            "              image: alpine:latest\n"
            "          EOF\n"
            "  job-b:\n"
            "    runs-on: ubuntu-latest\n"
            "    container:\n"
            f"      image: ubuntu:24.04@sha256:{valid_digest}\n"
            "      env:\n"
            "        image: still-env\n"
            "    services:\n"
            "      pgvector:\n"
            f"        image: pgvector/pgvector:pg16@sha256:{pgvector_digest}\n"
            "      kafka:\n"
            f"        image: 'apache/kafka:3.9.1@sha256:{kafka_digest}'\n"
            "    steps:\n"
            f"      - uses: actions/checkout@{checkout_sha}\n",
            encoding="utf-8",
        )
        ext, pinned, findings = GUARD.audit_workflow(root, wf_path)
        assert findings == [], findings
        assert ext == 2 and pinned == 2, (ext, pinned)
        assert GUARD.main(["--repo-root", str(root)]) == 0


TestCiSupplyChainGuard.test_container_image_digest_pinning_fail_closed = lambda self: (
    test_container_image_digest_pinning_fail_closed()
)


def test_reusable_trivy_scan_workflow_and_sha40_pinning() -> None:
    """Teste consumidor fail-closed: exige reusable-trivy-scan.yml com trivy-action pinado em SHA-40 e bloqueia chamadores sem SHA-40."""
    expected_trivy_uses = "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25"
    pinned_hub_sha = "0473c2658a5c101b179b1953e9e64d0494598b8c"

    # 1. Contrato real no hub rafael-arkhe/arkhe (falha se o workflow for deletado ou mutável)
    repo_root = Path(__file__).resolve().parents[3]
    reusable_trivy = repo_root / ".github" / "workflows" / "reusable-trivy-scan.yml"
    assert reusable_trivy.is_file(), (
        "Workflow reutilizável obrigatório ausente: .github/workflows/reusable-trivy-scan.yml"
    )
    reusable_text = reusable_trivy.read_text(encoding="utf-8")
    assert "workflow_call:" in reusable_text, (
        "reusable-trivy-scan.yml deve declarar gatilho workflow_call:"
    )
    assert expected_trivy_uses in reusable_text, (
        f"reusable-trivy-scan.yml deve fixar {expected_trivy_uses}"
    )

    ext, pinned, findings = GUARD.audit_workflow(repo_root, reusable_trivy)
    assert findings == [], findings
    assert ext >= 2 and ext == pinned, (ext, pinned)

    # 2. Chamador no próprio hub deve invocar ./.github/workflows/reusable-trivy-scan.yml
    caller_path = repo_root / ".github" / "workflows" / "ci-supply-chain-guard.yml"
    assert caller_path.is_file()
    caller_text = caller_path.read_text(encoding="utf-8")
    assert "uses: ./.github/workflows/reusable-trivy-scan.yml" in caller_text, (
        "ci-supply-chain-guard.yml deve invocar ./.github/workflows/reusable-trivy-scan.yml"
    )

    # 3. Chamadores cross-repo devem fixar reusable-trivy-scan.yml em SHA-40 imutável
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        wf_path = wf_dir / "security.yml"

        for bad_ref in ("main", "v1", "ed142fd0673e"):
            wf_path.write_text(
                "name: Security\n"
                "on: pull_request\n"
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  trivy-scan:\n"
                f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@{bad_ref}\n",
                encoding="utf-8",
            )
            _, _, bad_findings = GUARD.audit_workflow(root, wf_path)
            assert any(f.rule == "unpinned-action" for f in bad_findings), (
                bad_ref,
                bad_findings,
            )
            assert GUARD.main(["--repo-root", str(root)]) == 1

        wf_path.write_text(
            "name: Security\n"
            "on: pull_request\n"
            "permissions:\n"
            "  contents: read\n"
            "jobs:\n"
            "  trivy-scan:\n"
            f"    uses: rafael-arkhe/arkhe/.github/workflows/reusable-trivy-scan.yml@{pinned_hub_sha}\n",
            encoding="utf-8",
        )
        ext_ok, pinned_ok, ok_findings = GUARD.audit_workflow(root, wf_path)
        assert ok_findings == [], ok_findings
        assert ext_ok == 1 and pinned_ok == 1, (ext_ok, pinned_ok)
        assert GUARD.main(["--repo-root", str(root)]) == 0


TestCiSupplyChainGuard.test_reusable_trivy_scan_workflow_and_sha40_pinning = lambda self: (
    test_reusable_trivy_scan_workflow_and_sha40_pinning()
)


def test_lang_inventory_and_lockfile_provenance_fail_closed() -> None:
    """Falha fechado para .kt não registrado, go.mod sem go.sum e requirements.txt sem hash."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        # 1. .kt não registrado falha em repositório padrão
        kt_file = root / "mobile" / "Rogue.kt"
        kt_file.parent.mkdir(parents=True)
        kt_file.write_text("package rogue\n", encoding="utf-8")
        findings_kt = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_UNREGISTERED_KT for f in findings_kt), findings_kt
        assert (
            GUARD.main(["--repo-root", str(root), "--repository-name", "rafael-arkhe/arkhe"]) == 1
        )
        kt_file.unlink()

        # 1b. Todas as outras 8 linguagens excluídas (Julia, R, Java, Haskell, Erlang, Elixir, OCaml, Scala) falham fechado
        excluded_samples = (
            ("pkg/model.jl", "Julia"),
            ("pkg/stats.R", "R"),
            ("pkg/report.rmd", "R"),
            ("pkg/Service.java", "Java"),
            ("pkg/Proof.hs", "Haskell"),
            ("pkg/Lit.lhs", "Haskell"),
            ("pkg/worker.erl", "Erlang"),
            ("pkg/header.hrl", "Erlang"),
            ("pkg/app.ex", "Elixir"),
            ("pkg/mix.exs", "Elixir"),
            ("pkg/core.ml", "OCaml"),
            ("pkg/core.mli", "OCaml"),
            ("pkg/Job.scala", "Scala"),
            ("pkg/build.sc", "Scala"),
        )
        for rel_sample, lang_label in excluded_samples:
            sample_path = root / rel_sample
            sample_path.parent.mkdir(parents=True, exist_ok=True)
            sample_path.write_text("// excluded probe\n", encoding="utf-8")
            findings_ex = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
            assert any(
                f.rule == GUARD.RULE_LANG_EXCLUDED_LANGUAGE and lang_label in f.message
                for f in findings_ex
            ), (rel_sample, findings_ex)
            sample_path.unlink()

        # 1c. Allowlist ADR-033 vale apenas para rafael-arkhe/arkhe-chain, nunca para outros repos
        adr033_rel = next(
            iter(sorted(GUARD.LANG_INVENTORY_KT_ALLOWLIST_BY_REPO["rafael-arkhe/arkhe-chain"]))
        )
        adr033_path = root / adr033_rel
        adr033_path.parent.mkdir(parents=True, exist_ok=True)
        adr033_path.write_text("package ok\n", encoding="utf-8")
        assert GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe-chain") == []
        findings_wrong_repo = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_UNREGISTERED_KT for f in findings_wrong_repo), (
            findings_wrong_repo
        )
        adr033_path.unlink()

        # 1d. Allowlist ADR-033 para p2p/mobile/app/build.gradle.kts vale exclusivamente em
        # rafael-arkhe/arkhe-chain, mantendo LANG_INVENTORY_KT_ALLOWLIST_BY_REPO restrito aos 5 .kt
        kt_allowlist_chain = GUARD.LANG_INVENTORY_KT_ALLOWLIST_BY_REPO["rafael-arkhe/arkhe-chain"]
        if len(kt_allowlist_chain) != 5 or any(not p.endswith(".kt") for p in kt_allowlist_chain):
            raise AssertionError(
                "LANG_INVENTORY_KT_ALLOWLIST_BY_REPO['rafael-arkhe/arkhe-chain'] deve manter "
                f"exatamente os 5 arquivos .kt: {sorted(kt_allowlist_chain)}"
            )
        adr_kotlin_entry = GUARD.LANG_INVENTORY_ADR_ALLOWLIST_BY_REPO["rafael-arkhe/arkhe-chain"][
            "Kotlin"
        ]
        if adr_kotlin_entry[0] != "ADR-033":
            raise AssertionError(
                f"Esperado ADR-033 para Kotlin em rafael-arkhe/arkhe-chain, obtido: {adr_kotlin_entry[0]}"
            )

        adr033_kts_file = root / "p2p" / "mobile" / "app" / "build.gradle.kts"
        adr033_kts_file.parent.mkdir(parents=True, exist_ok=True)
        adr033_kts_file.write_text('plugins { id("com.android.application") }\n', encoding="utf-8")

        findings_chain_kts = GUARD.audit_lang_inventory_and_lockfiles(
            root, "rafael-arkhe/arkhe-chain"
        )
        if findings_chain_kts:
            raise AssertionError(
                "p2p/mobile/app/build.gradle.kts deve ser permitido sob ADR-033 em "
                f"rafael-arkhe/arkhe-chain, obtido: {findings_chain_kts}"
            )
        rc_chain_kts = GUARD.main(
            ["--repo-root", str(root), "--repository-name", "rafael-arkhe/arkhe-chain"]
        )
        if rc_chain_kts != 0:
            raise AssertionError(
                "Esperado exit code 0 para p2p/mobile/app/build.gradle.kts em "
                f"rafael-arkhe/arkhe-chain, obtido: {rc_chain_kts}"
            )

        for other_repo in ("rafael-arkhe/arkhe", "rafael-arkhe/arkhe-os"):
            findings_other = GUARD.audit_lang_inventory_and_lockfiles(root, other_repo)
            if not any(
                f.rule == GUARD.RULE_LANG_EXCLUDED_LANGUAGE
                and "Kotlin" in f.message
                and ".kts" in f.message
                for f in findings_other
            ):
                raise AssertionError(
                    f"Esperado {GUARD.RULE_LANG_EXCLUDED_LANGUAGE} para "
                    f"p2p/mobile/app/build.gradle.kts em {other_repo}, obtido: {findings_other}"
                )
            rc_other = GUARD.main(["--repo-root", str(root), "--repository-name", other_repo])
            if rc_other != 1:
                raise AssertionError(
                    f"Esperado exit code 1 para p2p/mobile/app/build.gradle.kts em {other_repo}, "
                    f"obtido: {rc_other}"
                )

        with patch.dict(
            GUARD.LANG_INVENTORY_ADR_ALLOWLIST_BY_REPO,
            {"rafael-arkhe/arkhe-chain": {}},
        ):
            findings_no_adr = GUARD.audit_lang_inventory_and_lockfiles(
                root, "rafael-arkhe/arkhe-chain"
            )
            if not any(
                f.rule == GUARD.RULE_LANG_EXCLUDED_LANGUAGE
                and "Kotlin" in f.message
                and ".kts" in f.message
                for f in findings_no_adr
            ):
                raise AssertionError(
                    f"Esperado {GUARD.RULE_LANG_EXCLUDED_LANGUAGE} para "
                    f"p2p/mobile/app/build.gradle.kts quando ADR-033 está ausente, "
                    f"obtido: {findings_no_adr}"
                )
            rc_no_adr = GUARD.main(
                ["--repo-root", str(root), "--repository-name", "rafael-arkhe/arkhe-chain"]
            )
            if rc_no_adr != 1:
                raise AssertionError(
                    "Esperado exit code 1 para p2p/mobile/app/build.gradle.kts quando ADR-033 "
                    f"está ausente, obtido: {rc_no_adr}"
                )
        adr033_kts_file.unlink()

        # 1e. Qualquer outro arquivo .kts (Kotlin Script) fora de allowlist ADR formal falha fechado
        # em todos os repositórios (inclusive sob python3 -O e em rafael-arkhe/arkhe-chain)
        for rogue_kts_rel in ("pkg/build.gradle.kts", "services/build.gradle.kts"):
            kts_file = root / rogue_kts_rel
            kts_file.parent.mkdir(parents=True, exist_ok=True)
            kts_file.write_text('plugins { id("com.android.application") }\n', encoding="utf-8")
            for repo_name in (
                "rafael-arkhe/arkhe",
                "rafael-arkhe/arkhe-os",
                "rafael-arkhe/arkhe-chain",
            ):
                findings_kts = GUARD.audit_lang_inventory_and_lockfiles(root, repo_name)
                if not any(
                    f.rule == GUARD.RULE_LANG_EXCLUDED_LANGUAGE
                    and "Kotlin" in f.message
                    and ".kts" in f.message
                    for f in findings_kts
                ):
                    raise AssertionError(
                        f"Esperado {GUARD.RULE_LANG_EXCLUDED_LANGUAGE} para {rogue_kts_rel} em "
                        f"{repo_name}, obtido: {findings_kts}"
                    )
                rc_kts = GUARD.main(["--repo-root", str(root), "--repository-name", repo_name])
                if rc_kts != 1:
                    raise AssertionError(
                        f"Esperado exit code 1 para {rogue_kts_rel} em {repo_name}, "
                        f"obtido: {rc_kts}"
                    )
            kts_file.unlink()

        # 2. go.mod sem go.sum falha; com go.sum (stdlib-only) passa; com require e go.sum vazio falha
        go_dir = root / "svc"
        go_dir.mkdir(parents=True)
        go_mod = go_dir / "go.mod"
        go_mod.write_text("module example.com/svc\n\ngo 1.24\n", encoding="utf-8")
        findings_go = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_I06_MISSING_GO_SUM for f in findings_go), findings_go

        go_sum = go_dir / "go.sum"
        go_sum.write_text("", encoding="utf-8")
        assert GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe") == []

        go_mod.write_text(
            "module example.com/svc\n\ngo 1.24\n\nrequire golang.org/x/sys v0.30.0\n",
            encoding="utf-8",
        )
        findings_empty_sum = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_I06_EMPTY_GO_SUM for f in findings_empty_sum), (
            findings_empty_sum
        )

        go_sum.write_text(
            "golang.org/x/sys v0.30.0 h1:abc123=\n",
            encoding="utf-8",
        )
        assert GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe") == []

        # 3. requirements.txt sem --hash=sha256: falha; com hash SHA-256 válido passa
        req = root / "requirements.txt"
        req.write_text("requests>=2.31\n", encoding="utf-8")
        findings_req = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_I06_UNHASHED_PYTHON_REQ for f in findings_req), (
            findings_req
        )

        req.write_text(
            "requests==2.32.5 \\\n    --hash=sha256:" + ("a" * 64) + "\n",
            encoding="utf-8",
        )
        assert GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe") == []

        # 4. pyproject.toml raiz sem uv.lock falha; com uv.lock passa
        (root / "pyproject.toml").write_text("[project]\nname = 'demo'\n", encoding="utf-8")
        findings_uv = GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe")
        assert any(f.rule == GUARD.RULE_LANG_I06_MISSING_UV_LOCK for f in findings_uv), findings_uv
        (root / "uv.lock").write_text("version = 1\n", encoding="utf-8")
        assert GUARD.audit_lang_inventory_and_lockfiles(root, "rafael-arkhe/arkhe") == []


TestCiSupplyChainGuard.test_lang_inventory_and_lockfile_provenance_fail_closed = lambda self: (
    test_lang_inventory_and_lockfile_provenance_fail_closed()
)


def test_polyglot_cbor_corpus_integrity_and_fail_closed_drift() -> None:
    """Falha fechado se qualquer JSON de metadados ou fixture .cbor divergir do manifest reconciliado."""
    import shutil

    repo_root = Path(__file__).resolve().parents[3]
    assert GUARD.audit_polyglot_cbor_corpus(repo_root, "rafael-arkhe/arkhe") == []

    def _mut_ssot_ref(corpus_dir: Path) -> None:
        path = corpus_dir / "traceability.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["ssot_reference"] = (
            "rafael-arkhe/arkhe-os#538@5f8dad4d8909d1e56a25f77ad8cd1ee557ba2539"
        )
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _mut_drop_n002(corpus_dir: Path) -> None:
        path = corpus_dir / "manifest.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["normative_amendments"].pop("CBOR-N002")
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _mut_n018_syntax(corpus_dir: Path) -> None:
        path = corpus_dir / "error-registry.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["layers"]["schema_profile_validation"]["fixture_ids"].remove("CBOR-N018")
        data["layers"]["cbor_parser_syntax"]["fixture_ids"].append("CBOR-N018")
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def _mut_corrupt_cbor(corpus_dir: Path) -> None:
        target = corpus_dir / "fixtures" / "negative" / "CBOR-N002.cbor"
        target.write_bytes(b"\xa1\x61\x61\x02")

    def _mut_orphan_cbor(corpus_dir: Path) -> None:
        (corpus_dir / "fixtures" / "positive" / "CBOR-V999.cbor").write_bytes(b"\x00")

    def _mut_dup_json_key(corpus_dir: Path) -> None:
        path = corpus_dir / "generation-report.json"
        raw = path.read_text(encoding="utf-8").rstrip()
        path.write_text(raw[:-1] + ', "status": "FIXTURE_PACKAGE_DRAFT"}\n', encoding="utf-8")

    for label, mutator in (
        ("ssot_reference_drift", _mut_ssot_ref),
        ("missing_cbor_n002_amendment", _mut_drop_n002),
        ("cbor_n018_syntax_layer", _mut_n018_syntax),
        ("corrupted_cbor_sha256", _mut_corrupt_cbor),
        ("orphan_cbor_fixture", _mut_orphan_cbor),
        ("duplicate_json_key", _mut_dup_json_key),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            dst = tmp_root / GUARD.CBOR_CORPUS_REL
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(repo_root / GUARD.CBOR_CORPUS_REL, dst)
            mutator(dst)
            findings = GUARD.audit_polyglot_cbor_corpus(tmp_root, "rafael-arkhe/arkhe")
            assert any(f.rule == GUARD.RULE_CBOR_CORPUS_DRIFT for f in findings), (label, findings)
            assert (
                GUARD.main(
                    ["--repo-root", str(tmp_root), "--repository-name", "rafael-arkhe/arkhe"]
                )
                == 1
            ), label


TestCiSupplyChainGuard.test_polyglot_cbor_corpus_integrity_and_fail_closed_drift = lambda self: (
    test_polyglot_cbor_corpus_integrity_and_fail_closed_drift()
)


def test_regex_dollar_match_ast_guard_blocks_vulnerable_patterns() -> None:
    """Regra AST `regex-dollar-match` rejeita `re.compile(r\"^...$\")` + `.match()` no escopo de ledger/verificação."""
    vulnerable_snippet = (
        "import re\n"
        'SAFE_ID_RE = re.compile(r"^[a-z]+$")\n'
        "def check(val: str) -> bool:\n"
        "    return bool(SAFE_ID_RE.match(val))\n"
    )
    safe_snippet = (
        "import re\n"
        'SAFE_ID_RE = re.compile(r"\\A[a-z]+\\Z", re.ASCII)\n'
        'MULTILINE_RE = re.compile(r"^[a-z]+$", re.MULTILINE)\n'
        "def check(val: str) -> bool:\n"
        "    return SAFE_ID_RE.fullmatch(val) is not None and bool(MULTILINE_RE.match(val))\n"
    )

    for rel in (
        "cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/crypto_and_locks_v0616.py",
        "packages/agi-core/src/agi_core/aaca_ledger/crypto_and_locks_v0616.py",
        "scripts/verify_example_contract.py",
        "orch_m1_m4_recovery_v0617.py",
    ):
        assert GUARD.is_regex_dollar_guard_target(rel), rel
        findings = GUARD.audit_regex_dollar_match_source(rel, vulnerable_snippet)
        assert len(findings) == 1, (rel, findings)
        assert findings[0].rule == GUARD.RULE_REGEX_DOLLAR_MATCH
        assert findings[0].line == 4
        assert GUARD.audit_regex_dollar_match_source(rel, safe_snippet) == []

    # Inline re.compile(r"^...$").match(...) também é rejeitado
    inline_snippet = (
        'import re\ndef f(x: str):\n    return re.compile(r"^[0-9a-f]{64}$").match(x)\n'
    )
    inline_findings = GUARD.audit_regex_dollar_match_source(
        "scripts/verify_inline.py", inline_snippet
    )
    assert len(inline_findings) == 1
    assert inline_findings[0].rule == GUARD.RULE_REGEX_DOLLAR_MATCH

    # Fora do escopo (scripts genéricos / testes) não dispara falso positivo
    assert not GUARD.is_regex_dollar_guard_target("tools/scripts/other_helper.py")
    assert not GUARD.is_regex_dollar_guard_target("verification/ledger_v0616/test_ledger_v0616.py")

    # Validação via repo temporário
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        bad_file = tmp_root / "verification" / "ledger_v0616" / "crypto_and_locks_v0616.py"
        bad_file.parent.mkdir(parents=True, exist_ok=True)
        bad_file.write_text(vulnerable_snippet, encoding="utf-8")
        repo_findings = GUARD.audit_regex_dollar_match_repo(tmp_root)
        assert len(repo_findings) == 1
        assert repo_findings[0].rule == GUARD.RULE_REGEX_DOLLAR_MATCH


TestCiSupplyChainGuard.test_regex_dollar_match_ast_guard_blocks_vulnerable_patterns = lambda self: (
    test_regex_dollar_match_ast_guard_blocks_vulnerable_patterns()
)


if __name__ == "__main__":
    unittest.main()
