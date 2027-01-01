"""Tests for the verified Lean trusted base and axiom manifest."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_lean_soundness  # noqa: E402

AUDIT_SCRIPT = SCRIPTS_DIR / "audit_lean_soundness.py"
TRUSTED_BASE_MANIFEST = SCRIPTS_DIR / "lean_trusted_base_manifest.json"
LEAN_MATRIX_WORKFLOW = ROOT / ".github" / "workflows" / "lean-matrix.yml"
REQUIRED_FORMAL_PYTEST_SUITES: tuple[str, ...] = (
    "tests/test_lean_soundness_ci.py",
    "tests/test_lean_trusted_base_manifest.py",
    "tests/test_containment_core_lean.py",
    "tests/test_distributed_commit_envelope.py",
)


def _missing_formal_pytest_suites(workflow_text: str) -> list[str]:
    """Return any required formal pytest suite missing from a `pytest --noconftest` call."""
    normalized = re.sub(r"\\\s*\n\s*", " ", workflow_text)
    pytest_lines = [
        line
        for line in normalized.splitlines()
        if not line.lstrip().startswith("#") and "pytest" in line and "--noconftest" in line
    ]
    if not pytest_lines:
        return list(REQUIRED_FORMAL_PYTEST_SUITES)
    joined_calls = "\n".join(pytest_lines)
    return [
        suite
        for suite in REQUIRED_FORMAL_PYTEST_SUITES
        if not re.search(rf"(?<![\w./-]){re.escape(suite)}(?![\w./-])", joined_calls)
    ]


def _run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def _stage_workspace_copy(tmp_path: Path) -> tuple[Path, Path]:
    """Copy minimal trusted-base inputs (manifest, toolchains, lake-manifests) into tmp_path."""
    for pkg in ("lean-llm-agi", "lean-ethereum"):
        dst_pkg = tmp_path / pkg
        dst_pkg.mkdir(parents=True, exist_ok=True)
        for filename in ("lean-toolchain", "lake-manifest.json"):
            shutil.copy2(ROOT / pkg / filename, dst_pkg / filename)

    manifest_dst = tmp_path / "tools" / "scripts" / "lean_trusted_base_manifest.json"
    manifest_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(TRUSTED_BASE_MANIFEST, manifest_dst)
    return tmp_path, manifest_dst


class TestTrustedBaseManifest:
    """Consumer tests enforcing trusted base manifest integrity and CI wiring."""

    def test_uncatalogued_axiom_or_toolchain_drift_fails_ci(self, tmp_path: Path) -> None:
        # 1. Current repository HEAD must pass with rc=0.
        head_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--trusted-base-manifest",
                str(TRUSTED_BASE_MANIFEST),
            ]
        )
        assert head_proc.returncode == 0, head_proc.stdout + head_proc.stderr
        assert "OK: Trusted base manifest verified" in head_proc.stdout
        assert "lean-ethereum" in head_proc.stdout
        assert "lean-llm-agi" in head_proc.stdout

        # 2. CI workflow must invoke audit_lean_soundness.py directly with --trusted-base-manifest.
        workflow_text = LEAN_MATRIX_WORKFLOW.read_text(encoding="utf-8")
        assert "--trusted-base-manifest" in workflow_text
        assert "tools/scripts/lean_trusted_base_manifest.json" in workflow_text

        # 3. Toolchain drift in lean-llm-agi/lean-toolchain must fail with rc=1.
        ws_tc, manifest_tc = _stage_workspace_copy(tmp_path / "toolchain_drift")
        (ws_tc / "lean-llm-agi" / "lean-toolchain").write_text(
            "leanprover/lean4:v4.99.0\n", encoding="utf-8"
        )
        tc_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(ws_tc),
                "--trusted-base-manifest",
                str(manifest_tc),
            ]
        )
        assert tc_proc.returncode == 1
        assert "lean-toolchain drift" in tc_proc.stderr
        assert "lean-toolchain SHA-256 drift" in tc_proc.stderr

        # 4. Digest drift in lean-ethereum/lake-manifest.json must fail with rc=1.
        ws_lm, manifest_lm = _stage_workspace_copy(tmp_path / "lake_manifest_drift")
        lm_file = ws_lm / "lean-ethereum" / "lake-manifest.json"
        lm_file.write_text(lm_file.read_text(encoding="utf-8") + "\n", encoding="utf-8")
        lm_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(ws_lm),
                "--trusted-base-manifest",
                str(manifest_lm),
            ]
        )
        assert lm_proc.returncode == 1
        assert "lake-manifest.json SHA-256 drift" in lm_proc.stderr

        # 5. Uncatalogued axiom added to a package's allowed_axioms must fail with rc=1.
        ws_ax, manifest_ax = _stage_workspace_copy(tmp_path / "uncatalogued_axiom")
        data = json.loads(manifest_ax.read_text(encoding="utf-8"))
        mutated = copy.deepcopy(data)
        mutated["packages"]["lean-llm-agi"]["allowed_axioms"].append("CustomUnsafeAxiom")
        manifest_ax.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
        ax_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(ws_ax),
                "--trusted-base-manifest",
                str(manifest_ax),
            ]
        )
        assert ax_proc.returncode == 1
        assert "uncatalogued axiom(s)" in ax_proc.stderr
        assert "CustomUnsafeAxiom" in ax_proc.stderr

        # 6. Top-level allowed_axioms diverging from package entries must fail with rc=1.
        ws_top, manifest_top = _stage_workspace_copy(tmp_path / "top_axiom_drift")
        top_mutated = copy.deepcopy(data)
        top_mutated["allowed_axioms"].append("ExtraAxiom")
        manifest_top.write_text(json.dumps(top_mutated, indent=2), encoding="utf-8")
        top_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(ws_top),
                "--trusted-base-manifest",
                str(manifest_top),
            ]
        )
        assert top_proc.returncode == 1
        assert "diverges from top-level allowed_axioms" in top_proc.stderr

        # 7. Known unsound kernel axiom (sorryAx) is rejected even if added everywhere.
        ws_unsound, manifest_unsound = _stage_workspace_copy(tmp_path / "unsound_axiom")
        unsound_mutated = copy.deepcopy(data)
        unsound_mutated["allowed_axioms"].append("sorryAx")
        for entry in unsound_mutated["packages"].values():
            entry["allowed_axioms"].append("sorryAx")
        manifest_unsound.write_text(json.dumps(unsound_mutated, indent=2), encoding="utf-8")
        unsound_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(ws_unsound),
                "--trusted-base-manifest",
                str(manifest_unsound),
            ]
        )
        assert unsound_proc.returncode == 1
        assert "unsound kernel axiom 'sorryAx' is forbidden" in unsound_proc.stderr

    def test_no_duplicate_hardcoded_allowed_axioms_in_audit_script(self) -> None:
        assert not hasattr(audit_lean_soundness, "ALLOWED_AXIOMS")
        loaded = audit_lean_soundness.load_allowed_axioms_from_manifest(TRUSTED_BASE_MANIFEST)
        assert loaded == frozenset({"propext", "Classical.choice", "Quot.sound"})

    def test_empty_residual_assumptions_rejected(self, tmp_path: Path) -> None:
        ws, manifest_path = _stage_workspace_copy(tmp_path / "empty_residual")
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        data["packages"]["lean-ethereum"]["residual_assumptions"] = []
        manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

        errors, _, _ = audit_lean_soundness.validate_trusted_base_manifest(manifest_path, root=ws)
        assert any("residual_assumptions" in err for err in errors)

    def test_kernel_audit_uses_manifest_allowed_axioms(self, tmp_path: Path) -> None:
        pkg = tmp_path / "pkg"
        olean_dir = pkg / ".lake" / "build" / "lib" / "lean"
        olean_dir.mkdir(parents=True)
        lean_file = pkg / "Main.lean"
        lean_file.write_text("theorem ok : 1 = 1 := rfl\n", encoding="utf-8")
        (olean_dir / "Main.olean").write_bytes(b"fake-olean")

        captured_input: list[str] = []

        def fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            captured_input.append(str(kwargs.get("input", "")))
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=(
                    "DISALLOWED_AXIOM Main Main.ok [UncataloguedAxiom]\n"
                    "SUMMARY modules=1 declarations=1 axioms=[propext, UncataloguedAxiom]\n"
                ),
                stderr="",
            )

        with mock.patch.object(audit_lean_soundness.subprocess, "run", side_effect=fake_run):
            errors, _ = audit_lean_soundness.audit_kernel_axioms(
                pkg,
                [lean_file],
                root=tmp_path,
                allowed_axioms=frozenset({"propext", "Classical.choice", "Quot.sound"}),
            )

        assert captured_input
        assert "`Classical.choice, `Quot.sound, `propext" in captured_input[0]
        assert any("UncataloguedAxiom" in err for err in errors)

    def test_lean_matrix_runs_all_formal_pytest_suites(self) -> None:
        workflow_text = LEAN_MATRIX_WORKFLOW.read_text(encoding="utf-8")
        missing = _missing_formal_pytest_suites(workflow_text)
        assert missing == [], (
            f".github/workflows/lean-matrix.yml must invoke all formal pytest suites via "
            f"`pytest --noconftest`; missing: {missing}"
        )

        # Removing any single suite from the workflow must fail the contract check.
        for suite in REQUIRED_FORMAL_PYTEST_SUITES:
            mutated = workflow_text.replace(suite, "")
            assert mutated != workflow_text
            assert suite in _missing_formal_pytest_suites(mutated)


def test_trusted_base_manifest_rejects_unknown_fields_nan_and_placeholders(tmp_path: Path) -> None:
    """Fail-closed F0.1/F0.2: reject unknown keys, NaN/Infinity constants, and placeholders."""
    # 1. Unknown top-level key must fail closed.
    ws_top, manifest_top = _stage_workspace_copy(tmp_path / "unknown_top")
    data = json.loads(manifest_top.read_text(encoding="utf-8"))
    mutated_top = copy.deepcopy(data)
    mutated_top["unexpected_top_key"] = "rogue"
    manifest_top.write_text(json.dumps(mutated_top, indent=2), encoding="utf-8")
    errors_top, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
        manifest_top, root=ws_top
    )
    assert any("unexpected_top_key" in err for err in errors_top), errors_top

    # 2. Unknown package-level and artifact-level keys must fail closed.
    ws_pkg, manifest_pkg = _stage_workspace_copy(tmp_path / "unknown_pkg")
    mutated_pkg = copy.deepcopy(data)
    mutated_pkg["packages"]["lean-llm-agi"]["extra_pkg_key"] = True
    mutated_pkg["packages"]["lean-llm-agi"]["lean_toolchain"]["extra_tc_key"] = "x"
    mutated_pkg["packages"]["lean-llm-agi"]["lake_manifest"]["extra_lm_key"] = "y"
    manifest_pkg.write_text(json.dumps(mutated_pkg, indent=2), encoding="utf-8")
    errors_pkg, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
        manifest_pkg, root=ws_pkg
    )
    assert any("extra_pkg_key" in err for err in errors_pkg), errors_pkg
    assert any("extra_tc_key" in err for err in errors_pkg), errors_pkg
    assert any("extra_lm_key" in err for err in errors_pkg), errors_pkg

    # 3. Placeholder tokens (TODO/TBD/FIXME/XXX/PLACEHOLDER) must fail closed.
    ws_ph, manifest_ph = _stage_workspace_copy(tmp_path / "placeholder")
    mutated_ph = copy.deepcopy(data)
    mutated_ph["packages"]["lean-llm-agi"]["residual_assumptions"].append("TODO: fill later")
    manifest_ph.write_text(json.dumps(mutated_ph, indent=2), encoding="utf-8")
    errors_ph, _, _ = audit_lean_soundness.validate_trusted_base_manifest(manifest_ph, root=ws_ph)
    assert any("TODO" in err and "residual_assumptions" in err for err in errors_ph), errors_ph

    # 4. Non-standard JSON constants (NaN / Infinity) must fail closed in parser and CLI.
    ws_nan, manifest_nan = _stage_workspace_copy(tmp_path / "nan_constant")
    raw_valid = manifest_nan.read_text(encoding="utf-8")
    raw_nan = raw_valid.replace('"schema_version": 1,', '"schema_version": 1, "extra_nan": NaN,', 1)
    assert raw_nan != raw_valid
    manifest_nan.write_text(raw_nan, encoding="utf-8")
    errors_nan, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
        manifest_nan, root=ws_nan
    )
    assert any("NaN" in err for err in errors_nan), errors_nan

    cli_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ws_nan),
            "--trusted-base-manifest",
            str(manifest_nan),
        ]
    )
    assert cli_proc.returncode == 1
    assert "NaN" in cli_proc.stderr


def test_trusted_base_manifest_rejects_duplicate_keys_nfc_collision_and_infinity(
    tmp_path: Path,
) -> None:
    """Fail-closed F0.1: reject duplicate JSON keys, NFC key collisions, and Infinity/-Infinity."""
    # 1. Duplicate JSON keys (e.g. sorryAx shadowed by propext) must fail closed.
    ws_dup, manifest_dup = _stage_workspace_copy(tmp_path / "duplicate_keys")
    raw_valid = manifest_dup.read_text(encoding="utf-8")
    raw_dup = raw_valid.replace(
        '"allowed_axioms": [',
        '"allowed_axioms": ["sorryAx"],\n  "allowed_axioms": [',
        1,
    )
    assert raw_dup != raw_valid
    manifest_dup.write_text(raw_dup, encoding="utf-8")
    errors_dup, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
        manifest_dup, root=ws_dup
    )
    assert any("duplicada" in err and "allowed_axioms" in err for err in errors_dup), errors_dup
    proc_dup = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ws_dup),
            "--trusted-base-manifest",
            str(manifest_dup),
        ]
    )
    assert proc_dup.returncode == 1
    assert "duplicada" in proc_dup.stderr

    # 2. NFC Unicode key collision (composed vs decomposed) must fail closed.
    ws_nfc, manifest_nfc = _stage_workspace_copy(tmp_path / "nfc_collision")
    raw_nfc = raw_valid.replace(
        '"schema_version": 1,',
        '"schema_version": 1, "chave\\u00e9": 1, "chavee\\u0301": 2,',
        1,
    )
    assert raw_nfc != raw_valid
    manifest_nfc.write_text(raw_nfc, encoding="utf-8")
    errors_nfc, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
        manifest_nfc, root=ws_nfc
    )
    assert any("NFC" in err for err in errors_nfc), errors_nfc
    proc_nfc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ws_nfc),
            "--trusted-base-manifest",
            str(manifest_nfc),
        ]
    )
    assert proc_nfc.returncode == 1
    assert "NFC" in proc_nfc.stderr

    # 3. Infinity / -Infinity constants must fail closed.
    for token in ("Infinity", "-Infinity"):
        ws_inf, manifest_inf = _stage_workspace_copy(tmp_path / f"const_{token}")
        raw_inf = raw_valid.replace(
            '"schema_version": 1,',
            f'"schema_version": 1, "extra_const": {token},',
            1,
        )
        manifest_inf.write_text(raw_inf, encoding="utf-8")
        errors_inf, _, _ = audit_lean_soundness.validate_trusted_base_manifest(
            manifest_inf, root=ws_inf
        )
        assert any(token in err for err in errors_inf), errors_inf


def test_trusted_base_manifest_rejects_trailing_newline_in_sha256(tmp_path: Path) -> None:
    """Fail-closed: SHA256_HEX_RE must reject trailing newlines (\\Z vs $)."""
    ws, manifest_path = _stage_workspace_copy(tmp_path / "trailing_newline_sha256")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    pkg = data["packages"]["lean-llm-agi"]
    valid_tc_sha = pkg["lean_toolchain"]["sha256"]
    valid_lm_sha = pkg["lake_manifest"]["sha256"]

    assert audit_lean_soundness.SHA256_HEX_RE.match(valid_tc_sha) is not None
    assert audit_lean_soundness.SHA256_HEX_RE.match(f"{valid_tc_sha}\n") is None
    assert audit_lean_soundness.SHA256_HEX_RE.fullmatch(f"{valid_lm_sha}\n") is None

    pkg["lean_toolchain"]["sha256"] = f"{valid_tc_sha}\n"
    pkg["lake_manifest"]["sha256"] = f"{valid_lm_sha}\n"
    manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    errors, _, _ = audit_lean_soundness.validate_trusted_base_manifest(manifest_path, root=ws)
    assert any("lean_toolchain.sha256: must be a 64-char hex SHA-256" in err for err in errors), (
        errors
    )
    assert any("lake_manifest.sha256: must be a 64-char hex SHA-256" in err for err in errors), (
        errors
    )

    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ws),
            "--trusted-base-manifest",
            str(manifest_path),
        ]
    )
    assert proc.returncode == 1
    assert "lean_toolchain.sha256: must be a 64-char hex SHA-256" in proc.stderr
    assert "lake_manifest.sha256: must be a 64-char hex SHA-256" in proc.stderr
