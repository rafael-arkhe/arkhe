"""Tests for Lean soundness auditing and standalone Lean CI coverage."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPT = ROOT / "tools" / "scripts" / "audit_lean_soundness.py"
COVERAGE_SCRIPT = ROOT / "tools" / "scripts" / "check_lean_ci_coverage.py"
MANIFEST_PATH = ROOT / "tools" / "scripts" / "lean_standalone_manifest.json"


def _run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def test_coverage_passes_on_repository() -> None:
    proc = _run([sys.executable, str(COVERAGE_SCRIPT)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "all 13/13 Lake packages" in proc.stdout
    assert "all 50 .lean files are accounted for" in proc.stdout


def test_migrate_standalone_files_pass_keyword_gate() -> None:
    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--keywords-only",
            "--manifest",
            str(MANIFEST_PATH),
            "--status",
            "migrate",
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK: Syntax gate passed" in proc.stdout


def test_auditor_rejects_axiom_sorry_admit_and_vacuous_true(tmp_path: Path) -> None:
    cases = [
        ("bad_axiom.lean", "axiom fake_truth : False\n", "forbidden keyword 'axiom'"),
        ("bad_sorry.lean", "theorem t : 1 = 1 := by sorry\n", "forbidden keyword 'sorry'"),
        ("bad_admit.lean", "theorem t : 1 = 1 := by admit\n", "forbidden keyword 'admit'"),
        ("bad_true.lean", "theorem t : True := trivial\n", "vacuous ': True' theorem 't'"),
        (
            "bad_arrow_true.lean",
            "theorem t (n : Nat) : n = n → True := by\n  intro _\n  trivial\n",
            "vacuous ': True' theorem 't'",
        ),
    ]
    for filename, content, expected in cases:
        lean_file = tmp_path / filename
        lean_file.write_text(content, encoding="utf-8")
        proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(tmp_path),
                "--keywords-only",
                "--files",
                str(lean_file),
            ]
        )
        assert proc.returncode == 1, f"Expected failure for {filename}"
        assert expected in proc.stderr, proc.stderr


def test_auditor_ignores_keywords_inside_comments_and_strings(tmp_path: Path) -> None:
    lean_file = tmp_path / "clean.lean"
    lean_file.write_text(
        """
-- axiom sorry admit : True
/- nested /- axiom sorry admit -/ comment : True -/
def msg : String := "axiom sorry admit : True"
theorem ok : 1 + 1 = 2 := rfl
""",
        encoding="utf-8",
    )
    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(lean_file),
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_coverage_fails_on_untracked_standalone_lean_file(tmp_path: Path) -> None:
    # Build a minimal git repo mirroring the coverage script's expected layout.
    assert _run(["git", "init"], cwd=tmp_path).returncode == 0
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    for name in ("governance-lean.yml", "web3-security.yml", "agent-vm.yml"):
        (wf_dir / name).write_text("name: ok\n", encoding="utf-8")
    (wf_dir / "lean-matrix.yml").write_text(
        """name: matrix
env:
  LEAN_PACKAGES_JSON: |
    [
      {"path": "pkg", "mathlib": false}
    ]
""",
        encoding="utf-8",
    )
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "lakefile.toml").write_text('name = "pkg"\n', encoding="utf-8")
    (tmp_path / "pkg" / "Main.lean").write_text("theorem t : 1 = 1 := rfl\n", encoding="utf-8")

    scripts_dir = tmp_path / "tools" / "scripts"
    scripts_dir.mkdir(parents=True)
    (scripts_dir / "lean_standalone_manifest.json").write_text(
        json.dumps({"schema_version": 1, "files": []}), encoding="utf-8"
    )

    # Passes when no unclassified standalone files exist.
    ok_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

    # Fails immediately when an untracked standalone .lean file is added.
    (tmp_path / "orphan.lean").write_text("theorem x : 1 = 1 := rfl\n", encoding="utf-8")
    fail_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert fail_proc.returncode == 1
    assert "Unclassified standalone .lean file(s)" in fail_proc.stdout
    assert "orphan.lean" in fail_proc.stdout
