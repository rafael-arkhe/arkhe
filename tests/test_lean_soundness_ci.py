"""Tests for Lean soundness auditing and standalone Lean CI coverage."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
AUDIT_SCRIPT = ROOT / "tools" / "scripts" / "audit_lean_soundness.py"
COVERAGE_SCRIPT = ROOT / "tools" / "scripts" / "check_lean_ci_coverage.py"
MANIFEST_PATH = ROOT / "tools" / "scripts" / "lean_standalone_manifest.json"
LEAN_LLM_AGI_LAKEFILE = ROOT / "lean-llm-agi" / "lakefile.toml"


def _run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def test_coverage_passes_on_repository() -> None:
    proc = _run([sys.executable, str(COVERAGE_SCRIPT)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "all 20/20 Lake packages" in proc.stdout
    assert "all 58 .lean files are accounted for" in proc.stdout
    assert "(57 in Lake packages, 1 standalone: 1 migrate, 0 archive)" in proc.stdout


def test_coverage_emit_matrix_emits_all_and_filtered_packages() -> None:
    proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--emit-matrix"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    payload = json.loads(proc.stdout)
    include = payload["include"]
    assert len(include) == 20
    assert {"path": "lean-llm-agi", "mathlib": True} in include
    assert {"path": "src/Governance", "mathlib": False} in include
    assert "all 20/20 Lake packages" in proc.stderr

    filtered = _run(
        [sys.executable, str(COVERAGE_SCRIPT), "--emit-matrix", "--package", "lean-llm-agi"]
    )
    assert filtered.returncode == 0, filtered.stdout + filtered.stderr
    assert json.loads(filtered.stdout) == {"include": [{"path": "lean-llm-agi", "mathlib": True}]}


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
    (tmp_path / "pkg" / "lakefile.toml").write_text(
        'name = "pkg"\ndefaultTargets = ["Main"]\n\n[[lean_lib]]\nname = "Main"\n',
        encoding="utf-8",
    )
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


def test_auditor_empty_manifest_and_empty_source_behavior(tmp_path: Path) -> None:
    empty_manifest = tmp_path / "empty_manifest.json"
    empty_manifest.write_text(json.dumps({"schema_version": 1, "files": []}), encoding="utf-8")
    empty_pkg = tmp_path / "empty_pkg"
    empty_pkg.mkdir()

    # Empty manifest with --keywords-only passes with 0 files.
    ok_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--manifest",
            str(empty_manifest),
            "--status",
            "migrate",
        ]
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert "OK: Syntax gate passed on 0 .lean file(s)" in ok_proc.stdout

    # Empty selections without the manifest-only + keywords-only combination must fail.
    error_cases = [
        ["--root", str(tmp_path), "--manifest", str(empty_manifest)],
        ["--root", str(tmp_path), "--keywords-only", "--package", str(empty_pkg)],
        [
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--package",
            str(empty_pkg),
            "--manifest",
            str(empty_manifest),
        ],
        ["--root", str(tmp_path), "--keywords-only", "--files"],
        [
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--manifest",
            str(empty_manifest),
            "--files",
        ],
        ["--root", str(tmp_path), "--keywords-only"],
    ]
    for extra_args in error_cases:
        fail_proc = _run([sys.executable, str(AUDIT_SCRIPT), *extra_args])
        assert fail_proc.returncode == 1, f"Expected failure for {extra_args}"
        assert "No .lean files selected for soundness audit." in fail_proc.stderr


def test_lean_llm_agi_default_targets_include_generate_agi_vectors() -> None:
    content = LEAN_LLM_AGI_LAKEFILE.read_text(encoding="utf-8")
    match = re.search(r"^defaultTargets\s*=\s*(\[[^\]]*\])", content, re.MULTILINE)
    assert match is not None, "defaultTargets not found in lean-llm-agi/lakefile.toml"
    default_targets = json.loads(match.group(1))
    assert "generate_agi_vectors" in default_targets
    assert (ROOT / "lean-llm-agi" / "GenerateVectors.lean").exists()


def _init_minimal_coverage_repo(tmp_path: Path, packages: list[dict[str, object]]) -> None:
    assert _run(["git", "init"], cwd=tmp_path).returncode == 0
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    for name in ("governance-lean.yml", "web3-security.yml", "agent-vm.yml"):
        (wf_dir / name).write_text("name: ok\n", encoding="utf-8")
    packages_json = "\n".join(
        "      " + line for line in json.dumps(packages, indent=2).splitlines()
    )
    (wf_dir / "lean-matrix.yml").write_text(
        f"name: matrix\nenv:\n  LEAN_PACKAGES_JSON: |\n{packages_json}\n",
        encoding="utf-8",
    )
    scripts_dir = tmp_path / "tools" / "scripts"
    scripts_dir.mkdir(parents=True)
    (scripts_dir / "lean_standalone_manifest.json").write_text(
        json.dumps({"schema_version": 1, "files": []}), encoding="utf-8"
    )


def test_coverage_rejects_unbuilt_package_file_and_allows_transitive_imports(
    tmp_path: Path,
) -> None:
    _init_minimal_coverage_repo(tmp_path, [{"path": "pkg", "mathlib": False}])
    pkg_dir = tmp_path / "pkg"
    (pkg_dir / "Sub").mkdir(parents=True)
    (pkg_dir / "lakefile.toml").write_text(
        'name = "pkg"\n'
        'defaultTargets = ["RootLib", "run_cli"]\n\n'
        '[[lean_lib]]\nname = "RootLib"\n\n'
        '[[lean_exe]]\nname = "run_cli"\nroot = "CliEntry"\n',
        encoding="utf-8",
    )
    (pkg_dir / "RootLib.lean").write_text(
        "import Sub.Helper\ntheorem ok : 1 = 1 := rfl\n", encoding="utf-8"
    )
    (pkg_dir / "Sub" / "Helper.lean").write_text("def h : Nat := 1\n", encoding="utf-8")
    (pkg_dir / "CliEntry.lean").write_text(
        "import RootLib\ndef main : IO Unit := pure ()\n", encoding="utf-8"
    )

    ok_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

    # Adding an unimported .lean file inside the package must fail immediately.
    (pkg_dir / "Unwired.lean").write_text(
        "-- import RootLib\ntheorem orphan_proof : 1 = 1 := rfl\n",
        encoding="utf-8",
    )
    fail_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert fail_proc.returncode == 1
    assert "Unbuilt .lean file(s) in Lake package 'pkg'" in fail_proc.stdout
    assert "pkg/Unwired.lean" in fail_proc.stdout


def test_coverage_handles_nested_lake_packages_without_false_positives(tmp_path: Path) -> None:
    _init_minimal_coverage_repo(
        tmp_path,
        [
            {"path": "parent", "mathlib": False},
            {"path": "parent/child", "mathlib": False},
        ],
    )
    parent_dir = tmp_path / "parent"
    child_dir = parent_dir / "child"
    child_dir.mkdir(parents=True)

    (parent_dir / "lakefile.toml").write_text(
        'name = "parent"\ndefaultTargets = ["ParentMod"]\n\n[[lean_lib]]\nname = "ParentMod"\n',
        encoding="utf-8",
    )
    (parent_dir / "ParentMod.lean").write_text("theorem p : 1 = 1 := rfl\n", encoding="utf-8")

    (child_dir / "lakefile.toml").write_text(
        'name = "child"\ndefaultTargets = ["ChildMod"]\n\n[[lean_lib]]\nname = "ChildMod"\n',
        encoding="utf-8",
    )
    (child_dir / "ChildMod.lean").write_text("theorem c : 1 = 1 := rfl\n", encoding="utf-8")

    ok_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

    # An unbuilt file inside the nested child package must be attributed to parent/child, not parent.
    (child_dir / "ChildUnwired.lean").write_text("theorem u : 1 = 1 := rfl\n", encoding="utf-8")
    fail_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--root", str(tmp_path)])
    assert fail_proc.returncode == 1
    assert "Unbuilt .lean file(s) in Lake package 'parent/child'" in fail_proc.stdout
    assert "parent/child/ChildUnwired.lean" in fail_proc.stdout
    assert "Lake package 'parent'" not in fail_proc.stdout


def test_auditor_rejects_missing_olean_for_unbuilt_package_file(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    (pkg / "Sub").mkdir(parents=True)
    (pkg / "lakefile.toml").write_text('name = "pkg"\n', encoding="utf-8")
    (pkg / "Built.lean").write_text("theorem built_ok : 1 = 1 := rfl\n", encoding="utf-8")
    (pkg / "Orphan.lean").write_text("theorem orphan_ok : 2 = 2 := rfl\n", encoding="utf-8")
    (pkg / "Sub" / "Unbuilt.lean").write_text(
        "theorem unbuilt_ok : 3 = 3 := rfl\n", encoding="utf-8"
    )

    olean_root = pkg / ".lake" / "build" / "lib" / "lean"
    olean_root.mkdir(parents=True)
    (olean_root / "Built.olean").write_bytes(b"fake-olean")

    # Full audit must fail when any non-nested .lean file lacks a built .olean artifact.
    fail_proc = _run(
        [sys.executable, str(AUDIT_SCRIPT), "--root", str(tmp_path), "--package", str(pkg)]
    )
    assert fail_proc.returncode == 1
    assert "Orphan.lean" in fail_proc.stderr
    assert "module 'Orphan'" in fail_proc.stderr
    assert "Sub/Unbuilt.lean" in fail_proc.stderr
    assert "module 'Sub.Unbuilt'" in fail_proc.stderr
    assert "module 'Built'" not in fail_proc.stderr

    # --keywords-only must continue to pass without built .olean files.
    kw_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--package",
            str(pkg),
        ]
    )
    assert kw_proc.returncode == 0, kw_proc.stdout + kw_proc.stderr
    assert "OK: Syntax gate passed on 3 .lean file(s)" in kw_proc.stdout


def test_auditor_excludes_nested_lake_packages(tmp_path: Path) -> None:
    parent = tmp_path / "parent"
    (parent / "Sub").mkdir(parents=True)
    (parent / "lakefile.toml").write_text('name = "parent"\n', encoding="utf-8")
    (parent / "ParentA.lean").write_text("theorem a : 1 = 1 := rfl\n", encoding="utf-8")
    (parent / "Sub" / "ParentB.lean").write_text("theorem b : 2 = 2 := rfl\n", encoding="utf-8")

    # Nested Lake package with lakefile.toml containing forbidden keywords must be excluded.
    nested_toml = parent / "nested_toml"
    (nested_toml / "Deep").mkdir(parents=True)
    (nested_toml / "lakefile.toml").write_text('name = "nested_toml"\n', encoding="utf-8")
    (nested_toml / "BadToml.lean").write_text("theorem bad : 1 = 1 := by sorry\n", encoding="utf-8")
    (nested_toml / "Deep" / "BadDeep.lean").write_text("axiom bad_ax : False\n", encoding="utf-8")

    # Nested Lake package with lakefile.lean containing forbidden keywords must be excluded.
    nested_lean = parent / "Sub" / "nested_lean"
    nested_lean.mkdir(parents=True)
    (nested_lean / "lakefile.lean").write_text("import Lake\n", encoding="utf-8")
    (nested_lean / "BadLean.lean").write_text(
        "theorem bad_lean : 1 = 1 := by admit\n", encoding="utf-8"
    )

    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--package",
            str(parent),
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK: Syntax gate passed on 2 .lean file(s)" in proc.stdout

    # Verify real repository parent/nested pair: arkhe-monorepo/src/lean excludes nuclei/.
    parent_real = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--keywords-only",
            "--package",
            str(ROOT / "arkhe-monorepo" / "src" / "lean"),
        ]
    )
    assert parent_real.returncode == 0, parent_real.stdout + parent_real.stderr
    assert "OK: Syntax gate passed on 9 .lean file(s)" in parent_real.stdout

    nested_real = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--keywords-only",
            "--package",
            str(ROOT / "arkhe-monorepo" / "src" / "lean" / "nuclei"),
        ]
    )
    assert nested_real.returncode == 0, nested_real.stdout + nested_real.stderr
    assert "OK: Syntax gate passed on 4 .lean file(s)" in nested_real.stdout
