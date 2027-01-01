"""Tests for Lean soundness auditing and standalone Lean CI coverage."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_lean_soundness  # noqa: E402
import verify_lake_module_coverage  # noqa: E402

AUDIT_SCRIPT = SCRIPTS_DIR / "audit_lean_soundness.py"
COVERAGE_SCRIPT = SCRIPTS_DIR / "check_lean_ci_coverage.py"
LAKE_COVERAGE_SCRIPT = SCRIPTS_DIR / "verify_lake_module_coverage.py"
MANIFEST_PATH = SCRIPTS_DIR / "lean_standalone_manifest.json"
LEAN_LLM_AGI_LAKEFILE = ROOT / "lean-llm-agi" / "lakefile.toml"
HAS_LEAN = verify_lake_module_coverage.find_lean_binary() is not None


def _run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def test_coverage_passes_on_repository() -> None:
    proc = _run([sys.executable, str(COVERAGE_SCRIPT)])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "all 20/20 Lake packages" in proc.stdout
    assert "Unclassified standalone .lean file(s)" not in proc.stdout
    match = re.search(
        r"all (\d+) \.lean files are accounted for "
        r"\((\d+) in Lake packages, 1 standalone: 1 migrate, 0 archive\)",
        proc.stdout,
    )
    assert match is not None, proc.stdout
    total_lean_files = int(match.group(1))
    lake_lean_files = int(match.group(2))
    assert total_lean_files == lake_lean_files + 1, proc.stdout
    assert lake_lean_files >= 64, proc.stdout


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
        (
            "bad_native_decide.lean",
            "theorem t : 1 = 1 := by native_decide\n",
            "forbidden keyword 'native_decide'",
        ),
        (
            "bad_bv_decide.lean",
            "theorem t (x : Bool) : x = x := by bv_decide\n",
            "forbidden keyword 'bv_decide'",
        ),
        ("bad_vcgen.lean", "theorem t : 1 = 1 := by vcgen\n", "forbidden keyword 'vcgen'"),
        ("bad_mvcgen.lean", "theorem t : 1 = 1 := by mvcgen\n", "forbidden keyword 'mvcgen'"),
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


def test_auditor_forbid_hash_commands_flag(tmp_path: Path) -> None:
    cases = [
        (
            "bad_eval.lean",
            "theorem t : 1 = 1 := rfl\n#eval 1 + 1\n",
            "forbidden hash command '#eval'",
        ),
        (
            "bad_check.lean",
            "theorem t : 1 = 1 := rfl\n#check t\n",
            "forbidden hash command '#check'",
        ),
        (
            "bad_print.lean",
            "theorem t : 1 = 1 := rfl\n#print t\n",
            "forbidden hash command '#print'",
        ),
        (
            "bad_reduce.lean",
            "theorem t : 1 = 1 := rfl\n#reduce 1 + 1\n",
            "forbidden hash command '#reduce'",
        ),
        (
            "bad_inline_eval.lean",
            "open Nat in #eval 1 + 1\n",
            "forbidden hash command '#eval'",
        ),
    ]
    for filename, content, expected in cases:
        lean_file = tmp_path / filename
        lean_file.write_text(content, encoding="utf-8")

        # Without --forbid-hash-commands, hash commands remain allowed for backward compatibility.
        default_proc = _run(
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
        assert default_proc.returncode == 0, default_proc.stdout + default_proc.stderr

        # With --forbid-hash-commands, hash commands must fail closed.
        strict_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(tmp_path),
                "--keywords-only",
                "--forbid-hash-commands",
                "--files",
                str(lean_file),
            ]
        )
        assert strict_proc.returncode == 1, f"Expected failure for {filename}"
        assert expected in strict_proc.stderr, strict_proc.stderr


def test_all_lake_packages_pass_forbid_hash_commands() -> None:
    matrix_proc = _run([sys.executable, str(COVERAGE_SCRIPT), "--emit-matrix"])
    assert matrix_proc.returncode == 0, matrix_proc.stdout + matrix_proc.stderr
    packages = [entry["path"] for entry in json.loads(matrix_proc.stdout)["include"]]
    assert len(packages) == 20

    for rel_pkg in packages:
        proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--keywords-only",
                "--forbid-hash-commands",
                "--package",
                str(ROOT / rel_pkg),
            ]
        )
        assert proc.returncode == 0, f"{rel_pkg}: {proc.stdout}\n{proc.stderr}"


def test_auditor_ignores_keywords_inside_comments_and_strings(tmp_path: Path) -> None:
    lean_file = tmp_path / "clean.lean"
    lean_file.write_text(
        """
-- axiom sorry admit native_decide bv_decide vcgen mvcgen #eval #check #print #reduce : True
/- nested /- axiom sorry admit native_decide bv_decide vcgen mvcgen #eval #check -/ comment : True -/
def msg : String := "axiom sorry admit native_decide bv_decide vcgen mvcgen #eval #check #print #reduce : True"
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
            "--forbid-hash-commands",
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


def test_discover_package_lean_files_excludes_nested_lake_packages(tmp_path: Path) -> None:
    pkg = tmp_path / "parent_pkg"
    (pkg / "Sub").mkdir(parents=True)
    (pkg / ".lake" / "packages" / "dep").mkdir(parents=True)
    (pkg / "nested_toml" / "Inner").mkdir(parents=True)
    (pkg / "nested_lean").mkdir(parents=True)

    (pkg / "lakefile.lean").write_text("-- root lakefile\n", encoding="utf-8")
    (pkg / "Main.lean").write_text("theorem ok : 1 = 1 := rfl\n", encoding="utf-8")
    (pkg / "Sub" / "Helper.lean").write_text("theorem h : 2 = 2 := rfl\n", encoding="utf-8")
    (pkg / ".lake" / "packages" / "dep" / "Dep.lean").write_text(
        "theorem dep : 1 = 1 := rfl\n", encoding="utf-8"
    )
    (pkg / "nested_toml" / "lakefile.toml").write_text('name = "nested_toml"\n', encoding="utf-8")
    (pkg / "nested_toml" / "Nested.lean").write_text(
        "theorem n1 : 1 = 1 := rfl\n", encoding="utf-8"
    )
    (pkg / "nested_toml" / "Inner" / "Deep.lean").write_text(
        "theorem n2 : 1 = 1 := rfl\n", encoding="utf-8"
    )
    (pkg / "nested_lean" / "lakefile.lean").write_text("-- nested lakefile\n", encoding="utf-8")
    (pkg / "nested_lean" / "NestedLean.lean").write_text(
        "theorem n3 : 1 = 1 := rfl\n", encoding="utf-8"
    )

    discovered = [
        p.relative_to(pkg).as_posix() for p in audit_lean_soundness.discover_package_lean_files(pkg)
    ]
    assert discovered == ["Main.lean", "Sub/Helper.lean"]

    # Verify real nested package boundary in repository: arkhe-monorepo/src/lean vs nuclei.
    parent_repo_pkg = ROOT / "arkhe-monorepo" / "src" / "lean"
    nested_repo_pkg = parent_repo_pkg / "nuclei"
    parent_files = [
        p.relative_to(parent_repo_pkg).as_posix()
        for p in audit_lean_soundness.discover_package_lean_files(parent_repo_pkg)
    ]
    nested_files = [
        p.relative_to(nested_repo_pkg).as_posix()
        for p in audit_lean_soundness.discover_package_lean_files(nested_repo_pkg)
    ]
    assert len(parent_files) == 9
    assert all(not f.startswith("nuclei/") for f in parent_files)
    assert len(nested_files) == 4


def test_verify_lake_module_coverage_rejects_unbuilt_module(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    nested = pkg / "nested"
    nested.mkdir(parents=True)
    (pkg / "lakefile.toml").write_text(
        'name = "pkg"\ndefaultTargets = ["Main"]\n', encoding="utf-8"
    )
    main_file = pkg / "Main.lean"
    unbuilt_file = pkg / "Unbuilt.lean"
    main_file.write_text("theorem ok : 1 = 1 := rfl\n", encoding="utf-8")
    unbuilt_file.write_text("theorem orphan : 1 = 1 := rfl\n", encoding="utf-8")
    (nested / "lakefile.toml").write_text('name = "nested"\n', encoding="utf-8")
    (nested / "NestedOnly.lean").write_text("theorem n : 1 = 1 := rfl\n", encoding="utf-8")

    planned = [
        verify_lake_module_coverage.PlannedModule(
            name="Main",
            lean_file=main_file.resolve(),
            olean_file=(pkg / ".lake" / "build" / "lib" / "lean" / "Main.olean").resolve(),
        )
    ]
    errors, covered, total = verify_lake_module_coverage.verify_package_module_coverage(
        pkg, root=tmp_path, planned_modules=planned
    )
    assert covered == 1
    assert total == 2
    assert errors, "Expected failure when Unbuilt.lean is omitted from Lake build plan"
    joined = "\n".join(errors)
    assert "pkg/Unbuilt.lean" in joined
    assert "NestedOnly.lean" not in joined

    # Removing the unbuilt file makes the package 100% covered (nested package remains ignored).
    unbuilt_file.unlink()
    ok_errors, ok_covered, ok_total = verify_lake_module_coverage.verify_package_module_coverage(
        pkg, root=tmp_path, planned_modules=planned
    )
    assert ok_errors == []
    assert ok_covered == 1
    assert ok_total == 1


def test_audit_kernel_axioms_rejects_missing_olean(tmp_path: Path) -> None:
    pkg = tmp_path / "pkg"
    olean_dir = pkg / ".lake" / "build" / "lib" / "lean"
    olean_dir.mkdir(parents=True)
    main_file = pkg / "Main.lean"
    unbuilt_file = pkg / "Unbuilt.lean"
    main_file.write_text("theorem ok : 1 = 1 := rfl\n", encoding="utf-8")
    unbuilt_file.write_text("theorem orphan : 1 = 1 := rfl\n", encoding="utf-8")
    (olean_dir / "Main.olean").write_bytes(b"")

    errors, summary = audit_lean_soundness.audit_kernel_axioms(pkg, [main_file, unbuilt_file])
    assert summary == ""
    assert len(errors) == 1
    assert "Unbuilt.lean" in errors[0]
    assert "missing built .olean artifact" in errors[0]

    # CLI must also fail with non-zero exit code when any non-nested .lean lacks an .olean.
    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--package",
            str(pkg),
        ]
    )
    assert proc.returncode == 1
    assert "Unbuilt.lean" in proc.stderr
    assert "missing built .olean artifact" in proc.stderr


@pytest.mark.skipif(not HAS_LEAN, reason="Lean toolchain not installed in this environment")
def test_verify_lake_module_coverage_real_lake_toml_src_dir_and_lean_dsl(tmp_path: Path) -> None:
    toolchain = (ROOT / "src" / "Governance" / "lean-toolchain").read_text(encoding="utf-8")

    # 1. lakefile.toml with custom srcDir and globs.
    toml_pkg = tmp_path / "toml_pkg"
    (toml_pkg / "src" / "MyLib").mkdir(parents=True)
    (toml_pkg / "lean-toolchain").write_text(toolchain, encoding="utf-8")
    (toml_pkg / "lakefile.toml").write_text(
        'name = "toml_pkg"\n'
        'srcDir = "src"\n'
        'defaultTargets = ["MyLib"]\n\n'
        "[[lean_lib]]\n"
        'name = "MyLib"\n'
        'globs = ["MyLib.+"]\n',
        encoding="utf-8",
    )
    (toml_pkg / "src" / "MyLib" / "Alpha.lean").write_text(
        "theorem a : 1 = 1 := rfl\n", encoding="utf-8"
    )
    ok_toml = _run(
        [
            sys.executable,
            str(LAKE_COVERAGE_SCRIPT),
            "--root",
            str(tmp_path),
            "--package",
            str(toml_pkg),
        ]
    )
    assert ok_toml.returncode == 0, ok_toml.stdout + ok_toml.stderr
    assert "1/1 non-nested .lean file(s)" in ok_toml.stdout

    # Adding an unbuilt file outside the glob must fail and report its path.
    (toml_pkg / "src" / "Orphan.lean").write_text("theorem o : 1 = 1 := rfl\n", encoding="utf-8")
    fail_toml = _run(
        [
            sys.executable,
            str(LAKE_COVERAGE_SCRIPT),
            "--root",
            str(tmp_path),
            "--package",
            str(toml_pkg),
        ]
    )
    assert fail_toml.returncode == 1
    assert "toml_pkg/src/Orphan.lean" in fail_toml.stderr

    # 2. lakefile.lean DSL package.
    dsl_pkg = tmp_path / "dsl_pkg"
    dsl_pkg.mkdir(parents=True)
    (dsl_pkg / "lean-toolchain").write_text(toolchain, encoding="utf-8")
    (dsl_pkg / "lakefile.lean").write_text(
        "import Lake\nopen Lake DSL\n\npackage dsl_pkg\n\n@[default_target]\nlean_lib Core\n",
        encoding="utf-8",
    )
    (dsl_pkg / "Core.lean").write_text("theorem c : 1 = 1 := rfl\n", encoding="utf-8")
    ok_dsl = _run(
        [
            sys.executable,
            str(LAKE_COVERAGE_SCRIPT),
            "--root",
            str(tmp_path),
            "--package",
            str(dsl_pkg),
        ]
    )
    assert ok_dsl.returncode == 0, ok_dsl.stdout + ok_dsl.stderr

    (dsl_pkg / "UnbuiltDsl.lean").write_text("theorem u : 1 = 1 := rfl\n", encoding="utf-8")
    fail_dsl = _run(
        [
            sys.executable,
            str(LAKE_COVERAGE_SCRIPT),
            "--root",
            str(tmp_path),
            "--package",
            str(dsl_pkg),
        ]
    )
    assert fail_dsl.returncode == 1
    assert "dsl_pkg/UnbuiltDsl.lean" in fail_dsl.stderr


@pytest.mark.skipif(not HAS_LEAN, reason="Lean toolchain not installed in this environment")
def test_verify_lake_module_coverage_passes_on_key_repo_packages() -> None:
    for rel_pkg in (
        "src/Governance",
        "arkhe-monorepo/src/lean",
        "arkhe-monorepo/src/lean/nuclei",
        "lean-llm-agi",
    ):
        proc = _run(
            [
                sys.executable,
                str(LAKE_COVERAGE_SCRIPT),
                "--root",
                str(ROOT),
                "--package",
                str(ROOT / rel_pkg),
            ]
        )
        assert proc.returncode == 0, f"{rel_pkg}: {proc.stdout}\n{proc.stderr}"


def test_required_anti_vacuity_witnesses_pass_on_repository() -> None:
    aaca_rel = "lean-llm-agi/AacaFormalVerification.lean"
    expected_aaca_witnesses = (
        "aaca_valid_cert_witness",
        "aaca_unscoped_empty_assumptions_counterexample",
        "aaca_missing_vanilla_gap_counterexample",
        "aaca_vjp_violation_counterexample",
        "aaca_attention_simplex_counterexample",
        "aaca_rl_safety_floor_counterexample",
    )
    assert audit_lean_soundness.REQUIRED_ANTI_VACUITY_WITNESSES[aaca_rel] == expected_aaca_witnesses
    assert audit_lean_soundness.REQUIRED_KERNEL_WITNESSES[aaca_rel] == tuple(
        f"AacaFormalVerification.{w}" for w in expected_aaca_witnesses
    )

    files = [str(ROOT / rel) for rel in audit_lean_soundness.REQUIRED_ANTI_VACUITY_WITNESSES]
    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ROOT),
            "--keywords-only",
            "--files",
            *files,
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK: Syntax gate passed" in proc.stdout


def test_auditor_fails_if_any_anti_vacuity_witness_is_deleted(tmp_path: Path) -> None:
    for rel_path, witnesses in audit_lean_soundness.REQUIRED_ANTI_VACUITY_WITNESSES.items():
        original = (ROOT / rel_path).read_text(encoding="utf-8")
        target = tmp_path / rel_path
        target.parent.mkdir(parents=True, exist_ok=True)

        # Unmodified copy passes.
        target.write_text(original, encoding="utf-8")
        ok_proc = _run(
            [
                sys.executable,
                str(AUDIT_SCRIPT),
                "--root",
                str(tmp_path),
                "--keywords-only",
                "--files",
                str(target),
            ]
        )
        assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr

        # Deleting each required witness individually must fail the soundness gate.
        for witness in witnesses:
            mutated = re.sub(
                rf"\btheorem\s+{re.escape(witness)}\b",
                f"theorem deleted_{witness}",
                original,
                count=1,
            )
            assert mutated != original, f"Witness {witness} not found in {rel_path}"
            target.write_text(mutated, encoding="utf-8")
            fail_proc = _run(
                [
                    sys.executable,
                    str(AUDIT_SCRIPT),
                    "--root",
                    str(tmp_path),
                    "--keywords-only",
                    "--files",
                    str(target),
                ]
            )
            assert fail_proc.returncode == 1, f"Expected failure when deleting {witness}"
            assert (
                f"missing required anti-vacuity witness/counterexample theorem '{witness}'"
                in fail_proc.stderr
            ), fail_proc.stderr


def test_auditor_fails_if_contradictory_hypothesis_added_to_witness(tmp_path: Path) -> None:
    # 1. Binder hypothesis (h : False) added to acal_claim_valid_witness.
    acal_rel = "lean-llm-agi/AcalTau.lean"
    acal_src = (ROOT / acal_rel).read_text(encoding="utf-8")
    acal_target = tmp_path / acal_rel
    acal_target.parent.mkdir(parents=True, exist_ok=True)
    acal_mutated = acal_src.replace(
        "theorem acal_claim_valid_witness :",
        "theorem acal_claim_valid_witness (h : False) :",
        1,
    )
    assert acal_mutated != acal_src
    acal_target.write_text(acal_mutated, encoding="utf-8")
    binder_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(acal_target),
        ]
    )
    assert binder_proc.returncode == 1
    assert "must be a closed theorem without binder hypotheses" in binder_proc.stderr

    # 2. Leading `False →` implication added to boundary_system_nonvacuous_witness.
    boundary_rel = "lean-llm-agi/Boundary.lean"
    boundary_src = (ROOT / boundary_rel).read_text(encoding="utf-8")
    boundary_target = tmp_path / boundary_rel
    boundary_target.parent.mkdir(parents=True, exist_ok=True)
    boundary_mutated = boundary_src.replace(
        "theorem boundary_system_nonvacuous_witness :",
        "theorem boundary_system_nonvacuous_witness : False →",
        1,
    )
    assert boundary_mutated != boundary_src
    boundary_target.write_text(boundary_mutated, encoding="utf-8")
    false_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(boundary_target),
        ]
    )
    assert false_proc.returncode == 1
    assert "cannot assume contradictory 'False' hypothesis" in false_proc.stderr


@pytest.mark.skipif(not HAS_LEAN, reason="Lean toolchain not installed in this environment")
def test_lean_rejects_contradictory_acal_claim_witness(tmp_path: Path) -> None:
    lean_bin = verify_lake_module_coverage.find_lean_binary()
    assert lean_bin is not None
    acal_src = (ROOT / "lean-llm-agi" / "AcalTau.lean").read_text(encoding="utf-8")

    # Mutate AcalTau so validateTau always returns false (contradictory/unsatisfiable system).
    mutated = acal_src.replace(
        "  | .hardwareAttested digest =>\n    hasNonWhitespaceChar digest",
        "  | .hardwareAttested _ =>\n    false",
        1,
    )
    assert mutated != acal_src
    mutated_file = tmp_path / "AcalTauMutated.lean"
    mutated_file.write_text(mutated, encoding="utf-8")

    proc = _run([str(lean_bin), str(mutated_file)], cwd=ROOT / "lean-llm-agi")
    assert proc.returncode != 0, "Expected Lean to reject unsatisfiable acal_claim_valid_witness"
