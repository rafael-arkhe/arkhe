#!/usr/bin/env python3
"""Lean 4 package soundness auditor.

Verifies for a single Lake package directory that:
1. No ``.lean`` file owned by the package contains ``axiom``, ``sorry``, or
   ``admit`` outside comments and string literals.
2. No ``theorem`` or ``lemma`` declaration uses a ``: True`` placeholder
   conclusion outside comments and string literals.
3. Every constant (including every theorem) declared in the package's modules
   depends exclusively on the standard Lean kernel axioms:
   ``propext``, ``Classical.choice``, and ``Quot.sound``.

Nested Lake subpackages (subdirectories containing their own ``lakefile.toml``
or ``lakefile.lean``) and ``.lake/`` directories are skipped so each Lake
package is audited cleanly in isolation.

Usage:
    python3 tools/scripts/audit_lean_soundness.py --package-dir <path> [--skip-axioms]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

LAKEFILE_NAMES = {"lakefile.toml", "lakefile.lean"}
FORBIDDEN_KEYWORD_RE = re.compile(r"\b(axiom|sorry|admit)\b")
THEOREM_DECL_RE = re.compile(
    r"(?m)^\s*(?:(?:private|protected|noncomputable|unsafe|partial)\s+)*(?:theorem|lemma)\s+"
    r"([A-Za-z0-9_'.]+)(.*?):=",
    re.DOTALL,
)
TRUE_CONCLUSION_RE = re.compile(r"(?::|→|->|,)\s*True\b")
ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean line/block comments and string literals, preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if src[i] == '"':
                in_string = False
                out.append(" ")
            elif src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if block_depth > 0:
            if src[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if src[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue
        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue
        out.append(src[i])
        i += 1

    return "".join(out)


def find_nested_lake_dirs(package_dir: Path) -> list[Path]:
    """Return nested Lake subpackage directories inside ``package_dir``."""
    nested: set[Path] = set()
    for name in LAKEFILE_NAMES:
        for lf in package_dir.rglob(name):
            if ".lake" in lf.parts:
                continue
            parent = lf.parent.resolve()
            if parent != package_dir:
                nested.add(parent)
    return sorted(nested)


def is_in_nested(path: Path, nested_dirs: list[Path]) -> bool:
    resolved = path.resolve()
    return any(resolved == nd or nd in resolved.parents for nd in nested_dirs)


def discover_package_lean_files(package_dir: Path) -> list[Path]:
    """Return sorted ``.lean`` source files owned by ``package_dir``."""
    nested_dirs = find_nested_lake_dirs(package_dir)
    files: list[Path] = []
    for path in sorted(package_dir.rglob("*.lean")):
        if ".lake" in path.parts:
            continue
        if path.name == "lakefile.lean":
            continue
        if is_in_nested(path, nested_dirs):
            continue
        files.append(path)
    return files


def check_keywords_and_placeholders(package_dir: Path, lean_files: list[Path]) -> list[str]:
    """Check for forbidden keywords and ``: True`` placeholder theorems."""
    failures: list[str] = []
    for path in lean_files:
        rel = path.relative_to(package_dir).as_posix()
        cleaned = strip_lean_comments_and_strings(path.read_text(encoding="utf-8"))

        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            match = FORBIDDEN_KEYWORD_RE.search(line)
            if match:
                failures.append(f"{rel}:{lineno}: forbidden keyword '{match.group(1)}'")

        for match in THEOREM_DECL_RE.finditer(cleaned):
            thm_name = match.group(1)
            signature = match.group(2)
            if TRUE_CONCLUSION_RE.search(signature):
                lineno = cleaned[: match.start()].count("\n") + 1
                failures.append(
                    f"{rel}:{lineno}: placeholder ': True' conclusion in theorem '{thm_name}'"
                )

    return failures


def module_name_for_file(package_dir: Path, path: Path) -> str:
    rel = path.relative_to(package_dir).with_suffix("")
    return ".".join(rel.parts)


def audit_single_module(package_dir: Path, mod: str) -> tuple[int, list[str]]:
    """Run ``Lean.collectAxioms`` over every declaration in a single module."""
    lean_script = f"""import Lean
import {mod}

open Lean in
#eval show MetaM Unit from do
  let env ← getEnv
  let allowed : List Name := [``propext, ``Classical.choice, ``Quot.sound]
  let modIdx ← match env.getModuleIdx? `{mod} with
    | some idx => pure idx.toNat
    | none => throwError s!"AUDIT_ERROR: module {mod} not loaded in environment"
  let constNames := env.header.moduleData[modIdx]!.constNames
  let mut checked : Nat := 0
  let mut bad : List String := []
  for name in constNames do
    match env.find? name with
    | some (.axiomInfo _) =>
      bad := s!"{{name}}: custom axiom declaration" :: bad
    | some (.thmInfo _) =>
      checked := checked + 1
      let axioms ← Lean.collectAxioms name
      let disallowed := axioms.toList.filter (fun ax => !allowed.contains ax)
      if !disallowed.isEmpty then
        bad := s!"{{name}}: disallowed axioms {{disallowed}}" :: bad
    | _ => pure ()
  IO.println s!"AUDIT_THEOREMS_CHECKED={{checked}}"
  for err in bad.reverse do
    IO.println s!"AUDIT_BAD={{err}}"
"""

    proc = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=str(package_dir),
        input=lean_script,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        details = (proc.stdout + "\n" + proc.stderr).strip()
        return 0, [f"[{mod}] lake env lean --stdin failed (exit {proc.returncode}):\n{details}"]

    checked = 0
    errors: list[str] = []
    for line in proc.stdout.splitlines():
        if line.startswith("AUDIT_THEOREMS_CHECKED="):
            checked = int(line.split("=", 1)[1].strip())
        elif line.startswith("AUDIT_BAD="):
            errors.append(f"[{mod}] {line.split('=', 1)[1].strip()}")
        elif line.startswith("AUDIT_ERROR:"):
            errors.append(f"[{mod}] {line}")

    return checked, errors


def audit_kernel_axioms(package_dir: Path, lean_files: list[Path]) -> tuple[int, list[str]]:
    """Run ``Lean.collectAxioms`` over every declaration in ``lean_files``."""
    modules = [module_name_for_file(package_dir, f) for f in lean_files]
    if not modules:
        return 0, [f"No .lean modules found in {package_dir}"]

    total_checked = 0
    all_errors: list[str] = []
    for mod in modules:
        checked, errors = audit_single_module(package_dir, mod)
        total_checked += checked
        all_errors.extend(errors)

    return total_checked, all_errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit a Lake package for forbidden keywords, ': True' stubs, and non-standard axioms."
    )
    parser.add_argument(
        "--package-dir",
        type=Path,
        default=Path("."),
        help="Path to the Lake package directory (default: current working directory).",
    )
    parser.add_argument(
        "--skip-axioms",
        action="store_true",
        help="Run only static keyword and ': True' checks without invoking Lean.",
    )
    args = parser.parse_args()
    package_dir = args.package_dir.resolve()

    if not package_dir.is_dir():
        print(f"::error::Package directory does not exist: {package_dir}", file=sys.stderr)
        return 1

    lean_files = discover_package_lean_files(package_dir)
    if not lean_files:
        print(f"::error::No .lean files found in {package_dir}", file=sys.stderr)
        return 1

    keyword_errors = check_keywords_and_placeholders(package_dir, lean_files)
    if keyword_errors:
        print(f"ERROR: Soundness scan failed in {package_dir}:", file=sys.stderr)
        for err in keyword_errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    if args.skip_axioms:
        print(
            f"OK: {len(lean_files)} file(s) in {package_dir} passed keyword and placeholder checks."
        )
        return 0

    checked, axiom_errors = audit_kernel_axioms(package_dir, lean_files)
    if axiom_errors:
        print(f"ERROR: Kernel axiom audit failed in {package_dir}:", file=sys.stderr)
        for err in axiom_errors:
            print(f"  {err}", file=sys.stderr)
        return 1

    print(
        f"OK: Audited {len(lean_files)} file(s) and {checked} theorem(s) in {package_dir}; "
        "only standard Lean kernel axioms used."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
