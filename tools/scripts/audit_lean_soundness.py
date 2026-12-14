#!/usr/bin/env python3
"""Shared Lean 4 soundness auditor for Lake packages and active standalone files.

Performs three complementary gates:
1. Comment- and string-stripping keyword scan blocking ``axiom``, ``sorry``,
   and ``admit`` with exact ``file:line`` reporting.
2. Vacuous ``: True`` theorem scan blocking ``theorem`` / ``lemma`` declarations
   whose conclusion type is ``True`` (e.g. ``: True``, ``→ True``, ``∃ _, True``).
3. Kernel-level axiom audit (via ``lake env lean --stdin`` reusing built
   ``.olean`` artifacts) ensuring every module declaration depends only on
   standard Lean kernel axioms (``propext``, ``Classical.choice``,
   ``Quot.sound``) and declares zero custom axioms.

Usage:
    # Full audit (keywords + vacuous True + kernel axioms) of a built Lake package:
    python3 tools/scripts/audit_lean_soundness.py --package arkhe-monorepo/packages/arkhe-photonics

    # Keyword + vacuous True audit only (no Lean toolchain required):
    python3 tools/scripts/audit_lean_soundness.py --keywords-only --package src/Governance
    python3 tools/scripts/audit_lean_soundness.py --keywords-only --manifest tools/scripts/lean_standalone_manifest.json --status migrate
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ALLOWED_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})
LAKEFILE_NAMES = ("lakefile.toml", "lakefile.lean")

FORBIDDEN_KEYWORD_RE = re.compile(r"\b(axiom|sorry|admit)\b")
THEOREM_HEADER_RE = re.compile(
    r"^\s*(?:(?:private|protected|noncomputable|unsafe|partial)\s+)*"
    r"(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)(.*?)(?::=|\bwhere\b|\n\s*\|)",
    re.MULTILINE | re.DOTALL,
)
VACUOUS_TRUE_TAIL_RE = re.compile(r"(?::|→|->|,)\s*True\s*$")


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean line comments, nested block comments, and string literals.

    Preserves newline positions so line numbers in the stripped text match the
    original source file 1:1.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                if src[i + 1] == "\n":
                    out.append("\n")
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

        # Avoid treating char literal '"' as the start of a string literal.
        if src[i] == "'" and i + 2 < n and src[i + 1] == '"' and src[i + 2] == "'":
            out.append("   ")
            i += 3
            continue

        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue

        out.append(src[i])
        i += 1

    return "".join(out)


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _is_nested_lake_package(directory: Path) -> bool:
    return any((directory / name).exists() for name in LAKEFILE_NAMES)


def discover_package_lean_files(pkg_dir: Path) -> list[Path]:
    """Return sorted ``.lean`` proof files inside ``pkg_dir``.

    Excludes ``.lake`` build/dependency trees, ``lakefile.lean``, and any
    nested Lake packages (subdirectories containing ``lakefile.toml`` or
    ``lakefile.lean``).
    """
    files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(pkg_dir):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in dirnames if d != ".lake" and not _is_nested_lake_package(current / d)
        ]
        for filename in filenames:
            if not filename.endswith(".lean") or filename == "lakefile.lean":
                continue
            files.append(current / filename)
    return sorted(files)


def scan_files_for_unsound_syntax(files: list[Path], root: Path) -> list[str]:
    """Scan ``files`` for forbidden keywords and vacuous ``: True`` theorems."""
    failures: list[str] = []
    for path in files:
        rel = _display_path(path, root)
        raw = path.read_text(encoding="utf-8")
        cleaned = strip_lean_comments_and_strings(raw)

        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            m = FORBIDDEN_KEYWORD_RE.search(line)
            if m:
                failures.append(f"{rel}:{lineno}: forbidden keyword '{m.group(1)}'")

        for m in THEOREM_HEADER_RE.finditer(cleaned):
            name = m.group(1)
            sig = " ".join(m.group(2).split())
            if VACUOUS_TRUE_TAIL_RE.search(sig):
                lineno = cleaned[: m.start()].count("\n") + 1
                failures.append(f"{rel}:{lineno}: vacuous ': True' theorem '{name}' is forbidden")

    return failures


def _module_name_for_file(pkg_dir: Path, lean_file: Path) -> str:
    rel = lean_file.resolve().relative_to(pkg_dir.resolve())
    return ".".join(rel.with_suffix("").parts)


def audit_kernel_axioms(pkg_dir: Path, files: list[Path]) -> tuple[list[str], str]:
    """Audit all built declarations in ``pkg_dir`` via kernel environment inspection.

    Reuses prebuilt ``.olean`` artifacts from ``lake build`` via
    ``lake env lean --stdin``.
    """
    olean_root = pkg_dir / ".lake" / "build" / "lib" / "lean"
    modules: list[str] = []
    missing_oleans: list[tuple[str, Path, Path]] = []
    for lean_file in files:
        rel = lean_file.resolve().relative_to(pkg_dir.resolve())
        mod_name = _module_name_for_file(pkg_dir, lean_file)
        olean_path = olean_root / rel.with_suffix(".olean")
        if olean_path.exists():
            modules.append(mod_name)
        else:
            missing_oleans.append((mod_name, rel, olean_path))

    if missing_oleans:
        errors = [
            f"{rel.as_posix()}: missing built .olean artifact for module '{mod_name}' "
            f"(expected {olean_path}; ensure it is included in lakefile defaultTargets "
            "or imported by a built target and run `lake build`)"
            for mod_name, rel, olean_path in missing_oleans
        ]
        if not modules:
            errors.insert(
                0,
                f"{pkg_dir}: no built .olean modules found under {olean_root} "
                "(run `lake build` before auditing kernel axioms)",
            )
        return errors, ""

    if not modules:
        return [
            f"{pkg_dir}: missing built .olean artifact for module '{mod}' ({rel.as_posix()}); "
            "ensure the file is reachable from lakefile.toml defaultTargets and run `lake build`"
            for mod, rel in missing_oleans
        ], ""

    import_lines = ["import Lean"] + [f"import {mod}" for mod in modules]
    mod_array = ", ".join(f"`{mod}" for mod in modules)
    allowed_array = ", ".join(f"`{ax}" for ax in sorted(ALLOWED_AXIOMS))

    lean_script = "\n".join(
        import_lines
        + [
            "",
            "open Lean in",
            "#eval show MetaM Unit from do",
            "  let env ← getEnv",
            f"  let mods : Array Name := #[{mod_array}]",
            f"  let allowed : Array Name := #[{allowed_array}]",
            "  let mut auditedMods : Nat := 0",
            "  let mut decls : Array (Name × Name) := #[]",
            "  for mod in mods do",
            "    match env.getModuleIdx? mod with",
            "    | none =>",
            '      IO.println s!"MISSING_MODULE {mod}"',
            "    | some idx =>",
            "      auditedMods := auditedMods + 1",
            "      let data := env.header.moduleData[idx.toNat]!",
            "      for name in data.constNames do",
            "        if let some info := env.find? name then",
            "          match info with",
            "          | .axiomInfo _ =>",
            '            IO.println s!"CUSTOM_AXIOM {mod} {name}"',
            "          | .thmInfo _ =>",
            "            if !name.isInternal && !name.isInternalDetail then",
            "              decls := decls.push (mod, name)",
            "          | _ => pure ()",
            "  let mut usedAxioms : Array Name := #[]",
            "  for (mod, name) in decls do",
            "    let axioms ← collectAxioms name",
            "    let mut bad : Array Name := #[]",
            "    for ax in axioms do",
            "      if !usedAxioms.contains ax then",
            "        usedAxioms := usedAxioms.push ax",
            "      if !allowed.contains ax then",
            "        bad := bad.push ax",
            "    if !bad.isEmpty then",
            '      IO.println s!"DISALLOWED_AXIOM {mod} {name} {bad.toList}"',
            '  IO.println s!"SUMMARY modules={auditedMods} declarations={decls.size} axioms={usedAxioms.toList}"',
            "",
        ]
    )

    t0 = time.monotonic()
    proc = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=str(pkg_dir),
        input=lean_script,
        text=True,
        capture_output=True,
        check=False,
    )
    elapsed = time.monotonic() - t0

    if proc.returncode != 0:
        details = (proc.stderr or proc.stdout).strip()
        return [
            f"lake env lean --stdin failed in {pkg_dir} (exit {proc.returncode}):\n{details}"
        ], ""

    errors: list[str] = []
    summary_line = ""
    for line in proc.stdout.splitlines():
        if line.startswith("MISSING_MODULE "):
            errors.append(f"Module not found in Lean environment: {line.split(' ', 1)[1]}")
        elif line.startswith("CUSTOM_AXIOM "):
            _, mod, name = line.split(" ", 2)
            errors.append(f"{mod}: custom axiom declared in kernel environment: {name}")
        elif line.startswith("DISALLOWED_AXIOM "):
            _, mod, rest = line.split(" ", 2)
            errors.append(f"{mod}: disallowed kernel axiom(s) in {rest}")
        elif line.startswith("SUMMARY "):
            summary_line = f"{line} ({elapsed:.2f}s)"

    if not summary_line:
        errors.append(
            f"Lean kernel auditor did not emit SUMMARY output in {pkg_dir}.\n{proc.stdout}"
        )

    return errors, summary_line


def load_manifest_files(manifest_path: Path, root: Path, status: str | None) -> list[Path]:
    """Load file paths from ``lean_standalone_manifest.json`` filtered by ``status``."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    entries = data.get("files", [])
    selected: list[Path] = []
    for entry in entries:
        if status and entry.get("status") != status:
            continue
        selected.append(root / entry["path"])
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Lean 4 packages or standalone files for soundness."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    parser.add_argument(
        "--package",
        type=Path,
        default=None,
        help="Lake package directory to audit.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to lean_standalone_manifest.json (for standalone keyword checks).",
    )
    parser.add_argument(
        "--status",
        choices=("archive", "migrate"),
        default=None,
        help="Filter --manifest entries by status.",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        type=Path,
        default=None,
        help="Explicit list of .lean files to scan.",
    )
    parser.add_argument(
        "--keywords-only",
        action="store_true",
        help="Run only keyword and vacuous ': True' scans (skip Lean kernel axiom audit).",
    )
    args = parser.parse_args()
    root = args.root.resolve()

    target_files: list[Path] = []
    pkg_dir: Path | None = None

    if args.package is not None:
        pkg_dir = (
            args.package if args.package.is_absolute() else Path.cwd() / args.package
        ).resolve()
        if not pkg_dir.exists():
            print(f"::error::Lake package directory does not exist: {pkg_dir}", file=sys.stderr)
            return 1
        target_files.extend(discover_package_lean_files(pkg_dir))

    if args.manifest is not None:
        manifest_path = (
            args.manifest if args.manifest.is_absolute() else root / args.manifest
        ).resolve()
        if not manifest_path.exists():
            print(f"::error::Manifest file does not exist: {manifest_path}", file=sys.stderr)
            return 1
        target_files.extend(load_manifest_files(manifest_path, root, args.status))

    if args.files:
        for raw_file in args.files:
            resolved = (raw_file if raw_file.is_absolute() else Path.cwd() / raw_file).resolve()
            target_files.append(resolved)

    if not target_files:
        if (
            args.manifest is not None
            and args.keywords_only
            and args.package is None
            and args.files is None
        ):
            print(
                "OK: Syntax gate passed on 0 .lean file(s) "
                "(zero axiom/sorry/admit keywords, zero vacuous ': True' theorems)."
            )
            return 0
        print("::error::No .lean files selected for soundness audit.", file=sys.stderr)
        return 1

    missing = [p for p in target_files if not p.exists()]
    if missing:
        for p in missing:
            print(f"::error::Missing Lean file: {p}", file=sys.stderr)
        return 1

    syntax_errors = scan_files_for_unsound_syntax(target_files, root)
    if syntax_errors:
        print("ERROR: Lean soundness syntax gate failed:", file=sys.stderr)
        for err in syntax_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"OK: Syntax gate passed on {len(target_files)} .lean file(s) "
        "(zero axiom/sorry/admit keywords, zero vacuous ': True' theorems)."
    )

    if args.keywords_only:
        return 0

    if pkg_dir is None:
        print(
            "::error::Kernel axiom audit requires --package <lake_pkg_dir> (or pass --keywords-only).",
            file=sys.stderr,
        )
        return 1

    kernel_errors, summary = audit_kernel_axioms(pkg_dir, target_files)
    if kernel_errors:
        print("ERROR: Lean kernel axiom audit failed:", file=sys.stderr)
        for err in kernel_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(f"OK: Kernel axiom audit passed ({summary}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
