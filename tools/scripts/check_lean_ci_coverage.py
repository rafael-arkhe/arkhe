#!/usr/bin/env python3
"""Lean CI package coverage, decoupling, and matrix guard.

Verifies that:
1. Every Lake package (directory containing ``lakefile.toml`` or ``lakefile.lean``)
   in the repository is registered in ``.github/workflows/lean-matrix.yml``, and
   that no stale entries remain in the matrix.
2. Each registered entry's ``mathlib`` flag matches its Lakefile dependency.
3. No Lakefile or ``lake-manifest.json`` couples Mathlib via a relative path into
   another package's ``.lake/packages/mathlib`` directory.
4. Neither ``lean-matrix.yml`` nor ``web3-security.yml`` weakens Lean verification
   with ``continue-on-error: true``.

Usage (from repository root):
    python3 tools/scripts/check_lean_ci_coverage.py [--root PATH] [--emit-matrix] [--package PKG]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]

MATRIX_WORKFLOW = ".github/workflows/lean-matrix.yml"
BLOCKING_WORKFLOWS = (
    ".github/workflows/lean-matrix.yml",
    ".github/workflows/governance-lean.yml",
    ".github/workflows/web3-security.yml",
    ".github/workflows/agent-vm.yml",
)

LAKEFILE_NAMES = {"lakefile.toml", "lakefile.lean"}
RELATIVE_MATHLIB_RE = re.compile(r"\.lake/packages/mathlib")
MATHLIB_REQUIRE_RE = re.compile(r'name\s*=\s*"mathlib"|require\s+mathlib\b')
CONTINUE_ON_ERROR_RE = re.compile(r"^continue-on-error:\s*true\b")


def _normalize_pkg(raw: str) -> str:
    return raw.strip().strip("'\"").rstrip("/")


def _git_visible_files(root: Path) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.splitlines()


def discover_lake_packages(root: Path) -> set[str]:
    """Return all repository-relative directories containing a Lakefile."""
    packages: set[str] = set()
    for rel in _git_visible_files(root):
        path = Path(rel)
        if ".lake" in path.parts:
            continue
        if path.name in LAKEFILE_NAMES and (root / path).exists():
            pkg_dir = path.parent.as_posix()
            packages.add("." if pkg_dir == "." else pkg_dir)
    return packages


def check_no_orphan_lean_files(root: Path, registered_packages: set[str]) -> list[str]:
    """Fail if any git-visible ``.lean`` file outside ``.lake`` sits outside a registered Lake package."""
    errors: list[str] = []
    for rel in sorted(_git_visible_files(root)):
        path = Path(rel)
        if ".lake" in path.parts or path.suffix != ".lean":
            continue
        if not (root / path).exists():
            continue
        rel_posix = path.as_posix()
        in_pkg = any(pkg == "." or rel_posix.startswith(f"{pkg}/") for pkg in registered_packages)
        if not in_pkg:
            errors.append(f"Orphan .lean file outside any registered Lake package: {rel_posix}")
    return errors


def extract_matrix_entries(workflow_path: Path) -> list[dict[str, Any]]:
    """Extract the canonical ``LEAN_PACKAGES_JSON`` array from ``lean-matrix.yml``."""
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    json_lines: list[str] = []
    in_block = False
    block_indent = 0

    for line in lines:
        stripped = line.strip()
        if not in_block:
            if stripped.startswith("LEAN_PACKAGES_JSON:"):
                in_block = True
                block_indent = len(line) - len(line.lstrip())
            continue

        if not stripped:
            json_lines.append("")
            continue

        indent = len(line) - len(line.lstrip())
        if indent <= block_indent:
            break
        json_lines.append(line)

    if not json_lines:
        raise ValueError(f"Could not find LEAN_PACKAGES_JSON block in {workflow_path}")

    parsed = json.loads("\n".join(json_lines))
    if not isinstance(parsed, list):
        raise ValueError("LEAN_PACKAGES_JSON must be a JSON list")

    entries: list[dict[str, Any]] = []
    for item in parsed:
        if not isinstance(item, dict) or "path" not in item or "mathlib" not in item:
            raise ValueError(f"Invalid matrix entry in {workflow_path}: {item!r}")
        entries.append(
            {
                "path": _normalize_pkg(str(item["path"])),
                "mathlib": bool(item["mathlib"]),
            }
        )
    return entries


def package_uses_mathlib(pkg_dir: Path) -> bool:
    """Return True if the Lakefile in ``pkg_dir`` declares a Mathlib dependency."""
    for name in ("lakefile.toml", "lakefile.lean"):
        lakefile = pkg_dir / name
        if lakefile.exists():
            return bool(MATHLIB_REQUIRE_RE.search(lakefile.read_text(encoding="utf-8")))
    return False


def check_no_relative_mathlib_coupling(root: Path, packages: set[str]) -> list[str]:
    """Ensure no Lakefile or manifest points at another package's ``.lake/packages/mathlib``."""
    errors: list[str] = []
    for pkg in sorted(packages):
        pkg_dir = root if pkg == "." else root / pkg
        for filename in ("lakefile.toml", "lakefile.lean", "lake-manifest.json"):
            target = pkg_dir / filename
            if not target.exists():
                continue
            for lineno, line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
                if RELATIVE_MATHLIB_RE.search(line):
                    rel = target.relative_to(root).as_posix()
                    errors.append(
                        f"{rel}:{lineno}: relative .lake/packages/mathlib path is forbidden"
                    )
    return errors


def check_no_continue_on_error(workflow_path: Path) -> list[str]:
    """Ensure Lean verification workflows do not allow failures with continue-on-error."""
    errors: list[str] = []
    for lineno, line in enumerate(workflow_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if CONTINUE_ON_ERROR_RE.match(stripped):
            errors.append(
                f"{workflow_path.name}:{lineno}: Lean verification workflow must not set continue-on-error: true"
            )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit that all Lake packages are registered in .github/workflows/lean-matrix.yml."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    parser.add_argument(
        "--emit-matrix",
        action="store_true",
        help="Print GitHub Actions matrix JSON to stdout (logs go to stderr).",
    )
    parser.add_argument(
        "--package",
        default="",
        help="Optional single registered package path to emit when --emit-matrix is set.",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    log_stream = sys.stderr if args.emit_matrix else sys.stdout

    matrix_path = root / MATRIX_WORKFLOW
    if not matrix_path.exists():
        print(f"::error::Missing Lean matrix workflow: {MATRIX_WORKFLOW}", file=log_stream)
        return 1

    try:
        entries = extract_matrix_entries(matrix_path)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::Failed to parse {MATRIX_WORKFLOW}: {exc}", file=log_stream)
        return 1

    discovered = discover_lake_packages(root)
    registered_by_path: dict[str, dict[str, Any]] = {}
    duplicates: list[str] = []
    for entry in entries:
        pkg = entry["path"]
        if pkg in registered_by_path:
            duplicates.append(pkg)
        registered_by_path[pkg] = entry

    errors: list[str] = []
    for dup in duplicates:
        errors.append(f"Duplicate package entry in {MATRIX_WORKFLOW}: {dup}")

    for rel_wf in BLOCKING_WORKFLOWS:
        wf_path = root / rel_wf
        if not wf_path.exists():
            errors.append(f"Missing expected CI workflow: {rel_wf}")
            continue
        errors.extend(check_no_continue_on_error(wf_path))

    errors.extend(check_no_relative_mathlib_coupling(root, discovered))

    registered_set = set(registered_by_path)
    errors.extend(check_no_orphan_lean_files(root, registered_set))
    uncovered = sorted(discovered - registered_set)
    stale = sorted(registered_set - discovered)

    if uncovered:
        errors.append(
            f"Uncovered Lake packages detected (register them in {MATRIX_WORKFLOW}): "
            + ", ".join(uncovered)
        )
    if stale:
        errors.append(
            f"Stale Lake packages registered in {MATRIX_WORKFLOW} (no Lakefile found): "
            + ", ".join(stale)
        )

    for pkg in sorted(discovered & registered_set):
        pkg_dir = root if pkg == "." else root / pkg
        actual_mathlib = package_uses_mathlib(pkg_dir)
        declared_mathlib = registered_by_path[pkg]["mathlib"]
        if actual_mathlib != declared_mathlib:
            errors.append(
                f"Mathlib flag mismatch for {pkg}: workflow has mathlib={declared_mathlib}, "
                f"Lakefile has mathlib={actual_mathlib}"
            )

    if errors:
        for err in errors:
            print(f"::error::{err}", file=log_stream)
        print(
            f"discovered={len(discovered)} registered={len(registered_set)}",
            file=log_stream,
        )
        return 1

    target = _normalize_pkg(args.package)
    selected = entries
    if target:
        if target not in registered_by_path:
            print(
                f"::error::Requested package '{target}' is not registered in {MATRIX_WORKFLOW}",
                file=log_stream,
            )
            return 1
        selected = [registered_by_path[target]]

    print(
        f"ok: all {len(discovered)}/{len(discovered)} Lake packages are registered in {MATRIX_WORKFLOW}:",
        file=log_stream,
    )
    for entry in entries:
        kind = "mathlib" if entry["mathlib"] else "std-only"
        print(f"  - {entry['path']} ({kind})", file=log_stream)

    if args.emit_matrix:
        print(json.dumps({"include": selected}, separators=(",", ":")))

    return 0


if __name__ == "__main__":
    sys.exit(main())
