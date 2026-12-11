#!/usr/bin/env python3
"""Lean CI package coverage guard.

Verifies that every Lake package (directory containing ``lakefile.toml`` or
``lakefile.lean``) in the repository is covered by a blocking GitHub Actions
workflow, and that no stale package entries remain in those workflows.

Also verifies that ``.github/workflows/web3-security.yml`` does not set
``continue-on-error: true`` in its ``lean-check`` job.

Usage (from repository root):
    python3 tools/scripts/check_lean_ci_coverage.py [--root PATH]
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DEDICATED_WORKFLOWS = (
    ".github/workflows/agent-vm.yml",
    ".github/workflows/web3-security.yml",
    ".github/workflows/governance-lean.yml",
)
UNIFIED_WORKFLOW = ".github/workflows/lean-verification.yml"

LAKEFILE_NAMES = {"lakefile.toml", "lakefile.lean"}

LAKE_PKG_DIR_RE = re.compile(r"^\s*lake-package-directory:\s*([^\s#]+)")
MATRIX_ITEM_RE = re.compile(r"^\s*-\s+([A-Za-z0-9_./-]+)\s*$")
WORKING_DIR_RE = re.compile(r"^\s*working-directory:\s*([^\s#]+)")
LOOP_PKG_RE = re.compile(r"^\s*(arkhe-monorepo/[A-Za-z0-9_./-]+)(?:\s*\\|;\s*do)?\s*$")


def _normalize_pkg(raw: str) -> str:
    return raw.strip().strip("'\"").rstrip("/")


def discover_lake_packages(root: Path) -> set[str]:
    """Return all repository-relative directories containing a Lakefile."""
    proc = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    )
    packages: set[str] = set()
    for rel in proc.stdout.splitlines():
        path = Path(rel)
        if ".lake" in path.parts:
            continue
        if path.name in LAKEFILE_NAMES and (root / path).exists():
            pkg_dir = path.parent.as_posix()
            packages.add("." if pkg_dir == "." else pkg_dir)
    return packages


def extract_dedicated_workflow_packages(workflow_path: Path) -> set[str]:
    """Extract explicit ``lake-package-directory`` entries from a workflow."""
    packages: set[str] = set()
    for line in workflow_path.read_text(encoding="utf-8").splitlines():
        match = LAKE_PKG_DIR_RE.match(line)
        if not match:
            continue
        val = _normalize_pkg(match.group(1))
        if val and "${{" not in val:
            packages.add(val)
    return packages


def extract_unified_workflow_packages(workflow_path: Path) -> set[str]:
    """Extract covered Lake packages from ``lean-verification.yml``."""
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    packages: set[str] = set()

    in_matrix_package = False
    matrix_indent = 0
    in_sibling_loop = False

    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        # 1. Explicit lake-package-directory entries (non-template)
        m_dir = LAKE_PKG_DIR_RE.match(line)
        if m_dir:
            val = _normalize_pkg(m_dir.group(1))
            if val and "${{" not in val:
                packages.add(val)

        # 2. working-directory for lean-llm-agi Mathlib root step
        m_wd = WORKING_DIR_RE.match(line)
        if m_wd:
            val = _normalize_pkg(m_wd.group(1))
            if val and "${{" not in val:
                packages.add(val)

        # 3. Matrix package list under `package:`
        if stripped == "package:":
            in_matrix_package = True
            matrix_indent = len(line) - len(line.lstrip())
            continue
        if in_matrix_package:
            indent = len(line) - len(line.lstrip())
            if indent <= matrix_indent:
                in_matrix_package = False
            else:
                m_item = MATRIX_ITEM_RE.match(line)
                if m_item:
                    packages.add(_normalize_pkg(m_item.group(1)))
                continue

        # 4. Dependent sibling packages loop in mathlib-chain
        if "for pkg in" in stripped:
            in_sibling_loop = True
            continue
        if in_sibling_loop:
            m_loop = LOOP_PKG_RE.match(line)
            if m_loop:
                packages.add(_normalize_pkg(m_loop.group(1)))
            if "; do" in stripped or stripped == "do":
                in_sibling_loop = False

    return packages


def check_web3_security_blocking(workflow_path: Path) -> list[str]:
    """Ensure ``lean-check`` in ``web3-security.yml`` does not allow failures."""
    errors: list[str] = []
    lines = workflow_path.read_text(encoding="utf-8").splitlines()
    in_lean_check = False
    lean_check_indent = 0

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if stripped == "lean-check:":
            in_lean_check = True
            lean_check_indent = indent
            continue
        if in_lean_check:
            if indent <= lean_check_indent:
                in_lean_check = False
                continue
            if re.match(r"^continue-on-error:\s*true\b", stripped):
                errors.append(
                    f"{workflow_path.name}:{lineno}: lean-check must not set continue-on-error: true"
                )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit that all Lake packages are covered by blocking CI workflows."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    args = parser.parse_args()
    root = args.root.resolve()

    discovered = discover_lake_packages(root)

    covered: dict[str, str] = {}
    for rel_wf in DEDICATED_WORKFLOWS:
        wf_path = root / rel_wf
        if not wf_path.exists():
            print(f"::error::Missing expected CI workflow: {rel_wf}")
            return 1
        for pkg in extract_dedicated_workflow_packages(wf_path):
            covered[pkg] = rel_wf

    unified_path = root / UNIFIED_WORKFLOW
    if not unified_path.exists():
        print(f"::error::Missing unified Lean CI workflow: {UNIFIED_WORKFLOW}")
        return 1
    for pkg in extract_unified_workflow_packages(unified_path):
        covered[pkg] = UNIFIED_WORKFLOW

    web3_errors = check_web3_security_blocking(root / ".github/workflows/web3-security.yml")
    if web3_errors:
        for err in web3_errors:
            print(f"::error::{err}")
        return 1

    covered_set = set(covered)
    uncovered = sorted(discovered - covered_set)
    stale = sorted(covered_set - discovered)

    if uncovered or stale:
        if uncovered:
            print(
                "::error::Uncovered Lake packages detected (add them to .github/workflows/lean-verification.yml):"
            )
            for pkg in uncovered:
                print(f"  - {pkg}")
        if stale:
            print(
                "::error::Stale Lake packages registered in CI (no lakefile.toml/lakefile.lean found):"
            )
            for pkg in stale:
                print(f"  - {pkg} (registered in {covered[pkg]})")
        print(f"discovered={len(discovered)} covered={len(covered_set)}")
        return 1

    print(f"ok: all {len(discovered)}/{len(discovered)} Lake packages are covered by blocking CI:")
    for pkg in sorted(discovered):
        print(f"  - {pkg} -> {covered[pkg]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
