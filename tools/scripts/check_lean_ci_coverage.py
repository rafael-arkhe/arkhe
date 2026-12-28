#!/usr/bin/env python3
"""Lean CI package coverage, standalone manifest governance, decoupling, and matrix guard.

Verifies that:
1. Every Lake package (directory containing ``lakefile.toml`` or ``lakefile.lean``)
   in the repository is registered in ``.github/workflows/lean-matrix.yml``, and
   that no stale entries remain in the matrix.
2. Each registered entry's ``mathlib`` flag matches its Lakefile dependency.
3. No Lakefile or ``lake-manifest.json`` couples Mathlib via a relative path into
   another package's ``.lake/packages/mathlib`` directory.
4. No blocking Lean workflow weakens verification with ``continue-on-error: true``.
5. Every git-tracked or unignored ``.lean`` file outside ``.lake`` is either
   inside a registered Lake package or classified in
   ``tools/scripts/lean_standalone_manifest.json`` with status ``archive`` or
   ``migrate`` (with zero missing or stale entries).

Usage (from repository root):
    python3 tools/scripts/check_lean_ci_coverage.py [--root PATH] [--emit-matrix] [--package PKG]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import deque
from pathlib import Path
from typing import Any

import tomllib

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from strict_json_f01 import StrictJsonError, dumps_strict_json, parse_strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

MATRIX_WORKFLOW = ".github/workflows/lean-matrix.yml"
STANDALONE_MANIFEST = "tools/scripts/lean_standalone_manifest.json"
VALID_STANDALONE_STATUSES = frozenset({"archive", "migrate"})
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
LEAN_IMPORT_RE = re.compile(
    r"^\s*(?:(?:public|private|meta)\s+)*import\s+(?:all\s+)?([A-Za-z0-9_'.]+)",
    re.MULTILINE,
)


def _normalize_pkg(raw: str) -> str:
    return raw.strip().strip("'\"").rstrip("/")


def _list_repo_files(root: Path) -> list[str]:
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
    for rel in _list_repo_files(root):
        path = Path(rel)
        if ".lake" in path.parts:
            continue
        if path.name in LAKEFILE_NAMES and (root / path).exists():
            pkg_dir = path.parent.as_posix()
            packages.add("." if pkg_dir == "." else pkg_dir)
    return packages


def discover_lean_files(root: Path) -> set[str]:
    """Return all repository-relative ``.lean`` files outside ``.lake``."""
    lean_files: set[str] = set()
    for rel in _list_repo_files(root):
        path = Path(rel)
        if ".lake" in path.parts:
            continue
        if path.suffix == ".lean" and (root / path).exists():
            lean_files.add(path.as_posix())
    return lean_files


def find_enclosing_package(rel_path: str, packages: set[str]) -> str | None:
    """Return the deepest enclosing Lake package for ``rel_path``, or ``None``."""
    best: str | None = None
    best_depth = -1
    for pkg in packages:
        if pkg == ".":
            depth = 0
        elif rel_path.startswith(pkg + "/"):
            depth = len(Path(pkg).parts)
        else:
            continue
        if depth > best_depth:
            best = pkg
            best_depth = depth
    return best


def _is_inside_package(rel_path: str, packages: set[str]) -> bool:
    return find_enclosing_package(rel_path, packages) is not None


def _strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean line comments, nested block comments, and string literals."""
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


def _extract_lean_imports(src: str) -> list[str]:
    """Return imported Lean module names from ``src`` (ignoring comments/strings)."""
    cleaned = _strip_lean_comments_and_strings(src)
    return LEAN_IMPORT_RE.findall(cleaned)


def _match_lake_glob(glob_pattern: str, modules: set[str]) -> set[str]:
    """Expand a Lake module glob (``Mod``, ``Mod.*``, or ``Mod.+``) against ``modules``."""
    if glob_pattern.endswith(".+"):
        base = glob_pattern[:-2]
        return {m for m in modules if m == base or m.startswith(base + ".")}
    if glob_pattern.endswith(".*"):
        base = glob_pattern[:-2]
        return {m for m in modules if m.startswith(base + ".")}
    return {glob_pattern} if glob_pattern in modules else set()


def _normalize_src_dir(raw: Any) -> str:
    val = str(raw or "").strip().strip("/")
    return "" if val in ("", ".") else val


def _build_module_map_for_src_dir(
    pkg: str,
    module_files: set[str],
    src_dir: str,
) -> dict[str, str]:
    """Map Lean module names to repo-relative file paths for a given package ``srcDir``."""
    mod_map: dict[str, str] = {}
    src_prefix = Path(src_dir) if src_dir else None
    for rel in module_files:
        rel_in_pkg = Path(rel) if pkg == "." else Path(rel).relative_to(pkg)
        if src_prefix is not None:
            try:
                rel_in_src = rel_in_pkg.relative_to(src_prefix)
            except ValueError:
                continue
        else:
            rel_in_src = rel_in_pkg
        mod_name = ".".join(rel_in_src.with_suffix("").parts)
        mod_map[mod_name] = rel
    return mod_map


def check_package_build_reachability(
    root: Path,
    pkg: str,
    pkg_lean_files: set[str],
) -> list[str]:
    """Verify every ``.lean`` file in ``pkg`` is reachable from ``lakefile.toml`` ``defaultTargets``."""
    module_files = {f for f in pkg_lean_files if Path(f).name != "lakefile.lean"}
    if not module_files:
        return []

    pkg_dir = root if pkg == "." else root / pkg
    lakefile_toml = pkg_dir / "lakefile.toml"
    if not lakefile_toml.exists():
        return [
            f"Lake package '{pkg}' is missing lakefile.toml required for build reachability verification"
        ]

    try:
        parsed = tomllib.loads(lakefile_toml.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        return [f"Failed to parse {pkg}/lakefile.toml: {exc}"]

    errors: list[str] = []
    pkg_src_dir = _normalize_src_dir(parsed.get("srcDir"))
    raw_default_targets = parsed.get("defaultTargets", [])
    if not isinstance(raw_default_targets, list):
        return [f"{pkg}/lakefile.toml: 'defaultTargets' must be a list of target names"]
    default_targets = [str(t) for t in raw_default_targets]

    libs_by_name: dict[str, dict[str, Any]] = {}
    for lib in parsed.get("lean_lib", []):
        if isinstance(lib, dict) and "name" in lib:
            libs_by_name[str(lib["name"])] = lib

    exes_by_name: dict[str, dict[str, Any]] = {}
    for exe in parsed.get("lean_exe", []):
        if isinstance(exe, dict) and "name" in exe:
            exes_by_name[str(exe["name"])] = exe

    src_dirs: set[str] = {pkg_src_dir}
    for target_cfg in (*libs_by_name.values(), *exes_by_name.values()):
        src_dirs.add(_normalize_src_dir(target_cfg.get("srcDir", pkg_src_dir)))

    src_dir_maps: dict[str, dict[str, str]] = {
        sd: _build_module_map_for_src_dir(pkg, module_files, sd) for sd in src_dirs
    }
    all_mod_to_files: dict[str, set[str]] = {}
    for mod_map in src_dir_maps.values():
        for mod_name, rel_file in mod_map.items():
            all_mod_to_files.setdefault(mod_name, set()).add(rel_file)

    seed_files: set[str] = set()
    for target_name in default_targets:
        if target_name in libs_by_name:
            lib = libs_by_name[target_name]
            lib_src_dir = _normalize_src_dir(lib.get("srcDir", pkg_src_dir))
            mod_map = src_dir_maps[lib_src_dir]
            raw_roots = lib.get("roots")
            roots = [str(r) for r in raw_roots] if isinstance(raw_roots, list) else [target_name]
            for root_mod in roots:
                if root_mod in mod_map:
                    seed_files.add(mod_map[root_mod])
            raw_globs = lib.get("globs")
            if isinstance(raw_globs, list):
                known_mods = set(mod_map)
                for glob_pat in raw_globs:
                    for matched_mod in _match_lake_glob(str(glob_pat), known_mods):
                        seed_files.add(mod_map[matched_mod])
        elif target_name in exes_by_name:
            exe = exes_by_name[target_name]
            exe_src_dir = _normalize_src_dir(exe.get("srcDir", pkg_src_dir))
            mod_map = src_dir_maps[exe_src_dir]
            exe_root = str(exe.get("root", target_name))
            if exe_root in mod_map:
                seed_files.add(mod_map[exe_root])
        else:
            errors.append(
                f"{pkg}/lakefile.toml: defaultTargets references unknown target '{target_name}'"
            )

    visited: set[str] = set()
    queue: deque[str] = deque(sorted(seed_files))
    while queue:
        rel_file = queue.popleft()
        if rel_file in visited:
            continue
        visited.add(rel_file)
        file_path = root / rel_file
        if not file_path.exists():
            continue
        for imp in _extract_lean_imports(file_path.read_text(encoding="utf-8")):
            for dep_file in all_mod_to_files.get(imp, ()):
                if dep_file not in visited:
                    queue.append(dep_file)

    unbuilt = sorted(module_files - visited)
    if unbuilt:
        errors.append(
            f"Unbuilt .lean file(s) in Lake package '{pkg}' "
            "(not reachable from defaultTargets in lakefile.toml): " + ", ".join(unbuilt)
        )

    return errors


def validate_standalone_manifest(
    root: Path,
    all_lean_files: set[str],
    packages: set[str],
) -> tuple[list[str], dict[str, str]]:
    """Validate that every standalone ``.lean`` file is explicitly classified."""
    errors: list[str] = []
    manifest_path = root / STANDALONE_MANIFEST
    standalone_files = {f for f in all_lean_files if not _is_inside_package(f, packages)}

    if not manifest_path.exists():
        errors.append(
            f"Missing standalone Lean manifest: {STANDALONE_MANIFEST} "
            f"({len(standalone_files)} standalone .lean file(s) unclassified)"
        )
        return errors, {}

    try:
        parsed = parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, StrictJsonError) as exc:
        return [f"Failed to parse {STANDALONE_MANIFEST}: {exc}"], {}

    raw_entries = parsed.get("files") if isinstance(parsed, dict) else None
    if not isinstance(raw_entries, list):
        return [f"{STANDALONE_MANIFEST} must contain a JSON object with a 'files' list"], {}

    manifest_by_path: dict[str, str] = {}
    for idx, item in enumerate(raw_entries):
        if not isinstance(item, dict):
            errors.append(f"{STANDALONE_MANIFEST}: entry #{idx} must be a JSON object")
            continue
        rel = str(item.get("path", "")).strip()
        status = str(item.get("status", "")).strip()
        owner = str(item.get("owner", "")).strip()
        rationale = str(item.get("rationale", "")).strip()
        if not rel:
            errors.append(f"{STANDALONE_MANIFEST}: entry #{idx} is missing 'path'")
            continue
        if rel in manifest_by_path:
            errors.append(f"{STANDALONE_MANIFEST}: duplicate entry for '{rel}'")
            continue
        if status not in VALID_STANDALONE_STATUSES:
            errors.append(
                f"{STANDALONE_MANIFEST}: invalid status '{status}' for '{rel}' "
                f"(expected one of {sorted(VALID_STANDALONE_STATUSES)})"
            )
        if not owner:
            errors.append(f"{STANDALONE_MANIFEST}: missing 'owner' for '{rel}'")
        if not rationale:
            errors.append(f"{STANDALONE_MANIFEST}: missing 'rationale' for '{rel}'")
        manifest_by_path[rel] = status

    manifest_set = set(manifest_by_path)
    unclassified = sorted(standalone_files - manifest_set)
    stale = sorted(manifest_set - standalone_files)

    if unclassified:
        errors.append(
            "Unclassified standalone .lean file(s) outside Lake packages. "
            f"Place them in a registered Lake package or register them in {STANDALONE_MANIFEST} "
            "(with status 'archive' or 'migrate'): " + ", ".join(unclassified)
        )
    if stale:
        errors.append(
            f"Stale entries in {STANDALONE_MANIFEST} "
            "(file missing or already covered by a Lake package): " + ", ".join(stale)
        )

    return errors, manifest_by_path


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

    parsed = parse_strict_json("\n".join(json_lines))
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
    all_lean_files = discover_lean_files(root)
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
    manifest_errors, manifest_by_path = validate_standalone_manifest(
        root, all_lean_files, discovered
    )
    errors.extend(manifest_errors)

    files_by_pkg: dict[str, set[str]] = {pkg: set() for pkg in discovered}
    for rel_file in all_lean_files:
        owner_pkg = find_enclosing_package(rel_file, discovered)
        if owner_pkg is not None:
            files_by_pkg[owner_pkg].add(rel_file)

    for pkg in sorted(discovered):
        errors.extend(check_package_build_reachability(root, pkg, files_by_pkg[pkg]))

    registered_set = set(registered_by_path)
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

    archive_count = sum(1 for status in manifest_by_path.values() if status == "archive")
    migrate_count = sum(1 for status in manifest_by_path.values() if status == "migrate")
    in_pkg_count = len(all_lean_files) - len(manifest_by_path)
    print(
        f"ok: all {len(discovered)}/{len(discovered)} Lake packages are registered in {MATRIX_WORKFLOW} "
        f"and all {len(all_lean_files)} .lean files are accounted for "
        f"({in_pkg_count} in Lake packages, {len(manifest_by_path)} standalone: "
        f"{migrate_count} migrate, {archive_count} archive):",
        file=log_stream,
    )
    for entry in entries:
        kind = "mathlib" if entry["mathlib"] else "std-only"
        print(f"  - {entry['path']} ({kind})", file=log_stream)

    if args.emit_matrix:
        print(dumps_strict_json({"include": selected}, separators=(",", ":")))

    return 0


if __name__ == "__main__":
    sys.exit(main())
