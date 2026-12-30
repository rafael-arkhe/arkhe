#!/usr/bin/env python3
"""Centralized Cargo workspace and manifest validator for Arkhe repositories.

Validates:
1. Every Cargo.toml under --repo-root parses cleanly with Python 3.11+ stdlib
   `tomllib` (rejecting TOML syntax errors, duplicate keys, and duplicate tables).
2. Every target Cargo workspace resolves all declared `[workspace].members`
   (supporting both explicit paths and globs while respecting `[workspace].exclude`)
   and verifies that each member directory and `Cargo.toml` exists on disk.
3. Every workspace defines unique `[package].name` values across all resolved
   members (including the workspace root package, if any).
4. Optional `Cargo.lock` integrity check (`--check-lockfile`): valid TOML and no
   duplicate `[[package]]` entries for the same `(name, version, source)`.
5. `cargo metadata --no-deps --format-version 1` exits with code 0 and reports
   unique package names for every target workspace (unless `--skip-cargo-metadata`
   is specified).

Uses only the Python 3.11+ standard library.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import tomllib

SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".venv",
        "venv",
        ".lake",
        "dist",
        "build",
        ".next",
        "__pycache__",
        "archive",
        ".guardrail-hub-tools",
        ".cargo-workspace-guard-tools",
        ".workflow-guard-tools",
    }
)

TOML_ERR_LINE_RE = re.compile(r"\(at line (\d+)")
SEMVER_MAJOR_MINOR_RE = re.compile(r"^[=^~<>!*\s]*(\d+)\.(\d+)")
TONIC_0_12_EXPECTED_BUILD = (0, 12)
TONIC_0_12_EXPECTED_PROST = (0, 13)
DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


def _parse_major_minor(version_req: str) -> tuple[int, int] | None:
    """Extract (major, minor) from a Cargo version requirement string."""
    match = SEMVER_MAJOR_MINOR_RE.match(version_req.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2))


def _resolve_dep_version(
    dep_name: str,
    spec: object,
    workspace_deps: dict[str, object] | None = None,
) -> str | None:
    """Return the declared version string for a dependency entry, resolving workspace=true."""
    if isinstance(spec, str):
        return spec
    if isinstance(spec, dict):
        ver = spec.get("version")
        if isinstance(ver, str):
            return ver
        if spec.get("workspace") is True and workspace_deps is not None:
            ws_spec = workspace_deps.get(dep_name)
            if isinstance(ws_spec, str):
                return ws_spec
            if isinstance(ws_spec, dict) and isinstance(ws_spec.get("version"), str):
                return ws_spec["version"]
    return None


def _iter_dep_tables(data: dict) -> list[tuple[str, dict]]:
    """Return (section_name, table) pairs for top-level and target-specific dep tables."""
    tables: list[tuple[str, dict]] = []
    for section in DEP_SECTIONS:
        tbl = data.get(section)
        if isinstance(tbl, dict):
            tables.append((section, tbl))
    target_tbl = data.get("target")
    if isinstance(target_tbl, dict):
        for cfg_key, cfg_val in target_tbl.items():
            if not isinstance(cfg_val, dict):
                continue
            for section in DEP_SECTIONS:
                tbl = cfg_val.get(section)
                if isinstance(tbl, dict):
                    tables.append((f"target.{cfg_key}.{section}", tbl))
    return tables


def validate_tonic_prost_parity(
    manifest_path: Path,
    data: dict,
    repo_root: Path,
    workspace_deps: dict[str, object] | None = None,
) -> list[str]:
    """Ensure crates using tonic 0.12 keep tonic-build 0.12 and prost 0.13."""
    rel = manifest_path.relative_to(repo_root).as_posix()
    dep_tables = _iter_dep_tables(data)

    uses_tonic_0_12 = False
    for _, tbl in dep_tables:
        if "tonic" not in tbl:
            continue
        ver = _resolve_dep_version("tonic", tbl["tonic"], workspace_deps)
        if ver is not None and _parse_major_minor(ver) == (0, 12):
            uses_tonic_0_12 = True
            break

    if not uses_tonic_0_12:
        return []

    errors: list[str] = []
    for section, tbl in dep_tables:
        if "tonic-build" in tbl:
            ver = _resolve_dep_version("tonic-build", tbl["tonic-build"], workspace_deps)
            mm = _parse_major_minor(ver) if ver is not None else None
            if mm != TONIC_0_12_EXPECTED_BUILD:
                errors.append(
                    f"::error file={rel},line=1::tonic/tonic-build version mismatch in [{section}]: "
                    f"crate uses tonic 0.12, which requires tonic-build 0.12 "
                    f"(found {ver!r}; tonic-build 0.14 moved configure() to tonic-prost-build)"
                )
        if "prost" in tbl:
            ver = _resolve_dep_version("prost", tbl["prost"], workspace_deps)
            mm = _parse_major_minor(ver) if ver is not None else None
            if mm != TONIC_0_12_EXPECTED_PROST:
                errors.append(
                    f"::error file={rel},line=1::tonic/prost version mismatch in [{section}]: "
                    f"crate uses tonic 0.12, which requires prost 0.13 (found {ver!r})"
                )
    return errors


def iter_cargo_manifests(repo_root: Path) -> list[Path]:
    """Return sorted Cargo.toml paths under repo_root, skipping build/vendor dirs."""
    manifests: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        if "Cargo.toml" in filenames:
            manifests.append(Path(dirpath) / "Cargo.toml")
    return manifests


def parse_toml_file(path: Path, repo_root: Path) -> tuple[dict | None, str | None]:
    """Parse a TOML file strictly, returning (data, error_message)."""
    rel = path.relative_to(repo_root).as_posix()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        return None, f"::error file={rel},line=1::failed to read file: {exc}"

    try:
        return tomllib.loads(raw), None
    except tomllib.TOMLDecodeError as exc:
        match = TOML_ERR_LINE_RE.search(str(exc))
        line_no = int(match.group(1)) if match else 1
        return (
            None,
            f"::error file={rel},line={line_no}::invalid TOML syntax or duplicate key: {exc}",
        )


def expand_workspace_members(
    workspace_dir: Path,
    repo_root: Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[Path], list[str]]:
    """Expand [workspace].members relative to workspace_dir and check existence."""
    resolved: list[Path] = []
    errors: list[str] = []
    seen: set[Path] = set()
    rel_ws = (workspace_dir / "Cargo.toml").relative_to(repo_root).as_posix()

    def is_excluded(rel_posix: str) -> bool:
        for pat in excludes:
            norm = pat.rstrip("/")
            if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
                return True
        return False

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            dir_matches = [m for m in matches if m.is_dir()]
            if not dir_matches:
                errors.append(
                    f"::error file={rel_ws},line=1::workspace member glob "
                    f"{pattern!r} matched no directories"
                )
                continue
            for match in dir_matches:
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    f"::error file={rel_ws},line=1::workspace member "
                    f"{pattern!r} is missing {manifest.relative_to(workspace_dir).as_posix()}"
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def validate_lockfile(lock_path: Path, repo_root: Path) -> list[str]:
    """Validate Cargo.lock TOML syntax and uniqueness of [[package]] entries."""
    rel = lock_path.relative_to(repo_root).as_posix()
    if not lock_path.is_file():
        return [f"::error file={rel},line=1::Cargo.lock not found"]

    data, parse_err = parse_toml_file(lock_path, repo_root)
    if parse_err is not None or data is None:
        return [parse_err or f"::error file={rel},line=1::failed to parse Cargo.lock"]

    packages = data.get("package", [])
    if not isinstance(packages, list):
        return [f"::error file={rel},line=1::invalid [[package]] table in Cargo.lock"]

    errors: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            errors.append(f"::error file={rel},line=1::non-table [[package]] entry in Cargo.lock")
            continue
        key = (
            str(pkg.get("name", "")),
            str(pkg.get("version", "")),
            str(pkg.get("source", "")),
        )
        if key in seen:
            errors.append(
                f"::error file={rel},line=1::duplicate [[package]] entry for "
                f"{key[0]} {key[1]} ({key[2] or 'path'})"
            )
        seen.add(key)
    return errors


def resolve_workspace_manifest(repo_root: Path, spec: str) -> Path:
    """Resolve a workspace specifier (file or directory) to its Cargo.toml path."""
    candidate = (repo_root / spec).resolve()
    if candidate.is_dir():
        return candidate / "Cargo.toml"
    return candidate


CARGO_FORBIDDEN_STDERR_MARKERS = (
    "invalid character '{' in package name",
    "missing_lints_inheritance",
)


def validate_cargo_metadata(
    ws_manifest: Path,
    repo_root: Path,
    *,
    locked: bool = False,
) -> tuple[list[str], int]:
    """Run `cargo metadata --no-deps --format-version 1` and verify package uniqueness."""
    rel_ws = ws_manifest.relative_to(repo_root).as_posix()
    cmd = [
        "cargo",
        "metadata",
        "--no-deps",
        "--format-version",
        "1",
        "--manifest-path",
        str(ws_manifest),
    ]
    if locked:
        cmd.append("--locked")

    proc = subprocess.run(
        cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip()
        return [
            f"::error file={rel_ws},line=1::cargo metadata failed (exit {proc.returncode}): {detail}"
        ], 0

    stderr_text = proc.stderr or ""
    if (
        "{{project-name}}" in stderr_text
        or "invalid character `{` in package name" in stderr_text
        or "invalid character '{' in package name" in stderr_text
    ):
        detail = stderr_text.strip()
        return [
            f"::error file={rel_ws},line=1::cargo metadata reported forbidden diagnostic "
            f"(invalid template package name) in stderr: {detail}"
        ], 0

    stderr_errors = [
        f"::error file={rel_ws},line=1::cargo metadata emitted forbidden diagnostic {marker!r}: {stderr_text.strip()}"
        for marker in CARGO_FORBIDDEN_STDERR_MARKERS
        if marker in stderr_text
    ]
    if stderr_errors:
        return stderr_errors, 0

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [f"::error file={rel_ws},line=1::invalid JSON from cargo metadata: {exc}"], 0

    names = [
        pkg["name"] for pkg in data.get("packages", []) if isinstance(pkg, dict) and "name" in pkg
    ]
    dupes = sorted({name for name in names if names.count(name) > 1})
    if dupes:
        return [
            f"::error file={rel_ws},line=1::duplicate package names reported by cargo metadata: {dupes}"
        ], len(names)

    return [], len(names)


def validate_repository(
    repo_root: Path,
    *,
    workspaces: list[str] | None = None,
    run_cargo_metadata: bool = True,
    locked: bool = False,
    check_lockfile: bool = False,
) -> tuple[list[str], int, int]:
    """Validate all Cargo.toml files and target workspaces under repo_root."""
    manifests = iter_cargo_manifests(repo_root)
    parsed: dict[Path, dict] = {}
    errors: list[str] = []

    for manifest in manifests:
        data, err = parse_toml_file(manifest, repo_root)
        if err is not None:
            errors.append(err)
        elif data is not None:
            parsed[manifest.resolve()] = data

    root_ws_data = parsed.get((repo_root / "Cargo.toml").resolve())
    root_ws_deps = (
        root_ws_data.get("workspace", {}).get("dependencies")
        if isinstance(root_ws_data, dict) and isinstance(root_ws_data.get("workspace"), dict)
        else None
    )
    ws_deps_map = root_ws_deps if isinstance(root_ws_deps, dict) else None
    for manifest_path, data in parsed.items():
        errors.extend(
            validate_tonic_prost_parity(
                manifest_path,
                data,
                repo_root,
                workspace_deps=ws_deps_map,
            )
        )

    target_workspaces: list[Path] = []
    if workspaces:
        for spec in workspaces:
            ws_manifest = resolve_workspace_manifest(repo_root, spec)
            if not ws_manifest.is_file():
                errors.append(f"::error file={spec},line=1::workspace manifest not found: {spec}")
                continue
            target_workspaces.append(ws_manifest)
    else:
        for manifest, data in parsed.items():
            if isinstance(data.get("workspace"), dict):
                target_workspaces.append(manifest)

    validated_workspaces = 0
    for ws_manifest in target_workspaces:
        ws_data = parsed.get(ws_manifest)
        if ws_data is None:
            ws_data, err = parse_toml_file(ws_manifest, repo_root)
            if err is not None or ws_data is None:
                if err is not None and err not in errors:
                    errors.append(err)
                continue

        validated_workspaces += 1
        rel_ws = ws_manifest.relative_to(repo_root).as_posix()
        ws_errors: list[str] = []

        workspace_tbl = ws_data.get("workspace")
        members: list[str] = []
        excludes: list[str] = []
        if isinstance(workspace_tbl, dict):
            raw_members = workspace_tbl.get("members", [])
            if isinstance(raw_members, list):
                members = [str(m) for m in raw_members]
            raw_excludes = workspace_tbl.get("exclude", [])
            if isinstance(raw_excludes, list):
                excludes = [str(e) for e in raw_excludes]

        member_manifests, expand_errors = expand_workspace_members(
            ws_manifest.parent,
            repo_root,
            members,
            excludes,
        )
        ws_errors.extend(expand_errors)

        pkg_owners: dict[str, str] = {}
        root_pkg = ws_data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        has_workspace_lints = (
            isinstance(workspace_tbl, dict) and isinstance(workspace_tbl.get("lints"), dict)
        )

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(repo_root).as_posix()
            member_data = parsed.get(member_manifest.resolve())
            if member_data is None:
                member_data, err = parse_toml_file(member_manifest, repo_root)
                if err is not None or member_data is None:
                    if err is not None and err not in errors:
                        ws_errors.append(err)
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                ws_errors.append(
                    f"::error file={rel_member},line=1::workspace member {rel_member} has no [package].name"
                )
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                ws_errors.append(
                    f"::error file={rel_member},line=1::duplicate workspace package name "
                    f"{pkg_name!r} in {pkg_owners[pkg_name]} and {rel_member}"
                )
            else:
                pkg_owners[pkg_name] = rel_member

            if has_workspace_lints and not isinstance(member_data.get("lints"), dict):
                ws_errors.append(
                    f"::error file={rel_member},line=1::missing_lints_inheritance: "
                    f"workspace member {rel_member} omits [lints] while {rel_ws} defines [workspace.lints]"
                )

        if check_lockfile:
            ws_errors.extend(validate_lockfile(ws_manifest.parent / "Cargo.lock", repo_root))

        if run_cargo_metadata and not ws_errors and not errors:
            meta_errors, _ = validate_cargo_metadata(
                ws_manifest,
                repo_root,
                locked=locked,
            )
            ws_errors.extend(meta_errors)

        errors.extend(ws_errors)

    return errors, len(manifests), validated_workspaces


def parse_workspace_args(raw_workspaces: list[str]) -> list[str]:
    """Flatten repeated or comma/whitespace-separated --workspace arguments."""
    result: list[str] = []
    for item in raw_workspaces:
        for token in re.split(r"[\s,]+", item.strip()):
            if token:
                result.append(token)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate Cargo.toml syntax/duplicate keys, workspace member existence, "
            "unique [package].name values, and cargo metadata --no-deps --format-version 1."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory to validate (default: current directory).",
    )
    parser.add_argument(
        "--workspace",
        action="append",
        default=[],
        help=(
            "Optional workspace Cargo.toml path or directory relative to --repo-root "
            "(repeatable or comma/space-separated). Defaults to all discovered workspaces."
        ),
    )
    parser.add_argument(
        "--locked",
        action="store_true",
        help="Pass --locked to `cargo metadata --no-deps --format-version 1`.",
    )
    parser.add_argument(
        "--check-lockfile",
        action="store_true",
        help="Also validate Cargo.lock TOML syntax and duplicate [[package]] entries.",
    )
    parser.add_argument(
        "--skip-cargo-metadata",
        action="store_true",
        help="Skip invoking `cargo metadata` (for unit tests or environments without Cargo).",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    workspaces = parse_workspace_args(args.workspace)

    errors, manifest_count, workspace_count = validate_repository(
        repo_root,
        workspaces=workspaces or None,
        run_cargo_metadata=not args.skip_cargo_metadata,
        locked=args.locked,
        check_lockfile=args.check_lockfile,
    )

    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(
            f"FAIL: {len(errors)} issue(s) found across {manifest_count} Cargo.toml "
            f"manifest(s) and {workspace_count} workspace(s).",
            file=sys.stderr,
        )
        return 1

    print(
        f"ok: validated {manifest_count} Cargo.toml manifest(s) across "
        f"{workspace_count} workspace(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
