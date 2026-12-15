#!/usr/bin/env python3
"""Dynamic Cargo dependency graph change detection for GitHub Actions and local parity.

Parses target `Cargo.toml` manifests with Python's stdlib `tomllib` (no Rust toolchain
required), resolves transitive local `path` dependencies (including `[dependencies]`,
`[dev-dependencies]`, `[build-dependencies]`, `[target.<cfg>.*dependencies]`,
`[workspace.dependencies]`, `[workspace].members`, and `[patch.*]` overrides), combines
them with optional extra non-Rust glob patterns, and checks whether any changed file
impacts the target graph.

Pipeline safety: defaults to `affected=true` on `workflow_dispatch`, `schedule`,
`workflow_call`, tag pushes (`refs/tags/*`), empty/all-zero base SHAs, or when git diff
base resolution fails (e.g., force-pushed PR base SHAs).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomllib

ZERO_SHA = "0" * 40
ALWAYS_AFFECTED_EVENTS = frozenset({"workflow_dispatch", "schedule", "workflow_call"})
DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")


@dataclass(frozen=True)
class DetectionResult:
    affected: bool
    reason: str
    watched_paths: list[str]
    matched_files: list[str]
    changed_files: list[str]


def normalize_rel_path(path: str) -> str:
    """Normalize a repo-relative path to POSIX forward slashes without leading './'."""
    normalized = path.strip().replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized.rstrip("/")


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    return data if isinstance(data, dict) else {}


def _find_enclosing_workspace(manifest_dir: Path, repo_root: Path) -> Path | None:
    """Walk upward from manifest_dir to repo_root to find the nearest enclosing workspace."""
    current = manifest_dir.resolve()
    root = repo_root.resolve()
    while _is_within(current, root):
        candidate = current / "Cargo.toml"
        if candidate.is_file():
            data = _load_toml(candidate)
            if isinstance(data.get("workspace"), dict):
                return candidate
        if current == root:
            break
        current = current.parent
    return None


def _iter_dependency_tables(manifest_data: dict[str, Any]) -> list[dict[str, Any]]:
    tables: list[dict[str, Any]] = []
    for section in DEP_SECTIONS:
        sec = manifest_data.get(section)
        if isinstance(sec, dict):
            tables.append(sec)

    target_table = manifest_data.get("target")
    if isinstance(target_table, dict):
        for target_cfg in target_table.values():
            if isinstance(target_cfg, dict):
                for section in DEP_SECTIONS:
                    sec = target_cfg.get(section)
                    if isinstance(sec, dict):
                        tables.append(sec)
    return tables


def _extract_patch_paths(manifest_data: dict[str, Any], base_dir: Path) -> dict[str, Path]:
    """Extract `{crate_name: resolved_manifest_path}` from `[patch.*]` tables."""
    patches: dict[str, Path] = {}
    patch_root = manifest_data.get("patch")
    if not isinstance(patch_root, dict):
        return patches
    for registry_table in patch_root.values():
        if not isinstance(registry_table, dict):
            continue
        for dep_key, spec in registry_table.items():
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                dep_name = spec.get("package", dep_key)
                patches[str(dep_name)] = (base_dir / spec["path"] / "Cargo.toml").resolve()
    return patches


def _expand_workspace_glob(ws_dir: Path, pattern: str) -> list[Path]:
    """Expand a Cargo workspace member/exclude path or glob relative to ``ws_dir``.

    Python 3.12's ``Path.glob`` raises ``IndexError`` / ``AttributeError`` /
    ``ValueError`` on self-referential patterns such as ``"."``, ``"./"``, or
    ``"./."`` (used by workspaces with ``members = ["."]``) and does not accept
    parent-directory prefixes like ``"../"``.
    """
    stripped = pattern.strip()
    if not stripped:
        return []
    cleaned = normalize_rel_path(stripped)
    if not cleaned or cleaned == ".":
        return [ws_dir]
    if not any(ch in cleaned for ch in ("*", "?", "[")):
        candidate = ws_dir / cleaned
        return [candidate] if candidate.exists() else []
    base = ws_dir
    parts = [part for part in cleaned.split("/") if part and part != "."]
    idx = 0
    while idx < len(parts) and not any(ch in parts[idx] for ch in ("*", "?", "[")):
        base = base / parts[idx]
        idx += 1
    if idx == len(parts):
        return [base] if base.exists() else []
    if not base.is_dir():
        return []
    rel_glob = "/".join(parts[idx:])
    return sorted(base.glob(rel_glob))


def _expand_workspace_members(
    workspace_manifest: Path,
    workspace_data: dict[str, Any],
    repo_root: Path,
) -> list[Path]:
    ws = workspace_data.get("workspace")
    if not isinstance(ws, dict):
        return []
    ws_dir = workspace_manifest.parent
    members = ws.get("members", [])
    excludes = ws.get("exclude", [])
    if not isinstance(members, list):
        return []

    excluded_dirs: set[Path] = set()
    if isinstance(excludes, list):
        for excl in excludes:
            if not isinstance(excl, str):
                continue
            for match in _expand_workspace_glob(ws_dir, excl):
                if match.is_dir():
                    excluded_dirs.add(match.resolve())

    member_manifests: list[Path] = []
    for pattern in members:
        if not isinstance(pattern, str):
            continue
        for match in _expand_workspace_glob(ws_dir, pattern):
            resolved_dir = match.resolve()
            if not resolved_dir.is_dir():
                continue
            if any(resolved_dir == ex or _is_within(resolved_dir, ex) for ex in excluded_dirs):
                continue
            member_manifest = resolved_dir / "Cargo.toml"
            if member_manifest.is_file() and _is_within(member_manifest, repo_root):
                member_manifests.append(member_manifest)
    return member_manifests


def resolve_cargo_watched_paths(
    repo_root: Path,
    target_manifests: list[str],
) -> list[str]:
    """Resolve all watched glob patterns for target Cargo manifests and transitive local deps."""
    root = repo_root.resolve()
    watched: set[str] = set()
    visited: set[Path] = set()
    queue: deque[Path] = deque()

    workspace_cache: dict[Path, dict[str, Any]] = {}

    def get_toml(path: Path) -> dict[str, Any]:
        if path not in workspace_cache:
            workspace_cache[path] = _load_toml(path)
        return workspace_cache[path]

    for raw_manifest in target_manifests:
        cleaned = normalize_rel_path(raw_manifest)
        if not cleaned:
            continue
        manifest_path = (root / cleaned).resolve()
        if not manifest_path.is_file():
            raise FileNotFoundError(
                f"Target Cargo manifest not found: {cleaned} (resolved: {manifest_path})"
            )
        if not _is_within(manifest_path, root):
            raise ValueError(f"Target Cargo manifest escapes repository root: {cleaned}")
        queue.append(manifest_path)

    while queue:
        manifest_path = queue.popleft()
        if manifest_path in visited:
            continue
        visited.add(manifest_path)

        manifest_dir = manifest_path.parent
        data = get_toml(manifest_path)
        has_package = isinstance(data.get("package"), dict)
        has_workspace = isinstance(data.get("workspace"), dict)

        if manifest_dir == root:
            watched.add("Cargo.toml")
            watched.add("Cargo.lock")
            if has_package:
                for sub in ("src/**", "tests/**", "benches/**", "examples/**", "build.rs"):
                    watched.add(sub)
        else:
            rel_dir = manifest_dir.relative_to(root).as_posix()
            if has_package:
                watched.add(f"{rel_dir}/**")
            else:
                watched.add(f"{rel_dir}/Cargo.toml")
                watched.add(f"{rel_dir}/Cargo.lock")

        if has_workspace:
            for member_manifest in _expand_workspace_members(manifest_path, data, root):
                if member_manifest not in visited:
                    queue.append(member_manifest)

        # Find enclosing workspace to watch its Cargo.toml/Cargo.lock and resolve workspace=true deps
        enclosing_ws = _find_enclosing_workspace(manifest_dir, root)
        ws_deps: dict[str, Any] = {}
        patch_paths = _extract_patch_paths(data, manifest_dir)

        if enclosing_ws is not None:
            ws_dir = enclosing_ws.parent
            ws_data = get_toml(enclosing_ws)
            ws_rel_dir = "" if ws_dir == root else f"{ws_dir.relative_to(root).as_posix()}/"
            watched.add(f"{ws_rel_dir}Cargo.toml")
            watched.add(f"{ws_rel_dir}Cargo.lock")

            ws_table = ws_data.get("workspace")
            if isinstance(ws_table, dict) and isinstance(ws_table.get("dependencies"), dict):
                ws_deps = ws_table["dependencies"]
            for name, patched_manifest in _extract_patch_paths(ws_data, ws_dir).items():
                patch_paths.setdefault(name, patched_manifest)

        # Always traverse local `[patch.*]` overrides declared on the manifest or enclosing
        # workspace so transitive Git/registry dependencies patched to local crates are watched.
        for patched_manifest in patch_paths.values():
            if (
                patched_manifest.is_file()
                and _is_within(patched_manifest, root)
                and patched_manifest not in visited
            ):
                queue.append(patched_manifest)

        # Traverse all dependency tables
        for dep_table in _iter_dependency_tables(data):
            for dep_key, dep_spec in dep_table.items():
                candidate_manifest: Path | None = None
                dep_name = dep_key

                if isinstance(dep_spec, dict):
                    if isinstance(dep_spec.get("package"), str):
                        dep_name = dep_spec["package"]
                    if isinstance(dep_spec.get("path"), str):
                        candidate_manifest = (
                            manifest_dir / dep_spec["path"] / "Cargo.toml"
                        ).resolve()
                    elif dep_spec.get("workspace") is True and enclosing_ws is not None:
                        ws_spec = ws_deps.get(dep_key) or ws_deps.get(dep_name)
                        if isinstance(ws_spec, dict) and isinstance(ws_spec.get("path"), str):
                            candidate_manifest = (
                                enclosing_ws.parent / ws_spec["path"] / "Cargo.toml"
                            ).resolve()

                if candidate_manifest is None and dep_name in patch_paths:
                    candidate_manifest = patch_paths[dep_name]

                if (
                    candidate_manifest is not None
                    and candidate_manifest.is_file()
                    and _is_within(candidate_manifest, root)
                    and candidate_manifest not in visited
                ):
                    queue.append(candidate_manifest)

    return sorted(watched)


def compile_glob_regex(pattern: str) -> re.Pattern[str]:
    """Translate a git/Actions-style glob pattern (supporting `**`, `*`, `?`) to a regex."""
    pat = normalize_rel_path(pattern)
    i = 0
    n = len(pat)
    regex_parts: list[str] = ["^"]

    while i < n:
        ch = pat[i]
        if ch == "*":
            if i + 1 < n and pat[i + 1] == "*":
                # Consume any consecutive '*'
                while i + 1 < n and pat[i + 1] == "*":
                    i += 1
                if i + 1 < n and pat[i + 1] == "/":
                    # '**/': matches zero or more directories
                    regex_parts.append("(?:.*/)?")
                    i += 1
                else:
                    # '**' at end or before non-slash: matches anything including '/'
                    regex_parts.append(".*")
            else:
                regex_parts.append("[^/]*")
        elif ch == "?":
            regex_parts.append("[^/]")
        else:
            regex_parts.append(re.escape(ch))
        i += 1

    regex_parts.append("$")
    return re.compile("".join(regex_parts))


def glob_match(rel_path: str, pattern: str) -> bool:
    """Return True if repo-relative POSIX path matches the glob pattern."""
    cleaned_path = normalize_rel_path(rel_path)
    if not cleaned_path:
        return False
    return compile_glob_regex(pattern).match(cleaned_path) is not None


def _run_git_diff(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    three_dot: bool,
) -> list[str] | None:
    sep = "..." if three_dot else ".."
    cmd = ["git", "diff", "--name-only", f"{base_ref}{sep}{head_ref}"]
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return [normalize_rel_path(line) for line in proc.stdout.splitlines() if line.strip()]


def get_changed_files(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    event_name: str,
) -> tuple[list[str] | None, str]:
    """Compute changed files using git diff. Returns (files_or_None, error_reason)."""
    base = base_ref.strip()
    head = head_ref.strip() or "HEAD"

    if not base or base == ZERO_SHA:
        return None, "fallback:empty-or-zero-base-sha"

    use_three_dot = event_name in {"pull_request", "pull_request_target"}
    files = _run_git_diff(repo_root, base, head, three_dot=use_three_dot)
    if files is None and use_three_dot:
        # Fallback to two-dot diff if merge-base is unavailable
        files = _run_git_diff(repo_root, base, head, three_dot=False)
    if files is None:
        return None, "fallback:diff-base-unavailable"
    return files, ""


def detect_changes(
    repo_root: Path,
    manifests: list[str],
    extra_paths: list[str],
    *,
    event_name: str = "",
    github_ref: str = "",
    base_ref: str = "",
    head_ref: str = "HEAD",
    changed_files: list[str] | None = None,
) -> DetectionResult:
    """Resolve Cargo dependency graph + extra globs and determine whether changes affect target."""
    cargo_paths = resolve_cargo_watched_paths(repo_root, manifests)
    cleaned_extras = [normalize_rel_path(p) for p in extra_paths if normalize_rel_path(p)]
    watched_paths = sorted(set(cargo_paths) | set(cleaned_extras))

    if event_name in ALWAYS_AFFECTED_EVENTS:
        return DetectionResult(
            affected=True,
            reason=f"event:{event_name}",
            watched_paths=watched_paths,
            matched_files=[],
            changed_files=[],
        )

    if github_ref.startswith("refs/tags/"):
        return DetectionResult(
            affected=True,
            reason="event:tag-push",
            watched_paths=watched_paths,
            matched_files=[],
            changed_files=[],
        )

    if changed_files is not None:
        files = [normalize_rel_path(f) for f in changed_files if normalize_rel_path(f)]
    else:
        files, err_reason = get_changed_files(repo_root, base_ref, head_ref, event_name)
        if files is None:
            return DetectionResult(
                affected=True,
                reason=err_reason,
                watched_paths=watched_paths,
                matched_files=[],
                changed_files=[],
            )

    compiled = [compile_glob_regex(pat) for pat in watched_paths]
    matched = [
        rel_file
        for rel_file in files
        if any(regex.match(rel_file) is not None for regex in compiled)
    ]

    if matched:
        return DetectionResult(
            affected=True,
            reason=f"matched:{len(matched)}",
            watched_paths=watched_paths,
            matched_files=matched,
            changed_files=files,
        )

    return DetectionResult(
        affected=False,
        reason="no-matches",
        watched_paths=watched_paths,
        matched_files=[],
        changed_files=files,
    )


def _split_multiline(values: list[str]) -> list[str]:
    items: list[str] = []
    for raw in values:
        for line in raw.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                items.append(stripped)
    return items


def _write_github_output(output_path: Path, result: DetectionResult) -> None:
    with output_path.open("a", encoding="utf-8") as fh:
        fh.write(f"affected={'true' if result.affected else 'false'}\n")
        fh.write(f"reason={result.reason}\n")
        fh.write(f"watched-paths={json.dumps(result.watched_paths)}\n")
        fh.write(f"matched-files={json.dumps(result.matched_files)}\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Detect whether git changes affect target Cargo crates (including "
            "transitive local path dependencies) or extra non-Rust glob patterns."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Repository root directory (default: current working directory).",
    )
    parser.add_argument(
        "--manifest",
        action="append",
        default=[],
        help="Target Cargo.toml path relative to repo root (repeatable or newline-separated).",
    )
    parser.add_argument(
        "--extra-path",
        action="append",
        default=[],
        help="Extra non-Rust glob pattern relative to repo root (repeatable or newline-separated).",
    )
    parser.add_argument(
        "--base-ref",
        default="",
        help="Base git SHA or ref for diff comparison.",
    )
    parser.add_argument(
        "--head-ref",
        default="HEAD",
        help="Head git SHA or ref for diff comparison (default: HEAD).",
    )
    parser.add_argument(
        "--event-name",
        default="",
        help="GitHub Actions event name (e.g. pull_request, push, workflow_dispatch, schedule).",
    )
    parser.add_argument(
        "--github-ref",
        default="",
        help="GitHub ref (e.g. refs/tags/v1.0.0).",
    )
    parser.add_argument(
        "--changed-file",
        action="append",
        default=None,
        help="Explicit changed file path(s) for local simulation instead of running git diff.",
    )
    parser.add_argument(
        "--list-watched",
        action="store_true",
        help="Print resolved watched paths and exit without running git diff.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Print machine-readable JSON output.",
    )
    parser.add_argument(
        "--github-output",
        type=Path,
        default=None,
        help="Optional path to $GITHUB_OUTPUT file for writing action outputs.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    manifests = _split_multiline(args.manifest)
    extra_paths = _split_multiline(args.extra_path)

    if args.list_watched:
        cargo_paths = resolve_cargo_watched_paths(repo_root, manifests)
        cleaned_extras = [normalize_rel_path(p) for p in extra_paths if normalize_rel_path(p)]
        watched = sorted(set(cargo_paths) | set(cleaned_extras))
        if args.json_output:
            print(json.dumps({"watched_paths": watched}, indent=2))
        else:
            for path in watched:
                print(path)
        return 0

    changed_files = _split_multiline(args.changed_file) if args.changed_file is not None else None
    result = detect_changes(
        repo_root=repo_root,
        manifests=manifests,
        extra_paths=extra_paths,
        event_name=args.event_name,
        github_ref=args.github_ref,
        base_ref=args.base_ref,
        head_ref=args.head_ref,
        changed_files=changed_files,
    )

    if args.github_output is not None:
        _write_github_output(args.github_output, result)

    if args.json_output:
        print(
            json.dumps(
                {
                    "affected": result.affected,
                    "reason": result.reason,
                    "watched_paths": result.watched_paths,
                    "matched_files": result.matched_files,
                    "changed_files_count": len(result.changed_files),
                },
                indent=2,
            )
        )
    else:
        print(f"affected={'true' if result.affected else 'false'} (reason={result.reason})")
        print(f"watched_paths ({len(result.watched_paths)}):")
        for pat in result.watched_paths:
            print(f"  - {pat}")
        if result.matched_files:
            print(f"matched_files ({len(result.matched_files)}):")
            for mf in result.matched_files:
                print(f"  - {mf}")

    if os.environ.get("GITHUB_STEP_SUMMARY"):
        summary_path = Path(os.environ["GITHUB_STEP_SUMMARY"])
        with summary_path.open("a", encoding="utf-8") as fh:
            fh.write("### Cargo Affected Changes\n\n")
            fh.write(f"- **Affected:** `{str(result.affected).lower()}`\n")
            fh.write(f"- **Reason:** `{result.reason}`\n")
            fh.write(f"- **Watched paths:** {len(result.watched_paths)}\n")
            fh.write(f"- **Matched files:** {len(result.matched_files)}\n\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
