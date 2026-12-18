#!/usr/bin/env python3
"""Centralized GitHub Actions workflow validator for Arkhe repositories.

Validates:
1. Non-empty YAML workflow files under `.github/workflows/`.
2. Valid YAML syntax without duplicate mapping keys.
3. Existence of `working-directory` targets (including static matrix values).
4. Existence and non-emptiness of local script paths invoked in `run:` steps.
5. Path-filter integrity: nonexistent watched path prefixes, `push`/`pull_request`
   parity for fixture globs, and transitive local Cargo `path` dependencies.
6. `actionlint` (with `shellcheck`) diagnostics.

Supports per-repository baseline files for pre-existing unrelated warnings while
enforcing strict mode (no baseline exemptions) on `--strict-files`.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11 fallback
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ImportError:  # pragma: no cover
        tomllib = None  # type: ignore[assignment]

try:
    import yaml
except ImportError as exc:  # pragma: no cover - runtime dependency check
    print(
        "ERROR: PyYAML is required to run validate_workflows.py. "
        "Install it with: python3 -m pip install pyyaml",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


WORKFLOW_SUFFIXES = (".yml", ".yaml")
NON_BASELINABLE_RULES = frozenset({"yaml-syntax", "empty-workflow", "duplicate-key"})
INTERPRETERS = {"python", "python3", "bash", "sh", "node"}
INLINE_CODE_FLAGS = {"-c", "-m", "-e", "--eval", "-p", "--print", "-u"}
SCRIPT_SUFFIXES = (".py", ".sh", ".mjs", ".cjs", ".js")
GENERATED_PREFIXES = (
    "node_modules/",
    "target/",
    "dist/",
    "build/",
    ".ptbr-guard-tools/",
    ".workflow-guard-tools/",
    ".venv/",
    "venv/",
    "artifacts/",
    "reports/",
)
MATRIX_EXPR_RE = re.compile(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$")
ACTIONLINT_LINE_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+):(?P<col>\d+):\s*(?P<msg>.+?)\s*\[(?P<kind>[^\]]+)\]\s*$"
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
CARGO_SKIP_DIRS = {
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "archive",
    ".lake",
    "dist",
    "build",
    ".workflow-guard-tools",
    ".ptbr-guard-tools",
}
FIXTURE_PATH_TOKENS = (
    "golden",
    "fixture",
    "fixtures",
    "vectors",
    "testdata",
    "test-data",
    "snapshots",
)
INDIRECT_RUST_MARKERS = (
    "wasm-pack",
    "build:wasm",
    "build_verifier",
    "ensure:wasm",
    "ensure-wasm",
    "maturin",
    "kani",
)
CARGO_BUILD_SUBCOMMANDS = {
    "build",
    "check",
    "test",
    "clippy",
    "run",
    "nextest",
    "bench",
    "doc",
    "kani",
}
RUNTIME_DIR_ACTIONS = {
    "actions/checkout",
    "actions/download-artifact",
}
NON_SUPPRESSIBLE_RULES = {
    "yaml-syntax",
    "empty-workflow",
    "duplicate-key",
}
NON_SUPPRESSIBLE_SHELLCHECK_CODES_RE = re.compile(r"\b(?:SC1009|SC1072|SC1073)\b")


@dataclass(frozen=True)
class CargoGraph:
    direct_deps: dict[str, set[str]]
    transitive_deps: dict[str, set[str]]
    name_to_dirs: dict[str, set[str]]


def load_cargo_graph(repo_root: Path) -> CargoGraph:
    """Parse Cargo.toml manifests and resolve transitive local path dependencies."""
    if tomllib is None:
        return CargoGraph(direct_deps={}, transitive_deps={}, name_to_dirs={})

    resolved_root = repo_root.resolve()
    parsed: dict[str, dict[str, Any]] = {}
    workspaces: dict[str, dict[str, str]] = {}

    for manifest in sorted(repo_root.rglob("Cargo.toml")):
        rel_parts = manifest.relative_to(repo_root).parts
        if any(part in CARGO_SKIP_DIRS for part in rel_parts):
            continue
        try:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        if not isinstance(data, dict):
            continue

        rel_dir = manifest.parent.relative_to(repo_root).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        parsed[rel_dir] = data

        ws = data.get("workspace")
        if isinstance(ws, dict):
            ws_deps: dict[str, str] = {}
            raw_ws_deps = ws.get("dependencies")
            if isinstance(raw_ws_deps, dict):
                for dep_name, spec in raw_ws_deps.items():
                    if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                        target = (manifest.parent / spec["path"]).resolve()
                        if target.is_dir():
                            try:
                                t_rel = target.relative_to(resolved_root).as_posix()
                                if t_rel == ".":
                                    t_rel = ""
                                ws_deps[dep_name] = t_rel
                            except ValueError:
                                pass
            workspaces[rel_dir] = ws_deps

    def find_workspace_deps(crate_dir: str) -> dict[str, str]:
        cur = Path(crate_dir) if crate_dir else Path("")
        while True:
            key = cur.as_posix()
            if key == ".":
                key = ""
            if key in workspaces:
                return workspaces[key]
            if not key:
                break
            cur = cur.parent
        return {}

    direct_deps: dict[str, set[str]] = {}
    name_to_dirs: dict[str, set[str]] = {}

    for rel_dir, data in parsed.items():
        pkg = data.get("package")
        if not isinstance(pkg, dict):
            continue
        pkg_name = pkg.get("name")
        if isinstance(pkg_name, str) and pkg_name:
            name_to_dirs.setdefault(pkg_name, set()).add(rel_dir)

        ws_deps = find_workspace_deps(rel_dir)
        deps: set[str] = set()
        dep_tables: list[dict[str, Any]] = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            tbl = data.get(section)
            if isinstance(tbl, dict):
                dep_tables.append(tbl)
        target_map = data.get("target")
        if isinstance(target_map, dict):
            for target_cfg in target_map.values():
                if not isinstance(target_cfg, dict):
                    continue
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    tbl = target_cfg.get(section)
                    if isinstance(tbl, dict):
                        dep_tables.append(tbl)

        base_dir = repo_root / rel_dir if rel_dir else repo_root
        for tbl in dep_tables:
            for dep_name, spec in tbl.items():
                if not isinstance(spec, dict):
                    continue
                if isinstance(spec.get("path"), str):
                    target = (base_dir / spec["path"]).resolve()
                    if target.is_dir():
                        try:
                            t_rel = target.relative_to(resolved_root).as_posix()
                            if t_rel == ".":
                                t_rel = ""
                            if t_rel != rel_dir:
                                deps.add(t_rel)
                        except ValueError:
                            pass
                elif spec.get("workspace") is True:
                    ws_key = (
                        spec.get("package") if isinstance(spec.get("package"), str) else dep_name
                    )
                    ws_target = ws_deps.get(ws_key)
                    if ws_target is not None and ws_target != rel_dir:
                        deps.add(ws_target)

        direct_deps[rel_dir] = deps

    transitive_deps: dict[str, set[str]] = {}
    for crate_dir in direct_deps:
        visited: set[str] = set()
        stack = list(direct_deps[crate_dir])
        while stack:
            dep = stack.pop()
            if dep in visited or dep == crate_dir:
                continue
            visited.add(dep)
            for nxt in direct_deps.get(dep, ()):
                if nxt not in visited:
                    stack.append(nxt)
        transitive_deps[crate_dir] = visited

    return CargoGraph(
        direct_deps=direct_deps,
        transitive_deps=transitive_deps,
        name_to_dirs=name_to_dirs,
    )


def _strip_dot_slash(pattern: str) -> str:
    cleaned = pattern.strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _static_glob_prefix(pattern: str) -> str:
    parts = _strip_dot_slash(pattern).split("/")
    static_parts: list[str] = []
    for part in parts:
        if not part or any(ch in part for ch in "*?[]"):
            break
        static_parts.append(part)
    return "/".join(static_parts)


def _is_fixture_glob(pattern: str) -> bool:
    if pattern.startswith("!"):
        return False
    normalized = _strip_dot_slash(pattern).lower()
    parts = [p for p in re.split(r"[/._-]+", normalized) if p and p not in {"*", "**"}]
    return any(tok in parts for tok in FIXTURE_PATH_TOKENS)


def _crate_dir_covered_by_pattern(crate_dir: str, pattern: str) -> bool:
    if pattern.startswith("!"):
        return False
    norm_pat = _strip_dot_slash(pattern)
    if norm_pat == "**":
        return True
    if norm_pat.endswith("/**"):
        prefix = norm_pat[:-3].rstrip("/")
        return crate_dir == prefix or crate_dir.startswith(prefix + "/")
    if fnmatch.fnmatch(crate_dir, norm_pat):
        return True
    if fnmatch.fnmatch(f"{crate_dir}/Cargo.toml", norm_pat):
        return True
    return False


def _crate_dir_covered(crate_dir: str, patterns: list[str]) -> bool:
    return any(_crate_dir_covered_by_pattern(crate_dir, p) for p in patterns)


def _inspect_workflow_cargo_usage(
    data: dict[str, Any],
    cargo_graph: CargoGraph,
) -> tuple[bool, bool, set[str]]:
    """Return (uses_cargo_or_rust, explicit_packages_only, explicit_crate_dirs)."""
    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return False, False, set()

    uses_rust = False
    has_unscoped_or_indirect = False
    explicit_crate_dirs: set[str] = set()

    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            uses_val = step.get("uses")
            if isinstance(uses_val, str):
                lower_uses = uses_val.lower()
                if any(
                    marker in lower_uses
                    for marker in ("rust-toolchain", "setup-rust", "kani-github-action")
                ):
                    uses_rust = True
                if "kani-github-action" in lower_uses:
                    has_unscoped_or_indirect = True

            run_block = step.get("run")
            if not isinstance(run_block, str):
                continue
            if any(marker in run_block for marker in INDIRECT_RUST_MARKERS):
                uses_rust = True
                has_unscoped_or_indirect = True

            for logical_line in join_continuations(run_block):
                for segment in split_shell_segments(logical_line):
                    try:
                        tokens = shlex.split(segment, comments=True)
                    except ValueError:
                        if "cargo " in segment:
                            uses_rust = True
                            has_unscoped_or_indirect = True
                        continue
                    idx = 0
                    while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
                        idx += 1
                    tokens = tokens[idx:]
                    if not tokens or tokens[0] != "cargo":
                        continue

                    uses_rust = True
                    # Skip optional +toolchain specifier
                    sub_idx = 1
                    if sub_idx < len(tokens) and tokens[sub_idx].startswith("+"):
                        sub_idx += 1
                    if sub_idx >= len(tokens):
                        continue
                    subcmd = tokens[sub_idx]
                    if subcmd not in CARGO_BUILD_SUBCOMMANDS:
                        continue

                    cmd_pkgs: list[str] = []
                    has_workspace_flag = False
                    i = sub_idx + 1
                    while i < len(tokens):
                        tok = tokens[i]
                        if tok == "--":
                            break
                        if tok in {"-p", "--package"} and i + 1 < len(tokens):
                            cmd_pkgs.append(tokens[i + 1])
                            i += 2
                            continue
                        if tok.startswith("--package="):
                            cmd_pkgs.append(tok.split("=", 1)[1])
                        elif tok in {"--workspace", "--all"}:
                            has_workspace_flag = True
                        i += 1

                    if has_workspace_flag or not cmd_pkgs:
                        has_unscoped_or_indirect = True
                    else:
                        for pkg in cmd_pkgs:
                            explicit_crate_dirs.update(cargo_graph.name_to_dirs.get(pkg, ()))

    explicit_only = uses_rust and not has_unscoped_or_indirect and bool(explicit_crate_dirs)
    return uses_rust, explicit_only, explicit_crate_dirs


def validate_path_filters(
    repo_root: Path,
    rel_file: str,
    data: dict[str, Any],
    cargo_graph: CargoGraph,
) -> list[Finding]:
    """Validate workflow push/pull_request path filters against the repo and Cargo graph."""
    findings: list[Finding] = []
    on_block = data.get("on") if "on" in data else data.get(True)
    if not isinstance(on_block, dict):
        return findings

    trigger_paths: dict[str, list[str]] = {}
    for trigger in ("push", "pull_request"):
        cfg = on_block.get(trigger)
        if isinstance(cfg, dict) and isinstance(cfg.get("paths"), list):
            paths = [p for p in cfg["paths"] if isinstance(p, str)]
            if paths:
                trigger_paths[trigger] = paths

    if not trigger_paths:
        return findings

    # 1. Reject nonexistent watched path prefixes (excluding .github/ and root dotfiles).
    for trigger, paths in trigger_paths.items():
        for pattern in paths:
            if pattern.startswith("!"):
                continue
            prefix = _static_glob_prefix(pattern)
            if not prefix:
                continue
            if prefix == ".github" or prefix.startswith(".github/") or prefix.startswith("."):
                continue
            if not (repo_root / prefix).exists():
                findings.append(
                    Finding(
                        file=rel_file,
                        rule="nonexistent-watched-path",
                        message=(
                            f"Trigger '{trigger}.paths' watches nonexistent path "
                            f"'{pattern}' (missing '{prefix}')."
                        ),
                    )
                )

    # 2. Verify push.paths and pull_request.paths parity for fixture globs.
    if "push" in trigger_paths and "pull_request" in trigger_paths:
        push_fixtures = {p for p in trigger_paths["push"] if _is_fixture_glob(p)}
        pr_fixtures = {p for p in trigger_paths["pull_request"] if _is_fixture_glob(p)}
        for missing_in_pr in sorted(push_fixtures - pr_fixtures):
            findings.append(
                Finding(
                    file=rel_file,
                    rule="fixture-path-parity",
                    message=(
                        f"Fixture path '{missing_in_pr}' is watched in 'push.paths' "
                        f"but missing from 'pull_request.paths'."
                    ),
                )
            )
        for missing_in_push in sorted(pr_fixtures - push_fixtures):
            findings.append(
                Finding(
                    file=rel_file,
                    rule="fixture-path-parity",
                    message=(
                        f"Fixture path '{missing_in_push}' is watched in 'pull_request.paths' "
                        f"but missing from 'push.paths'."
                    ),
                )
            )

    # 3. Verify transitive local Cargo path dependencies for Cargo-invoking workflows.
    uses_rust, explicit_only, explicit_crate_dirs = _inspect_workflow_cargo_usage(data, cargo_graph)
    if not uses_rust or not cargo_graph.direct_deps:
        return findings

    for trigger, paths in trigger_paths.items():
        covered_crates = {
            crate_dir
            for crate_dir in cargo_graph.direct_deps
            if crate_dir and _crate_dir_covered(crate_dir, paths)
        }
        if not covered_crates:
            continue

        checked_crates = covered_crates & explicit_crate_dirs if explicit_only else covered_crates
        missing_by_dep: dict[str, list[str]] = {}
        for crate_dir in sorted(checked_crates):
            for dep_dir in sorted(cargo_graph.transitive_deps.get(crate_dir, ())):
                if not dep_dir:
                    continue
                if not _crate_dir_covered(dep_dir, paths):
                    missing_by_dep.setdefault(dep_dir, []).append(crate_dir)

        for dep_dir, dependents in sorted(missing_by_dep.items()):
            dep_list = ", ".join(dependents)
            findings.append(
                Finding(
                    file=rel_file,
                    rule="missing-cargo-path-dependency",
                    message=(
                        f"Trigger '{trigger}.paths' omits local Cargo dependency "
                        f"'{dep_dir}/**' (required by {dep_list})."
                    ),
                )
            )

    return findings


NONEXISTENT_PATH_FINDING_RE = re.compile(
    r"^Trigger '(push|pull_request)\.paths' watches nonexistent path '([^']+)'"
)
MISSING_CARGO_DEP_FINDING_RE = re.compile(
    r"^Trigger '(push|pull_request)\.paths' omits local Cargo dependency '([^']+)'"
)
TOP_LEVEL_ON_RE = re.compile(r"""^["']?on["']?\s*:\s*(?:#.*)?$""")
TRIGGER_KEY_RE = re.compile(r"^(\s*)(push|pull_request)\s*:\s*(?:#.*)?$")
PATHS_KEY_RE = re.compile(r"^(\s*)paths\s*:\s*(?:#.*)?$")
YAML_LIST_ITEM_RE = re.compile(r"^(\s*)-\s+(.*)$")


def _parse_yaml_list_item(line: str) -> str | None:
    try:
        parsed = yaml.safe_load(line.strip())
    except yaml.YAMLError:
        return None
    if isinstance(parsed, list) and len(parsed) == 1 and isinstance(parsed[0], str):
        return parsed[0]
    return None


def _detect_quote_char(item_lines: list[str]) -> str:
    single_count = 0
    double_count = 0
    for line in item_lines:
        match = YAML_LIST_ITEM_RE.match(line)
        if not match:
            continue
        val = match.group(2).lstrip()
        if val.startswith("'"):
            single_count += 1
        elif val.startswith('"'):
            double_count += 1
    return "'" if single_count > double_count else '"'


def _patch_paths_blocks(
    text: str,
    removals: dict[str, set[str]],
    additions: dict[str, set[str]],
) -> str:
    newline = "\r\n" if "\r\n" in text else "\n"
    had_trailing_newline = text.endswith("\n")
    lines = text.splitlines()

    # Locate top-level `on:` block.
    on_start: int | None = None
    for idx, line in enumerate(lines):
        if TOP_LEVEL_ON_RE.match(line):
            on_start = idx
            break
    if on_start is None:
        return text

    on_end = len(lines)
    for idx in range(on_start + 1, len(lines)):
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            continue
        if len(lines[idx]) - len(lines[idx].lstrip(" ")) == 0:
            on_end = idx
            break

    edits: list[tuple[int, int, list[str]]] = []
    idx = on_start + 1
    while idx < on_end:
        t_match = TRIGGER_KEY_RE.match(lines[idx])
        if not t_match:
            idx += 1
            continue
        trigger_indent = len(t_match.group(1))
        trigger_name = t_match.group(2)

        # Determine end of this trigger block.
        trig_end = on_end
        for k in range(idx + 1, on_end):
            stripped = lines[k].strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(lines[k]) - len(lines[k].lstrip(" "))
            if indent <= trigger_indent:
                trig_end = k
                break

        trigger_removals = removals.get(trigger_name, set())
        trigger_additions = additions.get(trigger_name, set())
        if trigger_removals or trigger_additions:
            for k in range(idx + 1, trig_end):
                p_match = PATHS_KEY_RE.match(lines[k])
                if not p_match:
                    continue
                paths_indent = len(p_match.group(1))
                if paths_indent <= trigger_indent:
                    continue

                item_indices: list[int] = []
                for m in range(k + 1, trig_end):
                    stripped = lines[m].strip()
                    if not stripped or stripped.startswith("#"):
                        continue
                    item_match = YAML_LIST_ITEM_RE.match(lines[m])
                    if item_match and len(item_match.group(1)) >= paths_indent:
                        item_indices.append(m)
                    else:
                        break

                block_start = k + 1
                block_end = (item_indices[-1] + 1) if item_indices else block_start
                existing_item_lines = [lines[m] for m in item_indices]

                item_indent = " " * (paths_indent + 2)
                if existing_item_lines:
                    first_item_match = YAML_LIST_ITEM_RE.match(existing_item_lines[0])
                    if first_item_match:
                        item_indent = first_item_match.group(1)
                quote_char = _detect_quote_char(existing_item_lines)

                new_block: list[str] = []
                remaining_values: set[str] = set()
                for m in range(block_start, block_end):
                    line = lines[m]
                    if m in item_indices:
                        val = _parse_yaml_list_item(line)
                        if val is not None and val in trigger_removals:
                            continue
                        if val is not None:
                            remaining_values.add(val)
                    new_block.append(line)

                for glob in sorted(trigger_additions - remaining_values):
                    new_block.append(f"{item_indent}- {quote_char}{glob}{quote_char}")

                edits.append((block_start, block_end, new_block))
                break

        idx = trig_end

    if not edits:
        return text

    new_lines = list(lines)
    for start, end, replacement in reversed(edits):
        new_lines[start:end] = replacement

    result = newline.join(new_lines)
    if had_trailing_newline:
        result += newline
    return result


def fix_workflow_path_filters(
    repo_root: Path,
    wf_path: Path,
    cargo_graph: CargoGraph | None = None,
) -> bool:
    """Remove nonexistent watched paths and add missing local Cargo path dependencies."""
    raw_bytes = wf_path.read_bytes()
    if len(raw_bytes) == 0:
        return False
    try:
        original_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not original_text.strip():
        return False

    loader = DuplicateKeySafeLoader(original_text)
    try:
        data = loader.get_single_data()
    except yaml.YAMLError:
        return False
    finally:
        loader.dispose()

    if not isinstance(data, dict) or loader.duplicate_keys:
        return False

    if cargo_graph is None:
        cargo_graph = load_cargo_graph(repo_root)

    rel_file = wf_path.relative_to(repo_root).as_posix()
    findings = validate_path_filters(repo_root, rel_file, data, cargo_graph)

    removals: dict[str, set[str]] = {}
    additions: dict[str, set[str]] = {}
    for finding in findings:
        if finding.rule == "nonexistent-watched-path":
            match = NONEXISTENT_PATH_FINDING_RE.match(finding.message)
            if match:
                removals.setdefault(match.group(1), set()).add(match.group(2))
        elif finding.rule == "missing-cargo-path-dependency":
            match = MISSING_CARGO_DEP_FINDING_RE.match(finding.message)
            if match:
                additions.setdefault(match.group(1), set()).add(match.group(2))

    if not removals and not additions:
        return False

    patched_text = _patch_paths_blocks(original_text, removals, additions)
    if patched_text == original_text:
        return False

    # Re-parse with DuplicateKeySafeLoader to guarantee valid YAML before writing.
    verify_loader = DuplicateKeySafeLoader(patched_text)
    try:
        reparsed = verify_loader.get_single_data()
    except yaml.YAMLError as exc:
        raise ValueError(f"Patched YAML for '{rel_file}' failed to parse: {exc}") from exc
    finally:
        verify_loader.dispose()

    if not isinstance(reparsed, dict) or verify_loader.duplicate_keys:
        raise ValueError(f"Patched YAML for '{rel_file}' is invalid or introduced duplicate keys.")

    wf_path.write_text(patched_text, encoding="utf-8")
    return True


@dataclass(frozen=True)
class Finding:
    file: str
    rule: str
    message: str
    line: int = 1
    column: int = 1

    def fingerprint(self) -> str:
        return f"{self.file}|{self.rule}|{self.message}"


class DuplicateKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that records duplicate keys in mappings."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.duplicate_keys: list[tuple[int, int, str]] = []


def _construct_mapping_with_dupes(
    loader: DuplicateKeySafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            line = key_node.start_mark.line + 1
            col = key_node.start_mark.column + 1
            loader.duplicate_keys.append((line, col, str(key)))
        value = loader.construct_object(value_node, deep=deep)
        mapping[key] = value
    return mapping


DuplicateKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_with_dupes,
)


def parse_bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y", "on"}:
        return True
    if normalized in {"0", "false", "no", "n", "off"}:
        return False
    raise argparse.ArgumentTypeError(f"Invalid boolean value: {value!r}")


def is_dynamic(value: str) -> bool:
    return "${{" in value or "$" in value or "*" in value or "?" in value or "[" in value


def resolve_working_directories(
    raw_wd: str | None,
    matrix: dict[str, Any] | None,
) -> tuple[list[str], bool]:
    """Return (resolved_dirs, is_resolvable).

    Empty list with is_resolvable=True means repo root.
    """
    if raw_wd is None:
        return [""], True
    wd = raw_wd.strip()
    if not wd:
        return [""], True
    if not is_dynamic(wd):
        return [wd], True

    match = MATRIX_EXPR_RE.match(wd)
    if match and isinstance(matrix, dict):
        key = match.group(1)
        values = matrix.get(key)
        if isinstance(values, list) and all(isinstance(v, str) for v in values):
            return [v.strip() for v in values if v.strip()], True
    return [], False


def _normalize_rel_dir(raw_path: str) -> str:
    cleaned = _strip_dot_slash(raw_path).rstrip("/")
    if not cleaned or cleaned == ".":
        return ""
    return Path(cleaned).as_posix().rstrip("/")


def _extract_step_runtime_dirs(
    step: dict[str, Any],
    matrix: dict[str, Any] | None,
) -> set[str]:
    uses = step.get("uses")
    if not isinstance(uses, str):
        return set()
    action_ref = uses.split("@", 1)[0].strip()
    if action_ref not in RUNTIME_DIR_ACTIONS:
        return set()
    step_with = step.get("with")
    if not isinstance(step_with, dict):
        return set()
    raw_path = step_with.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return set()
    dirs, resolvable = resolve_working_directories(raw_path, matrix)
    if not resolvable:
        return set()
    runtime_dirs: set[str] = set()
    for d in dirs:
        norm = _normalize_rel_dir(d)
        if norm and not norm.startswith("../"):
            runtime_dirs.add(norm)
    return runtime_dirs


def _is_under_runtime_dir(rel_path: str, runtime_dirs: set[str]) -> bool:
    if not runtime_dirs:
        return False
    norm = _normalize_rel_dir(rel_path)
    if not norm:
        return False
    return any(norm == rd or norm.startswith(rd + "/") for rd in runtime_dirs)


def is_non_suppressible(finding: Finding) -> bool:
    if finding.rule in NON_SUPPRESSIBLE_RULES:
        return True
    if finding.rule == "actionlint:shellcheck" and NON_SUPPRESSIBLE_SHELLCHECK_CODES_RE.search(
        finding.message
    ):
        return True
    return False


def join_continuations(script: str) -> list[str]:
    """Join backslash-continued lines in a shell script."""
    lines: list[str] = []
    buf = ""
    for raw_line in script.splitlines():
        stripped = raw_line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf += stripped[:-1] + " "
        else:
            buf += raw_line
            lines.append(buf)
            buf = ""
    if buf:
        lines.append(buf)
    return lines


def split_shell_segments(line: str) -> list[str]:
    """Split a shell line on simple command separators (&&, ||, ;, |)."""
    # Strip inline comments only outside quotes using shlex fallback
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    return [seg.strip() for seg in re.split(r"\s*(?:&&|\|\||;|\|)\s*", stripped) if seg.strip()]


def should_skip_script_candidate(candidate: str) -> bool:
    if not candidate:
        return True
    if is_dynamic(candidate):
        return True
    if candidate.startswith(("/", "-", "~", "http://", "https://")):
        return True
    cleaned = candidate[2:] if candidate.startswith("./") else candidate
    if cleaned.startswith("../"):
        return True
    if any(cleaned.startswith(prefix) or f"/{prefix}" in cleaned for prefix in GENERATED_PREFIXES):
        return True
    return False


def extract_script_candidates(run_block: str) -> list[tuple[str | None, str]]:
    """Extract (local_cd, script_path) pairs from a step `run:` block."""
    results: list[tuple[str | None, str]] = []
    current_cd: str | None = None

    for logical_line in join_continuations(run_block):
        for segment in split_shell_segments(logical_line):
            try:
                tokens = shlex.split(segment, comments=True)
            except ValueError:
                continue
            if not tokens:
                continue

            # Strip leading environment variable assignments (e.g. FOO=1 python3 ...)
            idx = 0
            while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
                idx += 1
            tokens = tokens[idx:]
            if not tokens:
                continue

            cmd = tokens[0]
            if cmd == "cd" and len(tokens) >= 2:
                target = tokens[1]
                if not is_dynamic(target) and not target.startswith(("-", "/", "~")):
                    current_cd = target
                else:
                    current_cd = None
                continue

            if cmd in INTERPRETERS:
                i = 1
                skip_inline = False
                while i < len(tokens):
                    tok = tokens[i]
                    if tok in INLINE_CODE_FLAGS:
                        skip_inline = True
                        break
                    if tok.startswith("-"):
                        i += 1
                        continue
                    if tok.endswith(SCRIPT_SUFFIXES) and not should_skip_script_candidate(tok):
                        results.append((current_cd, tok))
                    break
                if skip_inline:
                    continue
            elif cmd.startswith("./") and cmd.endswith(SCRIPT_SUFFIXES):
                if not should_skip_script_candidate(cmd):
                    results.append((current_cd, cmd))

    return results


def extract_checkout_path(step: dict[str, Any]) -> str | None:
    """Return the normalized static relative `with.path` for an `actions/checkout` step."""
    if not isinstance(step, dict):
        return None
    uses = step.get("uses")
    if not isinstance(uses, str):
        return None
    uses_name = uses.strip().lower().split("@", 1)[0]
    if uses_name != "actions/checkout":
        return None
    with_block = step.get("with")
    if not isinstance(with_block, dict):
        return None
    raw_path = with_block.get("path")
    if not isinstance(raw_path, str):
        return None
    stripped = raw_path.strip()
    if not stripped or is_dynamic(stripped) or stripped.startswith(("/", "~")):
        return None

    normalized = _strip_dot_slash(stripped.replace("\\", "/")).rstrip("/")
    if not normalized or normalized == ".":
        return None
    parts = [part for part in normalized.split("/") if part and part != "."]
    if not parts or any(part == ".." for part in parts):
        return None
    return "/".join(parts)


def _is_under_checkout_path(rel_path: str, checkout_paths: set[str]) -> bool:
    if not checkout_paths:
        return False
    norm = _strip_dot_slash(rel_path.replace("\\", "/")).rstrip("/")
    if not norm:
        return False
    return any(norm == prefix or norm.startswith(prefix + "/") for prefix in checkout_paths)


def validate_workflow_file(
    repo_root: Path,
    wf_path: Path,
    cargo_graph: CargoGraph | None = None,
) -> list[Finding]:
    rel_file = wf_path.relative_to(repo_root).as_posix()
    findings: list[Finding] = []

    raw_bytes = wf_path.read_bytes()
    if len(raw_bytes) == 0 or not raw_bytes.decode("utf-8", errors="replace").strip():
        findings.append(
            Finding(
                file=rel_file,
                rule="empty-workflow",
                message="Workflow file is empty (0 bytes or whitespace-only).",
            )
        )
        return findings

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message=f"Workflow file is not valid UTF-8: {exc}",
            )
        )
        return findings

    loader = DuplicateKeySafeLoader(text)
    try:
        data = loader.get_single_data()
    except yaml.YAMLError as exc:
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message=f"Failed to parse YAML: {exc}",
            )
        )
        return findings
    finally:
        loader.dispose()

    for line, col, key in loader.duplicate_keys:
        findings.append(
            Finding(
                file=rel_file,
                rule="duplicate-key",
                message=f"Duplicate YAML mapping key '{key}'.",
                line=line,
                column=col,
            )
        )

    if not isinstance(data, dict):
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message="Top-level workflow YAML must be a mapping.",
            )
        )
        return findings

    wf_default_wd: str | None = None
    wf_defaults = data.get("defaults")
    if isinstance(wf_defaults, dict):
        wf_run = wf_defaults.get("run")
        if isinstance(wf_run, dict) and isinstance(wf_run.get("working-directory"), str):
            wf_default_wd = wf_run["working-directory"]
            dirs, resolvable = resolve_working_directories(wf_default_wd, None)
            if resolvable:
                for d in dirs:
                    if d and not (repo_root / d).is_dir():
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="missing-working-directory",
                                message=f"Workflow default working-directory does not exist: '{d}'.",
                            )
                        )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        matrix = None
        strategy = job.get("strategy")
        if isinstance(strategy, dict) and isinstance(strategy.get("matrix"), dict):
            matrix = strategy["matrix"]

        job_default_wd = wf_default_wd
        job_defaults = job.get("defaults")
        if isinstance(job_defaults, dict):
            job_run = job_defaults.get("run")
            if isinstance(job_run, dict) and isinstance(job_run.get("working-directory"), str):
                job_default_wd = job_run["working-directory"]
                dirs, resolvable = resolve_working_directories(job_default_wd, matrix)
                if resolvable:
                    for d in dirs:
                        if d and not (repo_root / d).is_dir():
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    rule="missing-working-directory",
                                    message=(
                                        f"Job '{job_id}' working-directory does not exist: '{d}'."
                                    ),
                                )
                            )

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue

        runtime_dirs: set[str] = set()
        for step in steps:
            if not isinstance(step, dict):
                continue
            runtime_dirs.update(_extract_step_runtime_dirs(step, matrix))

            step_wd = step.get("working-directory")
            if isinstance(step_wd, str):
                dirs, resolvable = resolve_working_directories(step_wd, matrix)
                if resolvable:
                    for d in dirs:
                        if (
                            d
                            and not _is_under_runtime_dir(d, runtime_dirs)
                            and not (repo_root / d).is_dir()
                        ):
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    rule="missing-working-directory",
                                    message=(
                                        f"Step in job '{job_id}' working-directory "
                                        f"does not exist: '{d}'."
                                    ),
                                )
                            )
                effective_dirs, effective_resolvable = dirs, resolvable
            else:
                effective_dirs, effective_resolvable = resolve_working_directories(
                    job_default_wd, matrix
                )

            run_block = step.get("run")
            if not isinstance(run_block, str) or not effective_resolvable:
                continue

            for local_cd, script_ref in extract_script_candidates(run_block):
                for base_dir in effective_dirs:
                    base_path = repo_root / base_dir if base_dir else repo_root
                    if local_cd:
                        base_path = base_path / local_cd
                    target = (base_path / script_ref).resolve()
                    try:
                        target.relative_to(repo_root.resolve())
                    except ValueError:
                        continue
                    if not target.exists():
                        rel_target = target.relative_to(repo_root.resolve()).as_posix()
                        if _is_under_runtime_dir(rel_target, runtime_dirs):
                            continue
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="missing-script",
                                message=(
                                    f"Job '{job_id}' references missing local script "
                                    f"'{rel_target}'."
                                ),
                            )
                        )
                    elif target.is_file() and target.stat().st_size == 0:
                        rel_target = target.relative_to(repo_root.resolve()).as_posix()
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="empty-script",
                                message=(
                                    f"Job '{job_id}' references empty (0-byte) local script "
                                    f"'{rel_target}'."
                                ),
                            )
                        )

    if cargo_graph is None:
        cargo_graph = load_cargo_graph(repo_root)
    findings.extend(validate_path_filters(repo_root, rel_file, data, cargo_graph))

    return findings


def run_actionlint(
    repo_root: Path,
    workflow_files: list[Path],
    require_actionlint: bool,
) -> list[Finding]:
    actionlint_bin = shutil.which("actionlint")
    if actionlint_bin is None:
        if require_actionlint:
            return [
                Finding(
                    file=".github/workflows",
                    rule="actionlint-missing",
                    message="actionlint binary was not found on PATH.",
                )
            ]
        print(
            "WARNING: actionlint not found on PATH; skipping actionlint checks.",
            file=sys.stderr,
        )
        return []

    if not workflow_files:
        return []

    rel_paths = [wf.relative_to(repo_root).as_posix() for wf in workflow_files]
    proc = subprocess.run(
        [actionlint_bin, "-oneline", *rel_paths],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )

    findings: list[Finding] = []
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    for line in combined.splitlines():
        line = line.strip()
        if not line:
            continue
        match = ACTIONLINT_LINE_RE.match(line)
        if match:
            findings.append(
                Finding(
                    file=match.group("file").replace("\\", "/"),
                    rule=f"actionlint:{match.group('kind')}",
                    message=match.group("msg"),
                    line=int(match.group("line")),
                    column=int(match.group("col")),
                )
            )
        elif proc.returncode != 0:
            findings.append(
                Finding(
                    file=".github/workflows",
                    rule="actionlint:error",
                    message=line,
                )
            )
    return findings


@dataclass(frozen=True)
class BaselineEntry:
    fingerprint: str
    owner: str = ""
    reason: str = ""
    expires_at: str | None = None


def parse_iso_expiry_date(value: str) -> date:
    """Parse an ISO 8601 date (YYYY-MM-DD) or datetime string into a UTC calendar date."""
    text = value.strip()
    if not text:
        raise ValueError("expires_at must be a non-empty ISO 8601 date string.")
    if len(text) == 10 and "T" not in text and "t" not in text and " " not in text:
        return date.fromisoformat(text)
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return dt.date()


def is_entry_expired(entry: BaselineEntry, today: date | None = None) -> bool:
    if entry.expires_at is None:
        return False
    ref_date = today if today is not None else datetime.now(timezone.utc).date()
    return parse_iso_expiry_date(entry.expires_at) < ref_date


def _entry_is_actionlint(fingerprint: str) -> bool:
    parts = fingerprint.split("|", 2)
    return len(parts) >= 2 and parts[1].startswith("actionlint:")


def load_baseline(baseline_path: Path | None) -> dict[str, BaselineEntry]:
    if baseline_path is None or not baseline_path.is_file():
        return {}
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Baseline file '{baseline_path}' must contain a JSON object.")

    schema_version = data.get("schema_version", 1)
    entries = data.get("entries", [])
    if not isinstance(entries, list):
        raise ValueError(f"Baseline field 'entries' in '{baseline_path}' must be a list.")

    parsed: dict[str, BaselineEntry] = {}
    if schema_version == 1:
        for idx, item in enumerate(entries):
            if not isinstance(item, str) or not item.strip():
                raise ValueError(
                    f"Baseline entry #{idx} in '{baseline_path}' (schema_version 1) "
                    "must be a non-empty string."
                )
            parsed[item] = BaselineEntry(fingerprint=item)
        return parsed

    if schema_version == 2:
        for idx, item in enumerate(entries):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Baseline entry #{idx} in '{baseline_path}' (schema_version 2) "
                    "must be an object with fingerprint, owner, reason, and expires_at."
                )
            fingerprint = item.get("fingerprint")
            owner = item.get("owner")
            reason = item.get("reason")
            expires_at = item.get("expires_at")
            for field_name, field_val in (
                ("fingerprint", fingerprint),
                ("owner", owner),
                ("reason", reason),
                ("expires_at", expires_at),
            ):
                if not isinstance(field_val, str) or not field_val.strip():
                    raise ValueError(
                        f"Baseline entry #{idx} in '{baseline_path}' (schema_version 2) "
                        f"is missing a valid non-empty '{field_name}' string."
                    )
            try:
                parse_iso_expiry_date(expires_at)
            except ValueError as exc:
                raise ValueError(
                    f"Baseline entry #{idx} in '{baseline_path}' has invalid ISO 8601 "
                    f"expires_at value {expires_at!r}."
                ) from exc
            parsed[fingerprint] = BaselineEntry(
                fingerprint=fingerprint,
                owner=owner.strip(),
                reason=reason.strip(),
                expires_at=expires_at.strip(),
            )
        return parsed

    raise ValueError(
        f"Unsupported baseline schema_version {schema_version!r} in '{baseline_path}'. "
        "Expected 1 or 2."
    )


def write_baseline(baseline_path: Path, findings: list[Finding], repository_name: str) -> None:
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    eligible = [f for f in findings if not is_non_suppressible(f)]
    fingerprints = sorted({f.fingerprint() for f in eligible})

    existing_schema = 1
    existing_entries: dict[str, BaselineEntry] = {}
    if baseline_path.is_file():
        try:
            raw = json.loads(baseline_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict) and raw.get("schema_version") == 2:
                existing_schema = 2
                existing_entries = load_baseline(baseline_path)
        except (OSError, ValueError, json.JSONDecodeError):
            existing_schema = 1

    if existing_schema == 2:
        entries_payload: list[Any] = [
            asdict(existing_entries[fp])
            if fp in existing_entries
            else {
                "fingerprint": fp,
                "owner": "@rafael-arkhe",
                "reason": "Legacy workflow lint suppression pending remediation.",
                "expires_at": datetime.now(timezone.utc).date().isoformat(),
            }
            for fp in fingerprints
        ]
    else:
        entries_payload = fingerprints

    payload = {
        "schema_version": existing_schema,
        "repository": repository_name,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "entries": entries_payload,
    }
    baseline_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", "utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate GitHub Actions workflows (YAML, paths, scripts, and actionlint)."
    )
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument(
        "--workflows-dir",
        default=".github/workflows",
        help="Relative path to workflows directory",
    )
    parser.add_argument(
        "--baseline",
        default="",
        help="Optional JSON baseline file of known pre-existing warnings",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Update the baseline file with current findings and exit 0",
    )
    parser.add_argument(
        "--fix-paths",
        action="store_true",
        help=(
            "Automatically prune nonexistent watched paths and insert missing local Cargo "
            "path dependencies into workflow path filters"
        ),
    )
    parser.add_argument(
        "--strict-files",
        nargs="*",
        default=[],
        help="Relative workflow paths checked in strict mode (no baseline exemptions)",
    )
    parser.add_argument(
        "--skip-actionlint",
        action="store_true",
        help="Skip running actionlint",
    )
    parser.add_argument(
        "--require-actionlint",
        action="store_true",
        help="Fail if actionlint is not installed on PATH",
    )
    parser.add_argument(
        "--fail-on-regression",
        type=parse_bool,
        default=True,
        help="Exit non-zero when non-baselined or strict-file findings exist",
    )
    parser.add_argument(
        "--fail-on-stale-baseline",
        type=parse_bool,
        default=False,
        help="Exit non-zero when baseline entries no longer match any live finding",
    )
    parser.add_argument(
        "--report-out",
        default="",
        help="Optional path to write a JSON report",
    )
    parser.add_argument(
        "--repository-name",
        default="",
        help="Optional repository name for report metadata",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    workflows_dir = repo_root / args.workflows_dir
    if not workflows_dir.is_dir():
        print(f"No workflows directory found at {workflows_dir}")
        return 0

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in WORKFLOW_SUFFIXES
    )

    cargo_graph = load_cargo_graph(repo_root)

    if args.fix_paths:
        modified_files: list[str] = []
        for wf in workflow_files:
            if fix_workflow_path_filters(repo_root, wf, cargo_graph=cargo_graph):
                modified_files.append(wf.relative_to(repo_root).as_posix())
        if modified_files:
            print(f"Updated path filters in {len(modified_files)} workflow file(s):")
            for rel_wf in modified_files:
                print(f"  FIXED {rel_wf}")
        else:
            print("All workflow path filters are already up to date.")
        return 0

    all_findings: list[Finding] = []
    for wf in workflow_files:
        all_findings.extend(validate_workflow_file(repo_root, wf, cargo_graph=cargo_graph))

    actionlint_ran = (not args.skip_actionlint) and (shutil.which("actionlint") is not None)
    if not args.skip_actionlint:
        all_findings.extend(
            run_actionlint(repo_root, workflow_files, require_actionlint=args.require_actionlint)
        )

    # Deduplicate findings while preserving deterministic order
    seen: set[tuple[str, str, str, int, int]] = set()
    unique_findings: list[Finding] = []
    for f in sorted(all_findings, key=lambda x: (x.file, x.line, x.column, x.rule, x.message)):
        key = (f.file, f.rule, f.message, f.line, f.column)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    baseline_path = Path(args.baseline) if args.baseline else None
    if baseline_path and not baseline_path.is_absolute():
        baseline_path = repo_root / baseline_path

    repo_name = args.repository_name or repo_root.name

    if args.update_baseline:
        if baseline_path is None:
            print("ERROR: --update-baseline requires --baseline <path>.", file=sys.stderr)
            return 2
        write_baseline(baseline_path, unique_findings, repo_name)
        print(f"Updated baseline at {baseline_path} with {len(unique_findings)} entries.")
        return 0

    try:
        baseline_entries = load_baseline(baseline_path)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"ERROR: Invalid baseline file '{baseline_path}': {exc}", file=sys.stderr)
        return 1

    strict_set = {Path(p).as_posix().lstrip("./") for p in args.strict_files if p.strip()}
    today = datetime.now(timezone.utc).date()

    expired_entries = sorted(
        (entry for entry in baseline_entries.values() if is_entry_expired(entry, today=today)),
        key=lambda e: e.fingerprint,
    )
    expired_fingerprints = {entry.fingerprint for entry in expired_entries}

    live_fingerprints = {f.fingerprint() for f in unique_findings}
    stale_baseline_entries = sorted(
        fp
        for fp in baseline_entries
        if fp not in live_fingerprints and (actionlint_ran or not _entry_is_actionlint(fp))
    )

    regressions: list[Finding] = []
    baselined: list[Finding] = []
    for f in unique_findings:
        fp = f.fingerprint()
        if is_non_suppressible(f) or f.file in strict_set:
            regressions.append(f)
        elif fp in baseline_entries and fp not in expired_fingerprints:
            baselined.append(f)
        else:
            regressions.append(f)

    expired_baseline_payload = [asdict(entry) for entry in expired_entries]

    report = {
        "repository": repo_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workflows_checked": len(workflow_files),
        "strict_files": sorted(strict_set),
        "total_findings": len(unique_findings),
        "baselined_findings": len(baselined),
        "regressions": [asdict(f) for f in regressions],
        "baselined": [asdict(f) for f in baselined],
        "stale_baseline_entries": stale_baseline_entries,
        "expired_baseline_entries": expired_baseline_payload,
    }

    if args.report_out:
        report_path = Path(args.report_out)
        if not report_path.is_absolute():
            report_path = repo_root / report_path
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", "utf-8")

    print(
        f"Workflow validation ({repo_name}): checked {len(workflow_files)} files, "
        f"{len(regressions)} regression(s), {len(baselined)} baselined warning(s), "
        f"{len(stale_baseline_entries)} stale baseline entry/entries, "
        f"{len(expired_entries)} expired baseline entry/entries."
    )
    for f in regressions:
        print(f"  ERROR {f.file}:{f.line}:{f.column} [{f.rule}] {f.message}")

    if stale_baseline_entries:
        level = "ERROR" if args.fail_on_stale_baseline else "NOTICE"
        print(
            f"  {level}: {len(stale_baseline_entries)} stale baseline entry/entries no longer "
            "match any live finding. Prune obsolete entries from "
            f"{baseline_path or '.github/workflow-lint-baseline.json'}."
        )
        for fp in stale_baseline_entries:
            print(f"    STALE {fp}")

    if expired_entries:
        print(
            f"  ERROR: {len(expired_entries)} baseline entry/entries have expired. "
            "Remediate the underlying workflow issue or renew with justification in "
            f"{baseline_path or '.github/workflow-lint-baseline.json'}."
        )
        for entry in expired_entries:
            print(f"    EXPIRED ({entry.expires_at}, owner={entry.owner}) {entry.fingerprint}")

    stale_failed = bool(stale_baseline_entries) and args.fail_on_stale_baseline
    expired_failed = bool(expired_entries)
    if (regressions and args.fail_on_regression) or stale_failed or expired_failed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
