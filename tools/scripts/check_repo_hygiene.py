#!/usr/bin/env python3
"""Repository hygiene guard against zero-byte files, snapshots, mirrors, and placeholder submodules.

Checks all git-tracked files in the repository and fails with exit code 1 if:
1. Any git-tracked regular file has 0 bytes outside the allowlist (``__init__.py`` is allowed).
2. Any git-tracked file lives under a forbidden top-level directory
   (``output/``, ``aegis-main/``, ``vendor/``, ``arkhe-agi-p2p/``) outside the allowlist.
3. ``.gitmodules`` contains a submodule URL pointing to a placeholder domain or owner
   such as ``example`` (for example, ``https://github.com/example/lib.git`` or
   ``https://example.com/...``).
4. Any tracked Python file (``.py``) invokes ``pickle.load``, ``pickle.loads``,
   ``joblib.load``, ``torch.load``, or passes ``allow_pickle=True`` outside the
   explicitly audited ``unsafe-pickle:`` allowlist.
5. Any tracked ``Dockerfile`` / ``Dockerfile.*`` / ``*.Dockerfile`` omits a non-root ``USER``
   instruction in its final build stage outside the ``dockerfile-nonroot:`` allowlist.
6. Any tracked root Python script in ``arkhe-monorepo/*.py`` invokes ``yfinance.download``
   (e.g. ``yf.download(...)``) without a snapshot/contract allowlist entry or loads modules
   via CWD-relative ``importlib.util.spec_from_file_location(..., "<relative>.py")`` outside
   the ``unpinned-backtest:`` allowlist.

Uses only the Python 3 standard library (offline, no external dependencies).

Usage (from repository root):
    python3 tools/scripts/check_repo_hygiene.py
"""

from __future__ import annotations

import argparse
import ast
import configparser
import json
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALLOWLIST_FILE = ".github/repo-hygiene-allowlist.txt"

FORBIDDEN_TOP_LEVEL_DIRS: frozenset[str] = frozenset(
    {
        "output",
        "aegis-main",
        "vendor",
        "arkhe-agi-p2p",
    }
)

PLACEHOLDER_HOSTS: frozenset[str] = frozenset(
    {
        "example",
        "example.com",
        "example.org",
        "example.net",
        "localhost",
    }
)

PLACEHOLDER_OWNERS: frozenset[str] = frozenset({"example"})

FORBIDDEN_UNSAFE_DESERIALIZATION_CALLS: frozenset[str] = frozenset(
    {
        "pickle.load",
        "pickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "dill.load",
        "dill.loads",
        "joblib.load",
        "torch.load",
        "torch.serialization.load",
    }
)

_UNSAFE_DESERIALIZATION_FAST_TOKENS: tuple[str, ...] = (
    "pickle",
    "joblib",
    "torch",
    "dill",
)

FORBIDDEN_UNPINNED_YFINANCE_CALLS: frozenset[str] = frozenset({"yfinance.download"})
SPEC_FROM_FILE_LOCATION_CALLS: frozenset[str] = frozenset(
    {"importlib.util.spec_from_file_location"}
)

# SSOT: rafael-arkhe/arkhe-os:docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json
# Classes A-D (LANG-001..015); IMPLEMENTATION = NOT_AUTHORIZED, FREEZE = NOT_AUTHORIZED.
CANONICAL_LANGUAGE_INVENTORY: dict[str, tuple[str, frozenset[str]]] = {
    "LANG-001": ("Go", frozenset({".go"})),
    "LANG-002": ("Rust", frozenset({".rs"})),
    "LANG-003": ("Python", frozenset({".py", ".pyi"})),
    "LANG-004": ("Lean 4", frozenset({".lean"})),
    "LANG-005": ("C", frozenset({".c", ".h"})),
    "LANG-006": ("C++", frozenset({".cpp", ".hpp", ".cc", ".cxx", ".hh", ".hxx"})),
    "LANG-007": ("TypeScript", frozenset({".ts", ".tsx", ".mts", ".cts"})),
    "LANG-008": ("SQL", frozenset({".sql"})),
    "LANG-009": ("SystemVerilog", frozenset({".sv", ".svh"})),
    "LANG-010": ("Solidity", frozenset({".sol"})),
    "LANG-011": ("Assembly", frozenset({".s", ".asm"})),
    "LANG-012": ("Nix", frozenset({".nix"})),
    "LANG-013": ("HCL", frozenset({".hcl", ".tf", ".tfvars"})),
    "LANG-014": ("Bash", frozenset({".sh", ".bash"})),
    "LANG-015": ("CUDA C++", frozenset({".cu", ".cuh"})),
}

CANONICAL_LANGUAGE_EXTENSIONS: frozenset[str] = frozenset(
    ext for _, exts in CANONICAL_LANGUAGE_INVENTORY.values() for ext in exts
)

# Legitimate auxiliary/domain DSL extensions present in the repository outside LANG-001..015.
# Must never include any of the 9 excluded languages (e.g. Kotlin .kt/.kts).
AUXILIARY_NON_BASELINE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".bat",
        ".cairo",
        ".cjs",
        ".cls",
        ".cs",
        ".css",
        ".gd",
        ".gradle",
        ".html",
        ".ino",
        ".js",
        ".mjs",
        ".php",
        ".pl",
        ".pro",
        ".prolog",
        ".proto",
        ".ps1",
        ".qasm",
        ".rego",
        ".rhai",
        ".scad",
        ".shader",
        ".tcl",
        ".tla",
        ".trigger",
        ".v",
        ".vhd",
    }
)

MONITORED_OUT_OF_INVENTORY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".R",
        ".ada",
        ".clj",
        ".cob",
        ".cr",
        ".dart",
        ".erl",
        ".ex",
        ".exs",
        ".f90",
        ".fs",
        ".groovy",
        ".hrl",
        ".hs",
        ".java",
        ".jl",
        ".kt",
        ".kts",
        ".lhs",
        ".lua",
        ".ml",
        ".mli",
        ".nim",
        ".pas",
        ".r",
        ".rb",
        ".rmd",
        ".sc",
        ".scala",
        ".swift",
        ".vb",
        ".zig",
    }
)


def list_tracked_files(root: Path) -> list[str]:
    """Return sorted repository-relative paths of all git-tracked files."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    paths = [p.decode("utf-8") for p in out.split(b"\0") if p]
    return sorted(paths)


def load_allowlist(
    allowlist_path: Path | None,
) -> tuple[
    frozenset[str],
    frozenset[str],
    frozenset[str],
    frozenset[str],
    frozenset[str],
    frozenset[str],
]:
    """Load (zero_byte, forbidden_dir, unsafe_pickle, dockerfile_nonroot, unpinned_backtest, lang_inventory) allowlists."""
    zero_byte: set[str] = set()
    forbidden_dir: set[str] = set()
    unsafe_pickle: set[str] = set()
    dockerfile_nonroot: set[str] = set()
    unpinned_backtest: set[str] = set()
    lang_inventory: set[str] = set()
    if allowlist_path is None or not allowlist_path.is_file():
        return frozenset(), frozenset(), frozenset(), frozenset(), frozenset(), frozenset()

    for raw_line in allowlist_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("zero-byte:"):
            zero_byte.add(line.removeprefix("zero-byte:").strip())
        elif line.startswith("forbidden-dir:"):
            forbidden_dir.add(line.removeprefix("forbidden-dir:").strip())
        elif line.startswith("unsafe-pickle:"):
            unsafe_pickle.add(line.removeprefix("unsafe-pickle:").strip())
        elif line.startswith("dockerfile-nonroot:"):
            dockerfile_nonroot.add(line.removeprefix("dockerfile-nonroot:").strip())
        elif line.startswith("unpinned-backtest:"):
            unpinned_backtest.add(line.removeprefix("unpinned-backtest:").strip())
        elif line.startswith("lang-inventory:"):
            lang_inventory.add(line.removeprefix("lang-inventory:").strip())
        else:
            zero_byte.add(line)

    return (
        frozenset(zero_byte),
        frozenset(forbidden_dir),
        frozenset(unsafe_pickle),
        frozenset(dockerfile_nonroot),
        frozenset(unpinned_backtest),
        frozenset(lang_inventory),
    )


def _sibling_posix_path(rel: str, sibling_name: str) -> str:
    parent = PurePosixPath(rel).parent
    return sibling_name if str(parent) == "." else str(parent / sibling_name)


def go_mod_has_external_requires(go_mod_path: Path) -> bool:
    """Return True if a go.mod file declares at least one external require entry."""
    try:
        lines = go_mod_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return True

    in_require_block = False
    for raw_line in lines:
        line = raw_line.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            if line.endswith(")"):
                in_require_block = False
                line = line[:-1].strip()
                if not line:
                    continue
            return True
        if line == "require (" or (line.startswith("require") and "(" in line):
            after_paren = line.split("(", 1)[1].strip()
            if ")" in after_paren:
                inner = after_paren.split(")", 1)[0].strip()
                if inner:
                    return True
            else:
                in_require_block = True
                if after_paren:
                    return True
        elif line.startswith(("require ", "require\t")):
            rest = line[len("require") :].strip()
            if rest:
                return True
    return False


def _is_stdlib_only_go_sum(root: Path, rel: str, tracked_set: frozenset[str]) -> bool:
    """Return True if ``rel`` is a tracked ``go.sum`` adjacent to a stdlib-only ``go.mod``."""
    if PurePosixPath(rel).name != "go.sum":
        return False
    sibling_mod = _sibling_posix_path(rel, "go.mod")
    if sibling_mod not in tracked_set:
        return False
    go_mod_path = root / sibling_mod
    if not go_mod_path.is_file():
        return False
    return not go_mod_has_external_requires(go_mod_path)


def find_missing_go_sums(root: Path, files: list[str]) -> list[tuple[str, str]]:
    """Return ``(go_mod_rel, reason)`` for every tracked ``go.mod`` lacking a valid sibling ``go.sum``."""
    tracked_set = frozenset(files)
    violations: list[tuple[str, str]] = []
    for rel in files:
        if PurePosixPath(rel).name != "go.mod":
            continue
        sibling_sum = _sibling_posix_path(rel, "go.sum")
        if sibling_sum not in tracked_set:
            violations.append(
                (rel, f"FAIL_CLOSED: go.mod sem go.sum adjacente rastreado ({sibling_sum})")
            )
            continue
        go_sum_path = root / sibling_sum
        if not go_sum_path.is_file():
            violations.append(
                (rel, f"FAIL_CLOSED: go.sum adjacente ausente em disco ({sibling_sum})")
            )
            continue
        go_mod_path = root / rel
        if go_mod_has_external_requires(go_mod_path):
            try:
                content = go_sum_path.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):
                content = ""
            if not content:
                violations.append(
                    (
                        rel,
                        f"FAIL_CLOSED: go.sum vazio para go.mod com dependências externas ({sibling_sum})",
                    )
                )
    return violations


def find_polyglot_inventory_drift(
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Return ``(rel_path, reason)`` for tracked files outside LANG-001..015 or stale allowlist entries."""
    tracked_set = frozenset(files)
    violations: list[tuple[str, str]] = []
    for rel in files:
        ext = PurePosixPath(rel).suffix.lower()
        if (
            ext in MONITORED_OUT_OF_INVENTORY_EXTENSIONS
            and ext not in CANONICAL_LANGUAGE_EXTENSIONS
            and rel not in allowlist
        ):
            violations.append(
                (
                    rel,
                    f"FAIL_CLOSED: extensão {ext!r} fora do inventário canônico LANG-001..015 "
                    f"(reconcilie em {DEFAULT_ALLOWLIST_FILE} com `lang-inventory:{rel}` ou remova o desvio)",
                )
            )
    for entry in sorted(allowlist):
        if entry not in tracked_set:
            violations.append(
                (
                    entry,
                    "FAIL_CLOSED: entrada `lang-inventory:` obsoleta em "
                    f"{DEFAULT_ALLOWLIST_FILE} (arquivo não rastreado)",
                )
            )
    return violations


def find_zero_byte_files(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> tuple[list[str], list[str]]:
    """Return (offending_paths, allowlisted_paths) among tracked regular files."""
    offending: list[str] = []
    allowlisted: list[str] = []
    tracked_set = frozenset(files)

    for rel in files:
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            size = full.stat().st_size
        except OSError:
            continue
        if size == 0:
            if (
                Path(rel).name == "__init__.py"
                or rel in allowlist
                or _is_stdlib_only_go_sum(root, rel, tracked_set)
            ):
                allowlisted.append(rel)
            else:
                offending.append(rel)

    return offending, allowlisted


def find_forbidden_dir_files(
    files: list[str],
    forbidden_dirs: frozenset[str] = FORBIDDEN_TOP_LEVEL_DIRS,
    allowlist: frozenset[str] = frozenset(),
) -> list[str]:
    """Return tracked paths located inside forbidden top-level directories."""
    offending: list[str] = []
    for rel in files:
        parts = rel.split("/", 1)
        if len(parts) >= 2 and parts[0] in forbidden_dirs:
            if rel not in allowlist:
                offending.append(rel)
    return offending


def is_placeholder_submodule_url(url: str) -> bool:
    """Return True if a .gitmodules URL points to a placeholder host or owner."""
    cleaned = url.strip()
    if not cleaned:
        return True

    host = ""
    path = ""

    if "://" in cleaned:
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        path = parsed.path.lstrip("/")
    elif ":" in cleaned and "@" in cleaned.split(":", 1)[0]:
        # SCP-like syntax: git@github.com:example/lib.git
        user_host, path = cleaned.split(":", 1)
        host = user_host.split("@", 1)[1].lower()
    else:
        return False

    if host in PLACEHOLDER_HOSTS or host.endswith(".example") or host.endswith(".example.com"):
        return True

    first_segment = path.split("/", 1)[0].lower() if path else ""
    if first_segment in PLACEHOLDER_OWNERS:
        return True

    return False


def find_invalid_gitmodules(root: Path) -> list[tuple[str, str]]:
    """Return list of (section, url) pairs in .gitmodules with placeholder URLs."""
    gitmodules = root / ".gitmodules"
    if not gitmodules.is_file():
        return []

    parser = configparser.ConfigParser(interpolation=None)
    parser.read(gitmodules, encoding="utf-8")

    invalid: list[tuple[str, str]] = []
    for section in parser.sections():
        url = parser.get(section, "url", fallback="").strip()
        if is_placeholder_submodule_url(url):
            invalid.append((section, url))
    return invalid


def _resolve_attr_chain(node: ast.AST) -> list[str] | None:
    """Resolve a dotted Name/Attribute expression into its identifier segments."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _resolve_attr_chain(node.value)
        if base is not None:
            return [*base, node.attr]
    return None


def find_unsafe_pickle_calls_in_source(
    source: str,
    filename: str = "<string>",
) -> list[tuple[int, str]]:
    """Return sorted ``(lineno, rule)`` tuples for forbidden unsafe deserialization calls in AST."""
    lowered = source.lower()
    if not any(token in lowered for token in _UNSAFE_DESERIALIZATION_FAST_TOKENS):
        return []

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError:
        return []

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"

    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)

        chain = _resolve_attr_chain(node.func)
        if chain:
            resolved_head = aliases.get(chain[0], chain[0])
            resolved_full = ".".join([resolved_head, *chain[1:]])
            if resolved_full in FORBIDDEN_UNSAFE_DESERIALIZATION_CALLS:
                violations.append((lineno, resolved_full))

        for kw in node.keywords:
            if (
                kw.arg == "allow_pickle"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is True
            ):
                violations.append((lineno, "allow_pickle=True"))

    violations.sort()
    return violations


def find_unsafe_pickle_calls(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, int, str]]:
    """Return ``(rel_path, lineno, rule)`` violations for tracked Python files outside allowlist."""
    violations: list[tuple[str, int, str]] = []
    for rel in files:
        if not rel.endswith(".py") or rel in allowlist:
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            source = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for lineno, rule in find_unsafe_pickle_calls_in_source(source, filename=rel):
            violations.append((rel, lineno, rule))
    return violations


def _is_dockerfile_path(rel: str) -> bool:
    """Return True if ``rel`` refers to a Dockerfile (excluding docs/text extensions)."""
    name = Path(rel).name
    if name == "Dockerfile" or name.endswith(".Dockerfile"):
        return True
    if not name.startswith("Dockerfile."):
        return False
    suffix = Path(name).suffix.lower()
    return suffix not in {".md", ".txt", ".json", ".yml", ".yaml"}


def _join_dockerfile_continuations(content: str) -> list[str]:
    """Join backslash-continued lines and discard comments/blank lines."""
    logical_lines: list[str] = []
    buffer = ""
    for raw_line in content.splitlines():
        stripped = raw_line.strip()
        if not buffer and (not stripped or stripped.startswith("#")):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1] + " "
        else:
            buffer += stripped
            logical_lines.append(buffer.strip())
            buffer = ""
    if buffer.strip():
        logical_lines.append(buffer.strip())
    return logical_lines


def _split_dockerfile_stages(content: str) -> list[list[str]]:
    """Split a Dockerfile into stages delimited by FROM instructions."""
    stages: list[list[str]] = []
    for line in _join_dockerfile_continuations(content):
        if re.match(r"^FROM\s+", line, flags=re.IGNORECASE):
            stages.append([line])
        elif stages:
            stages[-1].append(line)
    return stages


def _final_stage_user(stage_lines: list[str]) -> str | None:
    """Return the last USER instruction value in a Dockerfile stage."""
    user_value: str | None = None
    for line in stage_lines:
        match = re.match(r"^USER\s+([^\s#]+)", line, flags=re.IGNORECASE)
        if match:
            user_value = match.group(1).strip()
    return user_value


def _is_nonroot_user(user_spec: str | None) -> bool:
    """Return True iff USER is defined and does not target root or UID 0."""
    if not user_spec:
        return False
    primary = user_spec.split(":", 1)[0].strip().lower()
    return primary not in {"", "root", "0"}


def find_unhardened_dockerfiles(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Return ``(rel_path, reason)`` violations for tracked Dockerfiles lacking non-root USER."""
    violations: list[tuple[str, str]] = []
    for rel in files:
        if not _is_dockerfile_path(rel) or rel in allowlist:
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            content = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            violations.append((rel, "unable to read Dockerfile as UTF-8"))
            continue
        stages = _split_dockerfile_stages(content)
        if not stages:
            violations.append((rel, "missing FROM instruction"))
            continue
        user_spec = _final_stage_user(stages[-1])
        if not _is_nonroot_user(user_spec):
            found = user_spec if user_spec is not None else "<missing>"
            violations.append((rel, f"final stage must declare a non-root USER (found: {found})"))
    return violations


def _is_active_dashboard_python_path(rel: str) -> bool:
    """Return True for active Python dashboard files (excluding test suites)."""
    if not rel.endswith(".py"):
        return False
    parts = Path(rel).parts
    name = parts[-1]
    if name.startswith("test_") or name.endswith("_test.py") or "tests" in parts:
        return False
    return "dashboard" in name.lower() or "dashboard" in {p.lower() for p in parts[:-1]}


def _is_grafana_dashboard_json_path(rel: str) -> bool:
    """Return True for Grafana provisioning dashboard JSON files."""
    if not rel.endswith(".json"):
        return False
    normalized = f"/{rel.replace(chr(92), '/')}"
    return "/grafana/dashboards/" in normalized


def _call_is_random_random(node: ast.Call) -> bool:
    func = node.func
    return (
        isinstance(func, ast.Attribute)
        and func.attr == "random"
        and isinstance(func.value, ast.Name)
        and func.value.id == "random"
    )


def _call_is_hash_of_str(node: ast.Call) -> bool:
    func = node.func
    if not (isinstance(func, ast.Name) and func.id == "hash" and len(node.args) == 1):
        return False
    arg = node.args[0]
    return isinstance(arg, ast.Call) and isinstance(arg.func, ast.Name) and arg.func.id == "str"


def _iter_grafana_panels(panels: list[object]) -> list[dict[str, object]]:
    """Flatten top-level Grafana panels including nested row panels."""
    flattened: list[dict[str, object]] = []
    for item in panels:
        if not isinstance(item, dict):
            continue
        nested = item.get("panels")
        if isinstance(nested, list) and nested:
            flattened.extend(_iter_grafana_panels(nested))
        else:
            flattened.append(item)
    return flattened


def _count_grafana_queries(panels: list[dict[str, object]]) -> int:
    """Count non-empty query targets across Grafana panels."""
    query_keys = ("expr", "query", "rawSql", "sql", "promql")
    total = 0
    for panel in panels:
        targets = panel.get("targets")
        if not isinstance(targets, list):
            continue
        for target in targets:
            if not isinstance(target, dict):
                continue
            for key in query_keys:
                val = target.get(key)
                if isinstance(val, str) and val.strip():
                    total += 1
                    break
    return total


def find_bi_dashboard_hygiene_violations(
    root: Path,
    files: list[str],
) -> list[tuple[str, int, str]]:
    """Detect synthetic data generators in dashboard*.py and empty Grafana dashboard JSONs.

    Fails closed when:
    - Any active Python dashboard file invokes ``random.random()`` or ``hash(str(...))``.
    - Any ``grafana/dashboards/*.json`` file is invalid JSON, has 0 top-level ``panels``,
      or defines 0 non-empty query targets.
    """
    violations: list[tuple[str, int, str]] = []
    for rel in files:
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue

        if _is_active_dashboard_python_path(rel):
            try:
                source = full.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                violations.append((rel, 1, "unable to read dashboard Python file as UTF-8"))
                continue
            try:
                tree = ast.parse(source, filename=rel)
            except SyntaxError as exc:
                violations.append((rel, exc.lineno or 1, f"invalid Python syntax: {exc.msg}"))
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                if _call_is_random_random(node):
                    violations.append(
                        (rel, getattr(node, "lineno", 1), "synthetic random.random() in dashboard")
                    )
                elif _call_is_hash_of_str(node):
                    violations.append(
                        (rel, getattr(node, "lineno", 1), "synthetic hash(str(...)) in dashboard")
                    )
        elif _is_grafana_dashboard_json_path(rel):
            try:
                payload = json.loads(full.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                violations.append((rel, 1, f"invalid Grafana dashboard JSON: {exc}"))
                continue
            if not isinstance(payload, dict):
                violations.append((rel, 1, "Grafana dashboard JSON root must be an object"))
                continue
            top_panels = payload.get("panels")
            if not isinstance(top_panels, list) or len(top_panels) == 0:
                violations.append(
                    (
                        rel,
                        1,
                        "Grafana dashboard JSON has 0 top-level panels (empty or wrapped payload)",
                    )
                )
                continue
            leaf_panels = _iter_grafana_panels(top_panels)
            if not leaf_panels:
                violations.append((rel, 1, "Grafana dashboard JSON has 0 valid panels"))
                continue
            if _count_grafana_queries(leaf_panels) == 0:
                violations.append((rel, 1, "Grafana dashboard JSON has 0 non-empty queries"))

    return violations


def _is_arkhe_monorepo_root_python_path(rel: str) -> bool:
    """Return True for tracked root-level Python scripts directly under arkhe-monorepo/."""
    parts = Path(rel).parts
    return len(parts) == 2 and parts[0] == "arkhe-monorepo" and parts[1].endswith(".py")


def _extract_spec_location_arg(node: ast.Call) -> ast.AST | None:
    """Return the location argument expression passed to spec_from_file_location."""
    if len(node.args) >= 2:
        return node.args[1]
    for kw in node.keywords:
        if kw.arg == "location":
            return kw.value
    return None


def find_unpinned_backtest_violations_in_source(
    source: str,
    filename: str = "<string>",
) -> list[tuple[int, str]]:
    """Return sorted ``(lineno, rule)`` tuples for unpinned yfinance or CWD-relative spec loads."""
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [(exc.lineno or 1, f"invalid Python syntax: {exc.msg}")]

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".", 1)[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if alias.name == "*":
                    continue
                local_name = alias.asname or alias.name
                aliases[local_name] = f"{node.module}.{alias.name}"

    violations: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        chain = _resolve_attr_chain(node.func)
        if not chain:
            continue
        resolved_head = aliases.get(chain[0], chain[0])
        resolved_full = ".".join([resolved_head, *chain[1:]])

        if resolved_full in FORBIDDEN_UNPINNED_YFINANCE_CALLS:
            violations.append((lineno, "unpinned yfinance.download in arkhe-monorepo root script"))
        elif resolved_full in SPEC_FROM_FILE_LOCATION_CALLS:
            location_arg = _extract_spec_location_arg(node)
            if (
                isinstance(location_arg, ast.Constant)
                and isinstance(location_arg.value, str)
                and not Path(location_arg.value).is_absolute()
            ):
                violations.append(
                    (
                        lineno,
                        f"CWD-relative spec_from_file_location({location_arg.value!r}) "
                        "in arkhe-monorepo root script",
                    )
                )

    violations.sort()
    return violations


def find_unpinned_backtest_scripts(
    root: Path,
    files: list[str],
    allowlist: frozenset[str] = frozenset(),
) -> list[tuple[str, int, str]]:
    """Return ``(rel_path, lineno, reason)`` for unpinned root backtests in arkhe-monorepo/."""
    violations: list[tuple[str, int, str]] = []
    for rel in files:
        if not _is_arkhe_monorepo_root_python_path(rel) or rel in allowlist:
            continue
        full = root / rel
        if full.is_symlink() or not full.is_file():
            continue
        try:
            source = full.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            violations.append((rel, 1, "unable to read arkhe-monorepo Python file as UTF-8"))
            continue
        for lineno, reason in find_unpinned_backtest_violations_in_source(source, filename=rel):
            violations.append((rel, lineno, reason))
    return violations


def check_repo(
    root: Path,
    allowlist_file: Path | None = None,
) -> tuple[
    list[str],
    list[str],
    list[tuple[str, str]],
    list[tuple[str, int, str]],
    list[tuple[str, str]],
    list[tuple[str, int, str]],
    list[tuple[str, int, str]],
    list[tuple[str, str]],
    list[tuple[str, str]],
    int,
    int,
]:
    """Run all hygiene checks and return violations plus scan counts."""
    files = list_tracked_files(root)
    (
        zero_allow,
        dir_allow,
        unsafe_pickle_allow,
        dockerfile_allow,
        unpinned_backtest_allow,
        lang_inventory_allow,
    ) = load_allowlist(allowlist_file)
    zero_offending, zero_allowlisted = find_zero_byte_files(root, files, zero_allow)
    dir_offending = find_forbidden_dir_files(files, FORBIDDEN_TOP_LEVEL_DIRS, dir_allow)
    invalid_submodules = find_invalid_gitmodules(root)
    unsafe_pickle_calls = find_unsafe_pickle_calls(root, files, unsafe_pickle_allow)
    unhardened_dockerfiles = find_unhardened_dockerfiles(root, files, dockerfile_allow)
    bi_dashboard_violations = find_bi_dashboard_hygiene_violations(root, files)
    unpinned_backtest_violations = find_unpinned_backtest_scripts(
        root, files, unpinned_backtest_allow
    )
    missing_go_sums = find_missing_go_sums(root, files)
    polyglot_inventory_drift = find_polyglot_inventory_drift(files, lang_inventory_allow)
    return (
        zero_offending,
        dir_offending,
        invalid_submodules,
        unsafe_pickle_calls,
        unhardened_dockerfiles,
        bi_dashboard_violations,
        unpinned_backtest_violations,
        missing_go_sums,
        polyglot_inventory_drift,
        len(files),
        len(zero_allowlisted),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate repository hygiene (zero-byte files, forbidden dirs, "
            ".gitmodules, unsafe pickle/torch deserialization AST guard, "
            "non-root Dockerfile hardening, unpinned root backtest guard)."
        )
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help=f"Repository root directory (default: {ROOT}).",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        help=f"Optional allowlist file (default: <root>/{DEFAULT_ALLOWLIST_FILE} if present).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    allowlist_path = args.allowlist.resolve() if args.allowlist else root / DEFAULT_ALLOWLIST_FILE

    (
        zero_offending,
        dir_offending,
        invalid_submodules,
        unsafe_pickle_calls,
        unhardened_dockerfiles,
        bi_dashboard_violations,
        unpinned_backtest_violations,
        missing_go_sums,
        polyglot_inventory_drift,
        total_files,
        total_allowlisted,
    ) = check_repo(root, allowlist_path)

    if (
        not zero_offending
        and not dir_offending
        and not invalid_submodules
        and not unsafe_pickle_calls
        and not unhardened_dockerfiles
        and not bi_dashboard_violations
        and not unpinned_backtest_violations
        and not missing_go_sums
        and not polyglot_inventory_drift
    ):
        print(
            f"ok: repo hygiene guard passed ({total_files} tracked file(s) scanned; "
            f"{total_allowlisted} allowlisted zero-byte file(s))."
        )
        return 0

    if zero_offending:
        print(f"repo hygiene FAILED: found {len(zero_offending)} unexempted zero-byte file(s):")
        for rel in zero_offending:
            print(f"::error file={rel}::Unexempted zero-byte tracked file: {rel}")
            print(f"  - {rel}")

    if dir_offending:
        print(
            f"repo hygiene FAILED: found {len(dir_offending)} tracked file(s) in forbidden "
            f"directories ({', '.join(sorted(FORBIDDEN_TOP_LEVEL_DIRS))}):"
        )
        for rel in dir_offending[:20]:
            print(f"::error file={rel}::Tracked file in forbidden directory: {rel}")
            print(f"  - {rel}")
        if len(dir_offending) > 20:
            print(f"  ... and {len(dir_offending) - 20} more.")

    if invalid_submodules:
        print(f"repo hygiene FAILED: found {len(invalid_submodules)} invalid .gitmodules URL(s):")
        for section, url in invalid_submodules:
            print(
                f"::error file=.gitmodules::Placeholder or empty submodule URL in "
                f"[{section}]: {url!r}"
            )
            print(f"  - [{section}] url = {url!r}")

    if unsafe_pickle_calls:
        print(
            f"repo hygiene FAILED: found {len(unsafe_pickle_calls)} unallowlisted unsafe "
            "pickle/torch deserialization call(s):"
        )
        for rel, lineno, rule in unsafe_pickle_calls[:20]:
            print(
                f"::error file={rel},line={lineno}::FAIL_CLOSED: unallowlisted unsafe "
                f"deserialization call `{rule}` (use safetensors/JSON or audit in "
                f"{DEFAULT_ALLOWLIST_FILE} with `unsafe-pickle:{rel}`)"
            )
            print(f"  - {rel}:{lineno}: {rule}")
        if len(unsafe_pickle_calls) > 20:
            print(f"  ... and {len(unsafe_pickle_calls) - 20} more.")

    if unhardened_dockerfiles:
        print(
            f"repo hygiene FAILED: found {len(unhardened_dockerfiles)} Dockerfile(s) "
            "without non-root USER in final stage:"
        )
        for rel, reason in unhardened_dockerfiles[:20]:
            print(f"::error file={rel}::FAIL_CLOSED: {reason}")
            print(f"  - {rel}: {reason}")
        if len(unhardened_dockerfiles) > 20:
            print(f"  ... and {len(unhardened_dockerfiles) - 20} more.")

    if bi_dashboard_violations:
        print(
            f"repo hygiene FAILED: found {len(bi_dashboard_violations)} BI/dashboard "
            "hygiene violation(s):"
        )
        for rel, lineno, reason in bi_dashboard_violations[:20]:
            print(f"::error file={rel},line={lineno}::FAIL_CLOSED: {reason}")
            print(f"  - {rel}:{lineno}: {reason}")
        if len(bi_dashboard_violations) > 20:
            print(f"  ... and {len(bi_dashboard_violations) - 20} more.")

    if unpinned_backtest_violations:
        print(
            f"repo hygiene FAILED: found {len(unpinned_backtest_violations)} unpinned "
            "backtest / CWD-relative import violation(s) in arkhe-monorepo/:"
        )
        for rel, lineno, reason in unpinned_backtest_violations[:20]:
            print(
                f"::error file={rel},line={lineno}::FAIL_CLOSED: {reason} "
                f"(use pinned dataset snapshots/contracts or audit in {DEFAULT_ALLOWLIST_FILE} "
                f"with `unpinned-backtest:{rel}`)"
            )
            print(f"  - {rel}:{lineno}: {reason}")
        if len(unpinned_backtest_violations) > 20:
            print(f"  ... and {len(unpinned_backtest_violations) - 20} more.")

    if missing_go_sums:
        print(
            f"repo hygiene FAILED: found {len(missing_go_sums)} go.mod file(s) without valid go.sum:"
        )
        for rel, reason in missing_go_sums[:20]:
            print(f"::error file={rel}::{reason}")
            print(f"  - {rel}: {reason}")
        if len(missing_go_sums) > 20:
            print(f"  ... and {len(missing_go_sums) - 20} more.")

    if polyglot_inventory_drift:
        print(
            f"repo hygiene FAILED: found {len(polyglot_inventory_drift)} polyglot inventory "
            "drift violation(s) outside LANG-001..015:"
        )
        for rel, reason in polyglot_inventory_drift[:20]:
            print(f"::error file={rel}::{reason}")
            print(f"  - {rel}: {reason}")
        if len(polyglot_inventory_drift) > 20:
            print(f"  ... and {len(polyglot_inventory_drift) - 20} more.")

    return 1


if __name__ == "__main__":
    sys.exit(main())
