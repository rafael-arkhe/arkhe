#!/usr/bin/env python3
"""Documentation hygiene guard for onboarding guides.

Verifica links Markdown relativos e caminhos locais entre crases (`path/to/file`)
nos documentos de onboarding (por padrão: README.md, docs/INDEX.md,
arkhe-ui/README.md, docs/specs/*.md, ADRs PQC e docs/orbe/**/*.md) contra a árvore
do repositório, além de validar referências `tools/scripts/<arquivo>.py` no README.md.

Usa apenas a biblioteca padrão do Python (sem dependências externas e sem
requisições HTTP em rede).

Uso (na raiz do repo):
    python3 tools/scripts/check_docs_hygiene.py [--files FILE ...]
"""

from __future__ import annotations

import argparse
import posixpath
import re
import subprocess
import sys
from pathlib import Path

import tomllib

ROOT = Path(__file__).resolve().parents[2]

PQC_CORE_CARGO_TOML = "safe-core-monorepo/crates/arkhe-pqc-core/Cargo.toml"
VERIFY_PRIMITIVES_ENVELOPE_RS = "safe-core-monorepo/crates/arkhe-verify-primitives/src/envelope.rs"
PQC_ADR_DOCS = (
    "safe-core-monorepo/docs/decisions/ADR-0001-two-pqc-crates.md",
    "safe-core-monorepo/docs/decisions/ADR-0002-pqc-crypto-agility-slh-dsa-fn-dsa.md",
)

ORBE_DOCS_DIR = "docs/orbe"

STATIC_DEFAULT_DOCS = (
    "README.md",
    "docs/INDEX.md",
    "arkhe-ui/README.md",
    "docs/specs/wormgraph-spec.md",
    "docs/specs/ovb-spec.md",
    "docs/specs/arkhe-vault.md",
    "docs/specs/arkhe-recovery.md",
    "docs/specs/arkhe-genesis.md",
    "docs/specs/arkhe-situated-agency.md",
    "docs/specs/tor-arkhe.md",
    "docs/specs/arkhe-verify-wasm-zk-identity.md",
    *PQC_ADR_DOCS,
)


def discover_orbe_docs(root: Path = ROOT) -> tuple[str, ...]:
    """Discover all Markdown files under `docs/orbe/` in deterministic POSIX order."""
    orbe_dir = root / ORBE_DOCS_DIR
    if not orbe_dir.is_dir():
        return ()
    return tuple(
        sorted(
            path.relative_to(root).as_posix() for path in orbe_dir.rglob("*.md") if path.is_file()
        )
    )


def discover_default_docs(root: Path = ROOT) -> tuple[str, ...]:
    """Return canonical default documentation files, including `docs/orbe/**/*.md`."""
    docs = list(STATIC_DEFAULT_DOCS)
    for doc_rel in discover_orbe_docs(root):
        if doc_rel not in docs:
            docs.append(doc_rel)
    return tuple(docs)


DEFAULT_DOCS = discover_default_docs(ROOT)

# Saídas de build não rastreadas pelo git que podem ser citadas legitimamente
# nos guias de desenvolvimento (ex.: dist/, dist-app/, pkg-web/, storybook-static/).
GENERATED_OUTPUT_PREFIXES = (
    "dist/",
    "dist-app/",
    "storybook-static/",
    "pkg-web/",
    "target/",
    "node_modules/",
    "crates/arkhe-verify-wasm/pkg-web",
    "safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web",
)

# Extensões conhecidas de arquivos locais no repositório.
KNOWN_FILE_EXTENSIONS = {
    ".bib",
    ".c",
    ".cfg",
    ".cjs",
    ".css",
    ".csv",
    ".h",
    ".html",
    ".icns",
    ".ico",
    ".js",
    ".json",
    ".lock",
    ".md",
    ".mjs",
    ".pl",
    ".png",
    ".py",
    ".rs",
    ".scad",
    ".sh",
    ".sol",
    ".svg",
    ".tex",
    ".tla",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".wasm",
    ".yaml",
    ".yml",
}

EXTERNAL_SCHEMES = (
    "http://",
    "https://",
    "mailto:",
    "tel:",
    "wss://",
    "ws://",
    "htree://",
    "data:",
    "did:",
)

FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
SHELL_PROMPT_CMD_RE = re.compile(r"^\s*\$\s+([A-Za-z0-9._-]+)")
CLI_TOKEN_RE = re.compile(r"\b([a-z][a-z0-9-]*-cli)\b")
CARGO_CMD_RE = re.compile(
    r"(?:^|[\s$`(&|;])cargo\s+(?:\+[A-Za-z0-9._-]+\s+)?"
    r"(run|test|build|check|clippy|doc|bench|tree|nextest)\b([^\n;&|]*)"
)
CARGO_PKG_FLAG_RE = re.compile(r"(?:^|\s)(?:-p|--package)(?:\s+|=)([A-Za-z0-9._<>/${}-]+)")
CARGO_BIN_FLAG_RE = re.compile(r"(?:^|\s)--bin(?:\s+|=)([A-Za-z0-9._<>/${}-]+)")
TOOLS_SCRIPT_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./:-])(?:\./)?(tools/scripts/[A-Za-z0-9_.-]+\.py)\b"
)

# External / non-repo CLI tools legitimately referenced in onboarding docs.
ALLOWED_EXTERNAL_CLI_BINARIES = frozenset(
    {
        "stone-cli",
        "wasm-bindgen-cli",
    }
)


def build_repo_tree(root: Path) -> set[str]:
    """Collect existing tracked and non-ignored repo files plus their parent directories."""
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    entries: set[str] = set()
    for rel in out.splitlines():
        rel = rel.strip()
        if not rel:
            continue
        if not (root / rel).exists():
            continue
        entries.add(rel)
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            entries.add("/".join(parts[:idx]))
    return entries


def strip_link_decorations(raw_target: str) -> str:
    """Extract the path portion of a Markdown link target."""
    target = raw_target.strip()
    if target.startswith("<") and ">" in target:
        target = target[1 : target.index(">")].strip()
    else:
        # Remove optional link title: path "title" or path 'title'
        parts = target.split(maxsplit=1)
        target = parts[0] if parts else ""
    target = target.split("#", 1)[0].split("?", 1)[0].strip()
    return target


def normalize_relative(base_dir: str, target: str) -> str | None:
    """Resolve target relative to base_dir (POSIX) and return None if it escapes repo root."""
    joined = posixpath.join(base_dir, target) if base_dir else target
    norm = posixpath.normpath(joined)
    if norm in ("", "."):
        return ""
    if norm == ".." or norm.startswith("../"):
        return None
    return norm.rstrip("/")


def is_generated_output(candidate: str) -> bool:
    """Return True if candidate refers to an untracked build output path."""
    cleaned = candidate.lstrip("./")
    for prefix in GENERATED_OUTPUT_PREFIXES:
        prefix_no_slash = prefix.rstrip("/")
        if (
            cleaned == prefix_no_slash
            or cleaned == prefix
            or cleaned.startswith(prefix_no_slash + "/")
        ):
            return True
    return False


def is_local_path_candidate(token: str) -> bool:
    """Heuristically identify backticked local repository file/directory paths."""
    if not token or any(ch.isspace() for ch in token):
        return False
    if token.startswith(EXTERNAL_SCHEMES):
        return False
    if token.startswith(("@", "/", "~", "-", "--", "$", "#", ".")):
        if not token.startswith(("./", "../", ".github/", ".storybook/", ".devcontainer/")):
            return False
    # Ignore globs, placeholders, ellipses, commands, or expressions.
    if any(ch in token for ch in ("*", "?", "<", ">", "…", ":", "$", "(", ")", "{", "}", "=")):
        return False
    if "..." in token or "/" not in token:
        return False
    if is_generated_output(token):
        return False

    # Relative prefix, explicit trailing slash, or known repository file extension.
    if token.startswith(("./", "../")) or token.endswith("/"):
        return True

    suffix = Path(token).suffix.lower()
    return suffix in KNOWN_FILE_EXTENSIONS


def iter_non_fenced_lines(text: str) -> list[tuple[int, str]]:
    """Return (1-based line_number, line_text) pairs outside fenced code blocks."""
    result: list[tuple[int, str]] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for lineno, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue
        if not in_fence:
            result.append((lineno, line))
    return result


def _parse_cargo_toml_manifest(cargo_path: Path) -> tuple[set[str], set[str]]:
    """Extract package names and binary target names without requiring Python 3.11+."""
    try:
        text = cargo_path.read_text(encoding="utf-8")
    except OSError:
        return set(), set()

    packages: set[str] = set()
    binaries: set[str] = set()
    section = ""
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            section = line
            continue
        if "=" not in line:
            continue
        key, val = (part.strip() for part in line.split("=", 1))
        if key != "name" or not (len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'")):
            continue
        name = val[1:-1]
        if section == "[[bin]]":
            binaries.add(name)
        elif section == "[package]":
            packages.add(name)
            if (cargo_path.parent / "src" / "main.rs").is_file():
                binaries.add(name)
    return packages, binaries


def _parse_cargo_toml_binaries(cargo_path: Path) -> set[str]:
    """Extract binary target names (`[[bin]]` and `src/main.rs`) without requiring Python 3.11+."""
    _, binaries = _parse_cargo_toml_manifest(cargo_path)
    return binaries


def discover_cargo_manifests(root: Path) -> tuple[set[str], set[str]]:
    """Collect Cargo package names and binary target names from tracked `Cargo.toml` files."""
    packages: set[str] = set()
    binaries: set[str] = set()
    out = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    for rel in out.splitlines():
        rel = rel.strip()
        if not rel.endswith("Cargo.toml"):
            continue
        cargo_path = root / rel
        if not cargo_path.is_file():
            continue
        pkg_names, bin_names = _parse_cargo_toml_manifest(cargo_path)
        packages.update(pkg_names)
        binaries.update(bin_names)

    return packages, binaries


def discover_cargo_binaries(root: Path) -> set[str]:
    """Collect real Cargo binary target names (`[[bin]]` and `src/main.rs`) across the repo."""
    _, binaries = discover_cargo_manifests(root)
    return binaries


def discover_cargo_packages(root: Path) -> set[str]:
    """Collect real Cargo `[package]` names across tracked `Cargo.toml` files."""
    packages, _ = discover_cargo_manifests(root)
    return packages


def _is_placeholder(value: str) -> bool:
    """Return True if a CLI argument token looks like a template placeholder."""
    return any(ch in value for ch in ("<", ">", "$", "{", "}", "*"))


def _check_cargo_flags(
    lineno: int,
    text_segment: str,
    cargo_packages: set[str],
    cargo_binaries: set[str],
    errors: list[tuple[int, str, str]],
) -> None:
    """Validate `-p`/`--package` and `--bin` flags in Cargo commands against manifests."""
    for cmd_match in CARGO_CMD_RE.finditer(text_segment):
        args_part = cmd_match.group(2)
        # Stop scanning Cargo flags at `--` (arguments passed to the binary/test harness).
        before_double_dash = args_part.split(" -- ", 1)[0]
        if before_double_dash.endswith(" --"):
            before_double_dash = before_double_dash[:-3]

        for pkg_match in CARGO_PKG_FLAG_RE.finditer(before_double_dash):
            pkg = pkg_match.group(1).strip("'\"`.,")
            if not pkg or _is_placeholder(pkg):
                continue
            if pkg not in cargo_packages:
                errors.append((lineno, "missing-cargo-package", pkg))

        for bin_match in CARGO_BIN_FLAG_RE.finditer(before_double_dash):
            bin_name = bin_match.group(1).strip("'\"`.,")
            if not bin_name or _is_placeholder(bin_name):
                continue
            if bin_name not in cargo_binaries:
                errors.append((lineno, "missing-cargo-bin", bin_name))


def check_document(
    doc_rel: str,
    root: Path,
    repo_tree: set[str],
    cargo_binaries: set[str] | None = None,
    cargo_packages: set[str] | None = None,
) -> list[tuple[int, str, str]]:
    """Return list of (line_number, kind, raw_target) errors for a single Markdown file."""
    doc_path = root / doc_rel
    if not doc_path.is_file():
        return [(1, "missing-doc", doc_rel)]

    if cargo_binaries is None or cargo_packages is None:
        discovered_packages, discovered_binaries = discover_cargo_manifests(root)
        if cargo_binaries is None:
            cargo_binaries = discovered_binaries
        if cargo_packages is None:
            cargo_packages = discovered_packages

    base_dir = "" if doc_path.parent == root else doc_path.parent.relative_to(root).as_posix()
    text = doc_path.read_text(encoding="utf-8")
    errors: list[tuple[int, str, str]] = []

    for lineno, line in iter_non_fenced_lines(text):
        external_link_spans: list[tuple[int, int]] = []
        # 1. Check relative Markdown links [text](target)
        external_link_spans: list[tuple[int, int]] = []
        for match in MD_LINK_RE.finditer(line):
            raw = match.group(1).strip()
            if not raw or raw.startswith("#"):
                continue
            if raw.startswith(EXTERNAL_SCHEMES):
                external_link_spans.append((match.start(), match.end()))
                continue
            target = strip_link_decorations(raw)
            if not target:
                continue
            if target.startswith(EXTERNAL_SCHEMES):
                external_link_spans.append((match.start(), match.end()))
                continue
            if target.startswith("/"):
                errors.append((lineno, "markdown-link", raw))
                continue
            resolved = normalize_relative(base_dir, target)
            if resolved is None or (resolved and resolved not in repo_tree):
                errors.append((lineno, "markdown-link", raw))

        # 2. Check backticked local file/directory paths
        for match in INLINE_CODE_RE.finditer(line):
            if any(
                start <= match.start() and match.end() <= end for start, end in external_link_spans
            ):
                continue
            token = match.group(1).strip()
            if not is_local_path_candidate(token):
                continue
            target = token.rstrip("/")
            if token.startswith(("./", "../")):
                resolved = normalize_relative(base_dir, target)
                if resolved is None or (resolved and resolved not in repo_tree):
                    errors.append((lineno, "backtick-path", token))
            else:
                rel_from_doc = normalize_relative(base_dir, target)
                rel_from_root = normalize_relative("", target)
                exists_from_doc = rel_from_doc is not None and (
                    rel_from_doc == "" or rel_from_doc in repo_tree
                )
                exists_from_root = rel_from_root is not None and (
                    rel_from_root == "" or rel_from_root in repo_tree
                )
                if not (exists_from_doc or exists_from_root):
                    errors.append((lineno, "backtick-path", token))

    # 3. Check `$ <cmd>` invocations inside fenced blocks for nonexistent `*-cli` binaries
    in_fence = False
    fence_char = ""
    fence_len = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = FENCE_RE.match(line)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                fence_char = ""
                fence_len = 0
            continue

        if in_fence:
            cmd_match = SHELL_PROMPT_CMD_RE.match(line)
            if cmd_match:
                cmd = cmd_match.group(1)
                if (
                    cmd.endswith("-cli")
                    and cmd not in cargo_binaries
                    and cmd not in ALLOWED_EXTERNAL_CLI_BINARIES
                ):
                    errors.append((lineno, "missing-cli-binary", cmd))
            _check_cargo_flags(lineno, line, cargo_packages, cargo_binaries, errors)
        else:
            for inline_match in INLINE_CODE_RE.finditer(line):
                token = inline_match.group(1).strip()
                _check_cargo_flags(lineno, token, cargo_packages, cargo_binaries, errors)
                if "/" in token:
                    continue
                for cli_match in CLI_TOKEN_RE.finditer(token):
                    cli_name = cli_match.group(1)
                    if (
                        cli_name not in cargo_binaries
                        and cli_name not in cargo_packages
                        and cli_name not in ALLOWED_EXTERNAL_CLI_BINARIES
                    ):
                        errors.append((lineno, "missing-cli-binary", cli_name))

    # 4. In README.md, verify that every `tools/scripts/<file>.py` reference exists on disk
    if doc_rel == "README.md":
        for lineno, line in enumerate(text.splitlines(), start=1):
            for script_match in TOOLS_SCRIPT_REF_RE.finditer(line):
                script_rel = script_match.group(1)
                if not (root / script_rel).is_file():
                    if not any(
                        err_line == lineno and err_target == script_rel
                        for err_line, _, err_target in errors
                    ):
                        errors.append((lineno, "missing-tools-script", script_rel))

    return errors


SUITE_AS_STR_FN_RE = re.compile(
    r"pub\s+const\s+fn\s+as_str\s*\(\s*self\s*\)\s*->\s*&'static\s+str\s*\{(?P<body>.*?)\n\s*\}",
    re.DOTALL,
)
SUITE_AS_STR_ARM_RE = re.compile(r'Self::[A-Za-z0-9_]+\s*=>\s*"([^"]+)"')


def _extract_suite_id_labels(envelope_text: str) -> list[str]:
    """Parse canonical `SuiteId::as_str()` labels from `envelope.rs`."""
    fn_match = SUITE_AS_STR_FN_RE.search(envelope_text)
    if not fn_match:
        return []
    return SUITE_AS_STR_ARM_RE.findall(fn_match.group("body"))


def _contains_version_token(text: str, version: str) -> bool:
    return re.search(rf"(?<![0-9.]){re.escape(version)}(?![0-9.])", text) is not None


def _contains_identifier_token(text: str, token: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])", text) is not None


def check_pqc_adr_sync(root: Path = ROOT) -> list[tuple[str, int, str, str]]:
    """Verify ADR-0001 and ADR-0002 match `arkhe-pqc-core` version/features and `SuiteId` labels."""
    errors: list[tuple[str, int, str, str]] = []

    cargo_path = root / PQC_CORE_CARGO_TOML
    if not cargo_path.is_file():
        return [(PQC_CORE_CARGO_TOML, 1, "missing-pqc-manifest", PQC_CORE_CARGO_TOML)]

    manifest = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    version = str(manifest.get("package", {}).get("version", "")).strip()
    if not version:
        errors.append(
            (PQC_CORE_CARGO_TOML, 1, "missing-pqc-version", "package.version absent in Cargo.toml")
        )
    features = [name for name in manifest.get("features", {}) if name != "default"]

    envelope_path = root / VERIFY_PRIMITIVES_ENVELOPE_RS
    if not envelope_path.is_file():
        errors.append(
            (VERIFY_PRIMITIVES_ENVELOPE_RS, 1, "missing-envelope-rs", VERIFY_PRIMITIVES_ENVELOPE_RS)
        )
        suite_labels: list[str] = []
    else:
        suite_labels = _extract_suite_id_labels(envelope_path.read_text(encoding="utf-8"))
        if not suite_labels:
            errors.append(
                (
                    VERIFY_PRIMITIVES_ENVELOPE_RS,
                    1,
                    "unparsed-suite-id-labels",
                    "failed to parse SuiteId::as_str() labels from envelope.rs",
                )
            )

    for doc_rel in PQC_ADR_DOCS:
        doc_path = root / doc_rel
        if not doc_path.is_file():
            errors.append((doc_rel, 1, "missing-pqc-adr", doc_rel))
            continue

        text = doc_path.read_text(encoding="utf-8")
        if version and not _contains_version_token(text, version):
            errors.append(
                (
                    doc_rel,
                    1,
                    "pqc-adr-version-drift",
                    f"arkhe-pqc-core version '{version}' missing from {doc_rel}",
                )
            )

        for feature in features:
            if not _contains_identifier_token(text, feature):
                errors.append(
                    (
                        doc_rel,
                        1,
                        "pqc-adr-feature-drift",
                        f"arkhe-pqc-core feature '{feature}' missing from {doc_rel}",
                    )
                )

        for label in suite_labels:
            if not _contains_identifier_token(text, label):
                errors.append(
                    (
                        doc_rel,
                        1,
                        "pqc-adr-suite-drift",
                        f"SuiteId label '{label}' missing from {doc_rel}",
                    )
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify relative Markdown links, local paths, Cargo packages, and CLI binaries "
            "in onboarding docs."
        )
    )
    parser.add_argument(
        "--files",
        nargs="+",
        default=None,
        help="Repository-relative Markdown files to validate.",
    )
    parsed = parser.parse_args()
    files = list(parsed.files) if parsed.files is not None else list(discover_default_docs(ROOT))

    repo_tree = build_repo_tree(ROOT)
    cargo_packages, cargo_binaries = discover_cargo_manifests(ROOT)
    total_errors = 0

    for doc_rel in files:
        doc_errors = check_document(doc_rel, ROOT, repo_tree, cargo_binaries, cargo_packages)
        for lineno, kind, target in doc_errors:
            total_errors += 1
            print(
                f"::error file={doc_rel},line={lineno}::broken {kind} '{target}' "
                f"in {doc_rel}:{lineno}"
            )

    if any(doc_rel in PQC_ADR_DOCS for doc_rel in files):
        for doc_rel, lineno, kind, detail in check_pqc_adr_sync(ROOT):
            total_errors += 1
            print(f"::error file={doc_rel},line={lineno}::{kind}: {detail}")

    if total_errors > 0:
        print(
            f"docs-hygiene FAILED: {total_errors} broken local reference(s) or drift error(s) "
            f"across {len(files)} file(s)."
        )
        return 1

    print(f"ok: docs-hygiene passed ({len(files)} file(s) checked, 0 broken paths).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
