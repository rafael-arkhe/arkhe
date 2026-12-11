#!/usr/bin/env python3
"""Documentation hygiene guard for onboarding guides.

Verifica links Markdown relativos e caminhos locais entre crases (`path/to/file`)
nos documentos de onboarding (por padrão: README.md, docs/INDEX.md e
arkhe-ui/README.md) contra a árvore do repositório.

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

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_DOCS = (
    "README.md",
    "docs/INDEX.md",
    "arkhe-ui/README.md",
)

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
        if not token.startswith(("./", "../", ".github/", ".storybook/")):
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


def check_document(doc_rel: str, root: Path, repo_tree: set[str]) -> list[tuple[int, str, str]]:
    """Return list of (line_number, kind, raw_target) errors for a single Markdown file."""
    doc_path = root / doc_rel
    if not doc_path.is_file():
        return [(1, "missing-doc", doc_rel)]

    base_dir = "" if doc_path.parent == root else doc_path.parent.relative_to(root).as_posix()
    text = doc_path.read_text(encoding="utf-8")
    errors: list[tuple[int, str, str]] = []

    for lineno, line in iter_non_fenced_lines(text):
        # 1. Check relative Markdown links [text](target)
        for match in MD_LINK_RE.finditer(line):
            raw = match.group(1).strip()
            if not raw or raw.startswith("#") or raw.startswith(EXTERNAL_SCHEMES):
                continue
            target = strip_link_decorations(raw)
            if not target or target.startswith(EXTERNAL_SCHEMES):
                continue
            if target.startswith("/"):
                errors.append((lineno, "markdown-link", raw))
                continue
            resolved = normalize_relative(base_dir, target)
            if resolved is None or (resolved and resolved not in repo_tree):
                errors.append((lineno, "markdown-link", raw))

        # 2. Check backticked local file/directory paths
        for match in INLINE_CODE_RE.finditer(line):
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

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify relative Markdown links and backticked local paths in onboarding docs."
    )
    parser.add_argument(
        "--files",
        nargs="+",
        default=list(DEFAULT_DOCS),
        help="Repository-relative Markdown files to validate.",
    )
    parsed = parser.parse_args()

    repo_tree = build_repo_tree(ROOT)
    total_errors = 0

    for doc_rel in parsed.files:
        doc_errors = check_document(doc_rel, ROOT, repo_tree)
        for lineno, kind, target in doc_errors:
            total_errors += 1
            print(
                f"::error file={doc_rel},line={lineno}::broken {kind} '{target}' "
                f"in {doc_rel}:{lineno}"
            )

    if total_errors > 0:
        print(
            f"docs-hygiene FAILED: {total_errors} broken local reference(s) across "
            f"{len(parsed.files)} file(s)."
        )
        return 1

    print(f"ok: docs-hygiene passed ({len(parsed.files)} file(s) checked, 0 broken paths).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
