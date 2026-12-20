#!/usr/bin/env python3
"""Guarda bloqueante de CI: garante no máximo um `[workspace]` Cargo por repositório.

Verifica todos os `Cargo.toml` no repositório (ignorando `target/` e `.git/`) e falha
com código de saída 1 caso exista mais de uma declaração `[workspace]` ou caso o
único `[workspace]` não esteja no `Cargo.toml` da raiz do repositório.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import tomllib

WORKSPACE_HEADER_RE = re.compile(r"^\s*\[workspace(?:\]|\.)", re.MULTILINE)


def has_workspace_table(path: Path) -> bool:
    raw = path.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(raw)
        return "workspace" in data
    except tomllib.TOMLDecodeError:
        return bool(WORKSPACE_HEADER_RE.search(raw))


def find_workspaces(repo_root: Path) -> list[Path]:
    found: list[Path] = []
    for cargo_toml in sorted(repo_root.rglob("Cargo.toml")):
        parts = cargo_toml.relative_to(repo_root).parts
        if any(p in (".git", "target", "node_modules", ".venv") for p in parts):
            continue
        if has_workspace_table(cargo_toml):
            found.append(cargo_toml.relative_to(repo_root))
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida que o repositório possui no máximo um [workspace] Cargo na raiz."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Caminho da raiz do repositório (padrão: diretório atual).",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    workspaces = find_workspaces(repo_root)
    if len(workspaces) > 1:
        print(
            "::error::Detectados múltiplos Cargo [workspace] (limite: 1 na raiz):",
            file=sys.stderr,
        )
        for ws in workspaces:
            print(f"  - {ws.as_posix()}", file=sys.stderr)
        return 1

    if len(workspaces) == 1 and workspaces[0] != Path("Cargo.toml"):
        print(
            f"::error::O único [workspace] deve ficar em Cargo.toml na raiz, encontrado em {workspaces[0].as_posix()}",
            file=sys.stderr,
        )
        return 1

    print(
        f"OK: {len(workspaces)} Cargo [workspace] encontrado(s) em {repo_root.name}: "
        f"{[w.as_posix() for w in workspaces]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
