#!/usr/bin/env python3
"""Guarda de CI contra regressão linguística pt-PT em superfícies CLI/TUI/MCP.

Verifica literais de string em arquivos de CLI, TUI e MCP para garantir a
padronização em pt-BR e bloquear a reintrodução de termos pt-PT proibidos.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

DEFAULT_TARGETS = [
    ROOT / "safe-core-monorepo/crates/arkhe-verify/src/main.rs",
    ROOT / "safe-core-monorepo/crates/arkhe-verify/src/sanitize.rs",
    ROOT / "safe-core-monorepo/crates/arkhe-verify/src/gguf.rs",
    ROOT / "safe-core-monorepo/crates/arkhe-mcp/src/server.rs",
    ROOT / "verification/arkhe-proof-release/loader/src/bin/release.rs",
]

FORBIDDEN_TERMS = [
    ("ficheiro", "arquivo"),
    ("ficheiros", "arquivos"),
    ("descodificado", "decodificado"),
    ("descodificados", "decodificados"),
    ("descodificar", "decodificar"),
    ("secção", "seção"),
    ("secções", "seções"),
    ("facto", "fato"),
    ("factos", "fatos"),
    ("ecrã", "tela"),
    ("ecrãs", "telas"),
    ("artefacto", "artefato"),
    ("artefactos", "artefatos"),
    ("utilizador", "usuário"),
    ("utilizadores", "usuários"),
    ("incorrecto", "incorreto"),
    ("incorrecta", "incorreta"),
    ("por omissão", "por padrão"),
    ("escreve o prompt", "digite o prompt"),
]

STRING_LITERAL_RE = re.compile(r'"(?:\\.|[^"\\])*"')
FORBIDDEN_PATTERNS = [
    (
        term,
        replacement,
        re.compile(rf"(?i)(?<![A-Za-zÀ-ÖØ-öø-ÿ_]){re.escape(term)}(?![A-Za-zÀ-ÖØ-öø-ÿ_])"),
    )
    for term, replacement in FORBIDDEN_TERMS
]


def scan_file(path: Path) -> list[str]:
    violations: list[str] = []
    text = path.read_text(encoding="utf-8")
    for line_no, line in enumerate(text.splitlines(), start=1):
        for match in STRING_LITERAL_RE.finditer(line):
            literal = match.group(0)
            for term, replacement, pattern in FORBIDDEN_PATTERNS:
                if pattern.search(literal):
                    violations.append(
                        f"{path}:{line_no}: termo pt-PT proibido '{term}' "
                        f"(use '{replacement}') em {literal}"
                    )
    return violations


def main(argv: list[str]) -> int:
    targets = [Path(arg) for arg in argv] if argv else DEFAULT_TARGETS
    violations: list[str] = []
    for target in targets:
        if not target.exists():
            print(f"ERRO: alvo não encontrado: {target}", file=sys.stderr)
            return 2
        violations.extend(scan_file(target))

    if violations:
        print(
            "ERRO: regressão linguística pt-PT detectada em superfícies CLI/TUI/MCP:",
            file=sys.stderr,
        )
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1

    print("OK: nenhum termo pt-PT proibido encontrado nas superfícies CLI/TUI/MCP.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
