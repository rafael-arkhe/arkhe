#!/usr/bin/env python3
"""Guarda estático de CI para detectar usos diretos de `TdxVerifier::verify_async`
em código de produção fora de testes offline autorizados.

Uso:
    python3 tools/scripts/check_tee_verify_async.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCAN_ROOT = REPO_ROOT / "safe-core-monorepo" / "crates"

# Chamadas diretas `.verify_async(` ou `::verify_async(`.
VERIFY_ASYNC_CALL_RE = re.compile(r"(?:\.|::)verify_async\s*\(")

# Diretiva explícita exigida caso um chamador de produção realmente precise do
# comportamento degradado/offline de `verify_async` com justificativa documentada.
ALLOW_MARKER = "arkhe-tee:allow-verify-async:"

# Arquivos internos do próprio `arkhe-tee` onde `verify_async` é definido ou
# encapsulado pelos próprios métodos de compatibilidade (`verify_async_strict`,
# `verify_async_with_claim`, `verify`).
ALLOWED_INTERNAL_FILES = {
    "safe-core-monorepo/crates/arkhe-tee/src/verifier.rs",
}


def is_test_path(rel_path: str) -> bool:
    parts = Path(rel_path).parts
    return "tests" in parts or "benches" in parts or "examples" in parts


def find_violations(root: Path = SCAN_ROOT) -> list[tuple[str, int, str]]:
    violations: list[tuple[str, int, str]] = []
    if not root.exists():
        return violations

    for rs_file in sorted(root.rglob("*.rs")):
        rel_path = rs_file.relative_to(REPO_ROOT).as_posix()
        if rel_path in ALLOWED_INTERNAL_FILES or is_test_path(rel_path):
            continue

        lines = rs_file.read_text(encoding="utf-8").splitlines()
        in_cfg_test = False
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if stripped.startswith("#[cfg(test)]"):
                in_cfg_test = True
            if in_cfg_test:
                continue
            if stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
                continue

            if VERIFY_ASYNC_CALL_RE.search(line):
                prev_line = lines[idx - 2] if idx >= 2 else ""
                if ALLOW_MARKER in line or ALLOW_MARKER in prev_line:
                    continue
                violations.append((rel_path, idx, stripped))

    return violations


def main() -> int:
    violations = find_violations()
    if violations:
        print(
            "ERRO: uso direto de `TdxVerifier::verify_async` detectado em código de produção.\n"
            "Prefira `TdxVerifier::verify_async_strict` (fail-closed em `degraded: true` ou "
            "`CollateralValidity::StaleCache`).\n"
            f"Se o uso offline/degradado for intencional, documente com `// {ALLOW_MARKER} <motivo>`:"
        )
        for rel_path, lineno, content in violations:
            print(f"  - {rel_path}:{lineno}: {content}")
        return 1

    print("OK: nenhum uso direto não autorizado de `verify_async` em código de produção.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
