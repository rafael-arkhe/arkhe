#!/usr/bin/env python3
"""Auditor de higiene de workflows do GitHub Actions.

Verifica todos os arquivos YAML não vazios em `.github/workflows/`:
  1. Presença de bloco `concurrency` de nível superior com `group` e `cancel-in-progress`.
  2. Proibição de `fail-fast: true` em matrizes de jobs (`strategy.matrix`).
  3. Obrigatoriedade de `fail-fast: false` explícito em matrizes multiplataforma
     (matrizes que definem `os` ou `target` diretamente ou via `include`).
  4. Proibição de `cancel-in-progress: true` incondicional em workflows de release,
     tag ou assinatura Cosign.
  5. Proibição de `concurrency.group` iniciado por `${{ github.workflow }}` sem
     prefixo distinto em workflows com gatilho `workflow_call` (evita colisão
     com o chamador e `startup_failure` com 0 jobs).

Uso:
  python3 tools/scripts/check_workflow_hygiene.py [--workflows-dir .github/workflows]
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WORKFLOWS_DIR = ROOT / ".github" / "workflows"


@dataclass
class Finding:
    path: Path
    rule: str
    message: str


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _parse_top_level_block(lines: list[str], key: str) -> list[str] | None:
    pattern = re.compile(rf"^{re.escape(key)}\s*:(.*)$")
    for idx, raw in enumerate(lines):
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned or cleaned.startswith(" "):
            continue
        match = pattern.match(cleaned)
        if not match:
            continue
        inline = match.group(1).strip()
        block: list[str] = []
        if inline:
            block.append(inline)
        for sub in lines[idx + 1 :]:
            sub_clean = _strip_comment(sub).rstrip()
            if not sub_clean:
                continue
            if _indent_of(sub_clean) == 0:
                break
            block.append(sub_clean)
        return block
    return None


def _has_workflow_call(on_block: list[str] | None) -> bool:
    if not on_block:
        return False
    on_joined = "\n".join(on_block)
    if re.search(r"^\s+workflow_call\s*:", on_joined, re.M):
        return True
    first = on_block[0].strip()
    if first == "workflow_call":
        return True
    if first.startswith("[") and re.search(r"\bworkflow_call\b", first):
        return True
    return False


def _is_release_or_signing_workflow(path: Path, text: str, on_block: list[str] | None) -> bool:
    name_lower = path.name.lower()
    if "release" in name_lower or "staging-promotion" in name_lower:
        return True
    if on_block:
        on_joined = "\n".join(on_block)
        has_pr = bool(re.search(r"\bpull_request\b", on_joined))
        has_tags = bool(re.search(r"^\s+tags\s*:", on_joined, re.M))
        if has_tags and not has_pr:
            return True
    if "cosign sign" in text and not re.search(r"\bpull_request\b", "\n".join(on_block or [])):
        return True
    return False


def _audit_matrices(path: Path, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    n = len(lines)
    i = 0
    while i < n:
        cleaned = _strip_comment(lines[i]).rstrip()
        match = re.match(r"^(\s+)strategy\s*:\s*$", cleaned)
        if not match:
            i += 1
            continue
        strat_indent = len(match.group(1))
        block_lines: list[str] = []
        j = i + 1
        while j < n:
            sub = _strip_comment(lines[j]).rstrip()
            if not sub:
                j += 1
                continue
            if _indent_of(sub) <= strat_indent:
                break
            block_lines.append(sub)
            j += 1

        block_text = "\n".join(block_lines)
        has_matrix = bool(re.search(r"^\s+matrix\s*:", block_text, re.M))
        if has_matrix:
            ff_match = re.search(r"^\s+fail-fast\s*:\s*(\S+)", block_text, re.M)
            if ff_match:
                val = ff_match.group(1).strip().strip("'\"").lower()
                if val == "true":
                    findings.append(
                        Finding(
                            path=path,
                            rule="matrix-fail-fast",
                            message=(
                                f"linha {i + 1}: `strategy.fail-fast: true` proibido; "
                                "use `fail-fast: false` para reportar todos os alvos."
                            ),
                        )
                    )
            else:
                is_multiplatform = bool(
                    re.search(r"^\s+(?:-\s+)?(?:os|target)\s*:", block_text, re.M)
                )
                if is_multiplatform:
                    findings.append(
                        Finding(
                            path=path,
                            rule="matrix-fail-fast-missing",
                            message=(
                                f"linha {i + 1}: matriz multiplataforma sem `fail-fast: false` "
                                "explicito (o padrao do GitHub Actions e `true`)."
                            ),
                        )
                    )
        i = j
    return findings


def audit_workflow_file(path: Path) -> list[Finding]:
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return []

    lines = text.splitlines()
    findings: list[Finding] = []

    conc_block = _parse_top_level_block(lines, "concurrency")
    on_block = _parse_top_level_block(lines, "on")

    if conc_block is None:
        findings.append(
            Finding(
                path=path,
                rule="missing-concurrency",
                message="bloco `concurrency` de nivel superior ausente.",
            )
        )
    else:
        conc_text = "\n".join(conc_block)
        group_match = re.search(r"\bgroup\s*:\s*(.+)", conc_text)
        cip_match = re.search(r"\bcancel-in-progress\s*:\s*(.+)", conc_text)
        if not group_match:
            findings.append(
                Finding(
                    path=path,
                    rule="concurrency-missing-group",
                    message="bloco `concurrency` sem campo `group`.",
                )
            )
        else:
            group_val = group_match.group(1).strip().strip("'\"")
            if _has_workflow_call(on_block) and re.match(
                r"^\$\{\{\s*github\.workflow\s*\}\}", group_val
            ):
                findings.append(
                    Finding(
                        path=path,
                        rule="reusable-concurrency-collision",
                        message=(
                            "workflow com `workflow_call` nao pode iniciar `concurrency.group` "
                            "com `${{ github.workflow }}` sem prefixo distinto "
                            "(ex.: `reusable-<nome>-${{ github.ref }}`)."
                        ),
                    )
                )
        if not cip_match:
            findings.append(
                Finding(
                    path=path,
                    rule="concurrency-missing-cancel-in-progress",
                    message="bloco `concurrency` sem campo `cancel-in-progress`.",
                )
            )
        else:
            cip_val = cip_match.group(1).strip().strip("'\"").lower()
            if cip_val == "true" and _is_release_or_signing_workflow(path, text, on_block):
                findings.append(
                    Finding(
                        path=path,
                        rule="release-cancel-in-progress",
                        message=(
                            "workflow de release/tag/assinatura nao pode usar "
                            "`cancel-in-progress: true`."
                        ),
                    )
                )

    findings.extend(_audit_matrices(path, lines))
    return findings


def audit_workflows_dir(workflows_dir: Path) -> tuple[int, list[Finding]]:
    if not workflows_dir.is_dir():
        return 0, []
    files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    findings: list[Finding] = []
    checked = 0
    for wf in files:
        if wf.read_text(encoding="utf-8").strip():
            checked += 1
        findings.extend(audit_workflow_file(wf))
    return checked, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita higiene de workflows do GitHub Actions (concurrency e fail-fast)."
    )
    parser.add_argument(
        "--workflows-dir",
        type=Path,
        default=DEFAULT_WORKFLOWS_DIR,
        help="Diretorio contendo workflows YAML (padrao: .github/workflows).",
    )
    args = parser.parse_args(argv)

    checked, findings = audit_workflows_dir(args.workflows_dir)
    if findings:
        print(
            f"::error::workflow-hygiene falhou com {len(findings)} violacao(oes) "
            f"em {args.workflows_dir}:"
        )
        for item in findings:
            print(f"  - [{item.rule}] {item.path.name}: {item.message}")
        return 1

    print(f"ok: workflow-hygiene passou em {checked} workflow(s) de {args.workflows_dir}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
