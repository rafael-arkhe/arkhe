#!/usr/bin/env python3
"""Auditoria de cadeia de suprimentos para workflows e ações compostas do GitHub Actions.

Verifica todos os arquivos `.github/workflows/*.yml`, `.github/workflows/*.yaml`,
`.github/actions/**/action.yml` e `.github/actions/**/action.yaml` contra:
1. Referências externas `uses:` não fixadas em SHA de commit de 40 caracteres hexadecimais.
2. Etapas shell com pipes remotos não verificados (`curl`/`wget` para `sh`/`bash`/`zsh`).
3. Etapas shell com `git clone` não fixado (prefira `actions/checkout` com SHA fixado).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
USES_LINE_RE = re.compile(r"""^\s*(?:-\s*)?uses:\s*["']?([^"'#\s]+)["']?""")
REMOTE_PIPE_RE = re.compile(
    r"""(?:\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:env\s+[^\s]+\s+)?(?:sh|bash|zsh|dash)\b)"""
    r"""|(?:\b(?:sh|bash|zsh|dash)\b[^#\n]*<\(\s*(?:curl|wget)\b)""",
    re.IGNORECASE,
)
GIT_CLONE_RE = re.compile(r"""\bgit\s+clone\b""")


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    message: str


def iter_workflow_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        files.extend(workflows_dir.glob("*.yml"))
        files.extend(workflows_dir.glob("*.yaml"))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        files.extend(actions_dir.rglob("action.yml"))
        files.extend(actions_dir.rglob("action.yaml"))
    return sorted(set(files))


def strip_inline_comment(line: str) -> str:
    """Remove comentários `# ...` fora de aspas simples ou duplas."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def audit_workflow(repo_root: Path, wf_path: Path) -> tuple[int, int, list[Finding]]:
    rel_path = wf_path.relative_to(repo_root).as_posix()
    findings: list[Finding] = []
    external_uses = 0
    pinned_uses = 0

    lines = wf_path.read_text(encoding="utf-8").splitlines()
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue

        uses_match = USES_LINE_RE.match(raw_line)
        if uses_match:
            ref = uses_match.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://"):
                external_uses += 1
                if "@" not in ref:
                    findings.append(
                        Finding(
                            file=rel_path,
                            line=lineno,
                            rule="unpinned-action",
                            message=(
                                f"Referência externa '{ref}' sem SHA de commit de 40 caracteres."
                            ),
                        )
                    )
                else:
                    action, version = ref.rsplit("@", 1)
                    if SHA40_RE.match(version):
                        pinned_uses += 1
                    else:
                        findings.append(
                            Finding(
                                file=rel_path,
                                line=lineno,
                                rule="unpinned-action",
                                message=(
                                    f"Ação '{action}@{version}' usa referência mutável; "
                                    "fixe em um SHA de commit de 40 caracteres hexadecimais."
                                ),
                            )
                        )
            continue

        code_part = strip_inline_comment(raw_line)
        if REMOTE_PIPE_RE.search(code_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule="unverified-remote-pipe",
                    message=(
                        "Execução remota via pipe (`curl`/`wget | sh`) detectada; "
                        "baixe artefato fixado e verifique o digest SHA-256 antes de executar."
                    ),
                )
            )
        if GIT_CLONE_RE.search(code_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule="unpinned-git-clone",
                    message=(
                        "Uso de `git clone` em etapa shell detectado; "
                        "utilize `actions/checkout` fixado em SHA de commit de 40 caracteres."
                    ),
                )
            )

    return external_uses, pinned_uses, findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita fixação de SHAs e etapas shell em workflows do GitHub Actions."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Raiz do repositório a auditar (padrão: diretório atual).",
    )
    parser.add_argument(
        "--repository-name",
        default="",
        help="Nome opcional do repositório para o relatório JSON.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o relatório JSON de auditoria.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    workflow_files = iter_workflow_files(repo_root)

    total_external = 0
    total_pinned = 0
    all_findings: list[Finding] = []

    for wf_path in workflow_files:
        ext, pinned, findings = audit_workflow(repo_root, wf_path)
        total_external += ext
        total_pinned += pinned
        all_findings.extend(findings)

    report = {
        "repository": args.repository_name or repo_root.name,
        "workflows_scanned": len(workflow_files),
        "external_uses_total": total_external,
        "external_uses_pinned": total_pinned,
        "violations_count": len(all_findings),
        "violations": [asdict(f) for f in all_findings],
    }

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    for finding in all_findings:
        print(
            f"::error file={finding.file},line={finding.line}::[{finding.rule}] {finding.message}"
        )

    print(
        f"ci-supply-chain-guard: {len(workflow_files)} workflow(s) auditado(s), "
        f"{total_pinned}/{total_external} referência(s) externa(s) fixada(s) em SHA, "
        f"{len(all_findings)} violação(ões)."
    )

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
