#!/usr/bin/env python3
"""Centralized guardrail auditor for Arkhe repositories.

Validates:
1. `.pre-commit-config.yaml` presence, YAML structure, hook integrity, and
   40-character commit SHA pinning on remote hook repositories.
2. Cross-repository `rafael-arkhe/arkhe/.github/workflows/...` `uses:` references
   in `.github/workflows/*.yml` are pinned to a full 40-character commit SHA.
3. Workflow paths and job IDs referenced in `AGENTS.md` exist in the repository's
   `.github/workflows/*.yml` definitions.
4. Strict `Cargo.toml` TOML syntax and duplicate-key preflight across every
   tracked `Cargo.toml` in the repository using stdlib `tomllib`.
5. CI-to-local parity: every fast Python guardrail script invoked in
   `.github/workflows/*.yml` is registered in `.pre-commit-config.yaml` and
   documented in `AGENTS.md`.

Uses only the Python 3.10+ standard library so it can run in any CI runner
without installing third-party packages.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
WORKFLOW_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses:\s*['\"]?(rafael-arkhe/arkhe/\.github/workflows/[^@'\"\s#]+)@([^'\"\s#]+)['\"]?"
)
WORKFLOW_PATH_RE = re.compile(r"`(\.github/workflows/[A-Za-z0-9._-]+\.ya?ml)`")
JOB_REF_RE = re.compile(
    r"\bjobs?\b(?:\s+obrigat[óo]rios?)?\s+(`[^`]+`(?:\s*(?:,|e)\s*`[^`]+`)*)",
    re.IGNORECASE,
)
BACKTICK_TOKEN_RE = re.compile(r"`([A-Za-z0-9][A-Za-z0-9._-]*)`")
YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(.*)$")
TOML_ERR_LINE_RE = re.compile(r"\(at line (\d+)")
CI_PYTHON_GUARDRAIL_RE = re.compile(
    r"\bpython3?\s+((?:tools/scripts|scripts(?:/ci)?)/(?:check_[A-Za-z0-9_]+\.py|[A-Za-z0-9_]+_guard\.py))\b([^\n]*)"
)
IGNORED_TOML_SCAN_DIRS = frozenset(
    {".git", "target", "node_modules", ".guardrail-hub-tools", ".venv", "__pycache__"}
)
IGNORED_LINT_SCAN_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".guardrail-hub-tools",
        ".venv",
        "__pycache__",
        "lib",
        "dist",
        "dist-app",
        "dist-desktop",
        "build",
        "vendor",
        "evidence",
        "evals",
        "iteration-2",
        "akash",
        "review",
        "fixtures",
        "test_fixtures",
    }
)


@dataclass
class Finding:
    category: str
    file: str
    line: int
    message: str


def _parse_bool(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _strip_yaml_scalar(raw: str) -> str:
    text = raw.strip()
    if not text:
        return ""
    if text[0] in {"'", '"'}:
        quote = text[0]
        end_idx = text.find(quote, 1)
        if end_idx != -1:
            return text[1:end_idx]
    if " #" in text:
        text = text.split(" #", 1)[0].strip()
    elif text.startswith("#"):
        return ""
    return text.strip("'\"")


def validate_precommit_config(
    repo_root: Path,
    precommit_rel: str,
    enforce_sha_pins: bool,
) -> list[Finding]:
    findings: list[Finding] = []
    config_path = repo_root / precommit_rel
    if not config_path.is_file():
        findings.append(
            Finding(
                category="precommit",
                file=precommit_rel,
                line=1,
                message=f"Arquivo obrigatório '{precommit_rel}' não encontrado.",
            )
        )
        return findings

    content = config_path.read_text(encoding="utf-8")
    lines = content.splitlines()
    if not any(ln.strip() and not ln.lstrip().startswith("#") for ln in lines):
        findings.append(
            Finding(
                category="precommit",
                file=precommit_rel,
                line=1,
                message=f"Arquivo '{precommit_rel}' está vazio.",
            )
        )
        return findings

    has_repos_root = False
    repos: list[dict[str, object]] = []
    current_repo: dict[str, object] | None = None
    current_hook: dict[str, object] | None = None
    in_hooks = False
    repo_indent: int | None = None
    hook_indent: int | None = None

    for idx, raw_line in enumerate(lines, start=1):
        if "\t" in raw_line:
            findings.append(
                Finding(
                    category="precommit",
                    file=precommit_rel,
                    line=idx,
                    message="Indentação com TAB não é permitida em YAML.",
                )
            )
            continue

        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if indent == 0:
            in_hooks = False
            current_repo = None
            current_hook = None
            if stripped.startswith("repos:"):
                has_repos_root = True
            continue

        if not has_repos_root:
            continue

        if stripped.startswith("- repo:"):
            repo_val = _strip_yaml_scalar(stripped[len("- repo:") :])
            current_repo = {
                "repo": repo_val,
                "line": idx,
                "rev": None,
                "rev_line": idx,
                "hooks": [],
            }
            repos.append(current_repo)
            repo_indent = indent
            in_hooks = False
            current_hook = None
            hook_indent = None
            continue

        if current_repo is None or repo_indent is None:
            continue

        if indent <= repo_indent and not stripped.startswith("- "):
            in_hooks = False
            current_hook = None

        if not in_hooks:
            if stripped.startswith("rev:"):
                current_repo["rev"] = _strip_yaml_scalar(stripped[len("rev:") :])
                current_repo["rev_line"] = idx
            elif stripped.startswith("hooks:"):
                in_hooks = True
                current_hook = None
                hook_indent = None
            continue

        # Inside hooks list
        if stripped.startswith("- id:"):
            hook_val = _strip_yaml_scalar(stripped[len("- id:") :])
            current_hook = {"id": hook_val, "line": idx}
            cast_hooks = current_repo["hooks"]
            assert isinstance(cast_hooks, list)
            cast_hooks.append(current_hook)
            hook_indent = indent
            continue

        if current_hook is not None and hook_indent is not None and indent > hook_indent:
            key_match = YAML_KEY_RE.match(stripped)
            if key_match:
                key = key_match.group(1)
                val = _strip_yaml_scalar(key_match.group(2))
                current_hook[key] = val

    if not has_repos_root or not repos:
        findings.append(
            Finding(
                category="precommit",
                file=precommit_rel,
                line=1,
                message="Configuração `.pre-commit-config.yaml` deve declarar `repos:` com ao menos um repositório.",
            )
        )
        return findings

    seen_hook_ids: dict[str, int] = {}
    for repo_entry in repos:
        repo_url = str(repo_entry["repo"])
        repo_line = int(repo_entry["line"])
        rev = repo_entry["rev"]
        rev_line = int(repo_entry["rev_line"])
        hooks = repo_entry["hooks"]
        assert isinstance(hooks, list)

        if not repo_url:
            findings.append(
                Finding(
                    category="precommit",
                    file=precommit_rel,
                    line=repo_line,
                    message="Entrada `- repo:` sem valor definido.",
                )
            )

        if repo_url not in {"local", "meta"}:
            if not rev:
                findings.append(
                    Finding(
                        category="sha-pin",
                        file=precommit_rel,
                        line=repo_line,
                        message=f"Repositório remoto '{repo_url}' deve declarar `rev:`.",
                    )
                )
            elif enforce_sha_pins and not SHA40_RE.match(str(rev)):
                findings.append(
                    Finding(
                        category="sha-pin",
                        file=precommit_rel,
                        line=rev_line,
                        message=(
                            f"Tag ou referência mutável '{rev}' rejeitada para '{repo_url}'. "
                            "Fixe um commit SHA completo de 40 caracteres hexadecimais."
                        ),
                    )
                )

        if not hooks:
            findings.append(
                Finding(
                    category="precommit",
                    file=precommit_rel,
                    line=repo_line,
                    message=f"Repositório '{repo_url}' não declara nenhum hook em `hooks:`.",
                )
            )

        for hook in hooks:
            hook_id = str(hook.get("id", ""))
            hook_line = int(hook.get("line", repo_line))
            if not hook_id:
                findings.append(
                    Finding(
                        category="precommit",
                        file=precommit_rel,
                        line=hook_line,
                        message="Hook sem `id` definido.",
                    )
                )
                continue

            if hook_id in seen_hook_ids:
                findings.append(
                    Finding(
                        category="precommit",
                        file=precommit_rel,
                        line=hook_line,
                        message=f"Hook duplicado '{hook_id}' (já declarado na linha {seen_hook_ids[hook_id]}).",
                    )
                )
            else:
                seen_hook_ids[hook_id] = hook_line

            if repo_url == "local":
                for required_field in ("name", "entry", "language"):
                    if not hook.get(required_field):
                        findings.append(
                            Finding(
                                category="precommit",
                                file=precommit_rel,
                                line=hook_line,
                                message=(
                                    f"Hook local '{hook_id}' deve declarar o campo obrigatório "
                                    f"'{required_field}'."
                                ),
                            )
                        )

    return findings


def validate_cross_repo_workflow_pins(repo_root: Path, workflows_rel: str) -> list[Finding]:
    findings: list[Finding] = []
    workflows_dir = repo_root / workflows_rel
    if not workflows_dir.is_dir():
        return findings

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel = wf_path.relative_to(repo_root).as_posix()
        for idx, line in enumerate(wf_path.read_text(encoding="utf-8").splitlines(), start=1):
            match = WORKFLOW_USES_RE.match(line)
            if not match:
                continue
            target_wf, ref = match.group(1), match.group(2)
            if not SHA40_RE.match(ref):
                findings.append(
                    Finding(
                        category="sha-pin",
                        file=rel,
                        line=idx,
                        message=(
                            f"Referência reutilizável '{target_wf}@{ref}' deve usar um commit SHA "
                            "de 40 caracteres hexadecimais de rafael-arkhe/arkhe."
                        ),
                    )
                )
    return findings


def extract_workflow_jobs(repo_root: Path, workflows_rel: str) -> dict[str, set[str]]:
    workflows_dir = repo_root / workflows_rel
    workflow_jobs: dict[str, set[str]] = {}
    if not workflows_dir.is_dir():
        return workflow_jobs

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel = wf_path.relative_to(repo_root).as_posix()
        jobs: set[str] = set()
        in_jobs = False
        job_indent: int | None = None

        for raw_line in wf_path.read_text(encoding="utf-8").splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent == 0:
                if stripped == "jobs:" or stripped.startswith("jobs: "):
                    in_jobs = True
                    job_indent = None
                else:
                    in_jobs = False
                continue

            if not in_jobs:
                continue

            if job_indent is None:
                job_indent = indent

            if indent == job_indent:
                key_match = YAML_KEY_RE.match(stripped)
                if key_match:
                    jobs.add(key_match.group(1))

        workflow_jobs[rel] = jobs

    return workflow_jobs


def validate_agents_job_references(
    repo_root: Path,
    agents_rel: str,
    workflows_rel: str,
) -> list[Finding]:
    findings: list[Finding] = []
    agents_path = repo_root / agents_rel
    if not agents_path.is_file():
        findings.append(
            Finding(
                category="agents-jobs",
                file=agents_rel,
                line=1,
                message=f"Arquivo obrigatório '{agents_rel}' não encontrado.",
            )
        )
        return findings

    workflow_jobs = extract_workflow_jobs(repo_root, workflows_rel)
    all_jobs: set[str] = set()
    for job_set in workflow_jobs.values():
        all_jobs.update(job_set)

    in_code_block = False
    for idx, line in enumerate(agents_path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_code_block = not in_code_block
            continue
        if in_code_block:
            continue

        referenced_wfs = WORKFLOW_PATH_RE.findall(line)
        for wf_ref in referenced_wfs:
            if wf_ref not in workflow_jobs:
                findings.append(
                    Finding(
                        category="agents-jobs",
                        file=agents_rel,
                        line=idx,
                        message=f"Workflow citado '{wf_ref}' não existe em '{workflows_rel}'.",
                    )
                )

        for job_match in JOB_REF_RE.finditer(line):
            job_ids = BACKTICK_TOKEN_RE.findall(job_match.group(1))
            for job_id in job_ids:
                if referenced_wfs:
                    valid_wfs = [wf for wf in referenced_wfs if wf in workflow_jobs]
                    if valid_wfs and not any(job_id in workflow_jobs[wf] for wf in valid_wfs):
                        wf_list = ", ".join(valid_wfs)
                        findings.append(
                            Finding(
                                category="agents-jobs",
                                file=agents_rel,
                                line=idx,
                                message=(
                                    f"Job '{job_id}' citado em {agents_rel} não existe em {wf_list}."
                                ),
                            )
                        )
                elif job_id not in all_jobs:
                    findings.append(
                        Finding(
                            category="agents-jobs",
                            file=agents_rel,
                            line=idx,
                            message=(
                                f"Job '{job_id}' citado em {agents_rel} não existe em nenhum "
                                f"workflow sob '{workflows_rel}'."
                            ),
                        )
                    )

    return findings


def _discover_cargo_toml_files(repo_root: Path) -> list[str]:
    """Return sorted repo-relative paths of every tracked Cargo.toml file."""
    git_dir = repo_root / ".git"
    if git_dir.exists():
        try:
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "ls-files", "-z"],
                capture_output=True,
                check=True,
            )
            tracked = [
                p.decode("utf-8")
                for p in proc.stdout.split(b"\0")
                if p and Path(p.decode("utf-8")).name == "Cargo.toml"
            ]
            return sorted(tracked)
        except (OSError, subprocess.CalledProcessError):
            pass

    discovered: list[str] = []
    for path in sorted(repo_root.rglob("Cargo.toml")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in IGNORED_TOML_SCAN_DIRS for part in rel_parts):
            continue
        if path.is_file():
            discovered.append(path.relative_to(repo_root).as_posix())
    return sorted(discovered)


def validate_cargo_toml_files(repo_root: Path) -> list[Finding]:
    """Parse every tracked Cargo.toml with tomllib and report exact file/line errors."""
    findings: list[Finding] = []
    if tomllib is None:
        findings.append(
            Finding(
                category="toml-preflight",
                file="Cargo.toml",
                line=1,
                message="Módulo stdlib 'tomllib' indisponível (requer Python 3.11+).",
            )
        )
        return findings

    for rel in _discover_cargo_toml_files(repo_root):
        full = repo_root / rel
        if not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8")
            tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            line_match = TOML_ERR_LINE_RE.search(str(exc))
            line_no = int(line_match.group(1)) if line_match else 1
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=rel,
                    line=line_no,
                    message=f"Manifesto Cargo.toml inválido (sintaxe ou chave duplicada): {exc}",
                )
            )
        except OSError as exc:
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=rel,
                    line=1,
                    message=f"Falha ao ler Cargo.toml: {exc}",
                )
            )

    return findings


def _join_continued_lines(text: str) -> list[tuple[int, str]]:
    """Join shell backslash line continuations while preserving starting 1-based line numbers."""
    joined: list[tuple[int, str]] = []
    pending = ""
    pending_line = 0

    for idx, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if stripped.startswith("#"):
            if pending:
                joined.append((pending_line, pending))
                pending = ""
                pending_line = 0
            continue
        if pending:
            combined = f"{pending} {stripped}"
        else:
            combined = stripped
            pending_line = idx
        if combined.endswith("\\"):
            pending = combined[:-1].rstrip()
        else:
            joined.append((pending_line, combined))
            pending = ""
            pending_line = 0

    if pending:
        joined.append((pending_line, pending))
    return joined


def discover_ci_python_guardrails(
    repo_root: Path,
    workflows_rel: str,
) -> dict[str, tuple[str, int]]:
    """Discover fast Python guardrail scripts invoked in `.github/workflows/*.yml`.

    Returns a mapping `{script_rel_path: (first_workflow_rel, first_line)}`.
    """
    workflows_dir = repo_root / workflows_rel
    discovered: dict[str, tuple[str, int]] = {}
    if not workflows_dir.is_dir():
        return discovered

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        wf_rel = wf_path.relative_to(repo_root).as_posix()
        text = wf_path.read_text(encoding="utf-8")
        for line_no, cmd_line in _join_continued_lines(text):
            for match in CI_PYTHON_GUARDRAIL_RE.finditer(cmd_line):
                script_rel = match.group(1)
                rest = match.group(2)
                if not (repo_root / script_rel).is_file():
                    continue
                if any(
                    token in rest
                    for token in (
                        "$",
                        "${{",
                        "/tmp/",
                        "--output",
                        "--emit-matrix",
                        "--base",
                        "--behavioral-report",
                        "--nightly-report",
                    )
                ):
                    continue
                discovered.setdefault(script_rel, (wf_rel, line_no))

    return discovered


def _extract_precommit_entries(precommit_path: Path) -> list[str]:
    entries: list[str] = []
    if not precommit_path.is_file():
        return entries
    for raw_line in precommit_path.read_text(encoding="utf-8").splitlines():
        stripped = raw_line.strip()
        if stripped.startswith("entry:"):
            entries.append(_strip_yaml_scalar(stripped[len("entry:") :]))
    return entries


def validate_ci_local_parity(
    repo_root: Path,
    workflows_rel: str,
    precommit_rel: str,
    agents_rel: str,
) -> list[Finding]:
    """Verify every fast Python CI guardrail is registered in pre-commit and documented in AGENTS.md."""
    findings: list[Finding] = []
    ci_scripts = discover_ci_python_guardrails(repo_root, workflows_rel)
    if not ci_scripts:
        return findings

    precommit_entries = _extract_precommit_entries(repo_root / precommit_rel)
    agents_path = repo_root / agents_rel
    agents_text = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""

    for script_rel, (wf_rel, wf_line) in sorted(ci_scripts.items()):
        in_precommit = any(script_rel in entry for entry in precommit_entries)
        if not in_precommit:
            findings.append(
                Finding(
                    category="ci-parity",
                    file=wf_rel,
                    line=wf_line,
                    message=(
                        f"Guardrail Python de CI '{script_rel}' não está registrado em "
                        f"'{precommit_rel}'."
                    ),
                )
            )

        if script_rel not in agents_text:
            findings.append(
                Finding(
                    category="ci-parity",
                    file=wf_rel,
                    line=wf_line,
                    message=(
                        f"Guardrail Python de CI '{script_rel}' não está documentado em "
                        f"'{agents_rel}'."
                    ),
                )
            )

    return findings


def _extract_precommit_hooks_text(precommit_path: Path) -> str:
    if not precommit_path.is_file():
        return ""
    return precommit_path.read_text(encoding="utf-8")


def _discover_foundry_dirs(repo_root: Path) -> list[str]:
    dirs: list[str] = []
    for path in sorted(repo_root.rglob("foundry.toml")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in IGNORED_LINT_SCAN_DIRS for part in rel_parts):
            continue
        if path.is_file():
            rel_dir = path.parent.relative_to(repo_root).as_posix()
            dirs.append(rel_dir)
    return sorted(set(dirs))


def _discover_js_lint_packages(repo_root: Path) -> list[tuple[str, str, str, list[str]]]:
    """Return list of (rel_pkg_json, rel_dir, pkg_name, required_scripts)."""
    packages: list[tuple[str, str, str, list[str]]] = []
    for path in sorted(repo_root.rglob("package.json")):
        rel_parts = path.relative_to(repo_root).parts
        if any(part in IGNORED_LINT_SCAN_DIRS for part in rel_parts):
            continue
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            continue
        required = [
            k
            for k in ("lint", "typecheck")
            if isinstance(scripts.get(k), str) and scripts[k].strip()
        ]
        if not required:
            continue
        rel_pkg = path.relative_to(repo_root).as_posix()
        rel_dir = path.parent.relative_to(repo_root).as_posix()
        pkg_name = str(data.get("name", "")).strip()
        packages.append((rel_pkg, rel_dir, pkg_name, required))
    return packages


def validate_lint_coverage(
    repo_root: Path,
    workflows_rel: str,
    precommit_rel: str,
) -> list[Finding]:
    """Verify every foundry.toml directory and package.json lint/typecheck script has CI and pre-commit coverage."""
    findings: list[Finding] = []
    workflows_dir = repo_root / workflows_rel
    workflow_texts: dict[str, str] = {}
    if workflows_dir.is_dir():
        for wf_path in sorted(workflows_dir.glob("*.y*ml")):
            if wf_path.suffix not in {".yml", ".yaml"}:
                continue
            workflow_texts[wf_path.relative_to(repo_root).as_posix()] = wf_path.read_text(
                encoding="utf-8"
            )

    precommit_text = _extract_precommit_hooks_text(repo_root / precommit_rel)
    precommit_entries = _extract_precommit_entries(repo_root / precommit_rel)

    # 1. Foundry projects
    for foundry_dir in _discover_foundry_dirs(repo_root):
        foundry_file = "foundry.toml" if foundry_dir == "." else f"{foundry_dir}/foundry.toml"
        solhint_path = (
            repo_root / ".solhint.json"
            if foundry_dir == "."
            else repo_root / foundry_dir / ".solhint.json"
        )
        if not solhint_path.is_file():
            findings.append(
                Finding(
                    category="lint-coverage",
                    file=foundry_file,
                    line=1,
                    message=(
                        f"Projeto Foundry '{foundry_dir}' não possui '.solhint.json'. "
                        "Copie o baseline canônico de tools/scripts/solhint.template.json."
                    ),
                )
            )

        covered_in_ci = False
        for wf_rel, text in workflow_texts.items():
            if wf_rel.endswith("reusable-foundry-lint-and-test.yml"):
                continue
            uses_reusable = (
                "reusable-foundry-lint-and-test.yml" in text or "reusable-foundry-ci.yml" in text
            )
            if not uses_reusable:
                continue
            if foundry_dir == "." or foundry_dir in text:
                covered_in_ci = True
                break

        if not covered_in_ci:
            findings.append(
                Finding(
                    category="lint-coverage",
                    file=foundry_file,
                    line=1,
                    message=(
                        f"Projeto Foundry '{foundry_dir}' não está conectado ao workflow reutilizável "
                        "'reusable-foundry-lint-and-test.yml' em "
                        f"'{workflows_rel}'. Registre '{foundry_dir}' na matriz/workflow de CI."
                    ),
                )
            )

        has_fmt_hook = any(
            "forge fmt" in entry and (foundry_dir == "." or foundry_dir in entry)
            for entry in precommit_entries
        )
        has_solhint_hook = any(
            "solhint" in entry and (foundry_dir == "." or foundry_dir in entry)
            for entry in precommit_entries
        )
        if not has_fmt_hook or not has_solhint_hook:
            missing_tools = []
            if not has_fmt_hook:
                missing_tools.append("forge fmt --check")
            if not has_solhint_hook:
                missing_tools.append("solhint")
            findings.append(
                Finding(
                    category="lint-coverage",
                    file=foundry_file,
                    line=1,
                    message=(
                        f"Projeto Foundry '{foundry_dir}' não possui hooks ({', '.join(missing_tools)}) "
                        f"em '{precommit_rel}'."
                    ),
                )
            )

    # 2. JS/TS packages with lint or typecheck scripts
    for rel_pkg, rel_dir, pkg_name, required_scripts in _discover_js_lint_packages(repo_root):
        tokens = [rel_dir] if rel_dir != "." else ['"."', "'.'", "working_directory: ."]
        if pkg_name:
            tokens.append(pkg_name)

        for script_name in required_scripts:
            covered_in_ci = False
            for wf_rel, text in workflow_texts.items():
                if wf_rel.endswith("reusable-js-lint.yml"):
                    continue
                mentions_pkg = any(tok in text for tok in tokens)
                if not mentions_pkg:
                    continue
                if script_name == "lint":
                    runs_script = any(
                        kw in text
                        for kw in (
                            "reusable-js-lint.yml",
                            "run lint",
                            " lint",
                            "biome ",
                            "ng lint",
                        )
                    )
                else:
                    runs_script = any(
                        kw in text
                        for kw in (
                            "reusable-js-lint.yml",
                            "typecheck",
                            "tsc --noEmit",
                        )
                    )
                if runs_script:
                    covered_in_ci = True
                    break

            if not covered_in_ci:
                findings.append(
                    Finding(
                        category="lint-coverage",
                        file=rel_pkg,
                        line=1,
                        message=(
                            f"Script '{script_name}' em '{rel_pkg}' não possui cobertura em "
                            f"'{workflows_rel}'. Registre '{rel_dir}' no workflow reutilizável "
                            "'reusable-js-lint.yml' (ou job de CI equivalente)."
                        ),
                    )
                )

            if rel_dir == ".":
                has_precommit = any(
                    (
                        (
                            "biome" in entry
                            or f" {script_name}" in entry
                            or f"run {script_name}" in entry
                        )
                        and "--prefix " not in entry
                        and "--filter " not in entry
                    )
                    for entry in precommit_entries
                )
            else:
                has_precommit = (
                    rel_dir in precommit_text or (bool(pkg_name) and pkg_name in precommit_text)
                ) and any(
                    (
                        (rel_dir in entry or (bool(pkg_name) and pkg_name in entry))
                        and (
                            script_name in entry
                            or ("biome" in entry and script_name == "lint")
                            or ("ng lint" in entry and script_name == "lint")
                            or ("tsc" in entry and script_name == "typecheck")
                        )
                    )
                    for entry in precommit_entries
                )

            if not has_precommit:
                findings.append(
                    Finding(
                        category="lint-coverage",
                        file=rel_pkg,
                        line=1,
                        message=(
                            f"Script '{script_name}' em '{rel_pkg}' não está registrado em "
                            f"'{precommit_rel}'."
                        ),
                    )
                )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit pre-commit config, SHA pins, AGENTS.md workflow job references, "
            "Cargo.toml syntax/duplicate keys, and CI-to-local guardrail parity."
        )
    )
    parser.add_argument("--repo-root", default=".", help="Repository root path.")
    parser.add_argument("--precommit-config", default=".pre-commit-config.yaml")
    parser.add_argument("--agents-path", default="AGENTS.md")
    parser.add_argument("--workflows-dir", default=".github/workflows")
    parser.add_argument("--validate-precommit", default="true")
    parser.add_argument("--enforce-sha-pins", default="true")
    parser.add_argument("--validate-agents-jobs", default="true")
    parser.add_argument("--validate-toml", default="true")
    parser.add_argument("--validate-ci-parity", default="true")
    parser.add_argument("--validate-lint-coverage", default="true")
    parser.add_argument("--report-out", default="")
    parser.add_argument("--repository-name", default="")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    do_precommit = _parse_bool(args.validate_precommit)
    do_sha_pins = _parse_bool(args.enforce_sha_pins)
    do_agents_jobs = _parse_bool(args.validate_agents_jobs)
    do_toml = _parse_bool(args.validate_toml)
    do_ci_parity = _parse_bool(args.validate_ci_parity)
    do_lint_coverage = _parse_bool(args.validate_lint_coverage)

    findings: list[Finding] = []
    if do_toml:
        findings.extend(validate_cargo_toml_files(repo_root))
    if do_precommit:
        findings.extend(validate_precommit_config(repo_root, args.precommit_config, do_sha_pins))
    if do_sha_pins:
        findings.extend(validate_cross_repo_workflow_pins(repo_root, args.workflows_dir))
    if do_agents_jobs:
        findings.extend(
            validate_agents_job_references(repo_root, args.agents_path, args.workflows_dir)
        )
    if do_ci_parity:
        findings.extend(
            validate_ci_local_parity(
                repo_root, args.workflows_dir, args.precommit_config, args.agents_path
            )
        )
    if do_lint_coverage:
        findings.extend(
            validate_lint_coverage(repo_root, args.workflows_dir, args.precommit_config)
        )

    report = {
        "repository": args.repository_name or repo_root.name,
        "checks": {
            "validate_toml": do_toml,
            "validate_precommit": do_precommit,
            "enforce_sha_pins": do_sha_pins,
            "validate_agents_jobs": do_agents_jobs,
            "validate_ci_parity": do_ci_parity,
            "validate_lint_coverage": do_lint_coverage,
        },
        "status": "pass" if not findings else "fail",
        "finding_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if findings:
        for f in findings:
            print(f"::error file={f.file},line={f.line}::[{f.category}] {f.message}")
        print(f"FAIL: guardrail audit found {len(findings)} violation(s).")
        return 1

    print("ok: guardrail audit passed (0 violations).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
