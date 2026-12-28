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
  6. Obrigatoriedade de passo de cache Cargo/Rust fixado por SHA de 40 caracteres
     (`Swatinem/rust-cache`, `setup-rust-ci`, `setup-arkhe-python-env`,
     `mozilla-actions/sccache-action` ou `actions/cache`) antes de comandos de
     compilação Cargo em jobs que não declaram isolamento hermético explícito
     (`ARKHE_HERMETIC_CACHE_ISOLATION: "1"`).
  7. Obrigatoriedade de incluir o próprio arquivo do workflow
     (`.github/workflows/<nome>`) em filtros `paths:` de gatilhos `push`,
     `pull_request` e `pull_request_target` (`[missing-self-path]`).
  8. Auditoria fail-closed de `.github/dependabot.yml` cobrindo todos os
     ecossistemas detectados no repositório (`github-actions`, `cargo`, `pip`,
     `npm`, `docker`, `gomod`) com agendamento semanal (`interval: "weekly"`)
     e agrupamento explícito (`groups`).

Uso:
  python3 tools/scripts/check_workflow_hygiene.py [--workflows-dir .github/workflows] [--repo-root .]
"""

from __future__ import annotations

import argparse
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_WORKFLOWS_DIR = ROOT / ".github" / "workflows"

CARGO_COMPILE_RE = re.compile(
    r"(?:^|[;&|(\s])"
    r"(?:"
    r"cargo\s+(?:\+\S+\s+)?(?:build|test|check|clippy|nextest|run|bench|doc|install|kani|tarpaulin|llvm-cov|semver-checks|sbom|cyclonedx)\b"
    r"|maturin\s+(?:build|develop|publish)\b"
    r"|wasm-pack\s+build\b"
    r")"
)
PINNED_RUST_CACHE_RE = re.compile(
    r"^(?:"
    r"\./\.github/actions/(?:setup-rust-ci|setup-arkhe-python-env)"
    r"|(?:Swatinem/rust-cache|mozilla-actions/sccache-action|actions/cache|[^/\s]+/[^/\s]+/\.github/actions/(?:setup-rust-ci|setup-arkhe-python-env))@[0-9a-f]{40}"
    r")$"
)
HERMETIC_ISOLATION_RE = re.compile(
    r"^\s*ARKHE_HERMETIC_CACHE_ISOLATION\s*:\s*['\"]?(?:1|true)['\"]?\s*$",
    re.IGNORECASE,
)
PATH_FILTERED_EVENTS = frozenset({"push", "pull_request", "pull_request_target"})
DEPENDABOT_EXCLUDED_DIR_PARTS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".tox",
        ".workflow-guard-tools",
    }
)
DEPENDABOT_EXCLUDED_PREFIXES: tuple[tuple[str, ...], ...] = (("docs", "evidence"),)
DEPENDABOT_ECOSYSTEM_ORDER = ("github-actions", "cargo", "pip", "npm", "docker", "gomod")
PIP_MANIFEST_NAMES = frozenset({"pyproject.toml", "requirements.txt", "setup.py", "Pipfile"})
MAX_DEPENDABOT_OPEN_PRS = 5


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


def _step_has_pinned_rust_cache(step_lines: list[str]) -> bool:
    uses_val: str | None = None
    for raw in step_lines:
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned:
            continue
        m = re.match(r"^\s*(?:-\s+)?uses\s*:\s*(.+)$", cleaned)
        if m:
            uses_val = m.group(1).strip().strip("'\"")
            break
    if not uses_val or not PINNED_RUST_CACHE_RE.match(uses_val):
        return False
    if "setup-rust-ci" in uses_val:
        joined = "\n".join(_strip_comment(line).rstrip() for line in step_lines)
        cache_disabled = bool(
            re.search(r"^\s+enable-cache\s*:\s*['\"]?false['\"]?\s*$", joined, re.M | re.I)
        )
        sccache_disabled = bool(
            re.search(r"^\s+enable-sccache\s*:\s*['\"]?false['\"]?\s*$", joined, re.M | re.I)
        )
        if cache_disabled and sccache_disabled:
            return False
    return True


def _step_runs_cargo_compile(step_lines: list[str]) -> bool:
    n = len(step_lines)
    i = 0
    while i < n:
        raw = step_lines[i]
        cleaned = _strip_comment(raw).rstrip()
        m = re.match(r"^(\s*)(?:-\s+)?run\s*:\s*(.*)$", cleaned)
        if not m:
            i += 1
            continue
        run_key_indent = len(m.group(1))
        if raw.lstrip().startswith("- "):
            run_key_indent += 2
        inline = m.group(2).strip()
        script_lines: list[str] = []
        if inline in {"|", "|-", "|+", ">", ">-", ">+"}:
            j = i + 1
            while j < n:
                sub = step_lines[j]
                if not sub.strip():
                    j += 1
                    continue
                if _indent_of(sub) <= run_key_indent:
                    break
                script_lines.append(sub.strip())
                j += 1
            i = j
        else:
            if inline:
                script_lines.append(inline.strip("'\""))
            i += 1

        for sline in script_lines:
            if sline.startswith("#"):
                continue
            if CARGO_COMPILE_RE.search(sline):
                return True
    return False


def _audit_rust_cache(path: Path, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    env_block = _parse_top_level_block(lines, "env")
    if env_block and any(HERMETIC_ISOLATION_RE.match(line) for line in env_block):
        return findings

    n = len(lines)
    jobs_start: int | None = None
    for idx, raw in enumerate(lines):
        cleaned = _strip_comment(raw).rstrip()
        if cleaned and not cleaned.startswith(" ") and re.match(r"^jobs\s*:\s*$", cleaned):
            jobs_start = idx + 1
            break
    if jobs_start is None:
        return findings

    jobs: list[tuple[str, int, list[str]]] = []
    job_indent: int | None = None
    cur_name: str | None = None
    cur_line = 0
    cur_lines: list[str] = []

    for idx in range(jobs_start, n):
        raw = lines[idx]
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned:
            if cur_name is not None:
                cur_lines.append(raw)
            continue
        indent = _indent_of(cleaned)
        if indent == 0:
            break
        if job_indent is None:
            m = re.match(r"^(\s+)([A-Za-z0-9_-]+)\s*:\s*$", cleaned)
            if m:
                job_indent = len(m.group(1))
        if job_indent is not None and indent == job_indent:
            m = re.match(r"^\s+([A-Za-z0-9_-]+)\s*:\s*$", cleaned)
            if m:
                if cur_name is not None:
                    jobs.append((cur_name, cur_line, cur_lines))
                cur_name = m.group(1)
                cur_line = idx + 1
                cur_lines = []
                continue
        if cur_name is not None:
            cur_lines.append(raw)

    if cur_name is not None:
        jobs.append((cur_name, cur_line, cur_lines))

    for job_name, job_line, jlines in jobs:
        if any(HERMETIC_ISOLATION_RE.match(_strip_comment(line).rstrip()) for line in jlines):
            continue

        steps_idx: int | None = None
        steps_indent = 0
        for idx, raw in enumerate(jlines):
            cleaned = _strip_comment(raw).rstrip()
            m = re.match(r"^(\s+)steps\s*:\s*$", cleaned)
            if m:
                steps_idx = idx + 1
                steps_indent = len(m.group(1))
                break
        if steps_idx is None:
            continue

        steps: list[list[str]] = []
        step_indent: int | None = None
        cur_step: list[str] = []
        for raw in jlines[steps_idx:]:
            cleaned = _strip_comment(raw).rstrip()
            if not cleaned:
                if cur_step:
                    cur_step.append(raw)
                continue
            indent = _indent_of(cleaned)
            if indent <= steps_indent:
                break
            if step_indent is None and re.match(r"^\s+-\s+", cleaned):
                step_indent = indent
            if step_indent is not None and indent == step_indent and re.match(r"^\s+-\s+", cleaned):
                if cur_step:
                    steps.append(cur_step)
                cur_step = [raw]
            elif cur_step:
                cur_step.append(raw)
        if cur_step:
            steps.append(cur_step)

        has_cache = False
        for step in steps:
            if _step_has_pinned_rust_cache(step):
                has_cache = True
            if _step_runs_cargo_compile(step) and not has_cache:
                findings.append(
                    Finding(
                        path=path,
                        rule="missing-rust-cache",
                        message=(
                            f"job `{job_name}` (linha {job_line}): executa compilacao Cargo "
                            "sem passo previo de cache Rust fixado por SHA "
                            "(`Swatinem/rust-cache@<sha>`, `setup-rust-ci`, "
                            "`setup-arkhe-python-env`, `mozilla-actions/sccache-action@<sha>` "
                            "ou `actions/cache@<sha>`)."
                        ),
                    )
                )
                break

    return findings


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts))


def _path_pattern_matches(pattern: str, target_path: str) -> bool:
    norm = pattern.removeprefix("./")
    if norm == target_path:
        return True
    return bool(_glob_to_regex(norm).match(target_path))


def _extract_event_paths(on_block: list[str] | None) -> dict[str, list[str]]:
    if not on_block:
        return {}
    first = on_block[0].strip()
    if first.startswith("[") or ":" not in first:
        return {}

    event_indent = min(_indent_of(line) for line in on_block)
    event_paths: dict[str, list[str]] = {}
    cur_event: str | None = None
    in_paths = False
    paths_indent = 0

    for line in on_block:
        indent = _indent_of(line)
        if indent == event_indent:
            in_paths = False
            m_ev = re.match(r"^\s*([A-Za-z0-9_-]+)\s*:(.*)$", line)
            cur_event = m_ev.group(1) if m_ev else None
            continue
        if cur_event not in PATH_FILTERED_EVENTS:
            continue
        if in_paths:
            if indent < paths_indent:
                in_paths = False
            elif indent == paths_indent:
                m_item = re.match(r"^\s*-\s*(.+)$", line)
                if m_item:
                    val = m_item.group(1).strip().strip("'\"")
                    if val:
                        event_paths[cur_event].append(val)
                    continue
                in_paths = False
            else:
                m_item = re.match(r"^\s*-\s*(.+)$", line)
                if m_item:
                    val = m_item.group(1).strip().strip("'\"")
                    if val:
                        event_paths[cur_event].append(val)
                continue

        m_paths = re.match(r"^\s*paths\s*:(.*)$", line)
        if m_paths:
            inline = m_paths.group(1).strip()
            event_paths.setdefault(cur_event, [])
            if inline.startswith("[") and inline.endswith("]"):
                for item in inline[1:-1].split(","):
                    val = item.strip().strip("'\"")
                    if val:
                        event_paths[cur_event].append(val)
            else:
                in_paths = True
                paths_indent = indent

    return event_paths


def _audit_self_paths(path: Path, on_block: list[str] | None) -> list[Finding]:
    findings: list[Finding] = []
    event_paths = _extract_event_paths(on_block)
    if not event_paths:
        return findings

    self_path = f".github/workflows/{path.name}"
    for event_name, patterns in event_paths.items():
        matched = False
        for raw_pattern in patterns:
            negated = raw_pattern.startswith("!")
            pattern = raw_pattern[1:] if negated else raw_pattern
            if _path_pattern_matches(pattern, self_path):
                matched = not negated
        if not matched:
            findings.append(
                Finding(
                    path=path,
                    rule="missing-self-path",
                    message=(
                        f"gatilho `{event_name}.paths` nao inclui o proprio workflow "
                        f"(`{self_path}`); alteracoes neste arquivo podem nao disparar o CI."
                    ),
                )
            )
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
    findings.extend(_audit_rust_cache(path, lines))
    findings.extend(_audit_self_paths(path, on_block))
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


def _is_dockerfile_name(filename: str) -> bool:
    return (
        filename == "Dockerfile"
        or filename.startswith("Dockerfile.")
        or filename.endswith(".Dockerfile")
    )


def _is_pip_manifest_name(filename: str) -> bool:
    if filename in PIP_MANIFEST_NAMES:
        return True
    return filename.startswith("requirements-") and filename.endswith(".txt")


def detect_repo_ecosystems(repo_root: Path) -> set[str]:
    """Detecta ecossistemas de dependencias presentes no repositorio."""
    ecosystems: set[str] = set()
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        for wf in workflows_dir.iterdir():
            if (
                wf.is_file()
                and wf.suffix in {".yml", ".yaml"}
                and wf.read_text(encoding="utf-8").strip()
            ):
                ecosystems.add("github-actions")
                break

    for dirpath, dirnames, filenames in os.walk(repo_root):
        rel_path = Path(dirpath).relative_to(repo_root)
        rel_parts = rel_path.parts
        dirnames[:] = [
            d
            for d in dirnames
            if d not in DEPENDABOT_EXCLUDED_DIR_PARTS
            and not any(
                (rel_parts + (d,))[: len(prefix)] == prefix
                for prefix in DEPENDABOT_EXCLUDED_PREFIXES
            )
        ]
        if any(rel_parts[: len(prefix)] == prefix for prefix in DEPENDABOT_EXCLUDED_PREFIXES):
            continue

        for name in filenames:
            if name == "Cargo.toml":
                ecosystems.add("cargo")
            elif _is_pip_manifest_name(name):
                ecosystems.add("pip")
            elif name == "package.json":
                ecosystems.add("npm")
            elif _is_dockerfile_name(name):
                ecosystems.add("docker")
            elif name == "go.mod":
                ecosystems.add("gomod")

        if len(ecosystems) == len(DEPENDABOT_ECOSYSTEM_ORDER):
            break

    return ecosystems


def _parse_inline_list(raw: str) -> list[str]:
    val = raw.strip()
    if not (val.startswith("[") and val.endswith("]")):
        return []
    inner = val[1:-1].strip()
    if not inner:
        return []
    return [item.strip().strip("'\"") for item in inner.split(",") if item.strip().strip("'\"")]


def _parse_dependabot_updates(text: str) -> tuple[int | None, list[dict[str, object]]]:
    """Parser stdlib minimo para .github/dependabot.yml (version 2)."""
    version: int | None = None
    updates: list[dict[str, object]] = []
    lines = text.splitlines()

    for raw in lines:
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned or cleaned.startswith(" "):
            continue
        m_ver = re.match(r"^version\s*:\s*['\"]?(\d+)['\"]?\s*$", cleaned)
        if m_ver:
            version = int(m_ver.group(1))
            break

    updates_block = _parse_top_level_block(lines, "updates")
    if not updates_block:
        return version, updates

    items: list[list[str]] = []
    item_indent: int | None = None
    cur_item: list[str] = []
    for line in updates_block:
        indent = _indent_of(line)
        if item_indent is None and re.match(r"^\s*-\s+", line):
            item_indent = indent
        if item_indent is not None and indent == item_indent and re.match(r"^\s*-\s+", line):
            if cur_item:
                items.append(cur_item)
            cur_item = [line]
        elif cur_item:
            cur_item.append(line)
    if cur_item:
        items.append(cur_item)

    for raw_item in items:
        entry: dict[str, object] = {
            "package-ecosystem": "",
            "directories": [],
            "schedule_interval": "",
            "open-pull-requests-limit": None,
            "groups": {},
        }
        first_indent = _indent_of(raw_item[0])
        normalized_lines: list[str] = []
        for idx, line in enumerate(raw_item):
            if idx == 0:
                m_dash = re.match(r"^(\s*)-\s+(.*)$", line)
                if m_dash:
                    normalized_lines.append(" " * (len(m_dash.group(1)) + 2) + m_dash.group(2))
                else:
                    normalized_lines.append(line)
            else:
                normalized_lines.append(line)

        key_indent = first_indent + 2
        section: str | None = None
        section_indent = 0
        current_group: str | None = None
        current_group_indent = 0
        in_patterns = False
        patterns_indent = 0

        for line in normalized_lines:
            indent = _indent_of(line)
            stripped = line.strip()
            if not stripped:
                continue

            if indent <= key_indent:
                section = None
                current_group = None
                in_patterns = False

                m_kv = re.match(r"^([A-Za-z0-9_-]+)\s*:(.*)$", stripped)
                if not m_kv:
                    continue
                key = m_kv.group(1)
                val = m_kv.group(2).strip()
                if key == "package-ecosystem":
                    entry["package-ecosystem"] = val.strip("'\"").lower()
                elif key == "directory":
                    dir_val = val.strip("'\"")
                    if dir_val:
                        dirs = entry["directories"]
                        assert isinstance(dirs, list)
                        dirs.append(dir_val)
                elif key == "directories":
                    inline = _parse_inline_list(val)
                    if inline:
                        dirs = entry["directories"]
                        assert isinstance(dirs, list)
                        dirs.extend(inline)
                    else:
                        section = "directories"
                        section_indent = indent
                elif key == "open-pull-requests-limit":
                    entry["open-pull-requests-limit"] = val.strip("'\"")
                elif key == "schedule":
                    section = "schedule"
                    section_indent = indent
                elif key == "groups":
                    section = "groups"
                    section_indent = indent
                continue

            if section == "directories":
                if indent <= section_indent:
                    section = None
                    continue
                m_dir = re.match(r"^-\s*(.+)$", stripped)
                if m_dir:
                    dir_val = m_dir.group(1).strip().strip("'\"")
                    if dir_val:
                        dirs = entry["directories"]
                        assert isinstance(dirs, list)
                        dirs.append(dir_val)
            elif section == "schedule":
                if indent <= section_indent:
                    section = None
                    continue
                m_int = re.match(r"^interval\s*:\s*(.+)$", stripped)
                if m_int:
                    entry["schedule_interval"] = m_int.group(1).strip().strip("'\"").lower()
            elif section == "groups":
                if indent <= section_indent:
                    section = None
                    current_group = None
                    in_patterns = False
                    continue
                if in_patterns:
                    if indent <= patterns_indent:
                        in_patterns = False
                    else:
                        m_pat = re.match(r"^-\s*(.+)$", stripped)
                        if m_pat and current_group is not None:
                            pat_val = m_pat.group(1).strip().strip("'\"")
                            if pat_val:
                                groups = entry["groups"]
                                assert isinstance(groups, dict)
                                groups[current_group].append(pat_val)
                        continue
                if current_group is not None and indent > current_group_indent:
                    m_pat_key = re.match(r"^patterns\s*:(.*)$", stripped)
                    if m_pat_key:
                        inline_pats = _parse_inline_list(m_pat_key.group(1))
                        groups = entry["groups"]
                        assert isinstance(groups, dict)
                        if inline_pats:
                            groups[current_group].extend(inline_pats)
                        else:
                            in_patterns = True
                            patterns_indent = indent
                        continue
                m_grp = re.match(r"^([A-Za-z0-9_.-]+)\s*:\s*$", stripped)
                if m_grp:
                    current_group = m_grp.group(1)
                    current_group_indent = indent
                    in_patterns = False
                    groups = entry["groups"]
                    assert isinstance(groups, dict)
                    groups.setdefault(current_group, [])

        updates.append(entry)

    return version, updates


def audit_dependabot_config(repo_root: Path, dependabot_path: Path | None = None) -> list[Finding]:
    """Audita .github/dependabot.yml em modo fail-closed contra ecossistemas do repositorio."""
    cfg_path = dependabot_path or (repo_root / ".github" / "dependabot.yml")
    detected = detect_repo_ecosystems(repo_root)
    if not detected:
        return []

    findings: list[Finding] = []
    if not cfg_path.is_file() or not cfg_path.read_text(encoding="utf-8").strip():
        findings.append(
            Finding(
                path=cfg_path,
                rule="dependabot-missing",
                message=(
                    "arquivo `.github/dependabot.yml` ausente ou vazio para repositorio com "
                    f"ecossistemas detectados: {', '.join(sorted(detected))}."
                ),
            )
        )
        return findings

    version, updates = _parse_dependabot_updates(cfg_path.read_text(encoding="utf-8"))
    if version != 2:
        findings.append(
            Finding(
                path=cfg_path,
                rule="dependabot-invalid-version",
                message=f"`.github/dependabot.yml` deve declarar `version: 2` (encontrado: {version!r}).",
            )
        )

    by_ecosystem: dict[str, list[dict[str, object]]] = {}
    for entry in updates:
        eco = str(entry.get("package-ecosystem", "")).strip().lower()
        if eco:
            by_ecosystem.setdefault(eco, []).append(entry)

    for eco in [e for e in DEPENDABOT_ECOSYSTEM_ORDER if e in detected]:
        entries = by_ecosystem.get(eco, [])
        if not entries:
            findings.append(
                Finding(
                    path=cfg_path,
                    rule="dependabot-missing-ecosystem",
                    message=(
                        f"ecossistema `{eco}` detectado no repositorio nao esta configurado em "
                        "`.github/dependabot.yml`."
                    ),
                )
            )
            continue

        for entry in entries:
            dirs = entry.get("directories", [])
            assert isinstance(dirs, list)
            if not dirs:
                findings.append(
                    Finding(
                        path=cfg_path,
                        rule="dependabot-missing-directory",
                        message=f"entrada `{eco}` em `.github/dependabot.yml` sem `directory` ou `directories`.",
                    )
                )
            else:
                for raw_dir in dirs:
                    dir_str = str(raw_dir).strip()
                    if any(ch in dir_str for ch in ("*", "?", "[")):
                        continue
                    rel_dir = dir_str.lstrip("/")
                    target = repo_root if not rel_dir else (repo_root / rel_dir)
                    if not target.is_dir():
                        findings.append(
                            Finding(
                                path=cfg_path,
                                rule="dependabot-missing-directory",
                                message=(
                                    f"entrada `{eco}` referencia diretorio inexistente `{dir_str}` "
                                    f"em `{repo_root}`."
                                ),
                            )
                        )

            interval = str(entry.get("schedule_interval", "")).strip().lower()
            if interval != "weekly":
                findings.append(
                    Finding(
                        path=cfg_path,
                        rule="dependabot-schedule-not-weekly",
                        message=(
                            f'entrada `{eco}` deve declarar `schedule.interval: "weekly"` '
                            f"(encontrado: {interval!r})."
                        ),
                    )
                )

            raw_limit = entry.get("open-pull-requests-limit")
            if raw_limit is not None:
                try:
                    limit_val = int(str(raw_limit))
                except ValueError:
                    limit_val = -1
                if limit_val < 1 or limit_val > MAX_DEPENDABOT_OPEN_PRS:
                    findings.append(
                        Finding(
                            path=cfg_path,
                            rule="dependabot-pr-limit",
                            message=(
                                f"entrada `{eco}` deve declarar `open-pull-requests-limit` entre "
                                f"1 e {MAX_DEPENDABOT_OPEN_PRS} (encontrado: {raw_limit!r})."
                            ),
                        )
                    )

            groups = entry.get("groups", {})
            assert isinstance(groups, dict)
            has_valid_group = any(bool(patterns) for patterns in groups.values())
            if not has_valid_group:
                findings.append(
                    Finding(
                        path=cfg_path,
                        rule="dependabot-missing-groups",
                        message=(
                            f"entrada `{eco}` deve declarar bloco `groups` semanal com `patterns` "
                            "nao vazios."
                        ),
                    )
                )

    return findings


def _resolve_repo_root(workflows_dir: Path, explicit_repo_root: Path | None) -> Path:
    if explicit_repo_root is not None:
        return explicit_repo_root.resolve()
    resolved_wf = workflows_dir.resolve()
    if resolved_wf.name == "workflows" and resolved_wf.parent.name == ".github":
        return resolved_wf.parent.parent
    return ROOT


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audita higiene de workflows do GitHub Actions "
            "(concurrency, fail-fast, cache Rust fixado por SHA, self-path e Dependabot multi-ecossistema)."
        )
    )
    parser.add_argument(
        "--workflows-dir",
        type=Path,
        default=DEFAULT_WORKFLOWS_DIR,
        help="Diretorio contendo workflows YAML (padrao: .github/workflows).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Raiz do repositorio para auditoria fail-closed de .github/dependabot.yml.",
    )
    args = parser.parse_args(argv)

    repo_root = _resolve_repo_root(args.workflows_dir, args.repo_root)
    checked, findings = audit_workflows_dir(args.workflows_dir)
    findings.extend(audit_dependabot_config(repo_root))
    if findings:
        print(
            f"::error::workflow-hygiene falhou com {len(findings)} violacao(oes) "
            f"em {args.workflows_dir}:"
        )
        for item in findings:
            print(f"  - [{item.rule}] {item.path.name}: {item.message}")
        return 1

    print(
        f"ok: workflow-hygiene passou em {checked} workflow(s) de {args.workflows_dir} "
        f"e dependabot multi-ecossistema em {repo_root}."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
