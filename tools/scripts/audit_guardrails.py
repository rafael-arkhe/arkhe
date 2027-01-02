#!/usr/bin/env python3
"""Centralized guardrail auditor for Arkhe repositories.

Validates:
1. `.pre-commit-config.yaml` presence, YAML structure, hook integrity, and
   40-character commit SHA pinning on remote hook repositories.
2. Cross-repository `rafael-arkhe/arkhe/.github/workflows/...` `uses:` references
   in `.github/workflows/*.yml` are pinned to a full 40-character commit SHA.
3. Workflow paths and job IDs referenced in `AGENTS.md` exist in the repository's
   `.github/workflows/*.yml` definitions.
4. Strict `Cargo.toml` TOML syntax, duplicate-key preflight, `[workspace].members`
   existence, workspace `[package].name` uniqueness, and `[features]` `dep:<name>`
   optional-dependency validation across every tracked `Cargo.toml` using stdlib
   `tomllib`.
5. Unresolved git merge conflict marker detection across tracked text files.
6. CI-to-local parity: every fast Python guardrail script invoked in
   `.github/workflows/*.yml` is registered in `.pre-commit-config.yaml` and
   documented in `AGENTS.md`.
7. `.github/PULL_REQUEST_TEMPLATE.md` presence and parity with the canonical
   decision block (reversibility and anti-bias structural dimensions).
8. Coherence between `Cargo.toml` `rafael-arkhe/arkhe-chain` `rev` pins and
   `.github/workflows/architecture-registry-guard.yml` `uses:`/`registry_ref:`
   (`architecture-guard-pin-drift`, fail-closed without explicit justification).

Uses only the Python 3.10+ standard library so it can run in any CI runner
without installing third-party packages.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10 fallback
    tomllib = None

SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
WORKFLOW_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses:\s*['\"]?(rafael-arkhe/arkhe/\.github/workflows/[^@'\"\s#]+)@([^'\"\s#]+)['\"]?"
)
ARCH_GUARD_WORKFLOW_NAME = "architecture-registry-guard.yml"
ARCH_GUARD_CANONICAL_REPO = "rafael-arkhe/arkhe-chain"
ARCH_GUARD_USES_RE = re.compile(
    r"^\s*(?:-\s*)?uses:\s*['\"]?rafael-arkhe/arkhe-chain/\.github/workflows/reusable-architecture-guard\.yml@([^'\"\s#]+)['\"]?"
)
ARCH_GUARD_REGISTRY_REF_RE = re.compile(r"^\s*registry_ref\s*:\s*['\"]?([^'\"\s#]+)['\"]?")
ARCH_GUARD_ALLOW_RE = re.compile(
    r"#\s*architecture-guard-pin-drift-allow\s*:\s*(.+)$",
    re.IGNORECASE,
)
WORKFLOW_PATH_RE = re.compile(r"`(\.github/workflows/[A-Za-z0-9._-]+\.ya?ml)`")
JOB_REF_RE = re.compile(
    r"\bjobs?\b(?:\s+obrigat[óo]rios?)?\s+(`[^`]+`(?:\s*(?:,|e)\s*`[^`]+`)*)",
    re.IGNORECASE,
)
BACKTICK_TOKEN_RE = re.compile(r"`([A-Za-z0-9][A-Za-z0-9._-]*)`")
YAML_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:(.*)$")
YAML_MAPPING_KEY_RE = re.compile(r"""^([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*:(?:\s+(.*)|\s*)$""")
YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*(?:\s+#.*)?$")
HUB_REPO_SLUG = "rafael-arkhe/arkhe"
PR_TEMPLATE_DEFAULT_PATH = ".github/PULL_REQUEST_TEMPLATE.md"
PR_TEMPLATE_DECISION_BLOCK_START = "<!-- BEGIN: arkhe-decision-block -->"
PR_TEMPLATE_DECISION_BLOCK_END = "<!-- END: arkhe-decision-block -->"
PR_TEMPLATE_REQUIRED_DECISION_ELEMENTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("reversibilidade", ("reversibilidade",)),
    ("plano de rollback / reversão", ("rollback", "reversão", "reversao")),
    ("anti-viés", ("anti-viés", "anti-vies")),
    ("alternativas consideradas", ("alternativas",)),
    ("pré-morte (pre-mortem)", ("pré-morte", "pre-mortem", "pre-morte")),
    (
        "critério de falha (fail-closed)",
        ("fail-closed", "critério de falha", "criterio de falha"),
    ),
    ("raio de impacto (blast radius)", ("raio de impacto", "blast radius")),
    (
        "evidência falsificável / teste consumidor",
        ("evidência falsificável", "evidencia falsificavel", "teste consumidor"),
    ),
)
_HUB_SHA_CACHE: dict[tuple[str, str, str], bool | None] = {}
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
        "venv",
        ".lake",
        "__pycache__",
        "archive",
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
        ".next",
        ".turbo",
        "out",
        "coverage",
    }
)
CONFLICT_SKIP_DIRS = frozenset(
    {
        ".git",
        "target",
        "node_modules",
        ".guardrail-hub-tools",
        ".venv",
        "venv",
        ".lake",
        "dist",
        "build",
        ".next",
        "__pycache__",
        "archive",
    }
)

# Construct conflict marker patterns dynamically so this script does not contain
# literal 7-character conflict markers.
_LEFT_MARKER = "<" * 7
_MID_MARKER = "=" * 7
_BASE_MARKER = "|" * 7
_RIGHT_MARKER = ">" * 7

_CONFLICT_START_RE = re.compile(rf"^{re.escape(_LEFT_MARKER)}(?: .*)?$")
_CONFLICT_BASE_RE = re.compile(rf"^{re.escape(_BASE_MARKER)}(?: .*)?$")
_CONFLICT_MID_RE = re.compile(rf"^{re.escape(_MID_MARKER)}$")
_CONFLICT_END_RE = re.compile(rf"^{re.escape(_RIGHT_MARKER)}(?: .*)?$")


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
            elif enforce_sha_pins and not SHA40_RE.fullmatch(str(rev)):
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


def _resolve_local_hub_repo(explicit_root: Path | None) -> Path | None:
    if explicit_root is not None:
        return explicit_root if (explicit_root / ".git").exists() else None
    script_repo = Path(__file__).resolve().parents[2]
    if (script_repo / ".git").exists() and (
        script_repo / "tools" / "scripts" / "audit_guardrails.py"
    ).is_file():
        return script_repo
    return None


def _is_non_shallow_git_repo(repo_dir: Path) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "--is-shallow-repository"],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "false"


def _resolve_git_target_ref(repo_dir: Path, hub_ref: str) -> str | None:
    candidates: list[str] = []
    for ref in (hub_ref, f"origin/{hub_ref}", "HEAD"):
        if ref and ref not in candidates:
            candidates.append(ref)
    for ref in candidates:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return ref
    return None


def verify_hub_sha_reachable(
    sha: str,
    hub_repo_root: Path | None = None,
    hub_ref: str = "main",
    token: str | None = None,
) -> bool | None:
    """Return whether `sha` is reachable in `rafael-arkhe/arkhe@hub_ref` history.

    Returns:
        True if `sha` is an ancestor of `hub_ref`, False if `sha` is unreachable/orphaned
        or invalid, or None if reachability cannot be determined (e.g., offline without
        full local git history).
    """
    if not SHA40_RE.fullmatch(sha):
        return False

    local_hub = _resolve_local_hub_repo(hub_repo_root)
    cache_key = (str(local_hub) if local_hub is not None else "", hub_ref, sha)
    if cache_key in _HUB_SHA_CACHE:
        return _HUB_SHA_CACHE[cache_key]

    if local_hub is not None and _is_non_shallow_git_repo(local_hub):
        target_ref = _resolve_git_target_ref(local_hub, hub_ref)
        if target_ref is not None:
            proc = subprocess.run(
                ["git", "-C", str(local_hub), "merge-base", "--is-ancestor", sha, target_ref],
                capture_output=True,
                text=True,
                check=False,
            )
            result = proc.returncode == 0
            _HUB_SHA_CACHE[cache_key] = result
            return result

    if hub_repo_root is not None:
        return None

    quoted_ref = urllib.parse.quote(hub_ref, safe="")
    url = f"https://api.github.com/repos/{HUB_REPO_SLUG}/compare/{quoted_ref}...{sha}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "arkhe-guardrail-audit",
    }
    auth_token = token or os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"

    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        status = payload.get("status")
        ahead_by = payload.get("ahead_by", 0)
        result = status in {"identical", "behind"} and ahead_by == 0
        _HUB_SHA_CACHE[cache_key] = result
        return result
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            _HUB_SHA_CACHE[cache_key] = False
            return False
        return None
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _is_yaml_block_scalar(value: str) -> bool:
    return bool(YAML_BLOCK_SCALAR_RE.match(value.strip()))


def validate_workflow_duplicate_keys(
    repo_root: Path,
    workflows_rel: str,
) -> list[Finding]:
    """Detect duplicate YAML mapping keys in `.github/workflows/*.y*ml` files."""
    findings: list[Finding] = []
    workflows_dir = repo_root / workflows_rel
    if not workflows_dir.is_dir():
        return findings

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel = wf_path.relative_to(repo_root).as_posix()
        scope_stack: list[tuple[int, dict[str, int]]] = []
        block_scalar_indent: int | None = None

        for idx, raw_line in enumerate(wf_path.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if block_scalar_indent is not None:
                if indent > block_scalar_indent:
                    continue
                block_scalar_indent = None

            if stripped in {"---", "..."}:
                scope_stack.clear()
                continue

            if stripped == "-" or stripped.startswith("- "):
                while scope_stack and scope_stack[-1][0] >= indent:
                    scope_stack.pop()
                if stripped.startswith("- "):
                    after_dash = stripped[1:].lstrip(" ")
                    dash_offset = len(stripped) - len(after_dash)
                    key_match = YAML_MAPPING_KEY_RE.match(after_dash)
                    if key_match:
                        key = _strip_yaml_scalar(key_match.group(1))
                        val = (key_match.group(2) or "").strip()
                        scope_stack.append((indent + dash_offset, {key: idx}))
                        if _is_yaml_block_scalar(val):
                            block_scalar_indent = indent
                continue

            key_match = YAML_MAPPING_KEY_RE.match(stripped)
            if not key_match:
                continue

            while scope_stack and scope_stack[-1][0] > indent:
                scope_stack.pop()

            key = _strip_yaml_scalar(key_match.group(1))
            val = (key_match.group(2) or "").strip()

            if scope_stack and scope_stack[-1][0] == indent:
                existing_line = scope_stack[-1][1].get(key)
                if existing_line is not None:
                    findings.append(
                        Finding(
                            category="yaml-duplicate-key",
                            file=rel,
                            line=idx,
                            message=(
                                f"Chave YAML duplicada '{key}' "
                                f"(já declarada na linha {existing_line})."
                            ),
                        )
                    )
                else:
                    scope_stack[-1][1][key] = idx
            else:
                scope_stack.append((indent, {key: idx}))

            if _is_yaml_block_scalar(val):
                block_scalar_indent = indent

    return findings


def validate_cross_repo_workflow_pins(
    repo_root: Path,
    workflows_rel: str,
    *,
    verify_ancestry: bool = True,
    hub_repo_root: Path | None = None,
    hub_ref: str = "main",
    hub_sha_verifier: Callable[[str], bool | None] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    workflows_dir = repo_root / workflows_rel
    if not workflows_dir.is_dir():
        return findings

    verifier: Callable[[str], bool | None] | None = None
    if verify_ancestry:
        if hub_sha_verifier is not None:
            verifier = hub_sha_verifier
        else:

            def _default_verifier(sha: str) -> bool | None:
                return verify_hub_sha_reachable(
                    sha,
                    hub_repo_root=hub_repo_root,
                    hub_ref=hub_ref,
                )

            verifier = _default_verifier

    for wf_path in sorted(workflows_dir.glob("*.y*ml")):
        if wf_path.suffix not in {".yml", ".yaml"}:
            continue
        rel = wf_path.relative_to(repo_root).as_posix()
        for idx, line in enumerate(wf_path.read_text(encoding="utf-8").splitlines(), start=1):
            match = WORKFLOW_USES_RE.match(line)
            if not match:
                continue
            target_wf, ref = match.group(1), match.group(2)
            if not SHA40_RE.fullmatch(ref):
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
                continue
            if verifier is not None and verifier(ref) is False:
                findings.append(
                    Finding(
                        category="sha-pin",
                        file=rel,
                        line=idx,
                        message=(
                            f"Referência reutilizável '{target_wf}@{ref}' aponta para commit SHA "
                            f"órfão ou fora do histórico de {HUB_REPO_SLUG}@{hub_ref}."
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


def _find_line_number(text: str, needle: str, default: int = 1) -> int:
    """Return 1-based line number of the first line containing needle, or default."""
    if not needle:
        return default
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return default


def _expand_workspace_members(
    workspace_dir: Path,
    members: list[str],
    excludes: list[str],
) -> tuple[list[Path], list[tuple[str, str]]]:
    """Expand [workspace].members globs relative to workspace_dir.

    Returns (resolved_member_manifests, [(member_pattern, error_message), ...]).
    """
    resolved: list[Path] = []
    errors: list[tuple[str, str]] = []
    seen: set[Path] = set()

    def is_excluded(rel_posix: str) -> bool:
        for pat in excludes:
            norm = pat.rstrip("/")
            if fnmatch.fnmatch(rel_posix, norm) or rel_posix.startswith(norm + "/"):
                return True
        return False

    for pattern in members:
        norm_pattern = pattern.rstrip("/")
        if any(ch in norm_pattern for ch in "*?["):
            matches = sorted(workspace_dir.glob(norm_pattern))
            dir_matches = [m for m in matches if m.is_dir()]
            if not dir_matches:
                errors.append(
                    (
                        pattern,
                        f"Padrão glob de membro de workspace {pattern!r} não correspondeu a nenhum diretório.",
                    )
                )
                continue
            for match in dir_matches:
                rel_posix = match.relative_to(workspace_dir).as_posix()
                if is_excluded(rel_posix):
                    continue
                manifest = match / "Cargo.toml"
                if manifest.is_file() and manifest not in seen:
                    seen.add(manifest)
                    resolved.append(manifest)
        else:
            member_dir = workspace_dir / norm_pattern
            rel_posix = Path(norm_pattern).as_posix()
            if is_excluded(rel_posix):
                continue
            manifest = member_dir / "Cargo.toml"
            if not manifest.is_file():
                errors.append(
                    (
                        pattern,
                        f"Membro de workspace {pattern!r} não possui o manifesto '{manifest.relative_to(workspace_dir).as_posix()}'.",
                    )
                )
                continue
            if manifest not in seen:
                seen.add(manifest)
                resolved.append(manifest)

    return resolved, errors


def _collect_optional_dependencies(data: dict[str, object]) -> set[str]:
    """Collect all dependency names declared with `optional = true` in a Cargo.toml."""
    optional_deps: set[str] = set()

    def _scan_table(table: object) -> None:
        if not isinstance(table, dict):
            return
        for dep_name, dep_spec in table.items():
            if isinstance(dep_spec, dict) and dep_spec.get("optional") is True:
                optional_deps.add(str(dep_name))

    _scan_table(data.get("dependencies"))
    _scan_table(data.get("build-dependencies"))

    targets = data.get("target")
    if isinstance(targets, dict):
        for target_table in targets.values():
            if isinstance(target_table, dict):
                _scan_table(target_table.get("dependencies"))
                _scan_table(target_table.get("build-dependencies"))

    return optional_deps


def _validate_manifest_features(
    rel: str,
    text: str,
    data: dict[str, object],
) -> list[Finding]:
    """Verify every `dep:<name>` in [features] matches an optional dependency in the manifest."""
    findings: list[Finding] = []
    features = data.get("features")
    if not isinstance(features, dict):
        return findings

    optional_deps = _collect_optional_dependencies(data)
    for feat_name, feat_values in features.items():
        if not isinstance(feat_values, list):
            continue
        for item in feat_values:
            if not isinstance(item, str) or not item.startswith("dep:"):
                continue
            dep_name = item[4:]
            if dep_name not in optional_deps:
                line_no = _find_line_number(text, f'"{item}"')
                if line_no == 1:
                    line_no = _find_line_number(text, item)
                findings.append(
                    Finding(
                        category="toml-preflight",
                        file=rel,
                        line=line_no,
                        message=(
                            f"Feature '{feat_name}' referencia '{item}', mas '{dep_name}' "
                            "não está declarada como dependência opcional (`optional = true`) "
                            "neste manifesto."
                        ),
                    )
                )
    return findings


def validate_cargo_toml_files(repo_root: Path) -> list[Finding]:
    """Validate every tracked Cargo.toml for TOML syntax, workspace integrity, and feature deps."""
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

    parsed: dict[Path, tuple[str, str, dict[str, object]]] = {}

    for rel in _discover_cargo_toml_files(repo_root):
        full = repo_root / rel
        if not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8")
            data = tomllib.loads(text)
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
            continue
        except OSError as exc:
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=rel,
                    line=1,
                    message=f"Falha ao ler Cargo.toml: {exc}",
                )
            )
            continue

        parsed[full] = (rel, text, data)
        findings.extend(_validate_manifest_features(rel, text, data))

    for manifest_path, (rel_ws, ws_text, data) in parsed.items():
        workspace = data.get("workspace")
        if not isinstance(workspace, dict):
            continue
        members = workspace.get("members")
        if not isinstance(members, list):
            continue
        excludes = workspace.get("exclude", [])
        if not isinstance(excludes, list):
            excludes = []

        workspace_dir = manifest_path.parent
        member_manifests, expand_errors = _expand_workspace_members(
            workspace_dir,
            [str(m) for m in members],
            [str(e) for e in excludes],
        )
        for member_pattern, err_msg in expand_errors:
            line_no = _find_line_number(ws_text, f'"{member_pattern}"')
            if line_no == 1:
                line_no = _find_line_number(ws_text, member_pattern)
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=rel_ws,
                    line=line_no,
                    message=err_msg,
                )
            )

        pkg_owners: dict[str, str] = {}
        root_pkg = data.get("package")
        if isinstance(root_pkg, dict) and isinstance(root_pkg.get("name"), str):
            pkg_owners[root_pkg["name"]] = rel_ws

        for member_manifest in member_manifests:
            rel_member = member_manifest.relative_to(repo_root).as_posix()
            member_entry = parsed.get(member_manifest)
            if member_entry is not None:
                member_data = member_entry[2]
            else:
                try:
                    member_data = tomllib.loads(member_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
            pkg = member_data.get("package")
            if not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str):
                findings.append(
                    Finding(
                        category="toml-preflight",
                        file=rel_member,
                        line=1,
                        message=(
                            f"Membro de workspace '{rel_member}' (referenciado em '{rel_ws}') "
                            "não declara `[package].name`."
                        ),
                    )
                )
                continue
            pkg_name = pkg["name"]
            if pkg_name in pkg_owners and pkg_owners[pkg_name] != rel_member:
                findings.append(
                    Finding(
                        category="toml-preflight",
                        file=rel_member,
                        line=1,
                        message=(
                            f"Nome de pacote duplicado '{pkg_name}' no workspace '{rel_ws}' "
                            f"(já declarado em '{pkg_owners[pkg_name]}')."
                        ),
                    )
                )
            else:
                pkg_owners[pkg_name] = rel_member

    return findings


def _find_lockfile_package_line(lock_text: str, crate_name: str, locked_version: str) -> int:
    """Return 1-based line number of a path-sourced [[package]] entry in Cargo.lock."""
    lines = lock_text.splitlines()
    block_start: int | None = None
    block_name: str | None = None
    block_version: str | None = None
    block_version_line: int | None = None
    block_has_source = False

    def _matches() -> int | None:
        if (
            block_start is not None
            and not block_has_source
            and block_name == crate_name
            and block_version == locked_version
        ):
            return block_version_line or block_start
        return None

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped == "[[package]]":
            matched = _matches()
            if matched is not None:
                return matched
            block_start = idx
            block_name = None
            block_version = None
            block_version_line = None
            block_has_source = False
        elif block_start is not None:
            if stripped.startswith("name = "):
                block_name = stripped[len("name = ") :].strip().strip('"')
            elif stripped.startswith("version = "):
                block_version = stripped[len("version = ") :].strip().strip('"')
                block_version_line = idx
            elif stripped.startswith("source = "):
                block_has_source = True

    matched = _matches()
    if matched is not None:
        return matched
    return _find_line_number(lock_text, f'name = "{crate_name}"')


def validate_cargo_patch_lockfiles(repo_root: Path) -> list[Finding]:
    """Validate that local `[patch.*]` path crate versions match path-sourced entries in sibling Cargo.lock."""
    findings: list[Finding] = []
    if tomllib is None:
        return findings

    for rel in _discover_cargo_toml_files(repo_root):
        manifest_path = repo_root / rel
        if not manifest_path.is_file():
            continue
        lock_path = manifest_path.parent / "Cargo.lock"
        if not lock_path.is_file():
            continue

        try:
            manifest_data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue

        patch_section = manifest_data.get("patch")
        if not isinstance(patch_section, dict):
            continue

        patched_local_crates: list[tuple[str, str, str]] = []
        for patch_table in patch_section.values():
            if not isinstance(patch_table, dict):
                continue
            for patch_key, patch_spec in patch_table.items():
                if not isinstance(patch_spec, dict):
                    continue
                rel_patch_path = patch_spec.get("path")
                if not isinstance(rel_patch_path, str) or not rel_patch_path.strip():
                    continue
                target_manifest = (manifest_path.parent / rel_patch_path / "Cargo.toml").resolve()
                if not target_manifest.is_file():
                    continue
                try:
                    target_data = tomllib.loads(target_manifest.read_text(encoding="utf-8"))
                except (OSError, tomllib.TOMLDecodeError):
                    continue
                target_pkg = target_data.get("package")
                if not isinstance(target_pkg, dict):
                    continue
                expected_version = target_pkg.get("version")
                if not isinstance(expected_version, str):
                    continue
                pkg_override = patch_spec.get("package")
                if isinstance(target_pkg.get("name"), str):
                    crate_name = target_pkg["name"]
                elif isinstance(pkg_override, str):
                    crate_name = pkg_override
                else:
                    crate_name = str(patch_key)
                patched_local_crates.append((crate_name, expected_version, rel_patch_path))

        if not patched_local_crates:
            continue

        lock_rel = lock_path.relative_to(repo_root).as_posix()
        try:
            lock_text = lock_path.read_text(encoding="utf-8")
            lock_data = tomllib.loads(lock_text)
        except tomllib.TOMLDecodeError as exc:
            line_match = TOML_ERR_LINE_RE.search(str(exc))
            line_no = int(line_match.group(1)) if line_match else 1
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=lock_rel,
                    line=line_no,
                    message=f"Arquivo Cargo.lock inválido: {exc}",
                )
            )
            continue
        except OSError as exc:
            findings.append(
                Finding(
                    category="toml-preflight",
                    file=lock_rel,
                    line=1,
                    message=f"Falha ao ler Cargo.lock: {exc}",
                )
            )
            continue

        lock_packages = lock_data.get("package")
        if not isinstance(lock_packages, list):
            continue

        for crate_name, expected_version, rel_patch_path in patched_local_crates:
            path_entries = [
                pkg
                for pkg in lock_packages
                if isinstance(pkg, dict)
                and pkg.get("name") == crate_name
                and pkg.get("source") is None
            ]
            # Ignora patches não utilizados no Cargo.lock (ex.: crate resolvido via git/registry).
            if not path_entries:
                continue
            for entry in path_entries:
                locked_version = entry.get("version")
                if isinstance(locked_version, str) and locked_version != expected_version:
                    line_no = _find_lockfile_package_line(lock_text, crate_name, locked_version)
                    findings.append(
                        Finding(
                            category="toml-preflight",
                            file=lock_rel,
                            line=line_no,
                            message=(
                                f"Versão desatualizada do crate local patcheado '{crate_name}' em "
                                f"'{lock_rel}': lockfile fixa '{locked_version}', mas '{rel_patch_path}' "
                                f"(via '{rel}') declara '{expected_version}'. Execute "
                                f"`cargo update --manifest-path {rel} -p {crate_name}`."
                            ),
                        )
                    )

    return findings


def _iter_tracked_files(repo_root: Path) -> list[Path]:
    """Return tracked files via git ls-files, falling back to os.walk."""
    if (repo_root / ".git").exists():
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                parts = Path(rel_str).parts
                if any(part in CONFLICT_SKIP_DIRS for part in parts):
                    continue
                path = repo_root / rel_str
                if path.is_file() and not path.is_symlink():
                    files.append(path)
            return files

    files = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in CONFLICT_SKIP_DIRS)
        for name in sorted(filenames):
            path = Path(dirpath) / name
            if path.is_file() and not path.is_symlink():
                files.append(path)
    return files


def validate_conflict_markers(repo_root: Path) -> list[Finding]:
    """Scan tracked UTF-8 text files for unresolved git merge conflict markers."""
    findings: list[Finding] = []
    left_bytes = _LEFT_MARKER.encode("ascii")
    right_bytes = _RIGHT_MARKER.encode("ascii")
    for path in _iter_tracked_files(repo_root):
        try:
            raw = path.read_bytes()
        except OSError:
            continue

        if b"\x00" in raw[:8192]:
            continue
        if left_bytes not in raw and right_bytes not in raw:
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue

        rel = path.relative_to(repo_root).as_posix()
        in_conflict = False
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _CONFLICT_START_RE.match(line):
                in_conflict = True
                findings.append(
                    Finding(
                        category="conflict-markers",
                        file=rel,
                        line=lineno,
                        message=f"Marcador de início de conflito git não resolvido ({_LEFT_MARKER}).",
                    )
                )
            elif in_conflict and _CONFLICT_BASE_RE.match(line):
                findings.append(
                    Finding(
                        category="conflict-markers",
                        file=rel,
                        line=lineno,
                        message=f"Marcador de base de conflito git não resolvido ({_BASE_MARKER}).",
                    )
                )
            elif in_conflict and _CONFLICT_MID_RE.match(line):
                findings.append(
                    Finding(
                        category="conflict-markers",
                        file=rel,
                        line=lineno,
                        message=f"Separador de conflito git não resolvido ({_MID_MARKER}).",
                    )
                )
            elif _CONFLICT_END_RE.match(line):
                in_conflict = False
                findings.append(
                    Finding(
                        category="conflict-markers",
                        file=rel,
                        line=lineno,
                        message=f"Marcador de fim de conflito git não resolvido ({_RIGHT_MARKER}).",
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


def validate_pr_template(
    repo_root: Path,
    pr_template_rel: str = PR_TEMPLATE_DEFAULT_PATH,
) -> list[Finding]:
    """Fail-closed validation of `.github/PULL_REQUEST_TEMPLATE.md` and its canonical decision block."""
    findings: list[Finding] = []
    template_path = repo_root / pr_template_rel
    if not template_path.is_file():
        findings.append(
            Finding(
                category="pr-template",
                file=pr_template_rel,
                line=1,
                message=(
                    f"Arquivo obrigatório '{pr_template_rel}' não encontrado. "
                    "Copie o template canônico com o bloco decisório (reversibilidade e anti-viés) "
                    f"de {HUB_REPO_SLUG}/.github/PULL_REQUEST_TEMPLATE.md."
                ),
            )
        )
        return findings

    content = template_path.read_text(encoding="utf-8")
    if not content.strip():
        findings.append(
            Finding(
                category="pr-template",
                file=pr_template_rel,
                line=1,
                message=f"Arquivo '{pr_template_rel}' está vazio.",
            )
        )
        return findings

    start_idx = content.find(PR_TEMPLATE_DECISION_BLOCK_START)
    end_idx = content.find(PR_TEMPLATE_DECISION_BLOCK_END)
    if start_idx == -1 or end_idx == -1:
        missing_markers: list[str] = []
        if start_idx == -1:
            missing_markers.append(PR_TEMPLATE_DECISION_BLOCK_START)
        if end_idx == -1:
            missing_markers.append(PR_TEMPLATE_DECISION_BLOCK_END)
        findings.append(
            Finding(
                category="pr-template",
                file=pr_template_rel,
                line=1,
                message=(
                    f"Template '{pr_template_rel}' omite o bloco decisório canônico "
                    f"(marcador(es) ausente(s): {', '.join(missing_markers)}). "
                    "Restaure o bloco de reversibilidade e anti-viés de "
                    f"{HUB_REPO_SLUG}/.github/PULL_REQUEST_TEMPLATE.md."
                ),
            )
        )
        return findings

    start_line = content[:start_idx].count("\n") + 1
    if end_idx <= start_idx:
        findings.append(
            Finding(
                category="pr-template",
                file=pr_template_rel,
                line=start_line,
                message=(
                    f"Marcadores do bloco decisório em '{pr_template_rel}' estão fora de ordem "
                    f"('{PR_TEMPLATE_DECISION_BLOCK_END}' aparece antes de "
                    f"'{PR_TEMPLATE_DECISION_BLOCK_START}')."
                ),
            )
        )
        return findings

    block_body = content[start_idx + len(PR_TEMPLATE_DECISION_BLOCK_START) : end_idx].strip()
    if not block_body:
        findings.append(
            Finding(
                category="pr-template",
                file=pr_template_rel,
                line=start_line,
                message=(
                    f"Bloco decisório em '{pr_template_rel}' está vazio; inclua as dimensões "
                    "obrigatórias de reversibilidade e anti-viés."
                ),
            )
        )
        return findings

    normalized_block = block_body.lower()
    for label, keywords in PR_TEMPLATE_REQUIRED_DECISION_ELEMENTS:
        if not any(kw in normalized_block for kw in keywords):
            findings.append(
                Finding(
                    category="pr-template",
                    file=pr_template_rel,
                    line=start_line,
                    message=(
                        f"Bloco decisório em '{pr_template_rel}' omite a dimensão obrigatória "
                        f"'{label}' (esperado ao menos um dos termos: {', '.join(keywords)})."
                    ),
                )
            )

    return findings


def _normalize_git_repo_slug(git_url: str) -> str:
    norm = git_url.strip().lower().rstrip("/")
    if norm.endswith(".git"):
        norm = norm[:-4]
    for prefix in (
        "https://github.com/",
        "http://github.com/",
        "ssh://git@github.com/",
        "git@github.com:",
    ):
        if norm.startswith(prefix):
            return norm[len(prefix) :]
    return norm


def _has_explicit_pin_drift_justification(lines: list[str], line_no: int) -> bool:
    if line_no < 1 or line_no > len(lines):
        return False
    candidates = [lines[line_no - 1]]
    if line_no >= 2 and lines[line_no - 2].lstrip().startswith("#"):
        candidates.append(lines[line_no - 2])
    for candidate in candidates:
        match = ARCH_GUARD_ALLOW_RE.search(candidate)
        if match and len(match.group(1).strip()) >= 5:
            return True
    return False


def _find_cargo_dep_line(lines: list[str], dep_name: str, rev: str) -> int:
    for idx, line in enumerate(lines, start=1):
        if dep_name in line and (rev in line if rev else "arkhe-chain" in line):
            return idx
    if rev:
        for idx, line in enumerate(lines, start=1):
            if rev in line:
                return idx
    for idx, line in enumerate(lines, start=1):
        if dep_name in line:
            return idx
    return 1


def _iter_arkhe_chain_cargo_pins(
    repo_root: Path,
) -> list[tuple[str, int, str, str, list[str]]]:
    """Return `(cargo_rel, line_no, dep_name, rev, lines)` for every arkhe-chain git dep."""
    if tomllib is None:
        return []

    pins: list[tuple[str, int, str, str, list[str]]] = []

    def _collect_table(
        rel: str,
        lines: list[str],
        table: object,
    ) -> None:
        if not isinstance(table, dict):
            return
        for dep_name, dep_spec in table.items():
            if not isinstance(dep_spec, dict):
                continue
            git_url = dep_spec.get("git")
            if not isinstance(git_url, str) or not git_url.strip():
                continue
            if _normalize_git_repo_slug(git_url) != ARCH_GUARD_CANONICAL_REPO:
                continue
            raw_rev = dep_spec.get("rev")
            rev = raw_rev.strip() if isinstance(raw_rev, str) else ""
            line_no = _find_cargo_dep_line(lines, str(dep_name), rev)
            pins.append((rel, line_no, str(dep_name), rev, lines))

    for rel in _discover_cargo_toml_files(repo_root):
        full = repo_root / rel
        if not full.is_file():
            continue
        try:
            text = full.read_text(encoding="utf-8")
            data = tomllib.loads(text)
        except (OSError, tomllib.TOMLDecodeError):
            continue

        lines = text.splitlines()
        _collect_table(rel, lines, data.get("dependencies"))
        _collect_table(rel, lines, data.get("dev-dependencies"))
        _collect_table(rel, lines, data.get("build-dependencies"))

        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            _collect_table(rel, lines, workspace.get("dependencies"))

        targets = data.get("target")
        if isinstance(targets, dict):
            for target_table in targets.values():
                if isinstance(target_table, dict):
                    _collect_table(rel, lines, target_table.get("dependencies"))
                    _collect_table(rel, lines, target_table.get("dev-dependencies"))
                    _collect_table(rel, lines, target_table.get("build-dependencies"))

        patch_section = data.get("patch")
        if isinstance(patch_section, dict):
            for patch_table in patch_section.values():
                _collect_table(rel, lines, patch_table)

    return pins


def validate_architecture_guard_pin_drift(
    repo_root: Path,
    workflows_rel: str,
) -> list[Finding]:
    """Fail closed if Cargo.toml arkhe-chain `rev` pins diverge from architecture-registry-guard.yml."""
    findings: list[Finding] = []
    wf_path = repo_root / workflows_rel / ARCH_GUARD_WORKFLOW_NAME
    if not wf_path.is_file():
        return findings

    wf_rel = wf_path.relative_to(repo_root).as_posix()
    wf_lines = wf_path.read_text(encoding="utf-8").splitlines()
    uses_refs: list[tuple[int, str]] = []
    registry_refs: list[tuple[int, str]] = []

    for idx, line in enumerate(wf_lines, start=1):
        uses_match = ARCH_GUARD_USES_RE.match(line)
        if uses_match:
            uses_refs.append((idx, uses_match.group(1).strip()))
            continue
        reg_match = ARCH_GUARD_REGISTRY_REF_RE.match(line)
        if reg_match:
            registry_refs.append((idx, reg_match.group(1).strip()))

    if not uses_refs and not registry_refs:
        return findings

    uses_shas = {ref for _, ref in uses_refs}
    if uses_refs and not registry_refs:
        uses_line, uses_sha = uses_refs[0]
        if not _has_explicit_pin_drift_justification(wf_lines, uses_line):
            findings.append(
                Finding(
                    category="architecture-guard-pin-drift",
                    file=wf_rel,
                    line=uses_line,
                    message=(
                        f"Workflow '{wf_rel}' fixa reusable-architecture-guard.yml@{uses_sha}, "
                        "mas omite `inputs.registry_ref` explícito."
                    ),
                )
            )
    else:
        for reg_line, reg_ref in registry_refs:
            if (
                uses_shas
                and reg_ref not in uses_shas
                and not _has_explicit_pin_drift_justification(wf_lines, reg_line)
            ):
                expected_uses = uses_refs[0][1]
                findings.append(
                    Finding(
                        category="architecture-guard-pin-drift",
                        file=wf_rel,
                        line=reg_line,
                        message=(
                            f"Workflow '{wf_rel}' declara `registry_ref: {reg_ref}` divergente "
                            f"de `uses: ...@{expected_uses}`. Sincronize ambos os SHAs ou "
                            "documente `# architecture-guard-pin-drift-allow: <motivo>`."
                        ),
                    )
                )

    reference_pins = registry_refs if registry_refs else uses_refs[:1]
    cargo_pins = _iter_arkhe_chain_cargo_pins(repo_root)
    if not cargo_pins:
        return findings

    for reg_line, reg_ref in reference_pins:
        if _has_explicit_pin_drift_justification(wf_lines, reg_line):
            continue
        for cargo_rel, cargo_line, dep_name, cargo_rev, cargo_lines in cargo_pins:
            if cargo_rev == reg_ref:
                continue
            if _has_explicit_pin_drift_justification(cargo_lines, cargo_line):
                continue
            rev_label = cargo_rev or "<ausente>"
            findings.append(
                Finding(
                    category="architecture-guard-pin-drift",
                    file=cargo_rel,
                    line=cargo_line,
                    message=(
                        f"Dependência '{dep_name}' de {ARCH_GUARD_CANONICAL_REPO} fixa "
                        f"rev='{rev_label}', divergente de `registry_ref: {reg_ref}` em "
                        f"'{wf_rel}' (linha {reg_line}). Sincronize `uses:` e `registry_ref:` "
                        f"em '{wf_rel}' ou documente justificativa explícita com "
                        "`# architecture-guard-pin-drift-allow: <motivo>`."
                    ),
                )
            )

    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Audit pre-commit config, SHA pins, AGENTS.md workflow job references, "
            "Cargo.toml syntax/duplicate keys, PR template decision-block parity, "
            "and CI-to-local guardrail parity."
        )
    )
    parser.add_argument("--repo-root", default=".", help="Repository root path.")
    parser.add_argument("--precommit-config", default=".pre-commit-config.yaml")
    parser.add_argument("--agents-path", default="AGENTS.md")
    parser.add_argument("--pr-template-path", default=PR_TEMPLATE_DEFAULT_PATH)
    parser.add_argument("--workflows-dir", default=".github/workflows")
    parser.add_argument("--validate-precommit", default="true")
    parser.add_argument("--enforce-sha-pins", default="true")
    parser.add_argument("--validate-agents-jobs", default="true")
    parser.add_argument("--validate-pr-template", default="true")
    parser.add_argument("--validate-toml", default="true")
    parser.add_argument("--validate-conflict-markers", default="true")
    parser.add_argument("--validate-ci-parity", default="true")
    parser.add_argument("--validate-lint-coverage", default="true")
    parser.add_argument("--validate-workflow-yaml", default="true")
    parser.add_argument("--validate-architecture-guard-pins", default="true")
    parser.add_argument("--hub-repo-root", default="")
    parser.add_argument("--hub-ref", default="main")
    parser.add_argument("--report-out", default="")
    parser.add_argument("--repository-name", default="")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    hub_repo_root = Path(args.hub_repo_root).resolve() if args.hub_repo_root else None
    do_precommit = _parse_bool(args.validate_precommit)
    do_sha_pins = _parse_bool(args.enforce_sha_pins)
    do_agents_jobs = _parse_bool(args.validate_agents_jobs)
    do_pr_template = _parse_bool(args.validate_pr_template)
    do_toml = _parse_bool(args.validate_toml)
    do_conflict_markers = _parse_bool(args.validate_conflict_markers)
    do_ci_parity = _parse_bool(args.validate_ci_parity)
    do_lint_coverage = _parse_bool(args.validate_lint_coverage)
    do_workflow_yaml = _parse_bool(args.validate_workflow_yaml)
    do_architecture_guard_pins = _parse_bool(args.validate_architecture_guard_pins)

    findings: list[Finding] = []
    if do_toml:
        findings.extend(validate_cargo_toml_files(repo_root))
        findings.extend(validate_cargo_patch_lockfiles(repo_root))
    if do_conflict_markers:
        findings.extend(validate_conflict_markers(repo_root))
    if do_precommit:
        findings.extend(validate_precommit_config(repo_root, args.precommit_config, do_sha_pins))
    if do_sha_pins:
        findings.extend(
            validate_cross_repo_workflow_pins(
                repo_root,
                args.workflows_dir,
                hub_repo_root=hub_repo_root,
                hub_ref=args.hub_ref,
            )
        )
    if do_workflow_yaml:
        findings.extend(validate_workflow_duplicate_keys(repo_root, args.workflows_dir))
    if do_agents_jobs:
        findings.extend(
            validate_agents_job_references(repo_root, args.agents_path, args.workflows_dir)
        )
    if do_pr_template:
        findings.extend(validate_pr_template(repo_root, args.pr_template_path))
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
    if do_architecture_guard_pins:
        findings.extend(validate_architecture_guard_pin_drift(repo_root, args.workflows_dir))

    report = {
        "repository": args.repository_name or repo_root.name,
        "checks": {
            "validate_toml": do_toml,
            "validate_conflict_markers": do_conflict_markers,
            "validate_precommit": do_precommit,
            "enforce_sha_pins": do_sha_pins,
            "validate_workflow_yaml": do_workflow_yaml,
            "validate_agents_jobs": do_agents_jobs,
            "validate_pr_template": do_pr_template,
            "validate_ci_parity": do_ci_parity,
            "validate_lint_coverage": do_lint_coverage,
            "validate_architecture_guard_pins": do_architecture_guard_pins,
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
