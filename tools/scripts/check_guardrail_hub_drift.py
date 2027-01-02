#!/usr/bin/env python3
"""Detect guardrail hub SHA drift and disabled CI parity across linked Arkhe repositories.

Reads each reusable workflow caller listed in `tools/scripts/guardrail-hub-manifest.json`
(such as `.github/workflows/guardrail-audit.yml` and `.github/workflows/ptbr-governance.yml`,
either from local sibling checkouts or via the GitHub REST API) and verifies:
1. The pinned `rafael-arkhe/arkhe/.github/workflows/<reusable>.yml@<sha>` commit SHA
   (and optional ref input such as `hub_ref` or `glossary_ref`) matches `arkhe` HEAD
   within the allowed lag window (0 commits by default).
2. `validate_ci_parity` is not set to `false` when parity checking is enabled for the workflow.
3. All references to `rafael-arkhe/arkhe/.github/actions/*` and
   `rafael-arkhe/arkhe/.github/workflows/reusable-release-publish.yml` across each linked
   repository's workflows use a valid 40-char commit SHA, converge on a single SHA per target,
   and (when declared in `optional_reusable_workflows`) match hub HEAD within `max_lag_commits`.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^@'\"\s#]+)@([^'\"\s#]+)['\"]?")
HUB_REF_RE = re.compile(r"^\s*hub_ref\s*:\s*([^#\n]+)")
VALIDATE_CI_PARITY_RE = re.compile(r"^\s*validate_ci_parity\s*:\s*([^#\n]+)")

DEFAULT_MANIFEST = Path(__file__).resolve().parent / "guardrail-hub-manifest.json"
DORA_WORKFLOW_PATH = ".github/workflows/dora-metrics.yml"
PTBR_WORKFLOW_PATH = ".github/workflows/ptbr-governance.yml"
WORKFLOW_LINT_WORKFLOW_PATH = ".github/workflows/workflow-lint.yml"
DEFAULT_HUB_PATHS: tuple[str, ...] = (
    ".github/workflows/reusable-guardrail-audit.yml",
    "tools/scripts/audit_guardrails.py",
)


@dataclass(frozen=True)
class DriftFinding:
    repo: str
    category: str
    file: str
    line: int
    message: str


@dataclass(frozen=True)
class WorkflowSpec:
    workflow_path: str
    reusable_workflow: str
    hub_paths: tuple[str, ...]
    ref_input: str = "hub_ref"
    check_ci_parity: bool = True


@dataclass(frozen=True)
class OptionalWorkflowSpec:
    reusable_workflow: str
    hub_paths: tuple[str, ...]
    ref_input: str = ""


def _load_optional_workflow_specs(
    manifest: dict[str, object],
) -> list[OptionalWorkflowSpec]:
    raw_optional = manifest.get("optional_reusable_workflows")
    if not isinstance(raw_optional, list):
        return []
    specs: list[OptionalWorkflowSpec] = []
    for entry in raw_optional:
        if not isinstance(entry, dict):
            continue
        reusable = str(entry.get("reusable_workflow", "")).strip()
        if not reusable:
            continue
        raw_paths = entry.get("hub_paths", [])
        paths = (
            tuple(str(p).strip() for p in raw_paths if str(p).strip())
            if isinstance(raw_paths, list)
            else ()
        )
        specs.append(
            OptionalWorkflowSpec(
                reusable_workflow=reusable,
                hub_paths=paths,
                ref_input=str(entry.get("ref_input", "")).strip(),
            )
        )
    return specs


def _load_workflow_specs(
    manifest: dict[str, object],
    cli_hub_paths: list[str] | None,
) -> list[WorkflowSpec]:
    raw_workflows = manifest.get("workflows")
    specs: list[WorkflowSpec] = []
    if isinstance(raw_workflows, list) and raw_workflows:
        for entry in raw_workflows:
            if not isinstance(entry, dict):
                continue
            raw_paths = (
                cli_hub_paths
                if cli_hub_paths is not None
                else entry.get("hub_paths", list(DEFAULT_HUB_PATHS))
            )
            paths = tuple(str(p).strip() for p in raw_paths if str(p).strip())
            specs.append(
                WorkflowSpec(
                    workflow_path=str(
                        entry.get("workflow_path", ".github/workflows/guardrail-audit.yml")
                    ),
                    reusable_workflow=str(
                        entry.get(
                            "reusable_workflow",
                            "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
                        )
                    ),
                    hub_paths=paths,
                    ref_input=str(entry.get("ref_input", "hub_ref")),
                    check_ci_parity=bool(entry.get("check_ci_parity", True)),
                )
            )
        if specs:
            return specs

    raw_paths = (
        cli_hub_paths
        if cli_hub_paths is not None
        else manifest.get("hub_paths", list(DEFAULT_HUB_PATHS))
    )
    paths = tuple(str(p).strip() for p in raw_paths if str(p).strip())
    return [
        WorkflowSpec(
            workflow_path=str(
                manifest.get("workflow_path", ".github/workflows/guardrail-audit.yml")
            ),
            reusable_workflow=str(
                manifest.get(
                    "reusable_workflow",
                    "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
                )
            ),
            hub_paths=paths,
            ref_input=str(manifest.get("ref_input", "hub_ref")),
            check_ci_parity=bool(manifest.get("check_ci_parity", True)),
        )
    ]


def _strip_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1].strip()
    return value


def _resolve_hub_sha(repo_root: Path, hub_ref: str) -> str:
    proc = subprocess.run(
        ["git", "rev-parse", hub_ref],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=True,
    )
    sha = proc.stdout.strip()
    if not SHA40_RE.fullmatch(sha):
        raise ValueError(f"Resolved hub ref '{hub_ref}' is not a 40-char SHA: {sha!r}")
    return sha


def _resolve_required_hub_sha(
    repo_root: Path, hub_sha: str, hub_paths: list[str]
) -> tuple[str, bool]:
    """Resolve the latest commit touching `hub_paths` at or before `hub_sha`.

    Returns `(required_sha, path_filter_active)`. Falls back to `(hub_sha, False)`
    when `hub_paths` is empty or no commits in history touch those paths.
    """
    if not hub_paths:
        return hub_sha, False
    proc = subprocess.run(
        ["git", "log", "-n", "1", "--format=%H", hub_sha, "--", *hub_paths],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return hub_sha, False
    sha = proc.stdout.strip()
    if SHA40_RE.fullmatch(sha):
        return sha, True
    return hub_sha, False


def _extract_uses_sha(text: str, reusable_workflow: str) -> tuple[str | None, int]:
    """Extract `(uses_ref, line_no)` for `reusable_workflow` from a workflow YAML string."""
    for idx, line in enumerate(text.splitlines(), start=1):
        uses_match = USES_RE.match(line)
        if uses_match and uses_match.group(1) == reusable_workflow:
            return _strip_scalar(uses_match.group(2)), idx
    return None, 1


def _is_git_ancestor(repo_root: Path, ancestor_sha: str, descendant_sha: str) -> bool:
    """Return True when `ancestor_sha` is an ancestor of `descendant_sha` in `repo_root`."""
    if ancestor_sha == descendant_sha:
        return True
    proc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", ancestor_sha, descendant_sha],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def _resolve_canonical_main_ref(repo_root: Path) -> tuple[str, str] | None:
    """Resolve the canonical main branch ref and SHA (`origin/main` preferred)."""
    for label, full_ref in (
        ("origin/main", "refs/remotes/origin/main"),
        ("main", "refs/heads/main"),
        ("master", "refs/heads/master"),
    ):
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", full_ref],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0:
            sha = proc.stdout.strip()
            if SHA40_RE.fullmatch(sha):
                return label, sha
    return None


def _format_orphan_recovery_command(workflow_path: str | None = None) -> str:
    cmd = "python3 tools/scripts/check_guardrail_hub_drift.py --hub-ref origin/main --sync-local"
    if workflow_path:
        return f"{cmd} --workflow {workflow_path}"
    return cmd


def _validate_target_sha_ancestry(
    hub_repo_root: Path | None,
    hub_sha: str,
    *,
    require_ancestry: bool,
    sync_local: bool,
    workflow_path: str | None = None,
) -> str | None:
    """Fail closed when a target SHA/ref is not an ancestor of canonical `origin/main`."""
    if not require_ancestry:
        return None
    recovery_cmd = _format_orphan_recovery_command(workflow_path)
    if hub_repo_root is None:
        if not sync_local:
            return None
        return (
            f"SHA órfão pós-squash ou histórico git indisponível: não foi possível validar "
            f"se '{hub_sha}' é ancestral de 'origin/main'. Recupere via: `{recovery_cmd}`."
        )
    canonical = _resolve_canonical_main_ref(hub_repo_root)
    if canonical is None:
        return (
            f"SHA órfão pós-squash ou ref canônica ausente: não foi possível resolver "
            f"'origin/main' (ou 'main'/'master') para validar '{hub_sha}'. "
            f"Recupere via: `{recovery_cmd}`."
        )
    canonical_label, canonical_sha = canonical
    if _is_git_ancestor(hub_repo_root, hub_sha, canonical_sha):
        return None
    return (
        f"SHA órfão pós-squash ou commit fora de '{canonical_label}': o alvo '{hub_sha}' "
        f"não é ancestral de '{canonical_label}' ({canonical_sha[:12]}). "
        f"Nenhuma alteração foi gravada nos repositórios consumidores. "
        f"Recupere via: `{recovery_cmd}`."
    )


def _audit_min_supported_sha(
    pins_by_repo: dict[str, str],
    min_supported_sha: str,
    *,
    field_name: str,
    category: str,
    subject_label: str,
    workflow_path: str,
    hub_repo_root: Path | None = None,
    pin_lines: dict[str, int] | None = None,
) -> list[DriftFinding]:
    """Audit extracted `repo -> pinned_sha` pins against a minimum supported hub SHA in O(R).

    Fails closed whenever a satellite pin is older than `min_supported_sha` (or is not a
    descendant in local git history), regardless of `max_lag_commits`.
    """
    if not SHA40_RE.fullmatch(min_supported_sha):
        raise ValueError(f"Invalid {field_name} '{min_supported_sha}': expected 40-char hex SHA.")

    findings: list[DriftFinding] = []
    for repo, pinned_sha in sorted(pins_by_repo.items()):
        if not SHA40_RE.fullmatch(pinned_sha):
            continue
        if pinned_sha == min_supported_sha:
            continue
        if hub_repo_root is not None and _is_git_ancestor(
            hub_repo_root, min_supported_sha, pinned_sha
        ):
            continue
        line_no = (pin_lines or {}).get(repo, 1)
        findings.append(
            DriftFinding(
                repo=repo,
                category=category,
                file=workflow_path,
                line=line_no,
                message=(
                    f"Repository '{repo}' pins {subject_label} to '{pinned_sha}', "
                    f"which is below {field_name} '{min_supported_sha}'."
                ),
            )
        )
    return findings


def audit_dora_min_supported_sha(
    dora_pins_by_repo: dict[str, str],
    min_supported_sha: str,
    hub_repo_root: Path | None = None,
    workflow_path: str = DORA_WORKFLOW_PATH,
    pin_lines: dict[str, int] | None = None,
) -> list[DriftFinding]:
    """Audit extracted `repo -> pinned_sha` DORA pins against `min_supported_dora_hub_sha` in O(R).

    Fails closed whenever a satellite pin is older than `min_supported_sha` (or is not a
    descendant in local git history), regardless of `max_lag_commits`.
    """
    return _audit_min_supported_sha(
        dora_pins_by_repo,
        min_supported_sha,
        field_name="min_supported_dora_hub_sha",
        category="dora-below-min-sha",
        subject_label="DORA collector",
        workflow_path=workflow_path,
        hub_repo_root=hub_repo_root,
        pin_lines=pin_lines,
    )


def audit_ptbr_min_supported_sha(
    ptbr_pins_by_repo: dict[str, str],
    min_supported_sha: str,
    hub_repo_root: Path | None = None,
    workflow_path: str = PTBR_WORKFLOW_PATH,
    pin_lines: dict[str, int] | None = None,
) -> list[DriftFinding]:
    """Audit extracted `repo -> pinned_sha` pt-BR pins against `min_supported_ptbr_hub_sha` in O(R).

    Fails closed whenever a satellite pin is older than `min_supported_sha` (or is not a
    descendant in local git history), regardless of `max_lag_commits`.
    """
    return _audit_min_supported_sha(
        ptbr_pins_by_repo,
        min_supported_sha,
        field_name="min_supported_ptbr_hub_sha",
        category="ptbr-below-min-sha",
        subject_label="pt-BR guard",
        workflow_path=workflow_path,
        hub_repo_root=hub_repo_root,
        pin_lines=pin_lines,
    )


def audit_workflow_lint_min_supported_sha(
    workflow_lint_pins_by_repo: dict[str, str],
    min_supported_sha: str,
    hub_repo_root: Path | None = None,
    workflow_path: str = WORKFLOW_LINT_WORKFLOW_PATH,
    pin_lines: dict[str, int] | None = None,
) -> list[DriftFinding]:
    """Audit extracted `repo -> pinned_sha` workflow-lint pins against `min_supported_workflow_lint_hub_sha` in O(R).

    Fails closed whenever a satellite pin is older than `min_supported_sha` (or is not a
    descendant in local git history), regardless of `max_lag_commits`.
    """
    return _audit_min_supported_sha(
        workflow_lint_pins_by_repo,
        min_supported_sha,
        field_name="min_supported_workflow_lint_hub_sha",
        category="workflow-lint-below-min-sha",
        subject_label="workflow-lint guard",
        workflow_path=workflow_path,
        hub_repo_root=hub_repo_root,
        pin_lines=pin_lines,
    )


def _commit_lag(
    repo_root: Path,
    pinned_sha: str,
    hub_sha: str,
    hub_paths: list[str] | None = None,
) -> int | None:
    """Return number of commits (or hub-path commits) `pinned_sha` is behind `hub_sha`, or None."""
    if pinned_sha == hub_sha:
        return 0
    is_anc = subprocess.run(
        ["git", "merge-base", "--is-ancestor", pinned_sha, hub_sha],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if is_anc.returncode != 0:
        return None
    rev_list_cmd = ["git", "rev-list", "--count", f"{pinned_sha}..{hub_sha}"]
    if hub_paths:
        rev_list_cmd.extend(["--", *hub_paths])
    count = subprocess.run(
        rev_list_cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if count.returncode != 0:
        return None
    try:
        return int(count.stdout.strip())
    except ValueError:
        return None


def _fetch_workflow_github(repo: str, workflow_path: str, branch: str, token: str | None) -> str:
    quoted_path = urllib.parse.quote(workflow_path.lstrip("/"), safe="/")
    quoted_ref = urllib.parse.quote(branch, safe="")
    url = f"https://api.github.com/repos/{repo}/contents/{quoted_path}?ref={quoted_ref}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "arkhe-guardrail-hub-drift",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("encoding") == "base64" and isinstance(payload.get("content"), str):
        return base64.b64decode(payload["content"]).decode("utf-8")
    raise RuntimeError(f"Unexpected GitHub API content payload for {repo}:{workflow_path}")


def _list_workflows_github(repo: str, branch: str, token: str | None) -> list[str]:
    quoted_ref = urllib.parse.quote(branch, safe="")
    url = f"https://api.github.com/repos/{repo}/contents/.github/workflows?ref={quoted_ref}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "arkhe-guardrail-hub-drift",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if not isinstance(payload, list):
        raise RuntimeError(f"Unexpected GitHub API directory payload for {repo}:.github/workflows")
    paths: list[str] = []
    for item in payload:
        if not isinstance(item, dict) or item.get("type") != "file":
            continue
        path = str(item.get("path", ""))
        if path.endswith((".yml", ".yaml")):
            paths.append(path)
    return sorted(paths)


def _load_all_repo_workflows(
    repo_entry: dict[str, str],
    workspace_root: Path,
    source: str,
    token: str | None,
    cached_workflows: dict[str, str],
) -> tuple[dict[str, str], str | None]:
    """Load all `.github/workflows/*.{yml,yaml}` files for a linked repository."""
    repo_full = repo_entry["repo"]
    repo_name = repo_full.split("/")[-1]
    branch = repo_entry.get("branch", "main")
    local_dir = (
        Path(repo_entry["local_path"])
        if "local_path" in repo_entry
        else (workspace_root / repo_name)
    )
    local_wf_dir = local_dir / ".github" / "workflows"

    if source in {"local", "auto"} and local_wf_dir.is_dir():
        workflows: dict[str, str] = {}
        for wf_file in sorted(local_wf_dir.iterdir()):
            if wf_file.is_file() and wf_file.suffix in {".yml", ".yaml"}:
                rel_path = f".github/workflows/{wf_file.name}"
                workflows[rel_path] = wf_file.read_text(encoding="utf-8")
        return workflows, None

    if source == "local":
        return dict(cached_workflows), None

    try:
        wf_paths = _list_workflows_github(repo_full, branch, token)
    except (urllib.error.URLError, RuntimeError, OSError) as exc:
        return {}, f"Failed to list '.github/workflows' from {repo_full}@{branch}: {exc}"

    workflows = dict(cached_workflows)
    for wf_path in wf_paths:
        if wf_path in workflows:
            continue
        try:
            workflows[wf_path] = _fetch_workflow_github(repo_full, wf_path, branch, token)
        except (urllib.error.URLError, RuntimeError, OSError) as exc:
            return workflows, f"Failed to fetch '{wf_path}' from {repo_full}@{branch}: {exc}"
    return workflows, None


def _is_consistency_audited_target(target: str, hub_repo: str) -> bool:
    prefix = hub_repo.rstrip("/")
    return (
        target.startswith(f"{prefix}/.github/actions/")
        or target == f"{prefix}/.github/workflows/reusable-release-publish.yml"
    )


def inspect_repo_pin_consistency(
    repo: str,
    workflows: dict[str, str],
    hub_repo: str = "rafael-arkhe/arkhe",
    hub_sha: str | None = None,
    hub_repo_root: Path | None = None,
) -> list[DriftFinding]:
    """Audit SHA-40 validity and intra-repo consistency of hub actions/* and release publish."""
    findings: list[DriftFinding] = []
    pins_by_target: dict[str, list[tuple[str, int, str]]] = {}
    prefix = f"{hub_repo.rstrip('/')}/"

    for wf_path, text in sorted(workflows.items()):
        for idx, line in enumerate(text.splitlines(), start=1):
            uses_match = USES_RE.match(line)
            if not uses_match:
                continue
            target = uses_match.group(1)
            if not _is_consistency_audited_target(target, hub_repo):
                continue
            ref = _strip_scalar(uses_match.group(2))
            if not SHA40_RE.fullmatch(ref):
                findings.append(
                    DriftFinding(
                        repo=repo,
                        category="non-sha-pin",
                        file=wf_path,
                        line=idx,
                        message=(
                            f"Repository '{repo}' pins '{target}' to non-40-char ref '{ref}' "
                            f"in '{wf_path}'."
                        ),
                    )
                )
                continue
            pins_by_target.setdefault(target, []).append((wf_path, idx, ref))

    for target, occurrences in sorted(pins_by_target.items()):
        counts: dict[str, int] = {}
        for _, _, sha in occurrences:
            counts[sha] = counts.get(sha, 0) + 1
        if len(counts) <= 1:
            continue

        rel_path = target[len(prefix) :] if target.startswith(prefix) else None

        def _sha_rank(sha: str) -> tuple[int, int, int, str]:
            if hub_repo_root is not None and hub_sha is not None and rel_path:
                lag = _commit_lag(hub_repo_root, sha, hub_sha, [rel_path])
                if lag is not None:
                    return (0, lag, -counts[sha], sha)
                return (1, 0, -counts[sha], sha)
            return (0, 0, -counts[sha], sha)

        canonical_sha = min(counts.keys(), key=_sha_rank)
        for wf_path, line_no, sha in occurrences:
            if sha == canonical_sha:
                continue
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="hub-pin-divergence",
                    file=wf_path,
                    line=line_no,
                    message=(
                        f"Repository '{repo}' pins '{target}' to divergent SHA '{sha}' in "
                        f"'{wf_path}' ({len(counts)} distinct SHAs found; expected canonical "
                        f"pin '{canonical_sha}')."
                    ),
                )
            )

    return findings


def _resolve_local_repo_dir(
    repo_entry: dict[str, str],
    workspace_root: Path,
) -> Path:
    repo_name = repo_entry["repo"].split("/")[-1]
    return (
        Path(repo_entry["local_path"])
        if "local_path" in repo_entry
        else (workspace_root / repo_name)
    )


def _resolve_local_workflow_path(
    repo_entry: dict[str, str],
    workflow_path: str,
    workspace_root: Path,
) -> Path:
    return _resolve_local_repo_dir(repo_entry, workspace_root) / workflow_path


def _run_verify_guard_preflight(
    selected_repos: list[dict[str, str]],
    workspace_root: Path,
    repo_root: Path,
) -> list[DriftFinding]:
    """Run `ci_supply_chain_guard.py` against each selected local satellite before `--sync-local`."""
    guard_script = repo_root / "tools" / "scripts" / "ci_supply_chain_guard.py"
    if not guard_script.is_file():
        guard_script = Path(__file__).resolve().parent / "ci_supply_chain_guard.py"
    if not guard_script.is_file():
        return [
            DriftFinding(
                repo=entry["repo"],
                category="verify-guard-failed",
                file=".github/workflows/ci-supply-chain-guard.yml",
                line=1,
                message=(
                    "FAIL_CLOSED: pre-flight --verify-guard não encontrou "
                    "`tools/scripts/ci_supply_chain_guard.py`."
                ),
            )
            for entry in selected_repos
        ]

    findings: list[DriftFinding] = []
    for repo_entry in selected_repos:
        repo_full = repo_entry["repo"]
        local_dir = _resolve_local_repo_dir(repo_entry, workspace_root)
        if not local_dir.is_dir():
            findings.append(
                DriftFinding(
                    repo=repo_full,
                    category="verify-guard-failed",
                    file=".github/workflows/ci-supply-chain-guard.yml",
                    line=1,
                    message=(
                        f"FAIL_CLOSED: diretório local '{local_dir}' ausente para "
                        f"pre-flight --verify-guard de '{repo_full}'."
                    ),
                )
            )
            continue

        proc = subprocess.run(
            [
                sys.executable,
                str(guard_script),
                "--repo-root",
                str(local_dir),
                "--repository-name",
                repo_full,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raw_lines = [
                line.strip()
                for line in (proc.stdout + "\n" + proc.stderr).splitlines()
                if line.strip()
            ]
            detail = raw_lines[-1] if raw_lines else "sem saída de diagnóstico"
            findings.append(
                DriftFinding(
                    repo=repo_full,
                    category="verify-guard-failed",
                    file=".github/workflows/ci-supply-chain-guard.yml",
                    line=1,
                    message=(
                        f"FAIL_CLOSED: pre-flight `ci_supply_chain_guard.py --repository-name "
                        f"{repo_full}` falhou (exit {proc.returncode}) antes de confirmar "
                        f"--sync-local: {detail}"
                    ),
                )
            )
    return findings


def _load_workflow_text(
    repo_entry: dict[str, str],
    workflow_path: str,
    workspace_root: Path,
    source: str,
    token: str | None,
) -> tuple[str | None, str | None]:
    """Load workflow content from local sibling repo or GitHub API.

    Returns `(content, error_message)`.
    """
    repo_full = repo_entry["repo"]
    branch = repo_entry.get("branch", "main")
    local_file = _resolve_local_workflow_path(repo_entry, workflow_path, workspace_root)

    if source in {"local", "auto"} and local_file.is_file():
        return local_file.read_text(encoding="utf-8"), None

    if source == "local":
        return None, f"Workflow file not found locally at '{local_file}'."

    try:
        return _fetch_workflow_github(repo_full, workflow_path, branch, token), None
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return (
                None,
                f"Failed to fetch '{workflow_path}' from {repo_full}@{branch}: HTTP 404 Not Found "
                "(verify the workflow path/branch exists and that GITHUB_TOKEN / "
                "GUARDRAIL_HUB_READ_TOKEN has read-only contents access to private repositories).",
            )
        return None, f"Failed to fetch '{workflow_path}' from {repo_full}@{branch}: {exc}"
    except (urllib.error.URLError, RuntimeError, OSError) as exc:
        return None, f"Failed to fetch '{workflow_path}' from {repo_full}@{branch}: {exc}"


def inspect_workflow_text(
    repo: str,
    workflow_path: str,
    text: str,
    reusable_workflow: str,
    hub_sha: str,
    max_lag_commits: int,
    hub_repo_root: Path | None = None,
    required_hub_sha: str | None = None,
    hub_paths: list[str] | None = None,
    ref_input: str = "hub_ref",
    check_ci_parity: bool = True,
) -> list[DriftFinding]:
    """Validate a single repository workflow against hub target SHA and parity."""
    findings: list[DriftFinding] = []
    uses_sha: str | None = None
    uses_line = 1
    ref_input_val: str | None = None
    ref_input_line = 1
    parity_val: str | None = None
    parity_line = 1
    ref_input_re = (
        HUB_REF_RE
        if ref_input == "hub_ref"
        else re.compile(rf"^\s*{re.escape(ref_input)}\s*:\s*([^#\n]+)")
    )

    for idx, line in enumerate(text.splitlines(), start=1):
        uses_match = USES_RE.match(line)
        if uses_match and uses_match.group(1) == reusable_workflow:
            uses_sha = _strip_scalar(uses_match.group(2))
            uses_line = idx
            continue

        if ref_input:
            ref_input_match = ref_input_re.match(line)
            if ref_input_match:
                ref_input_val = _strip_scalar(ref_input_match.group(1))
                ref_input_line = idx
                continue

        if check_ci_parity:
            parity_match = VALIDATE_CI_PARITY_RE.match(line)
            if parity_match:
                parity_val = _strip_scalar(parity_match.group(1)).lower()
                parity_line = idx

    if uses_sha is None:
        findings.append(
            DriftFinding(
                repo=repo,
                category="missing-reusable-workflow",
                file=workflow_path,
                line=1,
                message=(
                    f"Repository '{repo}' does not call '{reusable_workflow}' in '{workflow_path}'."
                ),
            )
        )
        return findings

    if not SHA40_RE.fullmatch(uses_sha):
        findings.append(
            DriftFinding(
                repo=repo,
                category="non-sha-pin",
                file=workflow_path,
                line=uses_line,
                message=(
                    f"Repository '{repo}' pins '{reusable_workflow}' to non-40-char ref '{uses_sha}'."
                ),
            )
        )
    elif uses_sha != hub_sha:
        target_sha = required_hub_sha or hub_sha
        active_hub_paths = hub_paths or None
        if hub_repo_root is not None:
            lag = _commit_lag(hub_repo_root, uses_sha, hub_sha, active_hub_paths)
        else:
            lag = 0 if uses_sha == target_sha else None
        if lag is None or lag > max_lag_commits:
            if lag is None:
                recovery_cmd = _format_orphan_recovery_command(workflow_path)
                lag_desc = (
                    "not an ancestor of hub HEAD — possível SHA órfão pós-squash "
                    "(or unavailable in local git history); "
                    f"recupere via `{recovery_cmd}`"
                )
            elif active_hub_paths:
                lag_desc = f"{lag} hub-path commit(s) behind {target_sha[:12]}"
            else:
                lag_desc = f"{lag} commit(s) behind hub HEAD"
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="hub-sha-drift",
                    file=workflow_path,
                    line=uses_line,
                    message=(
                        f"Repository '{repo}' pins '{uses_sha}' ({lag_desc}; "
                        f"expected '{target_sha}', max lag {max_lag_commits})."
                    ),
                )
            )

    if ref_input_val is not None:
        if not SHA40_RE.fullmatch(ref_input_val):
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="non-sha-pin",
                    file=workflow_path,
                    line=ref_input_line,
                    message=(
                        f"Repository '{repo}' sets non-40-char {ref_input} '{ref_input_val}'."
                    ),
                )
            )
        elif ref_input_val != uses_sha:
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="hub-ref-mismatch",
                    file=workflow_path,
                    line=ref_input_line,
                    message=(
                        f"Repository '{repo}' sets {ref_input} '{ref_input_val}' which does not match "
                        f"uses SHA '{uses_sha}'."
                    ),
                )
            )

    if check_ci_parity and parity_val == "false":
        findings.append(
            DriftFinding(
                repo=repo,
                category="parity-disabled",
                file=workflow_path,
                line=parity_line,
                message=(
                    f"Repository '{repo}' sets 'validate_ci_parity: false' in '{workflow_path}'."
                ),
            )
        )

    return findings


def inspect_optional_reusable_workflow(
    repo: str,
    workflows: dict[str, str],
    reusable_workflow: str,
    hub_sha: str,
    max_lag_commits: int,
    hub_repo_root: Path | None = None,
    required_hub_sha: str | None = None,
    hub_paths: list[str] | None = None,
) -> list[DriftFinding]:
    """Audit optional references to `reusable_workflow` across all loaded repo workflows.

    Returns no findings when a satellite repository does not invoke `reusable_workflow`.
    When invoked, validates SHA-40 pinning and hub-path commit lag/ancestry fail-closed.
    """
    findings: list[DriftFinding] = []
    target_sha = required_hub_sha or hub_sha
    active_hub_paths = hub_paths or None

    for wf_path, text in sorted(workflows.items()):
        for idx, line in enumerate(text.splitlines(), start=1):
            uses_match = USES_RE.match(line)
            if not uses_match or uses_match.group(1) != reusable_workflow:
                continue
            uses_sha = _strip_scalar(uses_match.group(2))
            if not SHA40_RE.fullmatch(uses_sha):
                findings.append(
                    DriftFinding(
                        repo=repo,
                        category="non-sha-pin",
                        file=wf_path,
                        line=idx,
                        message=(
                            f"Repository '{repo}' pins '{reusable_workflow}' to "
                            f"non-40-char ref '{uses_sha}'."
                        ),
                    )
                )
                continue
            if uses_sha != hub_sha:
                if hub_repo_root is not None:
                    lag = _commit_lag(hub_repo_root, uses_sha, hub_sha, active_hub_paths)
                else:
                    lag = 0 if uses_sha == target_sha else None
                if lag is None or lag > max_lag_commits:
                    if lag is None:
                        recovery_cmd = _format_orphan_recovery_command()
                        lag_desc = (
                            "not an ancestor of hub HEAD — possível SHA órfão pós-squash "
                            "(or unavailable in local git history); "
                            f"recupere via `{recovery_cmd}`"
                        )
                    elif active_hub_paths:
                        lag_desc = f"{lag} hub-path commit(s) behind {target_sha[:12]}"
                    else:
                        lag_desc = f"{lag} commit(s) behind hub HEAD"
                    findings.append(
                        DriftFinding(
                            repo=repo,
                            category="hub-sha-drift",
                            file=wf_path,
                            line=idx,
                            message=(
                                f"Repository '{repo}' pins '{uses_sha}' ({lag_desc}; "
                                f"expected '{target_sha}', max lag {max_lag_commits})."
                            ),
                        )
                    )
    return findings


def sync_workflow_text(
    text: str,
    reusable_workflow: str,
    target_sha: str,
    ref_input: str = "hub_ref",
) -> tuple[str, bool]:
    """Deterministically rewrite `uses:` and `with.<ref_input>:` pins to `target_sha`.

    Preserves indentation, quoting, inline comments, and line endings. Returns
    `(updated_text, changed)`. Raises `ValueError` if `target_sha` is not a 40-char hex SHA.
    """
    if not SHA40_RE.fullmatch(target_sha):
        raise ValueError(f"Invalid target_sha '{target_sha}': expected 40-char hex SHA.")

    uses_line_re = re.compile(r"^(\s*(?:-\s*)?uses:\s*['\"]?)([^@'\"\s#]+)@([^'\"\s#]+)(.*)$")
    ref_line_re = (
        re.compile(
            rf"^(\s*{re.escape(ref_input)}\s*:\s*)(['\"]?)([^#'\"\n]+?)(['\"]?)(\s*(?:#.*)?)$"
        )
        if ref_input
        else None
    )

    matched_uses = False
    changed = False
    out_lines: list[str] = []

    for line in text.splitlines(keepends=True):
        if line.endswith("\r\n"):
            body, eol = line[:-2], "\r\n"
        elif line.endswith("\n"):
            body, eol = line[:-1], "\n"
        else:
            body, eol = line, ""

        uses_match = uses_line_re.match(body)
        if uses_match and uses_match.group(2) == reusable_workflow:
            matched_uses = True
            prefix, target, current_ref, suffix = uses_match.groups()
            if current_ref != target_sha:
                out_lines.append(f"{prefix}{target}@{target_sha}{suffix}{eol}")
                changed = True
            else:
                out_lines.append(line)
            continue

        if ref_line_re is not None:
            ref_match = ref_line_re.match(body)
            if ref_match:
                prefix, open_q, current_val, close_q, suffix = ref_match.groups()
                if current_val.strip() != target_sha:
                    out_lines.append(f"{prefix}{open_q}{target_sha}{close_q}{suffix}{eol}")
                    changed = True
                else:
                    out_lines.append(line)
                continue

        out_lines.append(line)

    if not matched_uses or not changed:
        return text, False
    return "".join(out_lines), True


def _select_repositories(
    manifest_repos: list[dict[str, str]],
    raw_repos: str | None,
) -> tuple[list[dict[str, str]], str | None]:
    """Filter manifest repositories by explicit comma-separated selector (fail-closed)."""
    if raw_repos is None:
        return list(manifest_repos), None

    tokens = [item.strip() for item in raw_repos.split(",")]
    if not tokens or any(not token for token in tokens):
        return (
            [],
            "Invalid --repos value: expected a non-empty comma-separated list of manifest repositories.",
        )

    by_full = {entry["repo"]: entry for entry in manifest_repos}
    by_short: dict[str, list[dict[str, str]]] = {}
    for entry in manifest_repos:
        short_name = entry["repo"].split("/")[-1]
        by_short.setdefault(short_name, []).append(entry)

    selected: list[dict[str, str]] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for token in tokens:
        matched: dict[str, str] | None = None
        if token in by_full:
            matched = by_full[token]
        elif token in by_short and len(by_short[token]) == 1:
            matched = by_short[token][0]

        if matched is None:
            unknown.append(token)
            continue
        if matched["repo"] not in seen:
            seen.add(matched["repo"])
            selected.append(matched)

    if unknown:
        declared = ", ".join(entry["repo"] for entry in manifest_repos)
        return (
            [],
            f"Unknown repository selector(s) in --repos not declared in manifest: "
            f"{', '.join(unknown)} (declared: {declared}).",
        )

    return selected, None


def _select_workflows(
    workflow_specs: list[WorkflowSpec],
    raw_workflows: list[str] | None,
) -> tuple[list[WorkflowSpec], str | None]:
    """Filter manifest workflow specs by explicit path or basename selector (fail-closed)."""
    if raw_workflows is None:
        return list(workflow_specs), None

    tokens: list[str] = []
    for raw_item in raw_workflows:
        parts = [item.strip() for item in raw_item.split(",")]
        if not parts or any(not part for part in parts):
            return (
                [],
                "Invalid --workflow value: expected non-empty workflow path(s) declared in manifest.",
            )
        tokens.extend(parts)

    if not tokens:
        return (
            [],
            "Invalid --workflow value: expected non-empty workflow path(s) declared in manifest.",
        )

    by_path = {spec.workflow_path: spec for spec in workflow_specs}
    by_name: dict[str, list[WorkflowSpec]] = {}
    for spec in workflow_specs:
        by_name.setdefault(Path(spec.workflow_path).name, []).append(spec)

    selected: list[WorkflowSpec] = []
    seen: set[str] = set()
    unknown: list[str] = []
    for token in tokens:
        matched: WorkflowSpec | None = None
        if token in by_path:
            matched = by_path[token]
        elif token in by_name and len(by_name[token]) == 1:
            matched = by_name[token][0]

        if matched is None:
            unknown.append(token)
            continue
        if matched.workflow_path not in seen:
            seen.add(matched.workflow_path)
            selected.append(matched)

    if unknown:
        declared = ", ".join(spec.workflow_path for spec in workflow_specs)
        return (
            [],
            f"Unknown workflow selector(s) in --workflow not declared in manifest: "
            f"{', '.join(unknown)} (declared: {declared}).",
        )

    return selected, None


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Check linked Arkhe repositories for stale guardrail hub SHA pins "
            "or disabled validate_ci_parity flags."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the arkhe hub repository root (default: .).",
    )
    parser.add_argument(
        "--workspace-root",
        default=None,
        help="Directory containing local sibling checkouts (default: parent of --repo-root).",
    )
    parser.add_argument(
        "--manifest",
        default=str(DEFAULT_MANIFEST),
        help="Path to guardrail hub manifest JSON.",
    )
    parser.add_argument(
        "--source",
        choices=("auto", "local", "github"),
        default="auto",
        help="Where to read linked repo workflows from (default: auto).",
    )
    parser.add_argument(
        "--hub-ref",
        default="HEAD",
        help="Git ref in --repo-root used to resolve expected hub SHA (default: HEAD).",
    )
    parser.add_argument(
        "--hub-sha",
        "--target-sha",
        dest="hub_sha",
        default=None,
        help="Explicit 40-char hub SHA override (skips git rev-parse; alias: --target-sha).",
    )
    parser.add_argument(
        "--hub-paths",
        nargs="+",
        default=None,
        help=(
            "Repo-relative hub paths that govern guardrail drift "
            "(default: manifest hub_paths or reusable-guardrail-audit.yml + audit_guardrails.py)."
        ),
    )
    parser.add_argument(
        "--max-lag-commits",
        type=int,
        default=None,
        help="Maximum allowed commits behind hub HEAD (default: manifest value or 0).",
    )
    parser.add_argument(
        "--repos",
        default=None,
        help=(
            "Optional comma-separated subset of manifest repositories to audit "
            "(full 'owner/repo' or short 'repo' names). Fails closed on empty or "
            "unknown repositories."
        ),
    )
    parser.add_argument(
        "--workflow",
        action="append",
        default=None,
        help=(
            "Optional workflow path(s) declared in manifest to filter audit and "
            "--sync-local (repeatable or comma-separated, e.g. "
            "'.github/workflows/dora-metrics.yml'). Fails closed on empty or unknown workflows."
        ),
    )
    parser.add_argument(
        "--sync-local",
        action="store_true",
        default=False,
        help=(
            "Opt-in mode to deterministically update local workflow uses: and "
            "with.<ref_input>: pins to each workflow's required hub SHA before auditing "
            "(fails closed with --source github)."
        ),
    )
    parser.add_argument(
        "--verify-guard",
        action="store_true",
        default=False,
        help=(
            "Opt-in pre-flight mode that runs tools/scripts/ci_supply_chain_guard.py "
            "--repo-root <local_dir> --repository-name <owner>/<repo> against each selected "
            "local satellite before confirming --sync-local (fails closed on violations or "
            "with --source github)."
        ),
    )
    parser.add_argument(
        "--report-out",
        default=None,
        help="Optional path to write JSON drift report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.sync_local and args.source == "github":
        print("::error::--sync-local cannot be used with --source github; use --source local.")
        return 1
    if args.verify_guard and args.source == "github":
        print("::error::--verify-guard cannot be used with --source github; use --source local.")
        return 1

    effective_source = "local" if (args.sync_local or args.verify_guard) else args.source
    repo_root = Path(args.repo_root).resolve()
    workspace_root = (
        Path(args.workspace_root).resolve() if args.workspace_root else repo_root.parent
    )
    manifest_path = Path(args.manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    selected_repos, selection_err = _select_repositories(
        manifest.get("repositories", []), args.repos
    )
    if selection_err is not None:
        print(f"::error::{selection_err}")
        return 1

    workflow_specs = _load_workflow_specs(manifest, args.hub_paths)
    optional_workflow_specs = _load_optional_workflow_specs(manifest)
    is_legacy_single = "workflows" not in manifest and len(workflow_specs) == 1
    workflow_specs, workflow_err = _select_workflows(workflow_specs, args.workflow)
    if workflow_err is not None:
        print(f"::error::{workflow_err}")
        return 1
    max_lag = (
        args.max_lag_commits
        if args.max_lag_commits is not None
        else int(manifest.get("max_lag_commits", 0))
    )

    raw_min_dora = manifest.get("min_supported_dora_hub_sha")
    min_supported_dora_sha: str | None = None
    if raw_min_dora is not None:
        min_supported_dora_sha = str(raw_min_dora).strip()
        if not SHA40_RE.fullmatch(min_supported_dora_sha):
            print(
                f"::error::Invalid min_supported_dora_hub_sha '{min_supported_dora_sha}': "
                "expected 40-char hex SHA."
            )
            return 1

    raw_min_ptbr = manifest.get("min_supported_ptbr_hub_sha")
    min_supported_ptbr_sha: str | None = None
    if raw_min_ptbr is not None:
        min_supported_ptbr_sha = str(raw_min_ptbr).strip()
        if not SHA40_RE.fullmatch(min_supported_ptbr_sha):
            print(
                f"::error::Invalid min_supported_ptbr_hub_sha '{min_supported_ptbr_sha}': "
                "expected 40-char hex SHA."
            )
            return 1

    raw_min_workflow_lint = manifest.get("min_supported_workflow_lint_hub_sha")
    min_supported_workflow_lint_sha: str | None = None
    if raw_min_workflow_lint is not None:
        min_supported_workflow_lint_sha = str(raw_min_workflow_lint).strip()
        if not SHA40_RE.fullmatch(min_supported_workflow_lint_sha):
            print(
                f"::error::Invalid min_supported_workflow_lint_hub_sha "
                f"'{min_supported_workflow_lint_sha}': expected 40-char hex SHA."
            )
            return 1

    if args.hub_sha:
        hub_sha = args.hub_sha.strip()
        if not SHA40_RE.fullmatch(hub_sha):
            print(f"::error::Invalid --hub-sha '{hub_sha}': expected 40-char hex SHA.")
            return 1
    else:
        hub_sha = _resolve_hub_sha(repo_root, args.hub_ref)

    hub_repo_root = repo_root if (repo_root / ".git").exists() else None
    single_workflow_path = workflow_specs[0].workflow_path if len(workflow_specs) == 1 else None
    require_main_ancestry = args.sync_local or args.hub_sha is not None or args.hub_ref != "HEAD"
    ancestry_err = _validate_target_sha_ancestry(
        hub_repo_root,
        hub_sha,
        require_ancestry=require_main_ancestry,
        sync_local=args.sync_local,
        workflow_path=single_workflow_path,
    )
    if ancestry_err is not None:
        print(f"::error::{ancestry_err}")
        return 1
    resolved_specs: list[tuple[WorkflowSpec, str, bool]] = []
    combined_hub_paths: list[str] = []
    for spec in workflow_specs:
        spec_paths = list(spec.hub_paths)
        for p in spec_paths:
            if p not in combined_hub_paths:
                combined_hub_paths.append(p)
        if hub_repo_root is not None:
            req_sha, filter_active = _resolve_required_hub_sha(hub_repo_root, hub_sha, spec_paths)
        else:
            req_sha, filter_active = hub_sha, False
        resolved_specs.append((spec, req_sha, filter_active))

    resolved_optional_specs: list[tuple[OptionalWorkflowSpec, str, bool]] = []
    for opt_spec in optional_workflow_specs:
        opt_paths = list(opt_spec.hub_paths)
        if hub_repo_root is not None:
            opt_req_sha, opt_filter_active = _resolve_required_hub_sha(
                hub_repo_root, hub_sha, opt_paths
            )
        else:
            opt_req_sha, opt_filter_active = hub_sha, False
        resolved_optional_specs.append((opt_spec, opt_req_sha, opt_filter_active))

    required_hub_sha = resolved_specs[0][1] if resolved_specs else hub_sha

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    hub_repo = str(manifest.get("hub_repo", "rafael-arkhe/arkhe")).strip() or "rafael-arkhe/arkhe"
    findings: list[DriftFinding] = []
    checked_repos: list[str] = []
    synced_files: list[dict[str, str]] = []
    dora_pins_by_repo: dict[str, str] = {}
    dora_pin_lines: dict[str, int] = {}
    ptbr_pins_by_repo: dict[str, str] = {}
    ptbr_pin_lines: dict[str, int] = {}
    workflow_lint_pins_by_repo: dict[str, str] = {}
    workflow_lint_pin_lines: dict[str, int] = {}

    preflight_failed = False
    if args.verify_guard:
        preflight_findings = _run_verify_guard_preflight(
            selected_repos=selected_repos,
            workspace_root=workspace_root,
            repo_root=repo_root,
        )
        if preflight_findings:
            preflight_failed = True
            checked_repos.extend(entry["repo"] for entry in selected_repos)
            findings.extend(preflight_findings)

    for repo_entry in [] if preflight_failed else selected_repos:
        repo_full = repo_entry["repo"]
        checked_repos.append(repo_full)
        cached_workflows: dict[str, str] = {}
        repo_fetch_failed = False
        for spec, spec_required_sha, spec_filter_active in resolved_specs:
            wf_path = (
                repo_entry.get("workflow_path", spec.workflow_path)
                if is_legacy_single
                else spec.workflow_path
            )
            if args.sync_local:
                local_file = _resolve_local_workflow_path(repo_entry, wf_path, workspace_root)
                if local_file.is_file():
                    current_text = local_file.read_text(encoding="utf-8")
                    pre_findings = inspect_workflow_text(
                        repo=repo_full,
                        workflow_path=wf_path,
                        text=current_text,
                        reusable_workflow=spec.reusable_workflow,
                        hub_sha=hub_sha,
                        max_lag_commits=max_lag,
                        hub_repo_root=hub_repo_root,
                        required_hub_sha=spec_required_sha,
                        hub_paths=list(spec.hub_paths) if spec_filter_active else None,
                        ref_input=spec.ref_input,
                        check_ci_parity=spec.check_ci_parity,
                    )
                    if wf_path == DORA_WORKFLOW_PATH and min_supported_dora_sha is not None:
                        pre_sha, pre_line = _extract_uses_sha(current_text, spec.reusable_workflow)
                        if pre_sha is not None and SHA40_RE.fullmatch(pre_sha):
                            pre_findings.extend(
                                audit_dora_min_supported_sha(
                                    {repo_full: pre_sha},
                                    min_supported_dora_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                    pin_lines={repo_full: pre_line},
                                )
                            )
                    if wf_path == PTBR_WORKFLOW_PATH and min_supported_ptbr_sha is not None:
                        pre_sha, pre_line = _extract_uses_sha(current_text, spec.reusable_workflow)
                        if pre_sha is not None and SHA40_RE.fullmatch(pre_sha):
                            pre_findings.extend(
                                audit_ptbr_min_supported_sha(
                                    {repo_full: pre_sha},
                                    min_supported_ptbr_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                    pin_lines={repo_full: pre_line},
                                )
                            )
                    if (
                        wf_path == WORKFLOW_LINT_WORKFLOW_PATH
                        and min_supported_workflow_lint_sha is not None
                    ):
                        pre_sha, pre_line = _extract_uses_sha(current_text, spec.reusable_workflow)
                        if pre_sha is not None and SHA40_RE.fullmatch(pre_sha):
                            pre_findings.extend(
                                audit_workflow_lint_min_supported_sha(
                                    {repo_full: pre_sha},
                                    min_supported_workflow_lint_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                    pin_lines={repo_full: pre_line},
                                )
                            )
                    needs_pin_sync = any(
                        f.category
                        in {
                            "hub-sha-drift",
                            "non-sha-pin",
                            "hub-ref-mismatch",
                            "dora-below-min-sha",
                            "ptbr-below-min-sha",
                            "workflow-lint-below-min-sha",
                        }
                        for f in pre_findings
                    )
                    target_below_min = (
                        (
                            wf_path == DORA_WORKFLOW_PATH
                            and min_supported_dora_sha is not None
                            and bool(
                                audit_dora_min_supported_sha(
                                    {repo_full: spec_required_sha},
                                    min_supported_dora_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                )
                            )
                        )
                        or (
                            wf_path == PTBR_WORKFLOW_PATH
                            and min_supported_ptbr_sha is not None
                            and bool(
                                audit_ptbr_min_supported_sha(
                                    {repo_full: spec_required_sha},
                                    min_supported_ptbr_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                )
                            )
                        )
                        or (
                            wf_path == WORKFLOW_LINT_WORKFLOW_PATH
                            and min_supported_workflow_lint_sha is not None
                            and bool(
                                audit_workflow_lint_min_supported_sha(
                                    {repo_full: spec_required_sha},
                                    min_supported_workflow_lint_sha,
                                    hub_repo_root=hub_repo_root,
                                    workflow_path=wf_path,
                                )
                            )
                        )
                    )
                    if needs_pin_sync and not target_below_min:
                        updated_text, changed = sync_workflow_text(
                            text=current_text,
                            reusable_workflow=spec.reusable_workflow,
                            target_sha=spec_required_sha,
                            ref_input=spec.ref_input,
                        )
                        if changed:
                            local_file.write_text(updated_text, encoding="utf-8")
                            synced_files.append(
                                {
                                    "repo": repo_full,
                                    "file": wf_path,
                                    "target_sha": spec_required_sha,
                                }
                            )
                            print(
                                f"sync: updated '{local_file}' ({repo_full}) -> {spec_required_sha}"
                            )

            text, err = _load_workflow_text(
                repo_entry=repo_entry,
                workflow_path=wf_path,
                workspace_root=workspace_root,
                source=effective_source,
                token=token,
            )
            if err is not None or text is None:
                repo_fetch_failed = True
                findings.append(
                    DriftFinding(
                        repo=repo_full,
                        category="fetch-error",
                        file=wf_path,
                        line=1,
                        message=err or f"Unable to load '{wf_path}' for '{repo_full}'.",
                    )
                )
                continue

            cached_workflows[wf_path] = text
            if wf_path == DORA_WORKFLOW_PATH:
                dora_uses_sha, dora_uses_line = _extract_uses_sha(text, spec.reusable_workflow)
                if dora_uses_sha is not None and SHA40_RE.fullmatch(dora_uses_sha):
                    dora_pins_by_repo[repo_full] = dora_uses_sha
                    dora_pin_lines[repo_full] = dora_uses_line
            elif wf_path == PTBR_WORKFLOW_PATH:
                ptbr_uses_sha, ptbr_uses_line = _extract_uses_sha(text, spec.reusable_workflow)
                if ptbr_uses_sha is not None and SHA40_RE.fullmatch(ptbr_uses_sha):
                    ptbr_pins_by_repo[repo_full] = ptbr_uses_sha
                    ptbr_pin_lines[repo_full] = ptbr_uses_line
            elif wf_path == WORKFLOW_LINT_WORKFLOW_PATH:
                wf_lint_uses_sha, wf_lint_uses_line = _extract_uses_sha(
                    text, spec.reusable_workflow
                )
                if wf_lint_uses_sha is not None and SHA40_RE.fullmatch(wf_lint_uses_sha):
                    workflow_lint_pins_by_repo[repo_full] = wf_lint_uses_sha
                    workflow_lint_pin_lines[repo_full] = wf_lint_uses_line
            findings.extend(
                inspect_workflow_text(
                    repo=repo_full,
                    workflow_path=wf_path,
                    text=text,
                    reusable_workflow=spec.reusable_workflow,
                    hub_sha=hub_sha,
                    max_lag_commits=max_lag,
                    hub_repo_root=hub_repo_root,
                    required_hub_sha=spec_required_sha,
                    hub_paths=list(spec.hub_paths) if spec_filter_active else None,
                    ref_input=spec.ref_input,
                    check_ci_parity=spec.check_ci_parity,
                )
            )

        if not (effective_source == "github" and repo_fetch_failed):
            if args.workflow is not None:
                all_workflows, list_err = dict(cached_workflows), None
            else:
                all_workflows, list_err = _load_all_repo_workflows(
                    repo_entry=repo_entry,
                    workspace_root=workspace_root,
                    source=effective_source,
                    token=token,
                    cached_workflows=cached_workflows,
                )
            if list_err is not None:
                findings.append(
                    DriftFinding(
                        repo=repo_full,
                        category="fetch-error",
                        file=".github/workflows",
                        line=1,
                        message=list_err,
                    )
                )
            else:
                if args.sync_local and resolved_optional_specs:
                    for opt_spec, opt_required_sha, opt_filter_active in resolved_optional_specs:
                        for wf_path in sorted(all_workflows.keys()):
                            current_text = all_workflows[wf_path]
                            pre_opt_findings = inspect_optional_reusable_workflow(
                                repo=repo_full,
                                workflows={wf_path: current_text},
                                reusable_workflow=opt_spec.reusable_workflow,
                                hub_sha=hub_sha,
                                max_lag_commits=max_lag,
                                hub_repo_root=hub_repo_root,
                                required_hub_sha=opt_required_sha,
                                hub_paths=list(opt_spec.hub_paths) if opt_filter_active else None,
                            )
                            needs_opt_sync = any(
                                f.category in {"hub-sha-drift", "non-sha-pin"}
                                for f in pre_opt_findings
                            )
                            if needs_opt_sync:
                                updated_text, changed = sync_workflow_text(
                                    text=current_text,
                                    reusable_workflow=opt_spec.reusable_workflow,
                                    target_sha=opt_required_sha,
                                    ref_input=opt_spec.ref_input,
                                )
                                if changed:
                                    local_file = _resolve_local_workflow_path(
                                        repo_entry, wf_path, workspace_root
                                    )
                                    local_file.write_text(updated_text, encoding="utf-8")
                                    all_workflows[wf_path] = updated_text
                                    synced_files.append(
                                        {
                                            "repo": repo_full,
                                            "file": wf_path,
                                            "target_sha": opt_required_sha,
                                        }
                                    )
                                    print(
                                        f"sync: updated '{local_file}' ({repo_full}) -> "
                                        f"{opt_required_sha}"
                                    )

                for opt_spec, opt_required_sha, opt_filter_active in resolved_optional_specs:
                    findings.extend(
                        inspect_optional_reusable_workflow(
                            repo=repo_full,
                            workflows=all_workflows,
                            reusable_workflow=opt_spec.reusable_workflow,
                            hub_sha=hub_sha,
                            max_lag_commits=max_lag,
                            hub_repo_root=hub_repo_root,
                            required_hub_sha=opt_required_sha,
                            hub_paths=list(opt_spec.hub_paths) if opt_filter_active else None,
                        )
                    )

                findings.extend(
                    inspect_repo_pin_consistency(
                        repo=repo_full,
                        workflows=all_workflows,
                        hub_repo=hub_repo,
                        hub_sha=hub_sha,
                        hub_repo_root=hub_repo_root,
                    )
                )

    if min_supported_dora_sha is not None and dora_pins_by_repo:
        findings.extend(
            audit_dora_min_supported_sha(
                dora_pins_by_repo,
                min_supported_dora_sha,
                hub_repo_root=hub_repo_root,
                workflow_path=DORA_WORKFLOW_PATH,
                pin_lines=dora_pin_lines,
            )
        )

    if min_supported_ptbr_sha is not None and ptbr_pins_by_repo:
        findings.extend(
            audit_ptbr_min_supported_sha(
                ptbr_pins_by_repo,
                min_supported_ptbr_sha,
                hub_repo_root=hub_repo_root,
                workflow_path=PTBR_WORKFLOW_PATH,
                pin_lines=ptbr_pin_lines,
            )
        )

    if min_supported_workflow_lint_sha is not None and workflow_lint_pins_by_repo:
        findings.extend(
            audit_workflow_lint_min_supported_sha(
                workflow_lint_pins_by_repo,
                min_supported_workflow_lint_sha,
                hub_repo_root=hub_repo_root,
                workflow_path=WORKFLOW_LINT_WORKFLOW_PATH,
                pin_lines=workflow_lint_pin_lines,
            )
        )

    report = {
        "hub_sha": hub_sha,
        "required_hub_sha": required_hub_sha,
        "min_supported_dora_hub_sha": min_supported_dora_sha,
        "dora_pins_by_repo": dora_pins_by_repo,
        "min_supported_ptbr_hub_sha": min_supported_ptbr_sha,
        "ptbr_pins_by_repo": ptbr_pins_by_repo,
        "min_supported_workflow_lint_hub_sha": min_supported_workflow_lint_sha,
        "workflow_lint_pins_by_repo": workflow_lint_pins_by_repo,
        "hub_paths": combined_hub_paths,
        "workflows": [
            {
                "workflow_path": spec.workflow_path,
                "reusable_workflow": spec.reusable_workflow,
                "ref_input": spec.ref_input,
                "check_ci_parity": spec.check_ci_parity,
                "hub_paths": list(spec.hub_paths),
                "required_hub_sha": spec_required_sha,
            }
            for spec, spec_required_sha, _ in resolved_specs
        ],
        "optional_reusable_workflows": [
            {
                "reusable_workflow": opt_spec.reusable_workflow,
                "ref_input": opt_spec.ref_input,
                "hub_paths": list(opt_spec.hub_paths),
                "required_hub_sha": opt_required_sha,
            }
            for opt_spec, opt_required_sha, _ in resolved_optional_specs
        ],
        "max_lag_commits": max_lag,
        "checked_repositories": checked_repos,
        "synced_files": synced_files,
        "violation_count": len(findings),
        "findings": [asdict(f) for f in findings],
    }
    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )

    if not findings:
        target_label = (
            f"{required_hub_sha[:12]} (hub HEAD {hub_sha[:12]})"
            if required_hub_sha != hub_sha
            else hub_sha[:12]
        )
        print(
            f"ok: guardrail hub drift check passed "
            f"({len(checked_repos)} repositories aligned with {target_label})."
        )
        return 0

    for finding in findings:
        print(
            f"::error file={finding.file},line={finding.line}::"
            f"[{finding.category}] {finding.message}"
        )
    print(f"FAIL: guardrail hub drift check found {len(findings)} violation(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
