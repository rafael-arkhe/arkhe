#!/usr/bin/env python3
"""Detect guardrail hub SHA drift and disabled CI parity across linked Arkhe repositories.

Reads `.github/workflows/guardrail-audit.yml` from each linked repository listed
in `tools/scripts/guardrail-hub-manifest.json` (either from local sibling
checkouts or via the GitHub REST API) and verifies two conditions:
1. The pinned `rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml@<sha>`
   commit SHA (and optional `hub_ref` input) matches `arkhe` HEAD within the
   allowed lag window (0 commits by default).
2. `validate_ci_parity` is not set to `false`.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^@'\"\s#]+)@([^'\"\s#]+)['\"]?")
HUB_REF_RE = re.compile(r"^\s*hub_ref\s*:\s*([^#\n]+)")
VALIDATE_CI_PARITY_RE = re.compile(r"^\s*validate_ci_parity\s*:\s*([^#\n]+)")

DEFAULT_MANIFEST = Path(__file__).resolve().parent / "guardrail-hub-manifest.json"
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
    if not SHA40_RE.match(sha):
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
    if SHA40_RE.match(sha):
        return sha, True
    return hub_sha, False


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
    repo_name = repo_full.split("/")[-1]
    branch = repo_entry.get("branch", "main")
    local_dir = (
        Path(repo_entry["local_path"])
        if "local_path" in repo_entry
        else (workspace_root / repo_name)
    )
    local_file = local_dir / workflow_path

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
) -> list[DriftFinding]:
    """Validate a single repository's `guardrail-audit.yml` against hub target SHA and parity."""
    findings: list[DriftFinding] = []
    uses_sha: str | None = None
    uses_line = 1
    hub_ref_val: str | None = None
    hub_ref_line = 1
    parity_val: str | None = None
    parity_line = 1

    for idx, line in enumerate(text.splitlines(), start=1):
        uses_match = USES_RE.match(line)
        if uses_match and uses_match.group(1) == reusable_workflow:
            uses_sha = _strip_scalar(uses_match.group(2))
            uses_line = idx
            continue

        hub_ref_match = HUB_REF_RE.match(line)
        if hub_ref_match:
            hub_ref_val = _strip_scalar(hub_ref_match.group(1))
            hub_ref_line = idx
            continue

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

    if not SHA40_RE.match(uses_sha):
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
                lag_desc = "not an ancestor of hub HEAD (or unavailable in local git history)"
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

    if hub_ref_val is not None:
        if not SHA40_RE.match(hub_ref_val):
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="non-sha-pin",
                    file=workflow_path,
                    line=hub_ref_line,
                    message=(f"Repository '{repo}' sets non-40-char hub_ref '{hub_ref_val}'."),
                )
            )
        elif hub_ref_val != uses_sha:
            findings.append(
                DriftFinding(
                    repo=repo,
                    category="hub-ref-mismatch",
                    file=workflow_path,
                    line=hub_ref_line,
                    message=(
                        f"Repository '{repo}' sets hub_ref '{hub_ref_val}' which does not match "
                        f"uses SHA '{uses_sha}'."
                    ),
                )
            )

    if parity_val == "false":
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
        default=None,
        help="Explicit 40-char hub SHA override (skips git rev-parse).",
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
        "--report-out",
        default=None,
        help="Optional path to write JSON drift report.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    workspace_root = (
        Path(args.workspace_root).resolve() if args.workspace_root else repo_root.parent
    )
    manifest_path = Path(args.manifest).resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    reusable_workflow = manifest.get(
        "reusable_workflow",
        "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml",
    )
    workflow_path = manifest.get("workflow_path", ".github/workflows/guardrail-audit.yml")
    raw_hub_paths = (
        args.hub_paths
        if args.hub_paths is not None
        else manifest.get("hub_paths", list(DEFAULT_HUB_PATHS))
    )
    hub_paths = [str(p).strip() for p in raw_hub_paths if str(p).strip()]
    max_lag = (
        args.max_lag_commits
        if args.max_lag_commits is not None
        else int(manifest.get("max_lag_commits", 0))
    )

    if args.hub_sha:
        hub_sha = args.hub_sha.strip()
        if not SHA40_RE.match(hub_sha):
            print(f"::error::Invalid --hub-sha '{hub_sha}': expected 40-char hex SHA.")
            return 1
    else:
        hub_sha = _resolve_hub_sha(repo_root, args.hub_ref)

    hub_repo_root = repo_root if (repo_root / ".git").exists() else None
    if hub_repo_root is not None:
        required_hub_sha, path_filter_active = _resolve_required_hub_sha(
            hub_repo_root, hub_sha, hub_paths
        )
    else:
        required_hub_sha, path_filter_active = hub_sha, False

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    findings: list[DriftFinding] = []
    checked_repos: list[str] = []

    for repo_entry in manifest.get("repositories", []):
        repo_full = repo_entry["repo"]
        checked_repos.append(repo_full)
        wf_path = repo_entry.get("workflow_path", workflow_path)
        text, err = _load_workflow_text(
            repo_entry=repo_entry,
            workflow_path=wf_path,
            workspace_root=workspace_root,
            source=args.source,
            token=token,
        )
        if err is not None or text is None:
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

        findings.extend(
            inspect_workflow_text(
                repo=repo_full,
                workflow_path=wf_path,
                text=text,
                reusable_workflow=reusable_workflow,
                hub_sha=hub_sha,
                max_lag_commits=max_lag,
                hub_repo_root=hub_repo_root,
                required_hub_sha=required_hub_sha,
                hub_paths=hub_paths if path_filter_active else None,
            )
        )

    report = {
        "hub_sha": hub_sha,
        "required_hub_sha": required_hub_sha,
        "hub_paths": hub_paths,
        "max_lag_commits": max_lag,
        "checked_repositories": checked_repos,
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
