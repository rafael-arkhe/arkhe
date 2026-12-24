#!/usr/bin/env python3
"""Validador centralizado de permissões mínimas em workflows do GitHub Actions.

Zero dependências externas (apenas biblioteca padrão Python 3.10+).
Consumido localmente e via `.github/workflows/reusable-workflow-permissions-guard.yml`.

Regras verificadas em todos os arquivos `.github/workflows/*.{yml,yaml}`:
  1. Todo workflow deve declarar um bloco `permissions:` de nível superior.
  2. O bloco `permissions:` de nível superior não pode conceder escopos `write`
     nem `write-all`, e deve declarar `contents: read` (sem `read-all`).
  3. Em workflows disparados por `pull_request` ou `pull_request_target`, nenhum
     job pode declarar escopos `write` (incluindo `id-token: write`) ou
     `write-all` sem um guarda `if:` explícito que impeça execução em PRs.
  4. Todo passo `actions/checkout` deve declarar `persist-credentials: false`
     (fail-closed), com allowlist explícita apenas para jobs com
     `contents: write` que executem `git push`.

Uso:
  python3 tools/scripts/workflow_permissions_guard.py
  python3 tools/scripts/workflow_permissions_guard.py --repo-root .
  python3 tools/scripts/workflow_permissions_guard.py --repo-root . --report-out report.json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PR_TRIGGER_EVENTS = frozenset({"pull_request", "pull_request_target"})
NON_PR_POSITIVE_EVENTS = frozenset(
    {
        "push",
        "release",
        "workflow_dispatch",
        "schedule",
        "workflow_call",
        "merge_group",
        "repository_dispatch",
    }
)


GIT_PUSH_RE = re.compile(
    r"(?:^|[;&|(\s])git(?:\s+(?:-[A-Za-z0-9_=-]+(?:\s+\S+)?))*\s+push(?:\s|$|[;&|)])"
)


@dataclass(frozen=True)
class Violation:
    file: str
    job: str | None
    permission: str
    rule: str
    message: str


@dataclass
class ParsedStep:
    name: str | None = None
    uses: str | None = None
    with_params: dict[str, str] = field(default_factory=dict)
    run: str | None = None


@dataclass
class ParsedJob:
    name: str
    if_expr: str | None = None
    permissions: dict[str, str] | str | None = None
    steps: list[ParsedStep] = field(default_factory=list)


@dataclass
class ParsedWorkflow:
    path: str
    triggers: set[str]
    top_permissions: dict[str, str] | str | None
    jobs: list[ParsedJob]


def strip_yaml_comment(line: str) -> str:
    """Remove trailing YAML comments outside single/double quotes."""
    in_single = False
    in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            if i == 0 or line[i - 1] != "\\":
                in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def unquote(value: str) -> str:
    v = value.strip()
    if len(v) >= 2 and ((v[0] == v[-1] == "'") or (v[0] == v[-1] == '"')):
        return v[1:-1].strip()
    return v


def parse_inline_mapping(raw: str) -> dict[str, str]:
    inner = raw.strip()
    if inner.startswith("{") and inner.endswith("}"):
        inner = inner[1:-1].strip()
    result: dict[str, str] = {}
    if not inner:
        return result
    for entry in inner.split(","):
        entry = entry.strip()
        if not entry or ":" not in entry:
            continue
        k, v = entry.split(":", 1)
        result[unquote(k)] = unquote(v)
    return result


def parse_inline_list(raw: str) -> list[str]:
    inner = raw.strip()
    if inner.startswith("[") and inner.endswith("]"):
        inner = inner[1:-1].strip()
    if not inner:
        return []
    return [unquote(item) for item in inner.split(",") if item.strip()]


def parse_permissions_block(
    lines: list[str], start_idx: int, base_indent: int, inline_val: str
) -> tuple[dict[str, str] | str, int]:
    """Parse a `permissions:` value (inline map, shorthand string, or block map)."""
    val = inline_val.strip()
    if val:
        if val.startswith("{") and val.endswith("}"):
            return parse_inline_mapping(val), start_idx + 1
        return unquote(val), start_idx + 1

    perms: dict[str, str] = {}
    i = start_idx + 1
    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent <= base_indent:
            break
        stripped = cleaned.strip()
        if ":" in stripped:
            k, v = stripped.split(":", 1)
            perms[unquote(k)] = unquote(v)
        i += 1
    return perms, i


def parse_on_block(lines: list[str], start_idx: int, inline_val: str) -> tuple[set[str], int]:
    """Parse top-level `on:` triggers (scalar, flow list, or block mapping)."""
    triggers: set[str] = set()
    val = inline_val.strip()
    if val:
        if val.startswith("[") and val.endswith("]"):
            triggers.update(parse_inline_list(val))
        elif val.startswith("{") and val.endswith("}"):
            triggers.update(parse_inline_mapping(val).keys())
        else:
            triggers.add(unquote(val))
        return triggers, start_idx + 1

    i = start_idx + 1
    child_indent: int | None = None
    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent == 0:
            break
        stripped = cleaned.strip()
        if stripped.startswith("- "):
            if child_indent is None or indent <= child_indent:
                child_indent = indent
                triggers.add(unquote(stripped[2:]))
        else:
            if child_indent is None:
                child_indent = indent
            if indent == child_indent and ":" in stripped:
                key = unquote(stripped.split(":", 1)[0])
                if key:
                    triggers.add(key)
        i += 1
    return triggers, i


def parse_scalar_or_multiline(
    lines: list[str], start_idx: int, base_indent: int, inline_val: str
) -> tuple[str, int]:
    """Parse a YAML scalar value, including folded/literal block scalars (>, >-, |, |-)."""
    val = inline_val.strip()
    if val not in {">", ">-", ">+", "|", "|-", "|+"}:
        return unquote(val), start_idx + 1

    parts: list[str] = []
    i = start_idx + 1
    while i < len(lines):
        raw = lines[i]
        if not raw.strip():
            i += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= base_indent:
            break
        parts.append(raw.strip())
        i += 1
    return " ".join(parts), i


def parse_run_block(
    lines: list[str], start_idx: int, base_indent: int, inline_val: str
) -> tuple[str, int]:
    """Parse a step `run:` value, preserving newlines for multiline block scalars."""
    val = inline_val.strip()
    if val not in {">", ">-", ">+", "|", "|-", "|+"}:
        return unquote(val), start_idx + 1

    parts: list[str] = []
    i = start_idx + 1
    while i < len(lines):
        raw = lines[i]
        if not raw.strip():
            i += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= base_indent:
            break
        parts.append(raw.strip())
        i += 1
    return "\n".join(parts), i


def parse_with_block(
    lines: list[str], start_idx: int, base_indent: int, inline_val: str
) -> tuple[dict[str, str], int]:
    """Parse a step `with:` mapping (inline or block, skipping multiline scalar bodies)."""
    val = inline_val.strip()
    if val:
        if val.startswith("{") and val.endswith("}"):
            return parse_inline_mapping(val), start_idx + 1
        return {}, start_idx + 1

    params: dict[str, str] = {}
    child_indent: int | None = None
    i = start_idx + 1
    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent <= base_indent:
            break
        if child_indent is None:
            child_indent = indent
        stripped = cleaned.strip()
        if indent == child_indent and ":" in stripped and not stripped.startswith("- "):
            k, rest = stripped.split(":", 1)
            key = unquote(k)
            if rest.strip() in {">", ">-", ">+", "|", "|-", "|+"}:
                scalar, i = parse_scalar_or_multiline(lines, i, indent, rest)
                params[key] = scalar
                continue
            params[key] = unquote(rest)
        i += 1
    return params, i


def parse_steps_block(
    lines: list[str], start_idx: int, steps_indent: int
) -> tuple[list[ParsedStep], int]:
    """Parse a job's `steps:` sequence extracting `name`, `uses`, `with`, and `run`."""
    steps: list[ParsedStep] = []
    i = start_idx + 1
    step_indent: int | None = None
    current_step: ParsedStep | None = None
    step_key_indent: int | None = None

    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        stripped = cleaned.strip()

        if indent < steps_indent:
            break
        if indent == steps_indent and not stripped.startswith("- "):
            break

        if stripped.startswith("- ") and (step_indent is None or indent == step_indent):
            step_indent = indent
            current_step = ParsedStep()
            steps.append(current_step)
            after_dash = stripped[2:].lstrip()
            step_key_indent = indent + (len(stripped) - len(after_dash))
            if ":" in after_dash:
                key, rest = after_dash.split(":", 1)
                key = unquote(key)
                if key == "name":
                    val, i = parse_scalar_or_multiline(lines, i, step_indent, rest)
                    current_step.name = val
                    continue
                if key == "uses":
                    current_step.uses = unquote(rest)
                    i += 1
                    continue
                if key == "with":
                    params, i = parse_with_block(lines, i, step_indent, rest)
                    current_step.with_params.update(params)
                    continue
                if key == "run":
                    cmd, i = parse_run_block(lines, i, step_indent, rest)
                    current_step.run = cmd
                    continue
            i += 1
            continue

        if current_step is not None and step_indent is not None and indent > step_indent:
            if step_key_indent is None:
                step_key_indent = indent
            if indent == step_key_indent and ":" in stripped and not stripped.startswith("- "):
                key, rest = stripped.split(":", 1)
                key = unquote(key)
                if key == "name":
                    val, i = parse_scalar_or_multiline(lines, i, indent, rest)
                    current_step.name = val
                    continue
                if key == "uses":
                    current_step.uses = unquote(rest)
                    i += 1
                    continue
                if key == "with":
                    params, i = parse_with_block(lines, i, indent, rest)
                    current_step.with_params.update(params)
                    continue
                if key == "run":
                    cmd, i = parse_run_block(lines, i, indent, rest)
                    current_step.run = cmd
                    continue
        i += 1

    return steps, i


def parse_jobs_block(lines: list[str], start_idx: int) -> tuple[list[ParsedJob], int]:
    """Parse top-level `jobs:` section extracting each job's `if`, `permissions`, and `steps`."""
    jobs: list[ParsedJob] = []
    i = start_idx + 1
    job_indent: int | None = None
    current_job: ParsedJob | None = None
    prop_indent: int | None = None

    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent == 0:
            break

        stripped = cleaned.strip()
        if job_indent is None:
            job_indent = indent

        if indent == job_indent and ":" in stripped and not stripped.startswith("- "):
            job_name = unquote(stripped.split(":", 1)[0])
            current_job = ParsedJob(name=job_name)
            jobs.append(current_job)
            prop_indent = None
            i += 1
            continue

        if current_job is not None and indent > job_indent:
            if prop_indent is None:
                prop_indent = indent
            if indent == prop_indent and ":" in stripped and not stripped.startswith("- "):
                key, rest = stripped.split(":", 1)
                key = unquote(key)
                if key == "permissions":
                    perms, next_i = parse_permissions_block(lines, i, indent, rest)
                    current_job.permissions = perms
                    i = next_i
                    continue
                if key == "if":
                    expr, next_i = parse_scalar_or_multiline(lines, i, indent, rest)
                    current_job.if_expr = expr
                    i = next_i
                    continue
                if key == "steps":
                    steps, next_i = parse_steps_block(lines, i, indent)
                    current_job.steps = steps
                    i = next_i
                    continue
        i += 1

    return jobs, i


def parse_workflow(path: Path, display_path: str) -> ParsedWorkflow:
    content = path.read_text(encoding="utf-8")
    lines = content.splitlines()
    triggers: set[str] = set()
    top_permissions: dict[str, str] | str | None = None
    jobs: list[ParsedJob] = []

    i = 0
    while i < len(lines):
        cleaned = strip_yaml_comment(lines[i])
        if not cleaned.strip():
            i += 1
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        if indent == 0 and ":" in cleaned:
            key, rest = cleaned.split(":", 1)
            key = unquote(key)
            if key == "on":
                triggers, i = parse_on_block(lines, i, rest)
                continue
            if key == "permissions":
                top_permissions, i = parse_permissions_block(lines, i, 0, rest)
                continue
            if key == "jobs":
                jobs, i = parse_jobs_block(lines, i)
                continue
        i += 1

    return ParsedWorkflow(
        path=display_path,
        triggers=triggers,
        top_permissions=top_permissions,
        jobs=jobs,
    )


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        balanced = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    balanced = False
                    break
        if balanced:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level(expr: str, operator: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    start = 0
    i = 0
    op_len = len(operator)
    while i < len(expr):
        ch = expr[i]
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and expr[i : i + op_len] == operator:
                parts.append(expr[start:i].strip())
                i += op_len
                start = i
                continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _clause_excludes_pr_event(clause: str, pr_event: str) -> bool:
    s = _strip_outer_parens(clause)
    if not s:
        return False

    # If joined by ||, every branch must exclude the PR event.
    or_parts = _split_top_level(s, "||")
    if len(or_parts) > 1:
        return all(_clause_excludes_pr_event(part, pr_event) for part in or_parts)

    # If joined by &&, at least one conjunct must exclude the PR event.
    and_parts = _split_top_level(s, "&&")
    if len(and_parts) > 1:
        return any(_clause_excludes_pr_event(part, pr_event) for part in and_parts)

    # Normalize ${{ ... }} wrapper if present
    if s.startswith("${{") and s.endswith("}}"):
        return _clause_excludes_pr_event(s[3:-2].strip(), pr_event)

    # Check `github.event_name != 'pull_request'`
    neq_match = re.fullmatch(
        r"""github\.event_name\s*!=\s*['"]([a-zA-Z0-9_-]+)['"]""",
        s,
    )
    if neq_match and neq_match.group(1) == pr_event:
        return True

    # Check `'pull_request' != github.event_name`
    neq_rev_match = re.fullmatch(
        r"""['"]([a-zA-Z0-9_-]+)['"]\s*!=\s*github\.event_name""",
        s,
    )
    if neq_rev_match and neq_rev_match.group(1) == pr_event:
        return True

    # Check positive allowlist `github.event_name == 'release'` (or push, workflow_dispatch, etc.)
    eq_match = re.fullmatch(
        r"""github\.event_name\s*==\s*['"]([a-zA-Z0-9_-]+)['"]""",
        s,
    )
    if eq_match and eq_match.group(1) in NON_PR_POSITIVE_EVENTS:
        return True

    eq_rev_match = re.fullmatch(
        r"""['"]([a-zA-Z0-9_-]+)['"]\s*==\s*github\.event_name""",
        s,
    )
    if eq_rev_match and eq_rev_match.group(1) in NON_PR_POSITIVE_EVENTS:
        return True

    return False


def has_non_pr_guard(if_expr: str | None, active_pr_events: set[str]) -> bool:
    """Return True if `if_expr` guarantees the job cannot run on any active PR trigger."""
    if not if_expr or not if_expr.strip():
        return False
    return all(_clause_excludes_pr_event(if_expr, ev) for ev in active_pr_events)


def extract_write_scopes(perms: dict[str, str] | str | None) -> list[str]:
    """Return list of permission keys granted write access (or 'write-all')."""
    if perms is None:
        return []
    if isinstance(perms, str):
        if perms == "write-all":
            return ["write-all"]
        return []
    return [k for k, v in perms.items() if v == "write"]


def is_checkout_action(uses: str | None) -> bool:
    """Return True if a step `uses:` references `actions/checkout`."""
    if not uses:
        return False
    target = uses.strip()
    return target == "actions/checkout" or target.startswith("actions/checkout@")


def job_has_contents_write(job: ParsedJob) -> bool:
    """Return True if the job explicitly grants `contents: write`."""
    if isinstance(job.permissions, dict):
        return job.permissions.get("contents") == "write"
    return False


def job_runs_git_push(job: ParsedJob) -> bool:
    """Return True if any non-comment shell line in the job executes `git push`."""
    for step in job.steps:
        if not step.run:
            continue
        for raw_line in step.run.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if GIT_PUSH_RE.search(line):
                return True
    return False


def validate_workflow(workflow: ParsedWorkflow) -> list[Violation]:
    violations: list[Violation] = []

    # Rule 1 & 2: Top-level permissions must be present and restricted to contents: read.
    top = workflow.top_permissions
    if top is None:
        violations.append(
            Violation(
                file=workflow.path,
                job=None,
                permission="permissions",
                rule="missing-top-level-permissions",
                message=(
                    f"{workflow.path}: missing top-level `permissions:` block "
                    "(expected `permissions: { contents: read }`)."
                ),
            )
        )
    elif isinstance(top, str):
        violations.append(
            Violation(
                file=workflow.path,
                job=None,
                permission=top,
                rule="invalid-top-level-permissions",
                message=(
                    f"{workflow.path}: top-level `permissions: {top}` is not allowed "
                    "(expected `permissions: { contents: read }`)."
                ),
            )
        )
    else:
        if not top:
            violations.append(
                Violation(
                    file=workflow.path,
                    job=None,
                    permission="contents",
                    rule="empty-top-level-permissions",
                    message=(
                        f"{workflow.path}: top-level `permissions:` is empty "
                        "(expected `permissions: { contents: read }`)."
                    ),
                )
            )
        for scope, level in top.items():
            if level == "write":
                violations.append(
                    Violation(
                        file=workflow.path,
                        job=None,
                        permission=f"{scope}: {level}",
                        rule="top-level-write-permission",
                        message=(
                            f"{workflow.path}: top-level permission `{scope}: write` is forbidden; "
                            "declare `permissions: { contents: read }` at workflow level and scope "
                            "write permissions to dedicated non-PR jobs."
                        ),
                    )
                )
        if top.get("contents") != "read":
            violations.append(
                Violation(
                    file=workflow.path,
                    job=None,
                    permission="contents",
                    rule="top-level-contents-not-read",
                    message=(
                        f"{workflow.path}: top-level `permissions:` must declare `contents: read`."
                    ),
                )
            )

    # Rule 3: Jobs in PR-triggered workflows must not hold write/id-token:write without non-PR if guard.
    active_pr_events = workflow.triggers & PR_TRIGGER_EVENTS
    if active_pr_events:
        for job in workflow.jobs:
            write_scopes = extract_write_scopes(job.permissions)
            if write_scopes and not has_non_pr_guard(job.if_expr, active_pr_events):
                for scope in write_scopes:
                    perm_desc = scope if scope == "write-all" else f"{scope}: write"
                    violations.append(
                        Violation(
                            file=workflow.path,
                            job=job.name,
                            permission=perm_desc,
                            rule="unguarded-pr-write-permission",
                            message=(
                                f"{workflow.path}: job `{job.name}` grants `{perm_desc}` in a "
                                f"workflow triggered by {sorted(active_pr_events)} without an "
                                "explicit non-PR `if:` guard."
                            ),
                        )
                    )

    # Rule 4: Every actions/checkout step must set `persist-credentials: false` (fail-closed),
    # with an explicit allowlist ONLY for jobs that declare `contents: write` AND run `git push`.
    for job in workflow.jobs:
        allow_persisted = job_has_contents_write(job) and job_runs_git_push(job)
        for step_idx, step in enumerate(job.steps, start=1):
            if not is_checkout_action(step.uses):
                continue
            persist_val = step.with_params.get("persist-credentials")
            if persist_val is not None and persist_val.strip().lower() == "false":
                continue
            if allow_persisted:
                continue
            step_label = f"`{step.name}`" if step.name else f"#{step_idx}"
            violations.append(
                Violation(
                    file=workflow.path,
                    job=job.name,
                    permission="persist-credentials: false",
                    rule="checkout-persist-credentials",
                    message=(
                        f"{workflow.path}: job `{job.name}` step {step_label} uses "
                        "`actions/checkout` without `with: { persist-credentials: false }` "
                        "(allowed only for jobs with `contents: write` that run `git push`)."
                    ),
                )
            )

    return violations


def discover_workflow_files(repo_root: Path, explicit_files: list[str] | None = None) -> list[Path]:
    if explicit_files:
        resolved: list[Path] = []
        for raw in explicit_files:
            p = Path(raw)
            if not p.is_absolute():
                p = repo_root / p
            if p.is_file():
                resolved.append(p)
        return sorted(set(resolved))

    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return []
    files = list(wf_dir.glob("*.yml")) + list(wf_dir.glob("*.yaml"))
    return sorted(set(files))


def audit_repository(
    repo_root: Path, explicit_files: list[str] | None = None
) -> tuple[list[Path], list[Violation]]:
    files = discover_workflow_files(repo_root, explicit_files)
    all_violations: list[Violation] = []
    for path in files:
        try:
            display = path.relative_to(repo_root).as_posix()
        except ValueError:
            display = str(path)
        parsed = parse_workflow(path, display)
        all_violations.extend(validate_workflow(parsed))
    return files, all_violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate least-privilege GitHub Actions workflow permissions."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to the repository root containing .github/workflows/ (default: .).",
    )
    parser.add_argument(
        "--report-out",
        default="",
        help="Optional path to write a JSON audit report.",
    )
    parser.add_argument(
        "--repository-name",
        default="",
        help="Optional repository identifier recorded in the JSON report.",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Optional specific workflow files to validate instead of scanning .github/workflows/.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    files, violations = audit_repository(repo_root, args.files or None)

    report: dict[str, Any] = {
        "repository": args.repository_name or repo_root.name,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "workflows_checked": len(files),
        "violations_count": len(violations),
        "status": "pass" if not violations else "fail",
        "violations": [asdict(v) for v in violations],
    }

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if violations:
        print(
            f"workflow-permissions-guard: FAILED ({len(violations)} violation(s) "
            f"across {len(files)} workflow(s)):",
            file=sys.stderr,
        )
        for v in violations:
            job_part = f" [job: {v.job}]" if v.job else " [top-level]"
            print(f"  - {v.file}{job_part} ({v.permission}): {v.message}", file=sys.stderr)
        return 1

    print(f"workflow-permissions-guard: PASS ({len(files)} workflow(s) checked, 0 violations).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
