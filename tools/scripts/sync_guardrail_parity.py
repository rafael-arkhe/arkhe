#!/usr/bin/env python3
"""Synchronize fast Python CI guardrails with `.pre-commit-config.yaml` and `AGENTS.md`.

Uses `discover_ci_python_guardrails` from `tools/scripts/audit_guardrails.py` to
detect every fast Python guardrail script invoked in `.github/workflows/*.yml`,
then verifies (`--check`) or remediates (`--write`) missing local pre-commit
hooks and managed `AGENTS.md` command references while preserving existing
comments, ordering, and custom arguments.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_guardrails as audit  # noqa: E402

MANAGED_BEGIN = "<!-- BEGIN: guardrail-ci-parity -->"
MANAGED_END = "<!-- END: guardrail-ci-parity -->"

SHELL_STOP_RE = re.compile(r"\s*(?:&&|\|\||[;|#><]).*$")
PRECOMMIT_ID_RE = re.compile(r"^\s*-\s+id:\s*['\"]?([A-Za-z0-9._-]+)['\"]?")
REPO_ITEM_RE = re.compile(r"^(\s*)-\s+repo:\s*([^\s#]+)")
HOOKS_KEY_RE = re.compile(r"^(\s*)hooks\s*:")


def _extract_command_for_script(
    repo_root: Path,
    script_rel: str,
    wf_rel: str,
    wf_line: int,
) -> str:
    """Extract the canonical `python3 <script> [static flags]` invocation from a workflow."""
    wf_path = repo_root / wf_rel
    if not wf_path.is_file():
        return f"python3 {script_rel}"

    text = wf_path.read_text(encoding="utf-8")
    for line_no, cmd_line in audit._join_continued_lines(text):
        if line_no != wf_line:
            continue
        for match in audit.CI_PYTHON_GUARDRAIL_RE.finditer(cmd_line):
            if match.group(1) != script_rel:
                continue
            rest = match.group(2)
            cleaned = SHELL_STOP_RE.sub("", rest).strip()
            # Strip trailing unmatched YAML/shell quotes
            cleaned = cleaned.rstrip("'\"")
            if cleaned:
                return f"python3 {script_rel} {cleaned}"
            return f"python3 {script_rel}"

    return f"python3 {script_rel}"


def _derive_hook_id(script_rel: str, existing_ids: set[str]) -> str:
    """Derive a deterministic, unique kebab-case pre-commit hook ID."""
    base = Path(script_rel).stem.replace("_", "-").lower()
    if base not in existing_ids:
        existing_ids.add(base)
        return base

    parent = Path(script_rel).parent.name.replace("_", "-").lower()
    if parent:
        candidate = f"{parent}-{base}"
        if candidate not in existing_ids:
            existing_ids.add(candidate)
            return candidate

    idx = 2
    while f"{base}-{idx}" in existing_ids:
        idx += 1
    candidate = f"{base}-{idx}"
    existing_ids.add(candidate)
    return candidate


def _extract_existing_hook_ids(precommit_text: str) -> set[str]:
    ids: set[str] = set()
    for line in precommit_text.splitlines():
        match = PRECOMMIT_ID_RE.match(line)
        if match:
            ids.add(match.group(1))
    return ids


def _format_hook_block(hook_id: str, script_rel: str, entry: str, indent: str) -> list[str]:
    field_indent = f"{indent}  "
    return [
        f"{indent}- id: {hook_id}",
        f"{field_indent}name: Guardrail Python de CI ({script_rel})",
        f"{field_indent}entry: {entry}",
        f"{field_indent}language: system",
        f"{field_indent}pass_filenames: false",
    ]


def _insert_precommit_hooks(
    precommit_text: str,
    missing_items: list[tuple[str, str]],
) -> str:
    """Surgically insert missing local hooks into `.pre-commit-config.yaml`."""
    if not missing_items:
        return precommit_text

    lines = precommit_text.splitlines()
    existing_ids = _extract_existing_hook_ids(precommit_text)

    local_repo_idx: int | None = None
    local_repo_indent = 0
    for idx, line in enumerate(lines):
        match = REPO_ITEM_RE.match(line)
        if match and match.group(2).strip("'\"") == "local":
            local_repo_idx = idx
            local_repo_indent = len(match.group(1))
            break

    if local_repo_idx is None:
        # No `repo: local` block exists yet; append one cleanly.
        if not precommit_text.strip():
            lines = ["repos:"]
        elif lines and lines[-1].strip():
            lines.append("")
        lines.append("  - repo: local")
        lines.append("    hooks:")
        for script_rel, entry in missing_items:
            hook_id = _derive_hook_id(script_rel, existing_ids)
            lines.extend(_format_hook_block(hook_id, script_rel, entry, "      "))
        return "\n".join(lines) + "\n"

    # Locate the end of the `repo: local` block (next `- repo:` at <= indent or EOF)
    block_end = len(lines)
    hooks_idx: int | None = None
    hooks_indent = local_repo_indent + 2
    hook_item_indent: str | None = None

    for idx in range(local_repo_idx + 1, len(lines)):
        line = lines[idx]
        repo_match = REPO_ITEM_RE.match(line)
        if repo_match and len(repo_match.group(1)) <= local_repo_indent:
            block_end = idx
            break
        if hooks_idx is None:
            hooks_match = HOOKS_KEY_RE.match(line)
            if hooks_match:
                hooks_idx = idx
                hooks_indent = len(hooks_match.group(1))
                continue
        elif hook_item_indent is None:
            stripped = line.lstrip()
            if stripped.startswith("- id:"):
                hook_item_indent = line[: len(line) - len(stripped)]

    if hook_item_indent is None:
        hook_item_indent = " " * (hooks_indent + 2)

    new_lines: list[str] = []
    if hooks_idx is None:
        new_lines.append(" " * hooks_indent + "hooks:")
    for script_rel, entry in missing_items:
        hook_id = _derive_hook_id(script_rel, existing_ids)
        new_lines.extend(_format_hook_block(hook_id, script_rel, entry, hook_item_indent))

    # Insert before trailing blank lines preceding the next `- repo:` block or EOF
    insert_at = block_end
    while insert_at > (local_repo_idx + 1) and not lines[insert_at - 1].strip():
        insert_at -= 1

    updated = lines[:insert_at] + new_lines + lines[insert_at:]
    return "\n".join(updated) + "\n"


def _render_managed_agents_section(commands: list[str]) -> str:
    body_lines = [
        MANAGED_BEGIN,
        "## Guardrails Python de CI (Paridade Local)",
        "",
        (
            "Comandos gerenciados automaticamente por `sync_guardrail_parity.py` "
            "para manter paridade local com `.github/workflows/*.yml`:"
        ),
        "",
        "```bash",
        *commands,
        "```",
        MANAGED_END,
    ]
    return "\n".join(body_lines)


def _update_agents_markdown(
    agents_text: str,
    missing_commands: list[str],
) -> str:
    """Insert or update the managed CI-parity section in `AGENTS.md`."""
    if not missing_commands:
        return agents_text

    begin_idx = agents_text.find(MANAGED_BEGIN)
    end_idx = agents_text.find(MANAGED_END)

    if begin_idx != -1 and end_idx != -1 and end_idx > begin_idx:
        existing_section = agents_text[begin_idx : end_idx + len(MANAGED_END)]
        existing_cmds: list[str] = []
        in_fence = False
        for line in existing_section.splitlines():
            stripped = line.strip()
            if stripped.startswith("```"):
                in_fence = not in_fence
                continue
            if in_fence and stripped:
                existing_cmds.append(stripped)

        merged_cmds = list(existing_cmds)
        for cmd in missing_commands:
            if cmd not in merged_cmds:
                merged_cmds.append(cmd)
        merged_cmds = sorted(merged_cmds)

        new_section = _render_managed_agents_section(merged_cmds)
        updated = agents_text[:begin_idx] + new_section + agents_text[end_idx + len(MANAGED_END) :]
        return updated if updated.endswith("\n") else updated + "\n"

    new_section = _render_managed_agents_section(sorted(missing_commands))
    if not agents_text.strip():
        return new_section + "\n"
    return agents_text.rstrip() + "\n\n" + new_section + "\n"


def sync_repository_parity(
    repo_root: Path,
    workflows_rel: str = ".github/workflows",
    precommit_rel: str = ".pre-commit-config.yaml",
    agents_rel: str = "AGENTS.md",
    write: bool = False,
) -> tuple[list[str], list[str]]:
    """Check or synchronize CI-to-local Python guardrail parity.

    Returns `(missing_precommit_scripts, missing_agents_scripts)`.
    """
    ci_scripts = audit.discover_ci_python_guardrails(repo_root, workflows_rel)
    if not ci_scripts:
        return [], []

    precommit_path = repo_root / precommit_rel
    agents_path = repo_root / agents_rel

    precommit_entries = audit._extract_precommit_entries(precommit_path)
    agents_text = agents_path.read_text(encoding="utf-8") if agents_path.is_file() else ""

    missing_precommit: list[tuple[str, str]] = []
    missing_agents: list[tuple[str, str]] = []

    for script_rel, (wf_rel, wf_line) in sorted(ci_scripts.items()):
        command = _extract_command_for_script(repo_root, script_rel, wf_rel, wf_line)
        if not any(script_rel in entry for entry in precommit_entries):
            missing_precommit.append((script_rel, command))
        if script_rel not in agents_text:
            missing_agents.append((script_rel, command))

    if write:
        if missing_precommit:
            current_precommit = (
                precommit_path.read_text(encoding="utf-8") if precommit_path.is_file() else ""
            )
            updated_precommit = _insert_precommit_hooks(current_precommit, missing_precommit)
            precommit_path.parent.mkdir(parents=True, exist_ok=True)
            precommit_path.write_text(updated_precommit, encoding="utf-8")

        if missing_agents:
            updated_agents = _update_agents_markdown(
                agents_text,
                [cmd for _, cmd in missing_agents],
            )
            agents_path.parent.mkdir(parents=True, exist_ok=True)
            agents_path.write_text(updated_agents, encoding="utf-8")

    return (
        [script for script, _ in missing_precommit],
        [script for script, _ in missing_agents],
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Synchronize fast Python CI guardrails with .pre-commit-config.yaml and AGENTS.md."
        )
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Path to target repository root (default: .).",
    )
    parser.add_argument(
        "--workflows-dir",
        default=".github/workflows",
        help="Path to workflows directory relative to repo root.",
    )
    parser.add_argument(
        "--precommit-config",
        default=".pre-commit-config.yaml",
        help="Path to .pre-commit-config.yaml relative to repo root.",
    )
    parser.add_argument(
        "--agents-path",
        default="AGENTS.md",
        help="Path to AGENTS.md relative to repo root.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Check parity without modifying files (default mode; exits non-zero on drift).",
    )
    mode.add_argument(
        "--write",
        action="store_true",
        help="Insert missing local hooks into .pre-commit-config.yaml and commands into AGENTS.md.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = Path(args.repo_root).resolve()

    missing_precommit, missing_agents = sync_repository_parity(
        repo_root=repo_root,
        workflows_rel=args.workflows_dir,
        precommit_rel=args.precommit_config,
        agents_rel=args.agents_path,
        write=bool(args.write),
    )

    if args.write:
        if not missing_precommit and not missing_agents:
            print("ok: guardrail parity already synchronized (0 changes).")
            return 0
        print(
            f"ok: synchronized guardrail parity "
            f"(+{len(missing_precommit)} pre-commit hook(s), +{len(missing_agents)} AGENTS.md entry(ies))."
        )
        return 0

    if not missing_precommit and not missing_agents:
        print("ok: guardrail parity check passed (0 missing hooks or docs).")
        return 0

    for script_rel in missing_precommit:
        print(
            f"::error file={args.precommit_config},line=1::[ci-parity] "
            f"Missing local pre-commit hook for '{script_rel}'."
        )
    for script_rel in missing_agents:
        print(
            f"::error file={args.agents_path},line=1::[ci-parity] "
            f"Missing AGENTS.md command reference for '{script_rel}'."
        )
    total = len(missing_precommit) + len(missing_agents)
    print(f"FAIL: guardrail parity check found {total} missing item(s).")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
