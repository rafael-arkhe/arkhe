#!/usr/bin/env python3
"""Diff-scoped Ruff lint and format enforcement for modified Python files.

Executes `ruff check` and `ruff format --diff` on all `.py` files added or
modified between `--base` and `--head`, failing whenever a lint diagnostic or
formatting hunk overlaps any changed/added line. Untouched legacy lines do not
block pull requests, while new/modified lines receive strict Ruff enforcement.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def run_cmd(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)


def get_changed_python_files(repo_root: Path, base: str, head: str) -> list[str]:
    proc = run_cmd(
        [
            "git",
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            f"{base}...{head}",
            "--",
            "*.py",
        ],
        cwd=repo_root,
    )
    if proc.returncode != 0:
        # Fallback to two-dot diff when merge-base is unavailable (e.g. shallow history)
        proc = run_cmd(
            [
                "git",
                "diff",
                "--name-only",
                "--diff-filter=ACMR",
                f"{base}..{head}",
                "--",
                "*.py",
            ],
            cwd=repo_root,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff failed ({proc.returncode}): {proc.stderr.strip()}")
    files: list[str] = []
    for raw in proc.stdout.splitlines():
        rel = raw.strip()
        if rel and (repo_root / rel).is_file():
            files.append(rel)
    return sorted(set(files))


def get_changed_lines_for_file(repo_root: Path, base: str, head: str, rel_path: str) -> set[int]:
    proc = run_cmd(
        ["git", "diff", "-U0", f"{base}...{head}", "--", rel_path],
        cwd=repo_root,
    )
    if proc.returncode != 0:
        proc = run_cmd(
            ["git", "diff", "-U0", f"{base}..{head}", "--", rel_path],
            cwd=repo_root,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff -U0 failed for {rel_path}: {proc.stderr.strip()}")

    changed: set[int] = set()
    for line in proc.stdout.splitlines():
        match = HUNK_RE.match(line)
        if not match:
            continue
        new_start = int(match.group(3))
        new_count = int(match.group(4)) if match.group(4) is not None else 1
        if new_count == 0:
            # Pure deletion at new_start; mark adjacent line so surrounding formatting is checked
            if new_start > 0:
                changed.add(new_start)
        else:
            changed.update(range(new_start, new_start + new_count))
    return changed


def check_ruff_lint(
    repo_root: Path,
    files: list[str],
    changed_lines: dict[str, set[int]],
    config_path: str | None = None,
) -> list[str]:
    cmd = ["ruff", "check", "--output-format=json"]
    if config_path:
        cmd.extend(["--config", config_path])
    cmd.extend(["--", *files])
    proc = run_cmd(cmd, cwd=repo_root)
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"ruff check failed with exit code {proc.returncode}: {proc.stderr.strip()}"
        )

    raw_output = proc.stdout.strip()
    if not raw_output:
        return []

    diagnostics = json.loads(raw_output)
    violations: list[str] = []
    for diag in diagnostics:
        filename = diag.get("filename", "")
        try:
            rel = Path(filename).resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            rel = Path(filename).as_posix()

        loc = diag.get("location") or {}
        end_loc = diag.get("end_location") or loc
        start_row = int(loc.get("row", 1))
        end_row = max(int(end_loc.get("row", start_row)), start_row)

        file_changed = changed_lines.get(rel, set())
        if any(row in file_changed for row in range(start_row, end_row + 1)):
            code = diag.get("code") or "RUFF"
            message = diag.get("message") or "Ruff violation"
            col = int(loc.get("column", 1))
            violations.append(f"::error file={rel},line={start_row},col={col}::[{code}] {message}")
    return violations


def check_ruff_format(
    repo_root: Path,
    files: list[str],
    changed_lines: dict[str, set[int]],
    config_path: str | None = None,
) -> list[str]:
    cmd = ["ruff", "format", "--diff"]
    if config_path:
        cmd.extend(["--config", config_path])
    cmd.extend(["--", *files])
    proc = run_cmd(cmd, cwd=repo_root)
    if proc.returncode not in (0, 1):
        raise RuntimeError(
            f"ruff format --diff failed with exit code {proc.returncode}: {proc.stderr.strip()}"
        )
    if proc.returncode == 0:
        return []

    violations: list[str] = []
    current_rel: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("--- "):
            raw_path = line[4:].split("\t", 1)[0].strip()
            if raw_path.startswith("a/"):
                raw_path = raw_path[2:]
            try:
                current_rel = Path(raw_path).resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                current_rel = Path(raw_path).as_posix()
            continue

        if current_rel is None:
            continue

        match = HUNK_RE.match(line)
        if not match:
            continue

        orig_start = int(match.group(1))
        orig_count = int(match.group(2)) if match.group(2) is not None else 1
        if orig_count == 0:
            hunk_lines = {max(orig_start, 1), orig_start + 1}
        else:
            hunk_lines = set(range(orig_start, orig_start + orig_count))

        file_changed = changed_lines.get(current_rel, set())
        if hunk_lines & file_changed:
            line_num = max(orig_start, 1)
            violations.append(
                f"::error file={current_rel},line={line_num}::"
                f"Arquivo modificado requer formatação com `ruff format {current_rel}`."
            )
    return violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Enforce diff-scoped Ruff lint and format checks on modified Python files."
    )
    parser.add_argument(
        "--repo-root",
        default=".",
        help="Repository root directory (default: current directory).",
    )
    parser.add_argument(
        "--base",
        required=True,
        help="Base git ref/commit to diff against.",
    )
    parser.add_argument(
        "--head",
        default="HEAD",
        help="Head git ref/commit to diff (default: HEAD).",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Optional Ruff configuration file path passed via --config.",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    try:
        files = get_changed_python_files(repo_root, args.base, args.head)
    except RuntimeError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    if not files:
        print("ok: no modified Python files in diff.")
        return 0

    changed_lines: dict[str, set[int]] = {}
    for rel in files:
        changed_lines[rel] = get_changed_lines_for_file(repo_root, args.base, args.head, rel)

    try:
        lint_violations = check_ruff_lint(repo_root, files, changed_lines, config_path=args.config)
        format_violations = check_ruff_format(
            repo_root, files, changed_lines, config_path=args.config
        )
    except RuntimeError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    all_violations = lint_violations + format_violations
    if all_violations:
        for item in all_violations:
            print(item)
        print(
            f"FAIL: {len(lint_violations)} lint violation(s) and "
            f"{len(format_violations)} format violation(s) on changed lines across "
            f"{len(files)} modified Python file(s)."
        )
        return 1

    print(f"ok: diff-scoped Ruff lint & format passed for {len(files)} modified Python file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
