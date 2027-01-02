#!/usr/bin/env python3
"""Unified fast local preflight gate for rafael-arkhe/arkhe.

Runs strict Cargo.toml syntax/duplicate-key validation, centralized guardrail
audit (pre-commit config, SHA pins, AGENTS.md job refs, CI-to-local parity),
and all fast Python repository guardrails in a single command.

Uses only the Python 3.10+ standard library.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

RUFF_FORMAT_STEP_NAME = "ruff-format"
RUFF_FORMAT_STEP_CMD: list[str] = ["ruff", "format", "--check", "."]

PREFLIGHT_STEPS: list[tuple[str, list[str]]] = [
    (
        "guardrail-audit",
        [sys.executable, "tools/scripts/audit_guardrails.py", "--repo-root", "."],
    ),
    ("docs-hygiene", [sys.executable, "tools/scripts/check_docs_hygiene.py"]),
    (
        "ptbr-guard",
        [
            sys.executable,
            "tools/scripts/ptbr_guard.py",
            "--repo-root",
            ".",
            "--glossary",
            "governance/ptbr-glossary.v1.json",
            "--config",
            ".github/ptbr-guard.json",
            "--baseline",
            ".github/ptbr-baseline.json",
            "--fail-on-stale-baseline",
            "true",
        ],
    ),
    ("pt-br-locale", [sys.executable, "tools/scripts/check_pt_br_locale.py"]),
    ("repo-hygiene", [sys.executable, "tools/scripts/check_repo_hygiene.py"]),
    ("tee-verify-async", [sys.executable, "tools/scripts/check_tee_verify_async.py"]),
    ("pqc-transition-cbom", [sys.executable, "-O", "tools/scripts/check_pqc_transition_cbom.py"]),
    ("workspace-hygiene", [sys.executable, "tools/scripts/check_workspace_hygiene.py"]),
    (RUFF_FORMAT_STEP_NAME, RUFF_FORMAT_STEP_CMD),
]


def main() -> int:
    failed: list[str] = []
    for name, cmd in PREFLIGHT_STEPS:
        print(f"[guardrail-preflight] running {name}...")
        try:
            proc = subprocess.run(cmd, cwd=ROOT, check=False)
        except FileNotFoundError:
            print(
                f"FAIL: guardrail-preflight could not find executable {cmd[0]!r} for {name}.",
                file=sys.stderr,
            )
            failed.append(name)
            continue
        if proc.returncode != 0:
            failed.append(name)

    if failed:
        print(
            f"FAIL: guardrail-preflight failed ({len(failed)} step(s): {', '.join(failed)}).",
            file=sys.stderr,
        )
        return 1

    print(f"ok: guardrail-preflight passed ({len(PREFLIGHT_STEPS)} check(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
