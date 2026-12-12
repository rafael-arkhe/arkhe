#!/usr/bin/env python3
"""Centralized GitHub Actions workflow validator for Arkhe repositories.

Validates:
1. Non-empty YAML workflow files under `.github/workflows/`.
2. Valid YAML syntax without duplicate mapping keys.
3. Existence of `working-directory` targets (including static matrix values).
4. Existence and non-emptiness of local script paths invoked in `run:` steps.
5. `actionlint` (with `shellcheck`) diagnostics.

Supports per-repository baseline files for pre-existing unrelated warnings while
enforcing strict mode (no baseline exemptions) on `--strict-files`.
"""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover - runtime dependency check
    print(
        "ERROR: PyYAML is required to run validate_workflows.py. "
        "Install it with: python3 -m pip install pyyaml",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


WORKFLOW_SUFFIXES = (".yml", ".yaml")
INTERPRETERS = {"python", "python3", "bash", "sh", "node"}
INLINE_CODE_FLAGS = {"-c", "-m", "-e", "--eval", "-p", "--print", "-u"}
SCRIPT_SUFFIXES = (".py", ".sh", ".mjs", ".cjs", ".js")
GENERATED_PREFIXES = (
    "node_modules/",
    "target/",
    "dist/",
    "build/",
    ".ptbr-guard-tools/",
    ".workflow-guard-tools/",
    ".venv/",
    "venv/",
    "artifacts/",
    "reports/",
)
MATRIX_EXPR_RE = re.compile(r"^\$\{\{\s*matrix\.([A-Za-z0-9_-]+)\s*\}\}$")
ACTIONLINT_LINE_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+):(?P<col>\d+):\s*(?P<msg>.+?)\s*\[(?P<kind>[^\]]+)\]\s*$"
)
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


@dataclass(frozen=True)
class Finding:
    file: str
    rule: str
    message: str
    line: int = 1
    column: int = 1

    def fingerprint(self) -> str:
        return f"{self.file}|{self.rule}|{self.message}"


class DuplicateKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that records duplicate keys in mappings."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self.duplicate_keys: list[tuple[int, int, str]] = []


def _construct_mapping_with_dupes(
    loader: DuplicateKeySafeLoader,
    node: yaml.MappingNode,
    deep: bool = False,
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            line = key_node.start_mark.line + 1
            col = key_node.start_mark.column + 1
            loader.duplicate_keys.append((line, col, str(key)))
        value = loader.construct_object(value_node, deep=deep)
        mapping[key] = value
    return mapping


DuplicateKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_with_dupes,
)


def parse_bool(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "y", "on"}:
        return True
    if normalized in {"0", "false", "no", "n", "off"}:
        return False
    raise argparse.ArgumentTypeError(f"Invalid boolean value: {value!r}")


def is_dynamic(value: str) -> bool:
    return "${{" in value or "$" in value or "*" in value or "?" in value or "[" in value


def resolve_working_directories(
    raw_wd: str | None,
    matrix: dict[str, Any] | None,
) -> tuple[list[str], bool]:
    """Return (resolved_dirs, is_resolvable).

    Empty list with is_resolvable=True means repo root.
    """
    if raw_wd is None:
        return [""], True
    wd = raw_wd.strip()
    if not wd:
        return [""], True
    if not is_dynamic(wd):
        return [wd], True

    match = MATRIX_EXPR_RE.match(wd)
    if match and isinstance(matrix, dict):
        key = match.group(1)
        values = matrix.get(key)
        if isinstance(values, list) and all(isinstance(v, str) for v in values):
            return [v.strip() for v in values if v.strip()], True
    return [], False


def join_continuations(script: str) -> list[str]:
    """Join backslash-continued lines in a shell script."""
    lines: list[str] = []
    buf = ""
    for raw_line in script.splitlines():
        stripped = raw_line.rstrip()
        if stripped.endswith("\\") and not stripped.endswith("\\\\"):
            buf += stripped[:-1] + " "
        else:
            buf += raw_line
            lines.append(buf)
            buf = ""
    if buf:
        lines.append(buf)
    return lines


def split_shell_segments(line: str) -> list[str]:
    """Split a shell line on simple command separators (&&, ||, ;, |)."""
    # Strip inline comments only outside quotes using shlex fallback
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    return [seg.strip() for seg in re.split(r"\s*(?:&&|\|\||;|\|)\s*", stripped) if seg.strip()]


def should_skip_script_candidate(candidate: str) -> bool:
    if not candidate:
        return True
    if is_dynamic(candidate):
        return True
    if candidate.startswith(("/", "-", "~", "http://", "https://")):
        return True
    cleaned = candidate[2:] if candidate.startswith("./") else candidate
    if cleaned.startswith("../"):
        return True
    if any(cleaned.startswith(prefix) or f"/{prefix}" in cleaned for prefix in GENERATED_PREFIXES):
        return True
    return False


def extract_script_candidates(run_block: str) -> list[tuple[str | None, str]]:
    """Extract (local_cd, script_path) pairs from a step `run:` block."""
    results: list[tuple[str | None, str]] = []
    current_cd: str | None = None

    for logical_line in join_continuations(run_block):
        for segment in split_shell_segments(logical_line):
            try:
                tokens = shlex.split(segment, comments=True)
            except ValueError:
                continue
            if not tokens:
                continue

            # Strip leading environment variable assignments (e.g. FOO=1 python3 ...)
            idx = 0
            while idx < len(tokens) and ENV_ASSIGN_RE.match(tokens[idx]):
                idx += 1
            tokens = tokens[idx:]
            if not tokens:
                continue

            cmd = tokens[0]
            if cmd == "cd" and len(tokens) >= 2:
                target = tokens[1]
                if not is_dynamic(target) and not target.startswith(("-", "/", "~")):
                    current_cd = target
                else:
                    current_cd = None
                continue

            if cmd in INTERPRETERS:
                i = 1
                skip_inline = False
                while i < len(tokens):
                    tok = tokens[i]
                    if tok in INLINE_CODE_FLAGS:
                        skip_inline = True
                        break
                    if tok.startswith("-"):
                        i += 1
                        continue
                    if tok.endswith(SCRIPT_SUFFIXES) and not should_skip_script_candidate(tok):
                        results.append((current_cd, tok))
                    break
                if skip_inline:
                    continue
            elif cmd.startswith("./") and cmd.endswith(SCRIPT_SUFFIXES):
                if not should_skip_script_candidate(cmd):
                    results.append((current_cd, cmd))

    return results


def validate_workflow_file(repo_root: Path, wf_path: Path) -> list[Finding]:
    rel_file = wf_path.relative_to(repo_root).as_posix()
    findings: list[Finding] = []

    raw_bytes = wf_path.read_bytes()
    if len(raw_bytes) == 0 or not raw_bytes.decode("utf-8", errors="replace").strip():
        findings.append(
            Finding(
                file=rel_file,
                rule="empty-workflow",
                message="Workflow file is empty (0 bytes or whitespace-only).",
            )
        )
        return findings

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message=f"Workflow file is not valid UTF-8: {exc}",
            )
        )
        return findings

    loader = DuplicateKeySafeLoader(text)
    try:
        data = loader.get_single_data()
    except yaml.YAMLError as exc:
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message=f"Failed to parse YAML: {exc}",
            )
        )
        return findings
    finally:
        loader.dispose()

    for line, col, key in loader.duplicate_keys:
        findings.append(
            Finding(
                file=rel_file,
                rule="duplicate-key",
                message=f"Duplicate YAML mapping key '{key}'.",
                line=line,
                column=col,
            )
        )

    if not isinstance(data, dict):
        findings.append(
            Finding(
                file=rel_file,
                rule="yaml-syntax",
                message="Top-level workflow YAML must be a mapping.",
            )
        )
        return findings

    wf_default_wd: str | None = None
    wf_defaults = data.get("defaults")
    if isinstance(wf_defaults, dict):
        wf_run = wf_defaults.get("run")
        if isinstance(wf_run, dict) and isinstance(wf_run.get("working-directory"), str):
            wf_default_wd = wf_run["working-directory"]
            dirs, resolvable = resolve_working_directories(wf_default_wd, None)
            if resolvable:
                for d in dirs:
                    if d and not (repo_root / d).is_dir():
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="missing-working-directory",
                                message=f"Workflow default working-directory does not exist: '{d}'.",
                            )
                        )

    jobs = data.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        matrix = None
        strategy = job.get("strategy")
        if isinstance(strategy, dict) and isinstance(strategy.get("matrix"), dict):
            matrix = strategy["matrix"]

        job_default_wd = wf_default_wd
        job_defaults = job.get("defaults")
        if isinstance(job_defaults, dict):
            job_run = job_defaults.get("run")
            if isinstance(job_run, dict) and isinstance(job_run.get("working-directory"), str):
                job_default_wd = job_run["working-directory"]
                dirs, resolvable = resolve_working_directories(job_default_wd, matrix)
                if resolvable:
                    for d in dirs:
                        if d and not (repo_root / d).is_dir():
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    rule="missing-working-directory",
                                    message=(
                                        f"Job '{job_id}' working-directory does not exist: '{d}'."
                                    ),
                                )
                            )

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue

        for step in steps:
            if not isinstance(step, dict):
                continue
            step_wd = step.get("working-directory")
            if isinstance(step_wd, str):
                dirs, resolvable = resolve_working_directories(step_wd, matrix)
                if resolvable:
                    for d in dirs:
                        if d and not (repo_root / d).is_dir():
                            findings.append(
                                Finding(
                                    file=rel_file,
                                    rule="missing-working-directory",
                                    message=(
                                        f"Step in job '{job_id}' working-directory "
                                        f"does not exist: '{d}'."
                                    ),
                                )
                            )
                effective_dirs, effective_resolvable = dirs, resolvable
            else:
                effective_dirs, effective_resolvable = resolve_working_directories(
                    job_default_wd, matrix
                )

            run_block = step.get("run")
            if not isinstance(run_block, str) or not effective_resolvable:
                continue

            for local_cd, script_ref in extract_script_candidates(run_block):
                for base_dir in effective_dirs:
                    base_path = repo_root / base_dir if base_dir else repo_root
                    if local_cd:
                        base_path = base_path / local_cd
                    target = (base_path / script_ref).resolve()
                    try:
                        target.relative_to(repo_root.resolve())
                    except ValueError:
                        continue
                    if not target.exists():
                        rel_target = target.relative_to(repo_root.resolve()).as_posix()
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="missing-script",
                                message=(
                                    f"Job '{job_id}' references missing local script "
                                    f"'{rel_target}'."
                                ),
                            )
                        )
                    elif target.is_file() and target.stat().st_size == 0:
                        rel_target = target.relative_to(repo_root.resolve()).as_posix()
                        findings.append(
                            Finding(
                                file=rel_file,
                                rule="empty-script",
                                message=(
                                    f"Job '{job_id}' references empty (0-byte) local script "
                                    f"'{rel_target}'."
                                ),
                            )
                        )

    return findings


def run_actionlint(
    repo_root: Path,
    workflow_files: list[Path],
    require_actionlint: bool,
) -> list[Finding]:
    actionlint_bin = shutil.which("actionlint")
    if actionlint_bin is None:
        if require_actionlint:
            return [
                Finding(
                    file=".github/workflows",
                    rule="actionlint-missing",
                    message="actionlint binary was not found on PATH.",
                )
            ]
        print(
            "WARNING: actionlint not found on PATH; skipping actionlint checks.",
            file=sys.stderr,
        )
        return []

    if not workflow_files:
        return []

    rel_paths = [wf.relative_to(repo_root).as_posix() for wf in workflow_files]
    proc = subprocess.run(
        [actionlint_bin, "-oneline", *rel_paths],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )

    findings: list[Finding] = []
    combined = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
    for line in combined.splitlines():
        line = line.strip()
        if not line:
            continue
        match = ACTIONLINT_LINE_RE.match(line)
        if match:
            findings.append(
                Finding(
                    file=match.group("file").replace("\\", "/"),
                    rule=f"actionlint:{match.group('kind')}",
                    message=match.group("msg"),
                    line=int(match.group("line")),
                    column=int(match.group("col")),
                )
            )
        elif proc.returncode != 0:
            findings.append(
                Finding(
                    file=".github/workflows",
                    rule="actionlint:error",
                    message=line,
                )
            )
    return findings


def load_baseline(baseline_path: Path | None) -> set[str]:
    if baseline_path is None or not baseline_path.is_file():
        return set()
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    entries = data.get("entries", [])
    return {str(item) for item in entries if isinstance(item, str)}


def write_baseline(baseline_path: Path, findings: list[Finding], repository_name: str) -> None:
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    fingerprints = sorted({f.fingerprint() for f in findings})
    payload = {
        "schema_version": 1,
        "repository": repository_name,
        "updated_at": datetime.now(timezone.utc).isoformat(),
        "entries": fingerprints,
    }
    baseline_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", "utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate GitHub Actions workflows (YAML, paths, scripts, and actionlint)."
    )
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument(
        "--workflows-dir",
        default=".github/workflows",
        help="Relative path to workflows directory",
    )
    parser.add_argument(
        "--baseline",
        default="",
        help="Optional JSON baseline file of known pre-existing warnings",
    )
    parser.add_argument(
        "--update-baseline",
        action="store_true",
        help="Update the baseline file with current findings and exit 0",
    )
    parser.add_argument(
        "--strict-files",
        nargs="*",
        default=[],
        help="Relative workflow paths checked in strict mode (no baseline exemptions)",
    )
    parser.add_argument(
        "--skip-actionlint",
        action="store_true",
        help="Skip running actionlint",
    )
    parser.add_argument(
        "--require-actionlint",
        action="store_true",
        help="Fail if actionlint is not installed on PATH",
    )
    parser.add_argument(
        "--fail-on-regression",
        type=parse_bool,
        default=True,
        help="Exit non-zero when non-baselined or strict-file findings exist",
    )
    parser.add_argument(
        "--report-out",
        default="",
        help="Optional path to write a JSON report",
    )
    parser.add_argument(
        "--repository-name",
        default="",
        help="Optional repository name for report metadata",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo_root).resolve()
    workflows_dir = repo_root / args.workflows_dir
    if not workflows_dir.is_dir():
        print(f"No workflows directory found at {workflows_dir}")
        return 0

    workflow_files = sorted(
        p for p in workflows_dir.iterdir() if p.is_file() and p.suffix in WORKFLOW_SUFFIXES
    )

    all_findings: list[Finding] = []
    for wf in workflow_files:
        all_findings.extend(validate_workflow_file(repo_root, wf))

    if not args.skip_actionlint:
        all_findings.extend(
            run_actionlint(repo_root, workflow_files, require_actionlint=args.require_actionlint)
        )

    # Deduplicate findings while preserving deterministic order
    seen: set[tuple[str, str, str, int, int]] = set()
    unique_findings: list[Finding] = []
    for f in sorted(all_findings, key=lambda x: (x.file, x.line, x.column, x.rule, x.message)):
        key = (f.file, f.rule, f.message, f.line, f.column)
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)

    baseline_path = Path(args.baseline) if args.baseline else None
    if baseline_path and not baseline_path.is_absolute():
        baseline_path = repo_root / baseline_path

    repo_name = args.repository_name or repo_root.name

    if args.update_baseline:
        if baseline_path is None:
            print("ERROR: --update-baseline requires --baseline <path>.", file=sys.stderr)
            return 2
        write_baseline(baseline_path, unique_findings, repo_name)
        print(f"Updated baseline at {baseline_path} with {len(unique_findings)} entries.")
        return 0

    baseline_entries = load_baseline(baseline_path)
    strict_set = {Path(p).as_posix().lstrip("./") for p in args.strict_files if p.strip()}

    regressions: list[Finding] = []
    baselined: list[Finding] = []
    for f in unique_findings:
        if f.file in strict_set:
            regressions.append(f)
        elif f.fingerprint() in baseline_entries:
            baselined.append(f)
        else:
            regressions.append(f)

    report = {
        "repository": repo_name,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "workflows_checked": len(workflow_files),
        "strict_files": sorted(strict_set),
        "total_findings": len(unique_findings),
        "baselined_findings": len(baselined),
        "regressions": [asdict(f) for f in regressions],
        "baselined": [asdict(f) for f in baselined],
    }

    if args.report_out:
        report_path = Path(args.report_out)
        if not report_path.is_absolute():
            report_path = repo_root / report_path
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", "utf-8")

    print(
        f"Workflow validation ({repo_name}): checked {len(workflow_files)} files, "
        f"{len(regressions)} regression(s), {len(baselined)} baselined warning(s)."
    )
    for f in regressions:
        print(f"  ERROR {f.file}:{f.line}:{f.column} [{f.rule}] {f.message}")

    if regressions and args.fail_on_regression:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
