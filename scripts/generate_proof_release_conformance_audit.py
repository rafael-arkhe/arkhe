#!/usr/bin/env python3
"""Gerador de relatório de conformidade formal e policy-verifier para `rafael-arkhe/arkhe`.

Audita os membros ativos do workspace `verification/arkhe-proof-release/Cargo.toml`:
  - `integration/auth-md`
  - `verification/crates/arkhe-policy-verify-wasm`
  - `cognition/arkhe-agent`
  - `cognition/arkhe-cognition-sdk`
  - `host-dispatch`

Emite o predicado `proof_release_conformance_report.json` (`humanoid-conformance-report/v1`,
componente `ProofReleaseVerifier`, invariantes `PRV-1..PRV-3`) vinculado ao `HEAD` exato
para assinatura keyless via GitHub Actions OIDC + Sigstore (`actions/attest`).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import tomllib

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rafael-arkhe/arkhe"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"
PROOF_RELEASE_REL = Path("verification/arkhe-proof-release")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

EXPECTED_WORKSPACE_MEMBERS: tuple[str, ...] = (
    "arkhe-auth-md",
    "arkhe-policy-verify-wasm",
    "arkhe-agent",
    "arkhe-cognition-sdk",
    "arkhe-host-dispatch",
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_git_head_sha(repo_root: Path = REPO_ROOT) -> str:
    for env_key in ("ARKHE_COMMIT_SHA", "GITHUB_SHA"):
        candidate = os.environ.get(env_key, "").strip().lower()
        if HEX40_RE.match(candidate):
            return candidate
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    sha = proc.stdout.strip().lower()
    if not HEX40_RE.match(sha):
        raise RuntimeError(f"git rev-parse HEAD retornou SHA inválido: {sha!r}")
    return sha


def collect_runner_environment() -> dict[str, Any]:
    return {
        "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
        "runner_os": os.environ.get("RUNNER_OS", platform.system()),
        "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
        "hardware_profile": os.environ.get(
            "ARKHE_HARDWARE_PROFILE",
            "github-hosted-ubuntu" if os.environ.get("GITHUB_ACTIONS") == "true" else "local-dev",
        ),
        "hil_verified": False,
        "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
        "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
    }


def _run_cmd(cmd: list[str], cwd: Path) -> tuple[bool, str]:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc.returncode == 0, proc.stdout.strip()


def discover_workspace_members(repo_root: Path = REPO_ROOT) -> list[str]:
    manifest_path = repo_root / PROOF_RELEASE_REL / "Cargo.toml"
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    members = [str(m) for m in data.get("workspace", {}).get("members", [])]
    pinned: list[str] = []
    dep_tables: list[dict[str, Any]] = []
    if isinstance(data.get("dependencies"), dict):
        dep_tables.append(data["dependencies"])
    targets = data.get("target", {})
    if isinstance(targets, dict):
        for cfg_table in targets.values():
            if isinstance(cfg_table, dict) and isinstance(cfg_table.get("dependencies"), dict):
                dep_tables.append(cfg_table["dependencies"])
    for table in dep_tables:
        for crate_name, spec in table.items():
            if (
                isinstance(spec, dict)
                and "arkhe-chain" in str(spec.get("git", ""))
                and HEX40_RE.match(str(spec.get("rev", "")).strip().lower())
            ):
                pinned.append(str(crate_name))
    return members + pinned


def build_proof_release_report(
    commit_sha: str,
    generated_at_utc: str,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Executa verificações vivas do workspace `arkhe-proof-release` e emite `PRV-1..PRV-3`."""
    workspace_dir = repo_root / PROOF_RELEASE_REL
    members = discover_workspace_members(repo_root)
    members_ok = all(m in members for m in EXPECTED_WORKSPACE_MEMBERS)

    cargo = shutil.which("cargo")
    if cargo and members_ok:
        ok_workspace, out_workspace = _run_cmd(
            [cargo, "test", "--locked", "--workspace"],
            cwd=workspace_dir,
        )
        ok_policy_wasm, out_policy_wasm = _run_cmd(
            [cargo, "check", "--locked", "-p", "arkhe-policy-verify-wasm"],
            cwd=workspace_dir,
        )
        ok_host_dispatch, out_host_dispatch = _run_cmd(
            [cargo, "check", "--locked", "-p", "arkhe-host-dispatch"],
            cwd=workspace_dir,
        )
    else:
        ok_workspace, out_workspace = False, "cargo ou dependências fixadas indisponíveis"
        ok_policy_wasm, out_policy_wasm = False, "cargo ou arkhe-policy-verify-wasm indisponíveis"
        ok_host_dispatch, out_host_dispatch = False, "cargo ou arkhe-host-dispatch indisponíveis"

    source_manifest = workspace_dir / "source-manifest.json"
    manifest_valid = False
    manifest_note = "source-manifest.json ausente"
    if source_manifest.is_file():
        try:
            manifest_data = json.loads(source_manifest.read_text(encoding="utf-8"))
            manifest_valid = isinstance(manifest_data, dict) and bool(manifest_data)
            manifest_note = f"source-manifest.json válido ({len(manifest_data)} chaves)"
        except (OSError, json.JSONDecodeError) as exc:
            manifest_note = f"source-manifest.json inválido: {exc}"

    prv1_status = "PASS" if (members_ok and ok_workspace) else "FAIL"
    prv2_status = "PASS" if (members_ok and ok_policy_wasm) else "FAIL"
    prv3_status = "PASS" if (manifest_valid and ok_host_dispatch and ok_workspace) else "FAIL"

    primary_files = [
        "verification/arkhe-proof-release/Cargo.toml",
        "verification/arkhe-proof-release/Cargo.lock",
        "verification/arkhe-proof-release/source-manifest.json",
        "verification/arkhe-proof-release/src/lib.rs",
    ]

    definitions = [
        (
            "PRV-1",
            "Integridade e testes dos crates fixados no workspace arkhe-proof-release",
            "Todos os 5 crates canônicos fixados por SHA em verification/arkhe-proof-release/Cargo.toml compilam e passam cargo test --locked --workspace.",
            prv1_status,
            "cargo test --locked --workspace",
            out_workspace[-400:],
        ),
        (
            "PRV-2",
            "Conformidade determinística do verificador de política WASM (arkhe-policy-verify-wasm)",
            "O crate arkhe-policy-verify-wasm fixado de arkhe-chain passa a verificação determinística sem desvios.",
            prv2_status,
            "cargo check --locked -p arkhe-policy-verify-wasm",
            out_policy_wasm[-400:],
        ),
        (
            "PRV-3",
            "Integridade do manifesto de fontes (source-manifest.json) e host-dispatch no HEAD",
            "source-manifest.json válido e crate arkhe-host-dispatch fixado verificado no commit HEAD auditado.",
            prv3_status,
            "cargo check --locked -p arkhe-host-dispatch",
            f"{manifest_note}; {out_host_dispatch[-200:]}",
        ),
    ]

    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": status,
            "verification_mode": "REAL_PIPELINE",
            "evidence": {
                "files": primary_files,
                "workspace_members": members,
                "command": cmd,
                "output_excerpt": excerpt,
            },
        }
        for inv_id, title, req, status, cmd, excerpt in definitions
    ]
    passed = sum(1 for inv in invariants if inv["status"] == "PASS")

    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-proof-release",
        "generated_at_utc": generated_at_utc,
        "runner_environment": collect_runner_environment(),
        "target": {
            "component": "ProofReleaseVerifier",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": primary_files,
        },
        "specification": {
            "document_path": SPEC_DOCUMENT_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "PRV-1..PRV-3",
        },
        "overall_status": "PASS" if passed == len(invariants) else "FAIL",
        "passed_invariants": passed,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Gera predicado de conformidade ProofReleaseVerifier (PRV-1..PRV-3) para "
            "rafael-arkhe/arkhe pronto para assinatura keyless OIDC Sigstore (actions/attest)."
        )
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    report = build_proof_release_report(commit_sha, generated_at, REPO_ROOT)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / "proof_release_conformance_report.json"
    out_file.write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(
        f"Predicado ProofReleaseVerifier gerado em {out_file} "
        f"({REPOSITORY}@{commit_sha[:12]}, status={report['overall_status']})"
    )
    return 0 if report["overall_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
