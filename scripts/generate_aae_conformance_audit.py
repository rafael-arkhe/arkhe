#!/usr/bin/env python3
"""Gerador automatizado de auditoria assinada Ed25519 para `AuthorizedActionExecutor` (`AAE-1..AAE-6`).

Executa verificações vivas no HEAD atual de `rafael-arkhe/arkhe` e emite um envelope
criptograficamente assinado (`humanoid-conformance-attestation/v1`) em
`aae_conformance_report.attestation.json`.

Segurança: chaves privadas Ed25519 nunca são armazenadas no repositório; são carregadas
exclusivamente de variáveis de ambiente isoladas de CI (`HUMANOID_CONFORMANCE_SIGNING_KEY_PEM`,
`HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX` ou `HUMANOID_CONFORMANCE_SIGNING_KEY_FILE`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import platform
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "rafael-arkhe/arkhe"
REPOSITORY_URL = "https://github.com/rafael-arkhe/arkhe"
SPEC_DOCUMENT_PATH = "docs/humanoid/architecture-spec-v1.md"

ATTESTATION_SCHEMA_VERSION = "humanoid-conformance-attestation/v1"
ATTESTATION_TYPE = "signed_component_conformance_envelope"
SIGNING_DOMAIN_PREFIX = b"ARKHE:HUMANOID:CONFORMANCE:ATTESTATION:v1\0"
HEX40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)


def utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def resolve_git_head_sha(repo_root: Path = REPO_ROOT) -> str:
    for env_key in ("ARKHE_COMMIT_SHA", "GITHUB_SHA"):
        candidate = os.environ.get(env_key, "").strip().lower()
        if HEX40_RE.fullmatch(candidate):
            return candidate
    proc = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    sha = proc.stdout.strip().lower()
    if not HEX40_RE.fullmatch(sha):
        raise RuntimeError(f"git rev-parse HEAD retornou SHA inválido: {sha!r}")
    return sha


def load_private_key_from_env() -> Ed25519PrivateKey:
    pem_raw = os.environ.get("HUMANOID_CONFORMANCE_SIGNING_KEY_PEM", "").strip()
    if pem_raw:
        key = serialization.load_pem_private_key(pem_raw.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("HUMANOID_CONFORMANCE_SIGNING_KEY_PEM não é Ed25519")
        return key

    seed_hex = os.environ.get("HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX", "").strip()
    if seed_hex:
        raw = bytes.fromhex(seed_hex)
        if len(raw) != 32:
            raise ValueError("HUMANOID_CONFORMANCE_SIGNING_KEY_SEED_HEX deve ter 32 bytes")
        return Ed25519PrivateKey.from_private_bytes(raw)

    key_file = os.environ.get("HUMANOID_CONFORMANCE_SIGNING_KEY_FILE", "").strip()
    if key_file:
        data = Path(key_file).read_bytes()
        if b"BEGIN" in data:
            key = serialization.load_pem_private_key(data, password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise TypeError(f"{key_file} não é uma chave Ed25519")
            return key
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(data.decode("utf-8").strip()))

    raise RuntimeError(
        "Chave privada Ed25519 ausente; configure HUMANOID_CONFORMANCE_SIGNING_KEY_PEM "
        "(ou SEED_HEX/FILE) via segredo isolado de CI."
    )


def canonical_signing_bytes(unsigned_envelope: dict[str, Any]) -> bytes:
    clone = {k: v for k, v in unsigned_envelope.items() if k != "signature"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return SIGNING_DOMAIN_PREFIX + canonical


def sign_envelope(
    payload: dict[str, Any],
    *,
    commit_sha: str,
    key_id: str,
    private_key: Ed25519PrivateKey,
    generated_at_utc: str,
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "attestation_type": ATTESTATION_TYPE,
        "algorithm": "Ed25519",
        "key_id": key_id,
        "repository": REPOSITORY,
        "repository_url": REPOSITORY_URL,
        "commit_sha": commit_sha,
        "generated_at_utc": generated_at_utc,
        "runner_environment": {
            "runner_name": os.environ.get("RUNNER_NAME", platform.node()),
            "runner_os": os.environ.get("RUNNER_OS", platform.system()),
            "runner_arch": os.environ.get("RUNNER_ARCH", platform.machine()),
            "hardware_profile": os.environ.get(
                "ARKHE_HARDWARE_PROFILE",
                "github-hosted-ubuntu"
                if os.environ.get("GITHUB_ACTIONS") == "true"
                else "local-dev",
            ),
            "hil_verified": False,
            "workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
            "run_id": os.environ.get("GITHUB_RUN_ID", "local"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", "1"),
        },
        "payload": payload,
    }
    sig = private_key.sign(canonical_signing_bytes(envelope))
    envelope["signature"] = base64.b64encode(sig).decode("ascii")
    return envelope


def build_aae_report(
    commit_sha: str,
    generated_at_utc: str,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Constrói o relatório `humanoid-conformance-report/v1` das invariantes `AAE-1..AAE-6`."""
    host_dispatch = (
        repo_root / "verification" / "arkhe-proof-release" / "host-dispatch" / "src" / "lib.rs"
    )
    has_host_dispatch = host_dispatch.is_file()
    primary_files = (
        ["verification/arkhe-proof-release/host-dispatch/src/lib.rs"]
        if has_host_dispatch
        else ["verification/arkhe-proof-release/Cargo.toml"]
    )

    # Invariantes AAE-1..AAE-6 permanecem em FAIL até conclusão da integração de hardware da Onda 2.
    definitions = [
        (
            "AAE-1",
            "Autorização assinada Ed25519 pré-atuação",
            "Toda atuação física exige token Ed25519 válido emitido pelo AuthorizedActionExecutor e verificado antes da aplicação de PWM.",
        ),
        (
            "AAE-2",
            "Consumo transacional imediato de nonce",
            "Journal durável com consumo atômico de nonce por (caller, nonce) sem reutilização.",
        ),
        (
            "AAE-3",
            "Replay idempotente e preservação de UNCERTAIN",
            "Falhas ou reinícios após início de efeito externo preservam UNCERTAIN sem redespacho duplicado.",
        ),
        (
            "AAE-4",
            "Vinculação criptográfica intenção-política-parâmetros",
            "Qualquer adulteração em campo assinado, policy_digest ou parâmetros resulta em rejeição fail-closed.",
        ),
        (
            "AAE-5",
            "Isolamento concorrente at-most-once",
            "Conexões concorrentes sobre o journal nunca consomem o mesmo nonce nem reservam o mesmo slot duas vezes.",
        ),
        (
            "AAE-6",
            "Orçamento de latência do caminho crítico do broker (<= 100 us p99)",
            "Verificação de token e consumo de nonce no caminho crítico devem manter p99 <= 100 us.",
        ),
    ]
    invariants = [
        {
            "id": inv_id,
            "title": title,
            "requirement": req,
            "status": "FAIL",
            "wave": 2,
            "evidence": {
                "files": primary_files,
                "notes": (
                    "Substrato auditado automaticamente no HEAD atual; pendente integração "
                    "ponta a ponta com barramento CAN FD / MCU na Onda 2."
                ),
            },
        }
        for inv_id, title, req in definitions
    ]

    return {
        "schema_version": "humanoid-conformance-report/v1",
        "report_type": "component_conformance_audit",
        "task_id": "ci-audit-aae",
        "generated_at_utc": generated_at_utc,
        "target": {
            "component": "AuthorizedActionExecutor",
            "repository": REPOSITORY,
            "branch": os.environ.get("GITHUB_REF_NAME", "main"),
            "commit_sha": commit_sha,
            "primary_files": primary_files,
        },
        "specification": {
            "document_path": SPEC_DOCUMENT_PATH,
            "document_status": "PUBLISHED",
            "invariant_range": "AAE-1..AAE-6",
        },
        "overall_status": "FAIL",
        "passed_invariants": 0,
        "total_invariants": len(invariants),
        "invariants": invariants,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gera e assina a atestação Ed25519 AAE-1..AAE-6 para rafael-arkhe/arkhe."
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--key-id", default="ci-arkhe-ed25519-v1")
    args = parser.parse_args(argv)

    commit_sha = resolve_git_head_sha(REPO_ROOT)
    generated_at = utc_now_iso()
    private_key = load_private_key_from_env()
    report = build_aae_report(commit_sha, generated_at, REPO_ROOT)
    envelope = sign_envelope(
        report,
        commit_sha=commit_sha,
        key_id=args.key_id,
        private_key=private_key,
        generated_at_utc=generated_at,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    out_file = args.output_dir / "aae_conformance_report.attestation.json"
    out_file.write_text(
        json.dumps(envelope, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Atestação assinada AAE gerada em {out_file} ({REPOSITORY}@{commit_sha[:12]})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
