#!/usr/bin/env python3
"""Validador fail-closed de `docs/humanoid/spec.lock.json` em `rafael-arkhe/arkhe`."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCK_PATH = REPO_ROOT / "docs/humanoid/spec.lock.json"
DEFAULT_POINTER_PATH = REPO_ROOT / "docs/humanoid/architecture-spec-v1.md"
EXPECTED_SCHEMA_VERSION = "humanoid-spec-lock/v1"
EXPECTED_CANONICAL_REPO = "rafael-arkhe/arkhe-chain"
EXPECTED_CANONICAL_DOC = "docs/humanoid/architecture-spec-v1.md"
EXPECTED_DOCUMENT_SHA256 = "0c2f72ba8ab0a2bb4f6411d735a837280119d3f0c56f0cc54bbebd6bf39cc06d"
EXPECTED_AAE_SECTION_SHA256 = "a17bf900dbc3fa55be150254188b6d78f33a3043658f47ffb3bd9a04d81c7cc0"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def verify_spec_lock(
    lock_path: Path = DEFAULT_LOCK_PATH,
    pointer_path: Path = DEFAULT_POINTER_PATH,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    if not lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {lock_path}")
    try:
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ilegível ou inválido: {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser objeto JSON")
    if lock.get("schema_version") != EXPECTED_SCHEMA_VERSION:
        raise RuntimeError(f"FAIL_CLOSED: schema_version inválido: {lock.get('schema_version')!r}")
    if lock.get("canonical_repository") != EXPECTED_CANONICAL_REPO:
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_repository inválido: {lock.get('canonical_repository')!r}"
        )
    if lock.get("canonical_document_path") != EXPECTED_CANONICAL_DOC:
        raise RuntimeError(
            f"FAIL_CLOSED: canonical_document_path inválido: {lock.get('canonical_document_path')!r}"
        )

    doc_sha = lock.get("document_sha256")
    aae_sha = lock.get("aae_section_sha256")
    if not isinstance(doc_sha, str) or not HEX64_RE.match(doc_sha):
        raise RuntimeError(f"FAIL_CLOSED: document_sha256 malformado: {doc_sha!r}")
    if not isinstance(aae_sha, str) or not HEX64_RE.match(aae_sha):
        raise RuntimeError(f"FAIL_CLOSED: aae_section_sha256 malformado: {aae_sha!r}")

    expected_doc_sha = EXPECTED_DOCUMENT_SHA256
    expected_aae_sha = EXPECTED_AAE_SECTION_SHA256
    if manifest_path is not None:
        if not manifest_path.is_file():
            raise RuntimeError(f"FAIL_CLOSED: manifesto canônico ausente: {manifest_path}")
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        expected_doc_sha = manifest["document_sha256"]
        expected_aae_sha = manifest["sections"]["AAE-1..AAE-6"]["sha256"]

    if doc_sha != expected_doc_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em document_sha256 (lock={doc_sha}, esperado={expected_doc_sha})"
        )
    if aae_sha != expected_aae_sha:
        raise RuntimeError(
            f"FAIL_CLOSED: divergência em aae_section_sha256 (lock={aae_sha}, esperado={expected_aae_sha})"
        )

    if not pointer_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: ponteiro canônico ausente: {pointer_path}")
    pointer_text = pointer_path.read_text(encoding="utf-8")
    if 'status: "canonical-pointer"' not in pointer_text or "spec.lock.json" not in pointer_text:
        raise RuntimeError(
            f"FAIL_CLOSED: {pointer_path} deve ser um ponteiro canônico referenciando spec.lock.json"
        )
    return lock


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida docs/humanoid/spec.lock.json em modo fail-closed."
    )
    parser.add_argument("--spec-lock", type=Path, default=DEFAULT_LOCK_PATH)
    parser.add_argument("--pointer", type=Path, default=DEFAULT_POINTER_PATH)
    parser.add_argument("--manifest", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        lock = verify_spec_lock(args.spec_lock, args.pointer, args.manifest)
        print(
            f"OK: spec.lock.json verificado ({lock['canonical_repository']}/"
            f"{lock['canonical_document_path']} sha256={lock['document_sha256'][:12]})"
        )
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
