#!/usr/bin/env python3
"""Validador fail-closed de `docs/humanoid/spec.lock.json` em `rafael-arkhe/arkhe`."""

from __future__ import annotations

import argparse
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any, NoReturn

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
DEFAULT_LOCK_PATH = REPO_ROOT / "docs/humanoid/spec.lock.json"
DEFAULT_POINTER_PATH = REPO_ROOT / "docs/humanoid/architecture-spec-v1.md"
DEFAULT_USF_P7_CONTRACT_PATH = REPO_ROOT / "governance/usf-p7-contract.v1.json"
EXPECTED_SCHEMA_VERSION = "humanoid-spec-lock/v1"
EXPECTED_CANONICAL_REPO = "rafael-arkhe/arkhe-chain"
EXPECTED_CANONICAL_DOC = "docs/humanoid/architecture-spec-v1.md"
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ALLOWED_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "document_path",
        "document_sha256",
        "sections",
        "invariants",
        "release_blockers",
        "traceability_graph",
    }
)
ALLOWED_TRACEABILITY_ENTRY_KEYS: frozenset[str] = frozenset(
    {"crate", "test_file", "test_fn", "status"}
)
ALLOWED_SPEC_LOCK_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_version",
        "canonical_repository",
        "canonical_document_path",
        "canonical_manifest_path",
        "document_sha256",
        "aae_section_range",
        "aae_section_sha256",
    }
)


def _reject_non_finite_json_constant(token: str) -> NoReturn:
    """Rejeita em modo fail-closed constantes JSON não-finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida (AACA/F0.1): {token}")


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita em modo fail-closed chaves duplicadas (incluindo colisões pós-NFC)."""
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida (AACA/F0.1): {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def load_strict_json(raw: str) -> Any:
    """Parser JSON fail-closed (AACA/F0.1): rejeita NaN/Infinity e chaves duplicadas."""
    return json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_reject_duplicate_json_keys,
    )


def _validate_allowed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    context: str,
) -> None:
    """Enforça schema fechado (`additionalProperties: false`) em modo fail-closed."""
    unknown_keys = sorted(set(obj.keys()) - allowed_keys)
    if unknown_keys:
        raise RuntimeError(
            f"FAIL_CLOSED: chaves desconhecidas proibidas em {context} (AACA/F0.1): "
            + ", ".join(unknown_keys)
        )


def _load_expected_digests(
    manifest_path: Path | None = None,
    reference_lock_path: Path = DEFAULT_LOCK_PATH,
) -> tuple[str, str]:
    if manifest_path is not None:
        if not manifest_path.is_file():
            raise RuntimeError(f"FAIL_CLOSED: manifesto canônico ausente: {manifest_path}")
        try:
            manifest = load_strict_json(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"FAIL_CLOSED: manifesto canônico ilegível ou inválido: {exc}"
            ) from exc
        if not isinstance(manifest, dict):
            raise RuntimeError("FAIL_CLOSED: manifesto canônico deve ser objeto JSON")
        _validate_allowed_keys(manifest, ALLOWED_MANIFEST_KEYS, "manifesto canônico")
        graph = manifest.get("traceability_graph")
        if isinstance(graph, dict):
            for inv_id, entry in graph.items():
                if not isinstance(entry, dict):
                    raise RuntimeError(
                        f"FAIL_CLOSED: entrada de rastreabilidade inválida para {inv_id!r}"
                    )
                _validate_allowed_keys(
                    entry,
                    ALLOWED_TRACEABILITY_ENTRY_KEYS,
                    f"traceability_graph[{inv_id!r}]",
                )
        sections = manifest.get("sections")
        aae_meta = sections.get("AAE-1..AAE-6") if isinstance(sections, dict) else None
        expected_doc_sha = manifest.get("document_sha256")
        expected_aae_sha = aae_meta.get("sha256") if isinstance(aae_meta, dict) else None
    else:
        if not reference_lock_path.is_file():
            raise RuntimeError(
                f"FAIL_CLOSED: spec.lock.json versionado ausente: {reference_lock_path}"
            )
        try:
            ref_lock = load_strict_json(reference_lock_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"FAIL_CLOSED: spec.lock.json versionado ilegível ou inválido: {exc}"
            ) from exc
        if not isinstance(ref_lock, dict):
            raise RuntimeError("FAIL_CLOSED: spec.lock.json versionado deve ser objeto JSON")
        _validate_allowed_keys(ref_lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json versionado")
        expected_doc_sha = ref_lock.get("document_sha256")
        expected_aae_sha = ref_lock.get("aae_section_sha256")

    if not isinstance(expected_doc_sha, str) or HEX64_RE.fullmatch(expected_doc_sha) is None:
        raise RuntimeError(
            f"FAIL_CLOSED: document_sha256 esperado malformado: {expected_doc_sha!r}"
        )
    if not isinstance(expected_aae_sha, str) or HEX64_RE.fullmatch(expected_aae_sha) is None:
        raise RuntimeError(
            f"FAIL_CLOSED: aae_section_sha256 esperado malformado: {expected_aae_sha!r}"
        )
    return expected_doc_sha, expected_aae_sha


def verify_spec_lock(
    lock_path: Path = DEFAULT_LOCK_PATH,
    pointer_path: Path = DEFAULT_POINTER_PATH,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    if not lock_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ausente: {lock_path}")
    try:
        lock = load_strict_json(lock_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: spec.lock.json ilegível ou inválido: {exc}") from exc

    if not isinstance(lock, dict):
        raise RuntimeError("FAIL_CLOSED: spec.lock.json deve ser objeto JSON")
    _validate_allowed_keys(lock, ALLOWED_SPEC_LOCK_KEYS, "spec.lock.json")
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
    if not isinstance(doc_sha, str) or HEX64_RE.fullmatch(doc_sha) is None:
        raise RuntimeError(f"FAIL_CLOSED: document_sha256 malformado: {doc_sha!r}")
    if not isinstance(aae_sha, str) or HEX64_RE.fullmatch(aae_sha) is None:
        raise RuntimeError(f"FAIL_CLOSED: aae_section_sha256 malformado: {aae_sha!r}")

    expected_doc_sha, expected_aae_sha = _load_expected_digests(
        manifest_path=manifest_path,
        reference_lock_path=DEFAULT_LOCK_PATH,
    )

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


def verify_usf_p7_contract(contract_path: Path = DEFAULT_USF_P7_CONTRACT_PATH) -> None:
    """Valida o contrato USF P7 (`governance/usf-p7-contract.v1.json`) via `agi_validators`."""
    import agi_validators

    res = agi_validators.validate_usf_p7_contract_file(contract_path)
    if not res.ok:
        raise RuntimeError(f"FAIL_CLOSED ({res.code}): " + "; ".join(res.errors))


def verify_usf_p7_audit_bundle_file(audit_path: Path) -> None:
    """Valida um pacote de auditoria USF P7 exportado pela UI em modo fail-closed (AACA/F0.1)."""
    import agi_validators

    if not audit_path.is_file():
        raise RuntimeError(f"FAIL_CLOSED: pacote de auditoria USF P7 ausente: {audit_path}")
    try:
        payload = load_strict_json(audit_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"FAIL_CLOSED: JSON inválido no pacote USF P7: {exc}") from exc
    res = agi_validators.validate_usf_p7_audit_bundle(payload)
    if not res.ok:
        raise RuntimeError(f"FAIL_CLOSED ({res.code}): " + "; ".join(res.errors))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Valida docs/humanoid/spec.lock.json e contratos USF P7 em modo fail-closed."
    )
    parser.add_argument("--spec-lock", type=Path, default=DEFAULT_LOCK_PATH)
    parser.add_argument("--pointer", type=Path, default=DEFAULT_POINTER_PATH)
    parser.add_argument("--manifest", type=Path, default=None)
    parser.add_argument(
        "--usf-p7-contract",
        type=Path,
        default=None,
        help="Valida governance/usf-p7-contract.v1.json via agi_validators em modo fail-closed.",
    )
    parser.add_argument(
        "--usf-p7-audit",
        type=Path,
        default=None,
        help="Valida um pacote JSON de auditoria exportado pelo modo USF P7 Studio.",
    )
    args = parser.parse_args(argv)
    try:
        if args.usf_p7_contract is not None:
            verify_usf_p7_contract(args.usf_p7_contract)
            print(f"OK: contrato USF P7 verificado ({args.usf_p7_contract})")
        if args.usf_p7_audit is not None:
            verify_usf_p7_audit_bundle_file(args.usf_p7_audit)
            print(f"OK: pacote de auditoria USF P7 verificado ({args.usf_p7_audit})")
        if args.usf_p7_contract is None and args.usf_p7_audit is None:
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
