#!/usr/bin/env python3
"""Verificador CLI fail-closed do CBOM consolidado de transição PQC (corte 2028-01-01).

Audita o contrato fechado `governance/pqc-cbom.v1.json` (alinhado à política
`AOS-PQC-TRANSITION-POLICY-v0.1`) e rejeita em modo fail-closed:
1. Metadados ausentes, malformados, chaves desconhecidas (`additionalProperties: false`)
   ou JSON fora da disciplina estrita F0.1 (`NaN`, `Infinity`, chaves duplicadas/NFC).
2. Ausência de cobertura de qualquer um dos 5 repositórios conectados ou das 4 superfícies
   criptográficas obrigatórias.
3. Qualquer entrada de assinatura ou troca de chaves clássica isolada (`P-256`, `ED25519`,
   `RSA-2048`, `X25519`, `SECP256K1`) com `cutoff_date >= 2028-01-01` sem objeto
   `regulatory_exception` explícito e completo.
4. Inconsistência entre `migration_status` e `current_algorithm`, ou prazo vencido em
   relação a `--as-of`.
5. Novos usos de criptografia clássica isolada (`P-256`, `Ed25519`, `RSA-2048`, `X25519`)
   em arquivos varridos (`--scan-file`) sem entrada explícita e prazo no CBOM.

Usa exclusivamente a biblioteca padrão do Python 3.10+ e `tools/scripts/strict_json_f01.py`.
Compatível com `python3 -O` (sem `assert` nus em caminhos de validação).
"""

from __future__ import annotations

import argparse
import datetime
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from strict_json_f01 import StrictJsonError, dumps_strict_json, parse_strict_json  # noqa: E402

REPO_ROOT = SCRIPT_DIR.parents[1]
DEFAULT_CBOM_PATH = REPO_ROOT / "governance" / "pqc-cbom.v1.json"
DEFAULT_REPO_SLUG = "rafael-arkhe/arkhe"

POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
CONTRACT_ID = "ARKHE-PQC-CBOM-v1"
SCHEMA_VERSION = "1.0.0"
POLICY_CUTOFF_DATE_STR = "2028-01-01"
POLICY_CUTOFF_DATE = datetime.date(2028, 1, 1)

REQUIRED_REPOSITORIES: frozenset[str] = frozenset(
    {
        "rafael-arkhe/arkhe",
        "rafael-arkhe/arkhe-os",
        "rafael-arkhe/arkhe-chain",
        "rafael-arkhe/quadratic-agi",
        "rafael-arkhe/LMCache",
    }
)

REQUIRED_SURFACES: frozenset[str] = frozenset(
    {
        "vpn_network_p2p",
        "document_artifact_containment_p0_signing",
        "certificates_api_auth",
        "database_persistence",
    }
)

ALLOWED_STATUS_VALUES: frozenset[str] = frozenset({"SPECIFIED_DRAFT", "ACTIVE"})

ALLOWED_TARGET_PROFILES: frozenset[str] = frozenset(
    {
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
        "ML_KEM_1024",
        "X25519MLKEM768",
        "AES_256_GCM",
    }
)

ISOLATED_CLASSICAL_ALGORITHMS: frozenset[str] = frozenset(
    {
        "P-256",
        "ED25519",
        "RSA-2048",
        "X25519",
        "SECP256K1",
    }
)

CLASSICAL_SIGNING_ALGORITHMS: frozenset[str] = frozenset(
    {
        "P-256",
        "ED25519",
        "RSA-2048",
        "SECP256K1",
    }
)

ALLOWED_CURRENT_ALGORITHMS: frozenset[str] = ISOLATED_CLASSICAL_ALGORITHMS | ALLOWED_TARGET_PROFILES

ALLOWED_USAGE_KINDS: frozenset[str] = frozenset(
    {
        "signing",
        "key_exchange",
        "certificate_auth",
        "encryption_at_rest",
        "verify_legacy_only",
    }
)

ALLOWED_MIGRATION_STATUSES: frozenset[str] = frozenset(
    {
        "deprecated_in_transition",
        "migrated_hybrid",
        "migrated_pqc",
        "symmetric_quantum_resistant",
        "regulatory_exception",
    }
)

ROOT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "contract_id",
        "policy_id",
        "policy_reference",
        "status",
        "cutoff_date",
        "last_updated",
        "covered_repositories",
        "surfaces",
        "allowed_target_profiles",
        "isolated_classical_algorithms",
        "entries",
    }
)

SURFACE_REQUIRED_KEYS: frozenset[str] = frozenset({"label", "description"})

ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "repository",
        "surface",
        "component",
        "paths",
        "usage_kind",
        "current_algorithm",
        "target_profile",
        "migration_status",
        "cutoff_date",
        "owner",
        "regulatory_exception",
        "notes",
    }
)

REGULATORY_EXCEPTION_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "authority",
        "regulation_ref",
        "justification",
        "review_date",
    }
)

ENTRY_ID_RE = re.compile(r"\ACBOM-[A-Z0-9]+-[0-9]{3,}\Z", re.ASCII)
ISO_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z", re.ASCII)
MIN_JUSTIFICATION_LEN = 20

CLASSICAL_SOURCE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ED25519",
        re.compile(
            r"\b(?:ed25519[_-]dalek|Ed25519PrivateKey|Ed25519PublicKey|ed25519::SigningKey)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "P-256",
        re.compile(
            r"\b(?:p256::|SECP256R1|ec\.SECP256R1|P-256)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "RSA-2048",
        re.compile(
            r"\b(?:RSA-2048|RSA_2048|RsaPrivateKey|rsa::RsaPrivateKey)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "X25519",
        re.compile(
            r"\b(?:x25519[_-]dalek|X25519PrivateKey|X25519PublicKey|x25519::StaticSecret)\b",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed identificada na auditoria do CBOM PQC."""

    code: str
    location: str
    message: str


@dataclass(frozen=True)
class CbomValidationReport:
    """Relatório estruturado da verificação fail-closed de transição PQC."""

    ok: bool
    cbom_path: str
    policy_id: str
    cutoff_date: str
    as_of: str | None
    total_entries: int
    covered_repositories: list[str]
    covered_surfaces: list[str]
    scanned_files: list[str]
    violations: list[Violation]

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório para dicionário compatível com JSON."""
        return {
            "ok": self.ok,
            "cbom_path": self.cbom_path,
            "policy_id": self.policy_id,
            "cutoff_date": self.cutoff_date,
            "as_of": self.as_of,
            "total_entries": self.total_entries,
            "covered_repositories": list(self.covered_repositories),
            "covered_surfaces": list(self.covered_surfaces),
            "scanned_files": list(self.scanned_files),
            "violations": [asdict(v) for v in self.violations],
        }


def _parse_iso_date(raw: Any, location: str, violations: list[Violation]) -> datetime.date | None:
    if not isinstance(raw, str) or not ISO_DATE_RE.fullmatch(raw):
        violations.append(
            Violation(
                code="INVALID_DATE_FORMAT",
                location=location,
                message=f"Data ISO inválida (esperado YYYY-MM-DD): {raw!r}.",
            )
        )
        return None
    try:
        return datetime.date.fromisoformat(raw)
    except ValueError:
        violations.append(
            Violation(
                code="INVALID_DATE_FORMAT",
                location=location,
                message=f"Data de calendário inexistente: {raw!r}.",
            )
        )
        return None


def _check_closed_keys(
    obj: dict[str, Any],
    required_keys: frozenset[str],
    location: str,
    violations: list[Violation],
) -> bool:
    actual = set(obj.keys())
    missing = sorted(required_keys - actual)
    unknown = sorted(actual - required_keys)
    ok = True
    for key in missing:
        ok = False
        violations.append(
            Violation(
                code="MISSING_REQUIRED_FIELD",
                location=f"{location}.{key}",
                message=f"Campo obrigatório ausente: {key!r}.",
            )
        )
    for key in unknown:
        ok = False
        violations.append(
            Violation(
                code="UNKNOWN_FIELD_REJECTED",
                location=f"{location}.{key}",
                message=f"Campo desconhecido proibido por additionalProperties=false: {key!r}.",
            )
        )
    return ok


def _validate_non_empty_str(
    value: Any,
    location: str,
    violations: list[Violation],
    *,
    code: str = "MALFORMED_METADATA",
    min_len: int = 1,
) -> str | None:
    if not isinstance(value, str) or len(value.strip()) < min_len:
        violations.append(
            Violation(
                code=code,
                location=location,
                message=(
                    f"Esperada string não vazia (mínimo {min_len} caractere(s)); "
                    f"recebido {value!r}."
                ),
            )
        )
        return None
    return value.strip()


def _validate_regulatory_exception(
    raw: Any,
    location: str,
    violations: list[Violation],
) -> bool:
    if not isinstance(raw, dict):
        violations.append(
            Violation(
                code="MALFORMED_REGULATORY_EXCEPTION",
                location=location,
                message="regulatory_exception deve ser um objeto JSON fechado.",
            )
        )
        return False

    before = len(violations)
    _check_closed_keys(raw, REGULATORY_EXCEPTION_REQUIRED_KEYS, location, violations)
    _validate_non_empty_str(
        raw.get("authority"),
        f"{location}.authority",
        violations,
        code="MALFORMED_REGULATORY_EXCEPTION",
    )
    _validate_non_empty_str(
        raw.get("regulation_ref"),
        f"{location}.regulation_ref",
        violations,
        code="MALFORMED_REGULATORY_EXCEPTION",
    )
    _validate_non_empty_str(
        raw.get("justification"),
        f"{location}.justification",
        violations,
        code="MALFORMED_REGULATORY_EXCEPTION",
        min_len=MIN_JUSTIFICATION_LEN,
    )
    _parse_iso_date(raw.get("review_date"), f"{location}.review_date", violations)
    return len(violations) == before


def _path_matches_entry(rel_path: str, entry_paths: list[str]) -> bool:
    normalized = rel_path.strip().lstrip("./")
    for registered in entry_paths:
        reg_norm = registered.strip().lstrip("./").rstrip("/")
        if not reg_norm:
            continue
        if normalized == reg_norm or normalized.startswith(f"{reg_norm}/"):
            return True
    return False


def _scan_files_against_cbom(
    *,
    repo_slug: str,
    scan_root: Path,
    scan_files: list[str],
    registered_entries: list[dict[str, Any]],
    violations: list[Violation],
) -> list[str]:
    repo_entries = [
        entry
        for entry in registered_entries
        if entry.get("repository") == repo_slug and isinstance(entry.get("paths"), list)
    ]
    scanned: list[str] = []
    for raw_rel in scan_files:
        rel = raw_rel.strip().lstrip("./")
        scanned.append(rel)
        target = scan_root / rel
        if not target.is_file():
            violations.append(
                Violation(
                    code="SCAN_FILE_NOT_FOUND",
                    location=rel,
                    message=f"Arquivo indicado em --scan-file não encontrado: {target}.",
                )
            )
            continue
        try:
            content = target.read_text(encoding="utf-8", errors="ignore")
        except OSError as exc:
            violations.append(
                Violation(
                    code="SCAN_FILE_READ_ERROR",
                    location=rel,
                    message=f"Falha ao ler arquivo para auditoria PQC: {exc}.",
                )
            )
            continue

        detected_algos: list[str] = []
        for algo_name, pattern in CLASSICAL_SOURCE_PATTERNS:
            if pattern.search(content):
                detected_algos.append(algo_name)

        if not detected_algos:
            continue

        matching_entries = [
            entry
            for entry in repo_entries
            if _path_matches_entry(rel, [str(p) for p in entry["paths"]])
        ]
        if not matching_entries:
            violations.append(
                Violation(
                    code="UNREGISTERED_CLASSICAL_CRYPTO_USAGE",
                    location=rel,
                    message=(
                        f"Uso de criptografia clássica isolada ({', '.join(detected_algos)}) "
                        f"detectado em {rel!r} ({repo_slug}) sem entrada explícita e prazo no CBOM."
                    ),
                )
            )
    return scanned


def validate_cbom(
    cbom_path: Path,
    *,
    repo_slug: str = DEFAULT_REPO_SLUG,
    repo_root: Path = REPO_ROOT,
    verify_local_paths: bool = True,
    as_of: datetime.date | None = None,
    scan_root: Path | None = None,
    scan_files: list[str] | None = None,
) -> CbomValidationReport:
    """Executa validação fail-closed do CBOM PQC e varredura opcional de arquivos."""
    violations: list[Violation] = []
    as_of_str = as_of.isoformat() if as_of is not None else None

    try:
        raw_text = cbom_path.read_text(encoding="utf-8")
    except OSError as exc:
        violations.append(
            Violation(
                code="CBOM_READ_ERROR",
                location=str(cbom_path),
                message=f"Não foi possível ler o CBOM PQC: {exc}.",
            )
        )
        return CbomValidationReport(
            ok=False,
            cbom_path=str(cbom_path),
            policy_id=POLICY_ID,
            cutoff_date=POLICY_CUTOFF_DATE_STR,
            as_of=as_of_str,
            total_entries=0,
            covered_repositories=[],
            covered_surfaces=[],
            scanned_files=list(scan_files or []),
            violations=violations,
        )

    try:
        payload = parse_strict_json(raw_text)
    except (StrictJsonError, ValueError) as exc:
        violations.append(
            Violation(
                code="STRICT_JSON_ERROR",
                location=str(cbom_path),
                message=f"Falha no parser JSON estrito F0.1: {exc}.",
            )
        )
        return CbomValidationReport(
            ok=False,
            cbom_path=str(cbom_path),
            policy_id=POLICY_ID,
            cutoff_date=POLICY_CUTOFF_DATE_STR,
            as_of=as_of_str,
            total_entries=0,
            covered_repositories=[],
            covered_surfaces=[],
            scanned_files=list(scan_files or []),
            violations=violations,
        )

    if not isinstance(payload, dict):
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$",
                message="A raiz do CBOM PQC deve ser um objeto JSON.",
            )
        )
        return CbomValidationReport(
            ok=False,
            cbom_path=str(cbom_path),
            policy_id=POLICY_ID,
            cutoff_date=POLICY_CUTOFF_DATE_STR,
            as_of=as_of_str,
            total_entries=0,
            covered_repositories=[],
            covered_surfaces=[],
            scanned_files=list(scan_files or []),
            violations=violations,
        )

    _check_closed_keys(payload, ROOT_REQUIRED_KEYS, "$", violations)

    if payload.get("schema_version") != SCHEMA_VERSION:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.schema_version",
                message=f"schema_version deve ser {SCHEMA_VERSION!r}.",
            )
        )
    if payload.get("contract_id") != CONTRACT_ID:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.contract_id",
                message=f"contract_id deve ser {CONTRACT_ID!r}.",
            )
        )
    if payload.get("policy_id") != POLICY_ID:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.policy_id",
                message=f"policy_id deve ser {POLICY_ID!r}.",
            )
        )
    _validate_non_empty_str(payload.get("policy_reference"), "$.policy_reference", violations)
    if payload.get("status") not in ALLOWED_STATUS_VALUES:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.status",
                message=f"status inválido: {payload.get('status')!r}.",
            )
        )
    if payload.get("cutoff_date") != POLICY_CUTOFF_DATE_STR:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.cutoff_date",
                message=f"cutoff_date normativo deve ser {POLICY_CUTOFF_DATE_STR!r}.",
            )
        )
    _parse_iso_date(payload.get("last_updated"), "$.last_updated", violations)

    raw_repos = payload.get("covered_repositories")
    declared_repos: list[str] = []
    if not isinstance(raw_repos, list) or not all(isinstance(r, str) for r in raw_repos):
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.covered_repositories",
                message="covered_repositories deve ser uma lista de strings.",
            )
        )
    else:
        declared_repos = list(raw_repos)
        missing_repos = sorted(REQUIRED_REPOSITORIES - set(declared_repos))
        for repo in missing_repos:
            violations.append(
                Violation(
                    code="MISSING_COVERED_REPOSITORY",
                    location="$.covered_repositories",
                    message=f"Repositório conectado obrigatório ausente no CBOM: {repo}.",
                )
            )

    raw_surfaces = payload.get("surfaces")
    if not isinstance(raw_surfaces, dict):
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.surfaces",
                message="surfaces deve ser um objeto JSON fechado com as 4 superfícies.",
            )
        )
    else:
        _check_closed_keys(raw_surfaces, REQUIRED_SURFACES, "$.surfaces", violations)
        for surface_id, surface_meta in raw_surfaces.items():
            if not isinstance(surface_meta, dict):
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"$.surfaces.{surface_id}",
                        message="Definição de superfície deve ser um objeto JSON.",
                    )
                )
                continue
            _check_closed_keys(
                surface_meta,
                SURFACE_REQUIRED_KEYS,
                f"$.surfaces.{surface_id}",
                violations,
            )
            _validate_non_empty_str(
                surface_meta.get("label"), f"$.surfaces.{surface_id}.label", violations
            )
            _validate_non_empty_str(
                surface_meta.get("description"), f"$.surfaces.{surface_id}.description", violations
            )

    raw_targets = payload.get("allowed_target_profiles")
    if not isinstance(raw_targets, list) or set(raw_targets) != ALLOWED_TARGET_PROFILES:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.allowed_target_profiles",
                message="allowed_target_profiles diverge do conjunto normativo fechado.",
            )
        )

    raw_classical = payload.get("isolated_classical_algorithms")
    if not isinstance(raw_classical, list) or set(raw_classical) != ISOLATED_CLASSICAL_ALGORITHMS:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.isolated_classical_algorithms",
                message="isolated_classical_algorithms diverge do conjunto normativo fechado.",
            )
        )

    raw_entries = payload.get("entries")
    valid_entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    repos_with_entries: set[str] = set()
    surfaces_with_entries: set[str] = set()

    if not isinstance(raw_entries, list) or not raw_entries:
        violations.append(
            Violation(
                code="MALFORMED_METADATA",
                location="$.entries",
                message="entries deve ser uma lista não vazia de componentes criptográficos.",
            )
        )
    else:
        for idx, entry in enumerate(raw_entries):
            loc = f"$.entries[{idx}]"
            if not isinstance(entry, dict):
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=loc,
                        message="Cada entrada do CBOM deve ser um objeto JSON.",
                    )
                )
                continue

            _check_closed_keys(entry, ENTRY_REQUIRED_KEYS, loc, violations)

            entry_id = entry.get("id")
            if not isinstance(entry_id, str) or not ENTRY_ID_RE.fullmatch(entry_id):
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.id",
                        message=f"Identificador de entrada inválido: {entry_id!r}.",
                    )
                )
            elif entry_id in seen_ids:
                violations.append(
                    Violation(
                        code="DUPLICATE_ENTRY_ID",
                        location=f"{loc}.id",
                        message=f"Identificador de entrada duplicado no CBOM: {entry_id!r}.",
                    )
                )
            else:
                seen_ids.add(entry_id)

            entry_repo = entry.get("repository")
            if not isinstance(entry_repo, str) or entry_repo not in REQUIRED_REPOSITORIES:
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.repository",
                        message=f"Repositório fora da lista conectada: {entry_repo!r}.",
                    )
                )
            else:
                repos_with_entries.add(entry_repo)

            entry_surface = entry.get("surface")
            if not isinstance(entry_surface, str) or entry_surface not in REQUIRED_SURFACES:
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.surface",
                        message=f"Superfície fora do enum fechado: {entry_surface!r}.",
                    )
                )
            else:
                surfaces_with_entries.add(entry_surface)

            _validate_non_empty_str(entry.get("component"), f"{loc}.component", violations)
            _validate_non_empty_str(entry.get("owner"), f"{loc}.owner", violations)
            _validate_non_empty_str(entry.get("notes"), f"{loc}.notes", violations)

            paths = entry.get("paths")
            if (
                not isinstance(paths, list)
                or not paths
                or not all(isinstance(p, str) and p.strip() for p in paths)
            ):
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.paths",
                        message="paths deve ser uma lista não vazia de caminhos relativos.",
                    )
                )
            else:
                for p_idx, rel_p in enumerate(paths):
                    if rel_p.startswith("/") or ".." in Path(rel_p).parts:
                        violations.append(
                            Violation(
                                code="MALFORMED_METADATA",
                                location=f"{loc}.paths[{p_idx}]",
                                message=f"Caminho inválido/traversal proibido: {rel_p!r}.",
                            )
                        )
                    elif (
                        verify_local_paths
                        and entry_repo == DEFAULT_REPO_SLUG
                        and not (repo_root / rel_p).exists()
                    ):
                        violations.append(
                            Violation(
                                code="MISSING_LOCAL_CBOM_PATH",
                                location=f"{loc}.paths[{p_idx}]",
                                message=(
                                    f"Caminho local registrado em {entry_id} não existe no "
                                    f"repositório: {rel_p!r}."
                                ),
                            )
                        )

            usage_kind = entry.get("usage_kind")
            if usage_kind not in ALLOWED_USAGE_KINDS:
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.usage_kind",
                        message=f"usage_kind inválido: {usage_kind!r}.",
                    )
                )

            current_algo = entry.get("current_algorithm")
            if current_algo not in ALLOWED_CURRENT_ALGORITHMS:
                violations.append(
                    Violation(
                        code="UNKNOWN_CRYPTOGRAPHIC_PROFILE",
                        location=f"{loc}.current_algorithm",
                        message=f"current_algorithm fora do enum fechado: {current_algo!r}.",
                    )
                )

            target_profile = entry.get("target_profile")
            if target_profile not in ALLOWED_TARGET_PROFILES:
                violations.append(
                    Violation(
                        code="UNKNOWN_CRYPTOGRAPHIC_PROFILE",
                        location=f"{loc}.target_profile",
                        message=f"target_profile fora do enum fechado: {target_profile!r}.",
                    )
                )

            migration_status = entry.get("migration_status")
            if migration_status not in ALLOWED_MIGRATION_STATUSES:
                violations.append(
                    Violation(
                        code="MALFORMED_METADATA",
                        location=f"{loc}.migration_status",
                        message=f"migration_status inválido: {migration_status!r}.",
                    )
                )

            entry_cutoff = _parse_iso_date(
                entry.get("cutoff_date"), f"{loc}.cutoff_date", violations
            )

            reg_exc = entry.get("regulatory_exception")
            has_valid_reg_exc = False
            if reg_exc is not None:
                has_valid_reg_exc = _validate_regulatory_exception(
                    reg_exc, f"{loc}.regulatory_exception", violations
                )

            if migration_status == "regulatory_exception" and reg_exc is None:
                violations.append(
                    Violation(
                        code="MALFORMED_REGULATORY_EXCEPTION",
                        location=f"{loc}.regulatory_exception",
                        message=(
                            "migration_status='regulatory_exception' exige objeto "
                            "regulatory_exception não nulo."
                        ),
                    )
                )

            if current_algo in ISOLATED_CLASSICAL_ALGORITHMS and migration_status in {
                "migrated_hybrid",
                "migrated_pqc",
                "symmetric_quantum_resistant",
            }:
                violations.append(
                    Violation(
                        code="INCONSISTENT_MIGRATION_STATUS",
                        location=f"{loc}.migration_status",
                        message=(
                            f"Entrada {entry_id} declara current_algorithm clássico isolado "
                            f"{current_algo!r}, incompatível com migration_status={migration_status!r}."
                        ),
                    )
                )

            if entry_cutoff is not None and current_algo in ISOLATED_CLASSICAL_ALGORITHMS:
                if entry_cutoff >= POLICY_CUTOFF_DATE and not (
                    migration_status == "regulatory_exception" and has_valid_reg_exc
                ):
                    if current_algo in CLASSICAL_SIGNING_ALGORITHMS and usage_kind in {
                        "signing",
                        "certificate_auth",
                    }:
                        violations.append(
                            Violation(
                                code="CLASSICAL_SIGNING_CUTOFF_POST_2028_WITHOUT_REGULATORY_EXCEPTION",
                                location=f"{loc}.cutoff_date",
                                message=(
                                    f"Entrada {entry_id} ({current_algo}, {usage_kind}) possui "
                                    f"cutoff_date={entry_cutoff.isoformat()} >= {POLICY_CUTOFF_DATE_STR} "
                                    "sem justificativa regulatória externa explícita."
                                ),
                            )
                        )
                    else:
                        violations.append(
                            Violation(
                                code="CLASSICAL_KEX_CUTOFF_POST_2028_WITHOUT_REGULATORY_EXCEPTION",
                                location=f"{loc}.cutoff_date",
                                message=(
                                    f"Entrada {entry_id} ({current_algo}, {usage_kind}) possui "
                                    f"cutoff_date={entry_cutoff.isoformat()} >= {POLICY_CUTOFF_DATE_STR} "
                                    "sem justificativa regulatória externa explícita."
                                ),
                            )
                        )

                if (
                    as_of is not None
                    and as_of >= entry_cutoff
                    and not (migration_status == "regulatory_exception" and has_valid_reg_exc)
                ):
                    violations.append(
                        Violation(
                            code="EXPIRED_CLASSICAL_CUTOFF",
                            location=f"{loc}.cutoff_date",
                            message=(
                                f"Entrada {entry_id} ({current_algo}) excedeu o prazo "
                                f"cutoff_date={entry_cutoff.isoformat()} na data de avaliação "
                                f"{as_of.isoformat()} sem exceção regulatória externa."
                            ),
                        )
                    )

            valid_entries.append(entry)

    for missing_repo in sorted(REQUIRED_REPOSITORIES - repos_with_entries):
        violations.append(
            Violation(
                code="MISSING_COVERED_REPOSITORY",
                location="$.entries",
                message=f"Nenhuma entrada no CBOM cobre o repositório {missing_repo}.",
            )
        )
    for missing_surface in sorted(REQUIRED_SURFACES - surfaces_with_entries):
        violations.append(
            Violation(
                code="MISSING_REQUIRED_SURFACE",
                location="$.entries",
                message=f"Nenhuma entrada no CBOM cobre a superfície {missing_surface}.",
            )
        )

    scanned: list[str] = []
    if scan_files:
        scanned = _scan_files_against_cbom(
            repo_slug=repo_slug,
            scan_root=scan_root if scan_root is not None else repo_root,
            scan_files=scan_files,
            registered_entries=valid_entries,
            violations=violations,
        )

    return CbomValidationReport(
        ok=len(violations) == 0,
        cbom_path=str(cbom_path),
        policy_id=str(payload.get("policy_id", "")),
        cutoff_date=str(payload.get("cutoff_date", "")),
        as_of=as_of_str,
        total_entries=len(valid_entries),
        covered_repositories=sorted(repos_with_entries),
        covered_surfaces=sorted(surfaces_with_entries),
        scanned_files=scanned,
        violations=violations,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI fail-closed do CBOM consolidado de transição PQC "
            "(corte 2028-01-01, alinhado à política AOS-PQC-TRANSITION-POLICY-v0.1)."
        )
    )
    parser.add_argument(
        "--cbom",
        type=Path,
        default=DEFAULT_CBOM_PATH,
        help="Caminho do arquivo CBOM JSON (padrão: governance/pqc-cbom.v1.json).",
    )
    parser.add_argument(
        "--repo",
        default=DEFAULT_REPO_SLUG,
        help="Repositório alvo para varredura de arquivos (padrão: rafael-arkhe/arkhe).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Raiz do repositório local para conferência de caminhos.",
    )
    parser.add_argument(
        "--no-verify-local-paths",
        action="store_true",
        help="Desativa a checagem de existência em disco dos caminhos locais de arkhe.",
    )
    parser.add_argument(
        "--scan-root",
        type=Path,
        default=None,
        help="Diretório base para resolver caminhos passados em --scan-file.",
    )
    parser.add_argument(
        "--scan-file",
        action="append",
        default=[],
        help="Caminho relativo de arquivo a varrer contra uso clássico isolado sem entrada no CBOM.",
    )
    parser.add_argument(
        "--as-of",
        default=None,
        help="Data de avaliação ISO (YYYY-MM-DD) para verificar prazos vencidos.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="output_json",
        help="Emite relatório estruturado em JSON estrito na saída padrão.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI fail-closed."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    as_of_date: datetime.date | None = None
    if args.as_of is not None:
        date_errors: list[Violation] = []
        as_of_date = _parse_iso_date(args.as_of, "--as-of", date_errors)
        if date_errors:
            report = CbomValidationReport(
                ok=False,
                cbom_path=str(args.cbom),
                policy_id=POLICY_ID,
                cutoff_date=POLICY_CUTOFF_DATE_STR,
                as_of=args.as_of,
                total_entries=0,
                covered_repositories=[],
                covered_surfaces=[],
                scanned_files=list(args.scan_file),
                violations=date_errors,
            )
            if args.output_json:
                print(dumps_strict_json(report.to_dict(), indent=2, ensure_ascii=False))
            else:
                for violation in date_errors:
                    print(
                        f"ERRO [{violation.code}] ({violation.location}): {violation.message}",
                        file=sys.stderr,
                    )
            return 1

    report = validate_cbom(
        args.cbom,
        repo_slug=args.repo,
        repo_root=args.repo_root,
        verify_local_paths=not args.no_verify_local_paths,
        as_of=as_of_date,
        scan_root=args.scan_root,
        scan_files=list(args.scan_file),
    )

    if args.output_json:
        print(dumps_strict_json(report.to_dict(), indent=2, ensure_ascii=False))
    elif report.ok:
        print(
            f"ok: CBOM PQC válido ({report.total_entries} entradas, "
            f"{len(report.covered_repositories)} repositórios, "
            f"{len(report.covered_surfaces)} superfícies, corte {report.cutoff_date})."
        )
    else:
        for violation in report.violations:
            print(
                f"ERRO [{violation.code}] ({violation.location}): {violation.message}",
                file=sys.stderr,
            )
        print(
            f"FALHA: verificação fail-closed do CBOM PQC encontrou "
            f"{len(report.violations)} violação(ões).",
            file=sys.stderr,
        )

    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
