#!/usr/bin/env python3
"""Contrato e verificador automatizado do Assurance Case Graph (`INV-ARKHE-* -> Lean -> teste consumidor`).

Define o schema JSON canônico do grafo de rastreabilidade constitucional e o contrato
de validação bidirecional entre o catálogo `INV-ARKHE-01..18` (derivado de
`arkhe-chain/formal/constitutional_invariants.json`), módulos/teoremas Lean 4 em
`lean-llm-agi/` ou `lean-ethereum/` e testes executáveis em consumidores Rust/Python.

Usa exclusivamente a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

SCHEMA_VERSION = "assurance-case-graph-v1"
INVARIANT_ID_RE = re.compile(r"^INV-ARKHE-\d{2}$")
ALLOWED_LEAN_PREFIXES: tuple[str, ...] = ("lean-llm-agi/", "lean-ethereum/")
REQUIRED_NODE_FIELDS: tuple[str, ...] = (
    "invariant_id",
    "lean_module",
    "lean_theorem",
    "consumer_test",
    "residual_envelope",
)

# Catálogo canônico sincronizado com `arkhe-chain/formal/constitutional_invariants.json`
# (`INV-ARKHE-01` .. `INV-ARKHE-18`), usado quando `--catalog` não é fornecido em CI isolado.
CANONICAL_INVARIANT_IDS: tuple[str, ...] = tuple(f"INV-ARKHE-{idx:02d}" for idx in range(1, 19))

ASSURANCE_CASE_GRAPH_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://arkhe.local/schemas/assurance-case-graph.v1.json",
    "title": "Arkhe Assurance Case Graph",
    "description": (
        "Grafo de rastreabilidade fechado ligando cada invariante constitucional "
        "INV-ARKHE-* a um teorema Lean 4 provado (sem sorry) e a um teste consumidor executável."
    ),
    "type": "object",
    "required": ["schema_version", "nodes"],
    "additionalProperties": False,
    "properties": {
        "schema_version": {"const": SCHEMA_VERSION},
        "nodes": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": list(REQUIRED_NODE_FIELDS),
                "additionalProperties": False,
                "properties": {
                    "invariant_id": {
                        "type": "string",
                        "pattern": INVARIANT_ID_RE.pattern,
                    },
                    "lean_module": {
                        "type": "string",
                        "pattern": r"^(lean-llm-agi|lean-ethereum)/.+\.lean$",
                    },
                    "lean_theorem": {
                        "type": "string",
                        "minLength": 1,
                    },
                    "consumer_test": {
                        "type": "string",
                        "pattern": r"^.+\.(py|rs)::.+$",
                    },
                    "residual_envelope": {
                        "type": "string",
                        "minLength": 1,
                    },
                },
            },
        },
    },
}


@dataclass(frozen=True)
class AssuranceCaseNode:
    """Nó canônico do Assurance Case Graph para um invariante `INV-ARKHE-*`."""

    invariant_id: str
    lean_module: str
    lean_theorem: str
    consumer_test: str
    residual_envelope: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class GraphValidationResult:
    """Resultado determinístico da validação do Assurance Case Graph."""

    ok: bool
    errors: tuple[str, ...]
    checked_invariants: int
    checked_theorems: int
    checked_consumer_tests: int


class AssuranceCaseGraphValidator(Protocol):
    """Contrato de validação do Assurance Case Graph."""

    def validate(
        self,
        repo_root: Path,
        graph_payload: dict[str, Any],
        canonical_ids: tuple[str, ...],
    ) -> GraphValidationResult: ...


def load_canonical_invariant_ids(catalog_path: Path | None = None) -> tuple[str, ...]:
    """Deriva a lista ordenada de IDs `INV-ARKHE-*` a partir do catálogo canônico JSON.

    Quando `catalog_path` é informado, lê diretamente `invariants[*].id` de
    `constitutional_invariants.json` sem duplicar tabelas em Markdown. Quando omitido,
    utiliza o conjunto canônico fixado `INV-ARKHE-01..18`.
    """
    if catalog_path is None:
        return CANONICAL_INVARIANT_IDS

    if not catalog_path.is_file():
        raise ValueError(f"catálogo canônico de invariantes não encontrado: {catalog_path}")

    try:
        payload = json.loads(catalog_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON inválido no catálogo canônico {catalog_path}: {exc}") from exc

    invariants = payload.get("invariants")
    if not isinstance(invariants, list) or not invariants:
        raise ValueError(f"{catalog_path}: campo obrigatório `invariants` ausente ou vazio")

    ids: list[str] = []
    seen: set[str] = set()
    for idx, entry in enumerate(invariants):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise ValueError(f"{catalog_path}: entrada invariants[{idx}] sem campo string `id`")
        inv_id = entry["id"].strip()
        if not INVARIANT_ID_RE.match(inv_id):
            raise ValueError(f"{catalog_path}: ID de invariante inválido `{inv_id}`")
        if inv_id in seen:
            raise ValueError(f"{catalog_path}: ID de invariante duplicado `{inv_id}`")
        seen.add(inv_id)
        ids.append(inv_id)

    return tuple(ids)


def validate_graph_schema(
    graph_payload: dict[str, Any],
    canonical_ids: tuple[str, ...],
) -> tuple[list[AssuranceCaseNode], list[str]]:
    """Valida o contrato de schema JSON e o fechamento bidirecional contra o catálogo canônico."""
    errors: list[str] = []
    nodes: list[AssuranceCaseNode] = []

    if not isinstance(graph_payload, dict):
        return nodes, ["grafo inválido: raiz deve ser um objeto JSON"]

    if graph_payload.get("schema_version") != SCHEMA_VERSION:
        errors.append(
            f"schema_version inválido: esperado {SCHEMA_VERSION!r}, "
            f"obtido {graph_payload.get('schema_version')!r}"
        )

    raw_nodes = graph_payload.get("nodes")
    if not isinstance(raw_nodes, list) or not raw_nodes:
        errors.append("campo obrigatório `nodes` ausente ou vazio")
        return nodes, errors

    seen_ids: set[str] = set()
    for idx, raw in enumerate(raw_nodes):
        if not isinstance(raw, dict):
            errors.append(f"nodes[{idx}]: esperado objeto JSON")
            continue

        missing_fields = [f for f in REQUIRED_NODE_FIELDS if f not in raw]
        extra_fields = [f for f in raw if f not in REQUIRED_NODE_FIELDS]
        if missing_fields:
            errors.append(f"nodes[{idx}]: campos obrigatórios ausentes: {missing_fields}")
            continue
        if extra_fields:
            errors.append(f"nodes[{idx}]: campos extras não permitidos no schema: {extra_fields}")

        field_values: dict[str, str] = {}
        invalid_field = False
        for field_name in REQUIRED_NODE_FIELDS:
            val = raw.get(field_name)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"nodes[{idx}]: campo `{field_name}` deve ser string não vazia")
                invalid_field = True
            else:
                field_values[field_name] = val.strip()
        if invalid_field:
            continue

        inv_id = field_values["invariant_id"]
        if not INVARIANT_ID_RE.match(inv_id):
            errors.append(f"nodes[{idx}]: `invariant_id` inválido `{inv_id}`")
            continue
        if inv_id in seen_ids:
            errors.append(f"nodes[{idx}]: `invariant_id` duplicado no grafo: `{inv_id}`")
            continue
        seen_ids.add(inv_id)

        lean_module = field_values["lean_module"]
        if not lean_module.startswith(ALLOWED_LEAN_PREFIXES) or not lean_module.endswith(".lean"):
            errors.append(
                f"{inv_id}: `lean_module` inválido `{lean_module}` "
                f"(deve começar com {ALLOWED_LEAN_PREFIXES} e terminar em `.lean`)"
            )

        consumer_test = field_values["consumer_test"]
        if "::" not in consumer_test:
            errors.append(
                f"{inv_id}: `consumer_test` inválido `{consumer_test}` "
                "(esperado `<caminho_arquivo>::<simbolo_teste>`)"
            )

        nodes.append(
            AssuranceCaseNode(
                invariant_id=inv_id,
                lean_module=lean_module,
                lean_theorem=field_values["lean_theorem"],
                consumer_test=consumer_test,
                residual_envelope=field_values["residual_envelope"],
            )
        )

    canonical_set = set(canonical_ids)
    for inv_id in canonical_ids:
        if inv_id not in seen_ids:
            errors.append(
                f"fechamento bidirecional violado: invariante canônico sem vínculo no grafo: {inv_id}"
            )
    for inv_id in sorted(seen_ids - canonical_set):
        errors.append(
            f"fechamento bidirecional violado: nó órfão fora do catálogo canônico: {inv_id}"
        )

    return nodes, errors
