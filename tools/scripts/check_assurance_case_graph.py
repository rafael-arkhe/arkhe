#!/usr/bin/env python3
"""Contrato e verificador automatizado do Assurance Case Graph (`INV-ARKHE-* -> Lean -> teste consumidor`).

Define o schema JSON canônico do grafo de rastreabilidade constitucional e o contrato
de validação bidirecional entre o catálogo `INV-ARKHE-01..18` (derivado de
`arkhe-chain/formal/constitutional_invariants.json`), módulos/teoremas Lean 4 em
`lean-llm-agi/` ou `lean-ethereum/` e testes executáveis em consumidores Rust/Python.

Usa exclusivamente a biblioteca padrão do Python 3.10+.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from strict_json_f01 import dumps_strict_json, parse_strict_json  # noqa: E402

SCHEMA_VERSION = "assurance-case-graph-v1"
ALLOWED_GRAPH_TOP_KEYS: frozenset[str] = frozenset({"schema_version", "nodes"})
INVARIANT_ID_RE = re.compile(r"\AINV-ARKHE-\d{2}\Z", re.ASCII)
FORBIDDEN_PLACEHOLDER_RE = re.compile(r"\b(TODO|TBD|FIXME|XXX|PLACEHOLDER)\b", re.IGNORECASE)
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
                        "pattern": r"^INV-ARKHE-\d{2}$",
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
        payload = parse_strict_json(catalog_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"JSON inválido no catálogo canônico {catalog_path}: {exc}") from exc

    if not isinstance(payload, dict):
        raise ValueError(f"{catalog_path}: raiz do catálogo canônico deve ser um objeto JSON")

    invariants = payload.get("invariants")
    if not isinstance(invariants, list) or not invariants:
        raise ValueError(f"{catalog_path}: campo obrigatório `invariants` ausente ou vazio")

    ids: list[str] = []
    seen: set[str] = set()
    for idx, entry in enumerate(invariants):
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            raise ValueError(f"{catalog_path}: entrada invariants[{idx}] sem campo string `id`")
        inv_id = entry["id"]
        if inv_id != inv_id.strip() or not INVARIANT_ID_RE.fullmatch(inv_id):
            raise ValueError(f"{catalog_path}: ID de invariante inválido {inv_id!r}")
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

    unknown_top_keys = sorted(set(graph_payload.keys()) - ALLOWED_GRAPH_TOP_KEYS)
    if unknown_top_keys:
        errors.append(f"chaves extras na raiz não permitidas no schema: {unknown_top_keys}")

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
            elif field_name == "invariant_id" and val != val.strip():
                errors.append(
                    f"nodes[{idx}]: `invariant_id` inválido {val!r} "
                    "(espaços ou quebras de linha nas bordas são proibidos)"
                )
                invalid_field = True
            else:
                ph = FORBIDDEN_PLACEHOLDER_RE.search(val)
                if ph is not None:
                    errors.append(
                        f"nodes[{idx}]: campo `{field_name}` contém placeholder proibido "
                        f"'{ph.group(0)}'"
                    )
                    invalid_field = True
                else:
                    field_values[field_name] = val if field_name == "invariant_id" else val.strip()
        if invalid_field:
            continue

        inv_id = field_values["invariant_id"]
        if not INVARIANT_ID_RE.fullmatch(inv_id):
            errors.append(f"nodes[{idx}]: `invariant_id` inválido {inv_id!r}")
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


# Grafo canônico fechado cobrindo integralmente INV-ARKHE-01..18 com teoremas reais
# em `lean-llm-agi/` e `lean-ethereum/` e testes executáveis em consumidores Rust/Python.
CANONICAL_ASSURANCE_CASE_NODES: tuple[AssuranceCaseNode, ...] = (
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-01",
        lean_module="lean-llm-agi/AGIKernel.lean",
        lean_theorem="validateStateC_sound",
        consumer_test="safe-core-monorepo/crates/arkhe-agi/tests/lean_invariant_gate.rs::lean_gate_validates_state_and_rejects_violations",
        residual_envelope=(
            "A compilação FFI/ABI e a integridade do binário compartilhado "
            "libllm__agi_AGIKernel.so (pin SHA-256) permanecem como premissas operacionais "
            "verificadas pelo carregador Rust."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-02",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="non_approved_blocks_chat_and_preserves_nonce",
        consumer_test="safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs::verdict_code_serde_roundtrip_all_canonical_codes",
        residual_envelope=(
            "A quantização conservadora de métricas contínuas para inteiros em ponto fixo "
            "(escala 1e6) e o mapeamento sem colisões de códigos uint8 são verificados na fronteira FFI."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-03",
        lean_module="lean-ethereum/AgievmSeams/SafetyPlane.lean",
        lean_theorem="SafetyPlane.stale_heartbeat_returns_rejected_indeterminate",
        consumer_test="tests/test_kernel_isolation_gateway.py::test_is_execution_allowed_fails_closed_without_gateway",
        residual_envelope=(
            "A disponibilidade do processo daemon/gateway e a detecção de timeout de transporte "
            "IPC/RPC permanecem no envelope operacional do hospedeiro."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-04",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="executeAction_approved_implies_single_chat_call",
        consumer_test="safe-core-monorepo/crates/arkhe-agent-vm/src/policy.rs::restrictive_policy_grants_no_capabilities",
        residual_envelope=(
            "O isolamento de sistema operacional (Landlock/seccomp/sandbox) para impedir "
            "autoridade ambiente fora do mediador de capacidades é uma premissa de execução."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-05",
        lean_module="lean-llm-agi/AcalTau.lean",
        lean_theorem="confirmado_requires_hardware_attested",
        consumer_test="tests/test_lean_soundness_ci.py::test_required_anti_vacuity_witnesses_pass_on_repository",
        residual_envelope=(
            "A cadeia de confiança do atestador de hardware/TEE e a autenticidade do digest "
            "de evidência não-nulo são premissas do ambiente de atestação."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-06",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="zero_evidence_digest_blocks_execution",
        consumer_test="safe-core-monorepo/crates/arkhe-safety-lease-core/src/lib.rs::golden_vectors_v2_match_canonical_encoding_and_verification",
        residual_envelope=(
            "A resistência a colisões de BLAKE3/SHA-256 e a codificação canônica determinística "
            "AKG-CBOR-v1 na serialização são assumidas como primitivas criptográficas."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-07",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="stale_nonce_blocks_execution",
        consumer_test="safe-core-monorepo/crates/arkhe-safety-lease-core/src/authority.rs::revocation_table_rejects_intra_epoch_sequence_rollback",
        residual_envelope=(
            "A durabilidade atômica em disco/SHM do marcador de sequência (high-water mark) "
            "entre reinicializações pertence ao envelope de armazenamento."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-08",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="high_s_signature_blocks_execution",
        consumer_test="safe-core-monorepo/crates/arkhe-safety-lease-core/src/authority.rs::provisional_token_rejects_unsigned_ditl_approval",
        residual_envelope=(
            "A segurança da chave privada do assinante (Ed25519/ECDSA/ML-DSA) e a integridade "
            "do verificador criptográfico de assinatura residem no TCB criptográfico."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-09",
        lean_module="lean-ethereum/AgievmSeams/ModelRegistry.lean",
        lean_theorem="ModelRegistry.resolve_preserves_id",
        consumer_test="safe-core-monorepo/crates/arkhe-agi-lean-bridge/src/lib.rs::sha256_mismatch_blocks_before_dlopen",
        residual_envelope=(
            "A imutabilidade do arquivo em disco entre a verificação SHA-256 e o carregamento "
            "efetivo (TOCTOU no sistema de arquivos) é mitigada pelo ambiente de implantação."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-10",
        lean_module="lean-ethereum/DistributedCommitProtocol.lean",
        lean_theorem="commit_soundness",
        consumer_test="safe-core-monorepo/crates/arkhe-safety-lease-core/src/lib.rs::rejects_epoch_regression_even_when_block_height_advances",
        residual_envelope=(
            "A monotonicidade do relógio lógico/época e a sincronização de relógio de parede "
            "(NTP/PTP) dentro da janela TTL permanecem como premissas de ambiente."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-11",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="tau_hipotese_blocks_execution",
        consumer_test="tests/test_agievm_seams_parity.py::TestAgievmSeamsParity::test_seams_parity_rejects_missing_tau_in_check_trust",
        residual_envelope=(
            "A separação institucional entre incentivos econômicos on-chain e a emissão do "
            "rótulo epistêmico τ é reforçada pela governança externa."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-12",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="tau_nao_encontrado_blocks_execution",
        consumer_test="tests/test_agievm_seams_parity.py::TestAgievmSeamsParity::test_seams_parity_rejects_missing_evidence_digest_in_check_trust",
        residual_envelope=(
            "A ausência de canais colaterais de remuneração fora do protocolo que condicionem "
            "vereditos de validadores é um pressuposto operacional de governança."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-13",
        lean_module="lean-llm-agi/AGIKernel.lean",
        lean_theorem="validateTransitionC_sound",
        consumer_test="safe-core-monorepo/crates/arkhe-agi/tests/lean_invariant_gate.rs::lean_gate_validates_causal_transition_and_envelopes",
        residual_envelope=(
            "A retenção persistente do registro de violações monotônicas e a reavaliação "
            "contextual da suficiência da evidência são responsabilidades do serviço de evidência."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-14",
        lean_module="lean-llm-agi/AGIKernel.lean",
        lean_theorem="validateRsiStepDeltaC_sound",
        consumer_test="tests/test_agi_validators.py::test_rsi_step_delta_fixtures",
        residual_envelope=(
            "A independência organizacional e de execução do verificador externo de checkpoints "
            "RSI frente ao processo gerador de reparos é uma premissa de implantação."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-15",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="updatePolicy_preserves_safety_invariant",
        consumer_test="tests/test_agievm_seams_parity.py::TestAgievmSeamsParity::test_lean_dynamic_rule_update_preserves_safety_invariant",
        residual_envelope=(
            "O bloqueio de mutações fora da banda (ex.: modificação direta de código-fonte ou "
            "bypass de governança em repositório) depende dos controles de CI e assinatura de commits."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-16",
        lean_module="lean-ethereum/AgievmSeams/ActionGate.lean",
        lean_theorem="m1_safety_veto_blocks_action_gate",
        consumer_test="tests/test_agi_validators.py::test_validate_state_accept_and_reject",
        residual_envelope=(
            "A ausência de caminhos de execução alternativos que invoquem atuadores sem passar "
            "pelo ActionGate/AgiInvariantGate é garantida pela topologia de rede e sandbox."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-17",
        lean_module="lean-llm-agi/AGIKernel.lean",
        lean_theorem="validatePerturbedStateC_sound",
        consumer_test="tests/test_agi_validators.py::test_validate_perturbed_state_envelope",
        residual_envelope=(
            "A fidelidade da estimativa empírica do raio de perturbação e da norma de pesos "
            "frente à distribuição real OOD permanece como limite estatístico do envelope operacional."
        ),
    ),
    AssuranceCaseNode(
        invariant_id="INV-ARKHE-18",
        lean_module="lean-llm-agi/AGIKernel.lean",
        lean_theorem="validateContractingStepC_sound",
        consumer_test="tests/test_agi_validators.py::test_validate_contracting_step",
        residual_envelope=(
            "A medição fiel da métrica de capacidade e a restrição física/de rede contra "
            "auto-replicação fora do controle do orquestrador permanecem no envelope operacional."
        ),
    ),
)

CANONICAL_ASSURANCE_CASE_GRAPH: dict[str, Any] = {
    "schema_version": SCHEMA_VERSION,
    "nodes": [node.to_dict() for node in CANONICAL_ASSURANCE_CASE_NODES],
}

FORBIDDEN_PROOF_TOKEN_RE = re.compile(r"\b(sorry|admit)\b")
NEXT_LEAN_DECL_RE = re.compile(
    r"\n(?=(?:(?:private|protected|noncomputable|unsafe|partial)\s+)*"
    r"(?:theorem|lemma|def|abbrev|structure|inductive|class|instance|axiom|example|end|namespace|section)\b)"
)


def strip_lean_comments_and_strings(source: str) -> str:
    """Remove comentários (`--`, `/- ... -/` aninhados) e literais string de código Lean 4."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if source[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if source[i] == '"':
                in_string = False
                out.append('""')
            elif source[i] == "\n":
                out.append("\n")
            i += 1
            continue

        if block_depth > 0:
            if source[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if source[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if source[i] == "\n":
                out.append("\n")
            i += 1
            continue

        if source[i : i + 2] == "--":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if source[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue

        if source[i] == '"':
            in_string = True
            i += 1
            continue

        out.append(source[i])
        i += 1

    return "".join(out)


def strip_rust_comments(source: str) -> str:
    """Remove comentários de linha (`//`) e de bloco (`/* ... */`) de código Rust."""
    no_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def verify_lean_theorem(lean_path: Path, theorem_name: str, invariant_id: str) -> list[str]:
    """Verifica existência real do teorema Lean 4 e ausência de `sorry`/`admit`."""
    errors: list[str] = []
    if not lean_path.is_file():
        return [f"{invariant_id}: módulo Lean não encontrado: {lean_path}"]

    cleaned = strip_lean_comments_and_strings(lean_path.read_text(encoding="utf-8"))
    decl_re = re.compile(
        rf"^\s*(?:(?:private|protected|noncomputable)\s+)*(?:theorem|lemma)\s+{re.escape(theorem_name)}\b",
        re.MULTILINE,
    )
    match = decl_re.search(cleaned)
    if match is None:
        errors.append(
            f"{invariant_id}: teorema Lean `{theorem_name}` não encontrado em {lean_path}"
        )
        return errors

    rest = cleaned[match.end() :]
    next_decl = NEXT_LEAN_DECL_RE.search(rest)
    block = (
        cleaned[match.start() : match.end() + next_decl.start()]
        if next_decl
        else cleaned[match.start() :]
    )

    bad_in_block = FORBIDDEN_PROOF_TOKEN_RE.search(block)
    if bad_in_block is not None:
        errors.append(
            f"{invariant_id}: teorema `{theorem_name}` em {lean_path} contém `{bad_in_block.group(1)}` proibido"
        )

    bad_in_module = FORBIDDEN_PROOF_TOKEN_RE.search(cleaned)
    if bad_in_module is not None and bad_in_block is None:
        errors.append(
            f"{invariant_id}: módulo Lean {lean_path} contém `{bad_in_module.group(1)}` proibido"
        )

    return errors


def _python_test_symbol_exists(test_path: Path, symbol_spec: str) -> bool:
    """Verifica via AST se a função/método de teste existe em um módulo Python."""
    tree = ast.parse(test_path.read_text(encoding="utf-8"), filename=str(test_path))
    parts = [part for part in symbol_spec.split("::") if part]
    if len(parts) == 2:
        class_name, func_name = parts
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == class_name:
                for item in node.body:
                    if (
                        isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
                        and item.name == func_name
                    ):
                        return True
        return False
    if len(parts) == 1:
        func_name = parts[0]
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
                return True
        return False
    return False


def _rust_test_symbol_exists(test_path: Path, symbol_spec: str) -> bool:
    """Verifica se a função de teste Rust existe no arquivo indicado."""
    func_name = symbol_spec.split("::")[-1].strip()
    if not func_name:
        return False
    cleaned = strip_rust_comments(test_path.read_text(encoding="utf-8"))
    fn_re = re.compile(rf"\b(?:async\s+)?fn\s+{re.escape(func_name)}\s*\(")
    return fn_re.search(cleaned) is not None


def verify_consumer_test(repo_root: Path, consumer_test: str, invariant_id: str) -> list[str]:
    """Verifica existência real do arquivo e símbolo do teste consumidor (Python ou Rust)."""
    if "::" not in consumer_test:
        return [
            f"{invariant_id}: `consumer_test` malformado `{consumer_test}` "
            "(esperado `<caminho>::<simbolo>`)"
        ]
    rel_path_str, symbol_spec = consumer_test.split("::", 1)
    test_path = repo_root / rel_path_str
    if not test_path.is_file():
        return [f"{invariant_id}: arquivo de teste consumidor não encontrado: {test_path}"]

    suffix = test_path.suffix.lower()
    if suffix == ".py":
        try:
            exists = _python_test_symbol_exists(test_path, symbol_spec)
        except SyntaxError as exc:
            return [f"{invariant_id}: erro de sintaxe Python em {test_path}: {exc}"]
    elif suffix == ".rs":
        exists = _rust_test_symbol_exists(test_path, symbol_spec)
    else:
        return [f"{invariant_id}: extensão de teste consumidor não suportada em {test_path}"]

    if not exists:
        return [
            f"{invariant_id}: símbolo de teste consumidor `{symbol_spec}` não encontrado em {test_path}"
        ]
    return []


class DefaultAssuranceCaseGraphValidator:
    """Implementação padrão do contrato `AssuranceCaseGraphValidator`."""

    def validate(
        self,
        repo_root: Path,
        graph_payload: dict[str, Any],
        canonical_ids: tuple[str, ...],
    ) -> GraphValidationResult:
        nodes, errors = validate_graph_schema(graph_payload, canonical_ids)

        checked_theorems = 0
        checked_tests = 0
        for node in nodes:
            lean_path = repo_root / node.lean_module
            thm_errors = verify_lean_theorem(lean_path, node.lean_theorem, node.invariant_id)
            errors.extend(thm_errors)
            if not thm_errors:
                checked_theorems += 1

            test_errors = verify_consumer_test(repo_root, node.consumer_test, node.invariant_id)
            errors.extend(test_errors)
            if not test_errors:
                checked_tests += 1

        return GraphValidationResult(
            ok=len(errors) == 0,
            errors=tuple(errors),
            checked_invariants=len(canonical_ids),
            checked_theorems=checked_theorems,
            checked_consumer_tests=checked_tests,
        )


def validate_assurance_case_graph(
    repo_root: Path,
    graph_payload: dict[str, Any] | None = None,
    catalog_path: Path | None = None,
) -> GraphValidationResult:
    """Executa a validação completa do Assurance Case Graph."""
    canonical_ids = load_canonical_invariant_ids(catalog_path)
    payload = CANONICAL_ASSURANCE_CASE_GRAPH if graph_payload is None else graph_payload
    validator = DefaultAssuranceCaseGraphValidator()
    return validator.validate(repo_root, payload, canonical_ids)


def main(argv: list[str] | None = None) -> int:
    default_repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica o fechamento bidirecional do Assurance Case Graph "
            "(INV-ARKHE-* -> teorema Lean 4 sem sorry -> teste consumidor executável)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_repo_root,
        help="Raiz do repositório `arkhe`.",
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        default=None,
        help="Caminho opcional para `constitutional_invariants.json` (derivação direta do catálogo).",
    )
    parser.add_argument(
        "--graph",
        type=Path,
        default=None,
        help="Caminho opcional para um arquivo JSON de grafo customizado (padrão: grafo canônico).",
    )
    parser.add_argument(
        "--emit-schema",
        action="store_true",
        help="Imprime o JSON Schema canônico do Assurance Case Graph e encerra.",
    )
    parser.add_argument(
        "--emit-graph",
        action="store_true",
        help="Imprime o Assurance Case Graph canônico em JSON e encerra.",
    )
    args = parser.parse_args(argv)

    if args.emit_schema:
        print(dumps_strict_json(ASSURANCE_CASE_GRAPH_SCHEMA, indent=2, ensure_ascii=False))
        return 0
    if args.emit_graph:
        print(dumps_strict_json(CANONICAL_ASSURANCE_CASE_GRAPH, indent=2, ensure_ascii=False))
        return 0

    graph_payload: dict[str, Any] | None = None
    if args.graph is not None:
        if not args.graph.is_file():
            print(f"::error::arquivo de grafo não encontrado: {args.graph}", file=sys.stderr)
            return 1
        try:
            graph_payload = parse_strict_json(args.graph.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, ValueError) as exc:
            print(f"::error::JSON inválido em {args.graph}: {exc}", file=sys.stderr)
            return 1

    try:
        result = validate_assurance_case_graph(
            repo_root=args.repo_root.resolve(),
            graph_payload=graph_payload,
            catalog_path=args.catalog,
        )
    except ValueError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if not result.ok:
        for err in result.errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"ok: Assurance Case Graph fechado — {result.checked_theorems}/{result.checked_invariants} "
        f"invariantes INV-ARKHE-* verificados (teoremas Lean sem sorry e "
        f"{result.checked_consumer_tests}/{result.checked_invariants} testes consumidores)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
