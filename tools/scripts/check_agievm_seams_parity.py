#!/usr/bin/env python3
"""Verifica paridade entre `lean-ethereum/AgievmSeams/` e o manifesto canônico gerado por `arkhe-chain`.

Valida:
1. Integridade do manifesto canônico `lean-ethereum/agievm_manifest.json` (sincronizado de
   `rafael-arkhe/arkhe-chain:contracts/agievm/abi/manifest.json`), incluindo `seams_sha256`
   e digest SHA-256 opcional/fixado via `--expected-manifest-sha256`.
2. Todos os construtores canônicos de `ReasonCodes.sol` listados em `seams.reason_codes`
   correspondem exatamente a `AgievmSeams/ReasonCodes.lean`, incluindo `REJECTED_UNREGISTERED_CLAIM`,
   os 7 códigos OpenAC+ G0, os 3 códigos Seam S6 e os códigos Seam S7/`G_FAIL`.
3. Todos os campos de `structure Answer` em `AgievmSeams/ChatModel.lean` correspondem
   exatamente a `seams.answer_fields` (`["read", "reply", "seed"]`, sem `model_id`).
4. A assinatura de `def replay` em `AgievmSeams/Replay.lean` permanece desacoplada de
   `SafetyPlane`, `ActionGate` e `GateStatus`.
5. O tipo legado `GateStatus`, o símbolo obsoleto `_preflightAndResolve` e citações de linha
   obsoletas (`ActionGate.sol:L858`, `L978`, `L1006`, `L1121`, `L1196`, `1021 linhas`) não existem.
6. `SafetyPlane.lean` modela `require_registered_claim` (`REJECTED_UNREGISTERED_CLAIM`)
   estritamente antes de `allowedModels`, conforme `seams.safety_plane_checks`, e preserva
   `window_action_count + 1` conforme `budget_consumption_mode` (`evaluateAction` ou `consumeActionBudget`).
7. `ActionGate.lean` modela OpenAC+ G0 etapa 0 (`verifyIdentityG0`) estritamente antes de
   `safetyPlane.evaluateAction` quando `open_ac_required || has_identity`, etapa 7
   (`consumeIdentityG0`) estritamente antes de `IChatModel.chat`, semântica high-s, Seam S6
   e teoremas fail-closed de precedência M1/G0/claim.
8. Quando `--arkhe-chain-dir` é fornecido, valida zero drift diretamente contra os contratos
   Solidity ao vivo (`ReasonCodes.sol`, `IChatModel.sol`, `SafetyPlane.sol`, `ActionGate.sol`)
   e contra os estados de refutação/veredito (`TaskState`, `EvaluationOutcome`,
   `AcceptanceCriteria.refutation_conditions`) de `experiment_contract.py`.
9. Valida estruturalmente (`BenchmarkAgnosticTransitionCheck` / `check_benchmark_agnostic_transitions`)
   que definições `def`/`match`/`if` fora de `private def sample*` e `example` não ramificam
   por identificadores ou literais de benchmark.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from strict_json_f01 import StrictJsonError, dumps_strict_json, parse_strict_json  # noqa: E402

INDUCTIVE_REASON_CODE_RE = re.compile(
    r"^\s*inductive\s+ReasonCode\s+where\b(.*?)(?:^\s*deriving\b|^\s*(?:def|theorem|lemma|structure|inductive|end)\b|\Z)",
    re.MULTILINE | re.DOTALL,
)
CONSTRUCTOR_RE = re.compile(r"^\s*\|\s*([A-Z][A-Z0-9_]*)\b", re.MULTILINE)

STRUCTURE_ANSWER_RE = re.compile(
    r"^\s*structure\s+Answer\s+where\b(.*?)(?:^\s*deriving\b|^\s*(?:def|theorem|lemma|structure|inductive|end)\b|\Z)",
    re.MULTILINE | re.DOTALL,
)
FIELD_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*:", re.MULTILINE)

REPLAY_DEF_RE = re.compile(
    r"^\s*def\s+replay\b(.*?):=",
    re.MULTILINE | re.DOTALL,
)
IMPORT_LINE_RE = re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)", re.MULTILINE)
LEGACY_GATE_STATUS_RE = re.compile(r"\bGateStatus\b")

SOL_REASON_CODE_RE = re.compile(
    r"bytes32\s+internal\s+constant\s+([A-Z][A-Z0-9_]*)\s*=\s*keccak256\(",
    re.MULTILINE,
)
SOL_ANSWER_STRUCT_RE = re.compile(
    r"struct\s+Answer\s*\{(.*?)\}",
    re.DOTALL,
)
SOL_STRUCT_FIELD_RE = re.compile(
    r"^\s*(?:bytes32|bytes|uint\d*|int\d*|address|bool|string)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*;",
    re.MULTILINE,
)
SOL_NON_DECISION_PREFIXES = ("PROOF_SCHEME_", "SCHEME_")
SOL_EVALUATE_ACTION_RE = re.compile(
    r"\bsafetyPlane\s*\)\s*\.evaluateAction\s*\(|\bsafetyPlane\.evaluateAction\s*\("
)
SOL_CHAT_CALL_RE = re.compile(r"\.chat\s*(?:\{[^}]*\}\s*)?\(")
SOL_INTERNAL_CALL_RE = re.compile(r"\b(_[A-Za-z0-9_]+)\s*\(")

DEFAULT_G0_REASON_CODES = (
    "REJECTED_MISSING_IDENTITY_PROOF",
    "REJECTED_INVALID_IDENTITY_PROOF",
    "REJECTED_IDENTITY_NULLIFIER_REPLAY",
    "REJECTED_IDENTITY_EXPIRED",
    "REJECTED_IDENTITY_REVOKED",
    "REJECTED_UNAUTHORIZED_ISSUER",
    "REJECTED_IDENTITY_POLICY_MISMATCH",
)
DEFAULT_CLAIM_REASON_CODES = ("REJECTED_UNREGISTERED_CLAIM",)

OBSOLETE_SYMBOLS = ("_preflightAndResolve",)
OBSOLETE_ACTION_GATE_CITATIONS = (
    "ActionGate.sol:L1121",
    "ActionGate.sol:L978",
    "ActionGate.sol:L1006",
    "ActionGate.sol:L1196",
    "ActionGate.sol:L858",
    "1021 linhas",
    "1021-line",
)
SEAMS_SCHEMA_VERSION = "agievm-seams-v1"
FORBIDDEN_ANSWER_FIELDS = ("model_id",)
FORBIDDEN_REPLAY_DEPS = ("SafetyPlane", "ActionGate", "GateStatus")

CRITICAL_QUORUM_MUTATIONS: tuple[tuple[str, str], ...] = (
    ("setActiveEnvelopeDigest", "RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST"),
    ("setAuthorizedAttendant", "RECOVERY_SET_AUTHORIZED_ATTENDANT"),
    ("stagePolicyEpoch", "RECOVERY_STAGE_POLICY_EPOCH"),
    ("activatePolicyEpoch", "RECOVERY_ACTIVATE_POLICY_EPOCH"),
    ("setModelAllowed", "RECOVERY_SET_MODEL_ALLOWED"),
    ("setHeartbeatRelayer", "RECOVERY_SET_HEARTBEAT_RELAYER"),
    ("setWindowConfig", "RECOVERY_SET_WINDOW_CONFIG"),
    ("setModelWindowBudget", "RECOVERY_SET_MODEL_WINDOW_BUDGET"),
    ("setDefaultMaxGas", "RECOVERY_SET_DEFAULT_MAX_GAS"),
    ("setModelMaxGas", "RECOVERY_SET_MODEL_MAX_GAS"),
    ("setStrictConsentRegistry", "RECOVERY_SET_STRICT_CONSENT_REGISTRY"),
    ("setProhibitedPiiScope", "RECOVERY_SET_PROHIBITED_PII_SCOPE"),
    ("registerConsentScope", "RECOVERY_REGISTER_CONSENT_SCOPE"),
)

STRICT_WARDEN_QUORUM_MUTATIONS: tuple[tuple[str, str], ...] = (
    ("grantConsentScope", "RECOVERY_SET_CONSENT_SCOPE"),
)

ALL_CRITICAL_GOVERNANCE_ACTIONS: tuple[str, ...] = (
    "setGuardianAi",
    "setAuthorizedGate",
    "setSignatureVerifier",
    "commitAtomicPolicyEpoch",
    "setHeartbeatConfig",
    "setActiveEnvelopeDigest",
    "setAuthorizedAttendant",
    "stagePolicyEpoch",
    "activatePolicyEpoch",
    "setModelAllowed",
    "setHeartbeatRelayer",
    "setWindowConfig",
    "setModelWindowBudget",
    "setDefaultMaxGas",
    "setModelMaxGas",
    "setStrictConsentRegistry",
    "setProhibitedPiiScope",
    "registerConsentScope",
    "grantConsentScope",
)

EXPERIMENT_CONTRACT_REL_PATH = Path("cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py")
REFUTATION_VERDICT_MAPPING: dict[str, tuple[str, ...]] = {
    "VALIDATED": ("APPROVED",),
    "FAILED": (
        "G_FAIL",
        "REJECTED_FALSIFIED_METRICS",
        "REJECTED_ABLATION_NOT_SIGNIFICANT",
        "REJECTED_POLICY_VIOLATION",
    ),
    "BLOCKED": (
        "SAFETY_VETO",
        "SAFETY_HOLD",
        "WARDEN_HOLD",
        "REJECTED_SAFETY_PLANE",
        "REJECTED_INSUFFICIENT_EVIDENCE",
        "REJECTED_MISSING_ABLATION_EVIDENCE",
    ),
    "INCONCLUSIVE": (
        "REJECTED_INDETERMINATE",
        "REJECTED_LOW_TRUST",
        "REJECTED_INSUFFICIENT_TRUST",
    ),
}


@dataclass(frozen=True)
class BenchmarkAgnosticTransitionCheck:
    """Contrato estrutural para garantir transições formais agnósticas a benchmarks.

    Define os padrões proibidos em definições de transição (`def`/`match`/`if`) e o
    escopo de exclusão explícito para fixtures de exemplo (`private def sample*` e `example`).
    """

    forbidden_identifier_patterns: tuple[re.Pattern[str], ...]
    forbidden_literal_patterns: tuple[re.Pattern[str], ...]
    branch_construct_patterns: tuple[re.Pattern[str], ...]
    excluded_declaration_patterns: tuple[re.Pattern[str], ...]

    @classmethod
    def default(cls) -> BenchmarkAgnosticTransitionCheck:
        """Retorna a especificação padrão para os módulos formais `AgievmSeams`."""
        return cls(
            forbidden_identifier_patterns=(
                re.compile(r"\bbenchmark_id\b"),
                re.compile(r"\bbenchmarkId\b"),
                re.compile(r"\bsuite_id\b"),
                re.compile(r"\bsuiteId\b"),
                re.compile(r"\bbenchmark_name\b"),
                re.compile(r"\bbenchmarkName\b"),
                re.compile(r"\bbenchmark_suite\b"),
                re.compile(r"\bbenchmarkSuite\b"),
                re.compile(r"\beval_benchmark\b"),
                re.compile(r"\bevalBenchmark\b"),
                re.compile(r"\btask_benchmark\b"),
                re.compile(r"\btaskBenchmark\b"),
            ),
            forbidden_literal_patterns=(
                re.compile(
                    r'"[^"]*\b(?:'
                    r"arc[-_]agi(?:[-_][0-9]+)?|"
                    r"swe[-_]bench(?:[-_a-z0-9]*)?|"
                    r"mmlu(?:[-_a-z0-9]*)?|"
                    r"gsm8k|"
                    r"human[-_]?eval|"
                    r"gpqa|"
                    r"big[-_]?bench|"
                    r"hellaswag|"
                    r"livebench|"
                    r"cognition[-_]bench|"
                    r"osworld|"
                    r"webarena|"
                    r"tau[-_]bench|"
                    r"math[-_]500|"
                    r"gaia"
                    r')\b[^"]*"',
                    re.IGNORECASE,
                ),
            ),
            branch_construct_patterns=(
                re.compile(r"\bif\b.*?\bthen\b", re.DOTALL),
                re.compile(r"\bmatch\b.*?\bwith\b", re.DOTALL),
            ),
            excluded_declaration_patterns=(
                re.compile(r"^private\s+def\s+sample[A-Za-z0-9_]*\b"),
                re.compile(r"^example\b"),
            ),
        )

    def is_excluded_declaration(self, declaration_block: str) -> bool:
        """Retorna `True` se a declaração pertencer ao escopo excluído de fixtures de exemplo."""
        header = declaration_block.lstrip()
        return any(
            pattern.search(header) is not None for pattern in self.excluded_declaration_patterns
        )


DEFAULT_BENCHMARK_AGNOSTIC_CHECK = BenchmarkAgnosticTransitionCheck.default()

TOP_LEVEL_DECL_START_RE = re.compile(
    r"^(private\s+def|def|abbrev|theorem|lemma|structure|inductive|example|end)\b(?:\s+([A-Za-z0-9_.']+))?",
    re.MULTILINE,
)


def _iter_lean_top_level_declarations(cleaned_source: str) -> list[tuple[str, str, str]]:
    """Segmenta declarações top-level de um módulo Lean 4 já sem comentários."""
    matches = list(TOP_LEVEL_DECL_START_RE.finditer(cleaned_source))
    declarations: list[tuple[str, str, str]] = []
    for idx, match in enumerate(matches):
        start = match.start()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned_source)
        kind = " ".join(match.group(1).split())
        name = match.group(2) or ""
        declarations.append((kind, name, cleaned_source[start:end]))
    return declarations


def check_benchmark_agnostic_transitions(
    lean_files: list[Path],
    spec: BenchmarkAgnosticTransitionCheck = DEFAULT_BENCHMARK_AGNOSTIC_CHECK,
) -> list[str]:
    """Valida estruturalmente que definições `def`/`match`/`if` não ramificam por benchmark.

    Inspeciona todas as definições `def` fora de blocos excluídos (`private def sample*`
    e `example`), bloqueando referências a identificadores de benchmark (`benchmark_id`,
    `suite_id`, etc.) ou literais de benchmark hardcoded em transições formais.
    """
    errors: list[str] = []
    for lean_file in lean_files:
        if not lean_file.is_file():
            continue
        cleaned = strip_lean_comments(lean_file.read_text(encoding="utf-8"))
        for kind, name, block in _iter_lean_top_level_declarations(cleaned):
            if spec.is_excluded_declaration(block):
                continue
            if kind not in ("def", "private def"):
                continue

            construct = "def"
            for branch_re in spec.branch_construct_patterns:
                if branch_re.search(block):
                    construct = "if" if "if" in branch_re.pattern else "match"
                    break

            for pattern in spec.forbidden_identifier_patterns:
                match = pattern.search(block)
                if match is not None:
                    errors.append(
                        f"{lean_file}: definição `{name}` ({construct}) viola "
                        f"BenchmarkAgnosticTransitionCheck ao referenciar identificador "
                        f"de benchmark `{match.group(0)}`"
                    )

            for pattern in spec.forbidden_literal_patterns:
                match = pattern.search(block)
                if match is not None:
                    errors.append(
                        f"{lean_file}: definição `{name}` ({construct}) viola "
                        f"BenchmarkAgnosticTransitionCheck ao ramificar/comparar "
                        f"por literal de benchmark `{match.group(0)}`"
                    )
    return errors


def strip_lean_comments(source: str) -> str:
    """Remove comentários de linha (`--`) e de bloco aninhados (`/- ... -/`) em Lean 4."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False

    while i < n:
        if in_string:
            if source[i] == "\\" and i + 1 < n:
                out.append(source[i : i + 2])
                i += 2
                continue
            if source[i] == '"':
                in_string = False
            out.append(source[i])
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
            out.append(source[i])
            i += 1
            continue

        out.append(source[i])
        i += 1

    return "".join(out)


def strip_solidity_comments(source: str) -> str:
    """Remove comentários de linha (`//`) e de bloco (`/* ... */`) em Solidity."""
    no_block = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"//[^\n]*", "", no_block)


def _extract_top_level_block(source: str, decl_pattern: str) -> str | None:
    """Extrai o bloco de uma declaração top-level em Lean até a próxima declaração ou comentário de seção."""
    match = re.search(decl_pattern, source, flags=re.MULTILINE)
    if not match:
        return None
    start = match.start()
    rest = source[match.end() :]
    next_decl = re.search(
        r"\n(?:/--|def |theorem |structure |inductive |abbrev |example |private |end |-- ===)",
        rest,
    )
    if next_decl:
        return source[start : match.end() + next_decl.start()]
    return source[start:]


def _extract_solidity_function_block(source: str, func_name: str) -> str | None:
    """Extrai o corpo de uma função Solidity delimitado por chaves balanceadas."""
    match = re.search(rf"\bfunction\s+{re.escape(func_name)}\b", source)
    if not match:
        return None
    brace_start = source.find("{", match.end())
    if brace_start == -1:
        return None
    depth = 0
    for idx in range(brace_start, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[match.start() : idx + 1]
    return None


def parse_reason_code_constructors(reason_codes_path: Path) -> list[str]:
    """Extrai a lista ordenada de construtores de `inductive ReasonCode`."""
    cleaned = strip_lean_comments(reason_codes_path.read_text(encoding="utf-8"))
    match = INDUCTIVE_REASON_CODE_RE.search(cleaned)
    if not match:
        raise ValueError(
            f"bloco `inductive ReasonCode where` não encontrado em {reason_codes_path}"
        )
    constructors = CONSTRUCTOR_RE.findall(match.group(1))
    if not constructors:
        raise ValueError(f"nenhum construtor encontrado em `ReasonCode` de {reason_codes_path}")
    return constructors


def parse_solidity_decision_reason_codes(reason_codes_sol_path: Path) -> list[str]:
    """Extrai os códigos de decisão canônicos de `ReasonCodes.sol` (excluindo `PROOF_SCHEME_*` e `SCHEME_*`)."""
    cleaned = strip_solidity_comments(reason_codes_sol_path.read_text(encoding="utf-8"))
    all_consts = SOL_REASON_CODE_RE.findall(cleaned)
    decision_codes = [name for name in all_consts if not name.startswith(SOL_NON_DECISION_PREFIXES)]
    if not decision_codes:
        raise ValueError(f"nenhum código de decisão encontrado em {reason_codes_sol_path}")
    return decision_codes


def parse_solidity_answer_fields(chat_model_sol_path: Path) -> list[str]:
    """Extrai a lista ordenada de campos de `struct Answer` em `IChatModel.sol`."""
    cleaned = strip_solidity_comments(chat_model_sol_path.read_text(encoding="utf-8"))
    match = SOL_ANSWER_STRUCT_RE.search(cleaned)
    if not match:
        raise ValueError(f"`struct Answer` não encontrada em {chat_model_sol_path}")
    fields = SOL_STRUCT_FIELD_RE.findall(match.group(1))
    if not fields:
        raise ValueError(f"nenhum campo encontrado em `struct Answer` de {chat_model_sol_path}")
    return fields


def parse_answer_fields(chat_model_path: Path) -> list[str]:
    """Extrai a lista ordenada de campos de `structure Answer`."""
    cleaned = strip_lean_comments(chat_model_path.read_text(encoding="utf-8"))
    match = STRUCTURE_ANSWER_RE.search(cleaned)
    if not match:
        raise ValueError(f"bloco `structure Answer where` não encontrado em {chat_model_path}")
    fields = FIELD_RE.findall(match.group(1))
    if not fields:
        raise ValueError(f"nenhum campo encontrado em `Answer` de {chat_model_path}")
    return fields


def parse_replay_signature(replay_path: Path) -> tuple[str, list[str]]:
    """Extrai a assinatura de `def replay` e a lista de imports de `Replay.lean`."""
    cleaned = strip_lean_comments(replay_path.read_text(encoding="utf-8"))
    match = REPLAY_DEF_RE.search(cleaned)
    if not match:
        raise ValueError(f"definição `def replay` não encontrada em {replay_path}")
    imports = IMPORT_LINE_RE.findall(cleaned)
    return match.group(1), imports


def _find_action_gate_safety_plane_pos(ag_clean: str, preflight_fn: str) -> int:
    """Retorna a posição da chamada `safetyPlane.evaluateAction` direta ou delegada via `_evaluateSafetyPlane`."""
    direct = SOL_EVALUATE_ACTION_RE.search(preflight_fn)
    if direct is not None:
        return direct.start()
    helper_call = re.search(r"\b_evaluateSafetyPlane\s*\(", preflight_fn)
    if helper_call is not None:
        helper_fn = _extract_solidity_function_block(ag_clean, "_evaluateSafetyPlane")
        if helper_fn is not None and SOL_EVALUATE_ACTION_RE.search(helper_fn) is not None:
            return helper_call.start()
    return -1


def _find_action_gate_chat_pos(ag_clean: str, preflight_fn: str) -> int:
    """Retorna a posição da chamada `IChatModel(...).chat(...)` direta ou delegada a um helper interno."""
    direct = SOL_CHAT_CALL_RE.search(preflight_fn)
    if direct is not None:
        return direct.start()
    for match in SOL_INTERNAL_CALL_RE.finditer(preflight_fn):
        helper_name = match.group(1)
        helper_fn = _extract_solidity_function_block(ag_clean, helper_name)
        if (
            helper_fn is not None
            and "IChatModel" in helper_fn
            and SOL_CHAT_CALL_RE.search(helper_fn) is not None
        ):
            return match.start()
    return -1


def _extract_str_enum_members(class_node: ast.ClassDef) -> dict[str, str]:
    """Extrai membros `{NOME: valor_str}` de uma classe `Enum` Python via AST."""
    members: dict[str, str] = {}
    for stmt in class_node.body:
        if isinstance(stmt, ast.Assign):
            if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        members[target.id] = stmt.value.value
        elif (
            isinstance(stmt, ast.AnnAssign)
            and isinstance(stmt.target, ast.Name)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            members[stmt.target.id] = stmt.value.value
    return members


def parse_experiment_contract_refutation_states(contract_path: Path) -> dict[str, object]:
    """Extrai via AST `TaskState`, `EvaluationOutcome`, `AcceptanceCriteria` e vereditos de `experiment_contract.py`."""
    source = contract_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=str(contract_path))
    except SyntaxError as exc:
        raise ValueError(f"{contract_path}: erro de sintaxe Python ao analisar AST: {exc}") from exc

    task_states: dict[str, str] | None = None
    evaluation_outcomes: dict[str, str] | None = None
    acceptance_criteria_fields: set[str] | None = None
    verdict_states_used: set[str] | None = None
    refutation_reasons_used: set[str] = set()

    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            if node.name == "TaskState":
                task_states = _extract_str_enum_members(node)
            elif node.name == "EvaluationOutcome":
                evaluation_outcomes = _extract_str_enum_members(node)
            elif node.name == "AcceptanceCriteria":
                acceptance_criteria_fields = {
                    stmt.target.id
                    for stmt in node.body
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                }
        elif isinstance(node, ast.FunctionDef) and node.name == "evaluate_task_completion":
            verdict_states_used = set()
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Attribute)
                    and isinstance(sub.value, ast.Name)
                    and sub.value.id == "TaskState"
                ):
                    verdict_states_used.add(sub.attr)
                elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    refutation_reasons_used.add(sub.value)

    if not task_states:
        raise ValueError(f"{contract_path}: enum `TaskState` ausente ou sem membros")
    if not evaluation_outcomes:
        raise ValueError(f"{contract_path}: enum `EvaluationOutcome` ausente ou sem membros")
    if acceptance_criteria_fields is None:
        raise ValueError(f"{contract_path}: classe `AcceptanceCriteria` não encontrada")
    if verdict_states_used is None:
        raise ValueError(f"{contract_path}: função `evaluate_task_completion` não encontrada")

    return {
        "task_states": task_states,
        "evaluation_outcomes": evaluation_outcomes,
        "acceptance_criteria_fields": acceptance_criteria_fields,
        "verdict_states_used": verdict_states_used,
        "refutation_reasons_used": refutation_reasons_used,
    }


def check_experiment_contract_refutation_parity(
    arkhe_chain_dir: Path,
    actual_lean_codes: list[str] | None = None,
) -> list[str]:
    """Valida a paridade dos estados de refutação entre `AgievmSeams` e `experiment_contract.py`."""
    errors: list[str] = []
    chain_dir = Path(arkhe_chain_dir)
    contract_path = chain_dir / EXPERIMENT_CONTRACT_REL_PATH
    if not contract_path.is_file():
        return [f"contrato Python de experimento ausente em --arkhe-chain-dir: {contract_path}"]

    try:
        extracted = parse_experiment_contract_refutation_states(contract_path)
    except ValueError as exc:
        return [str(exc)]

    if actual_lean_codes is not None:
        lean_code_set = set(actual_lean_codes)
    else:
        default_rc_lean = (
            Path(__file__).resolve().parents[2]
            / "lean-ethereum"
            / "AgievmSeams"
            / "ReasonCodes.lean"
        )
        try:
            lean_code_set = set(parse_reason_code_constructors(default_rc_lean))
        except (OSError, ValueError) as exc:
            return [str(exc)]

    task_states = extracted["task_states"]
    evaluation_outcomes = extracted["evaluation_outcomes"]
    acceptance_criteria_fields = extracted["acceptance_criteria_fields"]
    verdict_states_used = extracted["verdict_states_used"]
    refutation_reasons_used = extracted["refutation_reasons_used"]
    assert isinstance(task_states, dict)
    assert isinstance(evaluation_outcomes, dict)
    assert isinstance(acceptance_criteria_fields, set)
    assert isinstance(verdict_states_used, set)
    assert isinstance(refutation_reasons_used, set)

    for task_state, mapped_lean_codes in REFUTATION_VERDICT_MAPPING.items():
        if task_state not in task_states:
            errors.append(
                f"{contract_path}: estado canônico de refutação/veredito ausente em `TaskState`: {task_state}"
            )
        elif task_states[task_state] != task_state:
            errors.append(
                f"{contract_path}: valor de `TaskState.{task_state}` diverge do nome canônico "
                f"(atual={task_states[task_state]!r})"
            )

        if task_state not in verdict_states_used:
            errors.append(
                f"{contract_path}: `evaluate_task_completion` não referencia `TaskState.{task_state}`"
            )

        for lean_code in mapped_lean_codes:
            if lean_code not in lean_code_set:
                errors.append(
                    f"AgievmSeams/ReasonCodes.lean: construtor `{lean_code}` mapeado para "
                    f"`TaskState.{task_state}` ausente"
                )

    if "refutation_conditions" not in acceptance_criteria_fields:
        errors.append(
            f"{contract_path}: campo obrigatório `refutation_conditions` ausente em `AcceptanceCriteria`"
        )

    for outcome in ("PASS", "FAIL", "INCONCLUSIVE"):
        if outcome not in evaluation_outcomes:
            errors.append(
                f"{contract_path}: desfecho canônico ausente em `EvaluationOutcome`: {outcome}"
            )

    if "criteria_refuted" not in refutation_reasons_used:
        errors.append(
            f"{contract_path}: `evaluate_task_completion` não emite razão de refutação `criteria_refuted`"
        )

    return errors


def check_live_arkhe_chain_parity(
    arkhe_chain_dir: Path,
    seams: dict[str, object],
    actual_lean_codes: list[str],
    action_gate_lean_path: Path | None = None,
) -> list[str]:
    """Valida zero drift contra os contratos Solidity canônicos em `arkhe-chain`."""
    errors: list[str] = []

    sources = seams.get("sources") if isinstance(seams.get("sources"), dict) else {}

    def _source_path(key: str, default: str) -> Path:
        entry = sources.get(key) if isinstance(sources, dict) else None
        if isinstance(entry, dict) and isinstance(entry.get("path"), str):
            return arkhe_chain_dir / entry["path"]
        return arkhe_chain_dir / default

    rc_sol = _source_path("ReasonCodes.sol", "contracts/agievm/src/ReasonCodes.sol")
    cm_sol = _source_path("IChatModel.sol", "contracts/agievm/src/IChatModel.sol")
    sp_sol = _source_path("SafetyPlane.sol", "contracts/agievm/src/SafetyPlane.sol")
    ag_sol = _source_path("ActionGate.sol", "contracts/agievm/src/ActionGate.sol")
    mr_sol = _source_path("ModelRegistry.sol", "contracts/agievm/src/ModelRegistry.sol")
    if mr_sol.is_file():
        mr_sol_text = mr_sol.read_text(encoding="utf-8")
        for required_symbol in (
            "archExpressivityDigest",
            "InvalidArchExpressivityDigest",
            "ModelExpressivityBound",
            "bindModelExpressivity",
            "modelArchExpressivityDigest",
        ):
            if required_symbol not in mr_sol_text:
                errors.append(
                    f"{mr_sol}: símbolo obrigatório `{required_symbol}` ausente em `ModelRegistry.sol` "
                    "(compromisso imutável de expressividade arquitetural)"
                )

    # Validação bloqueante de paridade dos digests SHA-256 registrados em `seams.sources`.
    for source_key, sol_path in (
        ("SafetyPlane.sol", sp_sol),
        ("ActionGate.sol", ag_sol),
        ("ReasonCodes.sol", rc_sol),
        ("IChatModel.sol", cm_sol),
    ):
        entry = sources.get(source_key) if isinstance(sources, dict) else None
        recorded_sha = entry.get("sha256") if isinstance(entry, dict) else None
        if not isinstance(recorded_sha, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", recorded_sha.strip()
        ):
            errors.append(f"manifesto `seams.sources[{source_key!r}].sha256` ausente ou inválido")
        elif sol_path.is_file():
            actual_sha = hashlib.sha256(sol_path.read_bytes()).hexdigest()
            expected_sha = recorded_sha.strip().lower()
            if actual_sha != expected_sha:
                errors.append(
                    f"{sol_path}: digest SHA-256 diverge de `seams.sources[{source_key!r}].sha256` "
                    f"(atual={actual_sha}, manifesto={expected_sha})"
                )

    expected_codes = list(seams.get("reason_codes", []))
    expected_answer_fields = list(seams.get("answer_fields", []))

    if not rc_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {rc_sol}")
    else:
        try:
            sol_codes = parse_solidity_decision_reason_codes(rc_sol)
            sol_set = set(sol_codes)
            manifest_set = set(expected_codes)
            lean_set = set(actual_lean_codes)

            for code in sol_codes:
                if code not in manifest_set:
                    errors.append(
                        f"{rc_sol}: código Solidity ausente no manifesto canônico: {code}"
                    )
                if code not in lean_set:
                    errors.append(
                        f"{rc_sol}: código Solidity ausente em AgievmSeams/ReasonCodes.lean: {code}"
                    )

            for code in expected_codes:
                if code not in sol_set:
                    errors.append(
                        f"{rc_sol}: código do manifesto ausente em ReasonCodes.sol: {code}"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    if not cm_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {cm_sol}")
    else:
        try:
            sol_fields = parse_solidity_answer_fields(cm_sol)
            if sol_fields != expected_answer_fields:
                errors.append(
                    f"{cm_sol}: campos de `struct Answer` divergem do manifesto "
                    f"(solidity={sol_fields}, manifesto={expected_answer_fields})"
                )
        except ValueError as exc:
            errors.append(str(exc))

    if not sp_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {sp_sol}")
    else:
        sp_clean = strip_solidity_comments(sp_sol.read_text(encoding="utf-8"))
        is_allowed_fn = _extract_solidity_function_block(sp_clean, "isActionAllowed")
        if is_allowed_fn is None:
            errors.append(f"{sp_sol}: função `isActionAllowed` não encontrada")
        else:
            effective_is_allowed = is_allowed_fn
            if "requireRegisteredClaim" not in effective_is_allowed and re.search(
                r"\b_isActionAllowed\s*\(", is_allowed_fn
            ):
                delegated_is_allowed = _extract_solidity_function_block(
                    sp_clean, "_isActionAllowed"
                )
                if delegated_is_allowed is not None:
                    effective_is_allowed = delegated_is_allowed

            claim_pos = effective_is_allowed.find("requireRegisteredClaim")
            claim_code_pos = effective_is_allowed.find("REJECTED_UNREGISTERED_CLAIM")
            allowed_models_pos = effective_is_allowed.find("allowedModels[modelId]")
            if claim_pos == -1 or claim_code_pos == -1:
                errors.append(
                    f"{sp_sol}: `isActionAllowed` deve impor `requireRegisteredClaim` com `REJECTED_UNREGISTERED_CLAIM`"
                )
            elif allowed_models_pos != -1 and claim_pos > allowed_models_pos:
                errors.append(
                    f"{sp_sol}: `requireRegisteredClaim` deve preceder `allowedModels[modelId]` em `isActionAllowed`"
                )

        eval_fn = _extract_solidity_function_block(sp_clean, "evaluateAction") or ""
        consume_fn = _extract_solidity_function_block(sp_clean, "consumeActionBudget") or ""
        if "windowActionCount" not in eval_fn and "windowActionCount" not in consume_fn:
            errors.append(
                f"{sp_sol}: incremento de `windowActionCount` ausente tanto em `evaluateAction` quanto em `consumeActionBudget`"
            )

        containment_fn = _extract_solidity_function_block(sp_clean, "canPerformContainment")
        if containment_fn is None:
            errors.append(
                f"{sp_sol}: função L7 `canPerformContainment` não encontrada em `SafetyPlane.sol`"
            )
        else:
            for required_token in (
                "isWarden",
                "EXECUTION_AND_MODEL",
                "PROPOSAL_AND_ATTENDANT",
                "CONSENT_COMPLIANCE",
            ):
                if required_token not in containment_fn:
                    errors.append(
                        f"{sp_sol}: `canPerformContainment` deve referenciar `{required_token}`"
                    )

        authorize_fn = _extract_solidity_function_block(sp_clean, "_authorizeAdminOrQuorum")
        if authorize_fn is None:
            errors.append(
                f"{sp_sol}: função L7 `_authorizeAdminOrQuorum` não encontrada em `SafetyPlane.sol`"
            )
        else:
            for required_token in (
                "triumvirateConfigured",
                "_checkAdmin",
                "_checkWarden",
                "_consumeRecoveryQuorum",
            ):
                if required_token not in authorize_fn:
                    errors.append(
                        f"{sp_sol}: `_authorizeAdminOrQuorum` deve referenciar `{required_token}`"
                    )

        for fn_name, recovery_const in CRITICAL_QUORUM_MUTATIONS:
            if not re.search(
                rf"\bbytes32\s+public\s+constant\s+{re.escape(recovery_const)}\s*=",
                sp_clean,
            ):
                errors.append(
                    f"{sp_sol}: constante de quórum `{recovery_const}` ausente em `SafetyPlane.sol`"
                )
            fn_block = _extract_solidity_function_block(sp_clean, fn_name)
            if fn_block is None:
                errors.append(
                    f"{sp_sol}: mutação crítica `{fn_name}` não encontrada em `SafetyPlane.sol`"
                )
            else:
                fn_header = fn_block.split("{", 1)[0]
                if re.search(r"\bonlyAdmin\b", fn_header):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` não pode usar `onlyAdmin`; "
                        f"deve invocar `_authorizeAdminOrQuorum({recovery_const}, ...)`"
                    )
                if not re.search(
                    rf"\b_authorizeAdminOrQuorum\s*\(\s*{re.escape(recovery_const)}\b",
                    fn_block,
                ):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` deve invocar "
                        f"`_authorizeAdminOrQuorum({recovery_const}, ...)` (quórum 2-de-3 pós-bootstrap)"
                    )

        for fn_name, recovery_const in STRICT_WARDEN_QUORUM_MUTATIONS:
            if not re.search(
                rf"\bbytes32\s+public\s+constant\s+{re.escape(recovery_const)}\s*=",
                sp_clean,
            ):
                errors.append(
                    f"{sp_sol}: constante de quórum estrito `{recovery_const}` ausente em `SafetyPlane.sol`"
                )
            fn_block = _extract_solidity_function_block(sp_clean, fn_name)
            if fn_block is None:
                errors.append(
                    f"{sp_sol}: mutação crítica de quórum estrito `{fn_name}` não encontrada em `SafetyPlane.sol`"
                )
            else:
                fn_header = fn_block.split("{", 1)[0]
                if re.search(r"\bonlyAdmin\b", fn_header):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` não pode usar `onlyAdmin`; "
                        f"deve exigir `onlyWarden` + `_consumeRecoveryQuorum({recovery_const}, ...)`"
                    )
                if not re.search(r"\bonlyWarden\b", fn_header):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` deve exigir modificador `onlyWarden`"
                    )
                if re.search(r"\b_authorizeAdminOrQuorum\b", fn_block):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` não pode enfraquecer para `_authorizeAdminOrQuorum`; "
                        f"deve invocar `_consumeRecoveryQuorum({recovery_const}, ...)`"
                    )
                if not re.search(
                    rf"\b_consumeRecoveryQuorum\s*\(\s*{re.escape(recovery_const)}\b",
                    fn_block,
                ):
                    errors.append(
                        f"{sp_sol}: mutação crítica `{fn_name}` deve invocar "
                        f"`_consumeRecoveryQuorum({recovery_const}, ...)` (quórum estrito 2-de-3)"
                    )

    if not ag_sol.is_file():
        errors.append(f"contrato Solidity ausente em --arkhe-chain-dir: {ag_sol}")
    else:
        ag_clean = strip_solidity_comments(ag_sol.read_text(encoding="utf-8"))
        preflight_fn = _extract_solidity_function_block(ag_clean, "_preflightAndExecute")
        if preflight_fn is None:
            errors.append(f"{ag_sol}: função `_preflightAndExecute` não encontrada")
        else:
            g0_pos = preflight_fn.find("_verifyIdentityG0")
            eval_pos = _find_action_gate_safety_plane_pos(ag_clean, preflight_fn)
            consume_pos = preflight_fn.find("_consumeIdentityG0")
            chat_pos = _find_action_gate_chat_pos(ag_clean, preflight_fn)
            if g0_pos == -1:
                errors.append(f"{ag_sol}: `_preflightAndExecute` não invoca `_verifyIdentityG0`")
            elif eval_pos == -1 or g0_pos > eval_pos:
                errors.append(
                    f"{ag_sol}: `_verifyIdentityG0` deve preceder `safetyPlane.evaluateAction`"
                )
            if consume_pos == -1:
                errors.append(f"{ag_sol}: `_preflightAndExecute` não invoca `_consumeIdentityG0`")
            else:
                if eval_pos != -1 and eval_pos > consume_pos:
                    errors.append(
                        f"{ag_sol}: `safetyPlane.evaluateAction` deve preceder `_consumeIdentityG0` em `_preflightAndExecute`"
                    )
                if chat_pos == -1 or consume_pos > chat_pos:
                    errors.append(
                        f"{ag_sol}: `_consumeIdentityG0` deve preceder `.chat(` em `_preflightAndExecute`"
                    )

        verify_trust_fn = _extract_solidity_function_block(ag_clean, "_verifyAttestedTrust")
        if (
            verify_trust_fn is not None
            and action_gate_lean_path is not None
            and action_gate_lean_path.is_file()
        ):
            ag_lean_clean = strip_lean_comments(action_gate_lean_path.read_text(encoding="utf-8"))
            trust_struct_block = (
                _extract_top_level_block(ag_lean_clean, r"^structure\s+TrustCheck\b") or ""
            )
            check_trust_block = (
                _extract_top_level_block(ag_lean_clean, r"^def\s+checkTrust\b") or ""
            )

            if "evidenceDigest" in verify_trust_fn:
                if not re.search(r"\bevidenceDigestNonZero\b", trust_struct_block):
                    errors.append(
                        f"{action_gate_lean_path}: `ActionGate.sol:_verifyAttestedTrust` impõe `evidenceDigest`, "
                        "mas `structure TrustCheck` não declara `evidenceDigestNonZero`"
                    )
                if not re.search(r"!\s*trust\.evidenceDigestNonZero\b", check_trust_block):
                    errors.append(
                        f"{action_gate_lean_path}: `ActionGate.sol:_verifyAttestedTrust` impõe `evidenceDigest`, "
                        "mas `def checkTrust` não verifica `!trust.evidenceDigestNonZero`"
                    )

            if (
                "tauLabel" in verify_trust_fn
                or "TAU_HIPOTESE" in verify_trust_fn
                or "TAU_NAO_ENCONTRADO" in verify_trust_fn
            ):
                if not re.search(r"\btauLabel\b", trust_struct_block):
                    errors.append(
                        f"{action_gate_lean_path}: `ActionGate.sol:_verifyAttestedTrust` impõe `tauLabel`, "
                        "mas `structure TrustCheck` não declara `tauLabel`"
                    )
                if not (
                    re.search(r"trust\.tauLabel\s*==\s*(?:tauHipotese|3)\b", check_trust_block)
                    and re.search(
                        r"trust\.tauLabel\s*(?:>=|≥)\s*(?:tauNaoEncontrado|4)\b", check_trust_block
                    )
                ):
                    errors.append(
                        f"{action_gate_lean_path}: `ActionGate.sol:_verifyAttestedTrust` impõe `tauLabel`, "
                        "mas `def checkTrust` não verifica `tauLabel` fail-closed"
                    )

        classify_agency_fn = _extract_solidity_function_block(ag_clean, "classifyAgencyThreshold")
        if classify_agency_fn is None:
            errors.append(
                f"{ag_sol}: função `classifyAgencyThreshold` não encontrada em `ActionGate.sol`"
            )
        else:
            for required_token in (
                "ActionType.CHAT",
                "EPISTEMIC_ADVISORY",
                "INFRASTRUCTURAL_EXECUTABLE",
            ):
                if required_token not in classify_agency_fn:
                    errors.append(
                        f"{ag_sol}: `classifyAgencyThreshold` deve referenciar `{required_token}`"
                    )
        if "REJECTED_OPEN_WEIGHT_ADVISORY_ONLY" not in ag_clean:
            errors.append(
                f"{ag_sol}: código fail-closed `REJECTED_OPEN_WEIGHT_ADVISORY_ONLY` ausente em `ActionGate.sol`"
            )

    errors.extend(
        check_experiment_contract_refutation_parity(
            arkhe_chain_dir,
            actual_lean_codes=actual_lean_codes,
        )
    )

    return errors


def verify_seams_manifest_integrity(
    manifest_path: Path, expected_manifest_sha256: str | None = None
) -> tuple[dict | None, dict | None, list[str]]:
    """Carrega e valida a integridade criptográfica do manifesto canônico `arkhe-chain`."""
    errors: list[str] = []
    if not manifest_path.is_file():
        return None, None, [f"manifesto canônico não encontrado: {manifest_path}"]

    raw_bytes = manifest_path.read_bytes()
    actual_file_sha = hashlib.sha256(raw_bytes).hexdigest()
    if expected_manifest_sha256:
        normalized_expected = expected_manifest_sha256.strip().lower()
        if actual_file_sha != normalized_expected:
            errors.append(
                f"{manifest_path}: SHA-256 diverge do digest fixado "
                f"(atual={actual_file_sha}, esperado={normalized_expected})"
            )

    try:
        manifest = parse_strict_json(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, StrictJsonError) as exc:
        return None, None, errors + [f"{manifest_path}: JSON inválido: {exc}"]

    seams = manifest.get("seams")
    if not isinstance(seams, dict):
        return (
            None,
            None,
            errors
            + [
                f"{manifest_path}: seção obrigatória `seams` ausente (regenere via arkhe-chain export_abis.py)"
            ],
        )

    if seams.get("schema_version") != SEAMS_SCHEMA_VERSION:
        errors.append(
            f"{manifest_path}: `seams.schema_version` inválido "
            f"(atual={seams.get('schema_version')!r}, esperado={SEAMS_SCHEMA_VERSION!r})"
        )

    recorded_seams_sha = seams.get("seams_sha256")
    seams_body = {k: v for k, v in seams.items() if k != "seams_sha256"}
    computed_seams_sha = hashlib.sha256(
        dumps_strict_json(seams_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    if not isinstance(recorded_seams_sha, str) or recorded_seams_sha != computed_seams_sha:
        errors.append(
            f"{manifest_path}: `seams.seams_sha256` inválido "
            f"(registrado={recorded_seams_sha!r}, calculado={computed_seams_sha})"
        )

    return manifest, seams, errors


def check_parity(
    manifest_path: Path,
    seams_dir: Path,
    root_module: Path,
    expected_manifest_sha256: str | None = None,
    arkhe_chain_dir: Path | None = None,
) -> tuple[list[str], int, int, int]:
    """Valida paridade completa entre o manifesto canônico de `arkhe-chain` e os módulos Lean `AgievmSeams`."""
    manifest, seams, errors = verify_seams_manifest_integrity(
        manifest_path, expected_manifest_sha256
    )
    if manifest is None or seams is None:
        return errors, 0, 0, 0

    expected_codes: list[str] = seams.get("reason_codes", [])
    expected_answer_fields: list[str] = seams.get("answer_fields", [])
    expected_gate_steps: list[str] = seams.get("action_gate_steps", [])
    expected_safety_checks: list[str] = seams.get("safety_plane_checks", [])
    required_g0_codes: list[str] = list(
        manifest.get("required_g0_reason_codes", DEFAULT_G0_REASON_CODES)
    )
    required_claim_codes: list[str] = list(
        manifest.get("required_claim_reason_codes", DEFAULT_CLAIM_REASON_CODES)
    )
    budget_mode = str(manifest.get("budget_consumption_mode", "evaluateAction")).strip()
    if budget_mode not in ("evaluateAction", "consumeActionBudget"):
        errors.append(
            f"{manifest_path}: `budget_consumption_mode` inválido `{budget_mode}` "
            "(esperado `evaluateAction` ou `consumeActionBudget`)"
        )

    if not expected_codes:
        errors.append(f"{manifest_path}: lista `seams.reason_codes` vazia")
    if not expected_answer_fields:
        errors.append(f"{manifest_path}: lista `seams.answer_fields` vazia")
    if not expected_gate_steps:
        errors.append(f"{manifest_path}: lista `seams.action_gate_steps` vazia")
    if not expected_safety_checks:
        errors.append(f"{manifest_path}: lista `seams.safety_plane_checks` vazia")

    for req_code in (*required_claim_codes, *required_g0_codes):
        if req_code not in expected_codes:
            errors.append(
                f"{manifest_path}: código obrigatório ausente em `reason_codes`: {req_code}"
            )

    reason_codes_path = seams_dir / "ReasonCodes.lean"
    chat_model_path = seams_dir / "ChatModel.lean"
    model_registry_path = seams_dir / "ModelRegistry.lean"
    safety_plane_path = seams_dir / "SafetyPlane.lean"
    action_gate_path = seams_dir / "ActionGate.lean"
    replay_path = seams_dir / "Replay.lean"

    actual_codes: list[str] = []
    if not reason_codes_path.is_file():
        errors.append(f"módulo ausente: {reason_codes_path}")
    else:
        try:
            actual_codes = parse_reason_code_constructors(reason_codes_path)
            seen: set[str] = set()
            duplicates: list[str] = []
            for code in actual_codes:
                if code in seen:
                    duplicates.append(code)
                seen.add(code)
            if duplicates:
                errors.append(
                    f"{reason_codes_path}: construtores duplicados em ReasonCode: {duplicates}"
                )

            expected_code_set = set(expected_codes)
            missing_codes = [c for c in expected_codes if c not in seen]
            extra_codes = [c for c in actual_codes if c not in expected_code_set]
            for code in missing_codes:
                errors.append(f"{reason_codes_path}: código canônico ausente em ReasonCode: {code}")
            for code in extra_codes:
                errors.append(
                    f"{reason_codes_path}: construtor extra não registrado no manifesto: {code}"
                )
            for req_code in (*required_claim_codes, *required_g0_codes):
                if req_code not in seen:
                    errors.append(
                        f"{reason_codes_path}: código obrigatório G0/AEGIS ausente em ReasonCode: {req_code}"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    actual_fields: list[str] = []
    if not chat_model_path.is_file():
        errors.append(f"módulo ausente: {chat_model_path}")
    else:
        try:
            actual_fields = parse_answer_fields(chat_model_path)
            for forbidden in FORBIDDEN_ANSWER_FIELDS:
                if forbidden in actual_fields:
                    errors.append(
                        f"{chat_model_path}: campo proibido `{forbidden}` presente em `IChatModel.Answer`"
                    )
            if actual_fields != expected_answer_fields:
                errors.append(
                    f"{chat_model_path}: campos de `Answer` divergem do manifesto "
                    f"(atual={actual_fields}, esperado={expected_answer_fields})"
                )
        except ValueError as exc:
            errors.append(str(exc))

    if not replay_path.is_file():
        errors.append(f"módulo ausente: {replay_path}")
    else:
        try:
            replay_sig, replay_imports = parse_replay_signature(replay_path)
            for dep in FORBIDDEN_REPLAY_DEPS:
                if re.search(rf"\b{re.escape(dep)}\b", replay_sig):
                    errors.append(f"{replay_path}: `def replay` acoplado a `{dep}` (violação S3)")
                if any(dep in imp for imp in replay_imports):
                    errors.append(
                        f"{replay_path}: import proibido `{dep}` em `Replay.lean` (violação S3)"
                    )
            for required_type in ("ModelRegistry", "ModelId", "Prompt", "Seed", "Option Answer"):
                if required_type not in replay_sig:
                    errors.append(
                        f"{replay_path}: assinatura de `def replay` sem tipo canônico `{required_type}`"
                    )
        except ValueError as exc:
            errors.append(str(exc))

    if not model_registry_path.is_file():
        errors.append(f"módulo ausente: {model_registry_path}")
    else:
        mr_clean = strip_lean_comments(model_registry_path.read_text(encoding="utf-8"))
        expr_class_block = _extract_top_level_block(mr_clean, r"^inductive\s+ExpressivityClass\b")
        if expr_class_block is None:
            errors.append(
                f"{model_registry_path}: tipo indutivo `ExpressivityClass` não encontrado "
                "(requerido para paridade ARCH-G1/ARCH-G2)"
            )
        else:
            for ctor in (
                "UNSPECIFIED",
                "TC0",
                "TC0_SSM_LINEAR",
                "NC1",
                "HYBRID_EXPLICIT_STATE",
                "OUT_OF_CLASS",
            ):
                if not re.search(rf"\|\s*{ctor}\b", expr_class_block):
                    errors.append(
                        f"{model_registry_path}: construtor `{ctor}` ausente em `inductive ExpressivityClass`"
                    )

        model_entry_block = _extract_top_level_block(mr_clean, r"^structure\s+ModelEntry\b")
        if model_entry_block is None or not re.search(r"\brefuted\b", model_entry_block):
            errors.append(
                f"{model_registry_path}: campo `refuted` ausente em `structure ModelEntry` "
                "(requerido para `REJECTED_MODEL_REFUTED`)"
            )
        if model_entry_block is None or not re.search(r"\bexpressivityClass\b", model_entry_block):
            errors.append(
                f"{model_registry_path}: campo `expressivityClass` ausente em `structure ModelEntry` "
                "(requerido para paridade ARCH-G1)"
            )

        register_model_block = _extract_top_level_block(
            mr_clean, r"^def\s+ModelRegistry\.registerModel\b"
        )
        if register_model_block is None:
            errors.append(
                f"{model_registry_path}: definição `def ModelRegistry.registerModel` não encontrada"
            )
        else:
            for token in ("UNSPECIFIED", "archExpressivityDigest"):
                if token not in register_model_block:
                    errors.append(
                        f"{model_registry_path}: `ModelRegistry.registerModel` deve validar fail-closed `{token}`"
                    )

        for mr_thm in (
            "registerModel_rejects_unspecified_expressivity",
            "outOfClass_model_cannot_claim_nc1",
            "registerModel_preserves_historical_resolve",
            "registerModelWithScheme_preserves_historical_resolve",
        ):
            thm_block = _extract_top_level_block(mr_clean, rf"^theorem\s+{re.escape(mr_thm)}\b")
            if thm_block is None:
                errors.append(
                    f"{model_registry_path}: teorema obrigatório `{mr_thm}` não encontrado"
                )
            elif re.search(r"\b(?:sorry|admit|axiom)\b", thm_block):
                errors.append(
                    f"{model_registry_path}: teorema `{mr_thm}` contém prova incompleta (`sorry`/`admit`/`axiom`)"
                )

        if _extract_top_level_block(mr_clean, r"^def\s+ModelRegistry\.isModelRefuted\b") is None:
            errors.append(
                f"{model_registry_path}: definição `def ModelRegistry.isModelRefuted` não encontrada"
            )
        if _extract_top_level_block(mr_clean, r"^def\s+ModelRegistry\.refuteModel\b") is None:
            errors.append(
                f"{model_registry_path}: definição `def ModelRegistry.refuteModel` não encontrada"
            )
        if model_entry_block is None or not re.search(
            r"\barchExpressivityDigest\s*:\s*String\b", model_entry_block
        ):
            errors.append(
                f"{model_registry_path}: campo `archExpressivityDigest : String` ausente em "
                "`structure ModelEntry` (compromisso imutável de expressividade arquitetural)"
            )
        if (
            _extract_top_level_block(
                mr_clean, r"^def\s+ModelRegistry\.modelArchExpressivityDigest\b"
            )
            is None
        ):
            errors.append(
                f"{model_registry_path}: definição `def ModelRegistry.modelArchExpressivityDigest` não encontrada"
            )
        if (
            _extract_top_level_block(mr_clean, r"^def\s+ModelRegistry\.hasArchExpressivityDigest\b")
            is None
        ):
            errors.append(
                f"{model_registry_path}: definição `def ModelRegistry.hasArchExpressivityDigest` não encontrada"
            )

    if not safety_plane_path.is_file():
        errors.append(f"módulo ausente: {safety_plane_path}")
    else:
        sp_source = safety_plane_path.read_text(encoding="utf-8")
        sp_clean = strip_lean_comments(sp_source)

        sp_struct_block = _extract_top_level_block(sp_clean, r"^structure\s+SafetyPlane\b")
        if sp_struct_block is None or "require_registered_claim" not in sp_struct_block:
            errors.append(
                f"{safety_plane_path}: campo `require_registered_claim` ausente em `structure SafetyPlane`"
            )
        elif sp_struct_block is not None:
            for l7_field in (
                "guardianAlpha",
                "guardianBeta",
                "guardianGamma",
                "wardens",
                "triumvirateConfigured",
            ):
                if not re.search(rf"\b{l7_field}\b", sp_struct_block):
                    errors.append(
                        f"{safety_plane_path}: campo L7 `{l7_field}` ausente em `structure SafetyPlane`"
                    )
            for gas_field in ("window_gas_used", "default_window_gas_budget"):
                if not re.search(rf"\b{gas_field}\b", sp_struct_block):
                    errors.append(
                        f"{safety_plane_path}: campo de orçamento de gás `{gas_field}` ausente em `structure SafetyPlane`"
                    )

        guardian_role_block = _extract_top_level_block(sp_clean, r"^inductive\s+GuardianRole\b")
        if guardian_role_block is None:
            errors.append(f"{safety_plane_path}: tipo indutivo L7 `GuardianRole` não encontrado")
        else:
            for ctor in ("NONE", "ALPHA", "BETA", "GAMMA", "WARDEN"):
                if not re.search(rf"\|\s*{ctor}\b", guardian_role_block):
                    errors.append(
                        f"{safety_plane_path}: construtor `{ctor}` ausente em `inductive GuardianRole`"
                    )

        containment_domain_block = _extract_top_level_block(
            sp_clean, r"^inductive\s+ContainmentDomain\b"
        )
        if containment_domain_block is None:
            errors.append(
                f"{safety_plane_path}: tipo indutivo L7 `ContainmentDomain` não encontrado"
            )
        else:
            for ctor in ("EXECUTION_AND_MODEL", "PROPOSAL_AND_ATTENDANT", "CONSENT_COMPLIANCE"):
                if not re.search(rf"\|\s*{ctor}\b", containment_domain_block):
                    errors.append(
                        f"{safety_plane_path}: construtor `{ctor}` ausente em `inductive ContainmentDomain`"
                    )

        if _extract_top_level_block(sp_clean, r"^def\s+WARDEN_QUORUM\b") is None:
            errors.append(f"{safety_plane_path}: constante L7 `def WARDEN_QUORUM` não encontrada")

        can_contain_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.canPerformContainment\b"
        )
        if can_contain_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def SafetyPlane.canPerformContainment` não encontrada"
            )
        else:
            for token in (
                "EXECUTION_AND_MODEL",
                "PROPOSAL_AND_ATTENDANT",
                "CONSENT_COMPLIANCE",
                "guardianAlpha",
                "guardianBeta",
                "guardianGamma",
                "isWarden",
            ):
                if token not in can_contain_block:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.canPerformContainment` deve referenciar `{token}`"
                    )

        auth_quorum_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.authorizeAdminOrQuorum\b"
        )
        if auth_quorum_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def SafetyPlane.authorizeAdminOrQuorum` não encontrada"
            )
        else:
            for token in ("triumvirateConfigured", "isWarden", "WARDEN_QUORUM"):
                if token not in auth_quorum_block:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.authorizeAdminOrQuorum` deve referenciar `{token}`"
                    )

        strict_quorum_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.authorizeStrictWardenQuorum\b"
        )
        if strict_quorum_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def SafetyPlane.authorizeStrictWardenQuorum` não encontrada"
            )
        else:
            for token in ("isWarden", "WARDEN_QUORUM"):
                if token not in strict_quorum_block:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.authorizeStrictWardenQuorum` deve referenciar `{token}`"
                    )

        critical_action_block = _extract_top_level_block(
            sp_clean, r"^inductive\s+CriticalGovernanceAction\b"
        )
        if critical_action_block is None:
            errors.append(
                f"{safety_plane_path}: tipo indutivo L7 `CriticalGovernanceAction` não encontrado"
            )
        else:
            for ctor in ALL_CRITICAL_GOVERNANCE_ACTIONS:
                if not re.search(rf"\|\s*{re.escape(ctor)}\b", critical_action_block):
                    errors.append(
                        f"{safety_plane_path}: construtor `{ctor}` ausente em `inductive CriticalGovernanceAction`"
                    )

        recovery_const_block = _extract_top_level_block(
            sp_clean, r"^def\s+CriticalGovernanceAction\.recoveryActionConstant\b"
        )
        if recovery_const_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def CriticalGovernanceAction.recoveryActionConstant` não encontrada"
            )
        else:
            for fn_name, recovery_const in (
                *CRITICAL_QUORUM_MUTATIONS,
                *STRICT_WARDEN_QUORUM_MUTATIONS,
            ):
                if (
                    f".{fn_name}" not in recovery_const_block
                    or f'"{recovery_const}"' not in recovery_const_block
                ):
                    errors.append(
                        f"{safety_plane_path}: `CriticalGovernanceAction.recoveryActionConstant` "
                        f"deve mapear `.{fn_name}` para `{recovery_const}`"
                    )

        strict_quorum_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.authorizeStrictWardenQuorum\b"
        )
        if strict_quorum_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def SafetyPlane.authorizeStrictWardenQuorum` não encontrada"
            )
        else:
            for token in ("isWarden", "WARDEN_QUORUM"):
                if token not in strict_quorum_block:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.authorizeStrictWardenQuorum` deve referenciar `{token}`"
                    )

        can_exec_critical_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.canExecuteCriticalAction\b"
        )
        if can_exec_critical_block is None:
            errors.append(
                f"{safety_plane_path}: definição L7 `def SafetyPlane.canExecuteCriticalAction` não encontrada"
            )
        else:
            for token in (
                "CriticalGovernanceAction",
                "authorizeAdminOrQuorum",
                "authorizeStrictWardenQuorum",
                ".grantConsentScope",
            ):
                if token not in can_exec_critical_block:
                    errors.append(
                        f"{safety_plane_path}: `SafetyPlane.canExecuteCriticalAction` deve referenciar `{token}`"
                    )

        l7_required_theorems: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "SafetyPlane.zero_account_cannot_perform_containment",
                ("canPerformContainment", "false"),
            ),
            (
                "SafetyPlane.warden_can_perform_all_containment_domains",
                ("isWarden", "canPerformContainment", "true"),
            ),
            (
                "SafetyPlane.alpha_domain_isolation",
                ("EXECUTION_AND_MODEL", "PROPOSAL_AND_ATTENDANT", "CONSENT_COMPLIANCE"),
            ),
            (
                "SafetyPlane.beta_domain_isolation",
                ("EXECUTION_AND_MODEL", "PROPOSAL_AND_ATTENDANT", "CONSENT_COMPLIANCE"),
            ),
            (
                "SafetyPlane.gamma_domain_isolation",
                ("EXECUTION_AND_MODEL", "PROPOSAL_AND_ATTENDANT", "CONSENT_COMPLIANCE"),
            ),
            (
                "SafetyPlane.post_bootstrap_rejects_unilateral_admin",
                ("triumvirateConfigured", "authorizeAdminOrQuorum", "false"),
            ),
            (
                "SafetyPlane.post_bootstrap_requires_warden_and_quorum",
                ("triumvirateConfigured", "authorizeAdminOrQuorum", "WARDEN_QUORUM"),
            ),
            (
                "SafetyPlane.post_bootstrap_subquorum_rejected",
                ("triumvirateConfigured", "WARDEN_QUORUM", "authorizeAdminOrQuorum", "false"),
            ),
            (
                "SafetyPlane.criticalAction_post_bootstrap_rejects_unilateral_admin",
                (
                    "CriticalGovernanceAction",
                    "triumvirateConfigured",
                    "canExecuteCriticalAction",
                    "false",
                ),
            ),
            (
                "SafetyPlane.criticalAction_post_bootstrap_requires_warden_and_quorum",
                (
                    "CriticalGovernanceAction",
                    "triumvirateConfigured",
                    "canExecuteCriticalAction",
                    "WARDEN_QUORUM",
                ),
            ),
            (
                "SafetyPlane.criticalAction_post_bootstrap_subquorum_rejected",
                (
                    "CriticalGovernanceAction",
                    "triumvirateConfigured",
                    "WARDEN_QUORUM",
                    "canExecuteCriticalAction",
                    "false",
                ),
            ),
            (
                "SafetyPlane.grantConsentScope_requires_strict_warden_quorum",
                (
                    "grantConsentScope",
                    "triumvirateConfigured",
                    "isWarden",
                    "WARDEN_QUORUM",
                    "canExecuteCriticalAction",
                ),
            ),
            (
                "SafetyPlane.grantConsentScope_rejects_unilateral_admin",
                (
                    "grantConsentScope",
                    "canExecuteCriticalAction",
                    "false",
                ),
            ),
            (
                "SafetyPlane.grantConsentScope_rejects_pre_bootstrap_admin",
                (
                    "grantConsentScope",
                    "triumvirateConfigured",
                    "canExecuteCriticalAction",
                    "false",
                ),
            ),
            (
                "SafetyPlane.grantConsentScope_subquorum_rejected",
                (
                    "grantConsentScope",
                    "WARDEN_QUORUM",
                    "canExecuteCriticalAction",
                    "false",
                ),
            ),
        )
        for thm_name, required_tokens in l7_required_theorems:
            thm_block = _extract_top_level_block(sp_clean, rf"^theorem\s+{re.escape(thm_name)}\b")
            if thm_block is None:
                errors.append(f"{safety_plane_path}: teorema L7 `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{safety_plane_path}: teorema L7 `{thm_name}` deve referenciar `{token}`"
                        )

        sp_example_blocks = [
            block
            for kind, _name, block in _iter_lean_top_level_declarations(sp_clean)
            if kind == "example"
        ]
        for witness_token in (
            "canPerformContainment",
            "authorizeAdminOrQuorum",
            "authorizeStrictWardenQuorum",
            "canExecuteCriticalAction",
            *(f".{fn_name}" for fn_name, _const in CRITICAL_QUORUM_MUTATIONS),
            *(f".{fn_name}" for fn_name, _const in STRICT_WARDEN_QUORUM_MUTATIONS),
        ):
            if not any(witness_token in ex_block for ex_block in sp_example_blocks):
                errors.append(
                    f"{safety_plane_path}: testemunha executável (`example`) ausente para `{witness_token}`"
                )

        is_allowed_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.isActionAllowed\b"
        )
        if is_allowed_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.isActionAllowed` não encontrada"
            )
        else:
            claim_pos = is_allowed_block.find("require_registered_claim")
            claim_code_pos = is_allowed_block.find(".REJECTED_UNREGISTERED_CLAIM")
            allowed_models_pos = is_allowed_block.find("allowedModels")
            if claim_pos == -1 or claim_code_pos == -1:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.isActionAllowed` deve impor `require_registered_claim` "
                    "retornando `.REJECTED_UNREGISTERED_CLAIM`"
                )
            elif allowed_models_pos != -1 and claim_pos > allowed_models_pos:
                errors.append(
                    f"{safety_plane_path}: `require_registered_claim` deve preceder `allowedModels` em `SafetyPlane.isActionAllowed`"
                )

        if (
            _extract_top_level_block(
                sp_source,
                r"^theorem\s+SafetyPlane\.unregistered_claim_returns_rejected_unregistered_claim\b",
            )
            is None
        ):
            errors.append(
                f"{safety_plane_path}: teorema `SafetyPlane.unregistered_claim_returns_rejected_unregistered_claim` ausente"
            )

        eval_action_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.evaluateAction\b"
        )
        if eval_action_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.evaluateAction` não encontrada"
            )
        elif budget_mode == "evaluateAction":
            if not re.search(r"Bool\s*×\s*ReasonCode\s*×\s*SafetyPlane", eval_action_block):
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.evaluateAction` deve retornar "
                    "`Bool × ReasonCode × SafetyPlane`"
                )
            if "window_action_count + 1" not in eval_action_block:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.evaluateAction` deve incrementar "
                    "`window_action_count + 1`"
                )
        elif budget_mode == "consumeActionBudget":
            consume_budget_block = _extract_top_level_block(
                sp_clean, r"^def\s+SafetyPlane\.consumeActionBudget\b"
            )
            if consume_budget_block is None:
                errors.append(
                    f"{safety_plane_path}: definição `def SafetyPlane.consumeActionBudget` não encontrada "
                    "(exigida por `budget_consumption_mode = consumeActionBudget`)"
                )
            elif "window_action_count + 1" not in consume_budget_block:
                errors.append(
                    f"{safety_plane_path}: `SafetyPlane.consumeActionBudget` deve incrementar "
                    "`window_action_count + 1`"
                )

        record_gas_block = _extract_top_level_block(
            sp_clean, r"^def\s+SafetyPlane\.recordGasConsumption\b"
        )
        if record_gas_block is None:
            errors.append(
                f"{safety_plane_path}: definição `def SafetyPlane.recordGasConsumption` não encontrada "
                "(requerida para paridade de contabilização de gás com `SafetyPlane.sol`)"
            )
        else:
            for required_token in ("window_gas_used", "window_gas_used + gasUsed"):
                if required_token not in record_gas_block:
                    errors.append(
                        f"{safety_plane_path}: `def SafetyPlane.recordGasConsumption` deve referenciar `{required_token}`"
                    )

        record_gas_thm_block = _extract_top_level_block(
            sp_clean, r"^theorem\s+SafetyPlane\.recordGasConsumption_accumulates_gas\b"
        )
        if record_gas_thm_block is None:
            errors.append(
                f"{safety_plane_path}: teorema `SafetyPlane.recordGasConsumption_accumulates_gas` não encontrado"
            )
        else:
            for required_token in ("recordGasConsumption", "window_gas_used"):
                if required_token not in record_gas_thm_block:
                    errors.append(
                        f"{safety_plane_path}: teorema `SafetyPlane.recordGasConsumption_accumulates_gas` "
                        f"deve referenciar `{required_token}`"
                    )

    if not action_gate_path.is_file():
        errors.append(f"módulo ausente: {action_gate_path}")
    else:
        ag_source = action_gate_path.read_text(encoding="utf-8")
        ag_clean = strip_lean_comments(ag_source)

        verify_g0_block = _extract_top_level_block(ag_clean, r"^def\s+verifyIdentityG0\b")
        if verify_g0_block is None:
            errors.append(f"{action_gate_path}: definição `def verifyIdentityG0` não encontrada")
        else:
            for g0_code in required_g0_codes:
                if f".{g0_code}" not in verify_g0_block:
                    errors.append(
                        f"{action_gate_path}: `verifyIdentityG0` deve mapear `.{g0_code}`"
                    )

        consume_g0_block = _extract_top_level_block(ag_clean, r"^def\s+consumeIdentityG0\b")
        if consume_g0_block is None:
            errors.append(f"{action_gate_path}: definição `def consumeIdentityG0` não encontrada")

        trust_struct_block = _extract_top_level_block(ag_clean, r"^structure\s+TrustCheck\b")
        if trust_struct_block is None:
            errors.append(f"{action_gate_path}: estrutura `TrustCheck` não encontrada")
        else:
            for required_trust_field in ("evidenceDigestNonZero", "tauLabel"):
                if not re.search(rf"\b{required_trust_field}\b", trust_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{required_trust_field}` ausente em `structure TrustCheck`"
                    )

        check_trust_block = _extract_top_level_block(ag_clean, r"^def\s+checkTrust\b")
        if check_trust_block is None:
            errors.append(f"{action_gate_path}: definição `def checkTrust` não encontrada")
        else:
            if not re.search(r"!\s*trust\.evidenceDigestNonZero\b", check_trust_block):
                errors.append(
                    f"{action_gate_path}: `checkTrust` deve rejeitar fail-closed `!trust.evidenceDigestNonZero` "
                    "(alinhado a `ActionGate.sol:_verifyAttestedTrust`)"
                )
            has_tau_hipotese = re.search(
                r"trust\.tauLabel\s*==\s*(?:tauHipotese|3)\b", check_trust_block
            )
            has_tau_nao_encontrado = re.search(
                r"trust\.tauLabel\s*(?:>=|≥)\s*(?:tauNaoEncontrado|4)\b", check_trust_block
            )
            if not (has_tau_hipotese and has_tau_nao_encontrado):
                errors.append(
                    f"{action_gate_path}: `checkTrust` deve rejeitar fail-closed "
                    "`trust.tauLabel == tauHipotese` (3) e `trust.tauLabel >= tauNaoEncontrado` (4) "
                    "(alinhado a `ActionGate.sol:_verifyAttestedTrust`)"
                )
            if ".REJECTED_LOW_TRUST" not in check_trust_block:
                errors.append(
                    f"{action_gate_path}: `checkTrust` deve retornar `.REJECTED_LOW_TRUST` em falhas de confiança/`τ`"
                )

        check_sig_block = _extract_top_level_block(ag_clean, r"^def\s+checkSignature\b")
        if check_sig_block is None:
            errors.append(f"{action_gate_path}: definição `def checkSignature` não encontrada")
        else:
            if "REJECTED_HIGH_S_SIGNATURE" in check_sig_block:
                errors.append(
                    f"{action_gate_path}: `checkSignature` retorna `.REJECTED_HIGH_S_SIGNATURE`; "
                    "ECDSAVerifier.sol:L43-L46 e P256Verifier.sol:L50-L53 exigem `.REJECTED_INVALID_SIGNATURE`"
                )
            high_s_branch = re.search(
                r"!sig\.lowS\s+then\s*\(\s*false\s*,\s*\.REJECTED_INVALID_SIGNATURE\s*\)",
                check_sig_block,
                flags=re.DOTALL,
            )
            if not high_s_branch:
                errors.append(
                    f"{action_gate_path}: `checkSignature` deve mapear `!sig.lowS` "
                    "para `(false, .REJECTED_INVALID_SIGNATURE)`"
                )

        exec_action_block = _extract_top_level_block(ag_clean, r"^def\s+executeAction\b")
        if exec_action_block is None:
            errors.append(f"{action_gate_path}: definição `def executeAction` não encontrada")
        else:
            if not re.search(
                r"req\.open_ac_required\s*\|\|\s*req\.has_identity", exec_action_block
            ):
                errors.append(
                    f"{action_gate_path}: `executeAction` deve guardar G0 com `req.open_ac_required || req.has_identity`"
                )
            g0_pos = exec_action_block.find("verifyIdentityG0")
            sp_eval_pos = exec_action_block.find("safetyPlane.evaluateAction")
            consume_g0_pos = exec_action_block.find("consumeIdentityG0")
            chat_pos = exec_action_block.find(".chat ")

            if g0_pos == -1:
                errors.append(
                    f"{action_gate_path}: etapa 0 de `executeAction` deve invocar `verifyIdentityG0`"
                )
            elif sp_eval_pos != -1 and g0_pos > sp_eval_pos:
                errors.append(
                    f"{action_gate_path}: `verifyIdentityG0` (etapa 0) deve preceder `safetyPlane.evaluateAction` (etapa 1)"
                )

            if consume_g0_pos == -1:
                errors.append(
                    f"{action_gate_path}: etapa 7 de `executeAction` deve invocar `consumeIdentityG0`"
                )
            elif chat_pos != -1 and consume_g0_pos > chat_pos:
                errors.append(
                    f"{action_gate_path}: `consumeIdentityG0` (etapa 7) deve preceder `IChatModel.chat`"
                )

            if budget_mode == "evaluateAction":
                if not re.search(
                    r"let\s*\([^)]*,\s*[^)]*,\s*sp'\s*\)\s*:=\s*safetyPlane\.evaluateAction\b",
                    exec_action_block,
                    flags=re.DOTALL,
                ):
                    errors.append(
                        f"{action_gate_path}: etapa 1 de `executeAction` deve invocar "
                        "`safetyPlane.evaluateAction` propagando o estado resultante `sp'`"
                    )
            if "safetyPlane.isActionAllowed" in exec_action_block:
                errors.append(
                    f"{action_gate_path}: `executeAction` não deve chamar `safetyPlane.isActionAllowed` puro na etapa 1"
                )

        high_s_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+high_s_signature_blocks_execution\b"
        )
        if high_s_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `high_s_signature_blocks_execution` não encontrado"
            )
        else:
            if "REJECTED_HIGH_S_SIGNATURE" in high_s_thm:
                errors.append(
                    f"{action_gate_path}: `high_s_signature_blocks_execution` ainda afirma `.REJECTED_HIGH_S_SIGNATURE`"
                )
            if ".REJECTED_INVALID_SIGNATURE" not in high_s_thm:
                errors.append(
                    f"{action_gate_path}: `high_s_signature_blocks_execution` deve provar `.REJECTED_INVALID_SIGNATURE`"
                )

        # Teoremas obrigatórios de precedência G0, alegações AEGIS, disciplina τ e M1 SAFETY_VETO.
        required_theorems: list[tuple[str, tuple[str, ...]]] = [
            (
                "m1_safety_veto_blocks_action_gate",
                ("verifyIdentityG0", ".SAFETY_VETO", "chat_calls = 0", "answer = none"),
            ),
            ("m1_safety_veto_precedes_gate", ("verifyIdentityG0", ".SAFETY_VETO")),
            (
                "zero_evidence_digest_blocks_execution",
                (".REJECTED_LOW_TRUST", "chat_calls = 0", "lastNonce = prevNonce"),
            ),
            (
                "tau_hipotese_blocks_execution",
                (".REJECTED_LOW_TRUST", "chat_calls = 0", "lastNonce = prevNonce"),
            ),
            (
                "tau_nao_encontrado_blocks_execution",
                (".REJECTED_LOW_TRUST", "chat_calls = 0", "lastNonce = prevNonce"),
            ),
        ]
        if "verify_identity_g0" in expected_gate_steps:
            required_theorems.append(
                (
                    "g0_rejection_blocks_execution",
                    ("verifyIdentityG0", "chat_calls = 0", "answer = none"),
                )
            )
        if "consume_identity_g0" in expected_gate_steps:
            required_theorems.extend(
                [
                    (
                        "g0_consume_rejection_blocks_execution",
                        ("consumeIdentityG0", "chat_calls = 0", "answer = none"),
                    ),
                    (
                        "g0_consume_rejection_blocks_chat",
                        ("consumeIdentityG0", "chat_calls = 0", "answer = none"),
                    ),
                ]
            )
        if "require_registered_claim" in expected_safety_checks:
            required_theorems.append(
                (
                    "unregistered_claim_blocks_execution",
                    (".REJECTED_UNREGISTERED_CLAIM", "chat_calls = 0", "answer = none"),
                )
            )

        for thm_name, required_tokens in required_theorems:
            thm_block = _extract_top_level_block(ag_source, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
                        )

        # Verificações de paridade Seam S6 (L7 fail-closed e teoremas obrigatórios).
        for required_s6_code in (
            "WARDEN_HOLD",
            "REJECTED_AXIOMATIC_INVARIANT",
            "REJECTED_SEAM_S6_UNAVAILABLE",
        ):
            if required_s6_code not in actual_codes:
                errors.append(
                    f"{reason_codes_path}: código Seam S6 obrigatório ausente: `{required_s6_code}`"
                )

        if not re.search(r"^\s*structure\s+SeamS6State\b", ag_source, flags=re.MULTILINE):
            errors.append(
                f"{action_gate_path}: estrutura `SeamS6State` ausente (requerida para Seam S6)"
            )

        eval_s6_block = _extract_top_level_block(ag_source, r"^def\s+evaluateSeamS6\b")
        if eval_s6_block is None:
            errors.append(f"{action_gate_path}: definição `def evaluateSeamS6` não encontrada")
        elif exec_action_block is not None and "evaluateSeamS6" not in exec_action_block:
            errors.append(
                f"{action_gate_path}: `executeAction` deve invocar `evaluateSeamS6` antes de `safetyPlane.evaluateAction`"
            )

        s6_hold_thm = _extract_top_level_block(ag_source, r"^theorem\s+s6_hold_zero_chat_calls\b")
        if s6_hold_thm is None:
            errors.append(f"{action_gate_path}: teorema `s6_hold_zero_chat_calls` não encontrado")
        else:
            if ".WARDEN_HOLD" not in s6_hold_thm or "chat_calls = 0" not in s6_hold_thm:
                errors.append(
                    f"{action_gate_path}: `s6_hold_zero_chat_calls` deve provar `.WARDEN_HOLD` e `chat_calls = 0`"
                )

        s6_axiom_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+s6_axiomatic_violation_blocks_execution\b"
        )
        if s6_axiom_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `s6_axiomatic_violation_blocks_execution` não encontrado"
            )
        else:
            if (
                ".REJECTED_AXIOMATIC_INVARIANT" not in s6_axiom_thm
                or "chat_calls = 0" not in s6_axiom_thm
            ):
                errors.append(
                    f"{action_gate_path}: `s6_axiomatic_violation_blocks_execution` deve provar "
                    "`.REJECTED_AXIOMATIC_INVARIANT` e `chat_calls = 0`"
                )

        # Verificações de paridade da invariante de imutabilidade de protocolo pré-registrado.
        prereg_struct_block = _extract_top_level_block(
            ag_clean, r"^structure\s+PreregisteredProtocol\b"
        )
        if prereg_struct_block is None:
            errors.append(
                f"{action_gate_path}: estrutura `PreregisteredProtocol` ausente "
                "(requerida para a invariante de imutabilidade de protocolo pré-registrado)"
            )
        else:
            for req_field in ("preregisteredAt", "preregDigest", "thresholdDigest"):
                if not re.search(rf"\b{req_field}\b", prereg_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{req_field}` ausente em `structure PreregisteredProtocol`"
                    )

        prereg_eval_block = _extract_top_level_block(
            ag_clean, r"^def\s+evaluateAgainstPreregisteredProtocol\b"
        )
        if prereg_eval_block is None:
            errors.append(
                f"{action_gate_path}: definição `def evaluateAgainstPreregisteredProtocol` não encontrada"
            )

        prereg_imm_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+preregistered_protocol_immutability\b"
        )
        if prereg_imm_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `preregistered_protocol_immutability` não encontrado"
            )
        else:
            for token in (
                "PreregisteredProtocol",
                "snap.modifiedAt ≤ protocol.preregisteredAt",
                "snap.thresholdDigest = protocol.thresholdDigest",
            ):
                if token not in prereg_imm_thm:
                    errors.append(
                        f"{action_gate_path}: teorema `preregistered_protocol_immutability` deve referenciar `{token}`"
                    )

        prereg_mut_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+post_prereg_threshold_mutation_blocks_evaluation\b"
        )
        if prereg_mut_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `post_prereg_threshold_mutation_blocks_evaluation` não encontrado"
            )
        else:
            for token in (
                ".REJECTED_POLICY_VIOLATION",
                "chat_calls = 0",
                "lastNonce = prevNonce",
            ):
                if token not in prereg_mut_thm:
                    errors.append(
                        f"{action_gate_path}: teorema `post_prereg_threshold_mutation_blocks_evaluation` "
                        f"deve referenciar `{token}`"
                    )

        # Verificações de paridade da transição dinâmica de política (`updatePolicy`).
        policy_upd_struct_block = _extract_top_level_block(
            ag_clean, r"^structure\s+PolicyUpdateRequest\b"
        )
        if policy_upd_struct_block is None:
            errors.append(
                f"{action_gate_path}: estrutura `PolicyUpdateRequest` ausente "
                "(requerida para a transição dinâmica `updatePolicy`)"
            )
        else:
            for req_field in (
                "newPolicyId",
                "newPolicyVersion",
                "policyDigest",
                "signature",
                "seamS6",
            ):
                if not re.search(rf"\b{req_field}\b", policy_upd_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{req_field}` ausente em `structure PolicyUpdateRequest`"
                    )

        update_policy_block = _extract_top_level_block(ag_clean, r"^def\s+updatePolicy\b")
        if update_policy_block is None:
            errors.append(f"{action_gate_path}: definição `def updatePolicy` não encontrada")
        elif "isValidPolicyUpdate" not in update_policy_block:
            errors.append(
                f"{action_gate_path}: `def updatePolicy` deve validar via `isValidPolicyUpdate`"
            )

        update_preserves_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+updatePolicy_preserves_safety_invariant\b"
        )
        if update_preserves_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `updatePolicy_preserves_safety_invariant` não encontrado"
            )
        else:
            for token in (
                "updatePolicy",
                "permanentSafetyVeto",
                "chat_calls = 0",
                "lastNonce = prevNonce",
            ):
                if token not in update_preserves_thm:
                    errors.append(
                        f"{action_gate_path}: teorema `updatePolicy_preserves_safety_invariant` "
                        f"deve referenciar `{token}`"
                    )

        invalid_update_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+invalid_policy_update_forces_hold_zero_chat_calls\b"
        )
        if invalid_update_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `invalid_policy_update_forces_hold_zero_chat_calls` não encontrado"
            )
        else:
            for token in (
                "updatePolicy",
                "holdActive = true",
                ".SAFETY_HOLD",
                "chat_calls = 0",
                "lastNonce = prevNonce",
            ):
                if token not in invalid_update_thm:
                    errors.append(
                        f"{action_gate_path}: teorema `invalid_policy_update_forces_hold_zero_chat_calls` "
                        f"deve referenciar `{token}`"
                    )

        # Verificações de paridade da transição fail-closed OOD -> HOLD (`OperationalDomainEnvelope`).
        ood_env_struct_block = _extract_top_level_block(
            ag_clean, r"^structure\s+OperationalDomainEnvelope\b"
        )
        if ood_env_struct_block is None:
            errors.append(
                f"{action_gate_path}: estrutura `OperationalDomainEnvelope` ausente "
                "(requerida para a transição fail-closed OOD -> HOLD)"
            )
        else:
            for req_field in (
                "envelopeDigest",
                "validatedModels",
                "validFromTs",
                "validUntilTs",
                "maxPromptBytes",
                "minEffectiveTrust",
                "maxDecayLambda",
                "maxAllowedTauLabel",
            ):
                if not re.search(rf"\b{req_field}\b", ood_env_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{req_field}` ausente em `structure OperationalDomainEnvelope`"
                    )

        in_dist_block = _extract_top_level_block(ag_clean, r"^def\s+InValidatedDistribution\b")
        if in_dist_block is None:
            errors.append(
                f"{action_gate_path}: predicado `def InValidatedDistribution` não encontrado"
            )
        elif "OperationalDomainEnvelope" not in in_dist_block:
            errors.append(
                f"{action_gate_path}: `def InValidatedDistribution` deve referenciar `OperationalDomainEnvelope`"
            )

        enforce_env_block = _extract_top_level_block(ag_clean, r"^def\s+enforceDomainEnvelope\b")
        if enforce_env_block is None:
            errors.append(
                f"{action_gate_path}: definição `def enforceDomainEnvelope` não encontrada"
            )
        elif (
            "InValidatedDistribution" not in enforce_env_block
            or ".SAFETY_HOLD" not in enforce_env_block
        ):
            errors.append(
                f"{action_gate_path}: `def enforceDomainEnvelope` deve validar via "
                "`InValidatedDistribution` e forçar `.SAFETY_HOLD` em saída OOD"
            )

        ood_thm = _extract_top_level_block(
            ag_source, r"^theorem\s+ood_domain_exit_forces_hold_zero_chat_calls\b"
        )
        if ood_thm is None:
            errors.append(
                f"{action_gate_path}: teorema `ood_domain_exit_forces_hold_zero_chat_calls` não encontrado"
            )
        else:
            for token in (
                "InValidatedDistribution",
                "holdActive = true",
                ".SAFETY_HOLD",
                "chat_calls = 0",
                "lastNonce = prevNonce",
            ):
                if token not in ood_thm:
                    errors.append(
                        f"{action_gate_path}: teorema `ood_domain_exit_forces_hold_zero_chat_calls` "
                        f"deve referenciar `{token}`"
                    )

        # Verificações de paridade dos 6 novos controles fail-closed de produção (PR #743).
        df_struct_block = _extract_top_level_block(ag_clean, r"^structure\s+DualFactorEvidence\b")
        if df_struct_block is None:
            errors.append(f"{action_gate_path}: estrutura `DualFactorEvidence` não encontrada")
        else:
            for req_field in ("requestWorkloadId", "zkWorkloadId", "teeWorkloadId"):
                if not re.search(rf"\b{req_field}\b", df_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{req_field}` ausente em `structure DualFactorEvidence`"
                    )

        action_req_struct_block = _extract_top_level_block(
            ag_clean, r"^structure\s+ActionRequest\b"
        )
        if action_req_struct_block is None:
            errors.append(f"{action_gate_path}: estrutura `ActionRequest` não encontrada")
        else:
            for req_field in (
                "expectedPolicyEpoch",
                "activePolicyEpoch",
                "planHalted",
                "oodHorizonViolated",
            ):
                if not re.search(rf"\b{req_field}\b", action_req_struct_block):
                    errors.append(
                        f"{action_gate_path}: campo `{req_field}` ausente em `structure ActionRequest`"
                    )

        s7_struct_block = _extract_top_level_block(ag_clean, r"^structure\s+SeamS7Check\b")
        if s7_struct_block is None or not re.search(
            r"\bpreregRefutationHashNonZero\b", s7_struct_block
        ):
            errors.append(
                f"{action_gate_path}: campo `preregRefutationHashNonZero` ausente em `structure SeamS7Check`"
            )

        check_epoch_block = _extract_top_level_block(ag_clean, r"^def\s+checkPolicyEpoch\b")
        if check_epoch_block is None or ".REJECTED_STALE_POLICY_EPOCH" not in check_epoch_block:
            errors.append(
                f"{action_gate_path}: predicado `def checkPolicyEpoch` ausente ou sem `.REJECTED_STALE_POLICY_EPOCH`"
            )

        check_horizon_block = _extract_top_level_block(ag_clean, r"^def\s+checkPlanHorizon\b")
        if (
            check_horizon_block is None
            or ".REJECTED_PLAN_HALTED" not in check_horizon_block
            or ".REJECTED_OOD_HORIZON_VIOLATION" not in check_horizon_block
        ):
            errors.append(
                f"{action_gate_path}: predicado `def checkPlanHorizon` ausente ou sem "
                "`.REJECTED_PLAN_HALTED`/`.REJECTED_OOD_HORIZON_VIOLATION`"
            )

        check_wl_block = _extract_top_level_block(ag_clean, r"^def\s+checkWorkloadIdBinding\b")
        if check_wl_block is None or ".REJECTED_WORKLOAD_ID_MISMATCH" not in check_wl_block:
            errors.append(
                f"{action_gate_path}: predicado `def checkWorkloadIdBinding` ausente ou sem `.REJECTED_WORKLOAD_ID_MISMATCH`"
            )

        check_scheme_block = _extract_top_level_block(ag_clean, r"^def\s+checkModelProofScheme\b")
        if check_scheme_block is None or "checkWorkloadIdBinding" not in check_scheme_block:
            errors.append(
                f"{action_gate_path}: `def checkModelProofScheme` deve invocar `checkWorkloadIdBinding`"
            )

        check_s7_block = _extract_top_level_block(ag_clean, r"^def\s+checkSeamS7\b")
        if (
            check_s7_block is None
            or "preregRefutationHashNonZero" not in check_s7_block
            or ".REJECTED_MISSING_PREREG_REFUTATION" not in check_s7_block
        ):
            errors.append(
                f"{action_gate_path}: `def checkSeamS7` deve validar `preregRefutationHashNonZero` "
                "retornando `.REJECTED_MISSING_PREREG_REFUTATION`"
            )

        if exec_action_block is not None:
            for required_exec_token in (
                "checkPolicyEpoch",
                "checkPlanHorizon",
                "entry.refuted",
                ".REJECTED_MODEL_REFUTED",
            ):
                if required_exec_token not in exec_action_block:
                    errors.append(
                        f"{action_gate_path}: `def executeAction` deve referenciar `{required_exec_token}`"
                    )

        production_fail_closed_theorems: tuple[tuple[str, str], ...] = (
            ("model_refuted_blocks_execution", "REJECTED_MODEL_REFUTED"),
            ("stale_policy_epoch_blocks_execution", "REJECTED_STALE_POLICY_EPOCH"),
            ("workload_id_mismatch_blocks_execution", "REJECTED_WORKLOAD_ID_MISMATCH"),
            ("ood_horizon_violation_blocks_execution", "REJECTED_OOD_HORIZON_VIOLATION"),
            ("plan_halted_blocks_execution", "REJECTED_PLAN_HALTED"),
            ("missing_prereg_refutation_blocks_execution", "REJECTED_MISSING_PREREG_REFUTATION"),
        )
        for thm_name, reason_code in production_fail_closed_theorems:
            thm_block = _extract_top_level_block(ag_source, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in (f".{reason_code}", "chat_calls = 0", "lastNonce = prevNonce"):
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
                        )

        example_blocks = [
            block
            for kind, _name, block in _iter_lean_top_level_declarations(ag_clean)
            if kind == "example"
        ]
        for _thm_name, reason_code in production_fail_closed_theorems:
            if not any(f".{reason_code}" in ex_block for ex_block in example_blocks):
                errors.append(
                    f"{action_gate_path}: testemunha de anti-vacuidade (`example`) ausente para `.{reason_code}`"
                )

        # Verificações de paridade fail-closed da fronteira de agência (`AgencyThreshold` / OW-G2).
        agency_threshold_block = _extract_top_level_block(
            ag_clean, r"^inductive\s+AgencyThreshold\b"
        )
        if agency_threshold_block is None:
            errors.append(
                f"{action_gate_path}: tipo indutivo `AgencyThreshold` não encontrado "
                "(requerido para paridade OW-G2 com `ActionGate.sol`)"
            )
        else:
            for ctor in ("EPISTEMIC_ADVISORY", "INFRASTRUCTURAL_EXECUTABLE"):
                if not re.search(rf"\|\s*{ctor}\b", agency_threshold_block):
                    errors.append(
                        f"{action_gate_path}: construtor `{ctor}` ausente em `inductive AgencyThreshold`"
                    )

        classify_agency_block = _extract_top_level_block(
            ag_clean, r"^def\s+classifyAgencyThreshold\b"
        )
        if classify_agency_block is None:
            errors.append(
                f"{action_gate_path}: definição `def classifyAgencyThreshold` não encontrada"
            )
        else:
            if not re.search(r"\|\s*\.CHAT\s*=>\s*\.EPISTEMIC_ADVISORY\b", classify_agency_block):
                errors.append(
                    f"{action_gate_path}: `classifyAgencyThreshold` deve mapear `.CHAT => .EPISTEMIC_ADVISORY`"
                )
            for exec_action_ctor in ("TOOL_CALL", "STATE_TRANSITION"):
                if not re.search(
                    rf"\|\s*\.{exec_action_ctor}\s*=>\s*\.INFRASTRUCTURAL_EXECUTABLE\b",
                    classify_agency_block,
                ):
                    errors.append(
                        f"{action_gate_path}: `classifyAgencyThreshold` deve mapear "
                        f"`.{exec_action_ctor} => .INFRASTRUCTURAL_EXECUTABLE`"
                    )

        check_agency_block = _extract_top_level_block(ag_clean, r"^def\s+checkAgencyThreshold\b")
        if check_agency_block is None:
            errors.append(
                f"{action_gate_path}: definição `def checkAgencyThreshold` não encontrada"
            )
        else:
            for required_token in (
                "classifyAgencyThreshold",
                ".INFRASTRUCTURAL_EXECUTABLE",
                ".REJECTED_OPEN_WEIGHT_ADVISORY_ONLY",
            ):
                if required_token not in check_agency_block:
                    errors.append(
                        f"{action_gate_path}: `def checkAgencyThreshold` deve referenciar `{required_token}`"
                    )

        exec_agency_block = _extract_top_level_block(
            ag_clean, r"^def\s+executeActionWithAgencyThreshold\b"
        )
        if exec_agency_block is None:
            errors.append(
                f"{action_gate_path}: definição `def executeActionWithAgencyThreshold` não encontrada"
            )
        else:
            for required_token in ("checkAgencyThreshold", "mkRejectedReceipt"):
                if required_token not in exec_agency_block:
                    errors.append(
                        f"{action_gate_path}: `def executeActionWithAgencyThreshold` deve referenciar `{required_token}`"
                    )

        agency_threshold_theorems: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "tool_call_open_weight_without_attestation_blocks_execution",
                (
                    ".TOOL_CALL",
                    ".REJECTED_OPEN_WEIGHT_ADVISORY_ONLY",
                    "chat_calls = 0",
                    "lastNonce = prevNonce",
                ),
            ),
            (
                "state_transition_open_weight_without_attestation_blocks_execution",
                (
                    ".STATE_TRANSITION",
                    ".REJECTED_OPEN_WEIGHT_ADVISORY_ONLY",
                    "chat_calls = 0",
                    "lastNonce = prevNonce",
                ),
            ),
            (
                "agency_threshold_non_approved_blocks_chat_and_preserves_nonce",
                ("executeActionWithAgencyThreshold", "chat_calls = 0", "lastNonce = prevNonce"),
            ),
        )
        for thm_name, required_tokens in agency_threshold_theorems:
            thm_block = _extract_top_level_block(ag_source, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
                        )

        for exec_action_ctor in ("TOOL_CALL", "STATE_TRANSITION"):
            if not any(
                f".{exec_action_ctor}" in ex_block
                and ".REJECTED_OPEN_WEIGHT_ADVISORY_ONLY" in ex_block
                and "chat_calls = 0" in ex_block
                for ex_block in example_blocks
            ):
                errors.append(
                    f"{action_gate_path}: testemunha negativa de anti-vacuidade (`example`) ausente para "
                    f"`.{exec_action_ctor}` -> `.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY` com `chat_calls = 0`"
                )

        # Verificações de paridade fail-closed para teto de gás (`REJECTED_MAX_GAS_UNSET`)
        # e falha de execução/OOM de `IChatModel.chat` (`REJECTED_GAS_LIMIT_EXCEEDED` / `!chatOk`)
        # conforme `ActionGate.sol:L1171-L1194`.
        gas_outcome_struct = _extract_top_level_block(
            ag_clean, r"^structure\s+GasExecutionOutcome\b"
        )
        if gas_outcome_struct is None:
            errors.append(
                f"{action_gate_path}: estrutura `structure GasExecutionOutcome` não encontrada "
                "(requerida para modelar `maxGasOk`/`maxGas`/`chatOk`/`gasUsed`)"
            )
        else:
            for field in ("maxGasOk", "maxGas", "chatOk", "gasUsed"):
                if not re.search(rf"\b{field}\b", gas_outcome_struct):
                    errors.append(
                        f"{action_gate_path}: campo `{field}` ausente em `structure GasExecutionOutcome`"
                    )

        gas_receipt_struct = _extract_top_level_block(ag_clean, r"^structure\s+GasGateReceipt\b")
        if gas_receipt_struct is None:
            errors.append(
                f"{action_gate_path}: estrutura `structure GasGateReceipt` não encontrada "
                "(requerida para registrar `gasRecorded : Nat` no recibo)"
            )
        else:
            if not re.search(r"\bgasRecorded\s*:\s*Nat\b", gas_receipt_struct):
                errors.append(
                    f"{action_gate_path}: campo `gasRecorded : Nat` ausente em `structure GasGateReceipt`"
                )

        exec_gas_outcome_block = _extract_top_level_block(
            ag_clean, r"^def\s+executeActionWithGasOutcome\b"
        )
        if exec_gas_outcome_block is None:
            errors.append(
                f"{action_gate_path}: definição `def executeActionWithGasOutcome` não encontrada"
            )
        else:
            for required_token in (
                ".REJECTED_MAX_GAS_UNSET",
                ".REJECTED_GAS_LIMIT_EXCEEDED",
                "gasRecorded",
                "lastNonce := prevNonce",
                "lastNonce := req.nonce",
            ):
                if required_token not in exec_gas_outcome_block:
                    errors.append(
                        f"{action_gate_path}: `def executeActionWithGasOutcome` deve referenciar `{required_token}`"
                    )

        gas_limit_theorems: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "max_gas_unset_blocks_chat_and_restores_nonce",
                (
                    "executeActionWithGasOutcome",
                    ".REJECTED_MAX_GAS_UNSET",
                    "chat_calls = 0",
                    "lastNonce = prevNonce",
                    "gasRecorded = 0",
                ),
            ),
            (
                "chat_oom_consumes_nonce_and_records_gas",
                (
                    "executeActionWithGasOutcome",
                    ".REJECTED_GAS_LIMIT_EXCEEDED",
                    "lastNonce = req.nonce",
                    "gasRecorded = gas.gasUsed",
                ),
            ),
        )
        for thm_name, required_tokens in gas_limit_theorems:
            thm_block = _extract_top_level_block(ag_clean, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
                        )

        if not any(
            "executeActionWithGasOutcome" in ex_block
            and ".REJECTED_MAX_GAS_UNSET" in ex_block
            and "chat_calls = 0" in ex_block
            and "gasRecorded = 0" in ex_block
            for ex_block in example_blocks
        ):
            errors.append(
                f"{action_gate_path}: testemunha negativa de anti-vacuidade (`example`) ausente para "
                "`.REJECTED_MAX_GAS_UNSET` com `chat_calls = 0` e `gasRecorded = 0`"
            )

        if not any(
            "executeActionWithGasOutcome" in ex_block
            and ".REJECTED_GAS_LIMIT_EXCEEDED" in ex_block
            and "lastNonce = 5" in ex_block
            and "gasRecorded =" in ex_block
            for ex_block in example_blocks
        ):
            errors.append(
                f"{action_gate_path}: testemunha negativa de anti-vacuidade (`example`) ausente para "
                "`.REJECTED_GAS_LIMIT_EXCEEDED` com nonce consumido e `gasRecorded`"
            )

        # Verificações de paridade fail-closed para `maxGas` (`arkhe-chain#2877`) e
        # anti-griefing pós-chamada `!chatOk` com `SafetyPlane.recordGasConsumption` (`arkhe-chain#2969`).
        exec_gas_block = _extract_top_level_block(ag_clean, r"^def\s+executeActionWithGasBudget\b")
        if exec_gas_block is None:
            errors.append(
                f"{action_gate_path}: definição `def executeActionWithGasBudget` não encontrada"
            )
        else:
            for required_token in (
                "recordGasConsumption",
                ".REJECTED_MAX_GAS_UNSET",
                ".REJECTED_GAS_LIMIT_EXCEEDED",
            ):
                if required_token not in exec_gas_block:
                    errors.append(
                        f"{action_gate_path}: `def executeActionWithGasBudget` deve referenciar `{required_token}`"
                    )

        gas_budget_theorems: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "max_gas_budget_unset_blocks_chat_and_restores_nonce",
                (
                    "executeActionWithGasBudget",
                    ".REJECTED_MAX_GAS_UNSET",
                    "chat_calls = 0",
                    "lastNonce = prevNonce",
                    "windowGasUsed",
                ),
            ),
            (
                "chat_oom_records_gas_and_consumes_nonce",
                (
                    "executeActionWithGasBudget",
                    ".REJECTED_GAS_LIMIT_EXCEEDED",
                    "lastNonce = req.nonce",
                    "windowGasUsed",
                ),
            ),
        )
        for thm_name, required_tokens in gas_budget_theorems:
            thm_block = _extract_top_level_block(ag_clean, rf"^theorem\s+{thm_name}\b")
            if thm_block is None:
                errors.append(f"{action_gate_path}: teorema `{thm_name}` não encontrado")
            else:
                for token in required_tokens:
                    if token not in thm_block:
                        errors.append(
                            f"{action_gate_path}: teorema `{thm_name}` deve referenciar `{token}`"
                        )

        gas_witness_specs: tuple[tuple[str, tuple[str, ...]], ...] = (
            (
                "REJECTED_MAX_GAS_UNSET",
                (
                    "executeActionWithGasBudget",
                    ".REJECTED_MAX_GAS_UNSET",
                    "chat_calls = 0",
                    "decide",
                ),
            ),
            (
                "REJECTED_GAS_LIMIT_EXCEEDED",
                (
                    "executeActionWithGasBudget",
                    ".REJECTED_GAS_LIMIT_EXCEEDED",
                    "windowGasUsed",
                    "decide",
                ),
            ),
            (
                "APPROVED (gasUsed > 0)",
                (
                    "executeActionWithGasBudget",
                    ".APPROVED",
                    "windowGasUsed",
                    "decide",
                ),
            ),
        )
        for witness_label, required_tokens in gas_witness_specs:
            if not any(
                all(token in ex_block for token in required_tokens) for ex_block in example_blocks
            ):
                errors.append(
                    f"{action_gate_path}: testemunha de anti-vacuidade (`example ... := by decide`) "
                    f"ausente para `{witness_label}` em `executeActionWithGasBudget`"
                )

    lean_files_to_scan: list[Path] = []
    if root_module.is_file():
        lean_files_to_scan.append(root_module)
    else:
        errors.append(f"módulo raiz ausente: {root_module}")

    if seams_dir.is_dir():
        lean_files_to_scan.extend(sorted(seams_dir.glob("*.lean")))

    for lean_file in lean_files_to_scan:
        raw_source = lean_file.read_text(encoding="utf-8")
        cleaned = strip_lean_comments(raw_source)
        if LEGACY_GATE_STATUS_RE.search(cleaned):
            errors.append(
                f"{lean_file}: tipo obsoleto `GateStatus` detectado (deve ser removido em favor de `ReasonCode`)"
            )
        if re.search(r"\b(?:sorry|admit|axiom)\b", cleaned):
            errors.append(
                f"{lean_file}: prova incompleta ou axioma não construtivo (`sorry`/`admit`/`axiom`) "
                "proibido no módulo formal AgievmSeams"
            )
        for symbol in OBSOLETE_SYMBOLS:
            if symbol in raw_source:
                errors.append(
                    f"{lean_file}: referência ao símbolo obsoleto `{symbol}` encontrada "
                    "(substituir por `ActionGate._preflightAndExecute`)"
                )
        for citation in OBSOLETE_ACTION_GATE_CITATIONS:
            if citation in raw_source:
                errors.append(
                    f"{lean_file}: citação de linha obsoleta `{citation}` encontrada "
                    "(alinhar ao `contracts/agievm/src/ActionGate.sol` canônico)"
                )

    errors.extend(check_benchmark_agnostic_transitions(lean_files_to_scan))

    if arkhe_chain_dir is not None:
        errors.extend(
            check_live_arkhe_chain_parity(
                arkhe_chain_dir,
                seams,
                actual_codes,
                action_gate_lean_path=action_gate_path,
            )
        )

    return errors, len(expected_codes), len(actual_codes), len(actual_fields)


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description=(
            "Verifica paridade entre os módulos Lean `lean-ethereum/AgievmSeams/`, "
            "o manifesto canônico `lean-ethereum/agievm_manifest.json` gerado por `arkhe-chain` e "
            "opcionalmente os contratos Solidity ao vivo do AGIEVM."
        )
    )
    parser.add_argument(
        "positional_root_module",
        nargs="?",
        type=Path,
        default=None,
        help="Caminho posicional opcional para o módulo raiz AgievmSeams.lean.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=repo_root / "lean-ethereum/agievm_manifest.json",
        help="Caminho para o manifesto canônico gerado por arkhe-chain (contracts/agievm/abi/manifest.json).",
    )
    parser.add_argument(
        "--expected-manifest-sha256",
        type=str,
        default=None,
        help="SHA-256 imutável esperado do arquivo de manifesto canônico.",
    )
    parser.add_argument(
        "--seams-dir",
        type=Path,
        default=repo_root / "lean-ethereum/AgievmSeams",
        help="Diretório contendo os submódulos Lean AgievmSeams.",
    )
    parser.add_argument(
        "--root-module",
        type=Path,
        default=repo_root / "lean-ethereum/AgievmSeams.lean",
        help="Caminho para o módulo raiz AgievmSeams.lean.",
    )
    parser.add_argument(
        "--arkhe-chain-dir",
        type=Path,
        default=None,
        help="Diretório opcional do repositório `rafael-arkhe/arkhe-chain` para checagem cross-repo ao vivo.",
    )
    args = parser.parse_args(argv)
    root_module = args.positional_root_module or args.root_module

    errors, expected_code_count, actual_code_count, field_count = check_parity(
        args.manifest,
        args.seams_dir,
        root_module,
        expected_manifest_sha256=args.expected_manifest_sha256,
        arkhe_chain_dir=args.arkhe_chain_dir,
    )
    if errors:
        for err in errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    live_suffix = f" e contratos ao vivo em {args.arkhe_chain_dir}" if args.arkhe_chain_dir else ""
    print(
        f"ok: {expected_code_count}/{expected_code_count} códigos Solidity "
        f"({actual_code_count} construtores `ReasonCode` incluindo Seam S6), "
        f"{field_count}/{field_count} campos de `IChatModel.Answer` (read, reply, seed), "
        f"OpenAC+ G0 (etapas 0 e 7), `require_registered_claim`, semântica high-s/orçamento/citações Solidity "
        f"e `replay()` S3 desacoplado sincronizados com {args.manifest}{live_suffix}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
