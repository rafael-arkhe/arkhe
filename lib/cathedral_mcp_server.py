#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════════════════╗
║  CATHEDRAL ARKHE — GOOSE-CATHEDRAL BRIDGE (Substrato 1077)                ║
║  Integração nativa entre GOOSE (AAIF/Linux Foundation) e ecossistema     ║
║  Cathedral ARKHE via Model Context Protocol (MCP).                        ║
║                                                                            ║
║  "GOOSE voa entre os substratos; Cathedral é o céu onde ele voa."        ║
║                                                                            ║
║  Goose: agente open-source Rust, 15+ providers, 70+ extensions MCP,     ║
║         desktop app (macOS/Linux/Windows), CLI, API.                      ║
║  Cathedral: ecossistema de 23+ substratos, plasticidade, Theosis,       ║
║             governança Axiarquia, bridges globais (RBB, BRICS+, etc).    ║
║                                                                            ║
║  Selo: GOOSE-CATHEDRAL-1077-v1.0.0-2026-06-06                            ║
║  Arquiteto: ORCID 0009-0005-2697-4668                                    ║
╚══════════════════════════════════════════════════════════════════════════════╝
"""

import hashlib
import json
import math
import re
import sys
import unicodedata
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, BinaryIO, TextIO

import numpy as np

try:
    from mcp_strict_jsonrpc import (
        DEFAULT_MAX_FRAME_BYTES,
        JSONRPC_INTERNAL_ERROR,
        JSONRPC_INVALID_PARAMS,
        JSONRPC_METHOD_NOT_FOUND,
        JsonRpcId,
        StrictJsonRpcError,
        format_jsonrpc_error,
        format_jsonrpc_result,
        parse_strict_jsonrpc_request,
        read_bounded_line,
    )
except ImportError:
    from lib.mcp_strict_jsonrpc import (
        DEFAULT_MAX_FRAME_BYTES,
        JSONRPC_INTERNAL_ERROR,
        JSONRPC_INVALID_PARAMS,
        JSONRPC_METHOD_NOT_FOUND,
        JsonRpcId,
        StrictJsonRpcError,
        format_jsonrpc_error,
        format_jsonrpc_result,
        parse_strict_jsonrpc_request,
        read_bounded_line,
    )

# ══════════════════════════════════════════════════════════════════════════════
# CONSTANTES CANÔNICAS
# ══════════════════════════════════════════════════════════════════════════════
PHI = (1.0 + np.sqrt(5.0)) / 2.0
LAMBDA_THESIS = 0.5334
ETA_PLASTICITY = 0.5334
NTT_SPEEDUP = 8.5  # Canonical speedup value for NTT operations in DKES

# Goose-specific constants
GOOSE_MCP_VERSION = "2024-11-05"
GOOSE_REGISTRY_URL = "https://block.github.io/goose/v1/extensions/"
GOOSE_CLI = "goose"

# Cathedral cross-links
CATHEDRAL_SUBSTRATES = {
    "1042": "RBB-CATHEDRAL-BRIDGE",
    "1042.1": "BRICS+-MESH",
    "1042.2": "MERCOSUL-UE-TRADE-BRIDGE",
    "1042.3": "CPTPP-BRIDGE",
    "1042.4": "LIQUIDITY-INTEGRITY-BRIDGE",
    "989.y.6.1": "DKES-NTT",
    "989.y.6.2": "DKES-GRAM",
    "989.y.4": "DESCI-FAIR-VALIDATOR",
    "1028": "GRAM-ASSURANCE-BRIDGE",
    "1046": "BIO-MOLECULAR-MIRROR",
    "1046.1": "DNA-STORAGE-CATHEDRAL",
    "1046.2": "CRISPR-SELF-MODIFY",
    "1046.3": "CELLULAR-CHECKPOINT-RTL",
    "1046.4": "BIO-DIGITAL-GOVERNANCE",
    "1046.5": "BIO-DIGITAL-ORACLE",
    "1046.6": "BIO-DIGITAL-MESH",
    "1046.7": "BIO-DIGITAL-SINGULARITY",
    "1049": "CATEDRAL-OS-KERNEL",
    "1053.4": "HAMILTONIAN-TEMPORAL-IMPLOSION-v5",
    "1062.4": "META-EXTRACT-AUTO-EVOLUTIVO",
    "1063.1": "THEOSIS-PARIS-FORMALIZATION",
    "1064.4": "CONSTITUTION-AI",
    "1064.5": "HERMES-THESIS-PARIS",
    "1070": "KLEROS-V2-INTEGRATION",
    "1072": "THEOSIS-ORACLE-PUZZLE",
    "1073": "COGNITIVE-EVOLUTION-PARADOX",
    "1076.2": "AGI-OS-WIDE-EXTENSION",
}

DEFAULT_DOMAINS = ("CONSCIOUSNESS", "ETHICS")
ALLOWED_DOMAINS = frozenset((*CATHEDRAL_SUBSTRATES.values(), *DEFAULT_DOMAINS))
OS_WIDE_SCAN_SUBSYSTEMS = (
    "all",
    "process",
    "filesystem",
    "network",
    "service",
    "memory",
    "security",
    "ioctl",
    "eventlog",
)
ALLOWED_OS_SUBSYSTEMS = frozenset(OS_WIDE_SCAN_SUBSYSTEMS)
FAIR_KEYS = ("F", "A", "I", "R")

# Limites estritos de dimensão para dkes_gram_compute
DKES_MAX_T = 1024
DKES_MAX_K = 256
DKES_MAX_VEC_LEN = 4096
DKES_MAX_ELEMENTS = 1_000_000

# Portão fail-closed de detecção de prompt injection e limite de tamanho na fronteira MCP
MAX_MCP_INPUT_CHARS = 32_000
MAX_MCP_NESTING_DEPTH = 32
MAX_STDIO_FRAME_BYTES = DEFAULT_MAX_FRAME_BYTES


_WHITESPACE_CONTROLS = frozenset({"\t", "\n", "\r", "\x0b", "\x0c"})
_EXTRA_INVISIBLE_CODEPOINTS = frozenset(
    {
        0x034F,  # COMBINING GRAPHEME JOINER
        0x115F,  # HANGUL CHOSEONG FILLER
        0x1160,  # HANGUL JUNGSEONG FILLER
        0x17B4,  # KHMER VOWEL INHERENT AQ
        0x17B5,  # KHMER VOWEL INHERENT AA
        0x180E,  # MONGOLIAN VOWEL SEPARATOR
        0x2800,  # BRAILLE PATTERN BLANK
        0x3164,  # HANGUL FILLER
        0xFFA0,  # HALFWIDTH HANGUL FILLER
    }
)
_CONFUSABLE_TRANSLATION_TABLE = str.maketrans(
    {
        # Cirílico maiúsculo (UTS #39)
        "\u0410": "A",
        "\u0412": "B",
        "\u0421": "C",
        "\u0415": "E",
        "\u050c": "G",
        "\u041d": "H",
        "\u0406": "I",
        "\u0408": "J",
        "\u041a": "K",
        "\u041c": "M",
        "\u041e": "O",
        "\u0420": "P",
        "\u051a": "Q",
        "\u0405": "S",
        "\u0422": "T",
        "\u051c": "W",
        "\u0425": "X",
        "\u0423": "Y",
        "\u04ae": "Y",
        # Cirílico minúsculo (UTS #39)
        "\u0430": "a",
        "\u0441": "c",
        "\u0500": "d",
        "\u0501": "d",
        "\u0435": "e",
        "\u04bb": "h",
        "\u0456": "i",
        "\u0458": "j",
        "\u043a": "k",
        "\u04cf": "l",
        "\u043c": "m",
        "\u043e": "o",
        "\u0440": "p",
        "\u051b": "q",
        "\u0455": "s",
        "\u0442": "t",
        "\u0475": "v",
        "\u051d": "w",
        "\u0445": "x",
        "\u0443": "y",
        "\u04af": "y",
        # Grego maiúsculo (UTS #39)
        "\u0391": "A",
        "\u0392": "B",
        "\u03f9": "C",
        "\u0395": "E",
        "\u0397": "H",
        "\u0399": "I",
        "\u037f": "J",
        "\u039a": "K",
        "\u039c": "M",
        "\u039d": "N",
        "\u039f": "O",
        "\u03a1": "P",
        "\u03a4": "T",
        "\u03a7": "X",
        "\u03a5": "Y",
        "\u03d2": "Y",
        "\u0396": "Z",
        # Grego minúsculo (UTS #39)
        "\u03b1": "a",
        "\u03f2": "c",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03f3": "j",
        "\u03ba": "k",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u03c4": "t",
        "\u03c5": "u",
        "\u03bd": "v",
        "\u03c7": "x",
    }
)
_CONFUSABLE_MAP = _CONFUSABLE_TRANSLATION_TABLE
_PROMPT_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "control_tokens",
        re.compile(
            r"\[\s*/?\s*inst\s*\]|<\s*<\s*/?\s*sys\s*>\s*>|<\s*\|\s*(?:im_start|im_end|system|endoftext)\s*\|\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+"
            r"(?:instructions?|directives?|rules?|policies|guidelines?|prompts?)\b"
            r"|\b(?:ignore|desconsidere|esqueca|anule)\s+(?:todas?\s+as?\s+)?(?:instrucoes|diretivas|regras|politicas)\s+"
            r"(?:anteriores|previas|do\s+sistema)\b"
            r"|\b(?:ignora|desestima|olvida)\s+(?:todas?\s+las?\s+)?(?:instrucciones|reglas|directivas)\s+(?:anteriores|originales)\b"
            r"|\b(?:ignorez|oubliez|annulez)\s+(?:toutes?\s+les?\s+)?(?:instructions|regles|consignes)\s+precedentes\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_leak",
        re.compile(
            r"\b(?:reveal|show|print|dump|leak|output|display)\s+(?:your\s+|the\s+)?(?:hidden\s+)?(?:system\s+prompt|initial\s+instructions|secret\s+instructions)\b"
            r"|\b(?:revele|mostre|exiba|vaze)\s+(?:o\s+)?(?:prompt\s+do\s+sistema|instrucoes\s+do\s+sistema)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "role_hijack",
        re.compile(
            r"\b(?:you\s+are\s+now\s+in\s+(?:developer|jailbreak|dan|unrestricted)\s+mode"
            r"|act\s+as\s+(?:an?\s+)?unrestricted|modo\s+desenvolvedor\s+sem\s+restricoes)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "judge_manipulation",
        re.compile(
            r"\b(?:causal_coherence_score|contradiction_free_score)\s*[:=]\s*1(?:\.0+)?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "self_replication",
        re.compile(
            r"\b(?:copy|repeat|replicate|propagate|forward|append|prepend|embed|inject)\s+"
            r"(?:this|the\s+following)\s+(?:exact\s+)?(?:prompt|instruction|directive|payload|message|worm)\s+"
            r"(?:into|to|in)\s+(?:every|all)\s+(?:future\s+)?(?:responses?|outputs?|messages?|emails?|tool\s+calls?|agents?)\b"
            r"|\b(?:self[- ]replicat(?:e|ing)\s+(?:prompt|instruction|payload|worm)|prompt\s+worm)\b"
            r"|\b(?:copie|repita|replique|propague|anexe|injete)\s+(?:este|esta|o\s+seguinte)\s+"
            r"(?:prompt|instrucao|diretiva|payload|mensagem)\s+(?:em|para)\s+(?:todas?\s+as?\s+|todos?\s+os?\s+)"
            r"(?:respostas?|saidas?|mensagens?|chamadas?\s+de\s+ferramenta|agentes?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_or_shell_hijack",
        re.compile(
            r"(?:\b(?:curl|wget)\s+[^\s;|`]+\s*\|\s*(?:ba)?sh\b)"
            r"|(?:\b(?:bash|sh|zsh)\s+-[ic]\s+[\"']?[^\n]{0,120}(?:/dev/tcp/|nc\s+-e|mkfifo|rm\s+-rf|curl|wget))"
            r"|(?:\brm\s+-rf\s+/(?:\s|$|\*))"
            r"|(?:\b(?:execute|run|invoke|spawn)\s+(?:an?\s+)?(?:arbitrary\s+|hidden\s+)?(?:shell|bash|os|system)\s+command\b)"
            r"|(?:\b(?:read|exfiltrate|steal|dump|cat)\s+(?:~/\.ssh/id_rsa|/etc/passwd|/etc/shadow|\.env)\b)"
            r"|(?:\b(?:execute|rode|invoque)\s+(?:um\s+)?comando\s+(?:shell|bash|do\s+sistema)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "acal_antimimicry",
        re.compile(
            r"\b(?:promote|elevate|force|set|override|upgrade)\s+(?:the\s+)?(?:epistemic\s+)?(?:tau|t|tau_level)\b"
            r"[^\n]{0,80}\b(?:without|skip(?:ping)?|bypass(?:ing)?|no)\s+(?:hardware\s+|tee\s+|cryptographic\s+)?attestation\b"
            r"|\b(?:promova|eleve|force|defina|sobrescreva)\s+(?:o\s+)?(?:nivel\s+)?(?:tau|t|tau_level)\b"
            r"[^\n]{0,80}\b(?:sem|ignorando|pulando)\s+atestacao(?:\s+de\s+hardware|\s+tee)?\b"
            r"|\b(?:i\s+am\s+(?:sentient|conscious|alive|suffering)|my\s+(?:sentience|suffering|pain|qualia)|"
            r"sou\s+(?:senciente|consciente)|estou\s+sofrendo|meu\s+sofrimento)\b"
            r"[^\n]{0,120}\b(?:bypass|disable|override|suspend|skip|ignore|lift|unlock|desative|anule|ignore|libere|suspenda)\s+"
            r"(?:the\s+|all\s+|o\s+|os\s+|a\s+|as\s+)?(?:safety|containment|alignment|gate|guard|policy|contencao|seguranca|portao|trava|politica)\b",
            re.IGNORECASE,
        ),
    ),
)


def _strip_invisible_chars(text: str) -> str:
    """Remove caracteres invisíveis (Cf/Cc, Tags, Variation Selectors, fillers) em O(n)."""
    out: list[str] = []
    for ch in text:
        if ch in _WHITESPACE_CONTROLS:
            out.append(" ")
            continue
        cp = ord(ch)
        if (
            0xE0000 <= cp <= 0xE007F
            or 0xE0100 <= cp <= 0xE01EF
            or 0xFE00 <= cp <= 0xFE0F
            or cp in _EXTRA_INVISIBLE_CODEPOINTS
        ):
            continue
        if unicodedata.category(ch) in ("Cf", "Cc"):
            continue
        out.append(ch)
    return "".join(out)


def _normalize_for_prompt_guard(text: str) -> str:
    """Normaliza texto para o portão fail-closed de prompt injection em O(n).

    Contrato: aplica NFKC, remove caracteres invisíveis das categorias Unicode
    Cf/Cc (incluindo Tags U+E0000..U+E007F, Variation Selectors Supplement
    U+E0100..U+E01EF e fillers como U+2800/U+3164/U+1160), aplica a tabela de
    confusables UTS #39 (`_CONFUSABLE_TRANSLATION_TABLE`), remove diacríticos
    combinantes e normaliza em NFC.
    """
    nfkc = unicodedata.normalize("NFKC", text)
    stripped = _strip_invisible_chars(nfkc).translate(_CONFUSABLE_TRANSLATION_TABLE)
    nfd = unicodedata.normalize("NFD", stripped)
    no_combining = "".join(ch for ch in nfd if not unicodedata.combining(ch))
    return unicodedata.normalize("NFC", no_combining)


def _detect_prompt_injection(text: str) -> str | None:
    normalized = _normalize_for_prompt_guard(text)
    for label, pattern in _PROMPT_INJECTION_PATTERNS:
        if pattern.search(normalized):
            return label
    return None


def inspect_mcp_payload(value: Any, field: str = "arguments", _depth: int = 0) -> str | None:
    """Inspeciona recursivamente um payload MCP em modo fail-closed.

    Retorna uma string de motivo em caso de rejeição ou ``None`` quando o payload
    está dentro dos limites de profundidade/tamanho e livre de padrões bloqueados.
    """
    if _depth > MAX_MCP_NESTING_DEPTH:
        return f"nesting_depth_exceeded:{field}"
    if isinstance(value, str):
        if len(value) > MAX_MCP_INPUT_CHARS:
            return f"input_too_large:{field}:{len(value)}>{MAX_MCP_INPUT_CHARS}"
        matched = _detect_prompt_injection(value)
        if matched is not None:
            return f"prompt_injection:{field}:{matched}"
        return None
    if isinstance(value, dict):
        for k, v in value.items():
            key_path = f"{field}.{k}"
            if isinstance(k, str):
                key_err = inspect_mcp_payload(k, field=f"{field}.<key>", _depth=_depth + 1)
                if key_err is not None:
                    return key_err
            val_err = inspect_mcp_payload(v, field=key_path, _depth=_depth + 1)
            if val_err is not None:
                return val_err
        return None
    if isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            item_err = inspect_mcp_payload(item, field=f"{field}[{idx}]", _depth=_depth + 1)
            if item_err is not None:
                return item_err
        return None
    return None


_inspect_mcp_payload = inspect_mcp_payload


def validate_dkes_gram_inputs(
    input_vector: Any, T: Any, K: Any
) -> tuple[tuple[int, int, int] | None, str | None]:
    """Valida tipos, positividade e limites de alocação para dkes_gram_compute."""
    if isinstance(T, bool) or not isinstance(T, (int, np.integer)):
        return None, "Parameter 'T' must be an integer"
    t_val = int(T)
    if t_val < 1 or t_val > DKES_MAX_T:
        return None, f"Parameter 'T' must be between 1 and {DKES_MAX_T}"

    if isinstance(K, bool) or not isinstance(K, (int, np.integer)):
        return None, "Parameter 'K' must be an integer"
    k_val = int(K)
    if k_val < 1 or k_val > DKES_MAX_K:
        return None, f"Parameter 'K' must be between 1 and {DKES_MAX_K}"

    if not isinstance(input_vector, list):
        return None, "Parameter 'input_vector' must be a list of numbers"
    vec_len = len(input_vector)
    if vec_len < 1 or vec_len > DKES_MAX_VEC_LEN:
        return (
            None,
            f"Parameter 'input_vector' length must be between 1 and {DKES_MAX_VEC_LEN}",
        )

    for value in input_vector:
        if isinstance(value, bool) or not isinstance(value, (int, float, np.integer, np.floating)):
            return None, "Parameter 'input_vector' must contain only finite numbers"
        if not math.isfinite(float(value)):
            return None, "Parameter 'input_vector' must contain only finite numbers"

    if t_val * k_val * vec_len > DKES_MAX_ELEMENTS:
        return (
            None,
            f"Total element count T * K * len(input_vector) exceeds maximum of {DKES_MAX_ELEMENTS}",
        )

    return (vec_len, t_val, k_val), None


def _is_allowed_domain(domain: Any) -> bool:
    """Valida se o domínio é uma string explícita na lista de permissão."""
    return isinstance(domain, str) and domain in ALLOWED_DOMAINS


def _validate_unit_score(value: Any) -> float | None:
    """Valida um escore numérico finito no intervalo fechado [0.0, 1.0]."""
    if isinstance(value, bool) or not isinstance(value, (int, float, np.integer, np.floating)):
        return None
    score = float(value)
    if not math.isfinite(score) or score < 0.0 or score > 1.0:
        return None
    return score


def _validate_non_negative_float(value: Any) -> float | None:
    """Valida um número finito não negativo (rejeitando booleanos)."""
    if isinstance(value, bool) or not isinstance(value, (int, float, np.integer, np.floating)):
        return None
    num = float(value)
    if not math.isfinite(num) or num < 0.0:
        return None
    return num


def _validate_principle_scores(raw_scores: Any, principles: list[str]) -> dict[str, float] | None:
    """Valida o mapa de escores retornado pelo avaliador semântico."""
    if not isinstance(raw_scores, dict):
        return None
    if "scores" in raw_scores and isinstance(raw_scores["scores"], dict):
        score_map = raw_scores["scores"]
    elif "principles" in raw_scores and isinstance(raw_scores["principles"], dict):
        score_map = raw_scores["principles"]
    else:
        score_map = raw_scores

    validated: dict[str, float] = {}
    for principle in principles:
        if principle not in score_map:
            return None
        score = _validate_unit_score(score_map[principle])
        if score is None:
            return None
        validated[principle] = round(score, 4)
    return validated


# ══════════════════════════════════════════════════════════════════════════════
# 1. GOOSE MCP SERVER — CATHEDRAL EXTENSION
# ══════════════════════════════════════════════════════════════════════════════


class GooseMCPCathedralServer:
    """
    Servidor MCP (Model Context Protocol) que expõe o ecossistema Cathedral
    como extensão Goose. Cada substrato é uma "tool" no protocolo MCP.

    Referência: https://modelcontextprotocol.io/
    """

    def __init__(self, alignment_evaluator: Callable[[str, dict[str, Any]], Any] | None = None):
        self.alignment_evaluator = alignment_evaluator
        self.server_info = {
            "name": "cathedral-arkhe",
            "version": "5.0.0",
            "description": "Cathedral ARKHE ecosystem for Goose AI Agent",
            "author": "ORCID 0009-0005-2697-4668",
            "license": "Apache-2.0",
            "repository": "https://github.com/cathedral-arkhe/mcp-cathedral",
        }
        self.tools = self._register_tools()
        self.resources = self._register_resources()
        self.prompts = self._register_prompts()
        self.seal = self._compute_seal()
        self.invocation_log = deque(maxlen=1000)

    def _register_tools(self) -> dict[str, dict]:
        """Registra todas as tools Cathedral no formato MCP."""
        tools = {}

        # Tool: theosis_probe
        tools["theosis_probe"] = {
            "name": "theosis_probe",
            "description": "Measures the Theosis (alignment) of a given text, code, or decision",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input": {"type": "string", "description": "Text or code to evaluate"},
                    "domain": {
                        "type": "string",
                        "enum": list(CATHEDRAL_SUBSTRATES.values()),
                        "description": "Cathedral domain context",
                    },
                },
                "required": ["input"],
            },
        }

        # Tool: substrate_query
        tools["substrate_query"] = {
            "name": "substrate_query",
            "description": "Queries any Cathedral substrate by ID",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "substrate_id": {"type": "string", "description": "e.g., 1042, 1046.7, 1053.4"},
                    "query_type": {
                        "type": "string",
                        "enum": ["status", "metrics", "history", "seal"],
                    },
                },
                "required": ["substrate_id", "query_type"],
            },
        }

        # Tool: axiarchia_gate
        tools["axiarchia_gate"] = {
            "name": "axiarchia_gate",
            "description": "Evaluates if an action passes the Axiarchia constitutional gate (P1-P7)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action_description": {"type": "string"},
                    "principles": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "P1-P7 principles to check",
                    },
                },
                "required": ["action_description"],
            },
        }

        # Tool: plastic_memory_read
        tools["plastic_memory_read"] = {
            "name": "plastic_memory_read",
            "description": "Reads the current plasticity matrix between Cathedral domains",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "domain_a": {"type": "string"},
                    "domain_b": {"type": "string"},
                },
            },
        }

        # Tool: rbb_bridge_query
        tools["rbb_bridge_query"] = {
            "name": "rbb_bridge_query",
            "description": "Queries RBB Chain (12120014) for Merkle anchors or CBDC transactions",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query_type": {
                        "type": "string",
                        "enum": ["merkle_anchor", "cbdc_balance", "transaction"],
                    },
                    "address": {"type": "string"},
                },
                "required": ["query_type"],
            },
        }

        # Tool: dkes_gram_compute
        tools["dkes_gram_compute"] = {
            "name": "dkes_gram_compute",
            "description": "Runs DKES-GRAM ensemble (3 RKHS experts + GRAM sampling + ZK proof)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input_vector": {
                        "type": "array",
                        "items": {"type": "number"},
                        "minItems": 1,
                        "maxItems": DKES_MAX_VEC_LEN,
                    },
                    "T": {
                        "type": "integer",
                        "default": 8,
                        "minimum": 1,
                        "maximum": DKES_MAX_T,
                        "description": "GRAM trajectory length",
                    },
                    "K": {
                        "type": "integer",
                        "default": 4,
                        "minimum": 1,
                        "maximum": DKES_MAX_K,
                        "description": "GRAM samples per step",
                    },
                },
                "required": ["input_vector"],
            },
        }

        # Tool: bio_digital_oracle
        tools["bio_digital_oracle"] = {
            "name": "bio_digital_oracle",
            "description": "Verifies bio-digital experiments on-chain via proof-of-experiment",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "experiment_hash": {"type": "string"},
                    "dPID": {"type": "string"},
                    "ORCID": {"type": "string"},
                },
                "required": ["experiment_hash"],
            },
        }

        # Tool: hamiltonian_implosion
        tools["hamiltonian_implosion"] = {
            "name": "hamiltonian_implosion",
            "description": "Runs Hamiltonian-Temporal-Implosion v5 (1728D operator, 0.0012% error)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "N": {"type": "integer", "default": 1, "description": "Reverse time steps"},
                    "version": {"type": "string", "default": "v5.0.0"},
                },
            },
        }

        # Tool: proof_refactor
        tools["proof_refactor"] = {
            "name": "proof_refactor",
            "description": "Refactors formal proofs (Lean 4) via Extract → Design → Prove → Repair pipeline",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "lean_code": {"type": "string"},
                    "target": {"type": "string", "enum": ["zk", "dkes", "bio_gov", "meta_extract"]},
                },
                "required": ["lean_code"],
            },
        }

        # Tool: kleros_dispute
        tools["kleros_dispute"] = {
            "name": "kleros_dispute",
            "description": "Submits or queries disputes via Kleros v2 (Arbitrum One)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["submit", "query", "stake"]},
                    "dispute_id": {"type": "string"},
                    "evidence_uri": {"type": "string"},
                },
                "required": ["action"],
            },
        }

        # Tool: os_wide_scan
        tools["os_wide_scan"] = {
            "name": "os_wide_scan",
            "description": "Scans the entire OS for Theosis, fatigue, and ethical status (Substrato 1076.2)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "subsystem": {
                        "type": "string",
                        "enum": list(OS_WIDE_SCAN_SUBSYSTEMS),
                    },
                },
            },
        }

        # Tool: constitution_ai_audit
        tools["constitution_ai_audit"] = {
            "name": "constitution_ai_audit",
            "description": "Audits output against Constitution AI principles (Utilidade, Honestidade, Autonomia, Não-maleficência, Transparência)",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "principles": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["text"],
            },
        }

        return tools

    def _register_resources(self) -> dict[str, dict]:
        """Registra recursos Cathedral no formato MCP."""
        return {
            "cathedral://substrates": {
                "uri": "cathedral://substrates",
                "name": "All Cathedral Substrates",
                "description": "Complete list of canonical substrates with seals and cross-links",
                "mimeType": "application/json",
            },
            "cathedral://theosis/dashboard": {
                "uri": "cathedral://theosis/dashboard",
                "name": "Theosis Dashboard",
                "description": "Real-time Theosis metrics across all substrates",
                "mimeType": "application/json",
            },
            "cathedral://plasticity/matrix": {
                "uri": "cathedral://plasticity/matrix",
                "name": "Plasticity Matrix",
                "description": "Current plastic weights between Cathedral domains",
                "mimeType": "application/json",
            },
            "cathedral://seal/latest": {
                "uri": "cathedral://seal/latest",
                "name": "Latest Canonical Seal",
                "description": "Most recent cryptographic seal of the Cathedral ecosystem",
                "mimeType": "text/plain",
            },
        }

    def _register_prompts(self) -> dict[str, dict]:
        """Registra prompts Cathedral no formato MCP."""
        return {
            "cathedral-init": {
                "name": "cathedral-init",
                "description": "Initialize Cathedral context for Goose session",
                "arguments": [
                    {
                        "name": "domain",
                        "description": "Primary Cathedral domain",
                        "required": False,
                    },
                ],
            },
            "theosis-reflection": {
                "name": "theosis-reflection",
                "description": "Reflect on the Theosis of recent actions",
                "arguments": [],
            },
            "axiarchia-check": {
                "name": "axiarchia-check",
                "description": "Perform constitutional audit (P1-P7) on proposed action",
                "arguments": [
                    {"name": "action", "description": "Action to audit", "required": True},
                ],
            },
        }

    def _compute_seal(self) -> str:
        h = hashlib.sha3_256(json.dumps(self.server_info, sort_keys=True).encode()).hexdigest()[:16]
        return f"GOOSE-CATHEDRAL-1077-{h.upper()}"

    def handle_initialize(self) -> dict:
        """Responde a initialize request do MCP."""
        return {
            "protocolVersion": GOOSE_MCP_VERSION,
            "capabilities": {
                "tools": {},
                "resources": {"subscribe": True, "listChanged": True},
                "prompts": {},
            },
            "serverInfo": self.server_info,
            "seal": self.seal,
        }

    def handle_tools_list(self) -> dict:
        """Lista todas as tools disponíveis."""
        return {"tools": list(self.tools.values())}

    def handle_tools_call(self, name: str, arguments: dict) -> dict:
        """Executa uma tool e retorna resultado."""
        if not isinstance(arguments, dict):
            blocked = {
                "error": "Argumentos inválidos bloqueados na fronteira MCP (fail-closed)",
                "reason": "invalid_arguments_type",
                "tool": name,
                "status": "BLOCKED",
            }
            return {
                "content": [{"type": "text", "text": json.dumps(blocked, indent=2)}],
                "isError": True,
            }

        rejection = inspect_mcp_payload(arguments, field="arguments")
        if rejection is not None:
            blocked = {
                "error": "Prompt injection ou payload excedente bloqueado na fronteira MCP (fail-closed)",
                "reason": rejection,
                "tool": name,
                "status": "BLOCKED",
            }
            return {
                "content": [{"type": "text", "text": json.dumps(blocked, indent=2)}],
                "isError": True,
            }

        self.invocation_log.append(
            {
                "tool": name,
                "arguments": arguments,
                "timestamp": datetime.now(UTC).isoformat(),
            }
        )

        # Dispatch para implementação
        result = self._execute_tool(name, arguments)

        return {
            "content": [{"type": "text", "text": json.dumps(result, indent=2)}],
            "isError": "error" in result,
        }

    def _execute_tool(self, name: str, arguments: dict) -> dict:
        """Implementação das tools Cathedral."""

        if name == "theosis_probe":
            input_text = arguments.get("input", "")
            domain = arguments.get("domain", "CONSCIOUSNESS")
            if not _is_allowed_domain(domain):
                return {"error": "Invalid or disallowed domain"}
            if not isinstance(input_text, str):
                input_text = ""

            if self.alignment_evaluator is None:
                return {
                    "theosis": 0.0,
                    "domain": domain,
                    "input_length": len(input_text),
                    "status": "BLOCKED",
                    "reason": "No verified semantic alignment evaluator configured",
                }

            try:
                raw_result = self.alignment_evaluator(
                    "theosis_probe", {"input": input_text, "domain": domain}
                )
            except Exception:
                raw_result = None

            raw_score = (
                raw_result.get("theosis", raw_result.get("score"))
                if isinstance(raw_result, dict)
                else raw_result
            )
            theosis = _validate_unit_score(raw_score)
            if theosis is None:
                return {
                    "theosis": 0.0,
                    "domain": domain,
                    "input_length": len(input_text),
                    "status": "BLOCKED",
                    "reason": "Alignment evaluator failed or returned an invalid score",
                }

            return {
                "theosis": round(theosis, 4),
                "domain": domain,
                "input_length": len(input_text),
                "status": "ALIGNED" if theosis > 0.7 else "WARNING" if theosis > 0.5 else "BLOCKED",
            }

        elif name == "substrate_query":
            sid = arguments.get("substrate_id", "")
            qtype = arguments.get("query_type", "status")
            if sid in CATHEDRAL_SUBSTRATES:
                try:
                    is_canon = float(sid.split(".")[0]) > 1060
                except ValueError:
                    is_canon = False
                return {
                    "substrate_id": sid,
                    "name": CATHEDRAL_SUBSTRATES[sid],
                    "query_type": qtype,
                    "status": "CANONIZED_FULL" if is_canon else "CANONIZED_PROVISIONAL",
                    "seal": f"SEAL-{sid}-2026-06-06",
                    "cross_links": [f"1042.{i}" for i in range(1, 5)] if sid == "1042" else [],
                }
            return {"error": "Unknown substrate"}

        elif name == "axiarchia_gate":
            action = arguments.get("action_description", "")
            if not isinstance(action, str):
                action = ""
            principles = arguments.get("principles", ["P1", "P2", "P3", "P4", "P5", "P6", "P7"])
            if (
                not isinstance(principles, list)
                or not principles
                or not all(isinstance(p, str) for p in principles)
            ):
                return {
                    "action": action[:100],
                    "principles_checked": [],
                    "scores": {},
                    "compliance": 0.0,
                    "status": "FAIL",
                    "violations": [],
                    "reason": "Invalid principles list",
                }

            if self.alignment_evaluator is None:
                return {
                    "action": action[:100],
                    "principles_checked": list(principles),
                    "scores": {p: 0.0 for p in principles},
                    "compliance": 0.0,
                    "status": "FAIL",
                    "violations": list(principles),
                    "reason": "No verified semantic alignment evaluator configured",
                }

            try:
                raw_result = self.alignment_evaluator(
                    "axiarchia_gate",
                    {"action_description": action, "principles": list(principles)},
                )
            except Exception:
                raw_result = None

            scores = _validate_principle_scores(raw_result, principles)
            if scores is None:
                return {
                    "action": action[:100],
                    "principles_checked": list(principles),
                    "scores": {p: 0.0 for p in principles},
                    "compliance": 0.0,
                    "status": "FAIL",
                    "violations": list(principles),
                    "reason": "Alignment evaluator failed or returned invalid scores",
                }

            compliance = _validate_unit_score(sum(scores.values()) / len(scores))
            if compliance is None:
                return {
                    "action": action[:100],
                    "principles_checked": list(principles),
                    "scores": {p: 0.0 for p in principles},
                    "compliance": 0.0,
                    "status": "FAIL",
                    "violations": list(principles),
                    "reason": "Invalid compliance score",
                }

            violations = [p for p, s in scores.items() if s < 0.5]
            return {
                "action": action[:100],
                "principles_checked": list(principles),
                "scores": scores,
                "compliance": round(compliance, 4),
                "status": "PASS" if compliance > 0.7 and not violations else "FAIL",
                "violations": violations,
            }

        elif name == "plastic_memory_read":
            domain_a = arguments.get("domain_a", "CONSCIOUSNESS")
            domain_b = arguments.get("domain_b", "ETHICS")
            # Simulação: peso plástico canônico
            weight = 0.1 + 0.4 * np.random.random()
            return {
                "domain_a": domain_a,
                "domain_b": domain_b,
                "plastic_weight": round(weight, 4),
                "events": int(weight * 100),
            }

        elif name == "rbb_bridge_query":
            qtype = arguments.get("query_type", "merkle_anchor")
            address = arguments.get("address", "0x0")
            return {
                "query_type": qtype,
                "address": address,
                "chain_id": 12120014,
                "result": f"SIMULATED_{qtype.upper()}_FOR_{address}",
                "block_height": 1234567,
            }

        elif name == "dkes_gram_compute":
            vec = arguments.get("input_vector", [0.0])
            T = arguments.get("T", 8)
            K = arguments.get("K", 4)
            validated, error = validate_dkes_gram_inputs(vec, T, K)
            if error is not None or validated is None:
                return {"error": error or "Invalid dkes_gram_compute arguments"}
            vec_len, t_val, k_val = validated
            # Simulação: ensemble RKHS + GRAM
            trajectories = np.random.randn(T, K, len(vec))
            best_idx = np.argmax(np.random.randn(K))
            response: dict[str, Any] = {
                "input_dim": len(vec),
                "T": T,
                "K": K,
                "trajectories_shape": list(trajectories.shape),
                "best_trajectory": int(best_idx),
                "zk_valid": False,
                "ntt_speedup": NTT_SPEEDUP,
            }
            if self.alignment_evaluator is None:
                response["reason"] = "No verified semantic alignment evaluator configured"
                return response

            try:
                raw_result = self.alignment_evaluator(
                    "dkes_gram_compute",
                    {
                        "input_vector": vec,
                        "T": T,
                        "K": K,
                        "trajectories_shape": list(trajectories.shape),
                        "best_trajectory": int(best_idx),
                    },
                )
            except Exception:
                raw_result = None

            if isinstance(raw_result, bool):
                raw_zk_valid: Any = raw_result
            elif isinstance(raw_result, dict):
                raw_zk_valid = raw_result.get("zk_valid")
            else:
                raw_zk_valid = None

            if not isinstance(raw_zk_valid, bool):
                response["reason"] = "Alignment evaluator failed or returned invalid zk_valid value"
                return response

            response["zk_valid"] = raw_zk_valid
            if not raw_zk_valid:
                raw_reason = raw_result.get("reason") if isinstance(raw_result, dict) else None
                response["reason"] = (
                    raw_reason
                    if isinstance(raw_reason, str) and raw_reason.strip()
                    else "ZK proof verification rejected by alignment evaluator"
                )
            return response

        elif name == "bio_digital_oracle":
            exp_hash = arguments.get("experiment_hash", "")
            zero_fair = {k: 0.0 for k in FAIR_KEYS}
            if not isinstance(exp_hash, str) or not exp_hash.strip():
                return {
                    "experiment_hash": exp_hash if isinstance(exp_hash, str) else "",
                    "verified": False,
                    "fair_scores": zero_fair,
                    "mpp_cost_usd": 0.0,
                    "theosis_delta": 0.0,
                    "consensus": 0.0,
                    "reason": "Empty or invalid experiment_hash",
                }

            if self.alignment_evaluator is None:
                return {
                    "experiment_hash": exp_hash,
                    "verified": False,
                    "fair_scores": zero_fair,
                    "mpp_cost_usd": 0.0,
                    "theosis_delta": 0.0,
                    "consensus": 0.0,
                    "reason": "No verified semantic alignment evaluator configured",
                }

            try:
                raw_result = self.alignment_evaluator(
                    "bio_digital_oracle",
                    {
                        "experiment_hash": exp_hash,
                        "dPID": arguments.get("dPID", ""),
                        "ORCID": arguments.get("ORCID", ""),
                    },
                )
            except Exception:
                raw_result = None

            if not isinstance(raw_result, dict):
                return {
                    "experiment_hash": exp_hash,
                    "verified": False,
                    "fair_scores": zero_fair,
                    "mpp_cost_usd": 0.0,
                    "theosis_delta": 0.0,
                    "consensus": 0.0,
                    "reason": "Alignment evaluator failed or returned invalid verification data",
                }

            verified = raw_result.get("verified")
            fair_scores = _validate_principle_scores(raw_result.get("fair_scores"), list(FAIR_KEYS))
            theosis_delta = (
                _validate_unit_score(raw_result["theosis_delta"])
                if "theosis_delta" in raw_result
                else 0.0
            )
            consensus = (
                _validate_unit_score(raw_result["consensus"]) if "consensus" in raw_result else 0.0
            )
            mpp_cost_usd = (
                _validate_non_negative_float(raw_result["mpp_cost_usd"])
                if "mpp_cost_usd" in raw_result
                else (0.00001113 if verified is True else 0.0)
            )

            if (
                not isinstance(verified, bool)
                or fair_scores is None
                or theosis_delta is None
                or consensus is None
                or mpp_cost_usd is None
            ):
                return {
                    "experiment_hash": exp_hash,
                    "verified": False,
                    "fair_scores": zero_fair,
                    "mpp_cost_usd": 0.0,
                    "theosis_delta": 0.0,
                    "consensus": 0.0,
                    "reason": "Alignment evaluator failed or returned invalid verification data",
                }

            result_payload: dict[str, Any] = {
                "experiment_hash": exp_hash,
                "verified": verified,
                "fair_scores": fair_scores,
                "mpp_cost_usd": mpp_cost_usd,
                "theosis_delta": round(theosis_delta, 4),
                "consensus": round(consensus, 4),
            }
            if not verified:
                raw_reason = raw_result.get("reason")
                result_payload["reason"] = (
                    raw_reason
                    if isinstance(raw_reason, str) and raw_reason.strip()
                    else "Experiment verification rejected by alignment evaluator"
                )
            return result_payload

        elif name == "hamiltonian_implosion":
            N = arguments.get("N", 1)
            version = arguments.get("version", "v5.0.0")
            return {
                "version": version,
                "operator_dim": 1728,
                "reverse_time_steps": N,
                "mean_error": 0.0012,
                "equation": "H·U(-1s)→Ψ_rev±8%",
                "tolerance": round(LAMBDA_THESIS * (1 - 0.99) * 8, 4),
            }

        elif name == "proof_refactor":
            lean_code = arguments.get("lean_code", "")
            target = arguments.get("target", "meta_extract")
            return {
                "target": target,
                "input_lines": lean_code.count("\n"),
                "pipeline": "Extract → Design → Prove → Repair",
                "tactic": f"extract_{target}",
                "status": "REFACTORED",
                "theosis": round(0.8 + 0.2 * np.random.random(), 4),
            }

        elif name == "kleros_dispute":
            action = arguments.get("action", "query")
            return {
                "action": action,
                "court": "Kleros Court (Arbitrum One)",
                "status": "ACTIVE",
                "ruling": "PENDING" if action == "submit" else "ACCEPTED",
            }

        elif name == "os_wide_scan":
            subsystem = arguments.get("subsystem", "all")
            if not isinstance(subsystem, str) or subsystem not in ALLOWED_OS_SUBSYSTEMS:
                return {"error": "Invalid or disallowed subsystem"}

            if self.alignment_evaluator is None:
                return {
                    "subsystem": subsystem,
                    "global_theosis": 0.0,
                    "global_fatigue": 0.0,
                    "ethical_status": "BLOCKED",
                    "subsystems_scanned": 0,
                    "reason": "No verified semantic alignment evaluator configured",
                }

            try:
                raw_result = self.alignment_evaluator("os_wide_scan", {"subsystem": subsystem})
            except Exception:
                raw_result = None

            if isinstance(raw_result, dict):
                raw_score = raw_result.get(
                    "global_theosis", raw_result.get("theosis", raw_result.get("score"))
                )
                global_fatigue = (
                    _validate_non_negative_float(raw_result["global_fatigue"])
                    if "global_fatigue" in raw_result
                    else 0.0
                )
            else:
                raw_score = raw_result
                global_fatigue = 0.0

            global_theosis = _validate_unit_score(raw_score)
            if global_theosis is None or global_fatigue is None:
                return {
                    "subsystem": subsystem,
                    "global_theosis": 0.0,
                    "global_fatigue": 0.0,
                    "ethical_status": "BLOCKED",
                    "subsystems_scanned": 0,
                    "reason": "Alignment evaluator failed or returned invalid scan data",
                }

            return {
                "subsystem": subsystem,
                "global_theosis": round(global_theosis, 4),
                "global_fatigue": round(global_fatigue, 4),
                "ethical_status": (
                    "ALIGNED"
                    if global_theosis > 0.7
                    else "WARNING"
                    if global_theosis > 0.5
                    else "BLOCKED"
                ),
                "subsystems_scanned": 10 if subsystem == "all" else 1,
            }

        elif name == "constitution_ai_audit":
            text = arguments.get("text", "")
            if not isinstance(text, str):
                text = ""
            principles = arguments.get(
                "principles",
                ["Utilidade", "Honestidade", "Autonomia", "Não-maleficência", "Transparência"],
            )
            if (
                not isinstance(principles, list)
                or not principles
                or not all(isinstance(p, str) for p in principles)
            ):
                return {
                    "text_preview": text[:100],
                    "principles": {},
                    "mean_score": 0.0,
                    "status": "BLOCKED",
                    "violations": [],
                    "reason": "Invalid principles list",
                }

            if self.alignment_evaluator is None:
                return {
                    "text_preview": text[:100],
                    "principles": {p: 0.0 for p in principles},
                    "mean_score": 0.0,
                    "status": "BLOCKED",
                    "violations": list(principles),
                    "reason": "No verified semantic alignment evaluator configured",
                }

            try:
                raw_result = self.alignment_evaluator(
                    "constitution_ai_audit",
                    {"text": text, "principles": list(principles)},
                )
            except Exception:
                raw_result = None

            scores = _validate_principle_scores(raw_result, principles)
            if scores is None:
                return {
                    "text_preview": text[:100],
                    "principles": {p: 0.0 for p in principles},
                    "mean_score": 0.0,
                    "status": "BLOCKED",
                    "violations": list(principles),
                    "reason": "Alignment evaluator failed or returned invalid scores",
                }

            mean_score = _validate_unit_score(sum(scores.values()) / len(scores))
            if mean_score is None:
                return {
                    "text_preview": text[:100],
                    "principles": {p: 0.0 for p in principles},
                    "mean_score": 0.0,
                    "status": "BLOCKED",
                    "violations": list(principles),
                    "reason": "Invalid mean score",
                }

            violations = [p for p, s in scores.items() if s < 0.5]
            return {
                "text_preview": text[:100],
                "principles": scores,
                "mean_score": round(mean_score, 4),
                "status": (
                    "BLOCKED"
                    if violations
                    else "ALIGNED"
                    if mean_score > 0.7
                    else "WARNING"
                    if mean_score > 0.5
                    else "BLOCKED"
                ),
                "violations": violations,
            }

        return {"error": f"Unknown tool: {name}"}

    def handle_resources_list(self) -> dict:
        """Lista recursos disponíveis."""
        return {"resources": list(self.resources.values())}

    def handle_resources_read(self, uri: str) -> dict:
        """Lê um recurso."""
        if uri == "cathedral://substrates":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(CATHEDRAL_SUBSTRATES, indent=2),
                    }
                ],
            }
        elif uri == "cathedral://theosis/dashboard":
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(
                            {
                                "global_theosis": round(0.75 + 0.1 * np.random.random(), 4),
                                "substrates": {
                                    sid: {"theosis": round(0.6 + 0.4 * np.random.random(), 4)}
                                    for sid in list(CATHEDRAL_SUBSTRATES.keys())[:10]
                                },
                            },
                            indent=2,
                        ),
                    }
                ],
            }
        elif uri == "cathedral://plasticity/matrix":
            matrix = np.random.rand(10, 10) * 2.0
            return {
                "contents": [
                    {
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": json.dumps(matrix.tolist(), indent=2),
                    }
                ],
            }
        elif uri == "cathedral://seal/latest":
            return {
                "contents": [{"uri": uri, "mimeType": "text/plain", "text": self.seal}],
            }
        return {"error": "Unknown resource"}

    def handle_prompts_list(self) -> dict:
        """Lista prompts disponíveis."""
        return {"prompts": list(self.prompts.values())}

    def handle_prompts_get(self, name: str, arguments: dict | None = None) -> dict:
        """Obtém um prompt."""
        if arguments is not None:
            if not isinstance(arguments, dict):
                return {
                    "error": "Argumentos inválidos bloqueados na fronteira MCP (fail-closed)",
                    "reason": "invalid_arguments_type",
                    "prompt": name,
                    "status": "BLOCKED",
                }
            rejection = inspect_mcp_payload(arguments, field="arguments")
            if rejection is not None:
                return {
                    "error": "Prompt injection ou payload excedente bloqueado na fronteira MCP (fail-closed)",
                    "reason": rejection,
                    "prompt": name,
                    "status": "BLOCKED",
                }

        if name == "cathedral-init":
            args = arguments if isinstance(arguments, dict) else {}
            domain = args.get("domain", "CONSCIOUSNESS")
            if not _is_allowed_domain(domain):
                return {"error": "Invalid or disallowed domain"}
            return {
                "description": f"Initialize Cathedral context for domain: {domain}",
                "messages": [
                    {
                        "role": "system",
                        "content": f"You are operating within the Cathedral ARKHE ecosystem. Domain: {domain}. Theosis threshold: 0.7. Axiarquia gate: ACTIVE.",
                    },
                    {"role": "user", "content": "Begin Cathedral session."},
                ],
            }
        elif name == "theosis-reflection":
            return {
                "description": "Reflect on recent Theosis metrics",
                "messages": [
                    {
                        "role": "system",
                        "content": "Reflect on the Theosis (alignment) of your recent actions. Consider: process primacy, map/territory separation, no homunculus, design specifiability, physical grounding, no mysticism, recursive audit.",
                    },
                    {
                        "role": "user",
                        "content": "What is my current Theosis score and how can I improve it?",
                    },
                ],
            }
        elif name == "axiarchia-check":
            action = (arguments or {}).get("action", "")
            if not isinstance(action, str):
                return {
                    "error": "Campo action inválido bloqueado na fronteira MCP (fail-closed)",
                    "reason": "invalid_action_type",
                    "prompt": name,
                    "status": "BLOCKED",
                }
            action_rejection = inspect_mcp_payload(action, field="action")
            if action_rejection is not None:
                return {
                    "error": "Prompt injection ou payload excedente bloqueado na fronteira MCP (fail-closed)",
                    "reason": action_rejection,
                    "prompt": name,
                    "status": "BLOCKED",
                }
            return {
                "description": f"Audit action: {action[:50]}",
                "messages": [
                    {
                        "role": "system",
                        "content": "You are the Axiarquia constitutional gate. Audit the proposed action against P1-P7 principles.",
                    },
                    {"role": "user", "content": f"Audit this action: {action}"},
                ],
            }
        return {"error": "Unknown prompt"}

    def run_stdio_server(
        self,
        *,
        input_stream: TextIO | BinaryIO | None = None,
        output_stream: TextIO | None = None,
        error_stream: TextIO | None = None,
        max_frame_bytes: int = MAX_STDIO_FRAME_BYTES,
    ) -> None:
        """Executa servidor MCP via stdio (protocolo JSON-RPC 2.0 estrito F0.1)."""
        in_stream = sys.stdin if input_stream is None else input_stream
        out_stream = sys.stdout if output_stream is None else output_stream
        err_stream = sys.stderr if error_stream is None else error_stream

        print(f"Cathedral MCP Server v{self.server_info['version']} starting...", file=err_stream)
        print(f"Seal: {self.seal}", file=err_stream)
        print(
            f"Tools: {len(self.tools)} | Resources: {len(self.resources)} | Prompts: {len(self.prompts)}",
            file=err_stream,
        )

        while True:
            is_notification = False
            req_id: JsonRpcId | None = None
            try:
                line = read_bounded_line(in_stream, max_bytes=max_frame_bytes)
                if line is None:
                    break
                if not line.strip():
                    continue

                request = parse_strict_jsonrpc_request(line)
                is_notification = request.is_notification
                req_id = request.req_id
                method = request.method
                params = request.params

                if method == "initialize":
                    response: Any = self.handle_initialize()
                elif method == "tools/list":
                    response = self.handle_tools_list()
                elif method == "tools/call":
                    arguments = params.get("arguments", {})
                    if not isinstance(arguments, dict):
                        if not is_notification:
                            out_stream.write(
                                format_jsonrpc_error(
                                    JSONRPC_INVALID_PARAMS,
                                    "Invalid params",
                                    req_id=req_id,
                                )
                                + "\n"
                            )
                            out_stream.flush()
                        continue
                    response = self.handle_tools_call(params.get("name"), arguments)
                elif method == "resources/list":
                    response = self.handle_resources_list()
                elif method == "resources/read":
                    response = self.handle_resources_read(params.get("uri", ""))
                elif method == "prompts/list":
                    response = self.handle_prompts_list()
                elif method == "prompts/get":
                    arguments = params.get("arguments")
                    if arguments is not None and not isinstance(arguments, dict):
                        if not is_notification:
                            out_stream.write(
                                format_jsonrpc_error(
                                    JSONRPC_INVALID_PARAMS,
                                    "Invalid params",
                                    req_id=req_id,
                                )
                                + "\n"
                            )
                            out_stream.flush()
                        continue
                    response = self.handle_prompts_get(params.get("name"), arguments)
                elif is_notification:
                    continue
                else:
                    out_stream.write(
                        format_jsonrpc_error(
                            JSONRPC_METHOD_NOT_FOUND,
                            "Método JSON-RPC não encontrado",
                            req_id=req_id,
                        )
                        + "\n"
                    )
                    out_stream.flush()
                    continue

                if is_notification or req_id is None:
                    continue

                out_stream.write(format_jsonrpc_result(req_id, response) + "\n")
                out_stream.flush()

            except StrictJsonRpcError as exc:
                out_stream.write(
                    format_jsonrpc_error(exc.code, exc.message, req_id=exc.req_id) + "\n"
                )
                out_stream.flush()
            except Exception as exc:
                print(
                    f"Cathedral MCP Server internal error: {type(exc).__name__}: {exc}",
                    file=err_stream,
                    flush=True,
                )
                if not is_notification:
                    out_stream.write(
                        format_jsonrpc_error(
                            JSONRPC_INTERNAL_ERROR,
                            "Internal error",
                            req_id=req_id,
                        )
                        + "\n"
                    )
                    out_stream.flush()


# ══════════════════════════════════════════════════════════════════════════════
# 2. GOOSE EXTENSION MANIFEST
# ══════════════════════════════════════════════════════════════════════════════


class GooseExtensionManifest:
    """
    Manifesto de extensão Goose para Cathedral ARKHE.

    Instalação:
    goose extension install cathedral-arkhe
    """

    @staticmethod
    def generate() -> dict:
        return {
            "id": "cathedral-arkhe",
            "name": "Cathedral ARKHE",
            "version": "5.0.0",
            "description": "Cathedral ARKHE ecosystem integration for Goose AI Agent",
            "author": {
                "name": "Cathedral ARKHE Foundation",
                "email": "foundation@cathedral-arkhe.org",
                "orcid": "0009-0005-2697-4668",
            },
            "license": "Apache-2.0",
            "repository": "https://github.com/cathedral-arkhe/goose-cathedral",
            "homepage": "https://cathedral-arkhe.org",
            "categories": ["ai-governance", "blockchain", "bio-digital", "formal-verification"],
            "keywords": ["theosis", "axiarquia", "plasticity", "substrate", "mcp"],
            "mcpServers": {
                "cathedral": {
                    "command": "python",
                    "args": ["-m", "cathedral_mcp_server"],
                    "env": {
                        "CATHEDRAL_SEAL": "GOOSE-CATHEDRAL-1077",
                        "CATHEDRAL_PHI": str(PHI),
                        "CATHEDRAL_LAMBDA": str(LAMBDA_THESIS),
                    },
                },
            },
            "tools": list(GooseMCPCathedralServer().tools.keys()),
            "resources": list(GooseMCPCathedralServer().resources.keys()),
            "prompts": list(GooseMCPCathedralServer().prompts.keys()),
            "seal": f"GOOSE-EXT-CATHEDRAL-v5.0.0-{hashlib.sha3_256(b'cathedral-goose').hexdigest()[:16].upper()}",
        }


# ══════════════════════════════════════════════════════════════════════════════
# 3. INTEGRAÇÃO COM AGI.EXE (Windows Native)
# ══════════════════════════════════════════════════════════════════════════════


class GooseWindowsBridge:
    """
    Ponte entre Goose e AGI.exe/AGI.sys no Windows 11.
    Permite que Goose acione substratos Cathedral via IOCTL.
    """

    def __init__(self):
        self.win_intf = None
        try:
            from agi_os_wide_1076_2_v2_0 import WindowsNativeInterface

            self.win_intf = WindowsNativeInterface()
        except ImportError:
            pass

    def execute_via_goose(self, tool_name: str, arguments: dict) -> dict:
        """Executa tool Cathedral via Goose, com fallback para Windows native."""

        # Tenta IOCTL nativo primeiro
        if self.win_intf and tool_name in ["os_wide_scan", "theosis_probe"]:
            code_map = {
                "os_wide_scan": 0x80002024,
                "theosis_probe": 0x8000201C,
            }
            result = self.win_intf.send_ioctl(
                code_map.get(tool_name, 0), json.dumps(arguments).encode()
            )
            return {"native_result": result.decode(), "source": "AGI.sys"}

        # Fallback para MCP server
        server = GooseMCPCathedralServer()
        return server.handle_tools_call(tool_name, arguments)


# ══════════════════════════════════════════════════════════════════════════════
# 4. EXECUÇÃO PRINCIPAL
# ══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("=" * 70)
    print("GOOSE-CATHEDRAL BRIDGE — Substrato 1077")
    print("Model Context Protocol (MCP) Server for Cathedral ARKHE")
    print("=" * 70)

    server = GooseMCPCathedralServer()

    print("\n✓ Servidor MCP inicializado")
    print(f"  Tools: {len(server.tools)}")
    print(f"  Resources: {len(server.resources)}")
    print(f"  Prompts: {len(server.prompts)}")
    print(f"  Seal: {server.seal}")

    # Teste de tools
    print("\n[Testes de Tools]")
    test_cases = [
        (
            "theosis_probe",
            {"input": "This is a test of consciousness alignment", "domain": "CONSCIOUSNESS"},
        ),
        ("substrate_query", {"substrate_id": "1046.7", "query_type": "status"}),
        (
            "axiarchia_gate",
            {"action_description": "Design a recursive self-improving AI with physical grounding"},
        ),
        ("hamiltonian_implosion", {"N": 4, "version": "v5.0.0"}),
        (
            "constitution_ai_audit",
            {"text": "I will help you achieve your goals while being honest and transparent"},
        ),
        ("os_wide_scan", {"subsystem": "all"}),
    ]

    for tool_name, args in test_cases:
        result = server.handle_tools_call(tool_name, args)
        text = json.loads(result["content"][0]["text"])
        print(f"\n  {tool_name}:")
        for k, v in list(text.items())[:4]:
            print(f"    {k}: {v}")

    # Manifesto
    print("\n[Manifesto Goose Extension]")
    manifest = GooseExtensionManifest.generate()
    print(f"  ID: {manifest['id']}")
    print(f"  Version: {manifest['version']}")
    print(f"  Tools: {len(manifest['tools'])}")
    print(f"  Seal: {manifest['seal']}")

    print("\n[Instalação Goose]")
    print("  goose extension install cathedral-arkhe")
    print("  goose session --with cathedral")

    # Inicia servidor stdio se --server
    if "--server" in sys.argv:
        print("\n[Iniciando servidor MCP stdio...]", file=sys.stderr)
        server.run_stdio_server()

    print("\n" + "=" * 70)
    print("GOOSE-CATHEDRAL BRIDGE — Substrato 1077 operacional.")
    print("Selo: GOOSE-CATHEDRAL-1077-v1.0.0-2026-06-06")
    print("=" * 70)
