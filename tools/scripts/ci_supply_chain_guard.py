#!/usr/bin/env python3
"""Auditoria de cadeia de suprimentos para workflows, ações compostas e artefatos de IA.

Verifica `.github/workflows/*.{yml,yaml}`, `.github/actions/**/action.{yml,yaml}`,
manifestos de modelos (`*model-manifest*.json`) e scripts (`tools/`, `scripts/`, `lib/`) contra:
1. Referências externas `uses:` não fixadas em SHA de commit de 40 caracteres hexadecimais
   e imagens de container (`uses: docker://...`, `jobs.<id>.container(.image)` e
   `jobs.<id>.services.<svc>.image`) sem digest imutável `@sha256:<64 hex>`.
2. Chamadores cross-repo de workflows reutilizáveis de hub sem input explícito de ref
   correspondente ao SHA de 40 caracteres em `uses:`.
3. Workflows `workflow_call` que usam `github.workflow_ref` para checkout de repositório hub.
4. Etapas shell com pipes remotos não verificados (`curl`/`wget` para `sh`/`bash`/`zsh`).
5. Etapas shell com `git clone` não fixado (prefira `actions/checkout` com SHA fixado).
6. Artefatos de IA com referências Hugging Face mutáveis (`ai-unpinned-hf-ref`),
   carregamento sem revisão de 40 hex + digest SHA-256 (`ai-missing-digest-pin`) ou
   manifestos sem assinatura verificável offline (`H5 -> V2`), dual-epoch e gate
   `RING2 -> V0 -> H5 -> GOV4` (`ai-unsigned-manifest`).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import pickletools
import re
import struct
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"\A[0-9a-f]{40}\Z", re.ASCII)
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
CONTAINER_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")

RULE_UNPINNED_CONTAINER_IMAGE = "unpinned-container-image"
RULE_AI_UNPINNED_HF_REF = "ai-unpinned-hf-ref"
RULE_AI_MISSING_DIGEST_PIN = "ai-missing-digest-pin"
RULE_AI_UNSIGNED_MANIFEST = "ai-unsigned-manifest"
RULE_AI_UNSAFE_PICKLE = "ai-unsafe-pickle"
RULE_AI_CORRUPT_SAFETENSORS = "ai-corrupt-safetensors"
RULE_LANG_UNREGISTERED_KT = "lang-inventory-unregistered-kt"
RULE_LANG_EXCLUDED_LANGUAGE = "lang-inventory-excluded-language"
RULE_LANG_I06_MISSING_GO_SUM = "lang-i06-missing-go-sum"
RULE_LANG_I06_EMPTY_GO_SUM = "lang-i06-empty-go-sum-with-requires"
RULE_LANG_I06_MISSING_UV_LOCK = "lang-i06-missing-uv-lock"
RULE_LANG_I06_UNHASHED_PYTHON_REQ = "lang-i06-unhashed-python-requirements"
RULE_CBOR_CORPUS_DRIFT = "cbor-corpus-integrity-drift"
RULE_REGEX_DOLLAR_MATCH = "regex-dollar-match"

REGEX_DOLLAR_GUARD_DIR_NAMES: frozenset[str] = frozenset({"ledger_v0616", "aaca_ledger"})
REGEX_DOLLAR_GUARD_RECOVERY_PREFIX = "orch_m1_m4_recovery_"

CBOR_CORPUS_REL = "docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1"
CBOR_CORPUS_PACKAGE_ID = "ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1"
CBOR_CORPUS_STATUS = "FIXTURE_PACKAGE_DRAFT"
CBOR_CORPUS_SSOT_REPO = "rafael-arkhe/arkhe-os"
CBOR_CORPUS_SSOT_REF = "rafael-arkhe/arkhe-os#654@075fb299bf93a41eaa43e971ebcebeb29b73f0a0"
CBOR_CORPUS_AOS_VECTORS_SHA256 = "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5"
CBOR_CORPUS_AOS_CDDL_SHA256 = "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a"
CBOR_CORPUS_REQUIRED_LOCKS: tuple[str, ...] = (
    "PARSERS_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
)
CBOR_CORPUS_POSITIVE_IDS: frozenset[str] = frozenset(f"CBOR-V{i:03d}" for i in range(1, 16))
CBOR_CORPUS_NEGATIVE_IDS: frozenset[str] = frozenset(f"CBOR-N{i:03d}" for i in range(1, 20))

LANG_INVENTORY_KT_ALLOWLIST_BY_REPO: dict[str, frozenset[str]] = {
    "rafael-arkhe/arkhe-chain": frozenset(
        {
            "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainActivity.kt",
            "mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainApplication.kt",
            "p2p/mobile/app/src/main/java/space/arkhe/mobile/attestation/StrongBoxAttestation.kt",
            "p2p/mobile/app/src/main/java/space/arkhe/mobile/mmr/LocalMmr.kt",
            "p2p/mobile/app/src/main/java/space/arkhe/mobile/wer/MobileWerManager.kt",
        }
    ),
}
EXCLUDED_LANGUAGE_EXTENSIONS: dict[str, str] = {
    ".jl": "Julia",
    ".r": "R",
    ".rmd": "R",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".hs": "Haskell",
    ".lhs": "Haskell",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".ml": "OCaml",
    ".mli": "OCaml",
    ".scala": "Scala",
    ".sc": "Scala",
}
LANG_INVENTORY_ADR_ALLOWLIST_BY_REPO: dict[str, dict[str, tuple[str, frozenset[str]]]] = {
    "rafael-arkhe/arkhe-chain": {
        "Kotlin": (
            "ADR-033",
            LANG_INVENTORY_KT_ALLOWLIST_BY_REPO["rafael-arkhe/arkhe-chain"]
            | frozenset({"p2p/mobile/app/build.gradle.kts"}),
        ),
    },
}
LANG_INVENTORY_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "vendor",
        "archive",
        "__pycache__",
        ".ci-supply-chain-tools",
        ".guardrail-hub-tools",
    }
)
LANG_I06_SKIP_PREFIXES: tuple[str, ...] = (
    "cognition/arkhe-main/DeepInfer-main/",
    "packaging/skills/claims-ledger-workspace/",
)
PYTHON_PINNED_REQ_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9_.+-]+$")
PYTHON_SHA256_HASH_RE = re.compile(r"\A--hash=sha256:[0-9a-f]{64}\Z", re.ASCII)
GO_MOD_REQUIRE_RE = re.compile(r"^\s*require(?:\s+\(|\s+\S+\s+v\S+)")

AI_SUPPLY_CHAIN_VIOLATION_CODES: tuple[str, ...] = (
    RULE_AI_UNPINNED_HF_REF,
    RULE_AI_MISSING_DIGEST_PIN,
    RULE_AI_UNSIGNED_MANIFEST,
    RULE_AI_UNSAFE_PICKLE,
    RULE_AI_CORRUPT_SAFETENSORS,
)

MAX_SAFETENSORS_HEADER_BYTES = 100_000_000

SAFETENSORS_DTYPE_SIZES: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E5M2": 1,
    "F8_E4M3": 1,
    "I16": 2,
    "U16": 2,
    "F16": 2,
    "BF16": 2,
    "I32": 4,
    "U32": 4,
    "F32": 4,
    "I64": 8,
    "U64": 8,
    "F64": 8,
}

ALWAYS_BLOCKED_PICKLE_OPCODES: frozenset[str] = frozenset(
    {
        "INST",
        "OBJ",
        "NEWOBJ",
        "NEWOBJ_EX",
        "EXT1",
        "EXT2",
        "EXT4",
        "PERSID",
        "BINPERSID",
        "BUILD",
    }
)

_PICKLE_STRING_OPCODES: frozenset[str] = frozenset(
    {
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "SHORT_BINUNICODE",
        "BINUNICODE",
        "BINUNICODE8",
    }
)

_PICKLE_PUSH_OTHER_OPCODES: frozenset[str] = frozenset(
    {
        "EMPTY_TUPLE",
        "EMPTY_LIST",
        "EMPTY_DICT",
        "EMPTY_SET",
        "NONE",
        "NEWTRUE",
        "NEWFALSE",
        "INT",
        "BININT",
        "BININT1",
        "BININT2",
        "LONG",
        "LONG1",
        "LONG4",
        "FLOAT",
        "BINFLOAT",
        "BINBYTES",
        "SHORT_BINBYTES",
        "BINBYTES8",
        "BYTEARRAY8",
        "NEXT_BUFFER",
    }
)

GOVERNANCE_PROMOTION_GATE = "RING2 -> V0 -> H5 -> GOV4"
OFFLINE_VERIFIER_CHAIN = "H5 -> V2"
RING_V7_INVARIANTS: dict[str, str] = {
    "mtace_dual_tee": "MTACE -> {H4, FS}",
    "anchor_state_sync": "H5 <-> FS (in-flight/consumed)",
    "containment_escalation": "FS -> R6 -> H5 + L5 + V1",
    "formal_anchor_gate": "V0 -> H5 (ancoragem formal condicionando GOV4)",
    "tripwire_symmetry": "GOV2 -> {TW4, TW5} (severe -> L5, TW1-TW5 -> V1)",
    "offline_verifier": OFFLINE_VERIFIER_CHAIN,
    "promotion_gate": GOVERNANCE_PROMOTION_GATE,
}

USES_LINE_RE = re.compile(r"""^\s*(?:-\s*)?uses:\s*["']?([^"'#\s]+)["']?""")
REMOTE_PIPE_RE = re.compile(
    r"""(?:\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:env\s+[^\s]+\s+)?(?:sh|bash|zsh|dash)\b)"""
    r"""|(?:\b(?:sh|bash|zsh|dash)\b[^#\n]*<\(\s*(?:curl|wget)\b)""",
    re.IGNORECASE,
)
GIT_CLONE_RE = re.compile(r"""\bgit\s+clone\b""")
WORKFLOW_CALL_RE = re.compile(r"^\s*workflow_call\s*:")
CHECKOUT_REPO_RE = re.compile(r"^\s*repository:\s*\S+")
WORKFLOW_REF_EXPR_RE = re.compile(r"\b(?:github\.workflow_ref|GITHUB_WORKFLOW_REF)\b")
YAML_KV_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*:\s*(.*)$")
YAML_BLOCK_SCALAR_RE = re.compile(r"^[|>][+-]?\d*$")
FLOW_IMAGE_RE = re.compile(r"""(?:^|[{,\s])image\s*:\s*["']?([^"',}\s]+)["']?""")
HF_REF_URL_RE = re.compile(
    r"""https?://(?:www\.)?huggingface\.co/[^\s"'<>]+?/(?:resolve|raw|blob)/([^/\s"'<>]+)/""",
    re.IGNORECASE,
)
HF_LOADER_CALL_RE = re.compile(
    r"""\b(?:from_pretrained|load_dataset|hf_hub_download|snapshot_download)\s*\("""
)
FROM_PRETRAINED_CALL_RE = re.compile(r"""\bfrom_pretrained\s*\(""")
LOCAL_FILES_ONLY_FALSE_RE = re.compile(r"""\blocal_files_only\s*=\s*False\b""")
HF_HUB_OFFLINE_DIRECT_RE = re.compile(
    r"""\bos\.environ(?:\.setdefault)?\s*[\[(]\s*["']HF_HUB_OFFLINE["']\s*(?:\]\s*=\s*|,\s*)["']1["']"""
)
HF_HUB_OFFLINE_DISABLED_RE = re.compile(
    r"""\bos\.environ(?:\.setdefault)?\s*[\[(]\s*["']HF_HUB_OFFLINE["']\s*(?:\]\s*=\s*|,\s*)["']0["']"""
)
HF_HUB_OFFLINE_TOKEN_RE = re.compile(r"""["']HF_HUB_OFFLINE["']""")
OS_ENVIRON_SET_ONE_RE = re.compile(r"""\bos\.environ\s*\[[^\]]+\]\s*=\s*["']1["']""")
HF_DOWNLOAD_METADATA_DIR_RE = re.compile(r"""["']\.cache/huggingface/download["']""")
HF_METADATA_SUFFIX_RE = re.compile(r"""["']\.metadata["']""")
MODEL_REVISION_CHECK_RE = re.compile(
    r"""(?:!=|==)\s*[^\n]*\bmodel_revision\b|\bmodel_revision\b[^\n]*(?:!=|==)"""
)
LOCAL_PATH_WRAPPER_RE = re.compile(r"""^(?:str|os\.fspath|Path)\s*\((.*)\)$""", re.DOTALL)
LOCAL_DIR_IDENT_RE = re.compile(r"""^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$""")
LOCAL_DIR_HINT_RE = re.compile(
    r"""(?:^|_)(?:dir|path|snapshot|checkpoint|local)(?:$|_)""",
    re.IGNORECASE,
)
MODEL_ARTIFACT_LOAD_RE = re.compile(
    r"""\b(?:curl|wget|InferenceSession|load_file|load_model|Llama|torch\.load|onnx\.load)\b[^\n]*\.(?:gguf|onnx|safetensors)\b""",
    re.IGNORECASE,
)
REVISION_SHA40_RE = re.compile(r"""\brevision\s*=\s*["'][0-9a-f]{40}["']""")
REVISION_VALIDATED_VAR_RE = re.compile(r"""\brevision\s*=\s*[A-Za-z_][A-Za-z0-9_.]*""")
SHA40_VALIDATOR_RE = re.compile(r"""\[0-9a-f\]\{40\}""")
SHA256_VERIFY_RE = re.compile(
    r"""\b(?:sha256|sha256sum|expected_sha256|hashlib\.sha256|verify_sha256)\b""",
    re.IGNORECASE,
)
SKIP_SCAN_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "archive",
        "tests",
        "__pycache__",
        ".ci-supply-chain-tools",
    }
)

HUB_WORKFLOW_REF_INPUTS: dict[str, str] = {
    "rafael-arkhe/arkhe/.github/workflows/reusable-adversarial-harness.yml": "harness_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-cargo-workspace-validation.yml": "hub_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-ci-supply-chain-guard.yml": "guard_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-guardrail-audit.yml": "hub_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-ptbr-guard.yml": "glossary_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-python-ruff.yml": "hub_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-guard.yml": "tools_ref",
    "rafael-arkhe/arkhe/.github/workflows/reusable-workflow-permissions-guard.yml": "tools_ref",
    "rafael-arkhe/arkhe-chain/.github/workflows/architecture-registry-guard.yml": "registry_ref",
    "rafael-arkhe/arkhe-chain/.github/workflows/reusable-architecture-guard.yml": "registry_ref",
    "rafael-arkhe/arkhe-chain/.github/workflows/reusable-secondary-containment-oidc.yml": "canonical_ref",
}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    message: str


@dataclass(frozen=True)
class ArtifactScanVerdict:
    """Veredito imutável de inspeção estrutural estática de artefato de modelo (fail-closed)."""

    artifact_format: str
    safe: bool
    reasons: tuple[str, ...] = ()
    blocked_opcodes: tuple[str, ...] = ()
    disallowed_globals: tuple[str, ...] = ()
    tensor_count: int = 0


def _dedupe_tuple(items: list[str]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for item in items:
        seen[item] = None
    return tuple(seen.keys())


def _pop_to_mark(stack: list[tuple[str, ...]]) -> None:
    while stack:
        top = stack.pop()
        if top == ("mark",):
            return


def _parse_json_no_duplicate_keys(raw_text: str) -> object:
    def _pairs_hook(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"chave JSON duplicada no cabeçalho: '{key}'")
            obj[key] = value
        return obj

    return json.loads(raw_text, object_pairs_hook=_pairs_hook)


def scan_pickle_bytes(
    payload: bytes,
    *,
    allowed_globals: frozenset[tuple[str, str]] | None = None,
) -> ArtifactScanVerdict:
    """Inspeciona estaticamente opcodes pickle sem execução (via `pickletools.genops`)."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return ArtifactScanVerdict(
            artifact_format="pickle",
            safe=False,
            reasons=("FAIL_CLOSED: payload pickle inválido (esperado bytes).",),
        )
    raw = bytes(payload)
    if not raw:
        return ArtifactScanVerdict(
            artifact_format="pickle",
            safe=False,
            reasons=("FAIL_CLOSED: payload pickle vazio.",),
        )

    allowed = allowed_globals if allowed_globals is not None else frozenset()
    reasons: list[str] = []
    blocked_opcodes: list[str] = []
    disallowed_globals: list[str] = []
    stack: list[tuple[str, ...]] = []
    memo: dict[object, tuple[str, ...]] = {}
    saw_stop = False
    stop_pos: int | None = None

    try:
        for opcode, arg, pos in pickletools.genops(raw):
            name = opcode.name

            if name == "STOP":
                saw_stop = True
                stop_pos = pos
                break

            if name in ALWAYS_BLOCKED_PICKLE_OPCODES:
                blocked_opcodes.append(name)
                if name == "INST" and isinstance(arg, str):
                    parts = arg.split(" ", 1)
                    if len(parts) == 2:
                        disallowed_globals.append(f"{parts[0]}.{parts[1]}")
                reasons.append(f"Opcode pickle perigoso bloqueado: {name} (offset {pos}).")
                if name in ("INST", "OBJ"):
                    _pop_to_mark(stack)
                    stack.append(("other",))
                elif name in ("NEWOBJ", "BUILD"):
                    if len(stack) >= 2:
                        stack.pop()
                        stack.pop()
                    stack.append(("other",))
                elif name == "NEWOBJ_EX":
                    for _ in range(min(3, len(stack))):
                        stack.pop()
                    stack.append(("other",))
                else:
                    stack.append(("other",))
                continue

            if name == "GLOBAL":
                if isinstance(arg, str) and " " in arg:
                    mod, sym = arg.split(" ", 1)
                    if (mod, sym) not in allowed:
                        blocked_opcodes.append("GLOBAL")
                        disallowed_globals.append(f"{mod}.{sym}")
                        reasons.append(
                            f"Opcode GLOBAL para símbolo não autorizado '{mod}.{sym}' (offset {pos})."
                        )
                    stack.append(("global", mod, sym))
                else:
                    blocked_opcodes.append("GLOBAL")
                    disallowed_globals.append("<malformed>")
                    reasons.append(f"Opcode GLOBAL com argumento malformado (offset {pos}).")
                    stack.append(("other",))
                continue

            if name == "STACK_GLOBAL":
                sym_tok = stack.pop() if stack else ("other",)
                mod_tok = stack.pop() if stack else ("other",)
                if mod_tok[0] == "str" and sym_tok[0] == "str":
                    mod, sym = mod_tok[1], sym_tok[1]
                    if (mod, sym) not in allowed:
                        blocked_opcodes.append("STACK_GLOBAL")
                        disallowed_globals.append(f"{mod}.{sym}")
                        reasons.append(
                            f"Opcode STACK_GLOBAL para símbolo não autorizado '{mod}.{sym}' "
                            f"(offset {pos})."
                        )
                    stack.append(("global", mod, sym))
                else:
                    blocked_opcodes.append("STACK_GLOBAL")
                    disallowed_globals.append("<dynamic>")
                    reasons.append(
                        f"Opcode STACK_GLOBAL sem resolução estática de módulo/símbolo (offset {pos})."
                    )
                    stack.append(("other",))
                continue

            if name == "REDUCE":
                if stack:
                    stack.pop()  # args
                func_tok = stack.pop() if stack else ("other",)
                is_allowed_callable = (
                    bool(allowed)
                    and func_tok[0] == "global"
                    and (func_tok[1], func_tok[2]) in allowed
                )
                if not is_allowed_callable:
                    blocked_opcodes.append("REDUCE")
                    target = (
                        f"{func_tok[1]}.{func_tok[2]}" if func_tok[0] == "global" else "<dynamic>"
                    )
                    reasons.append(
                        f"Opcode REDUCE bloqueado para invocação não autorizada '{target}' "
                        f"(offset {pos})."
                    )
                stack.append(("other",))
                continue

            if name in _PICKLE_STRING_OPCODES:
                if isinstance(arg, bytes):
                    text = arg.decode("utf-8", errors="replace")
                else:
                    text = str(arg)
                stack.append(("str", text))
            elif name == "MEMOIZE":
                if stack:
                    memo[len(memo)] = stack[-1]
            elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                if stack:
                    memo[arg] = stack[-1]
            elif name in ("GET", "BINGET", "LONG_BINGET"):
                stack.append(memo.get(arg, ("other",)))
            elif name == "MARK":
                stack.append(("mark",))
            elif name == "POP":
                if stack:
                    stack.pop()
            elif name == "POP_MARK":
                _pop_to_mark(stack)
            elif name == "DUP":
                if stack:
                    stack.append(stack[-1])
            elif name in ("TUPLE", "LIST", "DICT", "FROZENSET"):
                _pop_to_mark(stack)
                stack.append(("other",))
            elif name == "TUPLE1":
                if stack:
                    stack.pop()
                stack.append(("other",))
            elif name == "TUPLE2":
                for _ in range(min(2, len(stack))):
                    stack.pop()
                stack.append(("other",))
            elif name == "TUPLE3":
                for _ in range(min(3, len(stack))):
                    stack.pop()
                stack.append(("other",))
            elif name == "APPEND":
                if stack:
                    stack.pop()
            elif name == "SETITEM":
                for _ in range(min(2, len(stack))):
                    stack.pop()
            elif name in ("APPENDS", "SETITEMS", "ADDITEMS"):
                _pop_to_mark(stack)
            elif name in _PICKLE_PUSH_OTHER_OPCODES:
                stack.append(("other",))
    except Exception as exc:
        reasons.append(f"FAIL_CLOSED: fluxo pickle truncado ou corrompido: {exc}.")

    if not saw_stop:
        reasons.append("FAIL_CLOSED: fluxo pickle truncado sem opcode STOP.")
    elif stop_pos is not None and stop_pos + 1 < len(raw):
        trailing = len(raw) - (stop_pos + 1)
        reasons.append(
            f"FAIL_CLOSED: {trailing} byte(s) excedente(s) após opcode STOP (risco de smuggling)."
        )

    return ArtifactScanVerdict(
        artifact_format="pickle",
        safe=not reasons,
        reasons=_dedupe_tuple(reasons),
        blocked_opcodes=_dedupe_tuple(blocked_opcodes),
        disallowed_globals=_dedupe_tuple(disallowed_globals),
        tensor_count=0,
    )


def scan_safetensors_bytes(
    payload: bytes,
    *,
    max_header_bytes: int = MAX_SAFETENSORS_HEADER_BYTES,
) -> ArtifactScanVerdict:
    """Valida estaticamente cabeçalho JSON e offsets de artefatos `.safetensors`."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=("FAIL_CLOSED: payload `.safetensors` inválido (esperado bytes).",),
        )
    raw = bytes(payload)
    if len(raw) < 8:
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=("FAIL_CLOSED: cabeçalho `.safetensors` truncado (< 8 bytes).",),
        )

    header_len = struct.unpack("<Q", raw[:8])[0]
    if header_len == 0:
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=("FAIL_CLOSED: comprimento do cabeçalho `.safetensors` não pode ser zero.",),
        )
    if header_len > max_header_bytes:
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=(
                f"FAIL_CLOSED: cabeçalho `.safetensors` excede limite seguro "
                f"({header_len} > {max_header_bytes} bytes).",
            ),
        )
    if 8 + header_len > len(raw):
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=(
                f"FAIL_CLOSED: cabeçalho `.safetensors` truncado (declarado {header_len} bytes, "
                f"disponível {len(raw) - 8} bytes).",
            ),
        )

    header_bytes = raw[8 : 8 + header_len]
    data_len = len(raw) - (8 + header_len)

    try:
        header_text = header_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=(f"FAIL_CLOSED: cabeçalho `.safetensors` com UTF-8 inválido: {exc}.",),
        )

    try:
        header_obj = _parse_json_no_duplicate_keys(header_text)
    except (json.JSONDecodeError, ValueError) as exc:
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=(f"FAIL_CLOSED: cabeçalho JSON `.safetensors` inválido: {exc}.",),
        )

    if not isinstance(header_obj, dict):
        return ArtifactScanVerdict(
            artifact_format="safetensors",
            safe=False,
            reasons=("FAIL_CLOSED: cabeçalho `.safetensors` deve ser um objeto JSON.",),
        )

    reasons: list[str] = []
    intervals: list[tuple[int, int, str]] = []

    for key, value in header_obj.items():
        if key == "__metadata__":
            if not isinstance(value, dict) or any(
                not isinstance(mk, str) or not isinstance(mv, str) for mk, mv in value.items()
            ):
                reasons.append(
                    "FAIL_CLOSED: campo `__metadata__` deve ser um objeto JSON `str -> str`."
                )
            continue

        if not isinstance(value, dict):
            reasons.append(f"FAIL_CLOSED: descritor do tensor '{key}' deve ser um objeto JSON.")
            continue

        dtype = value.get("dtype")
        if not isinstance(dtype, str) or dtype not in SAFETENSORS_DTYPE_SIZES:
            reasons.append(
                f"FAIL_CLOSED: tensor '{key}' declara `dtype` inválido ou não suportado: {dtype!r}."
            )
            continue

        shape = value.get("shape")
        if not isinstance(shape, list) or any(
            isinstance(dim, bool) or not isinstance(dim, int) or dim < 0 for dim in shape
        ):
            reasons.append(f"FAIL_CLOSED: tensor '{key}' possui `shape` inválido: {shape!r}.")
            continue

        offsets = value.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or any(isinstance(o, bool) or not isinstance(o, int) or o < 0 for o in offsets)
        ):
            reasons.append(
                f"FAIL_CLOSED: tensor '{key}' possui `data_offsets` inválido: {offsets!r}."
            )
            continue

        begin, end = offsets[0], offsets[1]
        if begin > end:
            reasons.append(
                f"FAIL_CLOSED: tensor '{key}' possui `data_offsets` invertido ({begin} > {end})."
            )
            continue

        expected_nbytes = math.prod(shape) * SAFETENSORS_DTYPE_SIZES[dtype]
        actual_nbytes = end - begin
        if actual_nbytes != expected_nbytes:
            reasons.append(
                f"FAIL_CLOSED: tensor '{key}' tem tamanho de offsets ({actual_nbytes} bytes) "
                f"incompatível com `shape`/`dtype` ({expected_nbytes} bytes)."
            )
            continue

        if end > data_len:
            reasons.append(
                f"FAIL_CLOSED: tensor '{key}' excede os limites do buffer de dados "
                f"({end} > {data_len} bytes)."
            )
            continue

        intervals.append((begin, end, key))

    intervals.sort(key=lambda item: (item[0], item[1]))
    if not intervals:
        if data_len > 0 and not reasons:
            reasons.append(
                f"FAIL_CLOSED: `.safetensors` sem tensores contém {data_len} byte(s) excedente(s)."
            )
    else:
        first_begin, _, first_name = intervals[0]
        if first_begin != 0:
            reasons.append(
                f"FAIL_CLOSED: lacuna inicial antes do tensor '{first_name}' "
                f"(offset inicial {first_begin} != 0)."
            )
        prev_end = 0
        prev_name = ""
        for begin, end, name in intervals:
            if begin < prev_end:
                reasons.append(
                    f"FAIL_CLOSED: sobreposição de offsets entre tensores '{prev_name}' e '{name}' "
                    f"({begin} < {prev_end})."
                )
            elif begin > prev_end:
                reasons.append(
                    f"FAIL_CLOSED: lacuna de offsets entre tensores '{prev_name}' e '{name}' "
                    f"({prev_end}..{begin})."
                )
            if end > prev_end:
                prev_end = end
                prev_name = name
        if prev_end != data_len:
            reasons.append(
                f"FAIL_CLOSED: tamanho final dos tensores ({prev_end} bytes) diverge do buffer "
                f"de dados ({data_len} bytes)."
            )

    return ArtifactScanVerdict(
        artifact_format="safetensors",
        safe=not reasons,
        reasons=_dedupe_tuple(reasons),
        tensor_count=len(intervals) if not reasons else 0,
    )


@dataclass(frozen=True)
class AiArtifactPin:
    """Contrato de fixação imutável de artefato de IA (A2/A3, Ring 0–6 v7).

    Vincula revisão imutável de 40 caracteres hex no Hugging Face, digest SHA-256,
    dual-epoch (`policy_epoch` e `safety_plane_epoch`), assinatura verificável offline
    (`H5 -> V2`) e gate de promoção formal (`RING2 -> V0 -> H5 -> GOV4`).
    """

    hf_commit_sha: str
    expected_sha256: str
    policy_epoch: int
    safety_plane_epoch: int
    signature_ref: str
    governance_gate: str = GOVERNANCE_PROMOTION_GATE
    offline_verification: str = OFFLINE_VERIFIER_CHAIN

    def validate(self, rel_path: str) -> list[Finding]:
        """Valida o contrato `AiArtifactPin` em modo fail-closed (Ring 0–6 v7)."""
        findings: list[Finding] = []
        if not isinstance(self.hf_commit_sha, str) or not SHA40_RE.fullmatch(self.hf_commit_sha):
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNPINNED_HF_REF,
                    message=(
                        "Campo `hf_commit_sha` ausente ou mutável; exija SHA de commit "
                        "hexadecimal de 40 caracteres."
                    ),
                )
            )
        if not isinstance(self.expected_sha256, str) or not SHA256_RE.fullmatch(
            self.expected_sha256
        ):
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_MISSING_DIGEST_PIN,
                    message=(
                        "Campo `expected_sha256` ausente ou inválido; exija digest SHA-256 "
                        "hexadecimal de 64 caracteres."
                    ),
                )
            )
        if (
            isinstance(self.policy_epoch, bool)
            or not isinstance(self.policy_epoch, int)
            or self.policy_epoch < 1
        ):
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNSIGNED_MANIFEST,
                    message=(
                        "Campo `policy_epoch` ausente ou inválido; exija inteiro >= 1 "
                        "(GOV1 dual-epoch)."
                    ),
                )
            )
        if (
            isinstance(self.safety_plane_epoch, bool)
            or not isinstance(self.safety_plane_epoch, int)
            or self.safety_plane_epoch < 1
        ):
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNSIGNED_MANIFEST,
                    message=(
                        "Campo `safety_plane_epoch` ausente ou inválido; exija inteiro >= 1 "
                        "(GOV1 dual-epoch)."
                    ),
                )
            )
        if (
            not isinstance(self.signature_ref, str)
            or not self.signature_ref.strip()
            or "<" in self.signature_ref
            or ">" in self.signature_ref
        ):
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNSIGNED_MANIFEST,
                    message=(
                        "Campo `signature_ref` ausente ou inválido; exija assinatura verificável "
                        f"offline ({OFFLINE_VERIFIER_CHAIN})."
                    ),
                )
            )
        if self.offline_verification != OFFLINE_VERIFIER_CHAIN:
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNSIGNED_MANIFEST,
                    message=(
                        f"Campo `offline_verification` deve declarar `{OFFLINE_VERIFIER_CHAIN}` "
                        "(verificação offline sem rede)."
                    ),
                )
            )
        if self.governance_gate != GOVERNANCE_PROMOTION_GATE:
            findings.append(
                Finding(
                    file=rel_path,
                    line=1,
                    rule=RULE_AI_UNSIGNED_MANIFEST,
                    message=(
                        f"Campo `governance_gate` deve declarar `{GOVERNANCE_PROMOTION_GATE}` "
                        "(V0 -> H5 condicionando GOV4)."
                    ),
                )
            )
        return findings


def _is_skipped_path(rel_parts: tuple[str, ...]) -> bool:
    return any(part in SKIP_SCAN_DIRS for part in rel_parts)


def iter_ai_manifest_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    for path in repo_root.rglob("*model-manifest*.json"):
        if not path.is_file():
            continue
        if path.name.endswith(".schema.json"):
            continue
        rel_parts = path.relative_to(repo_root).parts
        if _is_skipped_path(rel_parts):
            continue
        files.append(path)
    return sorted(set(files))


def iter_ai_script_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    self_path = Path(__file__).resolve()
    for subdir in ("tools", "scripts", "lib"):
        base = repo_root / subdir
        if not base.is_dir():
            continue
        for pattern in ("*.py", "*.sh"):
            for path in base.rglob(pattern):
                if not path.is_file() or path.resolve() == self_path:
                    continue
                rel_parts = path.relative_to(repo_root).parts
                if _is_skipped_path(rel_parts):
                    continue
                files.append(path)
    return sorted(set(files))


def _find_json_key_line(lines: list[str], key: str) -> int:
    needle = f'"{key}"'
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return 1


def audit_ai_manifest(repo_root: Path, manifest_path: Path) -> list[Finding]:
    """Audita manifesto JSON de modelo de IA quanto a A2/A3, dual-epoch e gate GOV4."""
    rel_path = manifest_path.relative_to(repo_root).as_posix()
    raw_text = manifest_path.read_text(encoding="utf-8")
    lines = raw_text.splitlines()
    findings: list[Finding] = []

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return [
            Finding(
                file=rel_path,
                line=exc.lineno,
                rule=RULE_AI_UNSIGNED_MANIFEST,
                message=f"Manifesto JSON inválido (fail-closed): {exc.msg}.",
            )
        ]

    if not isinstance(data, dict):
        return [
            Finding(
                file=rel_path,
                line=1,
                rule=RULE_AI_UNSIGNED_MANIFEST,
                message="Manifesto de modelo deve ser um objeto JSON.",
            )
        ]

    source_url = data.get("source_url")
    source_url_line = _find_json_key_line(lines, "source_url")
    url_hf_ref: str | None = None
    if isinstance(source_url, str):
        hf_match = HF_REF_URL_RE.search(source_url)
        if hf_match:
            url_hf_ref = hf_match.group(1)
            if not SHA40_RE.fullmatch(url_hf_ref):
                findings.append(
                    Finding(
                        file=rel_path,
                        line=source_url_line,
                        rule=RULE_AI_UNPINNED_HF_REF,
                        message=(
                            f"URL Hugging Face usa referência mutável '{url_hf_ref}' em "
                            "`source_url`; substitua por SHA de commit imutável de 40 caracteres."
                        ),
                    )
                )

    pin = AiArtifactPin(
        hf_commit_sha=data.get("hf_commit_sha", ""),
        expected_sha256=data.get("expected_sha256", ""),
        policy_epoch=data.get("policy_epoch", 0),
        safety_plane_epoch=data.get("safety_plane_epoch", 0),
        signature_ref=data.get("signature_ref", ""),
        governance_gate=data.get("governance_gate", ""),
        offline_verification=data.get("offline_verification", ""),
    )
    for finding in pin.validate(rel_path):
        key_hint = (
            "hf_commit_sha"
            if finding.rule == RULE_AI_UNPINNED_HF_REF
            else "expected_sha256"
            if finding.rule == RULE_AI_MISSING_DIGEST_PIN
            else "signature_ref"
        )
        findings.append(
            Finding(
                file=finding.file,
                line=_find_json_key_line(lines, key_hint),
                rule=finding.rule,
                message=finding.message,
            )
        )

    if (
        url_hf_ref is not None
        and SHA40_RE.fullmatch(url_hf_ref)
        and isinstance(pin.hf_commit_sha, str)
        and SHA40_RE.fullmatch(pin.hf_commit_sha)
        and url_hf_ref != pin.hf_commit_sha
    ):
        findings.append(
            Finding(
                file=rel_path,
                line=source_url_line,
                rule=RULE_AI_UNPINNED_HF_REF,
                message=(
                    f"`source_url` aponta para '{url_hf_ref}', mas `hf_commit_sha` "
                    f"declara '{pin.hf_commit_sha}'; ambos devem coincidir."
                ),
            )
        )

    return findings


def _collect_call_snippet(lines: list[str], start_idx: int, max_lines: int = 12) -> str:
    """Coleta o trecho de chamada a partir de `start_idx` até fechar parênteses."""
    chunks: list[str] = []
    depth = 0
    seen_open = False
    for idx in range(start_idx, min(len(lines), start_idx + max_lines)):
        code = strip_inline_comment(lines[idx])
        chunks.append(code)
        for ch in code:
            if ch == "(":
                depth += 1
                seen_open = True
            elif ch == ")":
                depth -= 1
                if seen_open and depth <= 0:
                    return "\n".join(chunks)
    return "\n".join(chunks)


def _extract_first_from_pretrained_arg(snippet: str) -> str | None:
    """Extrai o primeiro argumento de `from_pretrained(...)` respeitando aninhamento."""
    match = FROM_PRETRAINED_CALL_RE.search(snippet)
    if not match:
        return None

    start = match.end()
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for idx in range(start, len(snippet)):
        ch = snippet[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and (in_single or in_double):
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                if depth == 0 and ch == ")":
                    return snippet[start:idx].strip()
                depth -= 1
            elif ch == "," and depth == 0:
                return snippet[start:idx].strip()
    return None


def _is_local_path_arg(first_arg: str) -> bool:
    """Valida que o primeiro argumento de `from_pretrained` referencia um diretório local."""
    arg = first_arg.strip()
    if not arg:
        return False

    if "=" in arg:
        key, _, value = arg.partition("=")
        if key.strip() != "pretrained_model_name_or_path":
            return False
        arg = value.strip()

    for _ in range(2):
        wrapper = LOCAL_PATH_WRAPPER_RE.match(arg)
        if not wrapper:
            break
        arg = wrapper.group(1).strip()

    if not arg or "'" in arg or '"' in arg:
        return False
    if not LOCAL_DIR_IDENT_RE.match(arg):
        return False

    leaf = arg.rsplit(".", 1)[-1]
    return bool(LOCAL_DIR_HINT_RE.search(leaf))


def _is_verified_offline_local_loader(full_code: str, snippet: str) -> bool:
    """Verifica de forma fail-closed se a chamada carrega snapshot local estritamente offline.

    Requer simultaneamente:
    1. `HF_HUB_OFFLINE` fixado em `"1"` no ambiente (e nunca em `"0"`);
    2. Validação de `.cache/huggingface/download/*.metadata` contra `model_revision`;
    3. Verificação de digest `sha256` dos arquivos locais;
    4. Chamada `from_pretrained(...)` apontando para expressão de diretório local (nunca repo remoto)
       e sem `local_files_only=False`.
    """
    if LOCAL_FILES_ONLY_FALSE_RE.search(snippet):
        return False

    first_arg = _extract_first_from_pretrained_arg(snippet)
    if first_arg is None or not _is_local_path_arg(first_arg):
        return False

    if HF_HUB_OFFLINE_DISABLED_RE.search(full_code):
        return False
    has_offline_env = bool(HF_HUB_OFFLINE_DIRECT_RE.search(full_code)) or (
        bool(HF_HUB_OFFLINE_TOKEN_RE.search(full_code))
        and bool(OS_ENVIRON_SET_ONE_RE.search(full_code))
    )
    if not has_offline_env:
        return False

    has_metadata_revision_check = (
        bool(HF_DOWNLOAD_METADATA_DIR_RE.search(full_code))
        and bool(HF_METADATA_SUFFIX_RE.search(full_code))
        and bool(MODEL_REVISION_CHECK_RE.search(full_code))
    )
    if not has_metadata_revision_check:
        return False

    return bool(SHA256_VERIFY_RE.search(full_code))


def audit_ai_lines(rel_path: str, lines: list[str]) -> list[Finding]:
    """Audita linhas de workflows ou scripts quanto às regras de supply chain de IA."""
    findings: list[Finding] = []
    full_code = "\n".join(
        strip_inline_comment(line)
        for line in lines
        if line.lstrip() and not line.lstrip().startswith("#")
    )
    has_sha256_check = bool(SHA256_VERIFY_RE.search(full_code))
    has_sha40_validator = bool(SHA40_VALIDATOR_RE.search(full_code))

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        code_part = strip_inline_comment(raw_line)

        for hf_match in HF_REF_URL_RE.finditer(code_part):
            ref = hf_match.group(1)
            if not SHA40_RE.fullmatch(ref):
                findings.append(
                    Finding(
                        file=rel_path,
                        line=lineno,
                        rule=RULE_AI_UNPINNED_HF_REF,
                        message=(
                            f"URL Hugging Face com referência mutável '{ref}' detectada; "
                            "fixe em um SHA de commit imutável de 40 caracteres hexadecimais."
                        ),
                    )
                )

        if HF_LOADER_CALL_RE.search(code_part):
            snippet = _collect_call_snippet(lines, lineno - 1)
            is_verified_offline_local = _is_verified_offline_local_loader(full_code, snippet)
            has_pinned_revision = (
                is_verified_offline_local
                or bool(REVISION_SHA40_RE.search(snippet))
                or (has_sha40_validator and bool(REVISION_VALIDATED_VAR_RE.search(snippet)))
            )
            if not has_pinned_revision or not has_sha256_check:
                missing_parts: list[str] = []
                if not has_pinned_revision:
                    missing_parts.append("`revision=<40-hex>`")
                if not has_sha256_check:
                    missing_parts.append("verificação `sha256`")
                findings.append(
                    Finding(
                        file=rel_path,
                        line=lineno,
                        rule=RULE_AI_MISSING_DIGEST_PIN,
                        message=(
                            "Carregamento de modelo/dataset sem fixação imutável: ausente "
                            f"{' e '.join(missing_parts)}."
                        ),
                    )
                )

        if MODEL_ARTIFACT_LOAD_RE.search(code_part) and not has_sha256_check:
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule=RULE_AI_MISSING_DIGEST_PIN,
                    message=(
                        "Download ou carregamento de artefato `.gguf`/`.onnx`/`.safetensors` "
                        "sem verificação de digest `sha256` no mesmo escopo."
                    ),
                )
            )

    return findings


def audit_ai_script(repo_root: Path, script_path: Path) -> list[Finding]:
    rel_path = script_path.relative_to(repo_root).as_posix()
    lines = script_path.read_text(encoding="utf-8").splitlines()
    return audit_ai_lines(rel_path, lines)


def iter_workflow_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    workflows_dir = repo_root / ".github" / "workflows"
    if workflows_dir.is_dir():
        files.extend(workflows_dir.glob("*.yml"))
        files.extend(workflows_dir.glob("*.yaml"))
    actions_dir = repo_root / ".github" / "actions"
    if actions_dir.is_dir():
        files.extend(actions_dir.rglob("action.yml"))
        files.extend(actions_dir.rglob("action.yaml"))
    return sorted(set(files))


def strip_inline_comment(line: str) -> str:
    """Remove comentários `# ...` fora de aspas simples ou duplas."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _extract_job_with_inputs(lines: list[str], uses_idx: int) -> dict[str, tuple[int, str]]:
    """Extrai pares `chave: valor` do bloco `with:` irmão de uma linha `uses:` em um job."""
    uses_line = lines[uses_idx]
    uses_indent = len(uses_line) - len(uses_line.lstrip())

    start_idx = uses_idx
    while start_idx > 0:
        prev = lines[start_idx - 1]
        stripped = prev.lstrip()
        if not stripped or stripped.startswith("#"):
            start_idx -= 1
            continue
        if len(prev) - len(stripped) < uses_indent:
            break
        start_idx -= 1

    end_idx = uses_idx + 1
    while end_idx < len(lines):
        nxt = lines[end_idx]
        stripped = nxt.lstrip()
        if not stripped or stripped.startswith("#"):
            end_idx += 1
            continue
        if len(nxt) - len(stripped) < uses_indent:
            break
        end_idx += 1

    with_inputs: dict[str, tuple[int, str]] = {}
    idx = start_idx
    while idx < end_idx:
        raw = lines[idx]
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        indent = len(raw) - len(stripped)
        if indent == uses_indent and strip_inline_comment(stripped).strip() == "with:":
            idx += 1
            child_indent: int | None = None
            while idx < end_idx:
                child_raw = lines[idx]
                child_stripped = child_raw.lstrip()
                if not child_stripped or child_stripped.startswith("#"):
                    idx += 1
                    continue
                c_indent = len(child_raw) - len(child_stripped)
                if c_indent <= uses_indent:
                    break
                if child_indent is None:
                    child_indent = c_indent
                if c_indent == child_indent:
                    kv_match = YAML_KV_RE.match(strip_inline_comment(child_raw))
                    if kv_match:
                        key = kv_match.group(1)
                        val = kv_match.group(2).strip()
                        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                            val = val[1:-1]
                        with_inputs[key] = (idx + 1, val)
                idx += 1
            continue
        idx += 1

    return with_inputs


def _unquote_yaml_scalar(value: str) -> str:
    val = value.strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
        return val[1:-1].strip()
    return val


def _is_pinned_container_image(image_ref: str) -> bool:
    ref = image_ref[len("docker://") :] if image_ref.startswith("docker://") else image_ref
    match = CONTAINER_DIGEST_RE.search(ref)
    return match is not None and match.start() > 0


def _check_container_image(
    findings: list[Finding],
    rel_path: str,
    lineno: int,
    image_ref: str,
    context: str,
) -> bool:
    if _is_pinned_container_image(image_ref):
        return True
    findings.append(
        Finding(
            file=rel_path,
            line=lineno,
            rule=RULE_UNPINNED_CONTAINER_IMAGE,
            message=(
                f"Imagem de container '{image_ref}' em `{context}` usa referência mutável; "
                "fixe em um digest imutável `@sha256:<64 hex minúsculos>`."
            ),
        )
    )
    return False


def audit_workflow(repo_root: Path, wf_path: Path) -> tuple[int, int, list[Finding]]:
    rel_path = wf_path.relative_to(repo_root).as_posix()
    findings: list[Finding] = []
    external_uses = 0
    pinned_uses = 0

    lines = wf_path.read_text(encoding="utf-8").splitlines()
    is_workflow_call = any(
        WORKFLOW_CALL_RE.match(strip_inline_comment(line))
        for line in lines
        if line.lstrip() and not line.lstrip().startswith("#")
    )
    has_hub_checkout = any(
        CHECKOUT_REPO_RE.match(strip_inline_comment(line))
        for line in lines
        if line.lstrip() and not line.lstrip().startswith("#")
    )

    block_scalar_indent: int | None = None
    jobs_indent: int | None = None
    job_indent: int | None = None
    job_key_indent: int | None = None
    section: str | None = None
    section_indent: int | None = None
    container_child_indent: int | None = None
    service_indent: int | None = None
    service_child_indent: int | None = None

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue

        indent = len(raw_line) - len(stripped)
        if block_scalar_indent is not None and indent <= block_scalar_indent:
            block_scalar_indent = None
        in_block_scalar = block_scalar_indent is not None

        if not in_block_scalar:
            if section_indent is not None and indent <= section_indent:
                section = None
                section_indent = None
                container_child_indent = None
                service_indent = None
                service_child_indent = None
            if job_indent is not None and indent <= job_indent:
                job_key_indent = None
            if jobs_indent is not None and indent <= jobs_indent:
                jobs_indent = None
                job_indent = None
                job_key_indent = None

        uses_match = USES_LINE_RE.match(raw_line)
        if uses_match:
            ref = uses_match.group(1)
            if ref.startswith("docker://"):
                external_uses += 1
                if _check_container_image(findings, rel_path, lineno, ref, "uses"):
                    pinned_uses += 1
            elif not ref.startswith("./"):
                external_uses += 1
                if "@" not in ref:
                    findings.append(
                        Finding(
                            file=rel_path,
                            line=lineno,
                            rule="unpinned-action",
                            message=(
                                f"Referência externa '{ref}' sem SHA de commit de 40 caracteres."
                            ),
                        )
                    )
                else:
                    action, version = ref.rsplit("@", 1)
                    if SHA40_RE.fullmatch(version):
                        pinned_uses += 1
                        expected_input = HUB_WORKFLOW_REF_INPUTS.get(action)
                        if expected_input is not None:
                            with_inputs = _extract_job_with_inputs(lines, lineno - 1)
                            if (
                                expected_input not in with_inputs
                                or not with_inputs[expected_input][1]
                            ):
                                findings.append(
                                    Finding(
                                        file=rel_path,
                                        line=lineno,
                                        rule="missing-explicit-hub-ref",
                                        message=(
                                            f"Chamador cross-repo de '{action}' deve informar "
                                            f"`with.{expected_input}: {version}` igual ao SHA em `uses:`."
                                        ),
                                    )
                                )
                            else:
                                input_lineno, input_val = with_inputs[expected_input]
                                if input_val != version:
                                    findings.append(
                                        Finding(
                                            file=rel_path,
                                            line=input_lineno,
                                            rule="mismatched-explicit-hub-ref",
                                            message=(
                                                f"Input `with.{expected_input}` ('{input_val}') diverge "
                                                f"do SHA fixado em `uses:` ('{version}') para '{action}'."
                                            ),
                                        )
                                    )
                    else:
                        findings.append(
                            Finding(
                                file=rel_path,
                                line=lineno,
                                rule="unpinned-action",
                                message=(
                                    f"Ação '{action}@{version}' usa referência mutável; "
                                    "fixe em um SHA de commit de 40 caracteres hexadecimais."
                                ),
                            )
                        )
            continue

        code_part = strip_inline_comment(raw_line)
        if not in_block_scalar:
            kv_match = YAML_KV_RE.match(code_part)
            if kv_match:
                key = kv_match.group(1)
                val = kv_match.group(2).strip()
                if YAML_BLOCK_SCALAR_RE.match(val):
                    block_scalar_indent = indent
                elif jobs_indent is None:
                    if indent == 0 and key == "jobs" and not val:
                        jobs_indent = indent
                else:
                    if job_indent is None:
                        job_indent = indent
                    if indent == job_indent:
                        job_key_indent = None
                    elif section is None:
                        if job_key_indent is None:
                            job_key_indent = indent
                        if indent == job_key_indent:
                            if key == "container":
                                if not val:
                                    section = "container"
                                    section_indent = indent
                                    container_child_indent = None
                                elif val.startswith("{"):
                                    for flow_match in FLOW_IMAGE_RE.finditer(val):
                                        _check_container_image(
                                            findings,
                                            rel_path,
                                            lineno,
                                            _unquote_yaml_scalar(flow_match.group(1)),
                                            "jobs.<id>.container.image",
                                        )
                                else:
                                    _check_container_image(
                                        findings,
                                        rel_path,
                                        lineno,
                                        _unquote_yaml_scalar(val),
                                        "jobs.<id>.container",
                                    )
                            elif key == "services":
                                if not val:
                                    section = "services"
                                    section_indent = indent
                                    service_indent = None
                                    service_child_indent = None
                                elif val.startswith("{"):
                                    for flow_match in FLOW_IMAGE_RE.finditer(val):
                                        _check_container_image(
                                            findings,
                                            rel_path,
                                            lineno,
                                            _unquote_yaml_scalar(flow_match.group(1)),
                                            "jobs.<id>.services.<svc>.image",
                                        )
                    elif section == "container":
                        if container_child_indent is None:
                            container_child_indent = indent
                        if indent == container_child_indent and key == "image" and val:
                            _check_container_image(
                                findings,
                                rel_path,
                                lineno,
                                _unquote_yaml_scalar(val),
                                "jobs.<id>.container.image",
                            )
                    elif section == "services":
                        if service_indent is None:
                            service_indent = indent
                        if indent == service_indent:
                            service_child_indent = None
                            if val.startswith("{"):
                                for flow_match in FLOW_IMAGE_RE.finditer(val):
                                    _check_container_image(
                                        findings,
                                        rel_path,
                                        lineno,
                                        _unquote_yaml_scalar(flow_match.group(1)),
                                        f"jobs.<id>.services.{key}.image",
                                    )
                        else:
                            if service_child_indent is None:
                                service_child_indent = indent
                            if indent == service_child_indent and key == "image" and val:
                                _check_container_image(
                                    findings,
                                    rel_path,
                                    lineno,
                                    _unquote_yaml_scalar(val),
                                    "jobs.<id>.services.<svc>.image",
                                )
        if is_workflow_call and has_hub_checkout and WORKFLOW_REF_EXPR_RE.search(code_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule="workflow-ref-checkout",
                    message=(
                        "Workflow `workflow_call` não pode usar `github.workflow_ref` para "
                        "resolver ref de checkout do repositório hub; exija input SHA de 40 "
                        "caracteres com validação fail-closed."
                    ),
                )
            )
        if REMOTE_PIPE_RE.search(code_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule="unverified-remote-pipe",
                    message=(
                        "Execução remota via pipe (`curl`/`wget | sh`) detectada; "
                        "baixe artefato fixado e verifique o digest SHA-256 antes de executar."
                    ),
                )
            )
        if GIT_CLONE_RE.search(code_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule="unpinned-git-clone",
                    message=(
                        "Uso de `git clone` em etapa shell detectado; "
                        "utilize `actions/checkout` fixado em SHA de commit de 40 caracteres."
                    ),
                )
            )

    findings.extend(audit_ai_lines(rel_path, lines))
    return external_uses, pinned_uses, findings


def _is_skipped_lang_path(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if any(part in LANG_INVENTORY_SKIP_DIRS for part in parts[:-1]):
        return True
    return any(rel_posix.startswith(prefix) for prefix in LANG_I06_SKIP_PREFIXES)


def _go_mod_has_requires(go_mod_path: Path) -> bool:
    in_require_block = False
    for raw in go_mod_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_require_block:
            if line == ")":
                in_require_block = False
                continue
            return True
        if line == "require (" or line.startswith("require ("):
            in_require_block = True
            continue
        if GO_MOD_REQUIRE_RE.match(line):
            return True
    return False


def _audit_python_requirements_file(repo_root: Path, req_path: Path) -> list[Finding]:
    rel_path = req_path.relative_to(repo_root).as_posix()
    raw_lines = req_path.read_text(encoding="utf-8", errors="replace").splitlines()
    logical_entries: list[tuple[int, str]] = []
    buf: list[str] = []
    entry_start = 1

    for lineno, raw in enumerate(raw_lines, start=1):
        code_only = raw.split("#", 1)[0].strip()
        if not code_only:
            if buf:
                logical_entries.append((entry_start, " ".join(buf)))
                buf = []
            continue
        if not buf:
            entry_start = lineno
        if code_only.endswith("\\"):
            buf.append(code_only[:-1].strip())
        else:
            buf.append(code_only)
            logical_entries.append((entry_start, " ".join(buf)))
            buf = []
    if buf:
        logical_entries.append((entry_start, " ".join(buf)))

    findings: list[Finding] = []
    for lineno, entry in logical_entries:
        tokens = entry.split()
        if not tokens:
            continue
        if tokens[0].startswith("-"):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule=RULE_LANG_I06_UNHASHED_PYTHON_REQ,
                    message=(
                        f"Diretiva não fixada por hash em `{rel_path}` (`{tokens[0]}`); "
                        "compile com `uv pip compile --generate-hashes`."
                    ),
                )
            )
            continue
        first_hash_idx = next(
            (i for i, tok in enumerate(tokens) if tok.startswith("--hash=")),
            None,
        )
        if first_hash_idx is None:
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule=RULE_LANG_I06_UNHASHED_PYTHON_REQ,
                    message=(
                        f"Dependência Python sem `--hash=sha256:` em `{rel_path}`: `{tokens[0]}` "
                        "(LANG-I06 exige lockfile com hashes SHA-256 ou consolidação no `uv.lock` raiz)."
                    ),
                )
            )
            continue
        spec_part = " ".join(tokens[:first_hash_idx]).split(";", 1)[0].strip()
        if not PYTHON_PINNED_REQ_RE.match(spec_part):
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule=RULE_LANG_I06_UNHASHED_PYTHON_REQ,
                    message=(
                        f"Especificação Python não fixada com versão exata `pkg==ver`: `{spec_part}`."
                    ),
                )
            )
            continue
        hash_tokens = tokens[first_hash_idx:]
        invalid_hashes = [tok for tok in hash_tokens if not PYTHON_SHA256_HASH_RE.fullmatch(tok)]
        if invalid_hashes:
            findings.append(
                Finding(
                    file=rel_path,
                    line=lineno,
                    rule=RULE_LANG_I06_UNHASHED_PYTHON_REQ,
                    message=(
                        f"Token de hash inválido para `{spec_part}` em `{rel_path}`: "
                        f"`{invalid_hashes[0]}` (esperado `--hash=sha256:<64-hex>`)."
                    ),
                )
            )
    return findings


def audit_lang_inventory_and_lockfiles(
    repo_root: Path,
    repository_name: str = "",
) -> list[Finding]:
    """Audita conformidade LANG-001..015 (9 linguagens excluídas + ADR-033) e fronteira F6/LANG-I06."""
    findings: list[Finding] = []
    repo_key = repository_name.strip() or repo_root.name
    repo_adr_allowlists = LANG_INVENTORY_ADR_ALLOWLIST_BY_REPO.get(repo_key, {})

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file():
            continue
        rel_posix = path.relative_to(repo_root).as_posix()
        if _is_skipped_lang_path(rel_posix):
            continue

        suffix_lower = path.suffix.lower()
        if suffix_lower in EXCLUDED_LANGUAGE_EXTENSIONS:
            lang_name = EXCLUDED_LANGUAGE_EXTENSIONS[suffix_lower]
            adr_entry = repo_adr_allowlists.get(lang_name)
            if adr_entry is not None and rel_posix in adr_entry[1]:
                continue
            if suffix_lower == ".kt":
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule=RULE_LANG_UNREGISTERED_KT,
                        message=(
                            "Arquivo Kotlin (`.kt`) fora do inventário oficial `LANG-001..015` "
                            "e sem admissão excepcional registrada em ADR (`ADR-033`)."
                        ),
                    )
                )
            else:
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule=RULE_LANG_EXCLUDED_LANGUAGE,
                        message=(
                            f"Arquivo da linguagem excluída {lang_name} (`{suffix_lower}`) fora do "
                            "inventário oficial `LANG-001..015` e sem allowlist formal em ADR."
                        ),
                    )
                )
        elif path.name == "go.mod":
            go_sum = path.with_name("go.sum")
            if not go_sum.is_file():
                findings.append(
                    Finding(
                        file=rel_posix,
                        line=1,
                        rule=RULE_LANG_I06_MISSING_GO_SUM,
                        message=(
                            f"Módulo Go `{rel_posix}` sem arquivo irmão `go.sum` versionado "
                            "(violação LANG-I06 / fronteira F6)."
                        ),
                    )
                )
            elif (
                _go_mod_has_requires(path)
                and not go_sum.read_text(encoding="utf-8", errors="replace").strip()
            ):
                findings.append(
                    Finding(
                        file=go_sum.relative_to(repo_root).as_posix(),
                        line=1,
                        rule=RULE_LANG_I06_EMPTY_GO_SUM,
                        message=(
                            f"`{go_sum.relative_to(repo_root).as_posix()}` está vazio embora "
                            f"`{rel_posix}` declare diretivas `require`."
                        ),
                    )
                )
        elif path.name.startswith("requirements") and path.suffix == ".txt":
            findings.extend(_audit_python_requirements_file(repo_root, path))

    if (repo_root / "pyproject.toml").is_file() and not (repo_root / "uv.lock").is_file():
        findings.append(
            Finding(
                file="pyproject.toml",
                line=1,
                rule=RULE_LANG_I06_MISSING_UV_LOCK,
                message=(
                    "`pyproject.toml` na raiz requer `uv.lock` versionado (fronteira F6 / LANG-I06)."
                ),
            )
        )

    return findings


def _load_strict_cbor_json(
    path: Path, rel_path: str
) -> tuple[dict[str, object] | None, Finding | None]:
    if not path.is_file():
        return None, Finding(
            file=rel_path,
            line=1,
            rule=RULE_CBOR_CORPUS_DRIFT,
            message=f"FAIL_CLOSED: metadado obrigatório do corpus CBOR ausente (`{rel_path}`).",
        )

    def _reject_constant(token: str) -> object:
        raise ValueError(f"constante JSON fora do padrão: {token!r}")

    def _no_dup_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"chave JSON duplicada: {key!r}")
            obj[key] = value
        return obj

    try:
        parsed = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, Finding(
            file=rel_path,
            line=1,
            rule=RULE_CBOR_CORPUS_DRIFT,
            message=f"FAIL_CLOSED: JSON inválido em `{rel_path}`: {exc}.",
        )
    if not isinstance(parsed, dict):
        return None, Finding(
            file=rel_path,
            line=1,
            rule=RULE_CBOR_CORPUS_DRIFT,
            message=f"FAIL_CLOSED: raiz de `{rel_path}` deve ser objeto JSON.",
        )
    return parsed, None


def audit_polyglot_cbor_corpus(
    repo_root: Path,
    repository_name: str = "",
) -> list[Finding]:
    """Audita integridade do corpus CBOR v0.1 (4 JSONs, CBOR-N002/N018 e SHA-256 das 34 fixtures)."""
    corpus_dir = repo_root / CBOR_CORPUS_REL
    if not corpus_dir.exists():
        return []

    findings: list[Finding] = []
    if not corpus_dir.is_dir():
        return [
            Finding(
                file=CBOR_CORPUS_REL,
                line=1,
                rule=RULE_CBOR_CORPUS_DRIFT,
                message=f"FAIL_CLOSED: `{CBOR_CORPUS_REL}` deve ser um diretório.",
            )
        ]

    repo_key = repository_name.strip() or repo_root.name
    is_ssot_repo = repo_key in {CBOR_CORPUS_SSOT_REPO, "arkhe-os"}

    def _add(rel_subpath: str, msg: str) -> None:
        findings.append(
            Finding(
                file=f"{CBOR_CORPUS_REL}/{rel_subpath}",
                line=1,
                rule=RULE_CBOR_CORPUS_DRIFT,
                message=msg,
            )
        )

    docs: dict[str, dict[str, object]] = {}
    for fname in (
        "manifest.json",
        "error-registry.json",
        "traceability.json",
        "generation-report.json",
    ):
        rel = f"{CBOR_CORPUS_REL}/{fname}"
        doc, err_finding = _load_strict_cbor_json(corpus_dir / fname, rel)
        if err_finding is not None:
            findings.append(err_finding)
        elif doc is not None:
            docs[fname] = doc
    if findings:
        return findings

    manifest = docs["manifest.json"]
    error_registry = docs["error-registry.json"]
    traceability = docs["traceability.json"]
    generation_report = docs["generation-report.json"]

    for fname, doc in docs.items():
        if doc.get("package_id") != CBOR_CORPUS_PACKAGE_ID:
            _add(fname, f"`package_id` deve ser `{CBOR_CORPUS_PACKAGE_ID}`.")
        if doc.get("status") != CBOR_CORPUS_STATUS:
            _add(fname, f"`status` deve ser `{CBOR_CORPUS_STATUS}`.")
        if not is_ssot_repo:
            if doc.get("ssot_repository") != CBOR_CORPUS_SSOT_REPO:
                _add(fname, f"`ssot_repository` deve ser `{CBOR_CORPUS_SSOT_REPO}`.")
            if doc.get("ssot_reference") != CBOR_CORPUS_SSOT_REF:
                _add(
                    fname,
                    f"Drift em `ssot_reference`: esperado `{CBOR_CORPUS_SSOT_REF}`, "
                    f"encontrado `{doc.get('ssot_reference')!r}`.",
                )
        elif fname == "manifest.json" and doc.get("ssot_repository") != CBOR_CORPUS_SSOT_REPO:
            _add(fname, f"`ssot_repository` deve ser `{CBOR_CORPUS_SSOT_REPO}`.")

    gov_locks = manifest.get("governance_locks")
    if not isinstance(gov_locks, dict):
        _add("manifest.json", "Objeto `governance_locks` ausente.")
    else:
        for lock in CBOR_CORPUS_REQUIRED_LOCKS:
            if gov_locks.get(lock) is not True:
                _add("manifest.json", f"Trava obrigatória `{lock}` deve permanecer `true`.")

    gen_locks = generation_report.get("governance_locks")
    if (
        generation_report.get("execution_status") != "NOT_RUN"
        or generation_report.get("parsers_authorized") is not False
        or generation_report.get("implementation_authorized") is not False
        or generation_report.get("freeze_authorized") is not False
        or generation_report.get("homologation_status") != "NOT_ESTABLISHED"
        or generation_report.get("parser_runs") != []
        or generation_report.get("interop_results") != []
        or not isinstance(gen_locks, list)
        or set(gen_locks) != set(CBOR_CORPUS_REQUIRED_LOCKS)
    ):
        _add(
            "generation-report.json",
            "Estado epistêmico e travas `NOT_RUN`/`NOT_ESTABLISHED` violados em `generation-report.json`.",
        )

    rec = manifest.get("reconciliation")
    if (
        not isinstance(rec, dict)
        or rec.get("canonical_aos_cbor_profile") != "AOS-CBOR-C14N-1"
        or rec.get("aos_cp_vectors_sha256") != CBOR_CORPUS_AOS_VECTORS_SHA256
        or rec.get("aos_core_cddl_sha256") != CBOR_CORPUS_AOS_CDDL_SHA256
        or rec.get("competing_standard_created") is not False
        or rec.get("existing_vectors_modified") is not False
    ):
        _add("manifest.json", "Metadados de `reconciliation` divergiram do SSOT `arkhe-os`.")

    tr_rec = traceability.get("aos_cbor_c14n_1_reconciliation")
    if (
        not isinstance(tr_rec, dict)
        or tr_rec.get("aos_cp_vectors_sha256") != CBOR_CORPUS_AOS_VECTORS_SHA256
        or tr_rec.get("aos_core_cddl_sha256") != CBOR_CORPUS_AOS_CDDL_SHA256
    ):
        _add(
            "traceability.json",
            "Bloco `aos_cbor_c14n_1_reconciliation` divergiu do SSOT `arkhe-os`.",
        )

    amendments = manifest.get("normative_amendments")
    if not isinstance(amendments, dict):
        _add("manifest.json", "Objeto `normative_amendments` ausente.")
    else:
        n002 = amendments.get("CBOR-N002")
        if (
            not isinstance(n002, dict)
            or n002.get("fixture_id") != "CBOR-N002"
            or n002.get("subprofile") != "AOS-CBOR-C14N-1"
            or n002.get("map_key_policy") != "int_only"
            or n002.get("superset_profile") != "ARKHE-CBOR-C14N-1"
            or n002.get("superset_map_key_policy") != "int_or_tstr"
            or n002.get("expected_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
            or n002.get("error_layer") != "cbor_parser_syntax"
        ):
            _add(
                "manifest.json",
                "Emenda normativa `CBOR-N002` ausente ou inválida (deve vincular subperfil `AOS-CBOR-C14N-1` / `int_only`).",
            )
        n018 = amendments.get("CBOR-N018")
        if (
            not isinstance(n018, dict)
            or n018.get("fixture_id") != "CBOR-N018"
            or n018.get("expected_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
            or n018.get("error_layer") != "schema_profile_validation"
            or n018.get("forbidden_error_layer") != "cbor_parser_syntax"
        ):
            _add(
                "manifest.json",
                "Emenda normativa `CBOR-N018` ausente ou inválida (deve vincular `schema_profile_validation`).",
            )

    if manifest.get("counts") != {"positive": 15, "negative": 19, "total": 34}:
        _add("manifest.json", "`counts` deve ser `positive=15`, `negative=19`, `total=34`.")

    fixtures = manifest.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) != 34:
        _add("manifest.json", "`fixtures` deve listar exatamente 34 entradas.")
        return findings

    pos_ids: set[str] = set()
    neg_ids: set[str] = set()
    manifest_paths: set[str] = set()
    manifest_by_id: dict[str, dict[str, object]] = {}

    for fx in fixtures:
        if not isinstance(fx, dict):
            _add("manifest.json", "Entrada de `fixtures` deve ser objeto JSON.")
            continue
        fx_id = fx.get("id")
        rel_path = fx.get("path")
        if not isinstance(fx_id, str) or not isinstance(rel_path, str):
            _add("manifest.json", "Fixture sem campos textuais `id` e `path`.")
            continue
        if fx_id in manifest_by_id:
            _add("manifest.json", f"ID de fixture duplicado: `{fx_id}`.")
            continue
        manifest_by_id[fx_id] = fx
        manifest_paths.add(rel_path)

        cls = fx.get("classification")
        if cls == "positive":
            pos_ids.add(fx_id)
            if (
                fx.get("expected_result") != "ACCEPT"
                or fx.get("expected_error_code") is not None
                or fx.get("error_layer") is not None
            ):
                _add("manifest.json", f"Metadados inválidos para fixture positiva `{fx_id}`.")
        elif cls == "negative":
            neg_ids.add(fx_id)
            if (
                fx.get("expected_result") != "REJECT"
                or not isinstance(fx.get("expected_error_code"), str)
                or fx.get("error_layer") not in {"cbor_parser_syntax", "schema_profile_validation"}
            ):
                _add("manifest.json", f"Metadados inválidos para fixture negativa `{fx_id}`.")
        else:
            _add("manifest.json", f"Classificação inválida `{cls!r}` para `{fx_id}`.")

        cbor_path = corpus_dir / rel_path
        if not cbor_path.is_file():
            _add(rel_path, f"Fixture binária ausente em disco para `{fx_id}`.")
            continue
        raw = cbor_path.read_bytes()
        if len(raw) != fx.get("byte_length"):
            _add(
                rel_path,
                f"Divergência de `byte_length` em `{fx_id}` (disco={len(raw)}, manifesto={fx.get('byte_length')!r}).",
            )
        if raw.hex() != fx.get("hex"):
            _add(rel_path, f"Divergência de conteúdo hexadecimal em `{fx_id}`.")
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != fx.get("sha256"):
            _add(
                rel_path,
                f"Divergência de SHA-256 em `{fx_id}` (disco={actual_sha}, manifesto={fx.get('sha256')!r}).",
            )

    if pos_ids != CBOR_CORPUS_POSITIVE_IDS:
        _add(
            "manifest.json",
            "Conjunto de fixtures positivas deve ser exatamente `CBOR-V001..CBOR-V015`.",
        )
    if neg_ids != CBOR_CORPUS_NEGATIVE_IDS:
        _add(
            "manifest.json",
            "Conjunto de fixtures negativas deve ser exatamente `CBOR-N001..CBOR-N019`.",
        )

    n002_fx = manifest_by_id.get("CBOR-N002")
    if (
        not isinstance(n002_fx, dict)
        or n002_fx.get("subprofile") != "AOS-CBOR-C14N-1"
        or n002_fx.get("map_key_policy") != "int_only"
        or n002_fx.get("expected_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
        or n002_fx.get("error_layer") != "cbor_parser_syntax"
    ):
        _add(
            "manifest.json",
            "Fixture `CBOR-N002` deve declarar `subprofile=AOS-CBOR-C14N-1` e `map_key_policy=int_only`.",
        )

    n018_fx = manifest_by_id.get("CBOR-N018")
    if (
        not isinstance(n018_fx, dict)
        or n018_fx.get("expected_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
        or n018_fx.get("error_layer") != "schema_profile_validation"
    ):
        _add(
            "manifest.json",
            "Fixture `CBOR-N018` deve declarar `error_layer=schema_profile_validation`.",
        )

    disk_paths: set[str] = set()
    for subdir in ("fixtures/positive", "fixtures/negative"):
        sub_path = corpus_dir / subdir
        if not sub_path.is_dir():
            _add(subdir, f"Diretório de fixtures ausente: `{subdir}`.")
            continue
        for entry in sorted(sub_path.iterdir()):
            if entry.is_file():
                disk_paths.add(f"{subdir}/{entry.name}")
    if disk_paths != manifest_paths:
        _add(
            "manifest.json",
            "Arquivos `.cbor` em disco divergem de `manifest.json` "
            f"(faltantes={sorted(manifest_paths - disk_paths)}, extras={sorted(disk_paths - manifest_paths)}).",
        )

    layers = error_registry.get("layers")
    if not isinstance(layers, dict):
        _add("error-registry.json", "Objeto `layers` ausente.")
    else:
        syntax_ids = set((layers.get("cbor_parser_syntax") or {}).get("fixture_ids") or [])
        schema_ids = set((layers.get("schema_profile_validation") or {}).get("fixture_ids") or [])
        if "CBOR-N018" in syntax_ids or "CBOR-N018" not in schema_ids:
            _add(
                "error-registry.json",
                "`CBOR-N018` deve estar em `schema_profile_validation` e ausente de `cbor_parser_syntax`.",
            )
        if (
            not syntax_ids.isdisjoint(schema_ids)
            or (syntax_ids | schema_ids) != CBOR_CORPUS_NEGATIVE_IDS
        ):
            _add(
                "error-registry.json",
                "Camadas devem particionar exatamente `CBOR-N001..CBOR-N019`.",
            )

    norm_rules = error_registry.get("normative_rules")
    if not isinstance(norm_rules, list):
        _add("error-registry.json", "Lista `normative_rules` ausente.")
    else:
        rules_by_id = {
            r.get("rule_id"): r
            for r in norm_rules
            if isinstance(r, dict) and isinstance(r.get("rule_id"), str)
        }
        r_n002 = rules_by_id.get("CBOR-N002-AOS-SUBPROFILE-BOUNDARY")
        if (
            not isinstance(r_n002, dict)
            or r_n002.get("fixture_id") != "CBOR-N002"
            or r_n002.get("required_subprofile") != "AOS-CBOR-C14N-1"
            or r_n002.get("map_key_policy") != "int_only"
            or r_n002.get("required_error_code") != "ERR_CBOR_NON_INTEGER_MAP_KEY"
            or r_n002.get("required_error_layer") != "cbor_parser_syntax"
        ):
            _add(
                "error-registry.json",
                "Regra `CBOR-N002-AOS-SUBPROFILE-BOUNDARY` ausente ou inválida.",
            )
        r_n018 = rules_by_id.get("CBOR-N018-SCHEMA-LAYER-BOUNDARY")
        if (
            not isinstance(r_n018, dict)
            or r_n018.get("fixture_id") != "CBOR-N018"
            or r_n018.get("required_error_code") != "ERR_SCHEMA_INT_OUT_OF_RANGE"
            or r_n018.get("required_error_layer") != "schema_profile_validation"
            or r_n018.get("forbidden_error_layer") != "cbor_parser_syntax"
        ):
            _add(
                "error-registry.json",
                "Regra `CBOR-N018-SCHEMA-LAYER-BOUNDARY` ausente ou inválida.",
            )

    err_codes = error_registry.get("error_codes")
    if not isinstance(err_codes, list):
        _add("error-registry.json", "Lista `error_codes` ausente.")
    else:
        code_entries = {
            e.get("code"): e
            for e in err_codes
            if isinstance(e, dict) and isinstance(e.get("code"), str)
        }
        non_int_entry = code_entries.get("ERR_CBOR_NON_INTEGER_MAP_KEY")
        if (
            not isinstance(non_int_entry, dict)
            or non_int_entry.get("subprofile") != "AOS-CBOR-C14N-1"
            or non_int_entry.get("normative_rule") != "CBOR-N002-AOS-SUBPROFILE-BOUNDARY"
            or non_int_entry.get("error_layer") != "cbor_parser_syntax"
        ):
            _add(
                "error-registry.json",
                "`ERR_CBOR_NON_INTEGER_MAP_KEY` deve vincular `subprofile=AOS-CBOR-C14N-1`.",
            )
        for fx_id in sorted(CBOR_CORPUS_NEGATIVE_IDS):
            fx = manifest_by_id.get(fx_id)
            if not isinstance(fx, dict):
                continue
            code = fx.get("expected_error_code")
            layer = fx.get("error_layer")
            code_entry = code_entries.get(code) if isinstance(code, str) else None
            if not isinstance(code_entry, dict) or code_entry.get("error_layer") != layer:
                _add(
                    "error-registry.json",
                    f"`error_layer` inconsistente para `{fx_id}` (`{code!r}`).",
                )

    trace_rows = traceability.get("fixture_traceability")
    if not isinstance(trace_rows, list) or len(trace_rows) != 34:
        _add("traceability.json", "`fixture_traceability` deve conter exatamente 34 entradas.")
    else:
        traced_by_id: dict[str, dict[str, object]] = {}
        for row in trace_rows:
            if not isinstance(row, dict) or not isinstance(row.get("fixture_id"), str):
                _add("traceability.json", "Entrada malformada em `fixture_traceability`.")
                continue
            traced_by_id[row["fixture_id"]] = row
        if set(traced_by_id.keys()) != (CBOR_CORPUS_POSITIVE_IDS | CBOR_CORPUS_NEGATIVE_IDS):
            _add("traceability.json", "Conjunto de `fixture_id` diverge de `manifest.json`.")
        for fx_id, fx in manifest_by_id.items():
            row = traced_by_id.get(fx_id)
            if not isinstance(row, dict):
                continue
            for field in (
                "classification",
                "expected_result",
                "expected_error_code",
                "error_layer",
            ):
                if row.get(field) != fx.get(field):
                    _add(
                        "traceability.json",
                        f"Campo `{fx_id}.{field}` diverge de `manifest.json`.",
                    )
        tr_n002 = traced_by_id.get("CBOR-N002")
        if (
            not isinstance(tr_n002, dict)
            or tr_n002.get("subprofile") != "AOS-CBOR-C14N-1"
            or tr_n002.get("map_key_policy") != "int_only"
        ):
            _add(
                "traceability.json",
                "`CBOR-N002` deve declarar `subprofile=AOS-CBOR-C14N-1` e `map_key_policy=int_only`.",
            )
        tr_n018 = traced_by_id.get("CBOR-N018")
        if (
            not isinstance(tr_n018, dict)
            or tr_n018.get("error_layer") != "schema_profile_validation"
            or tr_n018.get("forbidden_layer_classification") != "cbor_parser_syntax"
        ):
            _add(
                "traceability.json",
                "`CBOR-N018` deve declarar `schema_profile_validation` e proibir `cbor_parser_syntax`.",
            )

    return findings


def is_regex_dollar_guard_target(rel_posix: str) -> bool:
    """Retorna True se o caminho relativo pertence ao escopo de ledger/verificação da regra AST."""
    if not rel_posix.endswith(".py"):
        return False
    parts = tuple(p for p in rel_posix.split("/") if p)
    if not parts:
        return False
    if any(part in LANG_INVENTORY_SKIP_DIRS for part in parts):
        return False
    filename = parts[-1]
    if filename.startswith("test_") or filename.endswith("_test.py"):
        return False
    if any(part in REGEX_DOLLAR_GUARD_DIR_NAMES for part in parts[:-1]):
        return True
    if len(parts) == 2 and parts[0] == "scripts" and filename.startswith("verify_"):
        return True
    if filename.startswith(REGEX_DOLLAR_GUARD_RECOVERY_PREFIX):
        return True
    return False


def _ends_with_unescaped_dollar(pattern: str) -> bool:
    if not pattern.endswith("$"):
        return False
    backslashes = 0
    idx = len(pattern) - 2
    while idx >= 0 and pattern[idx] == "\\":
        backslashes += 1
        idx -= 1
    return (backslashes % 2) == 0


def _expr_has_multiline_flag(node: ast.AST | None, re_aliases: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _expr_has_multiline_flag(node.left, re_aliases) or _expr_has_multiline_flag(
            node.right, re_aliases
        )
    if isinstance(node, ast.Attribute):
        return (
            isinstance(node.value, ast.Name)
            and node.value.id in re_aliases
            and node.attr in {"MULTILINE", "M"}
        )
    if isinstance(node, ast.Name):
        return node.id in {"MULTILINE", "M"}
    return False


def _extract_anchored_dollar_pattern(arg: ast.AST) -> str | None:
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        pat = arg.value
        if pat.startswith("^") and _ends_with_unescaped_dollar(pat):
            return pat
        return None
    if isinstance(arg, ast.JoinedStr) and arg.values:
        first = arg.values[0]
        last = arg.values[-1]
        if (
            isinstance(first, ast.Constant)
            and isinstance(first.value, str)
            and first.value.startswith("^")
            and isinstance(last, ast.Constant)
            and isinstance(last.value, str)
            and _ends_with_unescaped_dollar(last.value)
        ):
            return f"{first.value}...{last.value}"
    return None


def _is_re_compile_call(
    call: ast.Call,
    re_aliases: set[str],
    compile_aliases: set[str],
) -> bool:
    if isinstance(call.func, ast.Attribute):
        return (
            isinstance(call.func.value, ast.Name)
            and call.func.value.id in re_aliases
            and call.func.attr == "compile"
        )
    if isinstance(call.func, ast.Name):
        return call.func.id in compile_aliases
    return False


def _extract_vulnerable_compile_pattern(
    call: ast.Call,
    re_aliases: set[str],
    compile_aliases: set[str],
) -> str | None:
    if not _is_re_compile_call(call, re_aliases, compile_aliases):
        return None
    pattern_arg: ast.AST | None = call.args[0] if call.args else None
    flags_arg: ast.AST | None = call.args[1] if len(call.args) >= 2 else None
    for kw in call.keywords:
        if kw.arg == "pattern" and pattern_arg is None:
            pattern_arg = kw.value
        elif kw.arg == "flags":
            flags_arg = kw.value
    if pattern_arg is None:
        return None
    if _expr_has_multiline_flag(flags_arg, re_aliases):
        return None
    return _extract_anchored_dollar_pattern(pattern_arg)


def audit_regex_dollar_match_source(rel_path: str, source: str) -> list[Finding]:
    """Audita AST Python contra `re.compile(r\"^...$\")` combinado com `.match()` (aceita `\\n` final)."""
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        findings.append(
            Finding(
                file=rel_path,
                line=exc.lineno or 1,
                rule=RULE_REGEX_DOLLAR_MATCH,
                message=f"Erro de sintaxe Python impediu auditoria AST de regex: {exc.msg}",
            )
        )
        return findings

    re_aliases: set[str] = {"re"}
    compile_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re":
                    re_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                if alias.name == "compile":
                    compile_aliases.add(alias.asname or alias.name)

    anchored_vars: dict[str, tuple[int, str]] = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            pat = _extract_vulnerable_compile_pattern(node.value, re_aliases, compile_aliases)
            if pat is not None:
                anchored_vars[node.targets[0].id] = (node.lineno, pat)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and isinstance(node.value, ast.Call)
        ):
            pat = _extract_vulnerable_compile_pattern(node.value, re_aliases, compile_aliases)
            if pat is not None:
                anchored_vars[node.target.id] = (node.lineno, pat)

    for node in ast.walk(tree):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "match"
        ):
            continue
        target = node.func.value
        if isinstance(target, ast.Name) and target.id in anchored_vars:
            def_line, pat = anchored_vars[target.id]
            findings.append(
                Finding(
                    file=rel_path,
                    line=node.lineno,
                    rule=RULE_REGEX_DOLLAR_MATCH,
                    message=(
                        f"Padrão `{target.id}` (linha {def_line}, `{pat!r}`) usa âncora `$` "
                        "com `.match()`, aceitando `\\n` final; use `\\A...\\Z` e `.fullmatch()`."
                    ),
                )
            )
        elif isinstance(target, ast.Call):
            pat = _extract_vulnerable_compile_pattern(target, re_aliases, compile_aliases)
            if pat is not None:
                findings.append(
                    Finding(
                        file=rel_path,
                        line=node.lineno,
                        rule=RULE_REGEX_DOLLAR_MATCH,
                        message=(
                            f"`re.compile({pat!r}).match(...)` usa âncora `$` que aceita `\\n` "
                            "final; use `\\A...\\Z` e `.fullmatch()`."
                        ),
                    )
                )

    findings.sort(key=lambda item: (item.file, item.line, item.message))
    return findings


def audit_regex_dollar_match_repo(repo_root: Path) -> list[Finding]:
    """Varre módulos de ledger e verificação no repositório sob a regra `regex-dollar-match`."""
    findings: list[Finding] = []
    for path in sorted(repo_root.rglob("*.py")):
        if path.is_symlink() or not path.is_file():
            continue
        rel_posix = path.relative_to(repo_root).as_posix()
        if not is_regex_dollar_guard_target(rel_posix):
            continue
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            findings.append(
                Finding(
                    file=rel_posix,
                    line=1,
                    rule=RULE_REGEX_DOLLAR_MATCH,
                    message=f"Falha ao ler módulo alvo da regra AST de regex: {exc}",
                )
            )
            continue
        findings.extend(audit_regex_dollar_match_source(rel_posix, source))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita fixação de SHAs e etapas shell em workflows do GitHub Actions."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path("."),
        help="Raiz do repositório a auditar (padrão: diretório atual).",
    )
    parser.add_argument(
        "--repository-name",
        default="",
        help="Nome opcional do repositório para o relatório JSON.",
    )
    parser.add_argument(
        "--report-out",
        type=Path,
        default=None,
        help="Caminho opcional para salvar o relatório JSON de auditoria.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    workflow_files = iter_workflow_files(repo_root)
    ai_manifest_files = iter_ai_manifest_files(repo_root)
    ai_script_files = iter_ai_script_files(repo_root)

    total_external = 0
    total_pinned = 0
    all_findings: list[Finding] = []

    for wf_path in workflow_files:
        ext, pinned, findings = audit_workflow(repo_root, wf_path)
        total_external += ext
        total_pinned += pinned
        all_findings.extend(findings)

    for manifest_path in ai_manifest_files:
        all_findings.extend(audit_ai_manifest(repo_root, manifest_path))

    for script_path in ai_script_files:
        all_findings.extend(audit_ai_script(repo_root, script_path))

    all_findings.extend(
        audit_lang_inventory_and_lockfiles(
            repo_root,
            repository_name=args.repository_name or repo_root.name,
        )
    )
    all_findings.extend(
        audit_polyglot_cbor_corpus(
            repo_root,
            repository_name=args.repository_name or repo_root.name,
        )
    )
    all_findings.extend(audit_regex_dollar_match_repo(repo_root))

    report = {
        "repository": args.repository_name or repo_root.name,
        "workflows_scanned": len(workflow_files),
        "ai_manifests_scanned": len(ai_manifest_files),
        "ai_scripts_scanned": len(ai_script_files),
        "external_uses_total": total_external,
        "external_uses_pinned": total_pinned,
        "ring_v7_invariants": RING_V7_INVARIANTS,
        "violations_count": len(all_findings),
        "violations": [asdict(f) for f in all_findings],
    }

    if args.report_out is not None:
        args.report_out.parent.mkdir(parents=True, exist_ok=True)
        args.report_out.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    for finding in all_findings:
        print(
            f"::error file={finding.file},line={finding.line}::[{finding.rule}] {finding.message}"
        )

    print(
        f"ci-supply-chain-guard: {len(workflow_files)} workflow(s), "
        f"{len(ai_manifest_files)} manifesto(s) de IA e {len(ai_script_files)} script(s) auditado(s), "
        f"{total_pinned}/{total_external} referência(s) externa(s) fixada(s) em SHA, "
        f"{len(all_findings)} violação(ões)."
    )

    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())
