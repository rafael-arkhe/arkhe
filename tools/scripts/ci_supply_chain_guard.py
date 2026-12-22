#!/usr/bin/env python3
"""Auditoria de cadeia de suprimentos para workflows, ações compostas e artefatos de IA.

Verifica `.github/workflows/*.{yml,yaml}`, `.github/actions/**/action.{yml,yaml}`,
manifestos de modelos (`*model-manifest*.json`) e scripts (`tools/`, `scripts/`) contra:
1. Referências externas `uses:` não fixadas em SHA de commit de 40 caracteres hexadecimais.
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
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

RULE_AI_UNPINNED_HF_REF = "ai-unpinned-hf-ref"
RULE_AI_MISSING_DIGEST_PIN = "ai-missing-digest-pin"
RULE_AI_UNSIGNED_MANIFEST = "ai-unsigned-manifest"
RULE_AI_UNSAFE_PICKLE = "ai-unsafe-pickle"
RULE_AI_CORRUPT_SAFETENSORS = "ai-corrupt-safetensors"
AI_SUPPLY_CHAIN_VIOLATION_CODES: tuple[str, ...] = (
    RULE_AI_UNPINNED_HF_REF,
    RULE_AI_MISSING_DIGEST_PIN,
    RULE_AI_UNSIGNED_MANIFEST,
    RULE_AI_UNSAFE_PICKLE,
    RULE_AI_CORRUPT_SAFETENSORS,
)

MAX_SAFETENSORS_HEADER_BYTES = 100_000_000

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
HF_REF_URL_RE = re.compile(
    r"""https?://(?:www\.)?huggingface\.co/[^\s"'<>]+?/(?:resolve|raw|blob)/([^/\s"'<>]+)/""",
    re.IGNORECASE,
)
HF_LOADER_CALL_RE = re.compile(
    r"""\b(?:from_pretrained|load_dataset|hf_hub_download|snapshot_download)\s*\("""
)
MODEL_ARTIFACT_LOAD_RE = re.compile(
    r"""\b(?:curl|wget|InferenceSession|load_file|load_model|Llama|torch\.load|onnx\.load)\b[^\n]*\.(?:gguf|onnx|safetensors)\b""",
    re.IGNORECASE,
)
REVISION_SHA40_RE = re.compile(r"""\brevision\s*=\s*["'][0-9a-f]{40}["']""")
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


def scan_pickle_bytes(
    payload: bytes,
    *,
    allowed_globals: frozenset[tuple[str, str]] | None = None,
) -> ArtifactScanVerdict:
    """Inspeciona estaticamente opcodes pickle sem execução (via `pickletools.genops`)."""
    raise NotImplementedError("scan_pickle_bytes ainda não implementado")


def scan_safetensors_bytes(
    payload: bytes,
    *,
    max_header_bytes: int = MAX_SAFETENSORS_HEADER_BYTES,
) -> ArtifactScanVerdict:
    """Valida estaticamente cabeçalho JSON e offsets de artefatos `.safetensors`."""
    raise NotImplementedError("scan_safetensors_bytes ainda não implementado")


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
        if not isinstance(self.hf_commit_sha, str) or not SHA40_RE.match(self.hf_commit_sha):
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
        if not isinstance(self.expected_sha256, str) or not SHA256_RE.match(self.expected_sha256):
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
        rel_parts = path.relative_to(repo_root).parts
        if _is_skipped_path(rel_parts):
            continue
        files.append(path)
    return sorted(set(files))


def iter_ai_script_files(repo_root: Path) -> list[Path]:
    files: list[Path] = []
    self_path = Path(__file__).resolve()
    for subdir in ("tools", "scripts"):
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
            if not SHA40_RE.match(url_hf_ref):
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
        and SHA40_RE.match(url_hf_ref)
        and isinstance(pin.hf_commit_sha, str)
        and SHA40_RE.match(pin.hf_commit_sha)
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


def audit_ai_lines(rel_path: str, lines: list[str]) -> list[Finding]:
    """Audita linhas de workflows ou scripts quanto às regras de supply chain de IA."""
    findings: list[Finding] = []
    full_code = "\n".join(
        strip_inline_comment(line)
        for line in lines
        if line.lstrip() and not line.lstrip().startswith("#")
    )
    has_sha256_check = bool(SHA256_VERIFY_RE.search(full_code))

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        code_part = strip_inline_comment(raw_line)

        for hf_match in HF_REF_URL_RE.finditer(code_part):
            ref = hf_match.group(1)
            if not SHA40_RE.match(ref):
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
            has_pinned_revision = bool(REVISION_SHA40_RE.search(snippet))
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

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.lstrip()
        if not stripped or stripped.startswith("#"):
            continue

        uses_match = USES_LINE_RE.match(raw_line)
        if uses_match:
            ref = uses_match.group(1)
            if not ref.startswith("./") and not ref.startswith("docker://"):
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
                    if SHA40_RE.match(version):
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
