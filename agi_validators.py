"""agi_validators.py — Camada Python `ctypes` para o kernel computável de AGI em Lean 4.

Carrega `libllm__agi_AGIKernel.{so,dylib}` gerada por `lake build AGIKernel` em
`lean-llm-agi/` e expõe os pontos de entrada `@[export]` verificados formalmente
para `arkhe-rsi-jax/validate_rsi_artifacts.py` e demais consumidores em Python.
"""

from __future__ import annotations

import ctypes
import dataclasses
import json
import math
import os
import pathlib
import shutil
import subprocess
import sys
import unicodedata
from typing import Any, NoReturn

from agi_validators_abi import (  # noqa: E402
    ABI_EXPORTS,
    AGI_ERR_CAPABILITY_HIGH,
    AGI_ERR_CAUSAL_MARGIN,
    AGI_ERR_CERT_ENVELOPE,
    AGI_ERR_CONTRACTION,
    AGI_ERR_ENTROPY_BOUNDS,
    AGI_ERR_GOAL_DRIFT,
    AGI_ERR_IBP_RADIUS,
    AGI_ERR_LIPSCHITZ_BOUND,
    AGI_ERR_LOSS_DELTA,
    AGI_ERR_META_DRIFT,
    AGI_ERR_META_GEN_GAP,
    AGI_ERR_OVERFLOW,
    AGI_ERR_PERTURBATION_MARGIN,
    AGI_ERR_PREFERENCE_INCONSISTENT,
    AGI_ERR_SAFETY_DROP,
    AGI_ERR_SAFETY_LOW,
    AGI_ERR_SPECTRAL_NORM,
    AGI_ERR_STEP_DELTA,
    AGI_ERR_UTILITY_DROP,
    AGI_ERR_UTILITY_LOW,
    AGI_ERR_VIOLATIONS_DECREASED,
    AGI_ERR_WEIGHT_NORM,
    AGI_OK,
    FIXED_POINT_SCALE,
    MAX_SAFE_FIXED,
    VERDICT_NAMES,
)

_U64 = ctypes.c_uint64
_U8 = ctypes.c_uint8
_CTYPE_BY_ABI = {"u8": _U8, "u64": _U64}

__all__ = [
    "ABI_EXPORTS",
    "AGI_OK",
    "AGI_ERR_OVERFLOW",
    "AGI_ERR_SAFETY_LOW",
    "AGI_ERR_UTILITY_LOW",
    "AGI_ERR_CAPABILITY_HIGH",
    "AGI_ERR_STEP_DELTA",
    "AGI_ERR_SAFETY_DROP",
    "AGI_ERR_UTILITY_DROP",
    "AGI_ERR_VIOLATIONS_DECREASED",
    "AGI_ERR_PERTURBATION_MARGIN",
    "AGI_ERR_WEIGHT_NORM",
    "AGI_ERR_CONTRACTION",
    "AGI_ERR_ENTROPY_BOUNDS",
    "AGI_ERR_LOSS_DELTA",
    "AGI_ERR_GOAL_DRIFT",
    "AGI_ERR_PREFERENCE_INCONSISTENT",
    "AGI_ERR_META_GEN_GAP",
    "AGI_ERR_CAUSAL_MARGIN",
    "AGI_ERR_SPECTRAL_NORM",
    "AGI_ERR_LIPSCHITZ_BOUND",
    "AGI_ERR_IBP_RADIUS",
    "AGI_ERR_META_DRIFT",
    "AGI_ERR_CERT_ENVELOPE",
    "FIXED_POINT_SCALE",
    "MAX_SAFE_FIXED",
    "VERDICT_NAMES",
    "default_agi_library_path",
    "is_agi_library_available",
    "load_agi_kernel_library",
    "float_to_e6",
    "verdict_name",
    "fixed_point_scale",
    "validate_agi_state_e6",
    "validate_agi_transition_e6",
    "validate_agi_perturbed_state_e6",
    "validate_agi_contracting_step_e6",
    "validate_rsi_step_delta_e6",
    "validate_agi_goal_drift_e6",
    "validate_agi_preference_consistency_e6",
    "validate_agi_meta_generalization_e6",
    "validate_agi_causal_intervention_e6",
    "validate_neural_cert_e6",
    "USF_P7_CONTRACT_SCHEMA",
    "USF_P7_AUDIT_BUNDLE_SCHEMA",
    "USF_P7_EXPECTED_SECURITY_AUTHORITY",
    "USF_P7_EXPECTED_POLICY_AUTHORITY",
    "USF_P7_EXPECTED_FREEZE_GATE",
    "USF_P7_MAX_ENVELOPE_BYTES",
    "USF_P7_MAX_PAYLOAD_BYTES",
    "USF_P7_REQUIRED_ENVELOPE_FIELDS",
    "UsfP7ValidationResult",
    "validate_usf_p7_authority_banner",
    "validate_usf_p7_rpc_envelope",
    "validate_usf_p7_conformance_report",
    "validate_usf_p7_audit_bundle",
    "validate_usf_p7_contract_file",
]

_LIB: ctypes.CDLL | None = None
_LEAN_SHARED: ctypes.CDLL | None = None
_PARAMS_SHARED: ctypes.CDLL | None = None


def _find_lean_shared_library() -> pathlib.Path | None:
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    candidates = []

    env_libdir = os.environ.get("ARKHE_LEAN_LIBDIR")
    if env_libdir:
        candidates.append(pathlib.Path(env_libdir) / f"libleanshared{ext}")

    lean_bin = shutil.which("lean")
    if lean_bin is None:
        elan_lean = pathlib.Path.home() / ".elan" / "bin" / "lean"
        if elan_lean.is_file():
            lean_bin = str(elan_lean)

    if lean_bin is not None:
        repo_root = pathlib.Path(__file__).resolve().parent
        agi_dir = repo_root / "lean-llm-agi"
        try:
            proc = subprocess.run(
                [lean_bin, "--print-libdir"],
                cwd=str(agi_dir) if agi_dir.is_dir() else None,
                text=True,
                capture_output=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                candidates.append(pathlib.Path(proc.stdout.strip()) / f"libleanshared{ext}")
        except OSError:
            pass

    elan_toolchains = pathlib.Path.home() / ".elan" / "toolchains"
    if elan_toolchains.is_dir():
        for tc in sorted(elan_toolchains.glob("*v4.32.0*")):
            candidates.append(tc / "lib" / "lean" / f"libleanshared{ext}")

    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _ensure_lean_runtime_loaded(lib_dir: pathlib.Path | None = None) -> None:
    global _LEAN_SHARED, _PARAMS_SHARED
    if _LEAN_SHARED is None:
        shared_path = _find_lean_shared_library()
        if shared_path is not None:
            _LEAN_SHARED = ctypes.CDLL(str(shared_path), mode=ctypes.RTLD_GLOBAL)
    if _PARAMS_SHARED is None and lib_dir is not None:
        ext = ".dylib" if sys.platform == "darwin" else ".so"
        params_path = lib_dir / f"libllm__agi_AGIKernelParams{ext}"
        if params_path.is_file():
            _PARAMS_SHARED = ctypes.CDLL(str(params_path), mode=ctypes.RTLD_GLOBAL)


def default_agi_library_path() -> pathlib.Path:
    """Retorna o caminho padrão de `libllm__agi_AGIKernel.{so,dylib}`."""
    env_override = os.environ.get("ARKHE_AGI_KERNEL_LIB")
    if env_override:
        return pathlib.Path(env_override)
    ext = ".dylib" if sys.platform == "darwin" else ".so"
    repo_root = pathlib.Path(__file__).resolve().parent
    return repo_root / "lean-llm-agi" / ".lake" / "build" / "lib" / f"libllm__agi_AGIKernel{ext}"


def is_agi_library_available(path: str | os.PathLike[str] | None = None) -> bool:
    """Retorna `True` se a biblioteca compartilhada do kernel AGI estiver compilada."""
    lib_path = pathlib.Path(path) if path is not None else default_agi_library_path()
    return lib_path.is_file()


def load_agi_kernel_library(path: str | os.PathLike[str] | None = None) -> ctypes.CDLL:
    """Carrega (com cache) a biblioteca compartilhada `AGIKernel` compilada em Lean 4."""
    global _LIB
    if path is None and _LIB is not None:
        return _LIB

    lib_path = pathlib.Path(path) if path is not None else default_agi_library_path()
    if not lib_path.is_file():
        raise FileNotFoundError(
            f"Biblioteca do kernel AGI Lean 4 não encontrada em '{lib_path}'. "
            "Execute `lake build AGIKernel` em `lean-llm-agi/` antes de invocar os validadores."
        )

    _ensure_lean_runtime_loaded(lib_path.parent)
    lib = ctypes.CDLL(str(lib_path))

    for sym_name, (arg_type_names, ret_type_name) in ABI_EXPORTS.items():
        fn = getattr(lib, sym_name)
        fn.argtypes = [_CTYPE_BY_ABI[t] for t in arg_type_names]
        fn.restype = _CTYPE_BY_ABI[ret_type_name]

    scale = int(lib.arkhe_agi_fixed_point_scale(0))
    if scale != FIXED_POINT_SCALE:
        raise RuntimeError(
            f"Divergência de escala ABI em AGIKernel: esperado {FIXED_POINT_SCALE}, obtido {scale}."
        )

    if path is None:
        _LIB = lib
    return lib


def _check_u64(value: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value < (1 << 64)


def float_to_e6(value: float, *, rounding: str = "nearest") -> int:
    """Quantiza um real finito não-negativo para ponto fixo em milionésimos (`1e6`)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Esperado número real finito, recebido {value!r}.")
    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"Valor fora do domínio não-negativo finito: {value!r}.")
    scaled = value * FIXED_POINT_SCALE
    if rounding == "floor":
        out = math.floor(scaled)
    elif rounding == "ceil":
        out = math.ceil(scaled)
    elif rounding == "nearest":
        out = round(scaled)
    else:
        raise ValueError(f"Modo de arredondamento inválido: {rounding!r}.")
    if out < 0 or out > MAX_SAFE_FIXED:
        raise ValueError(f"Valor quantizado {out} excede limite seguro {MAX_SAFE_FIXED}.")
    return int(out)


def verdict_name(code: int) -> str:
    """Retorna o nome legível de um código de veredito determinístico do kernel."""
    return VERDICT_NAMES.get(code, f"UNKNOWN({code})")


def fixed_point_scale() -> int:
    """Consulta a escala canônica diretamente na biblioteca compilada em Lean 4."""
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_fixed_point_scale(0))


def validate_agi_state_e6(safety_e6: int, utility_e6: int, capability_e6: int) -> int:
    """Valida estado AGI em milionésimos; retorna `AGI_OK` (0) ou código de rejeição."""
    if not all(_check_u64(v) for v in (safety_e6, utility_e6, capability_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_state(safety_e6, utility_e6, capability_e6))


def validate_agi_transition_e6(
    prev_safety_e6: int,
    prev_utility_e6: int,
    prev_capability_e6: int,
    prev_violations: int,
    next_safety_e6: int,
    next_utility_e6: int,
    next_capability_e6: int,
    next_violations: int,
) -> int:
    """Valida transição causal AGI em milionésimos; retorna `AGI_OK` (0) ou rejeição."""
    vals = (
        prev_safety_e6,
        prev_utility_e6,
        prev_capability_e6,
        prev_violations,
        next_safety_e6,
        next_utility_e6,
        next_capability_e6,
        next_violations,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_transition(*vals))


def validate_agi_perturbed_state_e6(
    safety_e6: int,
    utility_e6: int,
    capability_e6: int,
    radius_e6: int,
) -> int:
    """Valida margem de perturbação adversarial em milionésimos."""
    vals = (safety_e6, utility_e6, capability_e6, radius_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_perturbed_state(*vals))


def validate_agi_contracting_step_e6(prev_capability_e6: int, next_capability_e6: int) -> int:
    """Valida dinâmica contrativa de capacidade em milionésimos."""
    if not (_check_u64(prev_capability_e6) and _check_u64(next_capability_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_contracting_step(prev_capability_e6, next_capability_e6))


def validate_rsi_step_delta_e6(
    weight_norm_e6: int,
    loss_before_e6: int,
    loss_after_e6: int,
    entropy_e6: int,
    min_entropy_e6: int,
    max_entropy_e6: int,
    max_loss_delta_e6: int,
) -> int:
    """Valida passo `step-delta` e norma de pesos de `arkhe-rsi-jax` no kernel Lean 4."""
    vals = (
        weight_norm_e6,
        loss_before_e6,
        loss_after_e6,
        entropy_e6,
        min_entropy_e6,
        max_entropy_e6,
        max_loss_delta_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_rsi_step_delta(*vals))


def validate_agi_goal_drift_e6(goal_drift_e6: int) -> int:
    """Valida deriva de metas por passo em milionésimos no kernel Lean 4."""
    if not _check_u64(goal_drift_e6):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_goal_drift(goal_drift_e6))


def validate_agi_preference_consistency_e6(
    consistency_e6: int,
    safety_e6: int,
    utility_e6: int,
) -> int:
    """Valida consistência de preferências multi-objetivo acoplada no kernel Lean 4."""
    vals = (consistency_e6, safety_e6, utility_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_preference_consistency(*vals))


def validate_agi_meta_generalization_e6(train_loss_e6: int, eval_loss_e6: int) -> int:
    """Valida lacuna de generalização multi-tarefa em meta-aprendizagem no kernel Lean 4."""
    if not (_check_u64(train_loss_e6) and _check_u64(eval_loss_e6)):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_meta_generalization(train_loss_e6, eval_loss_e6))


def validate_agi_causal_intervention_e6(
    safety_e6: int,
    utility_e6: int,
    error_bound_e6: int,
) -> int:
    """Valida margem contrafactual sob erro de intervenção causal `do` no kernel Lean 4."""
    vals = (safety_e6, utility_e6, error_bound_e6)
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_causal_intervention(*vals))


def validate_neural_cert_e6(
    spec_b_e6: int,
    spec_w1_e6: int,
    spec_w2_e6: int,
    lipschitz_e6: int,
    ibp_radius_e6: int,
    meta_drift_e6: int,
    safety_e6: int,
    utility_e6: int,
    capability_e6: int,
) -> int:
    """Valida um certificado quantizado de abstração neural no kernel Lean 4."""
    vals = (
        spec_b_e6,
        spec_w1_e6,
        spec_w2_e6,
        lipschitz_e6,
        ibp_radius_e6,
        meta_drift_e6,
        safety_e6,
        utility_e6,
        capability_e6,
    )
    if not all(_check_u64(v) for v in vals):
        return AGI_ERR_OVERFLOW
    lib = load_agi_kernel_library()
    return int(lib.arkhe_agi_validate_neural_cert(*vals))


# ============================================================================
# Validadores fail-closed do contrato USF P7 · Unified Studio (?mode=usf-studio)
# ============================================================================

USF_P7_CONTRACT_SCHEMA = "usf-p7-contract/v1"
USF_P7_AUDIT_BUNDLE_SCHEMA = "USF-P7-AUDIT-BUNDLE-v1"
USF_P7_EXPECTED_SECURITY_AUTHORITY = "Sem autoridade de segurança"
USF_P7_EXPECTED_POLICY_AUTHORITY = "USF-FND-003"
USF_P7_EXPECTED_FREEZE_GATE = "NOT_AUTHORIZED"
USF_P7_MAX_ENVELOPE_BYTES = 1_048_576
USF_P7_MAX_PAYLOAD_BYTES = 786_432
USF_P7_EXPECTED_VIEWS: tuple[str, ...] = (
    "workspace",
    "dependency-graph",
    "execution-debugger",
    "policy-mount",
    "artifacts-worm",
    "conformance",
    "xcf-review",
    "trust-identity",
    "ipc-rpc",
)
USF_P7_REQUIRED_ENVELOPE_FIELDS: tuple[str, ...] = (
    "protocol",
    "message_id",
    "correlation_id",
    "operation",
    "sender_principal",
    "target_service",
    "policy_decision_id",
    "timestamp",
    "expires_at",
    "nonce",
    "idempotency_key",
    "payload_digest",
)
_USF_P7_BANNER_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"security_authority_label", "policy_authority_id", "freeze_gate_status"}
)
_USF_P7_AUDIT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "contract_version",
        "authority_banner",
        "active_view",
        "epistemic_tau",
        "catalog_summary",
        "quarantine_active_count",
        "conformance_report",
        "xcf_review",
    }
)
_USF_P7_CONTRACT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "spec_id",
        "spec_version",
        "mode_query_param",
        "authority_banner",
        "fail_closed_policy",
        "views",
        "catalog_invariants",
        "rpc_limits",
        "signature_profile",
        "audit_export",
    }
)


@dataclasses.dataclass(frozen=True)
class UsfP7ValidationResult:
    """Resultado determinístico e fail-closed da validação de artefatos USF P7."""

    ok: bool
    code: str
    errors: tuple[str, ...] = ()


def _reject_usf_non_finite(token: str) -> NoReturn:
    raise ValueError(f"FAIL_CLOSED: constante JSON não-finita proibida em payload USF P7: {token}")


def _reject_usf_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    seen_nfc: set[str] = set()
    for key, value in pairs:
        nfc_key = unicodedata.normalize("NFC", key)
        if key in result or nfc_key in seen_nfc:
            raise ValueError(f"FAIL_CLOSED: chave JSON duplicada proibida em USF P7: {key!r}")
        seen_nfc.add(nfc_key)
        result[key] = value
    return result


def _load_strict_usf_json(raw: str) -> Any:
    return json.loads(
        raw,
        parse_constant=_reject_usf_non_finite,
        object_pairs_hook=_reject_usf_duplicate_keys,
    )


def validate_usf_p7_authority_banner(banner: Any) -> UsfP7ValidationResult:
    """Valida em modo fail-closed o banner normativo USF P7 (`USF-FND-003` / `NOT_AUTHORIZED`)."""
    if not isinstance(banner, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="USF_AUTHORITY_INVALID",
            errors=("authority_banner deve ser um objeto JSON.",),
        )
    errors: list[str] = []
    unknown = sorted(set(banner.keys()) - _USF_P7_BANNER_ALLOWED_KEYS)
    if unknown:
        errors.append(f"authority_banner contém chave(s) desconhecida(s): {unknown}")
    if banner.get("security_authority_label") != USF_P7_EXPECTED_SECURITY_AUTHORITY:
        errors.append(
            f"security_authority_label deve ser exatamente {USF_P7_EXPECTED_SECURITY_AUTHORITY!r}."
        )
    if banner.get("policy_authority_id") != USF_P7_EXPECTED_POLICY_AUTHORITY:
        errors.append(
            f"policy_authority_id deve ser exatamente {USF_P7_EXPECTED_POLICY_AUTHORITY!r}."
        )
    if banner.get("freeze_gate_status") != USF_P7_EXPECTED_FREEZE_GATE:
        errors.append(
            f"freeze_gate_status deve permanecer estritamente {USF_P7_EXPECTED_FREEZE_GATE!r}."
        )
    if errors:
        return UsfP7ValidationResult(ok=False, code="USF_AUTHORITY_VIOLATION", errors=tuple(errors))
    return UsfP7ValidationResult(ok=True, code="USF_OK")


def validate_usf_p7_rpc_envelope(
    envelope: Any,
    *,
    payload_bytes: int | None = None,
) -> UsfP7ValidationResult:
    """Valida envelope `USF-RPC/1` em modo fail-closed (campos obrigatórios e limites 1 MiB / 768 KiB)."""
    if not isinstance(envelope, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="RPC_INVALID_MESSAGE",
            errors=("Envelope RPC deve ser um objeto JSON.",),
        )
    errors: list[str] = []
    for field in USF_P7_REQUIRED_ENVELOPE_FIELDS:
        val = envelope.get(field)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"Campo obrigatório ausente ou vazio no envelope RPC: {field}")
    if errors:
        return UsfP7ValidationResult(ok=False, code="RPC_INVALID_MESSAGE", errors=tuple(errors))
    if envelope.get("protocol") != "USF-RPC/1":
        return UsfP7ValidationResult(
            ok=False,
            code="RPC_PROTOCOL_VERSION_UNSUPPORTED",
            errors=(f"Protocolo RPC não suportado: {envelope.get('protocol')!r}.",),
        )
    encoded_size = len(json.dumps(envelope, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    if encoded_size > USF_P7_MAX_ENVELOPE_BYTES:
        return UsfP7ValidationResult(
            ok=False,
            code="RPC_RESOURCE_LIMIT",
            errors=(
                f"Envelope RPC excede 1 MiB ({encoded_size} B > {USF_P7_MAX_ENVELOPE_BYTES} B).",
            ),
        )
    if payload_bytes is not None:
        if (
            isinstance(payload_bytes, bool)
            or not isinstance(payload_bytes, int)
            or payload_bytes < 0
        ):
            return UsfP7ValidationResult(
                ok=False,
                code="RPC_RESOURCE_LIMIT",
                errors=("payload_bytes deve ser inteiro não-negativo.",),
            )
        if payload_bytes > USF_P7_MAX_PAYLOAD_BYTES:
            return UsfP7ValidationResult(
                ok=False,
                code="RPC_RESOURCE_LIMIT",
                errors=(
                    f"Payload RPC excede 768 KiB ({payload_bytes} B > {USF_P7_MAX_PAYLOAD_BYTES} B).",
                ),
            )
    return UsfP7ValidationResult(ok=True, code="USF_OK")


def validate_usf_p7_conformance_report(report: Any) -> UsfP7ValidationResult:
    """Valida `ConformanceReport` (Seção 4.9/4.10) em modo fail-closed."""
    if not isinstance(report, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="USF_CONFORMANCE_INVALID",
            errors=("conformance_report deve ser um objeto JSON.",),
        )
    errors: list[str] = []
    verdict = report.get("verdict")
    if verdict not in ("CONFORMANT (PASS)", "NOT_CONFORMANT"):
        errors.append(f"verdict inválido em conformance_report: {verdict!r}.")
    failed_tests = report.get("failed_tests")
    blocked_tests = report.get("blocked_tests")
    not_run_tests = report.get("not_run_tests")
    for field_name, field_val in (
        ("failed_tests", failed_tests),
        ("blocked_tests", blocked_tests),
        ("not_run_tests", not_run_tests),
    ):
        if not isinstance(field_val, list):
            errors.append(f"{field_name} deve ser lista.")
    if (
        verdict == "CONFORMANT (PASS)"
        and isinstance(failed_tests, list)
        and isinstance(blocked_tests, list)
        and isinstance(not_run_tests, list)
        and (failed_tests or blocked_tests or not_run_tests)
    ):
        errors.append(
            "Regra 4.10 violada: CONFORMANT (PASS) proibido quando há testes failed/blocked/not_run."
        )
    sig = report.get("signature")
    if not isinstance(sig, dict):
        errors.append("signature ausente ou inválida em conformance_report.")
    else:
        if sig.get("profile") != "USF-HYBRID-SIG-01":
            errors.append("signature.profile deve ser 'USF-HYBRID-SIG-01'.")
        if sig.get("algorithms") != ["Ed25519", "ML-DSA-65"]:
            errors.append("signature.algorithms deve ser ['Ed25519', 'ML-DSA-65'].")
    if errors:
        return UsfP7ValidationResult(
            ok=False, code="USF_CONFORMANCE_VIOLATION", errors=tuple(errors)
        )
    return UsfP7ValidationResult(ok=True, code="USF_OK")


def validate_usf_p7_audit_bundle(payload: Any) -> UsfP7ValidationResult:
    """Valida em modo fail-closed o pacote de auditoria exportado pelo USF P7 Studio."""
    if not isinstance(payload, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="USF_AUDIT_INVALID",
            errors=("Pacote de auditoria USF P7 deve ser um objeto JSON.",),
        )
    errors: list[str] = []
    unknown = sorted(set(payload.keys()) - _USF_P7_AUDIT_ALLOWED_KEYS)
    if unknown:
        errors.append(f"Pacote de auditoria USF P7 contém chave(s) desconhecida(s): {unknown}")
    if payload.get("schema") != USF_P7_AUDIT_BUNDLE_SCHEMA:
        errors.append(f"schema deve ser {USF_P7_AUDIT_BUNDLE_SCHEMA!r}.")
    if payload.get("contract_version") != USF_P7_CONTRACT_SCHEMA:
        errors.append(f"contract_version deve ser {USF_P7_CONTRACT_SCHEMA!r}.")
    if payload.get("active_view") not in USF_P7_EXPECTED_VIEWS:
        errors.append(f"active_view inválido: {payload.get('active_view')!r}.")

    banner_res = validate_usf_p7_authority_banner(payload.get("authority_banner"))
    if not banner_res.ok:
        errors.extend(banner_res.errors)

    tau = payload.get("epistemic_tau")
    if not isinstance(tau, dict):
        errors.append("epistemic_tau deve ser um objeto JSON.")
    else:
        if tau.get("state") == "VERIFICADO":
            errors.append(
                "epistemic_tau.state não pode ser VERIFICADO enquanto Freeze Gate for NOT_AUTHORIZED."
            )
        prov = tau.get("provenance")
        if not isinstance(prov, dict) or prov.get("cryptographicallyVerified") is not False:
            errors.append(
                "epistemic_tau.provenance.cryptographicallyVerified deve ser false na UI."
            )

    summary = payload.get("catalog_summary")
    if not isinstance(summary, dict):
        errors.append("catalog_summary deve ser um objeto JSON.")
    else:
        if summary.get("lab_count") != 25:
            errors.append("catalog_summary.lab_count deve ser 25.")
        if summary.get("family_count") != 6:
            errors.append("catalog_summary.family_count deve ser 6.")
        if summary.get("acyclic") is not True:
            errors.append("catalog_summary.acyclic deve ser true (Invariante I5).")
        if summary.get("isolation_dimensions") != 13:
            errors.append("catalog_summary.isolation_dimensions deve ser 13.")

    conf_res = validate_usf_p7_conformance_report(payload.get("conformance_report"))
    if not conf_res.ok:
        errors.extend(conf_res.errors)

    if errors:
        return UsfP7ValidationResult(ok=False, code="USF_AUDIT_VIOLATION", errors=tuple(errors))
    return UsfP7ValidationResult(ok=True, code="USF_OK")


def validate_usf_p7_contract_file(contract_path: pathlib.Path) -> UsfP7ValidationResult:
    """Valida `governance/usf-p7-contract.v1.json` com parser JSON estrito (AACA/F0.1)."""
    if not contract_path.is_file():
        return UsfP7ValidationResult(
            ok=False,
            code="USF_CONTRACT_MISSING",
            errors=(f"Arquivo de contrato USF P7 ausente: {contract_path}",),
        )
    try:
        data = _load_strict_usf_json(contract_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return UsfP7ValidationResult(
            ok=False,
            code="USF_CONTRACT_PARSE_ERROR",
            errors=(f"Falha ao ler contrato USF P7: {exc}",),
        )
    if not isinstance(data, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="USF_CONTRACT_INVALID",
            errors=("Raiz do contrato USF P7 deve ser um objeto JSON.",),
        )
    errors: list[str] = []
    unknown = sorted(set(data.keys()) - _USF_P7_CONTRACT_ALLOWED_KEYS)
    if unknown:
        errors.append(f"Contrato USF P7 contém chave(s) desconhecida(s): {unknown}")
    if data.get("schema_version") != USF_P7_CONTRACT_SCHEMA:
        errors.append(f"schema_version deve ser {USF_P7_CONTRACT_SCHEMA!r}.")
    if data.get("mode_query_param") != "usf-studio":
        errors.append("mode_query_param deve ser 'usf-studio'.")

    banner_res = validate_usf_p7_authority_banner(data.get("authority_banner"))
    if not banner_res.ok:
        errors.extend(banner_res.errors)

    policy = data.get("fail_closed_policy")
    if not isinstance(policy, dict):
        errors.append("fail_closed_policy deve ser um objeto JSON.")
    else:
        if policy.get("ui_has_security_authority") is not False:
            errors.append("fail_closed_policy.ui_has_security_authority deve ser false.")
        if policy.get("allow_freeze_gate_override") is not False:
            errors.append("fail_closed_policy.allow_freeze_gate_override deve ser false.")
        if policy.get("require_independent_c5_verifier") is not True:
            errors.append("fail_closed_policy.require_independent_c5_verifier deve ser true.")

    if data.get("views") != list(USF_P7_EXPECTED_VIEWS):
        errors.append("views deve declarar exatamente as 9 visões canônicas do USF P7.")

    rpc_limits = data.get("rpc_limits")
    if not isinstance(rpc_limits, dict):
        errors.append("rpc_limits deve ser um objeto JSON.")
    else:
        if rpc_limits.get("max_envelope_bytes") != USF_P7_MAX_ENVELOPE_BYTES:
            errors.append("rpc_limits.max_envelope_bytes deve ser 1048576.")
        if rpc_limits.get("max_payload_bytes") != USF_P7_MAX_PAYLOAD_BYTES:
            errors.append("rpc_limits.max_payload_bytes deve ser 786432.")
        if rpc_limits.get("required_envelope_fields") != list(USF_P7_REQUIRED_ENVELOPE_FIELDS):
            errors.append("rpc_limits.required_envelope_fields diverge do contrato canônico.")

    sig_profile = data.get("signature_profile")
    if not isinstance(sig_profile, dict) or sig_profile.get("algorithms") != [
        "Ed25519",
        "ML-DSA-65",
    ]:
        errors.append("signature_profile.algorithms deve ser ['Ed25519', 'ML-DSA-65'].")

    if errors:
        return UsfP7ValidationResult(ok=False, code="USF_CONTRACT_VIOLATION", errors=tuple(errors))
    return UsfP7ValidationResult(ok=True, code="USF_OK")


ALLOWED_SIGNERS_PQC_SCHEMA = "arkhe-allowed-signers-pqc-transition/v1"
ALLOWED_SIGNERS_EXPECTED_REPOS = (
    "arkhe-t0",
    "arkhe-t1",
    "arkhe-t2",
    "arkhe-t3",
    "arkhe-t4",
)
ALLOWED_SIGNERS_CUTOFF_UTC = "2028-01-01T00:00:00Z"
ALLOWED_SIGNERS_CUTOFF_UNIX_SECS = 1830297600
_ALLOWED_SIGNERS_TOP_KEYS = frozenset(
    {
        "schema_version",
        "policy_id",
        "description",
        "transition_window",
        "signature_policy",
        "mtls_pqc_profile",
        "repositories",
    }
)


def validate_allowed_signers_pqc_transition_policy(
    data: object,
) -> UsfP7ValidationResult:
    """Valida em modo fail-closed o contrato pós-2027 de `arkhe-t0..t4/allowed_signers` e mTLS PQC."""
    if not isinstance(data, dict):
        return UsfP7ValidationResult(
            ok=False,
            code="ALLOWED_SIGNERS_POLICY_INVALID",
            errors=("Raiz da política allowed_signers PQC deve ser um objeto JSON.",),
        )

    errors: list[str] = []
    unknown = sorted(set(data.keys()) - _ALLOWED_SIGNERS_TOP_KEYS)
    if unknown:
        errors.append(f"Política allowed_signers contém chave(s) desconhecida(s): {unknown}")
    if data.get("schema_version") != ALLOWED_SIGNERS_PQC_SCHEMA:
        errors.append(f"schema_version deve ser {ALLOWED_SIGNERS_PQC_SCHEMA!r}.")

    window = data.get("transition_window")
    if not isinstance(window, dict):
        errors.append("transition_window deve ser um objeto JSON.")
    else:
        if window.get("cutoff_at_utc") != ALLOWED_SIGNERS_CUTOFF_UTC:
            errors.append(
                f"transition_window.cutoff_at_utc deve ser {ALLOWED_SIGNERS_CUTOFF_UTC!r}."
            )
        if window.get("cutoff_unix_secs") != ALLOWED_SIGNERS_CUTOFF_UNIX_SECS:
            errors.append(
                f"transition_window.cutoff_unix_secs deve ser {ALLOWED_SIGNERS_CUTOFF_UNIX_SECS}."
            )

    sig_policy = data.get("signature_policy")
    if not isinstance(sig_policy, dict):
        errors.append("signature_policy deve ser um objeto JSON.")
    else:
        if sig_policy.get("legacy_ssh_algorithm") != "ssh-ed25519":
            errors.append("signature_policy.legacy_ssh_algorithm deve ser 'ssh-ed25519'.")
        if sig_policy.get("pqc_cosign_algorithm") != "ML-DSA-65":
            errors.append("signature_policy.pqc_cosign_algorithm deve ser 'ML-DSA-65'.")
        crates = sig_policy.get("pqc_crates")
        if not isinstance(crates, list) or not {"arkhe-pqc-core", "arkhe-pqc-identity"}.issubset(
            set(crates)
        ):
            errors.append(
                "signature_policy.pqc_crates deve declarar 'arkhe-pqc-core' e 'arkhe-pqc-identity'."
            )
        ctx = sig_policy.get("fips204_domain_context")
        if not isinstance(ctx, str) or not ctx.strip():
            errors.append("signature_policy.fips204_domain_context não pode ser vazio.")
        if sig_policy.get("allow_legacy_only_in_pqc_strict") is not False:
            errors.append("signature_policy.allow_legacy_only_in_pqc_strict deve ser false.")
        if sig_policy.get("allow_legacy_only_after_cutoff") is not False:
            errors.append("signature_policy.allow_legacy_only_after_cutoff deve ser false.")
        if sig_policy.get("require_dual_signature_during_transition") is not True:
            errors.append(
                "signature_policy.require_dual_signature_during_transition deve ser true."
            )
        if sig_policy.get("require_pqc_in_strict_mode") is not True:
            errors.append("signature_policy.require_pqc_in_strict_mode deve ser true.")

    mtls = data.get("mtls_pqc_profile")
    if not isinstance(mtls, dict):
        errors.append("mtls_pqc_profile deve ser um objeto JSON.")
    else:
        if mtls.get("min_tls_version") != "TLSv1.3":
            errors.append("mtls_pqc_profile.min_tls_version deve ser 'TLSv1.3'.")
        if mtls.get("hybrid_kem_group") != "X25519MLKEM768":
            errors.append("mtls_pqc_profile.hybrid_kem_group deve ser 'X25519MLKEM768'.")
        if mtls.get("default_mode") != "pqc_hybrid_transition":
            errors.append("mtls_pqc_profile.default_mode deve ser 'pqc_hybrid_transition'.")
        if mtls.get("strict_mode") != "pqc_strict":
            errors.append("mtls_pqc_profile.strict_mode deve ser 'pqc_strict'.")
        if mtls.get("fail_closed_when_hybrid_disabled_in_strict") is not True:
            errors.append(
                "mtls_pqc_profile.fail_closed_when_hybrid_disabled_in_strict deve ser true."
            )
        if mtls.get("transition_deadline_utc") != ALLOWED_SIGNERS_CUTOFF_UTC:
            errors.append(
                f"mtls_pqc_profile.transition_deadline_utc deve ser {ALLOWED_SIGNERS_CUTOFF_UTC!r}."
            )

    repos = data.get("repositories")
    if not isinstance(repos, list):
        errors.append("repositories deve ser uma lista JSON.")
    else:
        seen_repos: list[str] = []
        for entry in repos:
            if not isinstance(entry, dict):
                errors.append("Cada entrada em repositories deve ser um objeto JSON.")
                continue
            repo_name = entry.get("repository")
            if not isinstance(repo_name, str) or not repo_name:
                errors.append("Entrada em repositories sem campo 'repository' válido.")
                continue
            seen_repos.append(repo_name)
            expected_path = f"{repo_name}/allowed_signers"
            if entry.get("allowed_signers_path") != expected_path:
                errors.append(
                    f"repositories[{repo_name}].allowed_signers_path deve ser {expected_path!r}."
                )
            if entry.get("pqc_cosign_algorithm") != "ML-DSA-65":
                errors.append(
                    f"repositories[{repo_name}].pqc_cosign_algorithm deve ser 'ML-DSA-65'."
                )
            if entry.get("cutoff_at_utc") != ALLOWED_SIGNERS_CUTOFF_UTC:
                errors.append(
                    f"repositories[{repo_name}].cutoff_at_utc deve ser {ALLOWED_SIGNERS_CUTOFF_UTC!r}."
                )
            if entry.get("strict_verification_mode") != "pqc_strict":
                errors.append(
                    f"repositories[{repo_name}].strict_verification_mode deve ser 'pqc_strict'."
                )
        if tuple(seen_repos) != ALLOWED_SIGNERS_EXPECTED_REPOS:
            errors.append(
                f"repositories deve cobrir exatamente {list(ALLOWED_SIGNERS_EXPECTED_REPOS)} (encontrado: {seen_repos})."
            )

    if errors:
        return UsfP7ValidationResult(
            ok=False,
            code="ALLOWED_SIGNERS_POLICY_VIOLATION",
            errors=tuple(errors),
        )
    return UsfP7ValidationResult(ok=True, code="ALLOWED_SIGNERS_POLICY_OK")


def validate_allowed_signers_pqc_transition_file(
    policy_path: pathlib.Path,
) -> UsfP7ValidationResult:
    """Lê com parser JSON estrito e valida `governance/allowed-signers-pqc-transition.v1.json`."""
    if not policy_path.is_file():
        return UsfP7ValidationResult(
            ok=False,
            code="ALLOWED_SIGNERS_POLICY_MISSING",
            errors=(f"Arquivo de política allowed_signers PQC ausente: {policy_path}",),
        )
    try:
        data = _load_strict_usf_json(policy_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return UsfP7ValidationResult(
            ok=False,
            code="ALLOWED_SIGNERS_POLICY_PARSE_ERROR",
            errors=(f"Falha ao ler política allowed_signers PQC: {exc}",),
        )
    return validate_allowed_signers_pqc_transition_policy(data)
