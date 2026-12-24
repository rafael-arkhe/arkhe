#!/usr/bin/env python3
"""Executor unificado de sincronização e auditoria de parâmetros (Zeno + AGI).

Encapsula ``tools/scripts/sync_zeno_params.py`` e ``tools/scripts/sync_agi_params.py``
sob uma única interface declarativa para gerar e validar:
  - ``zeno_params.h``
  - ``lean-llm-agi/ZenoParams.lean``
  - ``lean-llm-agi/AGIParams.lean``
  - ``lean-llm-agi/AGIKernelParams.lean`` (sem dependência de Mathlib)
  - ``lean-llm-agi/agi_validators.h`` (cabeçalho C dos validadores do kernel AGI)
  - ``arkhe-rsi-jax/agi_params.py``
  - ``safe-core-monorepo/crates/arkhe-rsi/src/agi_params.rs``
  - hashes SHA-256 em ``lean-llm-agi/build-manifest.json``
  - regras declarativas de wiring em todos os consumidores C, Lean, Python e Rust.

Uso (a partir da raiz do repositório):
    python3 tools/scripts/sync_params.py --generate
    python3 tools/scripts/sync_params.py --check
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sync_agi_params  # noqa: E402
import sync_zeno_params  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

LEAN_KERNEL_MODULE_REL = Path("lean-llm-agi/AGIKernelParams.lean")
LEAN_KERNEL_AGI_REL = Path("lean-llm-agi/AGIKernel.lean")
AGI_C_HEADER_REL = sync_agi_params.C_HEADER_REL
AGI_VALIDATORS_H_REL = AGI_C_HEADER_REL
C_AGI_VALIDATORS_HEADER_REL = AGI_C_HEADER_REL
BUILD_MANIFEST_REL = Path("lean-llm-agi/build-manifest.json")

BUILD_MANIFEST_TOP_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "package",
        "target",
        "facets",
        "lean_toolchain",
        "abi_version",
        "fixed_point_scale",
        "max_safe_fixed",
        "no_mathlib_kernel",
        "no_sorry",
        "sources",
        "exported_symbols",
        "targets",
    }
)
BUILD_MANIFEST_SOURCE_KEYS: frozenset[str] = frozenset({"sha256"})
FORBIDDEN_PLACEHOLDER_RE = re.compile(r"\b(TODO|TBD|FIXME|XXX|PLACEHOLDER)\b", re.IGNORECASE)

MAX_SAFE_FIXED = 1_000_000_000_000


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"constante JSON não padronizada proibida: {token}")


def _parse_strict_json(raw: str) -> Any:
    """Analisa JSON em modo fail-closed, rejeitando NaN, Infinity e -Infinity."""
    return json.loads(raw, parse_constant=_reject_json_constant)


@dataclass(frozen=True)
class WiringRule:
    """Regra declarativa exigindo import/include de um módulo gerado em um consumidor."""

    scope: str
    consumer_rel: Path
    pattern: re.Pattern[str]
    description: str


WIRING_RULES: tuple[WiringRule, ...] = (
    # Consumidores Zeno (Rust no_std + Lean)
    WiringRule(
        scope="zeno",
        consumer_rel=sync_zeno_params.RUST_OBSERVADOR_LIB_REL,
        pattern=re.compile(r"\bZENO_VETO_THRESHOLD\b"),
        description="referenciar `ZENO_VETO_THRESHOLD` de `arkhe_zeno_veto::zeno_params`",
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_zeno_params.RUST_ZENO_LIB_REL,
        pattern=re.compile(r"^\s*pub\s+mod\s+zeno_params\s*;\s*$", re.MULTILINE),
        description="declarar `pub mod zeno_params;`",
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_zeno_params.LEAN_PERCOLATION_REL,
        pattern=re.compile(r"^\s*import\s+ZenoParams\s*$", re.MULTILINE),
        description="importar `import ZenoParams`",
    ),
    WiringRule(
        scope="zeno",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"ZenoParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "ZenoParams"`',
    ),
    # Consumidores AGI (Lean + Lake + Python + Rust)
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_AGI_REL,
        pattern=re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE),
        description="importar `import AGIParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=LEAN_KERNEL_AGI_REL,
        pattern=re.compile(r"^\s*import\s+AGIKernelParams\s*$", re.MULTILINE),
        description="importar `import AGIKernelParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL,
        pattern=re.compile(r"^\s*import\s+AGIParams\s*$", re.MULTILINE),
        description="importar `import AGIParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL,
        pattern=re.compile(r"\bAGIKernelParams\.MAX_SPECTRAL_NORM_NAT\b"),
        description="referenciar constantes de certificado neural em `AGIKernelParams`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"AGIParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "AGIParams"`',
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.LEAN_LAKEFILE_REL,
        pattern=re.compile(r'^\s*name\s*=\s*"AGIKernelParams"\s*$', re.MULTILINE),
        description='declarar `[[lean_lib]] name = "AGIKernelParams"`',
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_VALIDATOR_REL,
        pattern=re.compile(
            r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)",
            re.MULTILINE,
        ),
        description="importar `agi_params`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_SMT_AUDIT_REL,
        pattern=re.compile(
            r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)",
            re.MULTILINE,
        ),
        description="importar `agi_params`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_SMT_AUDIT_REL,
        pattern=re.compile(r"\bagi_params\.MAX_IBP_RADIUS\b"),
        description="referenciar `agi_params.MAX_IBP_RADIUS`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_NEURAL_CERT_REL,
        pattern=re.compile(
            r"^\s*(?:import\s+agi_params\b|from\s+agi_params\s+import\b)",
            re.MULTILINE,
        ),
        description="importar `agi_params`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_NEURAL_CERT_REL,
        pattern=re.compile(r"\bagi_params\.MAX_IBP_RADIUS_E6\b"),
        description="referenciar `agi_params.MAX_IBP_RADIUS_E6`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_LIB_REL,
        pattern=re.compile(r"^\s*pub\s+mod\s+agi_params\s*;\s*$", re.MULTILINE),
        description="declarar `pub mod agi_params;`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_VERIFIER_REL,
        pattern=re.compile(r"\bagi_params::", re.MULTILINE),
        description="referenciar constantes de `agi_params::`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_ROLLBACK_REL,
        pattern=re.compile(r"\bagi_params::", re.MULTILINE),
        description="referenciar constantes de `agi_params::`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.PYTHON_AGI_VALIDATORS_REL,
        pattern=re.compile(
            r"^\s*(?:import\s+agi_validators_abi\b|from\s+agi_validators_abi\s+import\b)",
            re.MULTILINE,
        ),
        description="importar `agi_validators_abi`",
    ),
    WiringRule(
        scope="agi",
        consumer_rel=sync_agi_params.RUST_BRIDGE_LIB_REL,
        pattern=re.compile(r"^\s*mod\s+abi_generated\s*;\s*$", re.MULTILINE),
        description="declarar `mod abi_generated;`",
    ),
)


def render_agi_kernel_params_lean(params: dict[str, Decimal]) -> str:
    """Renderiza ``lean-llm-agi/AGIKernelParams.lean`` em ponto fixo (sem Mathlib)."""
    return sync_agi_params.render_lean_kernel_module(params)


def render_agi_validators_h(
    params: dict[str, Decimal], abi: dict[str, object] | None = None
) -> str:
    """Renderiza ``lean-llm-agi/agi_validators.h`` a partir de ``agi_params.json`` e ``agi_kernel_abi.json``."""
    return sync_agi_params.render_c_header(params, abi)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_target(
    path: Path,
    expected: str,
    root: Path,
    manifest_name: str,
    rel_label: str | None = None,
) -> list[str]:
    """Verifica se ``path`` existe e coincide exatamente com ``expected``."""
    if rel_label is not None:
        rel = rel_label
    else:
        try:
            rel = path.relative_to(root).as_posix()
        except ValueError:
            rel = path.as_posix()
    if not path.exists():
        return [f"Arquivo gerado ausente: {rel} (execute sync_params.py --generate)"]

    actual = path.read_text(encoding="utf-8")
    if actual == expected:
        return []

    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"a/{rel}",
            tofile=f"b/{rel} (esperado de {manifest_name})",
        )
    )
    return [
        f"Desvio detectado em {rel} em relação a {manifest_name}:\n{diff}"
        "Execute: python3 tools/scripts/sync_params.py --generate"
    ]


def _find_placeholder_errors(value: Any, path_label: str) -> list[str]:
    """Procura recursivamente tokens placeholder proibidos em strings de um manifesto."""
    errors: list[str] = []
    if isinstance(value, str):
        ph = FORBIDDEN_PLACEHOLDER_RE.search(value)
        if ph is not None:
            errors.append(f"{path_label}: contém placeholder proibido '{ph.group(0)}'")
    elif isinstance(value, dict):
        for key, item in sorted(value.items()):
            errors.extend(_find_placeholder_errors(item, f"{path_label}.{key}"))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            errors.extend(_find_placeholder_errors(item, f"{path_label}[{idx}]"))
    return errors


def check_build_manifest_hashes(root: Path, abi: dict[str, object] | None = None) -> list[str]:
    """Valida todos os hashes SHA-256 e símbolos exportados em ``lean-llm-agi/build-manifest.json``."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.exists():
        return [f"Manifesto de build ausente: {BUILD_MANIFEST_REL.as_posix()}"]

    try:
        manifest = _parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, ValueError) as exc:
        return [f"JSON inválido em {BUILD_MANIFEST_REL.as_posix()}: {exc}"]

    if not isinstance(manifest, dict):
        return [f"Raiz de {BUILD_MANIFEST_REL.as_posix()} deve ser um objeto JSON."]

    errors: list[str] = []
    unknown_top = sorted(set(manifest.keys()) - BUILD_MANIFEST_TOP_KEYS)
    if unknown_top:
        errors.append(
            f"Chaves extras na raiz não permitidas em {BUILD_MANIFEST_REL.as_posix()}: "
            f"{', '.join(unknown_top)}"
        )

    errors.extend(_find_placeholder_errors(manifest, BUILD_MANIFEST_REL.as_posix()))

    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        errors.append(f"Campo 'sources' ausente ou inválido em {BUILD_MANIFEST_REL.as_posix()}.")
        return errors

    for required_source in ("AGIKernelParams.lean", "agi_validators.h"):
        if required_source not in sources:
            errors.append(
                f"{BUILD_MANIFEST_REL.as_posix()} deve registrar '{required_source}' em 'sources'."
            )

    lean_dir = manifest_path.parent
    for rel_name, meta in sources.items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            errors.append(f"Entrada inválida para '{rel_name}' em {BUILD_MANIFEST_REL.as_posix()}.")
            continue
        unknown_source_keys = sorted(set(meta.keys()) - BUILD_MANIFEST_SOURCE_KEYS)
        if unknown_source_keys:
            errors.append(
                f"Chaves extras não permitidas em sources['{rel_name}'] de "
                f"{BUILD_MANIFEST_REL.as_posix()}: {', '.join(unknown_source_keys)}"
            )
        source_path = lean_dir / rel_name
        if not source_path.is_file():
            errors.append(
                f"Fonte ausente referenciada por {BUILD_MANIFEST_REL.as_posix()}: "
                f"{(lean_dir / rel_name).relative_to(root).as_posix()}"
            )
            continue
        actual_sha = _sha256_file(source_path)
        expected_sha = meta["sha256"]
        if actual_sha != expected_sha:
            errors.append(
                f"Desvio de SHA-256 em {BUILD_MANIFEST_REL.as_posix()} para '{rel_name}': "
                f"esperado {expected_sha}, obtido {actual_sha}. "
                "Execute: python3 tools/scripts/sync_params.py --generate"
            )

    if abi is not None:
        expected_exports = [str(e["symbol"]) for e in abi["exports"]]  # type: ignore[index]
        actual_exports = manifest.get("exported_symbols")
        if actual_exports != expected_exports:
            errors.append(
                f"Campo 'exported_symbols' em {BUILD_MANIFEST_REL.as_posix()} diverge de "
                f"{sync_agi_params.ABI_MANIFEST_REL.as_posix()}. "
                "Execute: python3 tools/scripts/sync_params.py --generate"
            )
    return errors


def update_build_manifest_hashes(root: Path, abi: dict[str, object] | None = None) -> bool:
    """Atualiza os hashes SHA-256 e ``exported_symbols`` em ``lean-llm-agi/build-manifest.json``."""
    manifest_path = root / BUILD_MANIFEST_REL
    if not manifest_path.exists():
        return False

    manifest = _parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    sources = manifest.get("sources")
    if not isinstance(sources, dict):
        return False

    lean_dir = manifest_path.parent
    changed = False
    for rel_name, meta in sources.items():
        source_path = lean_dir / rel_name
        if source_path.is_file() and isinstance(meta, dict):
            actual_sha = _sha256_file(source_path)
            if meta.get("sha256") != actual_sha:
                meta["sha256"] = actual_sha
                changed = True

    if abi is not None:
        expected_exports = [str(e["symbol"]) for e in abi["exports"]]  # type: ignore[index]
        if manifest.get("exported_symbols") != expected_exports:
            manifest["exported_symbols"] = expected_exports
            changed = True

    if changed:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return changed


PYTHON_RSI_CONSUMERS: frozenset[Path] = frozenset(
    {
        sync_agi_params.PYTHON_VALIDATOR_REL,
        sync_agi_params.PYTHON_SMT_AUDIT_REL,
        sync_agi_params.PYTHON_NEURAL_CERT_REL,
    }
)


def _has_local_rust_lean_bridge(root: Path) -> bool:
    """Indica se o crate local ``arkhe-agi-lean-bridge`` está presente (antes da consolidação em arkhe-chain)."""
    return (root / sync_agi_params.RUST_BRIDGE_LIB_REL).exists()


def _resolve_rsi_package_root(
    root: Path,
    rsi_package_root: Path | None = None,
    *,
    require_rsi: bool = False,
    skip_external_rsi: bool = False,
) -> tuple[Path | None, list[str]]:
    """Resolve o diretório do pacote ``arkhe-rsi-jax`` com semântica fail-closed."""
    must_require = require_rsi or os.environ.get("ARKHE_REQUIRE_RSI_SYNC") == "1"
    if rsi_package_root is not None:
        resolved = rsi_package_root.resolve()
        if not resolved.is_dir():
            return (
                None,
                [
                    f"Diretório --rsi-package-root ausente: {resolved}. "
                    "Informe um diretório válido contendo o pacote arkhe-rsi-jax."
                ],
            )
        return resolved, []

    local_rsi = root / "arkhe-rsi-jax"
    if skip_external_rsi and not must_require:
        return None, []

    if local_rsi.is_dir():
        return local_rsi.resolve(), []

    if must_require:
        return (
            None,
            [
                "Pacote Python RSI (arkhe-rsi-jax) ausente e sincronização RSI obrigatória "
                "(--require-rsi / ARKHE_REQUIRE_RSI_SYNC=1). Informe --rsi-package-root <path>."
            ],
        )

    return local_rsi, []


def _resolve_rsi_file(rsi_package_root: Path, rel_path: Path) -> Path:
    try:
        sub_rel = rel_path.relative_to("arkhe-rsi-jax")
    except ValueError:
        sub_rel = rel_path
    return rsi_package_root / sub_rel


def check_wiring(
    root: Path,
    scope: str = "all",
    *,
    rsi_package_root: Path | None = None,
    require_rsi: bool = False,
    skip_external_rsi: bool = False,
) -> list[str]:
    """Executa todas as regras declarativas de wiring para o escopo escolhido."""
    effective_rsi_root, errors = _resolve_rsi_package_root(
        root,
        rsi_package_root,
        require_rsi=require_rsi,
        skip_external_rsi=skip_external_rsi,
    )
    has_rust_lean_bridge = _has_local_rust_lean_bridge(root)
    for rule in WIRING_RULES:
        if scope != "all" and rule.scope != scope:
            continue
        if rule.consumer_rel in PYTHON_RSI_CONSUMERS:
            if effective_rsi_root is None:
                continue
            consumer_path = _resolve_rsi_file(effective_rsi_root, rule.consumer_rel)
        elif rule.consumer_rel == sync_agi_params.RUST_BRIDGE_LIB_REL and not has_rust_lean_bridge:
            continue
        else:
            consumer_path = root / rule.consumer_rel
        if (
            rule.consumer_rel == sync_agi_params.LEAN_NEURAL_ABSTRACTION_REL
            and not consumer_path.exists()
        ):
            continue
        if not consumer_path.exists():
            if rule.consumer_rel in PYTHON_RSI_CONSUMERS:
                errors.append(
                    f"Consumidor externo RSI ausente: {rule.consumer_rel.as_posix()} "
                    "(use --skip-external-rsi apenas para execuções locais sem arkhe-rsi-jax/)"
                )
            else:
                errors.append(f"Consumidor ausente: {rule.consumer_rel.as_posix()}")
            continue
        content = consumer_path.read_text(encoding="utf-8")
        if not rule.pattern.search(content):
            errors.append(f"{rule.consumer_rel.as_posix()} deve {rule.description}.")
    return errors


def build_targets(
    root: Path,
    scope: str = "all",
    *,
    rsi_package_root: Path | None = None,
    require_rsi: bool = False,
    skip_external_rsi: bool = False,
) -> list[tuple[Path, Path, str, str]]:
    """Carrega manifestos e retorna lista de (path_absoluto, rel, conteúdo, manifesto)."""
    targets: list[tuple[Path, Path, str, str]] = []

    if scope in ("all", "zeno"):
        zeno_params = sync_zeno_params.load_manifest(root / sync_zeno_params.MANIFEST_REL)
        targets.extend(
            [
                (
                    root / sync_zeno_params.RUST_MODULE_REL,
                    sync_zeno_params.RUST_MODULE_REL,
                    sync_zeno_params.render_rust_module(zeno_params),
                    sync_zeno_params.MANIFEST_REL.as_posix(),
                ),
                (
                    root / sync_zeno_params.LEAN_MODULE_REL,
                    sync_zeno_params.LEAN_MODULE_REL,
                    sync_zeno_params.render_lean_module(zeno_params),
                    sync_zeno_params.MANIFEST_REL.as_posix(),
                ),
            ]
        )

    if scope in ("all", "agi"):
        effective_rsi_root, rsi_errors = _resolve_rsi_package_root(
            root,
            rsi_package_root,
            require_rsi=require_rsi,
            skip_external_rsi=skip_external_rsi,
        )
        if rsi_errors:
            raise ValueError("; ".join(rsi_errors))
        agi_params = sync_agi_params.load_manifest(root / sync_agi_params.MANIFEST_REL)
        abi_manifest = sync_agi_params.load_abi_manifest(root / sync_agi_params.ABI_MANIFEST_REL)
        abi_manifest_name = sync_agi_params.ABI_MANIFEST_REL.as_posix()
        agi_targets: list[tuple[Path, Path, str, str]] = [
            (
                root / sync_agi_params.LEAN_MODULE_REL,
                sync_agi_params.LEAN_MODULE_REL,
                sync_agi_params.render_lean_module(agi_params),
                sync_agi_params.MANIFEST_REL.as_posix(),
            ),
            (
                root / LEAN_KERNEL_MODULE_REL,
                LEAN_KERNEL_MODULE_REL,
                render_agi_kernel_params_lean(agi_params),
                sync_agi_params.MANIFEST_REL.as_posix(),
            ),
            (
                root / AGI_C_HEADER_REL,
                AGI_C_HEADER_REL,
                render_agi_validators_h(agi_params, abi_manifest),
                f"{sync_agi_params.MANIFEST_REL.as_posix()} + {abi_manifest_name}",
            ),
        ]
        if effective_rsi_root is not None:
            agi_targets.append(
                (
                    _resolve_rsi_file(effective_rsi_root, sync_agi_params.PYTHON_MODULE_REL),
                    sync_agi_params.PYTHON_MODULE_REL,
                    sync_agi_params.render_python_module(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                )
            )
        agi_targets.extend(
            [
                (
                    root / sync_agi_params.PYTHON_ABI_MODULE_REL,
                    sync_agi_params.PYTHON_ABI_MODULE_REL,
                    sync_agi_params.render_python_abi_module(abi_manifest),
                    abi_manifest_name,
                ),
                (
                    root / sync_agi_params.RUST_MODULE_REL,
                    sync_agi_params.RUST_MODULE_REL,
                    sync_agi_params.render_rust_module(agi_params),
                    sync_agi_params.MANIFEST_REL.as_posix(),
                ),
            ]
        )
        if _has_local_rust_lean_bridge(root):
            agi_targets.append(
                (
                    root / sync_agi_params.RUST_ABI_MODULE_REL,
                    sync_agi_params.RUST_ABI_MODULE_REL,
                    sync_agi_params.render_rust_abi_module(abi_manifest),
                    abi_manifest_name,
                )
            )
        targets.extend(agi_targets)

    return targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Executor unificado de geração e validação de parâmetros Zeno e AGI "
            "(C, Lean 4, Python, Rust e lean-llm-agi/build-manifest.json)."
        )
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--generate",
        action="store_true",
        help="Gera todos os artefatos de parâmetros e atualiza hashes em build-manifest.json.",
    )
    mode.add_argument(
        "--check",
        action="store_true",
        help="Valida artefatos gerados, regras de wiring e hashes em build-manifest.json.",
    )
    parser.add_argument(
        "--scope",
        choices=("all", "zeno", "agi"),
        default="all",
        help="Escopo de sincronização (padrão: all).",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--skip-external-rsi",
        action="store_true",
        help=(
            "Permite pular explicitamente os alvos e consumidores externos de arkhe-rsi-jax/ "
            "em execuções locais onde o diretório não está presente (falha fechada por padrão)."
        ),
    )
    parser.add_argument(
        "--rsi-package-root",
        type=Path,
        default=None,
        help=(
            "Diretório do pacote arkhe-rsi-jax (ex.: ../arkhe-chain/python/packages/arkhe-rsi-jax). "
            "Falha fechada se o diretório informado não existir."
        ),
    )
    parser.add_argument(
        "--require-rsi",
        action="store_true",
        help=(
            "Exige validação dos consumidores Python RSI e falha fechada se o pacote "
            "arkhe-rsi-jax estiver ausente (também ativado por ARKHE_REQUIRE_RSI_SYNC=1)."
        ),
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()
    rsi_package_root = args.rsi_package_root

    try:
        targets = build_targets(
            root,
            scope=args.scope,
            rsi_package_root=rsi_package_root,
            require_rsi=args.require_rsi,
            skip_external_rsi=args.skip_external_rsi,
        )
        abi_manifest = (
            sync_agi_params.load_abi_manifest(root / sync_agi_params.ABI_MANIFEST_REL)
            if args.scope in ("all", "agi")
            else None
        )
        agi_params = (
            sync_agi_params.load_manifest(root / sync_agi_params.MANIFEST_REL)
            if args.scope in ("all", "agi")
            else None
        )
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1

    if args.scope in ("all", "agi"):
        effective_rsi, _ = _resolve_rsi_package_root(
            root,
            rsi_package_root,
            require_rsi=args.require_rsi,
            skip_external_rsi=args.skip_external_rsi,
        )
        if effective_rsi is None:
            print(
                "::warning::Pacote arkhe-rsi-jax ignorado explicitamente (--skip-external-rsi); "
                "consumidores Python RSI não foram validados.",
                file=sys.stderr,
            )

    if args.check:
        errors: list[str] = []
        for target_path, rel_path, expected, manifest_name in targets:
            errors.extend(
                check_target(
                    target_path,
                    expected,
                    root,
                    manifest_name,
                    rel_label=rel_path.as_posix(),
                )
            )
        errors.extend(
            check_wiring(
                root,
                scope=args.scope,
                rsi_package_root=rsi_package_root,
                require_rsi=args.require_rsi,
                skip_external_rsi=args.skip_external_rsi,
            )
        )
        if args.scope in ("all", "agi"):
            assert abi_manifest is not None
            assert agi_params is not None
            errors.extend(sync_agi_params.check_lean_kernel_abi_parity(root, abi_manifest))
            errors.extend(sync_agi_params.check_wasm_agi_invariants_params(root, agi_params))
            errors.extend(sync_agi_params.check_golden_vectors_coverage(root, abi_manifest))
            errors.extend(check_build_manifest_hashes(root, abi_manifest))
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            "ok: todos os parâmetros gerados, contratos ABI, regras de wiring e hashes de "
            f"build-manifest.json estão sincronizados (escopo={args.scope})."
        )
        return 0

    for target_path, rel_path, content, _ in targets:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(content, encoding="utf-8")
        print(f"Gerado: {rel_path.as_posix()}")

    if args.scope in ("all", "agi") and update_build_manifest_hashes(root, abi_manifest):
        print(f"Atualizado: {BUILD_MANIFEST_REL.as_posix()}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
