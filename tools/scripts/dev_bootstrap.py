#!/usr/bin/env python3
"""Script de preflight e bootstrap local do repositório Arkhe.

Valida as toolchains exigidas para desenvolvimento local (Rust/Cargo, alvo
`wasm32-unknown-unknown`, `wasm-bindgen-cli`, Node.js e Python 3), imprime os
comandos exatos de instalação para qualquer pré-requisito ausente ou com versão
incompatível e, quando tudo está satisfeito, invoca
`arkhe-ui/scripts/ensure-wasm.mjs` para preparar o pacote WASM da interface web.

Usa apenas a biblioteca padrão do Python 3 (sem dependências externas).

Uso (na raiz do repositório):
    python3 tools/scripts/dev_bootstrap.py
    python3 tools/scripts/dev_bootstrap.py --check-only
    python3 tools/scripts/dev_bootstrap.py --local --force
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLCHAIN_MANIFEST_PATH = ROOT / "toolchain-manifest.json"
ARKHE_UI_PACKAGE_JSON_PATH = ROOT / "arkhe-ui" / "package.json"
ENSURE_WASM_SCRIPT_PATH = ROOT / "arkhe-ui" / "scripts" / "ensure-wasm.mjs"

DEFAULT_WASM_TARGET = "wasm32-unknown-unknown"
DEFAULT_WASM_BINDGEN_VERSION = "0.2.126"
DEFAULT_MIN_NODE_VERSION = "22.22.2"
DEFAULT_RECOMMENDED_NODE_VERSION = "24.21.0"
MIN_PYTHON_VERSION = (3, 10, 0)

SEMVER_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class CheckResult:
    """Resultado individual de uma verificação de pré-requisito."""

    name: str
    ok: bool
    found: str
    expected: str
    message: str
    install_command: str | None = None


CommandRunner = Callable[[list[str]], subprocess.CompletedProcess[str] | None]


def parse_semver(raw: str) -> tuple[int, int, int] | None:
    """Extrai uma tupla `(major, minor, patch)` da primeira versão semântica encontrada."""
    match = SEMVER_RE.search(raw)
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def format_semver(version: tuple[int, int, int]) -> str:
    """Formata uma tupla `(major, minor, patch)` como `X.Y.Z`."""
    return f"{version[0]}.{version[1]}.{version[2]}"


def default_run_command(cmd: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Executa um comando capturando stdout/stderr; retorna None se o executável não existir."""
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return None


def load_toolchain_expectations(root: Path = ROOT) -> dict[str, str]:
    """Carrega versões esperadas de `toolchain-manifest.json` e `arkhe-ui/package.json`."""
    expected = {
        "wasm_target": DEFAULT_WASM_TARGET,
        "wasm_bindgen_version": DEFAULT_WASM_BINDGEN_VERSION,
        "min_node_version": DEFAULT_MIN_NODE_VERSION,
        "recommended_node_version": DEFAULT_RECOMMENDED_NODE_VERSION,
    }

    manifest_path = root / "toolchain-manifest.json"
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            manifest = {}

        rust_cfg = manifest.get("rust") or {}
        targets = rust_cfg.get("targets") or []
        if isinstance(targets, list) and targets and isinstance(targets[0], str):
            expected["wasm_target"] = targets[0]

        wb_cfg = manifest.get("wasmBindgenCli") or {}
        wb_ver = wb_cfg.get("version")
        if isinstance(wb_ver, str) and wb_ver.strip():
            expected["wasm_bindgen_version"] = wb_ver.strip()

        node_cfg = manifest.get("node") or {}
        node_ver = node_cfg.get("version")
        if isinstance(node_ver, str) and node_ver.strip():
            expected["recommended_node_version"] = node_ver.strip()

    ui_pkg_path = root / "arkhe-ui" / "package.json"
    if ui_pkg_path.is_file():
        try:
            ui_pkg = json.loads(ui_pkg_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            ui_pkg = {}

        engines = ui_pkg.get("engines") or {}
        node_engine = engines.get("node")
        if isinstance(node_engine, str):
            parsed = parse_semver(node_engine)
            if parsed is not None:
                expected["min_node_version"] = format_semver(parsed)

    return expected


def check_cargo(run_cmd: CommandRunner = default_run_command) -> CheckResult:
    """Verifica a disponibilidade de `cargo` no PATH."""
    res = run_cmd(["cargo", "--version"])
    if res is None or res.returncode != 0:
        return CheckResult(
            name="cargo",
            ok=False,
            found="ausente",
            expected="Rust/Cargo instalado (1.100.1 recomendado)",
            message="Ferramenta `cargo` (toolchain Rust) não encontrada no PATH.",
            install_command="curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh",
        )
    version_line = (res.stdout or "").strip().splitlines()[0] if res.stdout else "instalado"
    return CheckResult(
        name="cargo",
        ok=True,
        found=version_line,
        expected="Rust/Cargo disponível",
        message=f"Cargo encontrado: {version_line}.",
    )


def check_wasm_target(
    target: str = DEFAULT_WASM_TARGET,
    run_cmd: CommandRunner = default_run_command,
) -> CheckResult:
    """Verifica se o alvo Rust `wasm32-unknown-unknown` está instalado."""
    install_cmd = f"rustup target add {target}"
    rustup_res = run_cmd(["rustup", "target", "list", "--installed"])
    if rustup_res is not None and rustup_res.returncode == 0:
        installed = {line.strip() for line in rustup_res.stdout.splitlines() if line.strip()}
        if target in installed:
            return CheckResult(
                name="wasm-target",
                ok=True,
                found=target,
                expected=target,
                message=f"Alvo Rust `{target}` instalado via rustup.",
            )
        return CheckResult(
            name="wasm-target",
            ok=False,
            found="ausente",
            expected=target,
            message=f"Alvo Rust `{target}` não instalado.",
            install_command=install_cmd,
        )

    # Fallback para instalações Rust sem rustup (ex.: sistema/Nix).
    rustc_res = run_cmd(["rustc", "--print", "sysroot"])
    if rustc_res is not None and rustc_res.returncode == 0:
        sysroot = rustc_res.stdout.strip()
        if sysroot and (Path(sysroot) / "lib" / "rustlib" / target / "lib").is_dir():
            return CheckResult(
                name="wasm-target",
                ok=True,
                found=target,
                expected=target,
                message=f"Alvo Rust `{target}` encontrado no sysroot do rustc.",
            )

    return CheckResult(
        name="wasm-target",
        ok=False,
        found="ausente",
        expected=target,
        message=f"Alvo Rust `{target}` não encontrado.",
        install_command=install_cmd,
    )


def check_wasm_bindgen(
    expected_version: str = DEFAULT_WASM_BINDGEN_VERSION,
    run_cmd: CommandRunner = default_run_command,
) -> CheckResult:
    """Verifica se `wasm-bindgen-cli` está instalado na versão exata fixada."""
    install_cmd = f"cargo install wasm-bindgen-cli --version {expected_version} --locked"
    res = run_cmd(["wasm-bindgen", "--version"])
    if res is None or res.returncode != 0:
        return CheckResult(
            name="wasm-bindgen-cli",
            ok=False,
            found="ausente",
            expected=expected_version,
            message=(f"`wasm-bindgen` não encontrado (versão exata exigida: {expected_version})."),
            install_command=install_cmd,
        )

    raw_output = (res.stdout or "").strip()
    parsed = parse_semver(raw_output)
    found_version = format_semver(parsed) if parsed is not None else raw_output
    if found_version != expected_version:
        return CheckResult(
            name="wasm-bindgen-cli",
            ok=False,
            found=found_version or "desconhecida",
            expected=expected_version,
            message=(
                f"Versão incompatível de `wasm-bindgen`: encontrada {found_version}, "
                f"esperada {expected_version}."
            ),
            install_command=install_cmd,
        )

    return CheckResult(
        name="wasm-bindgen-cli",
        ok=True,
        found=found_version,
        expected=expected_version,
        message=f"`wasm-bindgen` {found_version} compatível com `arkhe-verify-wasm`.",
    )


def check_node(
    min_version: str = DEFAULT_MIN_NODE_VERSION,
    recommended_version: str = DEFAULT_RECOMMENDED_NODE_VERSION,
    run_cmd: CommandRunner = default_run_command,
) -> CheckResult:
    """Verifica se Node.js está instalado e atende à versão mínima de `arkhe-ui`."""
    install_cmd = f"nvm install {recommended_version} && nvm use {recommended_version}"
    res = run_cmd(["node", "--version"])
    if res is None or res.returncode != 0:
        return CheckResult(
            name="node",
            ok=False,
            found="ausente",
            expected=f">={min_version}",
            message=f"Node.js não encontrado no PATH (mínimo exigido: >={min_version}).",
            install_command=install_cmd,
        )

    raw_output = (res.stdout or "").strip()
    found_tuple = parse_semver(raw_output)
    min_tuple = parse_semver(min_version) or (22, 22, 2)
    if found_tuple is None:
        return CheckResult(
            name="node",
            ok=False,
            found=raw_output or "desconhecida",
            expected=f">={min_version}",
            message=f"Não foi possível interpretar a versão do Node.js: `{raw_output}`.",
            install_command=install_cmd,
        )

    found_str = format_semver(found_tuple)
    if found_tuple < min_tuple:
        return CheckResult(
            name="node",
            ok=False,
            found=found_str,
            expected=f">={min_version}",
            message=(
                f"Versão do Node.js abaixo do mínimo: encontrada {found_str}, "
                f"exigida >={min_version}."
            ),
            install_command=install_cmd,
        )

    return CheckResult(
        name="node",
        ok=True,
        found=found_str,
        expected=f">={min_version}",
        message=f"Node.js {found_str} atende ao requisito >={min_version}.",
    )


def check_python(
    version_info: tuple[int, int, int] | None = None,
) -> CheckResult:
    """Verifica se o Python em execução atende à versão mínima (3.10+)."""
    current = version_info or (
        sys.version_info.major,
        sys.version_info.minor,
        sys.version_info.micro,
    )
    found_str = format_semver(current)
    min_str = format_semver(MIN_PYTHON_VERSION)
    if current < MIN_PYTHON_VERSION:
        return CheckResult(
            name="python3",
            ok=False,
            found=found_str,
            expected=f">={min_str}",
            message=f"Python {found_str} está abaixo da versão mínima exigida (>={min_str}).",
            install_command="pyenv install 3.12 && pyenv local 3.12",
        )
    return CheckResult(
        name="python3",
        ok=True,
        found=found_str,
        expected=f">={min_str}",
        message=f"Python {found_str} atende ao requisito >={min_str}.",
    )


def run_preflight(
    root: Path = ROOT,
    run_cmd: CommandRunner = default_run_command,
    python_version: tuple[int, int, int] | None = None,
) -> list[CheckResult]:
    """Executa todas as verificações de preflight de toolchain."""
    expected = load_toolchain_expectations(root)
    return [
        check_cargo(run_cmd=run_cmd),
        check_wasm_target(target=expected["wasm_target"], run_cmd=run_cmd),
        check_wasm_bindgen(expected_version=expected["wasm_bindgen_version"], run_cmd=run_cmd),
        check_node(
            min_version=expected["min_node_version"],
            recommended_version=expected["recommended_node_version"],
            run_cmd=run_cmd,
        ),
        check_python(version_info=python_version),
    ]


def invoke_ensure_wasm(
    root: Path = ROOT,
    *,
    local: bool = False,
    prebuilt: bool = False,
    force: bool = False,
) -> int:
    """Invoca `arkhe-ui/scripts/ensure-wasm.mjs` para construir ou validar o pacote WASM."""
    script_path = root / "arkhe-ui" / "scripts" / "ensure-wasm.mjs"
    if not script_path.is_file():
        print(
            f"[bootstrap] ERRO: script não encontrado em `{script_path}`.",
            file=sys.stderr,
        )
        return 1

    cmd = ["node", str(script_path)]
    if local:
        cmd.append("--local")
    if prebuilt:
        cmd.append("--prebuilt")
    if force:
        cmd.append("--force")

    print(f"[bootstrap] Executando: {' '.join(cmd)}")
    try:
        res = subprocess.run(cmd, cwd=str(root / "arkhe-ui"), check=False)
    except OSError as exc:
        print(f"[bootstrap] ERRO ao executar `node`: {exc}", file=sys.stderr)
        return 1
    return res.returncode


def print_report(results: list[CheckResult]) -> None:
    """Imprime relatório legível em pt-BR das verificações de preflight."""
    print("== Preflight de ambiente Arkhe ==")
    for item in results:
        status = "OK" if item.ok else "FALHOU"
        print(f"  [{status}] {item.name}: {item.message}")
        if not item.ok and item.install_command:
            print(f"         Instale com: {item.install_command}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Valida pré-requisitos locais do Arkhe (Rust, wasm32-unknown-unknown, "
            "wasm-bindgen-cli, Node.js e Python 3) e prepara o pacote WASM da arkhe-ui."
        )
    )
    parser.add_argument(
        "--check-only",
        "--preflight",
        action="store_true",
        dest="check_only",
        help="Executa apenas o preflight das toolchains sem invocar ensure-wasm.mjs.",
    )
    parser.add_argument(
        "--skip-wasm",
        action="store_true",
        help="Pula a invocação de arkhe-ui/scripts/ensure-wasm.mjs após o preflight.",
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Encaminha --local para arkhe-ui/scripts/ensure-wasm.mjs (compilação local).",
    )
    parser.add_argument(
        "--prebuilt",
        action="store_true",
        help="Encaminha --prebuilt para arkhe-ui/scripts/ensure-wasm.mjs.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Encaminha --force para arkhe-ui/scripts/ensure-wasm.mjs.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emite o resultado do preflight em formato JSON.",
    )
    args = parser.parse_args(argv)

    results = run_preflight(ROOT)
    all_ok = all(item.ok for item in results)

    if args.json_output:
        payload = {
            "ok": all_ok,
            "checks": [asdict(item) for item in results],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print_report(results)

    if not all_ok:
        if not args.json_output:
            print(
                "\nPreflight falhou: instale os pré-requisitos ausentes acima e execute "
                "`python3 tools/scripts/dev_bootstrap.py` novamente.",
                file=sys.stderr,
            )
        return 1

    if args.check_only or args.skip_wasm:
        if not args.json_output:
            print("\nPreflight concluído com sucesso.")
        return 0

    return invoke_ensure_wasm(
        ROOT,
        local=args.local,
        prebuilt=args.prebuilt,
        force=args.force,
    )


if __name__ == "__main__":
    # Garante saída UTF-8 consistente em ambientes mínimos.
    os.environ.setdefault("PYTHONUTF8", "1")
    sys.exit(main())
