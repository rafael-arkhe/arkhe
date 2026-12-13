#!/usr/bin/env python3
"""Executor e auditor de cobertura da matriz C99 de kernels de governança.

Lê o manifesto declarativo ``tools/scripts/governance_c_kernels_manifest.json`` para:
  1. Auditar cobertura (``--check-coverage``): garante que todo kernel C na raiz que
     consome ``governance_validators.h``, ``governance_common.h`` ou ``zeno_params.h``
     esteja registrado no manifesto e coberto pelos gatilhos ``paths`` de
     ``.github/workflows/governance-lean.yml``.
  2. Compilar e executar todos os kernels registrados com ``-std=c99 -Wall -Wextra -Werror``
     nos modos ``host-lean``, ``bare-metal``, ``asan``, ``ndebug`` ou ``all``.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
MANIFEST_REL = Path("tools/scripts/governance_c_kernels_manifest.json")
WORKFLOW_REL = Path(".github/workflows/governance-lean.yml")

GOVERNANCE_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s+"(?:src/Governance/governance_validators\.h|'
    r'src/Governance/governance_common\.h|zeno_params\.h)"\s*$',
    re.MULTILINE,
)

REQUIRED_WORKFLOW_PATHS = (
    "tools/scripts/governance_c_kernels_manifest.json",
    "tools/scripts/run_governance_c_matrix.py",
    "tools/scripts/sync_params.py",
)


def load_manifest(manifest_path: Path) -> dict[str, Any]:
    """Carrega e valida a estrutura básica do manifesto de kernels C."""
    if not manifest_path.is_file():
        raise ValueError(f"Manifesto ausente: {manifest_path}")
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError("Manifesto deve conter objeto JSON com schema_version == 1.")
    kernels = data.get("kernels")
    headers = data.get("common_headers")
    if not isinstance(kernels, list) or not kernels:
        raise ValueError("Campo 'kernels' deve ser uma lista não vazia.")
    if not isinstance(headers, list) or not headers:
        raise ValueError("Campo 'common_headers' deve ser uma lista não vazia.")

    seen_sources: set[str] = set()
    for entry in kernels:
        for req_key in ("name", "source", "test_macro", "links_lean_governance", "link_math"):
            if req_key not in entry:
                raise ValueError(f"Chave obrigatória ausente em kernel do manifesto: {req_key}")
        src = entry["source"]
        if src in seen_sources:
            raise ValueError(f"Kernel duplicado no manifesto: {src}")
        seen_sources.add(src)
        extra_sources = entry.get("extra_sources", [])
        if not isinstance(extra_sources, list) or not all(
            isinstance(item, str) for item in extra_sources
        ):
            raise ValueError(f"Campo 'extra_sources' inválido para kernel {src}.")
    return data


def _extract_workflow_paths(workflow_text: str) -> dict[str, list[str]]:
    """Extrai listas `paths` das seções `push` e `pull_request` sem depender de PyYAML."""
    sections: dict[str, list[str]] = {"push": [], "pull_request": []}
    current_event: str | None = None
    in_paths = False

    for line in workflow_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and not stripped.startswith("-"):
            if stripped.startswith("on:"):
                continue
            # Saiu do bloco `on:`
            if current_event is not None:
                break
        if indent == 2 and stripped.endswith(":"):
            key = stripped[:-1].strip()
            current_event = key if key in sections else None
            in_paths = False
            continue
        if current_event is not None and indent == 4 and stripped.endswith(":"):
            in_paths = stripped == "paths:"
            continue
        if current_event is not None and in_paths and stripped.startswith("- "):
            raw_item = stripped[2:].strip()
            if (raw_item.startswith('"') and raw_item.endswith('"')) or (
                raw_item.startswith("'") and raw_item.endswith("'")
            ):
                raw_item = raw_item[1:-1]
            sections[current_event].append(raw_item)
        elif current_event is not None and indent <= 4:
            in_paths = False

    return sections


def _path_is_covered(rel_path: str, patterns: list[str]) -> bool:
    for pat in patterns:
        if pat == rel_path:
            return True
        if pat.endswith("/**") and rel_path.startswith(pat[:-3] + "/"):
            return True
        if fnmatch.fnmatch(rel_path, pat):
            return True
    return False


def check_coverage(root: Path, manifest_rel: Path = MANIFEST_REL) -> list[str]:
    """Audita sincronia entre kernels C no repo, manifesto e workflow governance-lean.yml."""
    errors: list[str] = []
    manifest_path = root / manifest_rel
    try:
        manifest = load_manifest(manifest_path)
    except (ValueError, json.JSONDecodeError) as exc:
        return [str(exc)]

    registered_sources = {entry["source"] for entry in manifest["kernels"]}
    common_headers = list(manifest["common_headers"])

    for hdr in common_headers:
        if not (root / hdr).is_file():
            errors.append(f"Cabeçalho comum ausente listado no manifesto: {hdr}")

    for entry in manifest["kernels"]:
        src = entry["source"]
        if not (root / src).is_file():
            errors.append(f"Kernel C ausente listado no manifesto: {src}")
        for extra_src in entry.get("extra_sources", []):
            if not (root / extra_src).is_file():
                errors.append(f"Fonte auxiliar C ausente listada no manifesto: {extra_src}")

    # Descoberta automática: todo .c na raiz, csrc ou archive/c-kernels que inclui cabeçalhos de governança ou zeno_params.h
    discovered_sources: set[str] = set()
    search_dirs = [
        root,
        root / "crates" / "arkhe-safety-kernels-sys" / "csrc",
        root / "archive" / "c-kernels",
    ]
    for search_dir in search_dirs:
        if not search_dir.is_dir():
            continue
        for c_file in sorted(search_dir.glob("*.c")):
            text = c_file.read_text(encoding="utf-8", errors="ignore")
            if GOVERNANCE_INCLUDE_RE.search(text):
                discovered_sources.add(c_file.relative_to(root).as_posix())

    missing_from_manifest = sorted(discovered_sources - registered_sources)
    for src in missing_from_manifest:
        errors.append(f"Kernel C de governança não registrado em {manifest_rel.as_posix()}: {src}")

    workflow_path = root / WORKFLOW_REL
    if not workflow_path.is_file():
        errors.append(f"Workflow ausente: {WORKFLOW_REL.as_posix()}")
        return errors

    workflow_text = workflow_path.read_text(encoding="utf-8")
    if "run_governance_c_matrix.py" not in workflow_text:
        errors.append(
            f"{WORKFLOW_REL.as_posix()} deve invocar `tools/scripts/run_governance_c_matrix.py`."
        )

    wf_paths = _extract_workflow_paths(workflow_text)
    extra_sources_all = {
        extra_src for entry in manifest["kernels"] for extra_src in entry.get("extra_sources", [])
    }
    required_paths = sorted(
        registered_sources | extra_sources_all | set(common_headers) | set(REQUIRED_WORKFLOW_PATHS)
    )
    for event_name in ("push", "pull_request"):
        patterns = wf_paths.get(event_name, [])
        if not patterns:
            errors.append(
                f"{WORKFLOW_REL.as_posix()} não declara lista `paths` para `{event_name}`."
            )
            continue
        for req_path in required_paths:
            if not _path_is_covered(req_path, patterns):
                errors.append(
                    f"{WORKFLOW_REL.as_posix()} (`on.{event_name}.paths`) não cobre `{req_path}`."
                )

    return errors


def _compile_and_run(
    root: Path,
    compiler: str,
    cmd: list[str],
    bin_path: Path,
    label: str,
) -> None:
    print(f"[{label}] {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=str(root), capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        sys.stderr.write(f"Falha de compilação ({label}):\n{proc.stdout}{proc.stderr}\n")
        raise RuntimeError(f"Compilação falhou para {label}")

    run_proc = subprocess.run(
        [str(bin_path)], cwd=str(root), capture_output=True, text=True, check=False
    )
    if run_proc.returncode != 0:
        sys.stderr.write(f"Falha de execução ({label}):\n{run_proc.stdout}{run_proc.stderr}\n")
        raise RuntimeError(f"Teste falhou para {label}")


def run_matrix(
    root: Path,
    mode: str,
    compiler: str = "gcc",
    lean_libdir: str | None = None,
    gov_lib: str | None = None,
    manifest_rel: Path = MANIFEST_REL,
) -> int:
    manifest = load_manifest(root / manifest_rel)
    kernels = manifest["kernels"]

    modes = (
        ["bare-metal", "asan", "ndebug"]
        if mode == "all" and not (lean_libdir and gov_lib)
        else (["host-lean", "bare-metal", "asan", "ndebug"] if mode == "all" else [mode])
    )

    with tempfile.TemporaryDirectory(prefix="arkhe_gov_c_matrix_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        for current_mode in modes:
            if current_mode == "host-lean":
                if not lean_libdir or not gov_lib:
                    print(
                        "::error::Modo host-lean exige --lean-libdir e --gov-lib.",
                        file=sys.stderr,
                    )
                    return 1
                if not (root / gov_lib).is_file() and not Path(gov_lib).is_file():
                    print(f"::error::Biblioteca Lean ausente: {gov_lib}", file=sys.stderr)
                    return 1

            for entry in kernels:
                name = entry["name"]
                source = entry["source"]
                extra_sources = list(entry.get("extra_sources", []))
                macro = entry["test_macro"]
                links_lean = bool(entry["links_lean_governance"])
                link_math = bool(entry["link_math"])

                bin_path = tmp_path / f"{name}_{current_mode}"
                cmd = [
                    compiler,
                    "-std=c99",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-I.",
                    "-Icrates/arkhe-safety-kernels-sys/csrc",
                ]

                if current_mode == "bare-metal":
                    cmd.extend(["-DARKHE_BARE_METAL", "-D__STDC_NO_ATOMICS__"])
                elif current_mode == "asan":
                    cmd.extend(
                        ["-O1", "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
                    )
                    if links_lean and not (lean_libdir and gov_lib):
                        cmd.append("-DARKHE_BARE_METAL")
                elif current_mode == "ndebug":
                    cmd.extend(["-O2", "-DNDEBUG"])
                    if links_lean and not (lean_libdir and gov_lib):
                        cmd.append("-DARKHE_BARE_METAL")

                cmd.extend([f"-D{macro}", source, *extra_sources])

                if links_lean and (
                    current_mode == "host-lean"
                    or (current_mode in ("asan", "ndebug") and lean_libdir and gov_lib)
                ):
                    cmd.extend(
                        [
                            gov_lib,
                            f"-L{lean_libdir}",
                            f"-Wl,-rpath,{lean_libdir}",
                            "-lleanshared",
                            "-lm",
                        ]
                    )
                elif link_math:
                    cmd.append("-lm")

                cmd.extend(["-o", str(bin_path)])

                try:
                    _compile_and_run(root, compiler, cmd, bin_path, f"{current_mode}:{name}")
                except RuntimeError as exc:
                    print(f"::error::{exc}", file=sys.stderr)
                    return 1

    print(f"ok: matriz C de governança aprovada ({len(kernels)} kernels, modos={','.join(modes)}).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audita cobertura e executa a matriz C99 de kernels de governança."
    )
    parser.add_argument(
        "--check-coverage",
        action="store_true",
        help="Audita se todos os kernels C de governança estão no manifesto e no workflow.",
    )
    parser.add_argument(
        "--mode",
        choices=("host-lean", "bare-metal", "asan", "ndebug", "all"),
        default=None,
        help="Modo de compilação e execução da matriz C.",
    )
    parser.add_argument("--compiler", default="gcc", help="Compilador C99 (padrão: gcc).")
    parser.add_argument("--lean-libdir", default=None, help="Diretório lib do Lean para host-lean.")
    parser.add_argument(
        "--gov-lib", default=None, help="Caminho de libgovernance__proofs_Governance.a."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório (padrão: raiz detectada automaticamente).",
    )
    args = parser.parse_args(argv)
    root = args.root.resolve()

    if not args.check_coverage and args.mode is None:
        parser.error("Informe --check-coverage e/ou --mode.")

    if args.check_coverage:
        errors = check_coverage(root)
        if errors:
            for err in errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print("ok: manifesto de kernels C e .github/workflows/governance-lean.yml sincronizados.")

    if args.mode is not None:
        return run_matrix(
            root=root,
            mode=args.mode,
            compiler=args.compiler,
            lean_libdir=args.lean_libdir,
            gov_lib=args.gov_lib,
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())
