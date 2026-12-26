#!/usr/bin/env python3
"""Empacotador e verificador determinístico do `arkhe-formal-bundle`.

Empacota os artefatos formais canônicos de `rafael-arkhe/arkhe` em um arquivo
`.tar.gz` reproduzível com manifesto `manifest.json` e arquivo `SHA256SUMS`:
  - `agi_params.json`
  - `agi_kernel_abi.json`
  - `agi_kernel_vectors.json` (proveniente de `lean-llm-agi/agi_kernel_vectors.json`)
  - `manifest.json`

Uso (a partir da raiz do repositório):
    python3 tools/scripts/package_formal_bundle.py --version v2.0.0 --out-dir dist/formal-bundle
    python3 tools/scripts/package_formal_bundle.py --verify dist/formal-bundle/arkhe-formal-bundle-v2.0.0.tar.gz
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from strict_json_f01 import parse_strict_json  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]

BUNDLE_SCHEMA_VERSION = "arkhe-formal-bundle-v1"
REQUIRED_VALIDATOR_SUITES = (
    "validate_state",
    "validate_transition",
    "validate_perturbed_state",
    "validate_contracting_step",
    "validate_rsi_step_delta",
    "validate_goal_drift",
    "validate_preference_consistency",
    "validate_meta_generalization",
    "validate_causal_intervention",
    "validate_neural_cert",
)
REQUIRED_NEURAL_CERT_CODES = frozenset({0, 1, 18, 19, 20, 21, 22})

CANONICAL_FILES: tuple[tuple[str, Path], ...] = (
    ("agi_params.json", Path("agi_params.json")),
    ("agi_kernel_abi.json", Path("agi_kernel_abi.json")),
    ("agi_kernel_vectors.json", Path("lean-llm-agi/agi_kernel_vectors.json")),
    ("AcalTau.lean", Path("lean-llm-agi/AcalTau.lean")),
)

REQUIRED_ACAL_TAU_MARKERS: tuple[str, ...] = (
    "inductive TauEpistemicStatus",
    "inductive AcalProvenance",
    "def validateTau",
    "def minBaselineSeeds : Nat := 20",
    "theorem inMemory_confirmado_rejected",
    "theorem confirmado_requires_hardware_attested",
    "theorem insufficient_seeds_rejected",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_git_rev(repo_root: Path) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
        )
        return proc.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def validate_vectors_payload(vectors: dict[str, Any]) -> dict[str, int]:
    """Valida em modo fail-closed todas as 10 suítes de vetores e códigos 18..22."""
    if vectors.get("schema_version") != "arkhe-agi-kernel-vectors-v1":
        raise ValueError(
            f"FAIL_CLOSED: schema_version de vetores inválido: {vectors.get('schema_version')!r}"
        )

    suite_counts: dict[str, int] = {}
    for suite in REQUIRED_VALIDATOR_SUITES:
        entries = vectors.get(suite)
        if not isinstance(entries, list) or not entries:
            raise ValueError(f"FAIL_CLOSED: suíte de vetores ausente ou vazia: {suite}")
        suite_counts[suite] = len(entries)

    neural_codes = {int(v["expected_code"]) for v in vectors["validate_neural_cert"]}
    missing_codes = sorted(REQUIRED_NEURAL_CERT_CODES - neural_codes)
    if missing_codes:
        raise ValueError(
            f"FAIL_CLOSED: validate_neural_cert não cobre todos os códigos obrigatórios; ausentes={missing_codes}"
        )

    return suite_counts


def _strip_lean_comments_and_strings(src: str) -> str:
    """Remove comentários e literais de string Lean preservando quebras de linha."""
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False
    while i < n:
        if in_string:
            if src[i] == "\\" and i + 1 < n:
                if src[i + 1] == "\n":
                    out.append("\n")
                i += 2
                continue
            if src[i] == '"':
                in_string = False
                out.append(" ")
            elif src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if block_depth > 0:
            if src[i : i + 2] == "/-":
                block_depth += 1
                i += 2
                continue
            if src[i : i + 2] == "-/":
                block_depth -= 1
                i += 2
                continue
            if src[i] == "\n":
                out.append("\n")
            i += 1
            continue
        if src[i : i + 2] == "--":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if src[i : i + 2] == "/-":
            block_depth = 1
            i += 2
            continue
        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue
        out.append(src[i])
        i += 1
    return "".join(out)


def validate_acal_tau_source(lean_source: str) -> None:
    """Valida em modo fail-closed o módulo formal `AcalTau.lean` (zero sorry/axiom/admit)."""
    cleaned = _strip_lean_comments_and_strings(lean_source)
    forbidden = re.search(r"\b(sorry|axiom|admit)\b", cleaned)
    if forbidden:
        raise ValueError(
            f"FAIL_CLOSED: palavra-chave proibida em AcalTau.lean: {forbidden.group(1)!r}"
        )
    for marker in REQUIRED_ACAL_TAU_MARKERS:
        if marker not in cleaned:
            raise ValueError(
                f"FAIL_CLOSED: declaração obrigatória ausente em AcalTau.lean: {marker!r}"
            )


def build_bundle(
    *,
    repo_root: Path,
    version: str,
    out_dir: Path,
    source_rev: str | None = None,
) -> dict[str, Any]:
    """Gera o tarball reproduzível `arkhe-formal-bundle-<version>.tar.gz`, `manifest.json` e `SHA256SUMS`."""
    if not version or "/" in version or ".." in version:
        raise ValueError(f"FAIL_CLOSED: versão de bundle inválida: {version!r}")

    members: dict[str, bytes] = {}
    file_entries: dict[str, dict[str, Any]] = {}

    for arcname, rel_path in CANONICAL_FILES:
        full_path = repo_root / rel_path
        if not full_path.is_file():
            raise FileNotFoundError(f"FAIL_CLOSED: artefato canônico ausente: {full_path}")
        raw = full_path.read_bytes()
        members[arcname] = raw
        file_entries[arcname] = {
            "sha256": _sha256_bytes(raw),
            "bytes": len(raw),
            "source_path": rel_path.as_posix(),
        }

    abi = parse_strict_json(members["agi_kernel_abi.json"].decode("utf-8"))
    vectors = parse_strict_json(members["agi_kernel_vectors.json"].decode("utf-8"))
    suite_counts = validate_vectors_payload(vectors)
    validate_acal_tau_source(members["AcalTau.lean"].decode("utf-8"))

    manifest: dict[str, Any] = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "bundle_name": "arkhe-formal-bundle",
        "version": version,
        "source_repo": "rafael-arkhe/arkhe",
        "source_rev": source_rev or _resolve_git_rev(repo_root),
        "abi_version": 2,
        "fixed_point_scale": int(abi["fixed_point_scale"]),
        "validator_suites": list(REQUIRED_VALIDATOR_SUITES),
        "vector_counts": suite_counts,
        "files": file_entries,
    }
    manifest_bytes = (
        json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    members["manifest.json"] = manifest_bytes

    tar_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=tar_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for arcname in sorted(members):
                payload = members[arcname]
                info = tarfile.TarInfo(name=arcname)
                info.size = len(payload)
                info.mtime = 0
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tf.addfile(info, io.BytesIO(payload))

    tarball_bytes = tar_buf.getvalue()
    tarball_sha256 = _sha256_bytes(tarball_bytes)
    tarball_name = f"arkhe-formal-bundle-{version}.tar.gz"

    out_dir.mkdir(parents=True, exist_ok=True)
    tarball_path = out_dir / tarball_name
    manifest_path = out_dir / "manifest.json"
    checksums_path = out_dir / "SHA256SUMS"

    tarball_path.write_bytes(tarball_bytes)
    manifest_path.write_bytes(manifest_bytes)
    checksums_path.write_text(
        f"{tarball_sha256}  {tarball_name}\n{_sha256_bytes(manifest_bytes)}  manifest.json\n",
        encoding="utf-8",
    )

    return {
        "tarball_path": str(tarball_path),
        "tarball_sha256": tarball_sha256,
        "manifest_sha256": _sha256_bytes(manifest_bytes),
        "files": {name: _sha256_bytes(payload) for name, payload in sorted(members.items())},
        "vector_counts": suite_counts,
    }


def verify_bundle(bundle_path: Path, expected_sha256: str | None = None) -> dict[str, Any]:
    """Verifica um tarball `arkhe-formal-bundle` em modo fail-closed."""
    if not bundle_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: bundle não encontrado: {bundle_path}")

    tarball_bytes = bundle_path.read_bytes()
    actual_sha256 = _sha256_bytes(tarball_bytes)
    if expected_sha256 is not None and actual_sha256 != expected_sha256.lower():
        raise ValueError(
            f"FAIL_CLOSED: divergência de SHA-256 do bundle: esperado {expected_sha256}, obtido {actual_sha256}"
        )

    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball_bytes), mode="r:gz") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                raise ValueError(f"FAIL_CLOSED: entrada não-arquivo no bundle: {member.name!r}")
            if member.name.startswith("/") or ".." in Path(member.name).parts:
                raise ValueError(f"FAIL_CLOSED: caminho inseguro no bundle: {member.name!r}")
            fobj = tf.extractfile(member)
            if fobj is None:
                raise ValueError(f"FAIL_CLOSED: falha ao ler membro do bundle: {member.name!r}")
            extracted[member.name] = fobj.read()

    required_members = {"manifest.json", *(name for name, _ in CANONICAL_FILES)}
    missing_members = sorted(required_members - set(extracted))
    if missing_members:
        raise ValueError(f"FAIL_CLOSED: membros ausentes no bundle: {', '.join(missing_members)}")

    manifest = parse_strict_json(extracted["manifest.json"].decode("utf-8"))
    if manifest.get("schema_version") != BUNDLE_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version de manifesto inválido: {manifest.get('schema_version')!r}"
        )

    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, dict):
        raise ValueError("FAIL_CLOSED: manifesto sem mapa 'files' válido.")

    for arcname, _ in CANONICAL_FILES:
        meta = manifest_files.get(arcname)
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise ValueError(f"FAIL_CLOSED: digest ausente no manifesto para {arcname}")
        got_sha = _sha256_bytes(extracted[arcname])
        if got_sha != meta["sha256"]:
            raise ValueError(
                f"FAIL_CLOSED: divergência de SHA-256 em {arcname}: "
                f"esperado {meta['sha256']}, obtido {got_sha}"
            )

    vectors = parse_strict_json(extracted["agi_kernel_vectors.json"].decode("utf-8"))
    suite_counts = validate_vectors_payload(vectors)
    validate_acal_tau_source(extracted["AcalTau.lean"].decode("utf-8"))

    return {
        "bundle_sha256": actual_sha256,
        "version": manifest.get("version"),
        "vector_counts": suite_counts,
        "files": {name: _sha256_bytes(payload) for name, payload in sorted(extracted.items())},
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Empacota ou verifica o bundle formal versionado `arkhe-formal-bundle`."
    )
    parser.add_argument("--repo-root", type=Path, default=ROOT)
    parser.add_argument(
        "--version", default="v2.0.0", help="Versão semântica do bundle (ex.: v2.0.0)"
    )
    parser.add_argument("--out-dir", type=Path, default=None, help="Diretório de saída do bundle")
    parser.add_argument("--source-rev", default=None, help="Commit SHA de origem (opcional)")
    parser.add_argument(
        "--verify", type=Path, default=None, help="Verifica um tarball de bundle existente"
    )
    parser.add_argument("--expected-sha256", default=None, help="SHA-256 esperado ao usar --verify")
    args = parser.parse_args(argv)

    try:
        if args.verify is not None:
            result = verify_bundle(args.verify, expected_sha256=args.expected_sha256)
            print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
            return 0

        if args.out_dir is None:
            parser.error("Informe --out-dir para empacotar ou --verify para verificar um bundle.")

        result = build_bundle(
            repo_root=args.repo_root.resolve(),
            version=args.version,
            out_dir=args.out_dir.resolve(),
            source_rev=args.source_rev,
        )
        print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))
        return 0
    except (OSError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
