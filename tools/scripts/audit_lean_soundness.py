#!/usr/bin/env python3
"""Shared Lean 4 soundness auditor for Lake packages and active standalone files.

Performs three complementary gates:
1. Comment- and string-stripping keyword scan blocking ``axiom``, ``sorry``,
   ``admit``, ``native_decide``, ``bv_decide``, ``vcgen``, and ``mvcgen``
   (plus optional ``--forbid-hash-commands`` blocking ``#eval``, ``#check``,
   ``#print``, and ``#reduce``) with exact ``file:line`` reporting.
2. Vacuous ``: True`` theorem scan blocking ``theorem`` / ``lemma`` declarations
   whose conclusion type is ``True`` (e.g. ``: True``, ``→ True``, ``∃ _, True``).
3. Kernel-level axiom audit (via ``lake env lean --stdin`` reusing built
   ``.olean`` artifacts) ensuring every module declaration depends only on
   standard Lean kernel axioms (``propext``, ``Classical.choice``,
   ``Quot.sound``) and declares zero custom axioms.

Usage:
    # Full audit (keywords + vacuous True + kernel axioms) of a built Lake package:
    python3 tools/scripts/audit_lean_soundness.py --package arkhe-monorepo/packages/arkhe-photonics

    # Keyword + vacuous True audit only (no Lean toolchain required):
    python3 tools/scripts/audit_lean_soundness.py --keywords-only --package src/Governance
    python3 tools/scripts/audit_lean_soundness.py --keywords-only --manifest tools/scripts/lean_standalone_manifest.json --status migrate
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

from strict_json_f01 import parse_strict_json  # noqa: E402
from verify_lake_module_coverage import (  # noqa: E402
    discover_package_lean_files,
    find_lean_binary,
    has_lakefile,
    resolve_lake_module_plan,
)

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TRUSTED_BASE_MANIFEST = _SCRIPT_DIR / "lean_trusted_base_manifest.json"
TRUSTED_BASE_SCHEMA_VERSION = 1
TRUSTED_BASE_TOP_KEYS: frozenset[str] = frozenset(
    {"schema_version", "description", "allowed_axioms", "packages"}
)
TRUSTED_BASE_PACKAGE_KEYS: frozenset[str] = frozenset(
    {
        "lean_kernel",
        "lean_toolchain",
        "lake_manifest",
        "allowed_axioms",
        "residual_assumptions",
    }
)
TRUSTED_BASE_ARTIFACT_KEYS: dict[str, frozenset[str]] = {
    "lean_toolchain": frozenset({"path", "expected", "sha256"}),
    "lake_manifest": frozenset({"path", "sha256"}),
}
UNSOUND_KERNEL_AXIOMS = frozenset({"sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler"})
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z")
FORBIDDEN_PLACEHOLDER_RE = re.compile(r"\b(TODO|TBD|FIXME|XXX|PLACEHOLDER)\b", re.IGNORECASE)


FORBIDDEN_KEYWORD_RE = re.compile(r"\b(axiom|sorry|admit|native_decide|bv_decide|vcgen|mvcgen)\b")
FORBIDDEN_HASH_COMMAND_RE = re.compile(r"(?<!\S)#(eval|check|print|reduce)\b")
THEOREM_HEADER_RE = re.compile(
    r"^\s*(?:(?:private|protected|noncomputable|unsafe|partial)\s+)*"
    r"(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)(.*?)(?::=|\bwhere\b|\n\s*\|)",
    re.MULTILINE | re.DOTALL,
)
VACUOUS_TRUE_TAIL_RE = re.compile(r"(?::|→|->|,)\s*True\s*$")
CONTRADICTORY_WITNESS_PREFIX_RE = re.compile(r"^:\s*(?:\(\s*)*False\s*(?:→|->)")

REQUIRED_ANTI_VACUITY_WITNESSES: dict[str, tuple[str, ...]] = {
    "lean-llm-agi/Boundary.lean": (
        "boundary_system_nonvacuous_witness",
        "boundary_step_contraction_unsatisfiable_counterexample",
    ),
    "lean-llm-agi/AcalTau.lean": (
        "acal_claim_valid_witness",
        "acal_in_memory_confirmado_counterexample",
        "acal_insufficient_seeds_counterexample",
    ),
    "lean-llm-agi/AacaFormalVerification.lean": (
        "aaca_valid_cert_witness",
        "aaca_unscoped_empty_assumptions_counterexample",
        "aaca_missing_vanilla_gap_counterexample",
        "aaca_vjp_violation_counterexample",
        "aaca_attention_simplex_counterexample",
        "aaca_rl_safety_floor_counterexample",
    ),
    "lean-llm-agi/InternalAttentionInvariants.lean": (
        "internal_attention_valid_witness",
        "internal_attention_non_simplex_counterexample",
        "internal_attention_future_leak_counterexample",
        "internal_attention_envelope_breach_counterexample",
    ),
    "lean-ethereum/DistributedCommitProtocol.lean": (
        "envelope_valid_commit_witness",
        "envelope_latency_breach_witness",
        "envelope_timeout_breach_witness",
        "envelope_quorum_ratio_breach_witness",
    ),
}

REQUIRED_THEOREMS: dict[str, tuple[str, ...]] = {
    "lean-llm-agi/InternalAttentionInvariants.lean": (
        "softmax_weights_simplex",
        "softmax_shift_invariant",
        "causal_mask_zero_future",
        "causal_attention_in_convex_envelope",
        "rmsnorm_scale_invariance",
    ),
    "lean-llm-agi/LLM.lean": (
        "softmax_weights_simplex",
        "softmax_shift_invariant",
        "causal_mask_zero_future",
        "causal_attention_in_convex_envelope",
    ),
    "lean-ethereum/DistributedCommitProtocol.lean": (
        "envelope_breach_forces_reconciliation_required",
        "timeout_breach_cannot_commit",
    ),
}

REQUIRED_KERNEL_WITNESSES: dict[str, tuple[str, ...]] = {
    "lean-llm-agi/Boundary.lean": (
        "Boundary.boundary_system_nonvacuous_witness",
        "Boundary.boundary_step_contraction_unsatisfiable_counterexample",
    ),
    "lean-llm-agi/AcalTau.lean": (
        "Arkhe.AcalTau.acal_claim_valid_witness",
        "Arkhe.AcalTau.acal_in_memory_confirmado_counterexample",
        "Arkhe.AcalTau.acal_insufficient_seeds_counterexample",
    ),
    "lean-llm-agi/AacaFormalVerification.lean": (
        "AacaFormalVerification.aaca_valid_cert_witness",
        "AacaFormalVerification.aaca_unscoped_empty_assumptions_counterexample",
        "AacaFormalVerification.aaca_missing_vanilla_gap_counterexample",
        "AacaFormalVerification.aaca_vjp_violation_counterexample",
        "AacaFormalVerification.aaca_attention_simplex_counterexample",
        "AacaFormalVerification.aaca_rl_safety_floor_counterexample",
    ),
    "lean-llm-agi/InternalAttentionInvariants.lean": (
        "InternalAttentionInvariants.softmax_weights_simplex",
        "InternalAttentionInvariants.softmax_shift_invariant",
        "InternalAttentionInvariants.causal_mask_zero_future",
        "InternalAttentionInvariants.causal_attention_in_convex_envelope",
        "InternalAttentionInvariants.rmsnorm_scale_invariance",
        "InternalAttentionInvariants.internal_attention_valid_witness",
        "InternalAttentionInvariants.internal_attention_non_simplex_counterexample",
        "InternalAttentionInvariants.internal_attention_future_leak_counterexample",
        "InternalAttentionInvariants.internal_attention_envelope_breach_counterexample",
    ),
    "lean-llm-agi/LLM.lean": (
        "LLM.softmax_weights_simplex",
        "LLM.softmax_shift_invariant",
        "LLM.causal_mask_zero_future",
        "LLM.causal_attention_in_convex_envelope",
    ),
    "lean-ethereum/DistributedCommitProtocol.lean": (
        "Arkhe.DistributedCommit.envelope_valid_commit_witness",
        "Arkhe.DistributedCommit.envelope_latency_breach_witness",
        "Arkhe.DistributedCommit.envelope_timeout_breach_witness",
        "Arkhe.DistributedCommit.envelope_quorum_ratio_breach_witness",
        "Arkhe.DistributedCommit.envelope_breach_forces_reconciliation_required",
        "Arkhe.DistributedCommit.timeout_breach_cannot_commit",
    ),
}


def strip_lean_comments_and_strings(src: str) -> str:
    """Strip Lean line comments, nested block comments, and string literals.

    Preserves newline positions so line numbers in the stripped text match the
    original source file 1:1.
    """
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

        # Avoid treating char literal '"' as the start of a string literal.
        if src[i] == "'" and i + 2 < n and src[i + 1] == '"' and src[i + 2] == "'":
            out.append("   ")
            i += 3
            continue

        if src[i] == '"':
            in_string = True
            out.append(" ")
            i += 1
            continue

        out.append(src[i])
        i += 1

    return "".join(out)


def _display_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_files_for_required_witnesses(files: list[Path], root: Path) -> list[str]:
    """Verify mandatory anti-vacuity witnesses and executable counterexamples exist.

    Each required witness must be declared as a closed ``theorem`` or ``lemma``
    (no binder hypotheses before ``:`` and no leading ``False →`` implication),
    preventing silent removal or vacuous proofs from contradictory hypotheses.
    """
    failures: list[str] = []
    for path in files:
        rel = _display_path(path, root)
        required = REQUIRED_ANTI_VACUITY_WITNESSES.get(rel, ())
        required_theorems = REQUIRED_THEOREMS.get(rel, ())
        if not required and not required_theorems:
            continue

        raw = path.read_text(encoding="utf-8")
        cleaned = strip_lean_comments_and_strings(raw)

        declared: dict[str, tuple[int, str]] = {}
        for m in THEOREM_HEADER_RE.finditer(cleaned):
            name = m.group(1)
            sig = " ".join(m.group(2).split())
            lineno = cleaned[: m.start()].count("\n") + 1
            declared[name] = (lineno, sig)
            short_name = name.rsplit(".", 1)[-1]
            declared.setdefault(short_name, (lineno, sig))

        for witness in required:
            if witness not in declared:
                failures.append(
                    f"{rel}: missing required anti-vacuity witness/counterexample "
                    f"theorem '{witness}'"
                )
                continue
            lineno, sig = declared[witness]
            if not sig.startswith(":"):
                failures.append(
                    f"{rel}:{lineno}: required anti-vacuity witness '{witness}' must be "
                    "a closed theorem without binder hypotheses"
                )
            elif CONTRADICTORY_WITNESS_PREFIX_RE.match(sig):
                failures.append(
                    f"{rel}:{lineno}: required anti-vacuity witness '{witness}' cannot "
                    "assume contradictory 'False' hypothesis"
                )

        for thm in required_theorems:
            if thm not in declared:
                failures.append(f"{rel}: missing required soundness theorem '{thm}'")

    return failures


def scan_files_for_unsound_syntax(
    files: list[Path],
    root: Path,
    *,
    forbid_hash_commands: bool = False,
) -> list[str]:
    """Scan ``files`` for forbidden keywords/tactics, optional ``#`` commands, vacuous ``: True`` theorems, and required witnesses."""
    failures: list[str] = []
    for path in files:
        rel = _display_path(path, root)
        raw = path.read_text(encoding="utf-8")
        cleaned = strip_lean_comments_and_strings(raw)

        for lineno, line in enumerate(cleaned.splitlines(), start=1):
            for m in FORBIDDEN_KEYWORD_RE.finditer(line):
                failures.append(f"{rel}:{lineno}: forbidden keyword '{m.group(1)}'")
            if forbid_hash_commands:
                for hm in FORBIDDEN_HASH_COMMAND_RE.finditer(line):
                    failures.append(f"{rel}:{lineno}: forbidden hash command '#{hm.group(1)}'")

        for m in THEOREM_HEADER_RE.finditer(cleaned):
            name = m.group(1)
            sig = " ".join(m.group(2).split())
            if VACUOUS_TRUE_TAIL_RE.search(sig):
                lineno = cleaned[: m.start()].count("\n") + 1
                failures.append(f"{rel}:{lineno}: vacuous ': True' theorem '{name}' is forbidden")

    failures.extend(scan_files_for_required_witnesses(files, root))
    return failures


def _module_name_for_file(pkg_dir: Path, lean_file: Path) -> str:
    rel = lean_file.resolve().relative_to(pkg_dir.resolve())
    return ".".join(rel.with_suffix("").parts)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _validate_axiom_list(raw: Any, label: str) -> tuple[list[str], frozenset[str]]:
    errors: list[str] = []
    if not isinstance(raw, list) or not raw:
        return [f"{label}: must be a non-empty list of Lean kernel axiom names"], frozenset()

    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item.strip() or item != item.strip():
            errors.append(f"{label}: invalid axiom entry {item!r}")
            continue
        if item in seen:
            errors.append(f"{label}: duplicate axiom entry '{item}'")
            continue
        if item in UNSOUND_KERNEL_AXIOMS:
            errors.append(f"{label}: unsound kernel axiom '{item}' is forbidden")
            continue
        seen.add(item)

    return errors, frozenset(seen)


def load_trusted_base_manifest(manifest_path: Path) -> dict[str, Any]:
    """Load and parse a Lean trusted base manifest JSON file."""
    data = parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{manifest_path}: trusted base manifest root must be a JSON object")
    return data


def load_allowed_axioms_from_manifest(
    manifest_path: Path = DEFAULT_TRUSTED_BASE_MANIFEST,
    package_rel: str | None = None,
) -> frozenset[str]:
    """Load the closed set of allowed Lean kernel axioms from the canonical manifest."""
    data = load_trusted_base_manifest(manifest_path)
    errors, top_allowed = _validate_axiom_list(
        data.get("allowed_axioms"), f"{manifest_path}: allowed_axioms"
    )
    if errors:
        raise ValueError("; ".join(errors))

    if package_rel is not None:
        packages = data.get("packages")
        if isinstance(packages, dict) and package_rel in packages:
            pkg_entry = packages[package_rel]
            if isinstance(pkg_entry, dict) and "allowed_axioms" in pkg_entry:
                pkg_errors, pkg_allowed = _validate_axiom_list(
                    pkg_entry.get("allowed_axioms"),
                    f"{manifest_path}: packages.{package_rel}.allowed_axioms",
                )
                if pkg_errors:
                    raise ValueError("; ".join(pkg_errors))
                uncatalogued = sorted(pkg_allowed - top_allowed)
                if uncatalogued:
                    raise ValueError(
                        f"{manifest_path}: packages.{package_rel}.allowed_axioms contains "
                        f"uncatalogued axiom(s): {', '.join(uncatalogued)}"
                    )
                return pkg_allowed

    return top_allowed


def validate_trusted_base_manifest(
    manifest_path: Path,
    root: Path = ROOT,
    target_package: str | None = None,
) -> tuple[list[str], frozenset[str], list[str]]:
    """Validate trusted base manifest schema, axiom closure, and file digests.

    Returns ``(errors, resolved_allowed_axioms, verified_packages)``.
    """
    if not manifest_path.exists():
        return [f"Trusted base manifest does not exist: {manifest_path}"], frozenset(), []

    try:
        data = load_trusted_base_manifest(manifest_path)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return [f"Failed to parse trusted base manifest {manifest_path}: {exc}"], frozenset(), []

    errors: list[str] = []
    manifest_label = _display_path(manifest_path, root)

    unknown_top = sorted(set(data.keys()) - TRUSTED_BASE_TOP_KEYS)
    if unknown_top:
        errors.append(
            f"{manifest_label}: unknown top-level key(s) not permitted by closed schema: "
            f"{', '.join(unknown_top)}"
        )

    if "description" in data:
        desc = data.get("description")
        if not isinstance(desc, str) or not desc.strip():
            errors.append(f"{manifest_label}: description must be a non-empty string")
        else:
            ph = FORBIDDEN_PLACEHOLDER_RE.search(desc)
            if ph is not None:
                errors.append(
                    f"{manifest_label}: description contains forbidden placeholder '{ph.group(0)}'"
                )

    if data.get("schema_version") != TRUSTED_BASE_SCHEMA_VERSION:
        errors.append(
            f"{manifest_label}: unsupported schema_version {data.get('schema_version')!r} "
            f"(expected {TRUSTED_BASE_SCHEMA_VERSION})"
        )

    top_ax_errors, top_allowed = _validate_axiom_list(
        data.get("allowed_axioms"), f"{manifest_label}: allowed_axioms"
    )
    errors.extend(top_ax_errors)

    packages = data.get("packages")
    if not isinstance(packages, dict) or not packages:
        errors.append(f"{manifest_label}: 'packages' must be a non-empty object")
        return errors, top_allowed, []

    pkg_allowed_map: dict[str, frozenset[str]] = {}
    for pkg_name, entry in sorted(packages.items()):
        prefix = f"{manifest_label}: packages.{pkg_name}"
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: entry must be a JSON object")
            continue

        unknown_pkg = sorted(set(entry.keys()) - TRUSTED_BASE_PACKAGE_KEYS)
        if unknown_pkg:
            errors.append(
                f"{prefix}: unknown package key(s) not permitted by closed schema: "
                f"{', '.join(unknown_pkg)}"
            )

        lean_kernel = entry.get("lean_kernel")
        if not isinstance(lean_kernel, str) or not lean_kernel.strip():
            errors.append(f"{prefix}.lean_kernel: must be a non-empty string")
        else:
            ph = FORBIDDEN_PLACEHOLDER_RE.search(lean_kernel)
            if ph is not None:
                errors.append(
                    f"{prefix}.lean_kernel: contains forbidden placeholder '{ph.group(0)}'"
                )

        pkg_ax_errors, pkg_allowed = _validate_axiom_list(
            entry.get("allowed_axioms"), f"{prefix}.allowed_axioms"
        )
        errors.extend(pkg_ax_errors)
        if not pkg_ax_errors and not top_ax_errors:
            uncatalogued = sorted(pkg_allowed - top_allowed)
            if uncatalogued:
                errors.append(
                    f"{prefix}.allowed_axioms: uncatalogued axiom(s) not permitted by "
                    f"top-level allowed_axioms: {', '.join(uncatalogued)}"
                )
            missing_from_pkg = sorted(top_allowed - pkg_allowed)
            if missing_from_pkg:
                errors.append(
                    f"{prefix}.allowed_axioms: diverges from top-level allowed_axioms "
                    f"(missing: {', '.join(missing_from_pkg)})"
                )
        pkg_allowed_map[pkg_name] = pkg_allowed

        residual = entry.get("residual_assumptions")
        if (
            not isinstance(residual, list)
            or not residual
            or any(not isinstance(r, str) or not r.strip() for r in residual)
        ):
            errors.append(
                f"{prefix}.residual_assumptions: must be a non-empty list of non-empty strings"
            )
        else:
            for item in residual:
                ph = FORBIDDEN_PLACEHOLDER_RE.search(item)
                if ph is not None:
                    errors.append(
                        f"{prefix}.residual_assumptions: contains forbidden placeholder "
                        f"'{ph.group(0)}' in {item!r}"
                    )

        tc_spec = entry.get("lean_toolchain")
        if not isinstance(tc_spec, dict):
            errors.append(f"{prefix}.lean_toolchain: must be a JSON object")
        else:
            unknown_tc = sorted(set(tc_spec.keys()) - TRUSTED_BASE_ARTIFACT_KEYS["lean_toolchain"])
            if unknown_tc:
                errors.append(
                    f"{prefix}.lean_toolchain: unknown key(s) not permitted by closed schema: "
                    f"{', '.join(unknown_tc)}"
                )
            tc_path_str = tc_spec.get("path")
            tc_expected = tc_spec.get("expected")
            tc_sha256 = tc_spec.get("sha256")
            if not isinstance(tc_path_str, str) or not tc_path_str.strip():
                errors.append(f"{prefix}.lean_toolchain.path: must be a non-empty string")
            elif (ph := FORBIDDEN_PLACEHOLDER_RE.search(tc_path_str)) is not None:
                errors.append(
                    f"{prefix}.lean_toolchain.path: contains forbidden placeholder '{ph.group(0)}'"
                )
            if not isinstance(tc_expected, str) or not tc_expected.strip():
                errors.append(f"{prefix}.lean_toolchain.expected: must be a non-empty string")
            else:
                if (ph := FORBIDDEN_PLACEHOLDER_RE.search(tc_expected)) is not None:
                    errors.append(
                        f"{prefix}.lean_toolchain.expected: contains forbidden placeholder "
                        f"'{ph.group(0)}'"
                    )
                if isinstance(lean_kernel, str) and lean_kernel.strip() != tc_expected.strip():
                    errors.append(
                        f"{prefix}: lean_kernel '{lean_kernel}' does not match "
                        f"lean_toolchain.expected '{tc_expected}'"
                    )
            if not isinstance(tc_sha256, str) or not SHA256_HEX_RE.fullmatch(tc_sha256):
                errors.append(f"{prefix}.lean_toolchain.sha256: must be a 64-char hex SHA-256")

        lm_spec = entry.get("lake_manifest")
        if not isinstance(lm_spec, dict):
            errors.append(f"{prefix}.lake_manifest: must be a JSON object")
        else:
            unknown_lm = sorted(set(lm_spec.keys()) - TRUSTED_BASE_ARTIFACT_KEYS["lake_manifest"])
            if unknown_lm:
                errors.append(
                    f"{prefix}.lake_manifest: unknown key(s) not permitted by closed schema: "
                    f"{', '.join(unknown_lm)}"
                )
            lm_path_str = lm_spec.get("path")
            lm_sha256 = lm_spec.get("sha256")
            if not isinstance(lm_path_str, str) or not lm_path_str.strip():
                errors.append(f"{prefix}.lake_manifest.path: must be a non-empty string")
            elif (ph := FORBIDDEN_PLACEHOLDER_RE.search(lm_path_str)) is not None:
                errors.append(
                    f"{prefix}.lake_manifest.path: contains forbidden placeholder '{ph.group(0)}'"
                )
            if not isinstance(lm_sha256, str) or not SHA256_HEX_RE.fullmatch(lm_sha256):
                errors.append(f"{prefix}.lake_manifest.sha256: must be a 64-char hex SHA-256")

    if target_package is not None and target_package in packages:
        packages_to_verify = [target_package]
        resolved_allowed = pkg_allowed_map.get(target_package, top_allowed)
    else:
        packages_to_verify = sorted(packages.keys())
        resolved_allowed = top_allowed

    verified_packages: list[str] = []
    for pkg_name in packages_to_verify:
        entry = packages[pkg_name]
        if not isinstance(entry, dict):
            continue
        prefix = f"{manifest_label}: packages.{pkg_name}"

        tc_spec = entry.get("lean_toolchain")
        if isinstance(tc_spec, dict):
            tc_path_str = tc_spec.get("path")
            tc_expected = tc_spec.get("expected")
            tc_sha256 = tc_spec.get("sha256")
            if isinstance(tc_path_str, str) and tc_path_str.strip():
                tc_file = (root / tc_path_str).resolve()
                if not tc_file.exists():
                    errors.append(f"{prefix}: missing lean-toolchain file '{tc_path_str}'")
                else:
                    actual_tc = tc_file.read_text(encoding="utf-8").strip()
                    if isinstance(tc_expected, str) and actual_tc != tc_expected.strip():
                        errors.append(
                            f"{prefix}: lean-toolchain drift in '{tc_path_str}' "
                            f"(expected '{tc_expected.strip()}', got '{actual_tc}')"
                        )
                    actual_tc_sha = _sha256_file(tc_file)
                    if isinstance(tc_sha256, str) and actual_tc_sha != tc_sha256:
                        errors.append(
                            f"{prefix}: lean-toolchain SHA-256 drift in '{tc_path_str}' "
                            f"(expected {tc_sha256}, got {actual_tc_sha})"
                        )

        lm_spec = entry.get("lake_manifest")
        if isinstance(lm_spec, dict):
            lm_path_str = lm_spec.get("path")
            lm_sha256 = lm_spec.get("sha256")
            if isinstance(lm_path_str, str) and lm_path_str.strip():
                lm_file = (root / lm_path_str).resolve()
                if not lm_file.exists():
                    errors.append(f"{prefix}: missing lake-manifest.json file '{lm_path_str}'")
                else:
                    actual_lm_sha = _sha256_file(lm_file)
                    if isinstance(lm_sha256, str) and actual_lm_sha != lm_sha256:
                        errors.append(
                            f"{prefix}: lake-manifest.json SHA-256 drift in '{lm_path_str}' "
                            f"(expected {lm_sha256}, got {actual_lm_sha})"
                        )

        verified_packages.append(pkg_name)

    return errors, resolved_allowed, verified_packages


def audit_kernel_axioms(
    pkg_dir: Path,
    files: list[Path],
    root: Path = ROOT,
    allowed_axioms: frozenset[str] | None = None,
) -> tuple[list[str], str]:
    """Audit all built declarations in ``pkg_dir`` via kernel environment inspection.

    Reuses prebuilt ``.olean`` artifacts from ``lake build`` via
    ``lake env lean --stdin`` and fails if any discovered non-nested ``.lean``
    file lacks a built ``.olean`` artifact.
    """
    pkg_root = pkg_dir.resolve()
    olean_root = pkg_root / ".lake" / "build" / "lib" / "lean"

    planned_by_file: dict[Path, tuple[str, Path]] | None = None
    if has_lakefile(pkg_root) and find_lean_binary() is not None:
        try:
            planned_by_file = {
                mod.lean_file.resolve(): (mod.name, mod.olean_file.resolve())
                for mod in resolve_lake_module_plan(pkg_root)
            }
        except RuntimeError:
            planned_by_file = None

    modules: list[str] = []
    missing_oleans: list[tuple[str, str, Path]] = []
    for lean_file in files:
        resolved_file = lean_file.resolve()
        rel_display = _display_path(resolved_file, pkg_root)
        if planned_by_file is not None and resolved_file in planned_by_file:
            mod_name, olean_path = planned_by_file[resolved_file]
        else:
            rel = resolved_file.relative_to(pkg_root)
            mod_name = _module_name_for_file(pkg_root, resolved_file)
            olean_path = olean_root / rel.with_suffix(".olean")

        if olean_path.exists():
            modules.append(mod_name)
        else:
            missing_oleans.append((mod_name, rel_display, olean_path))

    if missing_oleans:
        errors = [
            f"{rel_display}: missing built .olean artifact for module '{mod_name}' "
            f"(expected {olean_path}; ensure it is included in lakefile defaultTargets "
            "or imported by a built target and run `lake build`)"
            for mod_name, rel_display, olean_path in missing_oleans
        ]
        if not modules:
            errors.insert(
                0,
                f"{pkg_dir}: no built .olean modules found under {olean_root} "
                "(run `lake build` before auditing kernel axioms)",
            )
        return errors, ""

    if not modules:
        return [
            f"{pkg_dir}: missing built .olean artifact for module '{mod}' ({rel.as_posix()}); "
            "ensure the file is reachable from lakefile.toml defaultTargets and run `lake build`"
            for mod, rel in missing_oleans
        ], ""

    resolved_allowed = allowed_axioms
    if resolved_allowed is None:
        try:
            resolved_allowed = load_allowed_axioms_from_manifest(
                DEFAULT_TRUSTED_BASE_MANIFEST,
                package_rel=_display_path(pkg_root, root),
            )
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            return [f"Failed to load allowed axioms from trusted base manifest: {exc}"], ""

    import_lines = ["import Lean"] + [f"import {mod}" for mod in modules]
    mod_array = ", ".join(f"`{mod}" for mod in modules)
    allowed_array = ", ".join(f"`{ax}" for ax in sorted(resolved_allowed))
    required_kernel_witnesses: list[str] = []
    for lean_file in files:
        rel = _display_path(lean_file, root)
        required_kernel_witnesses.extend(REQUIRED_KERNEL_WITNESSES.get(rel, ()))
    required_witness_array = ", ".join(f"`{w}" for w in required_kernel_witnesses)

    lean_script = "\n".join(
        import_lines
        + [
            "",
            "open Lean in",
            "#eval show MetaM Unit from do",
            "  let env ← getEnv",
            f"  let mods : Array Name := #[{mod_array}]",
            f"  let allowed : Array Name := #[{allowed_array}]",
            f"  let requiredWitnesses : Array Name := #[{required_witness_array}]",
            "  let mut auditedMods : Nat := 0",
            "  let mut decls : Array (Name × Name) := #[]",
            "  for mod in mods do",
            "    match env.getModuleIdx? mod with",
            "    | none =>",
            '      IO.println s!"MISSING_MODULE {mod}"',
            "    | some idx =>",
            "      auditedMods := auditedMods + 1",
            "      let data := env.header.moduleData[idx.toNat]!",
            "      for name in data.constNames do",
            "        if let some info := env.find? name then",
            "          match info with",
            "          | .axiomInfo _ =>",
            '            IO.println s!"CUSTOM_AXIOM {mod} {name}"',
            "          | .thmInfo _ =>",
            "            if !name.isInternal && !name.isInternalDetail then",
            "              decls := decls.push (mod, name)",
            "          | _ => pure ()",
            "  for req in requiredWitnesses do",
            "    match env.find? req with",
            "    | some (.thmInfo _) => pure ()",
            "    | _ =>",
            '      IO.println s!"MISSING_WITNESS {req}"',
            "  let mut usedAxioms : Array Name := #[]",
            "  for (mod, name) in decls do",
            "    let axioms ← collectAxioms name",
            "    let mut bad : Array Name := #[]",
            "    for ax in axioms do",
            "      if !usedAxioms.contains ax then",
            "        usedAxioms := usedAxioms.push ax",
            "      if !allowed.contains ax then",
            "        bad := bad.push ax",
            "    if !bad.isEmpty then",
            '      IO.println s!"DISALLOWED_AXIOM {mod} {name} {bad.toList}"',
            '  IO.println s!"SUMMARY modules={auditedMods} declarations={decls.size} axioms={usedAxioms.toList}"',
            "",
        ]
    )

    t0 = time.monotonic()
    proc = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=str(pkg_dir),
        input=lean_script,
        text=True,
        capture_output=True,
        check=False,
    )
    elapsed = time.monotonic() - t0

    if proc.returncode != 0:
        details = (proc.stderr or proc.stdout).strip()
        return [
            f"lake env lean --stdin failed in {pkg_dir} (exit {proc.returncode}):\n{details}"
        ], ""

    errors: list[str] = []
    summary_line = ""
    for line in proc.stdout.splitlines():
        if line.startswith("MISSING_MODULE "):
            errors.append(f"Module not found in Lean environment: {line.split(' ', 1)[1]}")
        elif line.startswith("MISSING_WITNESS "):
            errors.append(
                f"Required anti-vacuity witness theorem missing in Lean kernel environment: "
                f"{line.split(' ', 1)[1]}"
            )
        elif line.startswith("CUSTOM_AXIOM "):
            _, mod, name = line.split(" ", 2)
            errors.append(f"{mod}: custom axiom declared in kernel environment: {name}")
        elif line.startswith("DISALLOWED_AXIOM "):
            _, mod, rest = line.split(" ", 2)
            errors.append(f"{mod}: disallowed kernel axiom(s) in {rest}")
        elif line.startswith("SUMMARY "):
            summary_line = f"{line} ({elapsed:.2f}s)"

    if not summary_line:
        errors.append(
            f"Lean kernel auditor did not emit SUMMARY output in {pkg_dir}.\n{proc.stdout}"
        )

    return errors, summary_line


def load_manifest_files(manifest_path: Path, root: Path, status: str | None) -> list[Path]:
    """Load file paths from ``lean_standalone_manifest.json`` filtered by ``status``."""
    data = parse_strict_json(manifest_path.read_text(encoding="utf-8"))
    entries = data.get("files", [])
    selected: list[Path] = []
    for entry in entries:
        if status and entry.get("status") != status:
            continue
        selected.append(root / entry["path"])
    return selected


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Lean 4 packages or standalone files for soundness."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    parser.add_argument(
        "--package",
        type=Path,
        default=None,
        help="Lake package directory to audit.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Path to lean_standalone_manifest.json (for standalone keyword checks).",
    )
    parser.add_argument(
        "--status",
        choices=("archive", "migrate"),
        default=None,
        help="Filter --manifest entries by status.",
    )
    parser.add_argument(
        "--files",
        nargs="*",
        type=Path,
        default=None,
        help="Explicit list of .lean files to scan.",
    )
    parser.add_argument(
        "--trusted-base-manifest",
        type=Path,
        default=None,
        help=(
            "Path to lean_trusted_base_manifest.json to verify toolchain/lake-manifest "
            "digests, residual assumptions, and allowed kernel axioms."
        ),
    )
    parser.add_argument(
        "--keywords-only",
        action="store_true",
        help="Run only keyword and vacuous ': True' scans (skip Lean kernel axiom audit).",
    )
    parser.add_argument(
        "--forbid-hash-commands",
        action="store_true",
        help="Also block '#eval', '#check', '#print', and '#reduce' commands outside comments/strings.",
    )
    args = parser.parse_args()
    root = args.root.resolve()

    target_files: list[Path] = []
    pkg_dir: Path | None = None
    resolved_allowed_axioms: frozenset[str] | None = None

    if args.package is not None:
        pkg_dir = (
            args.package if args.package.is_absolute() else Path.cwd() / args.package
        ).resolve()
        if not pkg_dir.exists():
            print(f"::error::Lake package directory does not exist: {pkg_dir}", file=sys.stderr)
            return 1
        target_files.extend(discover_package_lean_files(pkg_dir))

    if args.trusted_base_manifest is not None:
        tb_manifest_path = (
            args.trusted_base_manifest
            if args.trusted_base_manifest.is_absolute()
            else root / args.trusted_base_manifest
        ).resolve()
        target_pkg_rel = _display_path(pkg_dir, root) if pkg_dir is not None else None
        tb_errors, resolved_allowed_axioms, verified_pkgs = validate_trusted_base_manifest(
            tb_manifest_path,
            root=root,
            target_package=target_pkg_rel,
        )
        if tb_errors:
            print("ERROR: Lean trusted base manifest validation failed:", file=sys.stderr)
            for err in tb_errors:
                print(f"::error::{err}", file=sys.stderr)
            return 1
        print(
            f"OK: Trusted base manifest verified ({len(verified_pkgs)} package(s): "
            f"{', '.join(verified_pkgs)}; allowed axioms: "
            f"{', '.join(sorted(resolved_allowed_axioms))})."
        )
        if args.package is None and args.manifest is None and args.files is None:
            return 0

    if args.manifest is not None:
        manifest_path = (
            args.manifest if args.manifest.is_absolute() else root / args.manifest
        ).resolve()
        if not manifest_path.exists():
            print(f"::error::Manifest file does not exist: {manifest_path}", file=sys.stderr)
            return 1
        target_files.extend(load_manifest_files(manifest_path, root, args.status))

    if args.files:
        for raw_file in args.files:
            resolved = (raw_file if raw_file.is_absolute() else Path.cwd() / raw_file).resolve()
            target_files.append(resolved)

    if not target_files:
        if (
            args.manifest is not None
            and args.keywords_only
            and args.package is None
            and args.files is None
        ):
            print(
                "OK: Syntax gate passed on 0 .lean file(s) "
                "(zero axiom/sorry/admit keywords, zero vacuous ': True' theorems)."
            )
            return 0
        print("::error::No .lean files selected for soundness audit.", file=sys.stderr)
        return 1

    missing = [p for p in target_files if not p.exists()]
    if missing:
        for p in missing:
            print(f"::error::Missing Lean file: {p}", file=sys.stderr)
        return 1

    syntax_errors = scan_files_for_unsound_syntax(
        target_files,
        root,
        forbid_hash_commands=args.forbid_hash_commands,
    )
    if syntax_errors:
        print("ERROR: Lean soundness syntax gate failed:", file=sys.stderr)
        for err in syntax_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(
        f"OK: Syntax gate passed on {len(target_files)} .lean file(s) "
        "(zero axiom/sorry/admit keywords, zero vacuous ': True' theorems)."
    )

    if args.keywords_only:
        return 0

    if pkg_dir is None:
        print(
            "::error::Kernel axiom audit requires --package <lake_pkg_dir> (or pass --keywords-only).",
            file=sys.stderr,
        )
        return 1

    kernel_errors, summary = audit_kernel_axioms(
        pkg_dir,
        target_files,
        root=root,
        allowed_axioms=resolved_allowed_axioms,
    )
    if kernel_errors:
        print("ERROR: Lean kernel axiom audit failed:", file=sys.stderr)
        for err in kernel_errors:
            print(f"::error::{err}", file=sys.stderr)
        return 1

    print(f"OK: Kernel axiom audit passed ({summary}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
