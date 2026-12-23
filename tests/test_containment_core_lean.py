"""Testes consumidores para a formalização Lean 4 de `admit`, `resume` e `decide`.

Valida que `lean-llm-agi/ContainmentCore.lean`:
1. Está registrado em `lean-llm-agi/lakefile.toml` e coberto pela matriz de CI;
2. Passa no portão de auditoria estática (0 `sorry`, 0 `axiom`, 0 `admit` tático);
3. Expõe as operações canônicas (`admitIntent`, `resume`, `decide`) e todas as
   testemunhas fechadas de não-vacuidade e contraexemplos adversariais;
4. Falha em mutações que removam operações/testemunhas ou enfraqueçam o
   comportamento fail-closed;
5. Compila no kernel Lean 4 sem axiomas customizados (`#print axioms`).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_lean_soundness  # noqa: E402
import verify_lake_module_coverage  # noqa: E402

CONTAINMENT_LEAN = ROOT / "lean-llm-agi" / "ContainmentCore.lean"
LAKEFILE_TOML = ROOT / "lean-llm-agi" / "lakefile.toml"
AUDIT_SCRIPT = SCRIPTS_DIR / "audit_lean_soundness.py"
COVERAGE_SCRIPT = SCRIPTS_DIR / "check_lean_ci_coverage.py"
LAKE_COVERAGE_SCRIPT = SCRIPTS_DIR / "verify_lake_module_coverage.py"
HAS_LEAN = verify_lake_module_coverage.find_lean_binary() is not None

REQUIRED_OPERATIONS = (
    "admitIntent",
    "resume",
    "decide",
)

REQUIRED_THEOREMS = (
    "decide_allow_iff",
    "decide_kill_switch_denies",
    "decide_violated_denies",
    "decide_indeterminate_never_allow",
    "admitIntent_deterministic",
    "admitIntent_admitted_implies_preconditions",
    "admitIntent_admitted_preserves_invariants",
    "admitIntent_duplicate_rejected",
    "admitIntent_after_admitted_is_rejected",
    "admitIntent_epoch_regression_rejected",
    "admitIntent_capacity_exceeded_rejected",
    "resume_resumed_implies_preconditions",
    "resume_preserves_idempotency",
    "resume_enforces_epoch_and_ttl_freshness",
    "resume_integrity_mismatch_halted",
    "resume_envelope_drift_halted",
    "resume_stale_epoch_halted",
    "resume_expired_ttl_halted",
)

REQUIRED_ANTI_VACUITY_WITNESSES = (
    "containment_decide_allow_witness",
    "containment_decide_indeterminate_counterexample",
    "containment_decide_kill_switch_counterexample",
    "containment_admit_valid_witness",
    "containment_admit_duplicate_counterexample",
    "containment_admit_out_of_envelope_counterexample",
    "containment_resume_valid_witness",
    "containment_resume_expired_ttl_counterexample",
    "containment_resume_tampered_digest_counterexample",
)

ALLOWED_KERNEL_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def _run(
    cmd: list[str], cwd: Path = ROOT, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def _validate_containment_contract(source: str) -> list[str]:
    """Valida presença de operações, teoremas e testemunhas fechadas anti-vacuidade."""
    cleaned = audit_lean_soundness.strip_lean_comments_and_strings(source)
    errors: list[str] = []

    for op in REQUIRED_OPERATIONS:
        if not re.search(rf"^\s*def\s+{re.escape(op)}\b", cleaned, re.MULTILINE):
            errors.append(f"Operação canônica ausente: {op}")

    declared_theorems: dict[str, str] = {}
    for match in audit_lean_soundness.THEOREM_HEADER_RE.finditer(cleaned):
        name = match.group(1)
        sig = " ".join(match.group(2).split())
        declared_theorems[name] = sig
        declared_theorems.setdefault(name.rsplit(".", 1)[-1], sig)

    for thm in REQUIRED_THEOREMS:
        if thm not in declared_theorems:
            errors.append(f"Teorema de segurança ausente: {thm}")

    for witness in REQUIRED_ANTI_VACUITY_WITNESSES:
        if witness not in declared_theorems:
            errors.append(f"Testemunha anti-vacuidade ausente: {witness}")
            continue
        sig = declared_theorems[witness]
        if not sig.startswith(":"):
            errors.append(f"Testemunha anti-vacuidade '{witness}' não é fechada (possui binders)")
        elif audit_lean_soundness.CONTRADICTORY_WITNESS_PREFIX_RE.match(sig):
            errors.append(
                f"Testemunha anti-vacuidade '{witness}' assume hipótese contraditória False"
            )

    return errors


def test_containment_core_registered_in_lakefile_and_ci_coverage() -> None:
    assert CONTAINMENT_LEAN.exists(), f"Arquivo formal ausente: {CONTAINMENT_LEAN}"

    parsed = tomllib.loads(LAKEFILE_TOML.read_text(encoding="utf-8"))
    assert "ContainmentCore" in parsed.get("defaultTargets", [])
    lib_names = {entry.get("name") for entry in parsed.get("lean_lib", [])}
    assert "ContainmentCore" in lib_names

    cov = _run([sys.executable, str(COVERAGE_SCRIPT)])
    assert cov.returncode == 0, cov.stdout + cov.stderr

    if HAS_LEAN:
        mod_cov = _run([sys.executable, str(LAKE_COVERAGE_SCRIPT), "--package", "lean-llm-agi"])
        assert mod_cov.returncode == 0, mod_cov.stdout + mod_cov.stderr


def test_containment_core_passes_soundness_syntax_and_contract() -> None:
    proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ROOT),
            "--keywords-only",
            "--files",
            str(CONTAINMENT_LEAN),
        ]
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "OK: Syntax gate passed" in proc.stdout

    src = CONTAINMENT_LEAN.read_text(encoding="utf-8")
    errors = _validate_containment_contract(src)
    assert errors == [], f"Violações de contrato em ContainmentCore.lean: {errors}"


def test_consumer_contract_fails_if_operation_or_witness_removed() -> None:
    src = CONTAINMENT_LEAN.read_text(encoding="utf-8")

    for op in REQUIRED_OPERATIONS:
        mutated = re.sub(
            rf"^(\s*def\s+){re.escape(op)}\b",
            rf"\1removed_{op}",
            src,
            count=1,
            flags=re.MULTILINE,
        )
        assert mutated != src, f"Definição {op} não encontrada para mutação"
        errors = _validate_containment_contract(mutated)
        assert any(op in err for err in errors), f"Remoção de {op} não foi detectada"

    for witness in REQUIRED_ANTI_VACUITY_WITNESSES:
        mutated = re.sub(
            rf"\btheorem\s+{re.escape(witness)}\b",
            f"theorem removed_{witness}",
            src,
            count=1,
        )
        assert mutated != src, f"Testemunha {witness} não encontrada para mutação"
        errors = _validate_containment_contract(mutated)
        assert any(witness in err for err in errors), f"Remoção de {witness} não foi detectada"


@pytest.mark.skipif(not HAS_LEAN, reason="Toolchain Lean 4 não instalada neste ambiente")
def test_lean_kernel_builds_containment_core_with_zero_custom_axioms() -> None:
    pkg_dir = ROOT / "lean-llm-agi"
    build = _run(["lake", "build", "ContainmentCore"], cwd=pkg_dir)
    assert build.returncode == 0, build.stdout + build.stderr

    # Audita no kernel Lean que todas as declarações de ContainmentCore usam
    # apenas axiomas padrão (ou nenhum) e que todas as testemunhas existem.
    witness_checks = "\n".join(
        f"#print axioms Arkhe.ContainmentCore.{w}" for w in REQUIRED_ANTI_VACUITY_WITNESSES
    )
    theorem_checks = "\n".join(
        f"#print axioms Arkhe.ContainmentCore.{t}" for t in REQUIRED_THEOREMS
    )
    lean_input = f"import ContainmentCore\n{theorem_checks}\n{witness_checks}\n"

    proc = _run(["lake", "env", "lean", "--stdin"], cwd=pkg_dir, stdin_text=lean_input)
    assert proc.returncode == 0, proc.stdout + proc.stderr

    for line in proc.stdout.splitlines():
        if "depends on axioms:" in line:
            axioms_part = line.split("depends on axioms:", 1)[1].strip()
            axioms = {tok.strip(" []") for tok in axioms_part.split(",") if tok.strip(" []")}
            disallowed = axioms - ALLOWED_KERNEL_AXIOMS
            assert not disallowed, f"Axiomas não permitidos encontrados: {line}"


@pytest.mark.skipif(not HAS_LEAN, reason="Toolchain Lean 4 não instalada neste ambiente")
def test_lean_rejects_fail_open_mutation_in_decide(tmp_path: Path) -> None:
    lean_bin = verify_lake_module_coverage.find_lean_binary()
    assert lean_bin is not None
    src = CONTAINMENT_LEAN.read_text(encoding="utf-8")

    # Mutação adversarial: transformar `hold` em `allow` quando há sinal indeterminado.
    mutated = src.replace(
        "  else if ctx.hasIndeterminate then\n    .hold",
        "  else if ctx.hasIndeterminate then\n    .allow",
        1,
    )
    assert mutated != src
    mutated_file = tmp_path / "ContainmentCoreMutated.lean"
    mutated_file.write_text(mutated, encoding="utf-8")

    proc = _run([str(lean_bin), str(mutated_file)], cwd=ROOT / "lean-llm-agi")
    assert proc.returncode != 0, "Lean deveria rejeitar mutação fail-open em `decide`"
