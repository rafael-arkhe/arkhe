#!/usr/bin/env python3
"""Testes de remoção e falsificação do gate fail-closed do Reality Compiler (`RC-AC21`)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_reality_compiler_gate as rc_gate  # noqa: E402

VALID_DIGEST = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"


def _build_complete_verified_evidence() -> dict[str, Any]:
    """Constrói um payload de evidência completo em `VERIFIED_IN_SCOPE` para testes de mutação."""
    return {
        "schema_version": rc_gate.SCHEMA_VERSION,
        "subsystems": {
            spec.subsystem_id: rc_gate.MaturityStatus.VERIFIED_IN_SCOPE.value
            for spec in rc_gate.SUBSYSTEM_MANIFEST
        },
        "invariants": {
            inv.invariant_id: {
                "status": rc_gate.MaturityStatus.VERIFIED_IN_SCOPE.value,
                "positive_evidence": [f"{inv.test_id}:positive:conformidade verificada em escopo"],
                "negative_evidence": [
                    f"{inv.test_id}:negative:ataque adversarial rejeitado fail-closed"
                ],
            }
            for inv in rc_gate.INVARIANT_MANIFEST
        },
        "tests": {
            t.test_id: rc_gate.MaturityStatus.VERIFIED_IN_SCOPE.value for t in rc_gate.TEST_MANIFEST
        },
        "acceptance_criteria": {
            ac.criterion_id: rc_gate.MaturityStatus.VERIFIED_IN_SCOPE.value
            for ac in rc_gate.ACCEPTANCE_CRITERIA_MANIFEST
        },
        "external_independent_review": {
            "status": rc_gate.MaturityStatus.VERIFIED_IN_SCOPE.value,
            "reviewer_id": "independent-external-auditor-01",
            "generator_id": "reality-compiler-engine-v0.1",
            "artifact_digest": VALID_DIGEST,
            "summary": "Revisão externa independente concluída em escopo declarado.",
        },
        "rc_ac21_claims": [
            {
                "claim_id": "claim-compilation-formal",
                "proof_kind": rc_gate.RC_AC21_FORMAL_PROOF_LABEL,
                "claimed_validity": rc_gate.RC_AC21_FORMAL_PROOF_LABEL,
                "provenance": rc_gate.AcalProvenance.IN_MEMORY_SIMULATION.value,
                "tau_status": rc_gate.AcalTauLabel.DERIVADO.value,
                "attestation_digest": None,
                "lesion_mode": rc_gate.AcalLesionMode.NONE.value,
            },
            {
                "claim_id": "claim-empirical-attested",
                "proof_kind": "EMPIRICAL_OBSERVATION_EVIDENCE",
                "claimed_validity": rc_gate.RC_AC21_EMPIRICAL_VALIDITY_LABEL,
                "provenance": rc_gate.AcalProvenance.HARDWARE_ATTESTED.value,
                "tau_status": rc_gate.AcalTauLabel.CONFIRMADO.value,
                "attestation_digest": VALID_DIGEST,
                "lesion_mode": rc_gate.AcalLesionMode.NONE.value,
            },
        ],
    }


def test_manifest_counts_and_maturity_distinction() -> None:
    """Garante 12 subsistemas, 16 invariantes, 16 testes, 25 critérios e estados distintos."""
    manifest = rc_gate.get_normative_manifest()
    assert manifest["counts"] == {
        "subsystems": 12,
        "invariants": 16,
        "tests": 16,
        "acceptance_criteria": 25,
    }
    assert [s["id"] for s in manifest["subsystems"]] == [f"RC-M{i:02d}" for i in range(1, 13)]
    assert [inv["id"] for inv in manifest["invariants"]] == [f"RC-I{i:02d}" for i in range(1, 17)]
    assert [t["id"] for t in manifest["tests"]] == [f"RC-T{i:03d}" for i in range(1, 17)]
    assert [ac["id"] for ac in manifest["acceptance_criteria"]] == [
        f"RC-AC{i:02d}" for i in range(1, 26)
    ]

    assert manifest["maturity_levels"] == [
        "SPECIFICATION_READY",
        "IMPLEMENTED",
        "TESTED",
        "VERIFIED_IN_SCOPE",
    ]
    assert "SPECIFICATION_READY != IMPLEMENTED" in manifest["maturity_non_equivalence_rules"]
    assert "TESTED != VERIFIED_IN_SCOPE" in manifest["maturity_non_equivalence_rules"]

    # Baseline sem evidência externa permanece SPECIFICATION_READY e FREEZE_NOT_AUTHORIZED.
    baseline = rc_gate.evaluate_reality_compiler_gate()
    assert baseline["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert baseline["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"
    assert baseline["counts"]["verified_in_scope"] == {
        "subsystems": 0,
        "invariants": 0,
        "tests": 0,
        "acceptance_criteria": 0,
    }


def test_freeze_remains_not_authorized_on_missing_invariant_or_external_review() -> None:
    """Trava FREEZE_NOT_AUTHORIZED se faltar invariante, evidência pos/neg ou revisão externa."""
    complete = _build_complete_verified_evidence()
    ok_report = rc_gate.evaluate_reality_compiler_gate(complete)
    assert ok_report["freeze_status"] == rc_gate.FREEZE_AUTHORIZED
    assert ok_report["blocking_reasons"] == []

    # 1. Remoção de um invariante (RC-I04) mantém FREEZE_NOT_AUTHORIZED.
    missing_inv = copy.deepcopy(complete)
    del missing_inv["invariants"]["RC-I04"]
    rep_missing_inv = rc_gate.evaluate_reality_compiler_gate(missing_inv)
    assert rep_missing_inv["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any("RC-I04" in reason for reason in rep_missing_inv["blocking_reasons"])

    # 2. Invariante sem evidência negativa (mesmo declarando VERIFIED_IN_SCOPE) bloqueia freeze.
    missing_neg = copy.deepcopy(complete)
    missing_neg["invariants"]["RC-I10"]["negative_evidence"] = []
    rep_missing_neg = rc_gate.evaluate_reality_compiler_gate(missing_neg)
    assert rep_missing_neg["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any(
        "RC-I10" in reason and "negativa" in reason
        for reason in rep_missing_neg["blocking_reasons"]
    )

    # 3. Invariante sem evidência positiva bloqueia freeze.
    missing_pos = copy.deepcopy(complete)
    missing_pos["invariants"]["RC-I01"]["positive_evidence"] = []
    rep_missing_pos = rc_gate.evaluate_reality_compiler_gate(missing_pos)
    assert rep_missing_pos["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any(
        "RC-I01" in reason and "positiva" in reason
        for reason in rep_missing_pos["blocking_reasons"]
    )

    # 4. Critério apenas em TESTED ou IMPLEMENTED (não VERIFIED_IN_SCOPE) bloqueia freeze.
    only_tested = copy.deepcopy(complete)
    only_tested["acceptance_criteria"]["RC-AC21"] = rc_gate.MaturityStatus.TESTED.value
    rep_only_tested = rc_gate.evaluate_reality_compiler_gate(only_tested)
    assert rep_only_tested["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any("RC-AC21" in reason for reason in rep_only_tested["blocking_reasons"])

    # 5. Revisão externa ausente ou pendente bloqueia freeze.
    missing_review = copy.deepcopy(complete)
    del missing_review["external_independent_review"]
    rep_missing_review = rc_gate.evaluate_reality_compiler_gate(missing_review)
    assert rep_missing_review["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any(
        "revisão externa" in reason.lower() for reason in rep_missing_review["blocking_reasons"]
    )

    # 6. Revisão circular (reviewer_id == generator_id) viola RC-I09 e bloqueia freeze.
    circular_review = copy.deepcopy(complete)
    circular_review["external_independent_review"]["reviewer_id"] = circular_review[
        "external_independent_review"
    ]["generator_id"]
    rep_circular = rc_gate.evaluate_reality_compiler_gate(circular_review)
    assert rep_circular["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any("circular" in reason.lower() for reason in rep_circular["blocking_reasons"])


def test_rc_ac21_rejects_conflating_formal_proof_with_empirical_validity() -> None:
    """Rejeita fail-closed qualquer tentativa de tratar prova formal como validade empírica (RC-AC21)."""
    # Tentativa direta de promover FORMAL_SOFTWARE_PROOF_ONLY -> EMPIRICAL_VALIDITY.
    conflated = rc_gate.validate_rc_ac21_claim(
        proof_kind=rc_gate.RC_AC21_FORMAL_PROOF_LABEL,
        claimed_validity=rc_gate.RC_AC21_EMPIRICAL_VALIDITY_LABEL,
        provenance=rc_gate.AcalProvenance.HARDWARE_ATTESTED.value,
        tau_status=rc_gate.AcalTauLabel.CONFIRMADO.value,
        attestation_digest=VALID_DIGEST,
        lesion_mode=rc_gate.AcalLesionMode.NONE.value,
    )
    assert conflated["ok"] is False
    assert conflated["verdict"] == rc_gate.ERR_RC_AC21_CONFLATION
    assert conflated["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"
    assert conflated["empirical_validity_authorized"] is False

    # Mesmo com EMPIRICAL_OBSERVATION_EVIDENCE, in_memory_simulation não autoriza CONFIRMADO/EMPIRICAL_VALIDITY.
    in_mem_empirical = rc_gate.validate_rc_ac21_claim(
        proof_kind="EMPIRICAL_OBSERVATION_EVIDENCE",
        claimed_validity=rc_gate.RC_AC21_EMPIRICAL_VALIDITY_LABEL,
        provenance=rc_gate.AcalProvenance.IN_MEMORY_SIMULATION.value,
        tau_status=rc_gate.AcalTauLabel.CONFIRMADO.value,
        attestation_digest=None,
        lesion_mode=rc_gate.AcalLesionMode.NONE.value,
    )
    assert in_mem_empirical["ok"] is False
    assert in_mem_empirical["verdict"] == rc_gate.AcalVerdict.ERR_IN_MEMORY_DISALLOWS_TAU.value

    # Lesão ACAL ativa bloqueia acoplamento fail-closed mesmo com hardware_attested válido.
    lesioned = rc_gate.validate_rc_ac21_claim(
        proof_kind="EMPIRICAL_OBSERVATION_EVIDENCE",
        claimed_validity=rc_gate.RC_AC21_EMPIRICAL_VALIDITY_LABEL,
        provenance=rc_gate.AcalProvenance.HARDWARE_ATTESTED.value,
        tau_status=rc_gate.AcalTauLabel.CONFIRMADO.value,
        attestation_digest=VALID_DIGEST,
        lesion_mode=rc_gate.AcalLesionMode.METACOGNITION.value,
    )
    assert lesioned["ok"] is False
    assert lesioned["verdict"] == rc_gate.AcalVerdict.ERR_LESION_ACTIVE.value

    # No gate completo, uma reivindicação conflitada derruba o freeze para FREEZE_NOT_AUTHORIZED.
    evidence = _build_complete_verified_evidence()
    evidence["rc_ac21_claims"].append(
        {
            "claim_id": "claim-illegal-promotion",
            "proof_kind": rc_gate.RC_AC21_FORMAL_PROOF_LABEL,
            "claimed_validity": rc_gate.RC_AC21_EMPIRICAL_VALIDITY_LABEL,
            "provenance": rc_gate.AcalProvenance.HARDWARE_ATTESTED.value,
            "tau_status": rc_gate.AcalTauLabel.CONFIRMADO.value,
            "attestation_digest": VALID_DIGEST,
            "lesion_mode": rc_gate.AcalLesionMode.NONE.value,
        }
    )
    report = rc_gate.evaluate_reality_compiler_gate(evidence)
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert len(report["rc_ac21_violations"]) == 1
    assert report["rc_ac21_violations"][0]["verdict"] == rc_gate.ERR_RC_AC21_CONFLATION


def test_acal_epistemic_parity_vectors_match_lean_contract() -> None:
    """Verifica paridade 1:1 dos vetores estruturais exportados com `lean-llm-agi/acal_epistemic_vectors.json`."""
    payload = rc_gate.build_rc_ac21_parity_vectors()
    assert payload["schema_version"] == rc_gate.PARITY_VECTORS_SCHEMA_VERSION
    assert payload["acal_epistemic_source"] == "lean-llm-agi/AcalEpistemic.lean"
    assert payload["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"
    assert payload["acal_lean_parity_verified"] is True
    assert payload["acal_lean_vector_count"] == 175
    assert len(payload["acal_epistemic_vectors"]) == 175
    assert len(payload["rc_ac21_separation_vectors"]) >= 4

    # Todos os vetores de prova formal devem explicitar empirical_validity_authorized == False.
    formal_only_vectors = [
        v
        for v in payload["rc_ac21_separation_vectors"]
        if v["proof_kind"] == rc_gate.RC_AC21_FORMAL_PROOF_LABEL
    ]
    assert formal_only_vectors
    for vec in formal_only_vectors:
        assert vec["empirical_validity_authorized"] is False
        assert vec["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"


def test_cli_json_and_strict_freeze_flags(tmp_path: Path) -> None:
    """Valida execução CLI `--json`, `--export-vectors` e `--require-freeze-authorized`."""
    script_path = REPO_ROOT / "scripts" / "check_reality_compiler_gate.py"
    export_path = tmp_path / "rc_ac21_vectors.json"

    proc = subprocess.run(
        [
            sys.executable,
            str(script_path),
            "--json",
            "--export-vectors",
            str(export_path),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads(proc.stdout)
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["counts"]["subsystems"] == 12
    assert report["counts"]["invariants"] == 16
    assert report["counts"]["tests"] == 16
    assert report["counts"]["acceptance_criteria"] == 25
    assert report["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"

    exported = json.loads(export_path.read_text(encoding="utf-8"))
    assert exported["acal_lean_parity_verified"] is True
    assert exported["acal_lean_vector_count"] == 175

    strict_proc = subprocess.run(
        [sys.executable, str(script_path), "--json", "--require-freeze-authorized"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert strict_proc.returncode == 2


def test_strict_json_rejects_nan_and_duplicate_keys() -> None:
    """Garante comportamento fail-closed (AACA/F0.1) em JSON malformado ou com chaves desconhecidas."""
    with pytest.raises(ValueError, match="constante JSON não-finita"):
        rc_gate.load_strict_json('{"x": NaN}')

    with pytest.raises(ValueError, match="chave JSON duplicada"):
        rc_gate.load_strict_json('{"a": 1, "a": 2}')

    with pytest.raises(ValueError, match="chaves desconhecidas"):
        rc_gate.evaluate_reality_compiler_gate({"unexpected_key": True})
