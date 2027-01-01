#!/usr/bin/env python3
"""Testes unitários, de remoção e negativos fail-closed do gate e agregador do Reality Compiler (`RC-AC21`)."""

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


def _build_complete_verified_entries() -> dict[str, dict[str, object]]:
    """Constrói uma matriz com todos os 53 itens em VERIFIED_IN_SCOPE com evidência."""
    return {
        item_id: {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": [f"evidencia://verificacao/{item_id.lower()}"],
        }
        for item_id in rc_gate.ALL_CANONICAL_IDS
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


def test_canonical_catalog_covers_rc_m01_m12_i01_i16_ac01_ac25() -> None:
    expected_m = tuple(f"RC-M{idx:02d}" for idx in range(1, 13))
    expected_i = tuple(f"RC-I{idx:02d}" for idx in range(1, 17))
    expected_ac = tuple(f"RC-AC{idx:02d}" for idx in range(1, 26))

    assert rc_gate.SUBSYSTEM_IDS == expected_m
    assert rc_gate.INVARIANT_IDS == expected_i
    assert rc_gate.ACCEPTANCE_CRITERIA_IDS == expected_ac
    assert len(rc_gate.ALL_CANONICAL_IDS) == 53
    assert rc_gate.ALL_CANONICAL_IDS == expected_m + expected_i + expected_ac


def test_freeze_remains_not_authorized_on_incomplete_matrix() -> None:
    """Teste consumidor fail-closed: matriz incompleta nunca autoriza freeze."""
    partial_entries = {
        "RC-M01": {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": ["evidencia://verificacao/rc-m01"],
        },
        "RC-I01": {
            "status": "VERIFIED_IN_SCOPE",
            "evidence": ["evidencia://verificacao/rc-i01"],
        },
        "RC-AC01": {
            "status": "TESTED",
            "evidence": ["evidencia://teste/rc-ac01"],
        },
    }

    report = rc_gate.evaluate_reality_compiler_matrix(partial_entries)

    assert report["schema_version"] == rc_gate.GATE_REPORT_SCHEMA_VERSION
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["total_items"] == 53
    assert report["summary"]["verified_items"] == 2
    assert report["summary"]["missing_items"] == 50
    assert report["summary"]["unverified_items"] == 1
    assert "RC-AC01" in report["unverified_ids"]
    assert "RC-M02" in report["missing_ids"]
    assert "RC-I16" in report["missing_ids"]
    assert "RC-AC25" in report["missing_ids"]
    assert report["rc_ac21_vector_exporter"]["criterion"] == "RC-AC21"
    assert report["rc_ac21_vector_exporter"]["status"] == "ACTIVE"
    assert report["rc_ac21_vector_exporter"]["target"] == "lean-llm-agi/AcalEpistemic.lean"
    assert report["rc_ac21_vector_exporter"]["acal_lean_parity_verified"] is True
    assert report["rc_ac21_vector_exporter"]["acal_lean_vector_count"] == 175
    assert report["rc_ac21_vector_exporter"]["parity_verified"] is True
    assert any("matriz incompleta" in reason.lower() for reason in report["blocking_reasons"])


def test_empty_matrix_defaults_to_freeze_not_authorized() -> None:
    report = rc_gate.evaluate_reality_compiler_matrix(None)

    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["total_items"] == 53
    assert report["summary"]["missing_items"] == 53
    assert report["summary"]["verified_items"] == 0
    assert report["summary"]["categories"]["subsystems"] == {
        "total": 12,
        "verified": 0,
        "unverified": 0,
        "missing": 12,
    }
    assert report["summary"]["categories"]["invariants"] == {
        "total": 16,
        "verified": 0,
        "unverified": 0,
        "missing": 16,
    }
    assert report["summary"]["categories"]["acceptance_criteria"] == {
        "total": 25,
        "verified": 0,
        "unverified": 0,
        "missing": 25,
    }


def test_verified_without_evidence_does_not_count_as_verified() -> None:
    entries = _build_complete_verified_entries()
    entries["RC-I04"] = {"status": "VERIFIED_IN_SCOPE", "evidence": []}

    report = rc_gate.evaluate_reality_compiler_matrix(entries)

    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["matrix_complete"] is False
    assert report["summary"]["verified_items"] == 52
    assert "RC-I04" in report["unverified_ids"]
    assert any("RC-I04" in reason for reason in report["blocking_reasons"])


def test_complete_matrix_still_emits_freeze_not_authorized_without_external_review() -> None:
    """Modo agregador de matriz mantém FREEZE_NOT_AUTHORIZED sem revisão externa independente."""
    entries = _build_complete_verified_entries()

    report = rc_gate.evaluate_reality_compiler_matrix(entries)

    assert report["matrix_complete"] is True
    assert report["summary"]["verified_items"] == 53
    assert report["missing_ids"] == []
    assert report["unverified_ids"] == []
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert report["rc_ac21_vector_exporter"]["status"] == "ACTIVE"
    assert report["rc_ac21_vector_exporter"]["target"] == "lean-llm-agi/AcalEpistemic.lean"
    assert (
        report["rc_ac21_vector_exporter"]["schema_version"] == rc_gate.PARITY_VECTORS_SCHEMA_VERSION
    )
    assert report["rc_ac21_vector_exporter"]["parity_verified"] is True
    assert any("revisão externa" in reason.lower() for reason in report["blocking_reasons"])


def test_matrix_mode_runs_active_rc_ac21_parity_vectors(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: --matrix executa os 175 vetores Lean + 5 vetores RC-AC21."""
    assert rc_gate.RC_AC21_VECTOR_EXPORTER_STATUS == "ACTIVE"

    entries = _build_complete_verified_entries()
    report = rc_gate.evaluate_reality_compiler_matrix(entries)
    exporter = report["rc_ac21_vector_exporter"]

    assert rc_gate.RC_AC21_VECTOR_EXPORTER_REQUIRED_KEYS.issubset(exporter.keys())
    assert exporter["criterion"] == "RC-AC21"
    assert exporter["status"] == "ACTIVE"
    assert exporter["target"] == "lean-llm-agi/AcalEpistemic.lean"
    assert exporter["schema_version"] == rc_gate.PARITY_VECTORS_SCHEMA_VERSION
    assert exporter["rc_ac21_rule"] == "FORMAL_SOFTWARE_PROOF_ONLY != EMPIRICAL_VALIDITY"
    assert exporter["acal_lean_parity_verified"] is True
    assert exporter["acal_lean_vector_count"] == 175
    assert exporter["acal_lean_parity_mismatches"] == []
    assert exporter["rc_ac21_separation_vector_count"] == 5
    assert exporter["rc_ac21_separation_verified"] is True
    assert exporter["parity_verified"] is True
    assert report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED

    # Negativo fail-closed: ausência de vetores Lean derruba paridade RC-AC21 e bloqueia freeze.
    missing_vectors_path = tmp_path / "missing_acal_vectors.json"
    failed_report = rc_gate.evaluate_reality_compiler_matrix(
        entries, acal_vectors_path=missing_vectors_path
    )
    failed_exporter = failed_report["rc_ac21_vector_exporter"]
    assert failed_exporter["status"] == "ACTIVE"
    assert failed_exporter["schema_version"] == rc_gate.PARITY_VECTORS_SCHEMA_VERSION
    assert failed_exporter["acal_lean_parity_verified"] is False
    assert failed_exporter["acal_lean_vector_count"] == 0
    assert failed_exporter["parity_verified"] is False
    assert failed_report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any("RC-AC21" in reason for reason in failed_report["blocking_reasons"])

    # Negativo fail-closed: divergência em 1 vetor Lean derruba paridade RC-AC21.
    corrupted_vectors_path = tmp_path / "corrupted_acal_vectors.json"
    raw_vectors = json.loads(rc_gate.DEFAULT_ACAL_VECTORS_PATH.read_text(encoding="utf-8"))
    raw_vectors["vectors"][0]["expected_tau_ok"] = not raw_vectors["vectors"][0]["expected_tau_ok"]
    corrupted_vectors_path.write_text(json.dumps(raw_vectors), encoding="utf-8")

    corrupted_report = rc_gate.evaluate_reality_compiler_matrix(
        entries, acal_vectors_path=corrupted_vectors_path
    )
    corrupted_exporter = corrupted_report["rc_ac21_vector_exporter"]
    assert corrupted_exporter["acal_lean_parity_verified"] is False
    assert len(corrupted_exporter["acal_lean_parity_mismatches"]) >= 1
    assert corrupted_exporter["parity_verified"] is False
    assert corrupted_report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert any("RC-AC21" in reason for reason in corrupted_report["blocking_reasons"])

    # Validação CLI --matrix --json reporta exportador ACTIVE com 175+5 vetores verificados.
    matrix_file = tmp_path / "complete_matrix.json"
    matrix_file.write_text(
        json.dumps({"schema_version": rc_gate.MATRIX_INPUT_SCHEMA_VERSION, "items": entries}),
        encoding="utf-8",
    )
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "check_reality_compiler_gate.py"),
            "--matrix",
            str(matrix_file),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    cli_report = json.loads(proc.stdout)
    assert cli_report["freeze_status"] == rc_gate.FREEZE_NOT_AUTHORIZED
    assert cli_report["rc_ac21_vector_exporter"]["status"] == "ACTIVE"
    assert (
        cli_report["rc_ac21_vector_exporter"]["schema_version"]
        == rc_gate.PARITY_VECTORS_SCHEMA_VERSION
    )
    assert cli_report["rc_ac21_vector_exporter"]["acal_lean_vector_count"] == 175
    assert cli_report["rc_ac21_vector_exporter"]["rc_ac21_separation_vector_count"] == 5
    assert cli_report["rc_ac21_vector_exporter"]["parity_verified"] is True


def test_rejects_unknown_id_invalid_state_and_non_strict_json(tmp_path: Path) -> None:
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.evaluate_reality_compiler_matrix(
            {"RC-X99": {"status": "VERIFIED_IN_SCOPE", "evidence": ["evidencia://x"]}}
        )

    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.evaluate_reality_compiler_matrix(
            {"RC-M01": {"status": "FROZEN_MAGIC", "evidence": ["evidencia://x"]}}
        )

    nan_file = tmp_path / "nan.json"
    nan_file.write_text(
        '{"items": {"RC-M01": {"status": "TESTED", "notes": NaN}}}', encoding="utf-8"
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(nan_file)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text(
        '{"items": {"RC-M01": {"status": "TESTED"}, "RC-M01": {"status": "IMPLEMENTED"}}}',
        encoding="utf-8",
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(dup_file)

    extra_key_file = tmp_path / "extra.json"
    extra_key_file.write_text(
        json.dumps({"items": {"RC-M01": {"status": "TESTED", "unexpected": True}}}),
        encoding="utf-8",
    )
    with pytest.raises(rc_gate.RealityCompilerGateError, match="FAIL_CLOSED"):
        rc_gate.load_matrix_file(extra_key_file)


def test_cli_emits_freeze_not_authorized_and_writes_json_report(tmp_path: Path) -> None:
    matrix_path = tmp_path / "matrix.json"
    output_path = tmp_path / "report.json"
    matrix_path.write_text(
        json.dumps(
            {
                "schema_version": rc_gate.MATRIX_INPUT_SCHEMA_VERSION,
                "items": {
                    "RC-M01": {
                        "status": "SPECIFICATION_READY",
                        "evidence": ["docs/spec.md"],
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "check_reality_compiler_gate.py"),
            "--matrix",
            str(matrix_path),
            "--output",
            str(output_path),
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 1
    stdout_payload = json.loads(proc.stdout)
    file_payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert stdout_payload == file_payload
    assert stdout_payload["freeze_status"] == "FREEZE_NOT_AUTHORIZED"
    assert stdout_payload["summary"]["missing_items"] == 52
    assert stdout_payload["summary"]["unverified_items"] == 1


def test_attestation_digest_rejects_trailing_newline() -> None:
    """Rejeita fail-closed digests de atestação com '\\n' ou whitespace externo."""
    assert rc_gate.is_valid_attestation_digest("a" * 64) is True
    assert rc_gate.is_valid_attestation_digest("sha256:" + "a" * 64) is True
    assert rc_gate.is_valid_attestation_digest("blake3:" + "A" * 64) is True
    assert rc_gate.is_valid_attestation_digest("0x" + "1" * 64) is True

    malformed_digests = (
        "sha256:" + "a" * 64 + "\n",
        "a" * 64 + "\n",
        "\n" + "a" * 64,
        " " + "a" * 64,
        "a" * 64 + " ",
        "sha256: " + "a" * 64,
        "blake3:" + "a" * 64 + "\r\n",
        "0x" + "a" * 64 + "\n",
        "a" * 63 + "\n",
    )
    for bad_digest in malformed_digests:
        assert rc_gate.is_valid_attestation_digest(bad_digest) is False, (
            f"Digest malformado aceito indevidamente: {bad_digest!r}"
        )
