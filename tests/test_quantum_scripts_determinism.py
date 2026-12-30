"""Testes determinísticos e fail-closed para os scripts quânticos de referência em arkhe-monorepo/."""

from __future__ import annotations

import importlib
import json
import sys
import warnings
from pathlib import Path

import pytest
from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator

_MONOREPO_DIR = Path(__file__).resolve().parents[1] / "arkhe-monorepo"
if str(_MONOREPO_DIR) not in sys.path:
    sys.path.insert(0, str(_MONOREPO_DIR))


def test_circuit_513_stabilizers_eigenvalues(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """circuit_513_encoding não grava .qasm no import e prepara |0_L> / |1_L> exatos."""
    monkeypatch.chdir(tmp_path)
    sys.modules.pop("circuit_513_encoding", None)

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        circuit_513 = importlib.import_module("circuit_513_encoding")
        qc_zero = circuit_513.build_513_encoder()
        res_zero = circuit_513.verify_513_stabilizers(qc_zero)
        qc_one = circuit_513.build_513_logical_state(logical_bit=1)
        res_one = circuit_513.verify_513_stabilizers(qc_one)

    assert list(tmp_path.iterdir()) == [], (
        "Importar circuit_513_encoding não deve gravar .qasm no cwd."
    )
    assert all(entry["pass"] for entry in res_zero.values())
    assert all(
        abs(entry["expectation"] - 1.0) < 1e-8
        for label, entry in res_one.items()
        if label.startswith("g")
    )
    assert abs(res_one["Z_L"]["expectation"] + 1.0) < 1e-8
    assert abs(res_one["X_L"]["expectation"]) < 1e-8


def test_estimator_s2_brydges_elben_deterministic_with_seed() -> None:
    """estimator_s2_brydges_elben propaga seed_simulator/seed_transpiler e é determinístico."""
    import estimator_s2_brydges_elben as s2_est

    qc_bell = QuantumCircuit(2)
    qc_bell.h(0)
    qc_bell.cx(0, 1)

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        res1 = s2_est.estimate_purity_randomized_pauli(qc_bell, [0], 200, AerSimulator(), seed=42)
        res2 = s2_est.estimate_purity_randomized_pauli(qc_bell, [0], 200, AerSimulator(), seed=42)
        res_wrapper = s2_est.estimate_s2_v2_2(qc_bell, [0], 200, AerSimulator(), seed=42)

    assert res1 == res2 == res_wrapper
    assert 0.3 <= res1["purity_est"] <= 0.7
    assert 0.5 <= res1["S2_est"] <= 1.5


def test_emulator_s2_small_budget_smoke(tmp_path: Path) -> None:
    """emulator_s2_validation executa de forma determinística com orçamento reduzido (--n4 256)."""
    import emulator_s2_validation as emu

    report1_path = tmp_path / "report1.json"
    report2_path = tmp_path / "report2.json"

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        rc1 = emu.main(
            [
                "--n2",
                "128",
                "--n3",
                "128",
                "--n4",
                "256",
                "--n-boot",
                "10",
                "--seed",
                "42",
                "--json",
                str(report1_path),
            ]
        )
        rc2 = emu.main(
            [
                "--n2",
                "128",
                "--n3",
                "128",
                "--n4",
                "256",
                "--n-boot",
                "10",
                "--seed",
                "42",
                "--json",
                str(report2_path),
            ]
        )

    assert rc1 == 0
    assert rc2 == 0
    data1 = json.loads(report1_path.read_text(encoding="utf-8"))
    data2 = json.loads(report2_path.read_text(encoding="utf-8"))
    assert data1 == data2
    assert data1["all_ok"] is True
    assert [row["k"] for row in data1["rows"]] == [1, 2, 3, 4]
