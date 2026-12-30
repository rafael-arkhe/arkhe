"""Testes de contrato e regressão para QuantumResilienceValidatorV3 (síntese v-chain)."""

from __future__ import annotations

import importlib
import json
import sys
import warnings
from pathlib import Path

import pytest
from qiskit import QuantumCircuit
from qiskit.quantum_info import Statevector
from qiskit_aer import AerSimulator

_PACKAGE_DIR = Path(__file__).resolve().parents[1]
_MONOREPO_DIR = Path(__file__).resolve().parents[3]
_SRC_DIR = _PACKAGE_DIR / "src"
_GROVER_SRC_DIR = _MONOREPO_DIR / "packages" / "arkhe-grover" / "src"
for _path in (_SRC_DIR, _GROVER_SRC_DIR, _MONOREPO_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from arkhe_quantum_validator.validator_v3 import (  # noqa: E402
    QuantumResilienceValidatorV3,
    assert_non_authority_envelope,
    build_depolarizing_readout_noise_model,
    build_quantum_execution_envelope,
)


def _vector_from_bitstring(bitstring: str) -> list[float]:
    return [0.9 if bit == "1" else 0.1 for bit in bitstring]


def test_ancilla_decomposition_arbitrary_target() -> None:
    """Teste consumidor: use_ancilla=True sintetiza v-chain para qualquer target arbitrário."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    targets = ["101010", "000000", "111111", "011001"]
    hashes: dict[str, str] = {}

    for expected in targets:
        result = validator.validate(
            latent_vector=_vector_from_bitstring(expected),
            shots=2048,
            iters=6,
            seed=42,
        )
        assert result["marked_state"] == expected
        assert result["decomposition"] == "ancilla"
        assert result["fidelity"] > 0.9, (
            f"Fidelidade insuficiente para alvo {expected}: {result['fidelity']}"
        )
        assert result["is_resilient"] is True
        hashes[expected] = result["circuit_hash"]

    # Alvos distintos devem produzir circuitos e hashes distintos (sem QASM estático).
    assert len(set(hashes.values())) == len(targets)

    # Também deve aceitar target arbitrário diretamente por bitstring (incluindo n != 6).
    direct = validator.validate(target="1010", shots=2048, iters=3, seed=42)
    assert direct["marked_state"] == "1010"
    assert direct["decomposition"] == "ancilla"
    assert direct["fidelity"] > 0.9
    assert direct["is_resilient"] is True


def test_qiskit_decomposition_arbitrary_target() -> None:
    """Opção 1: use_ancilla=False propaga marked=target para alvos arbitrários."""
    validator = QuantumResilienceValidatorV3(use_ancilla=False)

    for expected in ("101010", "001100"):
        result = validator.validate(
            latent_vector=_vector_from_bitstring(expected),
            shots=2048,
            iters=6,
            seed=42,
        )
        assert result["marked_state"] == expected
        assert result["decomposition"] == "qiskit"
        assert result["fidelity"] > 0.9
        assert result["is_resilient"] is True


def test_validate_custom_latent_vector_and_determinism() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=False)
    latent_vector = [1, 0, 1, 0, 1, 0]

    first = validator.validate(latent_vector=latent_vector, shots=2048, iters=6, seed=42)
    second = validator.validate(latent_vector=latent_vector, shots=2048, iters=6, seed=42)

    assert first["marked_state"] == "101010"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second


def test_validate_ancilla_default_target_succeeds() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    first = validator.validate(shots=2048, seed=42)
    second = validator.validate(latent_vector=[0, 1, 1, 0, 0, 1], shots=2048, seed=42)

    assert first["marked_state"] == "011001"
    assert first["decomposition"] == "ancilla"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second


def test_validate_deterministic_with_seed() -> None:
    """Opção 1: mesma seed produz fidelidade e circuit_hash idênticos nos dois modos."""
    latent = _vector_from_bitstring("101101")
    for use_ancilla in (False, True):
        validator = QuantumResilienceValidatorV3(use_ancilla=use_ancilla)
        r1 = validator.validate(latent_vector=latent, shots=1024, iters=6, seed=1337)
        r2 = validator.validate(latent_vector=latent, shots=1024, iters=6, seed=1337)
        assert r1["marked_state"] == "101101"
        assert r1["fidelity"] == r2["fidelity"]
        assert r1["circuit_hash"] == r2["circuit_hash"]
        assert r1["counts_total"] == r2["counts_total"]


def test_vchain_ancilla_circuit_structure_and_uncomputation() -> None:
    """Decomposição v-chain usa n + max(0, n - 3) qubits, portas ccx e descomputa ancillas."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    qc6, n6, marked6 = validator._build_vchain_ancilla_circuit(marked="101010", iters=6)
    assert n6 == 6
    assert marked6 == "101010"
    assert qc6.num_qubits == 9  # 6 dados + 3 ancillas
    assert qc6.num_clbits == 6
    assert qc6.count_ops().get("ccx", 0) == 6 * 2 * 7  # 6 iters * (oráculo + difusor) * 7 ccx

    # Verifica em 4 qubits (1 ancilla) que o qubit ancilla retorna ao estado |0>.
    qc4, n4, marked4 = validator._build_vchain_ancilla_circuit(marked="1010", iters=3)
    assert n4 == 4
    assert marked4 == "1010"
    assert qc4.num_qubits == 5  # 4 dados + 1 ancilla
    qc4_no_meas = qc4.remove_final_measurements(inplace=False)
    sv = Statevector.from_instruction(qc4_no_meas)
    ancilla_probs = sv.probabilities_dict(qargs=[4])
    assert ancilla_probs.get("0", 0.0) == pytest.approx(1.0, abs=1e-12)


def test_validate_rejects_invalid_inputs_fail_closed() -> None:
    """Entradas inválidas devem falhar de forma fechada com ValueError."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    with pytest.raises(ValueError):
        validator.validate(target="01201")
    with pytest.raises(ValueError):
        validator.validate(target="1")
    with pytest.raises(ValueError):
        validator.validate(latent_vector=[0.9], shots=128, iters=1)
    with pytest.raises(ValueError):
        validator.validate(
            latent_vector=_vector_from_bitstring("011001"),
            target="011001",
        )
    with pytest.raises(ValueError):
        validator.validate(target="011001", shots=0)
    with pytest.raises(ValueError):
        validator.validate(target="011001", iters=0)


def test_grover_corrected_import_has_no_side_effects_and_is_deterministic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Importar grover_corrected não grava .qasm no cwd; run_grover(seed=42) é determinístico."""
    monkeypatch.chdir(tmp_path)
    sys.modules.pop("grover_corrected", None)

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        grover_corrected = importlib.import_module("grover_corrected")

    assert list(tmp_path.iterdir()) == [], (
        "Importar grover_corrected não deve criar arquivos no diretório de trabalho."
    )
    assert hasattr(grover_corrected, "run_grover")

    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        first = grover_corrected.run_grover(seed=42)
        second = grover_corrected.run_grover(seed=42)

    assert list(tmp_path.iterdir()) == [], (
        "run_grover(write_qasm_path=None) não deve gravar arquivo .qasm."
    )
    assert first["marked"] == "011001"
    assert first["marked_count"] > first["shots"] * 0.9
    assert first["counts"] == second["counts"]
    assert first["marked_count"] == second["marked_count"]
    assert first["qasm"] == second["qasm"]

    out_qasm = tmp_path / "grover_explicit.qasm"
    written = grover_corrected.run_grover(seed=42, write_qasm_path=out_qasm)
    assert out_qasm.is_file()
    assert "OPENQASM 2.0;" in out_qasm.read_text(encoding="utf-8")
    assert written["counts"] == first["counts"]


def test_validator_v3_zero_qiskit_deprecation_warnings() -> None:
    """QuantumResilienceValidatorV3 não deve emitir DeprecationWarning nem manter script_path morto."""
    for use_ancilla in (False, True):
        validator = QuantumResilienceValidatorV3(use_ancilla=use_ancilla)
        assert not hasattr(validator, "script_path")
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            result = validator.validate(target="011001", shots=1024, iters=6, seed=42)
        assert result["marked_state"] == "011001"
        assert result["fidelity"] > 0.9
        assert result["is_resilient"] is True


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


def test_validator_v3_envelope_contract_fail_closed() -> None:
    """Contrato fail-closed bloqueia authority_eligible=True, regimes inválidos e ruído incoerente."""
    valid = build_quantum_execution_envelope(
        execution_regime="ideal_simulator",
        backend="aer_simulator",
        seed=42,
        shots=1024,
        noise_model="none",
    )
    assert valid["authority_eligible"] is False
    assert "qiskit==" in valid["sdk_version"]
    assert "qiskit-aer==" in valid["sdk_version"]

    with pytest.raises(ValueError, match="authority_eligible"):
        assert_non_authority_envelope({**valid, "authority_eligible": True})
    with pytest.raises(ValueError, match="authority_eligible"):
        build_quantum_execution_envelope(
            execution_regime="noisy_simulator",
            backend="aer_simulator",
            noise_model="depolarizing_readout",
            authority_eligible=True,
        )
    with pytest.raises(ValueError, match="execution_regime"):
        assert_non_authority_envelope({**valid, "execution_regime": "unknown_regime"})
    with pytest.raises(ValueError, match="noise_model"):
        assert_non_authority_envelope({**valid, "noise_model": "depolarizing"})
    with pytest.raises(ValueError, match="noise_model"):
        assert_non_authority_envelope(
            {**valid, "execution_regime": "noisy_simulator", "noise_model": "none"}
        )


def test_validator_v3_distinguishes_ideal_vs_noisy_regime_and_blocks_authority() -> None:
    """Teste consumidor: distingue regime ideal vs ruidoso sob NoiseModel e bloqueia autoridade."""
    validator = QuantumResilienceValidatorV3(use_ancilla=True)
    assert not hasattr(validator, "script_path")

    ideal = validator.validate(target="1010", shots=2048, iters=3, seed=42)
    assert "execution_envelope" in ideal
    ideal_env = assert_non_authority_envelope(ideal["execution_envelope"])
    assert ideal_env["execution_regime"] == "ideal_simulator"
    assert ideal_env["backend"] == "aer_simulator"
    assert "qiskit==" in ideal_env["sdk_version"]
    assert ideal_env["seed"] == 42
    assert ideal_env["shots"] == 2048
    assert ideal_env["noise_model"] == "none"
    assert ideal_env["authority_eligible"] is False
    assert ideal["resilience_regime"] == "ideal_simulator"
    assert ideal["ideal_resilient"] is True
    assert ideal["noisy_resilient"] is False
    assert ideal["qpu_resilient"] is False
    assert ideal["is_resilient"] is True

    noise_model, noise_label = build_depolarizing_readout_noise_model(
        depolarizing_1q=0.01,
        depolarizing_2q=0.05,
        depolarizing_3q=0.08,
        readout_error=0.05,
    )
    noisy = validator.validate(
        target="1010",
        shots=2048,
        iters=3,
        seed=42,
        noise_model=noise_model,
        noise_model_name=noise_label,
        calibration_timestamp="2026-12-29T00:00:00Z",
    )
    assert "execution_envelope" in noisy
    noisy_env = assert_non_authority_envelope(noisy["execution_envelope"])
    assert noisy_env["execution_regime"] == "noisy_simulator"
    assert noisy_env["backend"] == "aer_simulator"
    assert noisy_env["seed"] == 42
    assert noisy_env["shots"] == 2048
    assert noisy_env["noise_model"] == noise_label
    assert noisy_env["authority_eligible"] is False
    assert noisy["resilience_regime"] == "noisy_simulator"
    assert noisy["ideal_resilient"] is False
    assert noisy["qpu_resilient"] is False
    assert noisy["fidelity"] < ideal["fidelity"]
    assert noisy["noisy_resilient"] is False
    assert noisy["is_resilient"] is False

    # Tentativa de elevar authority_eligible ou passar noise_model inválido falha com ValueError.
    with pytest.raises(ValueError, match="authority_eligible"):
        assert_non_authority_envelope({**noisy_env, "authority_eligible": True})
    with pytest.raises(ValueError):
        validator.validate(target="1010", shots=256, iters=2, noise_model="not_a_noise_model")  # type: ignore[arg-type]


def test_validate_emits_quantum_execution_envelope_ideal_and_noisy() -> None:
    """Teste consumidor: validate() emite envelope versionado com authority_eligible=False."""
    from qiskit_aer.noise import NoiseModel, depolarizing_error

    from arkhe_quantum_validator.validator_v3 import validate_quantum_execution_envelope

    validator = QuantumResilienceValidatorV3(use_ancilla=False)
    ideal = validator.validate(target="011001", shots=1024, iters=6, seed=42)
    assert ideal["execution_regime"] == "local_aer_ideal"
    assert ideal["authority_eligible"] is False
    assert isinstance(ideal["sdk_version"], str) and ideal["sdk_version"].startswith("qiskit==")
    env_ideal = ideal["quantum_execution_envelope"]
    validate_quantum_execution_envelope(env_ideal)
    assert env_ideal["execution_regime"] == "local_aer_ideal"
    assert env_ideal["noise_model_applied"] is False
    assert env_ideal["authority_eligible"] is False
    assert env_ideal["circuit_ir_format"] == "openqasm3"
    assert len(env_ideal["circuit_hash"]) == 64

    noise_model = NoiseModel()
    noise_model.add_all_qubit_quantum_error(depolarizing_error(0.01, 1), ["h", "x", "rz", "p"])
    noisy = validator.validate(
        target="011001",
        shots=1024,
        iters=6,
        seed=42,
        noise_model=noise_model,
        calibration_timestamp="2026-12-29T00:00:00Z",
    )
    assert noisy["execution_regime"] == "local_aer_noisy"
    assert noisy["authority_eligible"] is False
    env_noisy = noisy["quantum_execution_envelope"]
    validate_quantum_execution_envelope(env_noisy)
    assert env_noisy["noise_model_applied"] is True
    assert env_noisy["calibration_timestamp"] == "2026-12-29T00:00:00Z"


def test_envelope_validator_rejects_missing_regime_or_authority_true_fail_closed() -> None:
    """Guardrail mecânico: envelopes sem execution_regime ou com authority_eligible=True falham fechado."""
    from arkhe_quantum_validator.validator_v3 import validate_quantum_execution_envelope

    validator = QuantumResilienceValidatorV3(use_ancilla=False)
    valid_env = validator.validate(target="011001", shots=512, iters=6, seed=42)[
        "quantum_execution_envelope"
    ]

    missing_regime = dict(valid_env)
    del missing_regime["execution_regime"]
    with pytest.raises(ValueError):
        validate_quantum_execution_envelope(missing_regime)

    invalid_regime = dict(valid_env)
    invalid_regime["execution_regime"] = "unverified_simulator"
    with pytest.raises(ValueError):
        validate_quantum_execution_envelope(invalid_regime)

    authority_true = dict(valid_env)
    authority_true["authority_eligible"] = True
    with pytest.raises(ValueError):
        validate_quantum_execution_envelope(authority_true)
