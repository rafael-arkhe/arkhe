import sys
from pathlib import Path

import pytest

_SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from arkhe_quantum_validator.validator_v3 import QuantumResilienceValidatorV3  # noqa: E402


def test_validate_custom_latent_vector_and_determinism() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=False)
    latent_vector = [1, 0, 1, 0, 1, 0]

    first = validator.validate(latent_vector=latent_vector, shots=2048, iters=6, seed=42)
    second = validator.validate(latent_vector=latent_vector, shots=2048, iters=6, seed=42)

    assert first["marked_state"] == "101010"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second


def test_validate_ancilla_rejects_non_default_target() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    with pytest.raises(ValueError, match="011001"):
        validator.validate(latent_vector=[1, 0, 1, 0, 1, 0], shots=1024, seed=42)


def test_validate_ancilla_default_target_succeeds() -> None:
    validator = QuantumResilienceValidatorV3(use_ancilla=True)

    first = validator.validate(shots=2048, seed=42)
    second = validator.validate(latent_vector=[0, 1, 1, 0, 0, 1], shots=2048, seed=42)

    assert first["marked_state"] == "011001"
    assert first["decomposition"] == "ancilla"
    assert first["fidelity"] > 0.9
    assert first["is_resilient"] is True
    assert first == second
