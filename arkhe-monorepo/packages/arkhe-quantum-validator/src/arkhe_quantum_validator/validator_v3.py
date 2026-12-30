# packages/arkhe-quantum-validator/src/arkhe_quantum_validator/validator_v3.py
"""
Validador quântico V3.0 — decomposição parametrizada de Grover.
Gera circuito (Qiskit ou síntese v-chain com ancillas), simula e certifica. (v10.33)
"""

from __future__ import annotations

import hashlib
import math
from collections.abc import Mapping, Sequence
from typing import Any, Literal, TypedDict

try:
    import qiskit
    import qiskit.qasm2 as qasm2
    import qiskit_aer
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
    from qiskit.circuit.library import GroverOperator
    from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager
    from qiskit_aer import AerSimulator
    from qiskit_aer.noise import NoiseModel, ReadoutError, depolarizing_error
except ImportError as exc:  # pragma: no cover
    raise RuntimeError("validator_v3 requires qiskit + qiskit-aer") from exc

_BASIS_GATES = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]
_ONE_QUBIT_NOISE_GATES = ["h", "x", "rz", "p", "t", "tdg"]
_TWO_QUBIT_NOISE_GATES = ["cx"]
_THREE_QUBIT_NOISE_GATES = ["ccx"]

ExecutionRegime = Literal["ideal_simulator", "noisy_simulator", "qpu_hardware"]
ALLOWED_EXECUTION_REGIMES: tuple[str, ...] = (
    "ideal_simulator",
    "noisy_simulator",
    "qpu_hardware",
)
_ENVELOPE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "execution_regime",
        "backend",
        "sdk_version",
        "seed",
        "shots",
        "noise_model",
        "authority_eligible",
    }
)


class QuantumExecutionEnvelope(TypedDict):
    """Contrato leve e verificável de proveniência para execuções quânticas.

    Não confere autoridade de decisão (`authority_eligible` é fixamente `False`).
    """

    execution_regime: ExecutionRegime
    backend: str
    sdk_version: str
    seed: int | None
    shots: int | None
    noise_model: str
    authority_eligible: Literal[False]


def _quantum_sdk_version() -> str:
    """Retorna as versões instaladas de Qiskit e Qiskit Aer."""
    qiskit_ver = getattr(qiskit, "__version__", "unknown")
    aer_ver = getattr(qiskit_aer, "__version__", "unknown")
    return f"qiskit=={qiskit_ver};qiskit-aer=={aer_ver}"


def assert_non_authority_envelope(envelope: Mapping[str, Any]) -> QuantumExecutionEnvelope:
    """Valida de forma fail-closed um `QuantumExecutionEnvelope`.

    Qualquer tentativa de promover `authority_eligible=True`, omitir campos
    obrigatórios ou declarar regime/ruído incoerente falha com `ValueError`.
    """
    if not isinstance(envelope, Mapping):
        raise ValueError("FAIL_CLOSED: QuantumExecutionEnvelope deve ser um mapeamento válido.")

    missing = sorted(_ENVELOPE_REQUIRED_KEYS - set(envelope.keys()))
    if missing:
        raise ValueError(
            f"FAIL_CLOSED: QuantumExecutionEnvelope incompleto; campos ausentes: {missing}."
        )

    authority_eligible = envelope["authority_eligible"]
    if authority_eligible is not False:
        raise ValueError(
            "FAIL_CLOSED: authority_eligible deve ser estritamente False; "
            "execução quântica não confere autoridade de decisão."
        )

    execution_regime = envelope["execution_regime"]
    if not isinstance(execution_regime, str) or execution_regime not in ALLOWED_EXECUTION_REGIMES:
        raise ValueError(
            "FAIL_CLOSED: execution_regime inválido: "
            f"{execution_regime!r} (esperado um de {ALLOWED_EXECUTION_REGIMES})."
        )

    backend = envelope["backend"]
    if not isinstance(backend, str) or not backend.strip():
        raise ValueError("FAIL_CLOSED: backend deve ser string não vazia.")

    sdk_version = envelope["sdk_version"]
    if not isinstance(sdk_version, str) or not sdk_version.strip():
        raise ValueError("FAIL_CLOSED: sdk_version deve ser string não vazia.")

    seed = envelope["seed"]
    if seed is not None and (isinstance(seed, bool) or not isinstance(seed, int)):
        raise ValueError(f"FAIL_CLOSED: seed deve ser int ou None, obtido {seed!r}.")

    shots = envelope["shots"]
    if shots is not None and (isinstance(shots, bool) or not isinstance(shots, int) or shots <= 0):
        raise ValueError(f"FAIL_CLOSED: shots deve ser inteiro positivo ou None, obtido {shots!r}.")

    noise_model = envelope["noise_model"]
    if not isinstance(noise_model, str) or not noise_model.strip():
        raise ValueError("FAIL_CLOSED: noise_model deve ser string não vazia.")

    normalized_noise = noise_model.strip().lower()
    if execution_regime == "ideal_simulator" and normalized_noise != "none":
        raise ValueError(
            "FAIL_CLOSED: execution_regime='ideal_simulator' exige noise_model='none', "
            f"obtido {noise_model!r}."
        )
    if execution_regime == "noisy_simulator" and normalized_noise == "none":
        raise ValueError(
            "FAIL_CLOSED: execution_regime='noisy_simulator' exige descrição explícita "
            "de noise_model (não 'none')."
        )

    validated: QuantumExecutionEnvelope = {
        "execution_regime": execution_regime,  # type: ignore[typeddict-item]
        "backend": backend.strip(),
        "sdk_version": sdk_version.strip(),
        "seed": seed,
        "shots": shots,
        "noise_model": noise_model.strip(),
        "authority_eligible": False,
    }
    return validated


def build_quantum_execution_envelope(
    *,
    execution_regime: ExecutionRegime,
    backend: str,
    sdk_version: str | None = None,
    seed: int | None = None,
    shots: int | None = None,
    noise_model: str = "none",
    authority_eligible: bool = False,
) -> QuantumExecutionEnvelope:
    """Constrói e valida de forma fail-closed um `QuantumExecutionEnvelope`."""
    return assert_non_authority_envelope(
        {
            "execution_regime": execution_regime,
            "backend": backend,
            "sdk_version": sdk_version if sdk_version is not None else _quantum_sdk_version(),
            "seed": seed,
            "shots": shots,
            "noise_model": noise_model,
            "authority_eligible": authority_eligible,
        }
    )


def build_depolarizing_readout_noise_model(
    *,
    depolarizing_1q: float = 0.002,
    depolarizing_2q: float = 0.02,
    depolarizing_3q: float = 0.05,
    readout_error: float = 0.02,
) -> tuple[NoiseModel, str]:
    """Constrói um `NoiseModel` configurável com ruído depolarizing (1q/2q/3q) e readout."""
    params = {
        "depolarizing_1q": depolarizing_1q,
        "depolarizing_2q": depolarizing_2q,
        "depolarizing_3q": depolarizing_3q,
        "readout_error": readout_error,
    }
    for name, value in params.items():
        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
        ):
            raise ValueError(f"{name} deve ser número finito em [0.0, 1.0], obtido {value!r}.")
        if value < 0.0 or value > 1.0:
            raise ValueError(f"{name} fora do intervalo [0.0, 1.0]: {value!r}.")
    if readout_error >= 0.5:
        raise ValueError(f"readout_error deve ser < 0.5, obtido {readout_error!r}.")
    if all(float(v) == 0.0 for v in params.values()):
        raise ValueError(
            "build_depolarizing_readout_noise_model exige ao menos uma taxa de ruído > 0."
        )

    nm = NoiseModel()
    if depolarizing_1q > 0.0:
        nm.add_all_qubit_quantum_error(
            depolarizing_error(float(depolarizing_1q), 1), _ONE_QUBIT_NOISE_GATES
        )
    if depolarizing_2q > 0.0:
        nm.add_all_qubit_quantum_error(
            depolarizing_error(float(depolarizing_2q), 2), _TWO_QUBIT_NOISE_GATES
        )
    if depolarizing_3q > 0.0:
        nm.add_all_qubit_quantum_error(
            depolarizing_error(float(depolarizing_3q), 3), _THREE_QUBIT_NOISE_GATES
        )
    if readout_error > 0.0:
        r = float(readout_error)
        nm.add_all_qubit_readout_error(ReadoutError([[1.0 - r, r], [r, 1.0 - r]]))

    label = (
        f"depolarizing_readout("
        f"p1q={float(depolarizing_1q):g},"
        f"p2q={float(depolarizing_2q):g},"
        f"p3q={float(depolarizing_3q):g},"
        f"readout={float(readout_error):g})"
    )
    return nm, label


def _validate_bitstring(marked: str) -> str:
    if (
        not isinstance(marked, str)
        or len(marked) < 2
        or any(bit not in ("0", "1") for bit in marked)
    ):
        raise ValueError(
            f"target inválido: esperado bitstring binária com comprimento >= 2, obtido {marked!r}"
        )
    return marked


def _apply_vchain_mcx(
    qc: QuantumCircuit,
    controls: Sequence,
    target_qubit,
    ancillas: Sequence,
) -> None:
    """Aplica porta multi-controlada X usando decomposição v-chain com ancillas limpas.

    Para ``k >= 3`` controles, exige ``k - 2`` ancillas iniciadas em ``|0>`` e descomputa
    todas elas de volta para ``|0>`` ao final da aplicação.
    """
    k = len(controls)
    if k == 0:
        qc.x(target_qubit)
        return
    if k == 1:
        qc.cx(controls[0], target_qubit)
        return
    if k == 2:
        qc.ccx(controls[0], controls[1], target_qubit)
        return

    required_ancillas = k - 2
    if len(ancillas) < required_ancillas:
        raise ValueError(
            f"Ancillas insuficientes para v-chain: necessário {required_ancillas}, "
            f"disponível {len(ancillas)}"
        )

    # Cômputo progressivo em cadeia V (v-chain).
    qc.ccx(controls[0], controls[1], ancillas[0])
    for i in range(2, k - 1):
        qc.ccx(controls[i], ancillas[i - 2], ancillas[i - 1])

    # Ação controlada sobre o qubit alvo.
    qc.ccx(controls[k - 1], ancillas[k - 3], target_qubit)

    # Descomputação reversa: restaura todas as ancillas para |0>.
    for i in range(k - 2, 1, -1):
        qc.ccx(controls[i], ancillas[i - 2], ancillas[i - 1])
    qc.ccx(controls[0], controls[1], ancillas[0])


class QuantumResilienceValidatorV3:
    def __init__(self, use_ancilla: bool = False):
        self.use_ancilla = use_ancilla

    @staticmethod
    def _resolve_target(
        latent_vector: Sequence[float] | None,
        target: str | None,
    ) -> str:
        if latent_vector is not None and target is not None:
            raise ValueError("Informe apenas 'latent_vector' ou 'target', não ambos.")
        if target is not None:
            return _validate_bitstring(target)
        if latent_vector is not None:
            if len(latent_vector) < 2:
                raise ValueError(
                    f"latent_vector inválido: esperado comprimento >= 2, obtido {len(latent_vector)}"
                )
            return "".join("1" if v > 0.5 else "0" for v in latent_vector)
        return "011001"

    def _build_corrected_circuit(
        self, n: int = 6, marked: str = "011001", iters: int = 6
    ) -> tuple[QuantumCircuit, int, str]:
        marked = _validate_bitstring(marked)
        if n != len(marked):
            raise ValueError(f"Incompatibilidade entre n={n} e len(marked)={len(marked)}.")
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")

        oracle = QuantumCircuit(n, name="oracle")
        for i, bit in enumerate(marked[::-1]):
            if bit == "0":
                oracle.x(i)
        oracle.h(n - 1)
        oracle.mcx(list(range(n - 1)), n - 1)
        oracle.h(n - 1)
        for i, bit in enumerate(marked[::-1]):
            if bit == "0":
                oracle.x(i)
        grover = GroverOperator(oracle)
        qc = QuantumCircuit(n, n)
        qc.h(range(n))
        for _ in range(iters):
            qc.compose(grover, inplace=True)
        qc.measure(range(n), range(n))
        return qc, n, marked

    def _build_vchain_ancilla_circuit(
        self, marked: str = "011001", iters: int = 6
    ) -> tuple[QuantumCircuit, int, str]:
        """Sintetiza circuito Grover parametrizado com decomposição v-chain (ancillas limpas).

        Contrato:
        - Aceita qualquer bitstring ``marked`` composta por ``'0'`` e ``'1'`` com ``len >= 2``.
        - Utiliza ``max(0, len(marked) - 3)`` qubits ancilla limpos (devolvidos a ``|0>`` ao
          final de cada aplicação de oráculo e difusor).
        - Retorna ``(circuito, num_qubits_dados, marked)`` com medição apenas nos qubits de dados.
        """
        marked = _validate_bitstring(marked)
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")

        n = len(marked)
        num_ancillas = max(0, (n - 1) - 2)
        q = QuantumRegister(n, "q")
        c = ClassicalRegister(n, "c")
        if num_ancillas > 0:
            a = QuantumRegister(num_ancillas, "a")
            qc = QuantumCircuit(q, a, c)
            ancillas = list(a)
        else:
            qc = QuantumCircuit(q, c)
            ancillas = []

        controls = list(q[:-1])
        target_qubit = q[n - 1]
        zero_indices = [i for i, bit in enumerate(marked[::-1]) if bit == "0"]

        qc.h(q)
        for _ in range(iters):
            # Oráculo de fase para |marked> (ordem LSB-first do Qiskit).
            for idx in zero_indices:
                qc.x(q[idx])
            qc.h(target_qubit)
            _apply_vchain_mcx(qc, controls, target_qubit, ancillas)
            qc.h(target_qubit)
            for idx in zero_indices:
                qc.x(q[idx])

            # Difusor de Grover com a mesma decomposição v-chain.
            qc.h(q)
            qc.x(q)
            qc.h(target_qubit)
            _apply_vchain_mcx(qc, controls, target_qubit, ancillas)
            qc.h(target_qubit)
            qc.x(q)
            qc.h(q)

        qc.measure(q, c)
        return qc, n, marked

    def validate(
        self,
        latent_vector: Sequence[float] | None = None,
        shots: int = 8192,
        iters: int = 6,
        seed: int | None = 42,
        target: str | None = None,
        noise_model: NoiseModel | None = None,
        noise_model_name: str | None = None,
    ) -> dict:
        """Executa a validação quântica de resiliência via busca de Grover.

        Contrato:
        - ``latent_vector`` (sequência de floats com ``len >= 2``) ou ``target`` (bitstring
          binária com ``len >= 2``) define o estado marcado; passar ambos ou valores inválidos
          deve falhar de forma fechada (``ValueError``).
        - Quando ``use_ancilla=True``, sintetiza dinamicamente o oráculo e difusor Grover com
          decomposição ``v-chain`` para o ``target`` arbitrário (sem arquivo QASM estático nem
          sobrescrita fixa de ``target``).
        - Quando ``use_ancilla=False``, propaga ``marked=target`` para o circuito corrigido.
        - ``seed`` (padrão ``42``; quando informado) garante determinismo na transpilação e na
          simulação.
        - ``noise_model`` (opcional, ``qiskit_aer.noise.NoiseModel``) alterna explicitamente
          o regime de ``ideal_simulator`` para ``noisy_simulator``, qualificando a resiliência
          via ``ideal_resilient`` vs ``noisy_resilient`` (nunca ``qpu_resilient``) e emitindo
          ``execution_envelope`` com ``authority_eligible=False``.
        """
        if shots <= 0:
            raise ValueError(f"shots deve ser positivo, obtido {shots}.")
        if iters <= 0:
            raise ValueError(f"iters deve ser positivo, obtido {iters}.")
        if noise_model is not None and not isinstance(noise_model, NoiseModel):
            raise ValueError(
                "FAIL_CLOSED: noise_model inválido; esperado qiskit_aer.noise.NoiseModel ou None."
            )
        if noise_model is None and noise_model_name is not None:
            raise ValueError(
                "FAIL_CLOSED: noise_model_name não pode ser informado quando noise_model é None."
            )

        resolved_target = self._resolve_target(latent_vector, target)

        if self.use_ancilla:
            qc, _, _ = self._build_vchain_ancilla_circuit(marked=resolved_target, iters=iters)
        else:
            qc, _, _ = self._build_corrected_circuit(
                n=len(resolved_target), marked=resolved_target, iters=iters
            )

        pm = generate_preset_pass_manager(
            optimization_level=1,
            basis_gates=_BASIS_GATES,
            seed_transpiler=seed,
        )
        qc_t = pm.run(qc)

        if noise_model is None:
            execution_regime: ExecutionRegime = "ideal_simulator"
            resolved_noise_name = "none"
            simulator = AerSimulator(seed_simulator=seed)
        else:
            execution_regime = "noisy_simulator"
            if isinstance(noise_model_name, str) and noise_model_name.strip():
                resolved_noise_name = noise_model_name.strip()
            else:
                gates = ",".join(sorted(noise_model.noise_instructions)) or "custom"
                resolved_noise_name = f"qiskit_aer.NoiseModel(gates={gates})"
            simulator = AerSimulator(noise_model=noise_model, seed_simulator=seed)

        counts = simulator.run(qc_t, shots=shots, seed_simulator=seed).result().get_counts()
        fidelity = counts.get(resolved_target, 0) / shots
        qasm_src = qasm2.dumps(qc_t)

        envelope = build_quantum_execution_envelope(
            execution_regime=execution_regime,
            backend="aer_simulator",
            seed=seed,
            shots=shots,
            noise_model=resolved_noise_name,
        )

        ideal_resilient = execution_regime == "ideal_simulator" and fidelity > 0.9
        noisy_resilient = execution_regime == "noisy_simulator" and fidelity > 0.9
        qpu_resilient: Literal[False] = False
        is_resilient = ideal_resilient if execution_regime == "ideal_simulator" else noisy_resilient

        return {
            "marked_state": resolved_target,
            "fidelity": fidelity,
            "is_resilient": is_resilient,
            "ideal_resilient": ideal_resilient,
            "noisy_resilient": noisy_resilient,
            "qpu_resilient": qpu_resilient,
            "resilience_regime": execution_regime,
            "circuit_hash": hashlib.sha3_256(qasm_src.encode()).hexdigest()[:16],
            "backend": "aer_simulator",
            "decomposition": "ancilla" if self.use_ancilla else "qiskit",
            "shots": shots,
            "counts_total": len(counts),
            "execution_envelope": envelope,
        }


if __name__ == "__main__":
    for anc in (False, True):
        r = QuantumResilienceValidatorV3(use_ancilla=anc).validate()
        print(
            f"decomposition={r['decomposition']:7s} "
            f"fidelity={r['fidelity']:.4f} "
            f"resilient={r['is_resilient']} "
            f"hash={r['circuit_hash']}"
        )
