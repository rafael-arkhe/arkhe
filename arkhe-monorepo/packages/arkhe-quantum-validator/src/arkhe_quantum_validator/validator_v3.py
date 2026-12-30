# packages/arkhe-quantum-validator/src/arkhe_quantum_validator/validator_v3.py
"""
Validador quântico V3.0 — decomposição parametrizada de Grover.
Gera circuito (Qiskit ou síntese v-chain com ancillas), simula e certifica. (v10.33)
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections.abc import Mapping, Sequence
from typing import Any, Literal, TypedDict

try:
    import qiskit
    import qiskit.qasm2 as qasm2
    import qiskit_aer
    from qiskit import ClassicalRegister, QuantumCircuit, QuantumRegister
    from qiskit.circuit.library import MCXGate, grover_operator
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


QUANTUM_ENVELOPE_SCHEMA_VERSION = "1.0.0"
VALID_EXECUTION_REGIMES = frozenset(
    {"local_aer_ideal", "local_aer_noisy", "ibm_quantum_qpu", "azure_quantum_qpu"}
)
VALID_PROVIDERS = frozenset(
    {
        "qiskit_statevector_sampler",
        "qiskit_aer_simulator",
        "ibm_quantum_runtime",
        "azure_quantum",
    }
)
_REGIME_ALLOWED_PROVIDERS: dict[str, frozenset[str]] = {
    "local_aer_ideal": frozenset({"qiskit_statevector_sampler", "qiskit_aer_simulator"}),
    "local_aer_noisy": frozenset({"qiskit_aer_simulator"}),
    "ibm_quantum_qpu": frozenset({"ibm_quantum_runtime"}),
    "azure_quantum_qpu": frozenset({"azure_quantum"}),
}
_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_REQUIRED_ENVELOPE_KEYS = frozenset(
    {
        "schema_version",
        "execution_regime",
        "provider",
        "backend_name",
        "sdk_version",
        "circuit_ir_format",
        "circuit_hash",
        "seed",
        "shots",
        "calibration_timestamp",
        "noise_model_applied",
        "authority_eligible",
        "provenance_signature",
        "payload",
    }
)


def _export_openqasm3(qc: QuantumCircuit) -> str:
    try:
        from qiskit import qasm3

        return str(qasm3.dumps(qc))
    except Exception:
        return f"// openqasm3-fallback-from-qasm2\n{qasm2.dumps(qc)}"


def _compute_provenance_payload_sha256(envelope: Mapping[str, Any]) -> str:
    metadata = {
        "authority_eligible": envelope["authority_eligible"],
        "backend_name": envelope["backend_name"],
        "calibration_timestamp": envelope["calibration_timestamp"],
        "circuit_hash": envelope["circuit_hash"],
        "circuit_ir_format": envelope["circuit_ir_format"],
        "execution_regime": envelope["execution_regime"],
        "noise_model_applied": envelope["noise_model_applied"],
        "provider": envelope["provider"],
        "schema_version": envelope["schema_version"],
        "sdk_version": envelope["sdk_version"],
        "seed": envelope["seed"],
        "shots": envelope["shots"],
    }
    canonical = json.dumps(metadata, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def validate_quantum_execution_envelope(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Valida fail-closed o contrato `quantum-execution-envelope.schema.json`."""
    if not isinstance(envelope, Mapping):
        raise ValueError("FAIL_CLOSED: envelope deve ser um mapeamento JSON.")
    keys = set(envelope.keys())
    if keys != _REQUIRED_ENVELOPE_KEYS:
        raise ValueError(
            f"FAIL_CLOSED: chaves incompatíveis no envelope: faltando={sorted(_REQUIRED_ENVELOPE_KEYS - keys)}, extras={sorted(keys - _REQUIRED_ENVELOPE_KEYS)}"
        )
    if envelope["schema_version"] != QUANTUM_ENVELOPE_SCHEMA_VERSION:
        raise ValueError(
            f"FAIL_CLOSED: schema_version não suportada: {envelope['schema_version']!r}"
        )
    regime = envelope["execution_regime"]
    if not isinstance(regime, str) or regime not in VALID_EXECUTION_REGIMES:
        raise ValueError(f"FAIL_CLOSED: execution_regime ausente ou inválido: {regime!r}")
    if envelope["authority_eligible"] is not False:
        raise ValueError("FAIL_CLOSED: authority_eligible deve ser estritamente booleano false.")
    provider = envelope["provider"]
    if provider not in VALID_PROVIDERS or provider not in _REGIME_ALLOWED_PROVIDERS[regime]:
        raise ValueError(f"FAIL_CLOSED: provider {provider!r} incompatível com {regime!r}.")
    circuit_hash = envelope["circuit_hash"]
    if (
        not isinstance(circuit_hash, str)
        or not _HEX_64_RE.fullmatch(circuit_hash)
        or len(set(circuit_hash)) == 1
    ):
        raise ValueError(f"FAIL_CLOSED: circuit_hash inválido ou placeholder: {circuit_hash!r}")
    shots = envelope["shots"]
    if isinstance(shots, bool) or not isinstance(shots, int) or shots < 1:
        raise ValueError(f"FAIL_CLOSED: shots deve ser inteiro >= 1, obtido {shots!r}")
    expected_noise = regime != "local_aer_ideal"
    if envelope["noise_model_applied"] is not expected_noise:
        raise ValueError(
            f"FAIL_CLOSED: noise_model_applied={envelope['noise_model_applied']!r} inválido para {regime!r}."
        )
    cal_ts = envelope["calibration_timestamp"]
    if expected_noise and (not isinstance(cal_ts, str) or not _RFC3339_RE.fullmatch(cal_ts)):
        raise ValueError(
            f"FAIL_CLOSED: calibration_timestamp RFC 3339 obrigatório para {regime!r}."
        )
    sig = envelope["provenance_signature"]
    if not isinstance(sig, Mapping):
        raise ValueError("FAIL_CLOSED: provenance_signature deve ser um objeto.")
    expected_digest = _compute_provenance_payload_sha256(envelope)
    if sig.get("payload_sha256") != expected_digest:
        raise ValueError("FAIL_CLOSED: payload_sha256 divergente dos metadados do circuito.")
    if (
        sig.get("algorithm") == "sha256-envelope-digest-v1"
        and sig.get("signature_hex") != expected_digest
    ):
        raise ValueError("FAIL_CLOSED: signature_hex divergente do payload_sha256.")
    return dict(envelope)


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
        oracle.append(MCXGate(n - 1), list(range(n)))
        oracle.h(n - 1)
        for i, bit in enumerate(marked[::-1]):
            if bit == "0":
                oracle.x(i)
        grover = grover_operator(oracle)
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
        calibration_timestamp: str | None = None,
        signed_at: str | None = None,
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
          o regime para ``noisy_simulator`` / ``local_aer_noisy`` (exigindo
          ``calibration_timestamp`` RFC 3339), qualificando a resiliência via ``ideal_resilient``
          vs ``noisy_resilient`` (nunca ``qpu_resilient``) e emitindo ``execution_envelope`` e
          ``quantum_execution_envelope`` validados com ``authority_eligible=False``.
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
        if noise_model is not None and (
            not isinstance(calibration_timestamp, str)
            or not _RFC3339_RE.fullmatch(calibration_timestamp)
        ):
            raise ValueError(
                "FAIL_CLOSED: noise_model exige calibration_timestamp válido no formato RFC 3339."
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
            resilience_regime: ExecutionRegime = "ideal_simulator"
            resolved_noise_name = "none"
            simulator = AerSimulator(seed_simulator=seed)
        else:
            resilience_regime = "noisy_simulator"
            if isinstance(noise_model_name, str) and noise_model_name.strip():
                resolved_noise_name = noise_model_name.strip()
            else:
                gates = ",".join(sorted(noise_model.noise_instructions)) or "custom"
                resolved_noise_name = f"qiskit_aer.NoiseModel(gates={gates})"
            simulator = AerSimulator(noise_model=noise_model, seed_simulator=seed)

        counts = simulator.run(qc_t, shots=shots, seed_simulator=seed).result().get_counts()
        fidelity = counts.get(resolved_target, 0) / shots
        qasm_src = qasm2.dumps(qc_t)
        qasm3_src = _export_openqasm3(qc_t)
        qasm3_sha256 = hashlib.sha256(qasm3_src.encode("utf-8")).hexdigest()
        execution_regime = "local_aer_noisy" if noise_model is not None else "local_aer_ideal"
        sdk_version = f"qiskit=={getattr(qiskit, '__version__', 'unknown')}"
        resolved_signed_at = (
            signed_at
            if signed_at is not None
            else (
                calibration_timestamp
                if calibration_timestamp is not None
                else "1970-01-01T00:00:00Z"
            )
        )
        quantum_envelope: dict[str, Any] = {
            "schema_version": QUANTUM_ENVELOPE_SCHEMA_VERSION,
            "execution_regime": execution_regime,
            "provider": "qiskit_aer_simulator",
            "backend_name": "aer_simulator",
            "sdk_version": sdk_version,
            "circuit_ir_format": "openqasm3",
            "circuit_hash": qasm3_sha256,
            "seed": seed,
            "shots": shots,
            "calibration_timestamp": calibration_timestamp,
            "noise_model_applied": noise_model is not None,
            "authority_eligible": False,
            "provenance_signature": {
                "algorithm": "sha256-envelope-digest-v1",
                "payload_sha256": "",
                "signature_hex": "",
                "signer_id": "arkhe-quantum-validator-v3",
                "signed_at": resolved_signed_at,
            },
            "payload": {
                "marked_state": resolved_target,
                "fidelity": fidelity,
                "is_resilient": fidelity > 0.9,
                "decomposition": "ancilla" if self.use_ancilla else "qiskit",
                "counts_total": len(counts),
            },
        }
        digest = _compute_provenance_payload_sha256(quantum_envelope)
        quantum_envelope["provenance_signature"]["payload_sha256"] = digest
        quantum_envelope["provenance_signature"]["signature_hex"] = digest
        validate_quantum_execution_envelope(quantum_envelope)

        execution_envelope = build_quantum_execution_envelope(
            execution_regime=resilience_regime,
            backend="aer_simulator",
            seed=seed,
            shots=shots,
            noise_model=resolved_noise_name,
        )

        ideal_resilient = resilience_regime == "ideal_simulator" and fidelity > 0.9
        noisy_resilient = resilience_regime == "noisy_simulator" and fidelity > 0.9
        qpu_resilient: Literal[False] = False
        is_resilient = (
            ideal_resilient if resilience_regime == "ideal_simulator" else noisy_resilient
        )

        return {
            "marked_state": resolved_target,
            "fidelity": fidelity,
            "is_resilient": is_resilient,
            "ideal_resilient": ideal_resilient,
            "noisy_resilient": noisy_resilient,
            "qpu_resilient": qpu_resilient,
            "resilience_regime": resilience_regime,
            "circuit_hash": hashlib.sha3_256(qasm_src.encode()).hexdigest()[:16],
            "backend": "aer_simulator",
            "decomposition": "ancilla" if self.use_ancilla else "qiskit",
            "shots": shots,
            "counts_total": len(counts),
            "execution_regime": execution_regime,
            "sdk_version": sdk_version,
            "authority_eligible": False,
            "execution_envelope": execution_envelope,
            "quantum_execution_envelope": quantum_envelope,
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
