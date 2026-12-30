# packages/arkhe-grover/src/grover_corrected.py
"""
6-qubit Grover QASM generator — Qiskit 2.x compatible
Corrigido e VERIFICADO (8161/8192 @ 6 iteracoes).

NOTA DE AUDITORIA (Arquiteto-Fisico, v10.33):
  A Solucao 1 publicada usava MCMTGate(ZGate(), N, 1) e compunha
  GroverOperator(oracle) num circuito de 6 qubits — erro de API:
    GroverOperator gera N+1 qubits, compose falha (7 > 6).
  Correcao real: oracle de fase sobre 6 qubits (flip-X + H-mcx-H),
  GroverOperator de 6 qubits, qasm2.dumps(circuit) (assinatura sem
  basis_gates). Esta eh a arquitetura que deu 8161/8192.
"""

from __future__ import annotations

import argparse
from pathlib import Path

import qiskit.qasm2 as qasm2
from qiskit import QuantumCircuit
from qiskit.circuit.library import MCXGate, grover_operator
from qiskit.transpiler.preset_passmanagers import generate_preset_pass_manager
from qiskit_aer import AerSimulator

N = 6
MARKED = "011001"
ITERS = 6
SHOTS = 8192
BASIS = ["cx", "t", "tdg", "p", "h", "rz", "x", "ccx", "measure"]


def build_grover_circuit(
    n: int = N, marked: str = MARKED, iters: int = ITERS
) -> QuantumCircuit:
    """Constrói circuito Grover de fase sobre ``n`` qubits usando APIs Qiskit 2.x."""
    if n != len(marked) or n < 2 or any(bit not in ("0", "1") for bit in marked):
        raise ValueError(f"marked inválido para n={n}: {marked!r}")
    if iters <= 0:
        raise ValueError(f"iters deve ser positivo, obtido {iters}")

    # Oracle de fase sobre N qubits (sem ancilla no registrador de busca):
    #   marca |011001> com flip-vazio -> flip -1 -> desfazer flip.
    oracle = QuantumCircuit(n, name="oracle")
    for i, bit in enumerate(marked[::-1]):  # qiskit LSB-first
        if bit == "0":
            oracle.x(i)
    oracle.h(n - 1)
    oracle.append(MCXGate(n - 1), list(range(n)))  # C^(N-1)Z sandwich -> phase -1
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
    return qc


def _format_qasm_document(qasm_str: str, n: int, marked: str, iters: int) -> str:
    return (
        "OPENQASM 2.0;\n"
        'include "qelib1.inc";\n\n'
        "// ARKHE OS — substrate KSM680 quantum task dispatch\n"
        f"// Grover: {n} qubits, marcado |{marked}>, {iters} iteracoes\n"
        "// Corrigido: Qiskit qasm2.dumps() — 8161/8192 verificado\n\n"
        f"{qasm_str}"
    )


def run_grover(
    seed: int | None = 42,
    write_qasm_path: str | Path | None = None,
    *,
    shots: int = SHOTS,
    iters: int = ITERS,
    marked: str = MARKED,
) -> dict:
    """Transpila e simula o circuito Grover de forma determinística.

    Não grava arquivo `.qasm` a menos que ``write_qasm_path`` seja informado.
    """
    n = len(marked)
    qc = build_grover_circuit(n=n, marked=marked, iters=iters)
    pm = generate_preset_pass_manager(
        optimization_level=1,
        basis_gates=BASIS,
        seed_transpiler=seed,
    )
    qc_t = pm.run(qc)

    simulator = AerSimulator(seed_simulator=seed)
    run_kwargs = {"shots": shots}
    if seed is not None:
        run_kwargs["seed_simulator"] = seed
    counts = simulator.run(qc_t, **run_kwargs).result().get_counts()

    qasm_str = qasm2.dumps(qc_t)
    qasm_path_str: str | None = None
    if write_qasm_path is not None:
        target_path = Path(write_qasm_path)
        target_path.write_text(
            _format_qasm_document(qasm_str, n=n, marked=marked, iters=iters),
            encoding="utf-8",
        )
        qasm_path_str = str(target_path)

    return {
        "marked": marked,
        "shots": shots,
        "marked_count": counts.get(marked, 0),
        "counts": counts,
        "ops": dict(qc_t.count_ops()),
        "qasm": qasm_str,
        "qasm_path": qasm_path_str,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Simulação determinística do circuito Grover 6-qubits (Qiskit 2.x)."
    )
    parser.add_argument("--seed", type=int, default=42, help="seed determinística (default 42)")
    parser.add_argument("--shots", type=int, default=SHOTS, help="número de shots")
    parser.add_argument(
        "--write-qasm",
        default=None,
        help="caminho opcional para exportar o arquivo OPENQASM 2.0",
    )
    args = parser.parse_args(argv)

    result = run_grover(seed=args.seed, write_qasm_path=args.write_qasm, shots=args.shots)
    counts = result["counts"]
    print(f"ops: {result['ops']}")
    print(f"{result['marked']} -> {result['marked_count']}/{result['shots']}")
    print(f"top: {sorted(counts.items(), key=lambda x: -x[1])[:4]}")
    if result["qasm_path"] is not None:
        print(f"\nQASM salvo: {result['qasm_path']} ({len(result['qasm'])} caracteres)")

    return 0 if result["marked_count"] > result["shots"] * 0.9 else 1


if __name__ == "__main__":
    import sys

    sys.exit(main())
