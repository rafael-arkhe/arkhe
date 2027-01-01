#!/usr/bin/env python3
"""Guarda de higiene contra artefatos quânticos órfãos sem envelope em `arkhe-monorepo/`.

Após a migração dos módulos quânticos para `rafael-arkhe/arkhe-chain` (`arkhe#1297`),
nenhum circuito `.qasm` nem resultado QPU `*_grover_results.json` pode permanecer solto
em `arkhe-monorepo/` sem um `QuantumExecutionEnvelope` explícito com
`authority_eligible=false` (fail-closed).
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
MONOREPO_REL = Path("arkhe-monorepo")


def _has_valid_quantum_execution_envelope(payload: Any) -> tuple[bool, str]:
    """Valida se o payload JSON possui `QuantumExecutionEnvelope` e `authority_eligible=false`."""
    if not isinstance(payload, dict):
        return False, "payload JSON raiz não é um objeto"

    envelope: dict[str, Any] | None = None
    schema_val = payload.get("schema")
    envelope_type = payload.get("envelope_type") or payload.get("type")

    if envelope_type == "QuantumExecutionEnvelope" or (
        isinstance(schema_val, str) and "quantum-execution-envelope" in schema_val.lower()
    ):
        envelope = payload
    else:
        for key in ("QuantumExecutionEnvelope", "quantum_execution_envelope", "envelope"):
            candidate = payload.get(key)
            if isinstance(candidate, dict):
                if key in ("QuantumExecutionEnvelope", "quantum_execution_envelope"):
                    envelope = candidate
                    break
                cand_type = candidate.get("envelope_type") or candidate.get("type")
                cand_schema = candidate.get("schema")
                if cand_type == "QuantumExecutionEnvelope" or (
                    isinstance(cand_schema, str)
                    and "quantum-execution-envelope" in cand_schema.lower()
                ):
                    envelope = candidate
                    break

    if envelope is None:
        return False, "ausência de QuantumExecutionEnvelope explícito"

    authority_eligible = envelope.get(
        "authority_eligible",
        payload.get("authority_eligible"),
    )
    if authority_eligible is not False:
        return (
            False,
            f"authority_eligible deve ser estritamente booleano false (obtido: {authority_eligible!r})",
        )

    return True, "ok"


def _validate_json_envelope_file(json_path: Path) -> tuple[bool, str]:
    """Lê e valida um arquivo JSON de resultado ou envelope sidecar em modo fail-closed."""
    try:
        raw = json_path.read_text(encoding="utf-8")
        payload = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return False, f"falha ao ler/analisar JSON ({exc})"

    return _has_valid_quantum_execution_envelope(payload)


def find_orphaned_unprovenanced_quantum_artifacts(repo_root: Path) -> list[tuple[str, str]]:
    """Retorna lista de `(caminho_relativo, motivo)` para artefatos quânticos inválidos."""
    monorepo_dir = repo_root / MONOREPO_REL
    if not monorepo_dir.is_dir():
        return []

    violations: list[tuple[str, str]] = []
    for path in sorted(monorepo_dir.rglob("*")):
        if not path.is_file():
            continue

        rel = path.relative_to(repo_root).as_posix()
        name_lower = path.name.lower()

        if name_lower.endswith("_grover_results.json"):
            ok, reason = _validate_json_envelope_file(path)
            if not ok:
                violations.append((rel, reason))
        elif path.suffix.lower() == ".qasm":
            sidecar_candidates = (
                path.with_name(f"{path.name}.envelope.json"),
                path.with_suffix(".envelope.json"),
            )
            sidecar = next((cand for cand in sidecar_candidates if cand.is_file()), None)
            if sidecar is None:
                violations.append(
                    (
                        rel,
                        "arquivo .qasm solto sem sidecar QuantumExecutionEnvelope "
                        "e authority_eligible=false",
                    )
                )
            else:
                ok, reason = _validate_json_envelope_file(sidecar)
                if not ok:
                    violations.append((rel, f"sidecar inválido ({sidecar.name}): {reason}"))

    return violations


class TestQuantumArtifactHygiene(unittest.TestCase):
    """Testes de contrato de higiene para artefatos quânticos em `arkhe`."""

    def test_no_orphaned_unprovenanced_quantum_artifacts_in_arkhe(self) -> None:
        """Falha se houver `.qasm` ou `*_grover_results.json` sem envelope em `arkhe-monorepo/`."""
        violations = find_orphaned_unprovenanced_quantum_artifacts(REPO_ROOT)
        formatted = "\n".join(f"  - {rel}: {reason}" for rel, reason in violations)
        self.assertEqual(
            violations,
            [],
            "Artefatos quânticos órfãos ou sem QuantumExecutionEnvelope + "
            f"authority_eligible=false detectados em arkhe-monorepo/:\n{formatted}",
        )

    def test_rejects_unprovenanced_qasm_and_grover_results(self) -> None:
        """Garante detecção fail-closed para `.qasm` solto e `*_grover_results.json` sem envelope."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mono = root / "arkhe-monorepo"
            mono.mkdir(parents=True)

            (mono / "orphan.qasm").write_text("OPENQASM 2.0;\n", encoding="utf-8")
            (mono / "raw_grover_results.json").write_text(
                json.dumps({"011001": 128}), encoding="utf-8"
            )
            (mono / "tampered_grover_results.json").write_text(
                json.dumps(
                    {
                        "envelope_type": "QuantumExecutionEnvelope",
                        "authority_eligible": True,
                        "counts": {"011001": 128},
                    }
                ),
                encoding="utf-8",
            )
            (mono / "string_flag_grover_results.json").write_text(
                json.dumps(
                    {
                        "envelope_type": "QuantumExecutionEnvelope",
                        "authority_eligible": "false",
                        "counts": {"011001": 128},
                    }
                ),
                encoding="utf-8",
            )

            violations = find_orphaned_unprovenanced_quantum_artifacts(root)
            offending_paths = [rel for rel, _ in violations]
            self.assertEqual(
                offending_paths,
                [
                    "arkhe-monorepo/orphan.qasm",
                    "arkhe-monorepo/raw_grover_results.json",
                    "arkhe-monorepo/string_flag_grover_results.json",
                    "arkhe-monorepo/tampered_grover_results.json",
                ],
            )

    def test_accepts_artifacts_with_valid_quantum_execution_envelope(self) -> None:
        """Permite artefatos com `QuantumExecutionEnvelope` explícito e `authority_eligible=false`."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mono = root / "arkhe-monorepo"
            mono.mkdir(parents=True)

            envelope = {
                "schema": "schemas/quantum-execution-envelope.schema.json",
                "envelope_type": "QuantumExecutionEnvelope",
                "authority_eligible": False,
                "backend": "aer_simulator",
            }
            (mono / "governed_grover_results.json").write_text(
                json.dumps({**envelope, "counts": {"011001": 128}}),
                encoding="utf-8",
            )
            (mono / "governed.qasm").write_text("OPENQASM 2.0;\n", encoding="utf-8")
            (mono / "governed.envelope.json").write_text(
                json.dumps({"QuantumExecutionEnvelope": envelope}),
                encoding="utf-8",
            )

            violations = find_orphaned_unprovenanced_quantum_artifacts(root)
            self.assertEqual(violations, [])


if __name__ == "__main__":
    unittest.main()
