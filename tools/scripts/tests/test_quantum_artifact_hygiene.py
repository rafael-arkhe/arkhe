#!/usr/bin/env python3
"""Guarda de higiene contra artefatos quânticos órfãos sem envelope em `arkhe-monorepo/`.

Após a migração dos módulos quânticos para `rafael-arkhe/arkhe-chain` (`arkhe#1297`),
nenhum circuito `.qasm` nem resultado QPU `*_grover_results.json` pode permanecer solto
em `arkhe-monorepo/` sem um `QuantumExecutionEnvelope` explícito com
`authority_eligible=false` (fail-closed).
"""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_pqc_transition_cbom  # noqa: E402

MONOREPO_REL = Path("arkhe-monorepo")
CBOM_PATH = REPO_ROOT / "governance" / "pqc-cbom.v1.json"
PQC_VERIFIER_PATH = REPO_ROOT / "tools" / "scripts" / "check_pqc_transition_cbom.py"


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


class TestPqcTransitionCbomVerifier(unittest.TestCase):
    """Testes consumidores e negativos fail-closed para `check_pqc_transition_cbom.py`."""

    def _run_verifier(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-O", str(PQC_VERIFIER_PATH), *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def _load_canonical_cbom(self) -> dict[str, Any]:
        loaded = json.loads(CBOM_PATH.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            self.fail("CBOM canônico deve ser um objeto JSON")
        return loaded

    def test_canonical_cbom_passes_under_optimized_python(self) -> None:
        """O CBOM canônico deve passar sob `python3 -O` cobrindo 5 repos e 4 superfícies."""
        proc = self._run_verifier("--json")
        self.assertEqual(
            proc.returncode,
            0,
            f"Verificador falhou no CBOM canônico:\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        report = json.loads(proc.stdout)
        self.assertTrue(report["ok"])
        self.assertEqual(report["policy_id"], "AOS-PQC-TRANSITION-POLICY-v0.1")
        self.assertEqual(report["cutoff_date"], "2028-01-01")
        self.assertEqual(
            set(report["covered_repositories"]),
            {
                "rafael-arkhe/arkhe",
                "rafael-arkhe/arkhe-os",
                "rafael-arkhe/arkhe-chain",
                "rafael-arkhe/quadratic-agi",
                "rafael-arkhe/LMCache",
            },
        )
        self.assertEqual(
            set(report["covered_surfaces"]),
            {
                "vpn_network_p2p",
                "document_artifact_containment_p0_signing",
                "certificates_api_auth",
                "database_persistence",
            },
        )
        self.assertEqual(report["violations"], [])

    def test_rejects_unregistered_isolated_classical_crypto_usage(self) -> None:
        """Rejeita novos usos de P-256, Ed25519, RSA-2048 e X25519 sem entrada no CBOM."""
        with tempfile.TemporaryDirectory() as tmp:
            scan_root = Path(tmp)
            samples = {
                "unregistered_ed25519.py": "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
                "unregistered_p256.rs": "use p256::ecdsa::SigningKey;\n",
                "unregistered_rsa.py": "key_profile = 'RSA-2048'\n",
                "unregistered_x25519.rs": "use x25519_dalek::StaticSecret;\n",
            }
            for filename, content in samples.items():
                (scan_root / filename).write_text(content, encoding="utf-8")

            registered_dir = scan_root / "arkhe-test" / "core"
            registered_dir.mkdir(parents=True)
            (registered_dir / "crypto.py").write_text(
                "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n",
                encoding="utf-8",
            )

            # Arquivo registrado no CBOM deve ser aceito
            ok_proc = self._run_verifier(
                "--repo",
                "rafael-arkhe/arkhe",
                "--scan-root",
                str(scan_root),
                "--scan-file",
                "arkhe-test/core/crypto.py",
                "--no-verify-local-paths",
                "--json",
            )
            self.assertEqual(ok_proc.returncode, 0, ok_proc.stdout + ok_proc.stderr)

            # Arquivos novos sem entrada explícita no CBOM devem falhar fechados
            for filename in samples:
                proc = self._run_verifier(
                    "--repo",
                    "rafael-arkhe/arkhe",
                    "--scan-root",
                    str(scan_root),
                    "--scan-file",
                    filename,
                    "--no-verify-local-paths",
                    "--json",
                )
                self.assertEqual(proc.returncode, 1, f"{filename} deveria ser rejeitado")
                report = json.loads(proc.stdout)
                self.assertFalse(report["ok"])
                codes = {v["code"] for v in report["violations"]}
                self.assertIn("UNREGISTERED_CLASSICAL_CRYPTO_USAGE", codes)

    def test_rejects_classical_signing_cutoff_post_2028_without_regulatory_exception(
        self,
    ) -> None:
        """Rejeita assinatura clássica isolada com cutoff_date >= 2028-01-01 sem exceção regulatória."""
        payload = self._load_canonical_cbom()
        for entry in payload["entries"]:
            if entry["id"] == "CBOM-ARKHE-002":
                entry["cutoff_date"] = "2028-01-01"
                entry["regulatory_exception"] = None
                break

        with tempfile.TemporaryDirectory() as tmp:
            cbom_file = Path(tmp) / "pqc-cbom.v1.json"
            cbom_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            proc = self._run_verifier("--cbom", str(cbom_file), "--no-verify-local-paths", "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            codes = {v["code"] for v in report["violations"]}
            self.assertIn("CLASSICAL_SIGNING_CUTOFF_POST_2028_WITHOUT_REGULATORY_EXCEPTION", codes)

    def test_regulatory_exception_enforces_complete_metadata(self) -> None:
        """Aceita exceção regulatória válida e rejeita justificativa ausente/curta."""
        payload = self._load_canonical_cbom()
        for entry in payload["entries"]:
            if entry["id"] == "CBOM-CHAIN-004":
                entry["regulatory_exception"]["justification"] = "curta"
                break

        with tempfile.TemporaryDirectory() as tmp:
            cbom_file = Path(tmp) / "pqc-cbom.v1.json"
            cbom_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            proc = self._run_verifier("--cbom", str(cbom_file), "--no-verify-local-paths", "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            report = json.loads(proc.stdout)
            codes = {v["code"] for v in report["violations"]}
            self.assertIn("MALFORMED_REGULATORY_EXCEPTION", codes)

    def test_rejects_malformed_metadata_unknown_fields_and_expired_cutoff(self) -> None:
        """Rejeita chaves desconhecidas, metadados ausentes, JSON duplicado, status incoerente e prazo vencido."""
        base = self._load_canonical_cbom()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. Campo desconhecido na raiz (additionalProperties: false)
            unknown_root = copy.deepcopy(base)
            unknown_root["unexpected_field"] = True
            p1 = tmp_dir / "unknown_root.json"
            p1.write_text(json.dumps(unknown_root), encoding="utf-8")
            r1 = self._run_verifier("--cbom", str(p1), "--no-verify-local-paths", "--json")
            self.assertEqual(r1.returncode, 1)
            self.assertIn(
                "UNKNOWN_FIELD_REJECTED",
                {v["code"] for v in json.loads(r1.stdout)["violations"]},
            )

            # 2. Metadado obrigatório ausente em entrada
            missing_owner = copy.deepcopy(base)
            del missing_owner["entries"][0]["owner"]
            p2 = tmp_dir / "missing_owner.json"
            p2.write_text(json.dumps(missing_owner), encoding="utf-8")
            r2 = self._run_verifier("--cbom", str(p2), "--no-verify-local-paths", "--json")
            self.assertEqual(r2.returncode, 1)
            self.assertIn(
                "MISSING_REQUIRED_FIELD",
                {v["code"] for v in json.loads(r2.stdout)["violations"]},
            )

            # 3. JSON estrito F0.1: chave duplicada rejeitada
            p3 = tmp_dir / "dup.json"
            p3.write_text(
                '{"schema_version": "1.0.0", "schema_version": "1.0.0"}', encoding="utf-8"
            )
            r3 = self._run_verifier("--cbom", str(p3), "--no-verify-local-paths", "--json")
            self.assertEqual(r3.returncode, 1)
            self.assertIn(
                "STRICT_JSON_ERROR",
                {v["code"] for v in json.loads(r3.stdout)["violations"]},
            )

            # 4. migration_status incoerente com current_algorithm clássico
            inconsistent = copy.deepcopy(base)
            for entry in inconsistent["entries"]:
                if entry["id"] == "CBOM-ARKHE-002":
                    entry["migration_status"] = "migrated_pqc"
                    break
            p4 = tmp_dir / "inconsistent.json"
            p4.write_text(json.dumps(inconsistent), encoding="utf-8")
            r4 = self._run_verifier("--cbom", str(p4), "--no-verify-local-paths", "--json")
            self.assertEqual(r4.returncode, 1)
            self.assertIn(
                "INCONSISTENT_MIGRATION_STATUS",
                {v["code"] for v in json.loads(r4.stdout)["violations"]},
            )

            # 5. Prazo vencido em --as-of 2028-02-01 para entradas clássicas sem exceção regulatória
            r5 = self._run_verifier(
                "--cbom",
                str(CBOM_PATH),
                "--as-of",
                "2028-02-01",
                "--no-verify-local-paths",
                "--json",
            )
            self.assertEqual(r5.returncode, 1)
            self.assertIn(
                "EXPIRED_CLASSICAL_CUTOFF",
                {v["code"] for v in json.loads(r5.stdout)["violations"]},
            )

    def test_rejects_trailing_newline_in_entry_id_and_iso_dates(self) -> None:
        """Fail-closed: ENTRY_ID_RE e ISO_DATE_RE com \\Z + fullmatch devem rejeitar '\\n' final."""
        base = self._load_canonical_cbom()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. entry.id com '\n' final deve ser rejeitado como MALFORMED_METADATA
            bad_id = copy.deepcopy(base)
            bad_id["entries"][0]["id"] = f"{bad_id['entries'][0]['id']}\n"
            p_id = tmp_dir / "trailing_nl_id.json"
            p_id.write_text(json.dumps(bad_id), encoding="utf-8")
            r_id = self._run_verifier("--cbom", str(p_id), "--no-verify-local-paths", "--json")
            self.assertEqual(r_id.returncode, 1, r_id.stdout + r_id.stderr)
            report_id = json.loads(r_id.stdout)
            self.assertIn("MALFORMED_METADATA", {v["code"] for v in report_id["violations"]})

            # 2. last_updated e cutoff_date com '\n' final devem falhar na regex ISO_DATE_RE
            bad_date = copy.deepcopy(base)
            bad_date["last_updated"] = f"{bad_date['last_updated']}\n"
            p_date = tmp_dir / "trailing_nl_date.json"
            p_date.write_text(json.dumps(bad_date), encoding="utf-8")
            r_date = self._run_verifier("--cbom", str(p_date), "--no-verify-local-paths", "--json")
            self.assertEqual(r_date.returncode, 1, r_date.stdout + r_date.stderr)
            report_date = json.loads(r_date.stdout)
            date_violations = [
                v for v in report_date["violations"] if v["code"] == "INVALID_DATE_FORMAT"
            ]
            self.assertTrue(date_violations, report_date["violations"])
            self.assertIn("Data ISO inválida", date_violations[0]["message"])

    def test_rejects_entry_id_with_trailing_newline(self) -> None:
        """Fail-closed F0.1/V-01: `validate_cbom()` deve rejeitar `entries[0]['id']` com `\\n` final."""
        payload = self._load_canonical_cbom()
        payload["entries"][0]["id"] = f"{payload['entries'][0]['id']}\n"

        with tempfile.TemporaryDirectory() as tmp:
            cbom_file = Path(tmp) / "trailing-newline-id.json"
            cbom_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

            report = check_pqc_transition_cbom.validate_cbom(
                cbom_file,
                verify_local_paths=False,
            )
            self.assertFalse(report.ok)
            self.assertTrue(
                any(
                    v.code == "MALFORMED_METADATA" and v.location == "$.entries[0].id"
                    for v in report.violations
                ),
                f"Esperada violação MALFORMED_METADATA em $.entries[0].id; obtido: {report.violations}",
            )


if __name__ == "__main__":
    unittest.main()
