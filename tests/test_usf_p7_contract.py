"""Testes consumidores fail-closed do contrato USF P7 · Unified Studio (?mode=usf-studio).

Verifica:
1. Validação estrita de `governance/usf-p7-contract.v1.json` via `agi_validators.py`.
2. Rejeição fail-closed de mutações nos portões normativos (`Freeze Gate: NOT_AUTHORIZED`,
   `Sem autoridade de segurança`, `USF-FND-003`), chaves desconhecidas, `NaN`/`Infinity`,
   limites RPC (1 MiB / 768 KiB) e violação da Seção 4.10 em `ConformanceReport`.
3. Paridade real entre `governance/usf-p7-contract.v1.json` e `arkhe-ui/src/app/usf-studio-model.ts`.
4. Integração CLI via `scripts/verify_spec_lock.py --usf-p7-contract` e `--usf-p7-audit`.
"""

from __future__ import annotations

import copy
import json
import pathlib
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agi_validators  # noqa: E402

CONTRACT_PATH = REPO_ROOT / "governance" / "usf-p7-contract.v1.json"
TS_MODEL_PATH = REPO_ROOT / "arkhe-ui" / "src" / "app" / "usf-studio-model.ts"
VERIFY_SCRIPT_PATH = REPO_ROOT / "scripts" / "verify_spec_lock.py"


def _sample_valid_audit_bundle() -> dict[str, object]:
    return {
        "schema": "USF-P7-AUDIT-BUNDLE-v1",
        "contract_version": "usf-p7-contract/v1",
        "authority_banner": {
            "security_authority_label": "Sem autoridade de segurança",
            "policy_authority_id": "USF-FND-003",
            "freeze_gate_status": "NOT_AUTHORIZED",
        },
        "active_view": "workspace",
        "epistemic_tau": {
            "state": "HOLD",
            "canonicalTau": "HIPÓTESE",
            "labelPtBr": "HIPÓTESE",
            "justificationPtBr": "Freeze Gate NOT_AUTHORIZED.",
            "provenance": {
                "source": "usf-p7-studio:workspace",
                "receiptDigest": "sha256:77f01a...c209",
                "workloadId": "USF-FND-003",
                "cryptographicallyVerified": False,
            },
        },
        "catalog_summary": {
            "lab_count": 25,
            "family_count": 6,
            "acyclic": True,
            "isolation_dimensions": 13,
        },
        "quarantine_active_count": 1,
        "conformance_report": {
            "verdict": "NOT_CONFORMANT",
            "failed_tests": [],
            "blocked_tests": [],
            "not_run_tests": ["FS-CONF-001"],
            "signature": {
                "profile": "USF-HYBRID-SIG-01",
                "algorithms": ["Ed25519", "ML-DSA-65"],
            },
        },
        "xcf_review": {
            "schema": "USF-XCF-REVIEW-v0.1",
            "total": 9,
            "blockers": 4,
            "reviewed_ids": ["XCF-001"],
        },
    }


def _sample_valid_rpc_envelope() -> dict[str, str]:
    return {
        "protocol": "USF-RPC/1",
        "message_id": "msg-2026-0001",
        "correlation_id": "corr-9925",
        "operation": "rpc.execution.create",
        "sender_principal": "usf://execution/COMPONENT/USF-APP-004",
        "target_service": "usf://control/SERVICE/USF-EXEC-002",
        "policy_decision_id": "pol-dec-4031",
        "timestamp": "2026-12-28T01:30:00Z",
        "expires_at": "2026-12-28T01:35:00Z",
        "nonce": "nonce-a81c0f9e",
        "idempotency_key": "idem-exec-9925",
        "payload_digest": "sha256:4a91f0c2e8b1",
    }


def test_canonical_governance_contract_file_passes_validation() -> None:
    res = agi_validators.validate_usf_p7_contract_file(CONTRACT_PATH)
    assert res.ok, res.errors
    assert res.code == "USF_OK"


def test_contract_matches_arkhe_ui_usf_studio_model_source() -> None:
    """Garante paridade real entre governance/usf-p7-contract.v1.json e usf-studio-model.ts."""
    contract = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
    ts_source = TS_MODEL_PATH.read_text(encoding="utf-8")

    banner = contract["authority_banner"]
    assert banner["security_authority_label"] in ts_source
    assert banner["policy_authority_id"] in ts_source
    assert banner["freeze_gate_status"] in ts_source
    assert contract["audit_export"]["bundle_schema"] in ts_source
    assert contract["audit_export"]["xcf_schema"] in ts_source
    for view_id in contract["views"]:
        assert f"'{view_id}'" in ts_source, f"Visão ausente em usf-studio-model.ts: {view_id}"


def test_authority_banner_rejects_freeze_gate_or_policy_tampering() -> None:
    valid_banner = {
        "security_authority_label": "Sem autoridade de segurança",
        "policy_authority_id": "USF-FND-003",
        "freeze_gate_status": "NOT_AUTHORIZED",
    }
    assert agi_validators.validate_usf_p7_authority_banner(valid_banner).ok

    tampered_gate = {**valid_banner, "freeze_gate_status": "AUTHORIZED"}
    res_gate = agi_validators.validate_usf_p7_authority_banner(tampered_gate)
    assert not res_gate.ok
    assert res_gate.code == "USF_AUTHORITY_VIOLATION"

    tampered_policy = {**valid_banner, "policy_authority_id": "USF-APP-004"}
    assert not agi_validators.validate_usf_p7_authority_banner(tampered_policy).ok

    extra_key = {**valid_banner, "override": True}
    assert not agi_validators.validate_usf_p7_authority_banner(extra_key).ok


def test_rpc_envelope_validation_enforces_required_fields_and_size_limits() -> None:
    env = _sample_valid_rpc_envelope()
    assert agi_validators.validate_usf_p7_rpc_envelope(env, payload_bytes=4096).ok

    missing_nonce = dict(env)
    del missing_nonce["nonce"]
    res_missing = agi_validators.validate_usf_p7_rpc_envelope(missing_nonce)
    assert not res_missing.ok
    assert res_missing.code == "RPC_INVALID_MESSAGE"

    res_payload = agi_validators.validate_usf_p7_rpc_envelope(
        env, payload_bytes=agi_validators.USF_P7_MAX_PAYLOAD_BYTES + 1
    )
    assert not res_payload.ok
    assert res_payload.code == "RPC_RESOURCE_LIMIT"


def test_audit_bundle_and_conformance_fail_closed_rejections() -> None:
    bundle = _sample_valid_audit_bundle()
    assert agi_validators.validate_usf_p7_audit_bundle(bundle).ok

    # Violação da Seção 4.10: CONFORMANT (PASS) com teste em not_run_tests
    bad_conf = copy.deepcopy(bundle)
    bad_conf["conformance_report"]["verdict"] = "CONFORMANT (PASS)"  # type: ignore[index]
    res_conf = agi_validators.validate_usf_p7_audit_bundle(bad_conf)
    assert not res_conf.ok
    assert any("Regra 4.10" in err for err in res_conf.errors)

    # Tentativa de promover tau para VERIFICADO com Freeze Gate NOT_AUTHORIZED
    bad_tau = copy.deepcopy(bundle)
    bad_tau["epistemic_tau"]["state"] = "VERIFICADO"  # type: ignore[index]
    res_tau = agi_validators.validate_usf_p7_audit_bundle(bad_tau)
    assert not res_tau.ok
    assert any("VERIFICADO" in err for err in res_tau.errors)

    # Chave desconhecida no pacote de auditoria
    bad_extra = copy.deepcopy(bundle)
    bad_extra["unexpected_field"] = 123
    assert not agi_validators.validate_usf_p7_audit_bundle(bad_extra).ok


def test_contract_file_rejects_nan_and_duplicate_keys(tmp_path: pathlib.Path) -> None:
    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"schema_version": NaN}', encoding="utf-8")
    res_nan = agi_validators.validate_usf_p7_contract_file(nan_file)
    assert not res_nan.ok
    assert res_nan.code == "USF_CONTRACT_PARSE_ERROR"

    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"schema_version": "a", "schema_version": "b"}', encoding="utf-8")
    res_dup = agi_validators.validate_usf_p7_contract_file(dup_file)
    assert not res_dup.ok
    assert res_dup.code == "USF_CONTRACT_PARSE_ERROR"


def test_verify_spec_lock_cli_validates_usf_p7_contract_and_audit(
    tmp_path: pathlib.Path,
) -> None:
    audit_file = tmp_path / "audit-bundle.json"
    audit_file.write_text(
        json.dumps(_sample_valid_audit_bundle(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    proc = subprocess.run(
        [
            sys.executable,
            str(VERIFY_SCRIPT_PATH),
            "--usf-p7-contract",
            str(CONTRACT_PATH),
            "--usf-p7-audit",
            str(audit_file),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK: contrato USF P7 verificado" in proc.stdout
    assert "OK: pacote de auditoria USF P7 verificado" in proc.stdout

    # Mutação fail-closed no pacote de auditoria deve retornar exit code != 0
    bad_bundle = _sample_valid_audit_bundle()
    bad_bundle["authority_banner"]["freeze_gate_status"] = "AUTHORIZED"  # type: ignore[index]
    audit_file.write_text(json.dumps(bad_bundle), encoding="utf-8")
    proc_fail = subprocess.run(
        [sys.executable, str(VERIFY_SCRIPT_PATH), "--usf-p7-audit", str(audit_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode != 0
    assert "FAIL_CLOSED" in proc_fail.stderr


@pytest.mark.parametrize("bad_view", ["", "unknown-view", "admin-override"])
def test_audit_bundle_rejects_unknown_active_view(bad_view: str) -> None:
    bundle = _sample_valid_audit_bundle()
    bundle["active_view"] = bad_view
    res = agi_validators.validate_usf_p7_audit_bundle(bundle)
    assert not res.ok


def test_p4_r4_arkhe_ui_ci_and_usf_studio_runner_contract() -> None:
    """Garante contrato P4-R4 de instalação limpa (npm ci) e execução obrigatória de UsfStudioView.test.tsx + slop:gate."""
    pkg = json.loads((REPO_ROOT / "arkhe-ui" / "package.json").read_text(encoding="utf-8"))
    scripts = pkg["scripts"]
    assert scripts["test:usf-studio"] == "vitest run src/app/__tests__/UsfStudioView.test.tsx"
    assert scripts["ci:usf-studio"] == "npm run test:usf-studio && npm run slop:gate -- --strict"

    makefile = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "test-arkhe-ui-usf-studio:" in makefile
    assert "cd arkhe-ui && npm ci && npm run ci:usf-studio" in makefile

    workflow = (REPO_ROOT / ".github" / "workflows" / "arkhe-ui-ci.yml").read_text(encoding="utf-8")
    assert "usf-studio-gate:" in workflow
    assert "run: npm ci" in workflow
    assert "run: npm run ci:usf-studio" in workflow
    assert '"usf-studio-gate:${RES_USF_STUDIO_GATE}"' in workflow

    test_file = (
        REPO_ROOT / "arkhe-ui" / "src" / "app" / "__tests__" / "UsfStudioView.test.tsx"
    ).read_text(encoding="utf-8")
    assert "ADV-SA-02 / FC-10" in test_file
    assert "TARGET_AUTH_REJECTED" in test_file
