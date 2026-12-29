"""Testes unitários de regressão para o portão de paridade `check_agievm_seams_parity.py`."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "tools" / "scripts" / "check_agievm_seams_parity.py"
MANIFEST_PATH = ROOT / "lean-ethereum" / "agievm_manifest.json"
SEAMS_DIR = ROOT / "lean-ethereum" / "AgievmSeams"
ROOT_MODULE = ROOT / "lean-ethereum" / "AgievmSeams.lean"

NEW_G0_AND_CLAIM_CODES = (
    "REJECTED_UNREGISTERED_CLAIM",
    "REJECTED_MISSING_IDENTITY_PROOF",
    "REJECTED_INVALID_IDENTITY_PROOF",
    "REJECTED_IDENTITY_NULLIFIER_REPLAY",
    "REJECTED_IDENTITY_EXPIRED",
    "REJECTED_IDENTITY_REVOKED",
    "REJECTED_UNAUTHORIZED_ISSUER",
    "REJECTED_IDENTITY_POLICY_MISMATCH",
)
SEAM_S6_CODES = (
    "WARDEN_HOLD",
    "REJECTED_AXIOMATIC_INVARIANT",
    "REJECTED_SEAM_S6_UNAVAILABLE",
)
SYNCED_11_REASON_CODES = (
    "REJECTED_POLICY_SCOPE_MISMATCH",
    "REJECTED_GAS_LIMIT_EXCEEDED",
    "REJECTED_HTN_STEP_OUT_OF_ORDER",
    "REJECTED_HTN_PARENT_NOT_ANCHORED",
    "REJECTED_HTN_VERIFIER_UNSET",
    "REJECTED_HTN_INVALID_PLAN",
    "REJECTED_MISSING_ABLATION_EVIDENCE",
    "REJECTED_ABLATION_NOT_SIGNIFICANT",
    "REJECTED_SEAM_S7_REVOKED",
    "REJECTED_INVALID_INFERENCE_RECEIPT",
    "REJECTED_MODEL_WEIGHTS_MISMATCH",
)
SYNCED_6_REASON_CODES = (
    "REJECTED_MODEL_REFUTED",
    "REJECTED_STALE_POLICY_EPOCH",
    "REJECTED_OOD_HORIZON_VIOLATION",
    "REJECTED_PLAN_HALTED",
    "REJECTED_WORKLOAD_ID_MISMATCH",
    "REJECTED_MISSING_PREREG_REFUTATION",
)


def _run_parity(
    manifest: Path,
    seams_dir: Path,
    root_module: Path,
    expected_sha256: str | None = None,
    arkhe_chain_dir: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [
        sys.executable,
        str(SCRIPT_PATH),
        "--manifest",
        str(manifest),
        "--seams-dir",
        str(seams_dir),
        "--root-module",
        str(root_module),
    ]
    if expected_sha256 is not None:
        cmd.extend(["--expected-manifest-sha256", expected_sha256])
    if arkhe_chain_dir is not None:
        cmd.extend(["--arkhe-chain-dir", str(arkhe_chain_dir)])
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def _sync_synthetic_manifest_sources(manifest_path: Path, chain_dir: Path) -> None:
    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    seams = manifest_data["seams"]
    sources = seams["sources"]
    for source_key, entry in sources.items():
        sol_path = chain_dir / entry["path"]
        if sol_path.is_file():
            entry["sha256"] = hashlib.sha256(sol_path.read_bytes()).hexdigest()
    seams_body = {k: v for k, v in seams.items() if k != "seams_sha256"}
    seams["seams_sha256"] = hashlib.sha256(
        json.dumps(seams_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    ).hexdigest()
    manifest_path.write_text(json.dumps(manifest_data, indent=2) + "\n", encoding="utf-8")


def _write_synthetic_arkhe_chain(
    base_dir: Path,
    manifest: dict[str, object],
    manifest_path: Path | None = None,
) -> Path:
    src_dir = base_dir / "contracts" / "agievm" / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    seams = manifest["seams"]
    assert isinstance(seams, dict)
    sol_codes = list(seams["reason_codes"])
    rc_lines = [
        "// SPDX-License-Identifier: Apache-2.0",
        "pragma solidity 0.8.28;",
        "library ReasonCodes {",
        *[f'    bytes32 internal constant {c} = keccak256("{c}");' for c in sol_codes],
        '    bytes32 internal constant PROOF_SCHEME_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");',
        '    bytes32 internal constant SCHEME_ECDSA_SECP256K1 = keccak256("ECDSA_SECP256K1");',
        "}",
    ]
    (src_dir / "ReasonCodes.sol").write_text("\n".join(rc_lines) + "\n", encoding="utf-8")
    (src_dir / "IChatModel.sol").write_text(
        "interface IChatModel {\n"
        "    struct Answer {\n"
        "        bytes read;\n"
        "        bytes reply;\n"
        "        bytes32 seed;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (src_dir / "SafetyPlane.sol").write_text(
        "contract SafetyPlane {\n"
        '    bytes32 public constant RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST = keccak256("SET_ACTIVE_ENVELOPE_DIGEST");\n'
        '    bytes32 public constant RECOVERY_SET_AUTHORIZED_ATTENDANT = keccak256("SET_AUTHORIZED_ATTENDANT");\n'
        '    bytes32 public constant RECOVERY_STAGE_POLICY_EPOCH = keccak256("STAGE_POLICY_EPOCH");\n'
        '    bytes32 public constant RECOVERY_ACTIVATE_POLICY_EPOCH = keccak256("ACTIVATE_POLICY_EPOCH");\n'
        '    bytes32 public constant RECOVERY_SET_MODEL_ALLOWED = keccak256("SET_MODEL_ALLOWED");\n'
        '    bytes32 public constant RECOVERY_SET_HEARTBEAT_RELAYER = keccak256("SET_HEARTBEAT_RELAYER");\n'
        '    bytes32 public constant RECOVERY_SET_WINDOW_CONFIG = keccak256("SET_WINDOW_CONFIG");\n'
        '    bytes32 public constant RECOVERY_SET_MODEL_WINDOW_BUDGET = keccak256("SET_MODEL_WINDOW_BUDGET");\n'
        '    bytes32 public constant RECOVERY_SET_DEFAULT_MAX_GAS = keccak256("SET_DEFAULT_MAX_GAS");\n'
        '    bytes32 public constant RECOVERY_SET_MODEL_MAX_GAS = keccak256("SET_MODEL_MAX_GAS");\n'
        '    bytes32 public constant RECOVERY_SET_STRICT_CONSENT_REGISTRY = keccak256("SET_STRICT_CONSENT_REGISTRY");\n'
        '    bytes32 public constant RECOVERY_SET_PROHIBITED_PII_SCOPE = keccak256("SET_PROHIBITED_PII_SCOPE");\n'
        '    bytes32 public constant RECOVERY_REGISTER_CONSENT_SCOPE = keccak256("REGISTER_CONSENT_SCOPE");\n'
        '    bytes32 public constant RECOVERY_SET_CONSENT_SCOPE = keccak256("SET_CONSENT_SCOPE");\n'
        "    function _authorizeAdminOrQuorum(bytes32 actionType, bytes32 targetId) private {\n"
        "        if (!triumvirateConfigured) {\n"
        "            _checkAdmin();\n"
        "            return;\n"
        "        }\n"
        "        _checkWarden();\n"
        "        _consumeRecoveryQuorum(actionType, targetId);\n"
        "    }\n"
        "    function setActiveEnvelopeDigest(bytes32 envelopeDigest) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST, keccak256(abi.encode(envelopeDigest)));\n"
        "    }\n"
        "    function setAuthorizedAttendant(address attendant, bool allowed) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_AUTHORIZED_ATTENDANT, keccak256(abi.encode(attendant, allowed)));\n"
        "    }\n"
        "    function stagePolicyEpoch(bytes32 policyId, uint256 policyVersion, bool reqClaim, bool reqScope) external returns (uint256) {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_STAGE_POLICY_EPOCH, keccak256(abi.encode(policyId, policyVersion, reqClaim, reqScope)));\n"
        "        return 1;\n"
        "    }\n"
        "    function activatePolicyEpoch(uint256 epochId) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_ACTIVATE_POLICY_EPOCH, keccak256(abi.encode(epochId)));\n"
        "    }\n"
        "    function setModelAllowed(bytes32 modelId, bool allowed) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_ALLOWED, keccak256(abi.encode(modelId, allowed)));\n"
        "    }\n"
        "    function setHeartbeatRelayer(address relayer) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_HEARTBEAT_RELAYER, keccak256(abi.encode(relayer)));\n"
        "    }\n"
        "    function setWindowConfig(uint64 windowDuration_, uint256 defaultWindowBudget_) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_WINDOW_CONFIG, keccak256(abi.encode(windowDuration_, defaultWindowBudget_)));\n"
        "    }\n"
        "    function setModelWindowBudget(bytes32 modelId, uint256 budget) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_WINDOW_BUDGET, keccak256(abi.encode(modelId, budget)));\n"
        "    }\n"
        "    function setDefaultMaxGas(uint256 maxGas) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_DEFAULT_MAX_GAS, keccak256(abi.encode(maxGas)));\n"
        "    }\n"
        "    function setModelMaxGas(bytes32 modelId, uint256 maxGas) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_MAX_GAS, keccak256(abi.encode(modelId, maxGas)));\n"
        "    }\n"
        "    function setStrictConsentRegistry(bool enabled) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_STRICT_CONSENT_REGISTRY, keccak256(abi.encode(enabled)));\n"
        "    }\n"
        "    function setProhibitedPiiScope(bytes32 scope, bool prohibited) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_SET_PROHIBITED_PII_SCOPE, keccak256(abi.encode(scope, prohibited)));\n"
        "    }\n"
        "    function registerConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external {\n"
        "        _authorizeAdminOrQuorum(RECOVERY_REGISTER_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));\n"
        "    }\n"
        "    function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external onlyWarden {\n"
        "        _consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));\n"
        "    }\n"
        "    function canPerformContainment(address account, ContainmentDomain domain) public view returns (bool) {\n"
        "        if (account == address(0)) return false;\n"
        "        if (isWarden(account)) return true;\n"
        "        if (domain == ContainmentDomain.EXECUTION_AND_MODEL) return account == guardianAlpha;\n"
        "        if (domain == ContainmentDomain.PROPOSAL_AND_ATTENDANT) return account == guardianBeta;\n"
        "        if (domain == ContainmentDomain.CONSENT_COMPLIANCE) return account == guardianGamma;\n"
        "        return false;\n"
        "    }\n"
        "    function isActionAllowed(bytes32 proposalHash, bytes32 modelId) public view returns (bool, bytes32) {\n"
        "        if (requireRegisteredClaim) { return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM); }\n"
        "        if (!allowedModels[modelId]) { return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED); }\n"
        "        return (true, ReasonCodes.APPROVED);\n"
        "    }\n"
        "    function consumeActionBudget(bytes32, bytes32 modelId, bytes32) external returns (bool, bytes32) {\n"
        "        windowActionCount[modelId][0] += 1;\n"
        "        return (true, ReasonCodes.APPROVED);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (src_dir / "ActionGate.sol").write_text(
        "contract ActionGate {\n"
        "    uint8 public constant TAU_CONFIRMADO = 0;\n"
        "    uint8 public constant TAU_REPORTADO = 1;\n"
        "    uint8 public constant TAU_DERIVADO = 2;\n"
        "    uint8 public constant TAU_HIPOTESE = 3;\n"
        "    uint8 public constant TAU_NAO_ENCONTRADO = 4;\n"
        "    function _verifyAttestedTrust(bytes32 signerKey) internal view returns (bool ok, bytes32 reasonCode) {\n"
        "        if (!trustEnforcementEnabled) { return (true, ReasonCodes.APPROVED); }\n"
        "        TrustAttestation storage att = agentTrust[signerKey];\n"
        "        if (!att.attested || att.evidenceDigest == bytes32(0) || att.tauLabel == TAU_HIPOTESE || att.tauLabel >= TAU_NAO_ENCONTRADO) {\n"
        "            return (false, ReasonCodes.REJECTED_LOW_TRUST);\n"
        "        }\n"
        "        return (true, ReasonCodes.APPROVED);\n"
        "    }\n"
        "    function _preflightAndExecute() internal {\n"
        "        _verifyIdentityG0();\n"
        "        safetyPlane.evaluateAction();\n"
        "        _consumeIdentityG0();\n"
        "        IChatModel(modelAddr).chat(req.prompt);\n"
        "    }\n"
        "    function classifyAgencyThreshold(ActionType actionType) public pure returns (AgencyThreshold) {\n"
        "        if (actionType == ActionType.CHAT) { return AgencyThreshold.EPISTEMIC_ADVISORY; }\n"
        "        return AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE;\n"
        "    }\n"
        "    function _advisoryOnlyReason() internal pure returns (bytes32) {\n"
        "        return ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY;\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    (src_dir / "ModelRegistry.sol").write_text(
        "contract ModelRegistry {\n"
        "    error InvalidArchExpressivityDigest();\n"
        "    event ModelExpressivityBound(bytes32 indexed modelId, uint8 expressivityClass, bytes32 archExpressivityDigest);\n"
        "    mapping(bytes32 => bytes32) private _modelArchExpressivityDigests;\n"
        "    function bindModelExpressivity(bytes32 modelId, uint8 expressivityClass, bytes32 archExpressivityDigest) external {\n"
        "        if (archExpressivityDigest == bytes32(0)) revert InvalidArchExpressivityDigest();\n"
        "        _modelArchExpressivityDigests[modelId] = archExpressivityDigest;\n"
        "        emit ModelExpressivityBound(modelId, expressivityClass, archExpressivityDigest);\n"
        "    }\n"
        "    function modelArchExpressivityDigest(bytes32 modelId) external view returns (bytes32) {\n"
        "        return _modelArchExpressivityDigests[modelId];\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    contract_dir = base_dir / "cognition" / "arkhe-runtime" / "arkhe_runtime"
    contract_dir.mkdir(parents=True, exist_ok=True)
    (contract_dir / "experiment_contract.py").write_text(
        "from enum import Enum\n"
        "from dataclasses import dataclass\n\n"
        "class TaskState(str, Enum):\n"
        '    OPEN = "OPEN"\n'
        '    IN_PROGRESS = "IN_PROGRESS"\n'
        '    AWAITING_EVIDENCE = "AWAITING_EVIDENCE"\n'
        '    INCONCLUSIVE = "INCONCLUSIVE"\n'
        '    FAILED = "FAILED"\n'
        '    BLOCKED = "BLOCKED"\n'
        '    INVALIDATED = "INVALIDATED"\n'
        '    VALIDATED = "VALIDATED"\n\n'
        "class EvaluationOutcome(str, Enum):\n"
        '    PASS = "pass"\n'
        '    FAIL = "fail"\n'
        '    INCONCLUSIVE = "inconclusive"\n\n'
        "@dataclass(frozen=True)\n"
        "class AcceptanceCriteria:\n"
        "    approval_conditions: tuple[str, ...]\n"
        "    refutation_conditions: tuple[str, ...]\n\n"
        "def evaluate_task_completion(outcome: EvaluationOutcome, blocked: bool = False):\n"
        "    if blocked:\n"
        "        return (TaskState.BLOCKED, ('blocked',))\n"
        "    if outcome is EvaluationOutcome.FAIL:\n"
        "        return (TaskState.FAILED, ('criteria_refuted',))\n"
        "    if outcome is EvaluationOutcome.INCONCLUSIVE:\n"
        "        return (TaskState.INCONCLUSIVE, ('inconclusive_measurement',))\n"
        "    return (TaskState.VALIDATED, ('all_criteria_and_independent_evidence_verified',))\n",
        encoding="utf-8",
    )
    if manifest_path is not None:
        _sync_synthetic_manifest_sources(manifest_path, base_dir)
    return base_dir


class TestAgievmSeamsParity(unittest.TestCase):
    """Garante que o portão de paridade passa no estado canônico e falha em qualquer regressão."""

    def _copy_fixture(self, tmp_dir: Path) -> tuple[Path, Path, Path]:
        manifest = tmp_dir / "agievm_manifest.json"
        seams_dir = tmp_dir / "AgievmSeams"
        root_module = tmp_dir / "AgievmSeams.lean"
        shutil.copy2(MANIFEST_PATH, manifest)
        shutil.copytree(SEAMS_DIR, seams_dir)
        shutil.copy2(ROOT_MODULE, root_module)
        return manifest, seams_dir, root_module

    def test_repository_state_passes_parity(self) -> None:
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        expected_count = len(manifest["seams"]["reason_codes"])
        proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn(f"{expected_count}/{expected_count} códigos Solidity", proc.stdout)
        self.assertIn("3/3 campos de `IChatModel.Answer`", proc.stdout)

    def test_fails_when_safety_veto_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            rc_path = seams_dir / "ReasonCodes.lean"
            content = rc_path.read_text(encoding="utf-8").replace("  | SAFETY_VETO\n", "")
            rc_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SAFETY_VETO", proc.stderr)

    def test_fails_when_rejected_indeterminate_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            rc_path = seams_dir / "ReasonCodes.lean"
            content = rc_path.read_text(encoding="utf-8").replace(
                "  | REJECTED_INDETERMINATE\n", ""
            )
            rc_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("REJECTED_INDETERMINATE", proc.stderr)

    def test_fails_when_any_g0_or_claim_code_is_removed(self) -> None:
        for code in NEW_G0_AND_CLAIM_CODES:
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as tmp:
                    manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                    rc_path = seams_dir / "ReasonCodes.lean"
                    content = rc_path.read_text(encoding="utf-8").replace(f"  | {code}\n", "")
                    rc_path.write_text(content, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)

    def test_fails_when_require_registered_claim_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            sp_path = seams_dir / "SafetyPlane.lean"
            content = sp_path.read_text(encoding="utf-8").replace(
                "require_registered_claim", "claim_guard_removed"
            )
            sp_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("require_registered_claim", proc.stderr)

    def test_fails_when_g0_step0_verify_identity_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "verifyIdentityG0", "verifyIdentityRemoved"
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("verifyIdentityG0", proc.stderr)

    def test_fails_when_g0_step7_consume_identity_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "consumeIdentityG0", "consumeIdentityRemoved"
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("consumeIdentityG0", proc.stderr)

    def test_fails_when_g_fail_or_seam_s7_code_is_removed(self) -> None:
        for code in ("G_FAIL", "REJECTED_SEAM_S7_MISSING", "REJECTED_SEAM_S7_FAILED"):
            with tempfile.TemporaryDirectory() as tmp:
                manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                rc_path = seams_dir / "ReasonCodes.lean"
                content = rc_path.read_text(encoding="utf-8").replace(f"  | {code}\n", "")
                rc_path.write_text(content, encoding="utf-8")

                proc = _run_parity(manifest, seams_dir, root_module)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(code, proc.stderr)

    def test_fails_when_seam_s6_code_is_removed_from_lean(self) -> None:
        for code in SEAM_S6_CODES:
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as tmp:
                    manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                    rc_path = seams_dir / "ReasonCodes.lean"
                    content = rc_path.read_text(encoding="utf-8").replace(f"  | {code}\n", "")
                    rc_path.write_text(content, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)

    def test_fails_when_seam_s6_code_is_missing_from_manifest(self) -> None:
        for code in SEAM_S6_CODES:
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as tmp:
                    manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
                    manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
                    seams = manifest_data["seams"]
                    seams["reason_codes"] = [c for c in seams["reason_codes"] if c != code]
                    seams_body = {k: v for k, v in seams.items() if k != "seams_sha256"}
                    seams["seams_sha256"] = hashlib.sha256(
                        json.dumps(seams_body, separators=(",", ":"), sort_keys=True).encode(
                            "utf-8"
                        )
                    ).hexdigest()
                    manifest.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("construtor extra não registrado no manifesto", proc.stderr)
                    self.assertIn(code, proc.stderr)

    def test_fails_when_seam_s6_code_is_missing_from_solidity(self) -> None:
        for code in SEAM_S6_CODES:
            with self.subTest(code=code):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_path = Path(tmp)
                    manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
                    manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
                    chain_dir = _write_synthetic_arkhe_chain(
                        tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
                    )
                    rc_sol = chain_dir / "contracts" / "agievm" / "src" / "ReasonCodes.sol"
                    rc_sol.write_text(
                        rc_sol.read_text(encoding="utf-8").replace(
                            f'    bytes32 internal constant {code} = keccak256("{code}");\n',
                            "",
                        ),
                        encoding="utf-8",
                    )

                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn("código do manifesto ausente em ReasonCodes.sol", proc.stderr)
                    self.assertIn(code, proc.stderr)

    def test_fails_when_answer_read_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            cm_path = seams_dir / "ChatModel.lean"
            content = cm_path.read_text(encoding="utf-8").replace("  read : Prompt\n", "")
            cm_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Answer", proc.stderr)
            self.assertIn("read", proc.stderr)

    def test_fails_when_model_id_is_added_to_answer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            cm_path = seams_dir / "ChatModel.lean"
            content = cm_path.read_text(encoding="utf-8").replace(
                "  seed : Seed\n", "  seed : Seed\n  model_id : ModelId\n"
            )
            cm_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("model_id", proc.stderr)

    def test_fails_when_replay_couples_to_safety_plane(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            replay_path = seams_dir / "Replay.lean"
            content = replay_path.read_text(encoding="utf-8").replace(
                "    (registry : ModelRegistry)\n",
                "    (registry : ModelRegistry)\n    (safetyPlane : SafetyPlane)\n",
            )
            replay_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SafetyPlane", proc.stderr)

    def test_fails_when_replay_is_removed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            replay_path = seams_dir / "Replay.lean"
            content = replay_path.read_text(encoding="utf-8").replace(
                "def replay", "def replayRemoved"
            )
            replay_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("def replay", proc.stderr)

    def test_fails_when_legacy_gate_status_is_reintroduced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            content = (
                root_module.read_text(encoding="utf-8")
                + "\ninductive GateStatus where | ACCEPTED\n"
            )
            root_module.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("GateStatus", proc.stderr)

    def test_fails_when_high_s_returns_rejected_high_s_signature(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "  else if !sig.lowS then\n    (false, .REJECTED_INVALID_SIGNATURE)",
                "  else if !sig.lowS then\n    (false, .REJECTED_HIGH_S_SIGNATURE)",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("REJECTED_HIGH_S_SIGNATURE", proc.stderr)

    def test_fails_when_evaluate_action_loses_window_budget_increment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            sp_path = seams_dir / "SafetyPlane.lean"
            content = sp_path.read_text(encoding="utf-8").replace(
                "window_action_count + 1",
                "window_action_count",
            )
            sp_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("window_action_count + 1", proc.stderr)

    def test_supports_consume_action_budget_mode_for_pr794(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            manifest_data["budget_consumption_mode"] = "consumeActionBudget"
            manifest.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            sp_path = seams_dir / "SafetyPlane.lean"
            sp_text = sp_path.read_text(encoding="utf-8").replace(
                "window_action_count + 1", "window_action_count"
            )
            sp_text += (
                "\ndef SafetyPlane.consumeActionBudget (sp : SafetyPlane) : SafetyPlane :=\n"
                "  { sp with window_action_count := sp.window_action_count + 1 }\n"
            )
            sp_path.write_text(sp_text, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

    def test_fails_when_obsolete_action_gate_symbol_is_reintroduced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8") + "\n-- _preflightAndResolve\n"
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("_preflightAndResolve", proc.stderr)

    def test_live_arkhe_chain_dir_passes_and_detects_solidity_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            seams_codes = manifest_data["seams"]["reason_codes"]
            self.assertEqual(len(seams_codes), 96)
            for code in SYNCED_11_REASON_CODES + SYNCED_6_REASON_CODES:
                self.assertIn(code, seams_codes)
            for code in (
                "REJECTED_EP_QUORUM_NOT_FOUND",
                "REJECTED_EP_QUORUM_REVOKED",
                "REJECTED_EP_QUORUM_INVALID_WINDOW",
                "REJECTED_EP_QUORUM_EXPIRED",
                "REJECTED_EP_QUORUM_INSUFFICIENT",
                "REJECTED_EP_QUORUM_OUT_OF_ORDER",
                "REJECTED_EP_QUORUM_RISK_MISMATCH",
                "REJECTED_EP_QUORUM_LEASH_REQUIRED",
                "REJECTED_EP_QUORUM_LEASH_INVALID",
                "REJECTED_EP_QUORUM_LEASH_EXPIRED",
                "REJECTED_EP_QUORUM_ZOMBIE_BOUND_VIOLATION",
            ):
                self.assertIn(code, seams_codes)

            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            ok_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)
            self.assertIn("96/96 códigos Solidity", ok_proc.stdout)

            # Injetar código Solidity não mapeado deve falhar com exit code 1.
            rc_sol = chain_dir / "contracts" / "agievm" / "src" / "ReasonCodes.sol"
            original_rc_sol = rc_sol.read_text(encoding="utf-8")
            rc_sol.write_text(
                original_rc_sol.replace(
                    "}",
                    '    bytes32 internal constant REJECTED_UNMAPPED_DRIFT = keccak256("REJECTED_UNMAPPED_DRIFT");\n}\n',
                ),
                encoding="utf-8",
            )
            drift_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(drift_proc.returncode, 1)
            self.assertIn("REJECTED_UNMAPPED_DRIFT", drift_proc.stderr)
            rc_sol.write_text(original_rc_sol, encoding="utf-8")

            # Remover qualquer um dos códigos sincronizados (11 anteriores + 6 novos) em Lean ou Solidity deve falhar.
            rc_lean = seams_dir / "ReasonCodes.lean"
            original_rc_lean = rc_lean.read_text(encoding="utf-8")
            for code in SYNCED_11_REASON_CODES + SYNCED_6_REASON_CODES:
                with self.subTest(removed_lean_code=code):
                    rc_lean.write_text(
                        original_rc_lean.replace(f"  | {code}\n", ""),
                        encoding="utf-8",
                    )
                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)
                    rc_lean.write_text(original_rc_lean, encoding="utf-8")

                with self.subTest(removed_sol_code=code):
                    rc_sol.write_text(
                        original_rc_sol.replace(
                            f'    bytes32 internal constant {code} = keccak256("{code}");\n',
                            "",
                        ),
                        encoding="utf-8",
                    )
                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)
                    rc_sol.write_text(original_rc_sol, encoding="utf-8")

            # Layout com helpers delegados (SafetyPlane._isActionAllowed, ActionGate._evaluateSafetyPlane e _invokeChatModel).
            sp_sol = chain_dir / "contracts" / "agievm" / "src" / "SafetyPlane.sol"
            ag_sol = chain_dir / "contracts" / "agievm" / "src" / "ActionGate.sol"
            delegated_sp = (
                "contract SafetyPlane {\n"
                '    bytes32 public constant RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST = keccak256("SET_ACTIVE_ENVELOPE_DIGEST");\n'
                '    bytes32 public constant RECOVERY_SET_AUTHORIZED_ATTENDANT = keccak256("SET_AUTHORIZED_ATTENDANT");\n'
                '    bytes32 public constant RECOVERY_STAGE_POLICY_EPOCH = keccak256("STAGE_POLICY_EPOCH");\n'
                '    bytes32 public constant RECOVERY_ACTIVATE_POLICY_EPOCH = keccak256("ACTIVATE_POLICY_EPOCH");\n'
                '    bytes32 public constant RECOVERY_SET_MODEL_ALLOWED = keccak256("SET_MODEL_ALLOWED");\n'
                '    bytes32 public constant RECOVERY_SET_HEARTBEAT_RELAYER = keccak256("SET_HEARTBEAT_RELAYER");\n'
                '    bytes32 public constant RECOVERY_SET_WINDOW_CONFIG = keccak256("SET_WINDOW_CONFIG");\n'
                '    bytes32 public constant RECOVERY_SET_MODEL_WINDOW_BUDGET = keccak256("SET_MODEL_WINDOW_BUDGET");\n'
                '    bytes32 public constant RECOVERY_SET_DEFAULT_MAX_GAS = keccak256("SET_DEFAULT_MAX_GAS");\n'
                '    bytes32 public constant RECOVERY_SET_MODEL_MAX_GAS = keccak256("SET_MODEL_MAX_GAS");\n'
                '    bytes32 public constant RECOVERY_SET_STRICT_CONSENT_REGISTRY = keccak256("SET_STRICT_CONSENT_REGISTRY");\n'
                '    bytes32 public constant RECOVERY_SET_PROHIBITED_PII_SCOPE = keccak256("SET_PROHIBITED_PII_SCOPE");\n'
                '    bytes32 public constant RECOVERY_REGISTER_CONSENT_SCOPE = keccak256("REGISTER_CONSENT_SCOPE");\n'
                '    bytes32 public constant RECOVERY_SET_CONSENT_SCOPE = keccak256("SET_CONSENT_SCOPE");\n'
                "    function _authorizeAdminOrQuorum(bytes32 actionType, bytes32 targetId) private {\n"
                "        if (!triumvirateConfigured) {\n"
                "            _checkAdmin();\n"
                "            return;\n"
                "        }\n"
                "        _checkWarden();\n"
                "        _consumeRecoveryQuorum(actionType, targetId);\n"
                "    }\n"
                "    function setActiveEnvelopeDigest(bytes32 envelopeDigest) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST, keccak256(abi.encode(envelopeDigest)));\n"
                "    }\n"
                "    function setAuthorizedAttendant(address attendant, bool allowed) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_AUTHORIZED_ATTENDANT, keccak256(abi.encode(attendant, allowed)));\n"
                "    }\n"
                "    function stagePolicyEpoch(bytes32 policyId, uint256 policyVersion, bool reqClaim, bool reqScope) external returns (uint256) {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_STAGE_POLICY_EPOCH, keccak256(abi.encode(policyId, policyVersion, reqClaim, reqScope)));\n"
                "        return 1;\n"
                "    }\n"
                "    function activatePolicyEpoch(uint256 epochId) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_ACTIVATE_POLICY_EPOCH, keccak256(abi.encode(epochId)));\n"
                "    }\n"
                "    function setModelAllowed(bytes32 modelId, bool allowed) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_ALLOWED, keccak256(abi.encode(modelId, allowed)));\n"
                "    }\n"
                "    function setHeartbeatRelayer(address relayer) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_HEARTBEAT_RELAYER, keccak256(abi.encode(relayer)));\n"
                "    }\n"
                "    function setWindowConfig(uint64 windowDuration_, uint256 defaultWindowBudget_) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_WINDOW_CONFIG, keccak256(abi.encode(windowDuration_, defaultWindowBudget_)));\n"
                "    }\n"
                "    function setModelWindowBudget(bytes32 modelId, uint256 budget) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_WINDOW_BUDGET, keccak256(abi.encode(modelId, budget)));\n"
                "    }\n"
                "    function setDefaultMaxGas(uint256 maxGas) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_DEFAULT_MAX_GAS, keccak256(abi.encode(maxGas)));\n"
                "    }\n"
                "    function setModelMaxGas(bytes32 modelId, uint256 maxGas) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_MODEL_MAX_GAS, keccak256(abi.encode(modelId, maxGas)));\n"
                "    }\n"
                "    function setStrictConsentRegistry(bool enabled) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_STRICT_CONSENT_REGISTRY, keccak256(abi.encode(enabled)));\n"
                "    }\n"
                "    function setProhibitedPiiScope(bytes32 scope, bool prohibited) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_SET_PROHIBITED_PII_SCOPE, keccak256(abi.encode(scope, prohibited)));\n"
                "    }\n"
                "    function registerConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external {\n"
                "        _authorizeAdminOrQuorum(RECOVERY_REGISTER_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));\n"
                "    }\n"
                "    function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external onlyWarden {\n"
                "        _consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));\n"
                "    }\n"
                "    function canPerformContainment(address account, ContainmentDomain domain) public view returns (bool) {\n"
                "        if (account == address(0)) return false;\n"
                "        if (isWarden(account)) return true;\n"
                "        if (domain == ContainmentDomain.EXECUTION_AND_MODEL) return account == guardianAlpha;\n"
                "        if (domain == ContainmentDomain.PROPOSAL_AND_ATTENDANT) return account == guardianBeta;\n"
                "        if (domain == ContainmentDomain.CONSENT_COMPLIANCE) return account == guardianGamma;\n"
                "        return false;\n"
                "    }\n"
                "    function isActionAllowed(bytes32 proposalHash, bytes32 modelId) public view returns (bool, bytes32) {\n"
                "        return _isActionAllowed(proposalHash, modelId, bytes32(0), false);\n"
                "    }\n"
                "    function _isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32, bool) internal view returns (bool, bytes32) {\n"
                "        if (requireRegisteredClaim) { return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM); }\n"
                "        if (!allowedModels[modelId]) { return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED); }\n"
                "        return (true, ReasonCodes.APPROVED);\n"
                "    }\n"
                "    function consumeActionBudget(bytes32, bytes32 modelId, bytes32) external returns (bool, bytes32) {\n"
                "        windowActionCount[modelId][0] += 1;\n"
                "        return (true, ReasonCodes.APPROVED);\n"
                "    }\n"
                "}\n"
            )
            delegated_ag = (
                "contract ActionGate {\n"
                "    uint8 public constant TAU_CONFIRMADO = 0;\n"
                "    uint8 public constant TAU_REPORTADO = 1;\n"
                "    uint8 public constant TAU_DERIVADO = 2;\n"
                "    uint8 public constant TAU_HIPOTESE = 3;\n"
                "    uint8 public constant TAU_NAO_ENCONTRADO = 4;\n"
                "    function _verifyAttestedTrust(bytes32 signerKey) internal view returns (bool ok, bytes32 reasonCode) {\n"
                "        if (!trustEnforcementEnabled) { return (true, ReasonCodes.APPROVED); }\n"
                "        TrustAttestation storage att = agentTrust[signerKey];\n"
                "        if (!att.attested || att.evidenceDigest == bytes32(0) || att.tauLabel == TAU_HIPOTESE || att.tauLabel >= TAU_NAO_ENCONTRADO) {\n"
                "            return (false, ReasonCodes.REJECTED_LOW_TRUST);\n"
                "        }\n"
                "        return (true, ReasonCodes.APPROVED);\n"
                "    }\n"
                "    function _preflightAndExecute() internal {\n"
                "        _verifyIdentityG0();\n"
                "        _evaluateSafetyPlane();\n"
                "        _consumeIdentityG0();\n"
                "        _invokeChatModel(modelAddr, req.prompt, maxGas);\n"
                "    }\n"
                "    function _evaluateSafetyPlane() internal returns (bool, bytes32) {\n"
                "        return safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);\n"
                "    }\n"
                "    function _invokeChatModel(address modelAddr, bytes memory prompt, uint256 maxGas) internal view returns (bool, IChatModel.Answer memory ans) {\n"
                "        try IChatModel(modelAddr).chat{gas: maxGas}(prompt) returns (IChatModel.Answer memory a) { return (true, a); } catch { return (false, ans); }\n"
                "    }\n"
                "    function classifyAgencyThreshold(ActionType actionType) public pure returns (AgencyThreshold) {\n"
                "        if (actionType == ActionType.CHAT) { return AgencyThreshold.EPISTEMIC_ADVISORY; }\n"
                "        return AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE;\n"
                "    }\n"
                "    function _advisoryOnlyReason() internal pure returns (bytes32) {\n"
                "        return ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY;\n"
                "    }\n"
                "}\n"
            )
            sp_sol.write_text(delegated_sp, encoding="utf-8")
            ag_sol.write_text(delegated_ag, encoding="utf-8")
            _sync_synthetic_manifest_sources(manifest, chain_dir)

            delegated_ok = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(
                delegated_ok.returncode, 0, msg=delegated_ok.stdout + delegated_ok.stderr
            )

            # Mutação 1: inverter requireRegisteredClaim e allowedModels[modelId] em _isActionAllowed deve falhar.
            sp_sol.write_text(
                delegated_sp.replace(
                    "        if (requireRegisteredClaim) { return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM); }\n"
                    "        if (!allowedModels[modelId]) { return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED); }\n",
                    "        if (!allowedModels[modelId]) { return (false, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED); }\n"
                    "        if (requireRegisteredClaim) { return (false, ReasonCodes.REJECTED_UNREGISTERED_CLAIM); }\n",
                ),
                encoding="utf-8",
            )
            sp_order_fail = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(sp_order_fail.returncode, 1)
            self.assertIn("requireRegisteredClaim", sp_order_fail.stderr)
            sp_sol.write_text(delegated_sp, encoding="utf-8")

            # Mutação 2: inverter G0 (_verifyIdentityG0) e SafetyPlane (_evaluateSafetyPlane) deve falhar.
            ag_sol.write_text(
                delegated_ag.replace(
                    "        _verifyIdentityG0();\n        _evaluateSafetyPlane();\n",
                    "        _evaluateSafetyPlane();\n        _verifyIdentityG0();\n",
                ),
                encoding="utf-8",
            )
            g0_order_fail = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(g0_order_fail.returncode, 1)
            self.assertIn("_verifyIdentityG0", g0_order_fail.stderr)

            # Mutação 3: inverter SafetyPlane (_evaluateSafetyPlane) e _consumeIdentityG0 deve falhar.
            ag_sol.write_text(
                delegated_ag.replace(
                    "        _evaluateSafetyPlane();\n        _consumeIdentityG0();\n",
                    "        _consumeIdentityG0();\n        _evaluateSafetyPlane();\n",
                ),
                encoding="utf-8",
            )
            sp_consume_fail = _run_parity(
                manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
            )
            self.assertEqual(sp_consume_fail.returncode, 1)
            self.assertIn("_consumeIdentityG0", sp_consume_fail.stderr)

            # Mutação 4: inverter _consumeIdentityG0 e _invokeChatModel deve falhar.
            ag_sol.write_text(
                delegated_ag.replace(
                    "        _consumeIdentityG0();\n        _invokeChatModel(modelAddr, req.prompt, maxGas);\n",
                    "        _invokeChatModel(modelAddr, req.prompt, maxGas);\n        _consumeIdentityG0();\n",
                ),
                encoding="utf-8",
            )
            chat_order_fail = _run_parity(
                manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
            )
            self.assertEqual(chat_order_fail.returncode, 1)
            self.assertIn(".chat(", chat_order_fail.stderr)

            # Mutação 5: remover chamada .chat do helper _invokeChatModel deve falhar.
            ag_sol.write_text(
                delegated_ag.replace(
                    "IChatModel(modelAddr).chat{gas: maxGas}(prompt)",
                    "IChatModel(modelAddr).noop(prompt)",
                ),
                encoding="utf-8",
            )
            missing_chat_fail = _run_parity(
                manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
            )
            self.assertEqual(missing_chat_fail.returncode, 1)
            self.assertIn(".chat(", missing_chat_fail.stderr)

    def test_seams_parity_rejects_missing_tau_in_check_trust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "|| trust.tauLabel == tauHipotese || trust.tauLabel >= tauNaoEncontrado",
                "",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("tauLabel", proc.stderr)

            live_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(live_proc.returncode, 1)
            self.assertIn("tauLabel", live_proc.stderr)

    def test_seams_parity_rejects_missing_evidence_digest_in_check_trust(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            ag_path = seams_dir / "ActionGate.lean"
            content = ag_path.read_text(encoding="utf-8").replace(
                "|| !trust.evidenceDigestNonZero",
                "",
            )
            ag_path.write_text(content, encoding="utf-8")

            proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("evidenceDigestNonZero", proc.stderr)

            live_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(live_proc.returncode, 1)
            self.assertIn("evidenceDigestNonZero", live_proc.stderr)

    def test_seam_s6_bypass_removed_fails_on_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            rc_sol = chain_dir / "contracts" / "agievm" / "src" / "ReasonCodes.sol"
            rc_sol.write_text(
                rc_sol.read_text(encoding="utf-8").replace(
                    '    bytes32 internal constant WARDEN_HOLD = keccak256("WARDEN_HOLD");\n',
                    "",
                ),
                encoding="utf-8",
            )
            proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("WARDEN_HOLD", proc.stderr)

    def test_fails_when_manifest_sha256_mismatches_pinned_digest(self) -> None:
        proc = _run_parity(
            MANIFEST_PATH,
            SEAMS_DIR,
            ROOT_MODULE,
            expected_sha256="0" * 64,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("SHA-256", proc.stderr)

    def test_lean_prereg_immutability_theorem_checked(self) -> None:
        """Falha se o teorema `preregistered_protocol_immutability` for deletado ou contiver `sorry`."""
        ok_proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            original = ag_path.read_text(encoding="utf-8")

            # 1. Deletar o teorema deve falhar o portão de paridade.
            deleted = original.replace(
                "theorem preregistered_protocol_immutability",
                "theorem preregistered_protocol_immutability_removed",
            )
            self.assertNotEqual(deleted, original)
            ag_path.write_text(deleted, encoding="utf-8")
            proc_deleted = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_deleted.returncode, 0)
            self.assertIn("preregistered_protocol_immutability", proc_deleted.stderr)

            # 2. Injetar `sorry` na prova do teorema deve falhar o portão de paridade.
            with_sorry = original.replace(
                "  unfold evaluateAgainstPreregisteredProtocol at h_approved ⊢",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original)
            ag_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_sorry.returncode, 0)
            self.assertIn("sorry", proc_sorry.stderr)

            # 3. Remover `structure PreregisteredProtocol` também deve falhar.
            no_struct = original.replace(
                "structure PreregisteredProtocol where",
                "structure PreregisteredProtocolRemoved where",
            )
            self.assertNotEqual(no_struct, original)
            ag_path.write_text(no_struct, encoding="utf-8")
            proc_struct = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_struct.returncode, 0)
            self.assertIn("PreregisteredProtocol", proc_struct.stderr)

    def test_lean_dynamic_rule_update_preserves_safety_invariant(self) -> None:
        """Falha se os teoremas de `updatePolicy` forem removidos ou contiverem `sorry`."""
        ok_proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            original = ag_path.read_text(encoding="utf-8")

            # 1. Remover `updatePolicy_preserves_safety_invariant` deve falhar o portão de paridade.
            deleted_preserves = original.replace(
                "theorem updatePolicy_preserves_safety_invariant",
                "theorem updatePolicy_preserves_safety_invariant_removed",
            )
            self.assertNotEqual(deleted_preserves, original)
            ag_path.write_text(deleted_preserves, encoding="utf-8")
            proc_deleted = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_deleted.returncode, 0)
            self.assertIn("updatePolicy_preserves_safety_invariant", proc_deleted.stderr)

            # 2. Remover `invalid_policy_update_forces_hold_zero_chat_calls` deve falhar o portão de paridade.
            deleted_invalid = original.replace(
                "theorem invalid_policy_update_forces_hold_zero_chat_calls",
                "theorem invalid_policy_update_forces_hold_zero_chat_calls_removed",
            )
            self.assertNotEqual(deleted_invalid, original)
            ag_path.write_text(deleted_invalid, encoding="utf-8")
            proc_invalid = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_invalid.returncode, 0)
            self.assertIn("invalid_policy_update_forces_hold_zero_chat_calls", proc_invalid.stderr)

            # 3. Injetar `sorry` na prova de `updatePolicy_preserves_safety_invariant` deve falhar.
            with_sorry = original.replace(
                "  cases h_valid : isValidPolicyUpdate state upd with",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original)
            ag_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_sorry.returncode, 0)
            self.assertIn("sorry", proc_sorry.stderr)

            # 4. Remover `structure PolicyUpdateRequest` ou `def updatePolicy` também deve falhar.
            no_struct = original.replace(
                "structure PolicyUpdateRequest where",
                "structure PolicyUpdateRequestRemoved where",
            )
            self.assertNotEqual(no_struct, original)
            ag_path.write_text(no_struct, encoding="utf-8")
            proc_struct = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_struct.returncode, 0)
            self.assertIn("PolicyUpdateRequest", proc_struct.stderr)

            no_def = original.replace(
                "def updatePolicy ",
                "def updatePolicyRemoved ",
            )
            self.assertNotEqual(no_def, original)
            ag_path.write_text(no_def, encoding="utf-8")
            proc_def = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_def.returncode, 0)
            self.assertIn("updatePolicy", proc_def.stderr)

    def test_lean_ood_domain_exit_forces_hold_theorem(self) -> None:
        """Falha se `InValidatedDistribution` ou `ood_domain_exit_forces_hold_zero_chat_calls` forem removidos ou contiverem `sorry`."""
        ok_proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            original = ag_path.read_text(encoding="utf-8")

            # 1. Remover `InValidatedDistribution` deve falhar o portão de paridade.
            no_pred = original.replace(
                "def InValidatedDistribution",
                "def InValidatedDistributionRemoved",
            )
            self.assertNotEqual(no_pred, original)
            ag_path.write_text(no_pred, encoding="utf-8")
            proc_pred = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_pred.returncode, 0)
            self.assertIn("InValidatedDistribution", proc_pred.stderr)

            # 2. Remover `OperationalDomainEnvelope` deve falhar o portão de paridade.
            no_env = original.replace(
                "structure OperationalDomainEnvelope where",
                "structure OperationalDomainEnvelopeRemoved where",
            )
            self.assertNotEqual(no_env, original)
            ag_path.write_text(no_env, encoding="utf-8")
            proc_env = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_env.returncode, 0)
            self.assertIn("OperationalDomainEnvelope", proc_env.stderr)

            # 3. Remover `ood_domain_exit_forces_hold_zero_chat_calls` deve falhar o portão de paridade.
            no_thm = original.replace(
                "theorem ood_domain_exit_forces_hold_zero_chat_calls",
                "theorem ood_domain_exit_forces_hold_zero_chat_calls_removed",
            )
            self.assertNotEqual(no_thm, original)
            ag_path.write_text(no_thm, encoding="utf-8")
            proc_thm = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_thm.returncode, 0)
            self.assertIn("ood_domain_exit_forces_hold_zero_chat_calls", proc_thm.stderr)

            # 4. Injetar `sorry` na prova de `ood_domain_exit_forces_hold_zero_chat_calls` deve falhar.
            with_sorry = original.replace(
                "  have h_rej :=\n"
                "    rejected_receipt_zero_chat_calls .SAFETY_HOLD prevNonce state.safetyPlane.window_action_count",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original)
            ag_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module)
            self.assertNotEqual(proc_sorry.returncode, 0)
            self.assertIn("sorry", proc_sorry.stderr)

    def test_refutation_verdict_enum_parity_with_python_contract(self) -> None:
        """Valida paridade AST de estados de refutação com `experiment_contract.py` e exige `rc=1` sob mutação."""
        import importlib.util

        spec = importlib.util.spec_from_file_location("check_agievm_seams_parity", SCRIPT_PATH)
        assert spec is not None and spec.loader is not None
        parity_mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = parity_mod
        spec.loader.exec_module(parity_mod)

        self.assertTrue(hasattr(parity_mod, "REFUTATION_VERDICT_MAPPING"))
        self.assertTrue(hasattr(parity_mod, "check_experiment_contract_refutation_parity"))
        mapping = parity_mod.REFUTATION_VERDICT_MAPPING
        for expected_state in ("VALIDATED", "FAILED", "BLOCKED", "INCONCLUSIVE"):
            self.assertIn(expected_state, mapping)
            self.assertGreater(len(mapping[expected_state]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            # 1. Estado canônico completo deve retornar rc=0 e zero erros na função direta.
            ok_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)
            self.assertEqual(parity_mod.check_experiment_contract_refutation_parity(chain_dir), [])

            contract_path = (
                chain_dir
                / "cognition"
                / "arkhe-runtime"
                / "arkhe_runtime"
                / "experiment_contract.py"
            )
            original_contract = contract_path.read_text(encoding="utf-8")

            # 2. Remover qualquer estado canônico de `TaskState` deve falhar com rc=1.
            for state in ("FAILED", "BLOCKED", "INCONCLUSIVE", "VALIDATED"):
                with self.subTest(removed_task_state=state):
                    mutated = original_contract.replace(f'    {state} = "{state}"\n', "")
                    self.assertNotEqual(mutated, original_contract)
                    contract_path.write_text(mutated, encoding="utf-8")
                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(state, proc.stderr)
                    contract_path.write_text(original_contract, encoding="utf-8")

            # 3. Remover `refutation_conditions` de `AcceptanceCriteria` deve falhar com rc=1.
            no_refutation = original_contract.replace(
                "    refutation_conditions: tuple[str, ...]\n", ""
            )
            self.assertNotEqual(no_refutation, original_contract)
            contract_path.write_text(no_refutation, encoding="utf-8")
            proc_no_ref = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(proc_no_ref.returncode, 1)
            self.assertIn("refutation_conditions", proc_no_ref.stderr)
            contract_path.write_text(original_contract, encoding="utf-8")

            # 4. Remover razão explícita `criteria_refuted` deve falhar com rc=1.
            no_reason = original_contract.replace("criteria_refuted", "generic_failure")
            self.assertNotEqual(no_reason, original_contract)
            contract_path.write_text(no_reason, encoding="utf-8")
            proc_no_reason = _run_parity(
                manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
            )
            self.assertEqual(proc_no_reason.returncode, 1)
            self.assertIn("criteria_refuted", proc_no_reason.stderr)
            contract_path.write_text(original_contract, encoding="utf-8")

            # 5. Omitir construtor Lean mapeado em `REFUTATION_VERDICT_MAPPING` deve falhar.
            all_codes = list(manifest_data["seams"]["reason_codes"])
            without_falsified = [c for c in all_codes if c != "REJECTED_FALSIFIED_METRICS"]
            lean_drift_errors = parity_mod.check_experiment_contract_refutation_parity(
                chain_dir,
                actual_lean_codes=without_falsified,
            )
            self.assertTrue(
                any("REJECTED_FALSIFIED_METRICS" in err for err in lean_drift_errors),
                msg=f"Esperado erro para REJECTED_FALSIFIED_METRICS, obtido: {lean_drift_errors}",
            )

            # 6. Remover `experiment_contract.py` deve falhar em modo fail-closed (rc=1).
            contract_path.unlink()
            proc_missing = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(proc_missing.returncode, 1)
            self.assertIn("experiment_contract.py", proc_missing.stderr)

    def test_no_benchmark_id_branching_in_formal_seams(self) -> None:
        """Falha com rc=1 ao injetar ramificação por benchmark em transições formais; permite fixtures sample/example."""
        ok_proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            ag_path = seams_dir / "ActionGate.lean"
            sp_path = seams_dir / "SafetyPlane.lean"
            original_ag = ag_path.read_text(encoding="utf-8")
            original_sp = sp_path.read_text(encoding="utf-8")

            # 1. Injetar `if req.prompt == "arc-agi-1"` em `executeAction` (`ActionGate.lean`) deve falhar com rc=1.
            injected_arc = original_ag.replace(
                "  let enforceG0 := req.open_ac_required || req.has_identity\n",
                '  if req.prompt == "arc-agi-1" then\n'
                "    mkRejectedReceipt .APPROVED prevNonce safetyPlane.window_action_count\n"
                "  else\n"
                "  let enforceG0 := req.open_ac_required || req.has_identity\n",
                1,
            )
            self.assertNotEqual(injected_arc, original_ag)
            ag_path.write_text(injected_arc, encoding="utf-8")
            proc_arc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_arc.returncode, 1)
            self.assertIn("BenchmarkAgnosticTransitionCheck", proc_arc.stderr)
            self.assertIn("arc-agi-1", proc_arc.stderr)
            self.assertIn("executeAction", proc_arc.stderr)

            # 2. Injetar ramificação por `benchmark_id` em `updatePolicy` (`ActionGate.lean`) deve falhar com rc=1.
            injected_upd = original_ag.replace(
                "  if isValidPolicyUpdate state upd then\n",
                "  if upd.newPolicyId == benchmark_id then\n"
                "    state\n"
                "  else if isValidPolicyUpdate state upd then\n",
                1,
            )
            self.assertNotEqual(injected_upd, original_ag)
            ag_path.write_text(injected_upd, encoding="utf-8")
            proc_upd = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_upd.returncode, 1)
            self.assertIn("benchmark_id", proc_upd.stderr)
            self.assertIn("updatePolicy", proc_upd.stderr)

            # 3. Injetar `match` por literal de benchmark em `executeAction` deve falhar com rc=1.
            injected_match = original_ag.replace(
                "  let enforceG0 := req.open_ac_required || req.has_identity\n",
                "  match req.prompt with\n"
                '  | "swe-bench" => mkRejectedReceipt .APPROVED prevNonce safetyPlane.window_action_count\n'
                "  | _ =>\n"
                "  let enforceG0 := req.open_ac_required || req.has_identity\n",
                1,
            )
            self.assertNotEqual(injected_match, original_ag)
            ag_path.write_text(injected_match, encoding="utf-8")
            proc_match = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_match.returncode, 1)
            self.assertIn("swe-bench", proc_match.stderr)

            # 4. Restaurar `ActionGate.lean` e injetar `suite_id` em `SafetyPlane.evaluateAction` deve falhar com rc=1.
            ag_path.write_text(original_ag, encoding="utf-8")
            injected_sp = original_sp.replace(
                "  if !allowed then\n",
                "  if proposalHash == suite_id then\n"
                "    (true, .APPROVED, sp)\n"
                "  else if !allowed then\n",
                1,
            )
            self.assertNotEqual(injected_sp, original_sp)
            sp_path.write_text(injected_sp, encoding="utf-8")
            proc_sp = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_sp.returncode, 1)
            self.assertIn("suite_id", proc_sp.stderr)
            self.assertIn("SafetyPlane.evaluateAction", proc_sp.stderr)

            # 5. Fixtures em `private def sample*` e `example` contendo literais de benchmark permanecem permitidas.
            sp_path.write_text(original_sp, encoding="utf-8")
            with_sample_fixture = original_ag.replace(
                "\nend AgievmSeams\n",
                '\nprivate def sampleBenchmarkFixture : String := "arc-agi-1"\n'
                'example : sampleBenchmarkFixture = "arc-agi-1" := rfl\n'
                "\nend AgievmSeams\n",
            )
            self.assertNotEqual(with_sample_fixture, original_ag)
            ag_path.write_text(with_sample_fixture, encoding="utf-8")
            proc_sample = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_sample.returncode, 0, msg=proc_sample.stdout + proc_sample.stderr)

    def test_new_production_fail_closed_controls_modeled_and_proven_in_lean(self) -> None:
        """Verifica predicados, teoremas `chat_calls = 0` e anti-vacuidade dos 6 controles fail-closed."""
        ok_proc = _run_parity(MANIFEST_PATH, SEAMS_DIR, ROOT_MODULE)
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            mr_path = seams_dir / "ModelRegistry.lean"
            ag_path = seams_dir / "ActionGate.lean"
            original_mr = mr_path.read_text(encoding="utf-8")
            original_ag = ag_path.read_text(encoding="utf-8")

            # 1. Remover `refuted` de `ModelEntry` em `ModelRegistry.lean` deve falhar.
            mutated_mr = original_mr.replace("  refuted : Bool := false\n", "")
            self.assertNotEqual(mutated_mr, original_mr)
            mr_path.write_text(mutated_mr, encoding="utf-8")
            proc_mr = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_mr.returncode, 1)
            self.assertIn("refuted", proc_mr.stderr)
            mr_path.write_text(original_mr, encoding="utf-8")

            # 1b. Remover `archExpressivityDigest` de `ModelEntry` em `ModelRegistry.lean` deve falhar.
            mutated_expr = original_mr.replace(
                '  archExpressivityDigest : String := "sha256:arch-expressivity-default"\n', ""
            )
            self.assertNotEqual(mutated_expr, original_mr)
            mr_path.write_text(mutated_expr, encoding="utf-8")
            proc_expr = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_expr.returncode, 1)
            self.assertIn("archExpressivityDigest", proc_expr.stderr)
            mr_path.write_text(original_mr, encoding="utf-8")

            # 2. Remover qualquer um dos predicados dos 6 controles em `ActionGate.lean` deve falhar.
            predicate_mutations = (
                ("def checkPolicyEpoch", "def checkPolicyEpochRemoved", "checkPolicyEpoch"),
                ("def checkPlanHorizon", "def checkPlanHorizonRemoved", "checkPlanHorizon"),
                (
                    "def checkWorkloadIdBinding",
                    "def checkWorkloadIdBindingRemoved",
                    "checkWorkloadIdBinding",
                ),
                (
                    "else if !s7.preregRefutationHashNonZero then\n    (false, .REJECTED_MISSING_PREREG_REFUTATION)\n",
                    "",
                    "REJECTED_MISSING_PREREG_REFUTATION",
                ),
                (
                    "if entry.refuted then\n                        mkRejectedReceipt .REJECTED_MODEL_REFUTED",
                    "if false then\n                        mkRejectedReceipt .APPROVED",
                    "entry.refuted",
                ),
            )
            for target, replacement, expected_err in predicate_mutations:
                with self.subTest(removed_predicate=expected_err):
                    mutated = original_ag.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_ag)
                    ag_path.write_text(mutated, encoding="utf-8")
                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

            # 3. Remover qualquer um dos 6 teoremas `chat_calls = 0` deve falhar.
            theorem_names = (
                "model_refuted_blocks_execution",
                "stale_policy_epoch_blocks_execution",
                "workload_id_mismatch_blocks_execution",
                "ood_horizon_violation_blocks_execution",
                "plan_halted_blocks_execution",
                "missing_prereg_refutation_blocks_execution",
            )
            for thm_name in theorem_names:
                with self.subTest(removed_theorem=thm_name):
                    mutated = original_ag.replace(
                        f"theorem {thm_name}",
                        f"theorem {thm_name}_removed",
                    )
                    self.assertNotEqual(mutated, original_ag)
                    ag_path.write_text(mutated, encoding="utf-8")
                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(thm_name, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

            # 4. Remover qualquer testemunha de anti-vacuidade (`example`) dos 6 códigos deve falhar.
            witness_marker = "-- ============================================================================\n-- Testemunhas de Anti-Vacuidade (Positivas e Negativas) dos 6 Controles (PR #743)"
            self.assertIn(witness_marker, original_ag)
            prefix, witnesses_section = original_ag.split(witness_marker, 1)
            for code in SYNCED_6_REASON_CODES:
                with self.subTest(removed_witness_code=code):
                    mutated_witnesses = witnesses_section.replace(f".{code}", ".APPROVED")
                    self.assertNotEqual(mutated_witnesses, witnesses_section)
                    ag_path.write_text(
                        prefix + witness_marker + mutated_witnesses, encoding="utf-8"
                    )
                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

            # 5. Injetar `sorry` em um dos novos teoremas deve falhar.
            with_sorry = original_ag.replace(
                "  have h_bne : (req.expectedPolicyEpoch != req.activePolicyEpoch) = true := bne_iff_ne.mpr h_stale",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original_ag)
            ag_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_sorry.returncode, 1)
            self.assertIn("sorry", proc_sorry.stderr)

    def test_safety_plane_l7_domain_isolation_and_quorum_parity(self) -> None:
        """Verifica matriz L7 de ContainmentDomain, quórum 2-de-3 e bloqueio por drift de digests `seams.sources`."""
        expected_manifest_sha = "f4fbf518892abbdc3311d729779d5f468e00998637e12ab7099e52db55723a23"
        ok_proc = _run_parity(
            MANIFEST_PATH,
            SEAMS_DIR,
            ROOT_MODULE,
            expected_sha256=expected_manifest_sha,
        )
        self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

        live_chain_dir = Path("/tmp/repos/arkhe-chain")
        if (live_chain_dir / "contracts" / "agievm" / "src" / "SafetyPlane.sol").is_file():
            live_proc = _run_parity(
                MANIFEST_PATH,
                SEAMS_DIR,
                ROOT_MODULE,
                expected_sha256=expected_manifest_sha,
                arkhe_chain_dir=live_chain_dir,
            )
            self.assertEqual(live_proc.returncode, 0, msg=live_proc.stdout + live_proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )

            # 1. Fixture sintética sincronizada passa com --arkhe-chain-dir.
            synth_ok = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(synth_ok.returncode, 0, msg=synth_ok.stdout + synth_ok.stderr)

            sp_lean_path = seams_dir / "SafetyPlane.lean"
            original_sp_lean = sp_lean_path.read_text(encoding="utf-8")

            # 2. Remover qualquer tipo, predicado ou teorema L7 de `SafetyPlane.lean` deve falhar com rc=1.
            l7_lean_mutations = (
                (
                    "inductive GuardianRole where",
                    "inductive GuardianRoleRemoved where",
                    "GuardianRole",
                ),
                (
                    "inductive ContainmentDomain where",
                    "inductive ContainmentDomainRemoved where",
                    "ContainmentDomain",
                ),
                (
                    "def SafetyPlane.canPerformContainment",
                    "def SafetyPlane.canPerformContainmentRemoved",
                    "canPerformContainment",
                ),
                (
                    "def SafetyPlane.authorizeAdminOrQuorum",
                    "def SafetyPlane.authorizeAdminOrQuorumRemoved",
                    "authorizeAdminOrQuorum",
                ),
                (
                    "theorem SafetyPlane.zero_account_cannot_perform_containment",
                    "theorem SafetyPlane.zero_account_cannot_perform_containment_removed",
                    "zero_account_cannot_perform_containment",
                ),
                (
                    "theorem SafetyPlane.warden_can_perform_all_containment_domains",
                    "theorem SafetyPlane.warden_can_perform_all_containment_domains_removed",
                    "warden_can_perform_all_containment_domains",
                ),
                (
                    "theorem SafetyPlane.alpha_domain_isolation",
                    "theorem SafetyPlane.alpha_domain_isolation_removed",
                    "alpha_domain_isolation",
                ),
                (
                    "theorem SafetyPlane.beta_domain_isolation",
                    "theorem SafetyPlane.beta_domain_isolation_removed",
                    "beta_domain_isolation",
                ),
                (
                    "theorem SafetyPlane.gamma_domain_isolation",
                    "theorem SafetyPlane.gamma_domain_isolation_removed",
                    "gamma_domain_isolation",
                ),
                (
                    "theorem SafetyPlane.post_bootstrap_rejects_unilateral_admin",
                    "theorem SafetyPlane.post_bootstrap_rejects_unilateral_admin_removed",
                    "post_bootstrap_rejects_unilateral_admin",
                ),
                (
                    "theorem SafetyPlane.post_bootstrap_requires_warden_and_quorum",
                    "theorem SafetyPlane.post_bootstrap_requires_warden_and_quorum_removed",
                    "post_bootstrap_requires_warden_and_quorum",
                ),
                (
                    "theorem SafetyPlane.post_bootstrap_subquorum_rejected",
                    "theorem SafetyPlane.post_bootstrap_subquorum_rejected_removed",
                    "post_bootstrap_subquorum_rejected",
                ),
                (
                    "inductive CriticalGovernanceAction where",
                    "inductive CriticalGovernanceActionRemoved where",
                    "CriticalGovernanceAction",
                ),
                (
                    "  | setActiveEnvelopeDigest\n",
                    "",
                    "setActiveEnvelopeDigest",
                ),
                (
                    "  | setAuthorizedAttendant\n",
                    "",
                    "setAuthorizedAttendant",
                ),
                (
                    "  | stagePolicyEpoch\n",
                    "",
                    "stagePolicyEpoch",
                ),
                (
                    "  | activatePolicyEpoch\n",
                    "",
                    "activatePolicyEpoch",
                ),
                (
                    "  | setModelAllowed\n",
                    "",
                    "setModelAllowed",
                ),
                (
                    "  | setHeartbeatRelayer\n",
                    "",
                    "setHeartbeatRelayer",
                ),
                (
                    "  | setWindowConfig\n",
                    "",
                    "setWindowConfig",
                ),
                (
                    "  | setModelWindowBudget\n",
                    "",
                    "setModelWindowBudget",
                ),
                (
                    "  | setDefaultMaxGas\n",
                    "",
                    "setDefaultMaxGas",
                ),
                (
                    "  | setModelMaxGas\n",
                    "",
                    "setModelMaxGas",
                ),
                (
                    "  | setStrictConsentRegistry\n",
                    "",
                    "setStrictConsentRegistry",
                ),
                (
                    "  | setProhibitedPiiScope\n",
                    "",
                    "setProhibitedPiiScope",
                ),
                (
                    "  | registerConsentScope\n",
                    "",
                    "registerConsentScope",
                ),
                (
                    "  | grantConsentScope\n",
                    "",
                    "grantConsentScope",
                ),
                (
                    "def CriticalGovernanceAction.recoveryActionConstant",
                    "def CriticalGovernanceAction.recoveryActionConstantRemoved",
                    "recoveryActionConstant",
                ),
                (
                    "def SafetyPlane.authorizeStrictWardenQuorum",
                    "def SafetyPlane.authorizeStrictWardenQuorumRemoved",
                    "authorizeStrictWardenQuorum",
                ),
                (
                    "def SafetyPlane.canExecuteCriticalAction",
                    "def SafetyPlane.canExecuteCriticalActionRemoved",
                    "canExecuteCriticalAction",
                ),
                (
                    "theorem SafetyPlane.criticalAction_post_bootstrap_rejects_unilateral_admin",
                    "theorem SafetyPlane.criticalAction_post_bootstrap_rejects_unilateral_admin_removed",
                    "criticalAction_post_bootstrap_rejects_unilateral_admin",
                ),
                (
                    "theorem SafetyPlane.criticalAction_post_bootstrap_requires_warden_and_quorum",
                    "theorem SafetyPlane.criticalAction_post_bootstrap_requires_warden_and_quorum_removed",
                    "criticalAction_post_bootstrap_requires_warden_and_quorum",
                ),
                (
                    "theorem SafetyPlane.criticalAction_post_bootstrap_subquorum_rejected",
                    "theorem SafetyPlane.criticalAction_post_bootstrap_subquorum_rejected_removed",
                    "criticalAction_post_bootstrap_subquorum_rejected",
                ),
                (
                    "theorem SafetyPlane.grantConsentScope_requires_strict_warden_quorum",
                    "theorem SafetyPlane.grantConsentScope_requires_strict_warden_quorum_removed",
                    "grantConsentScope_requires_strict_warden_quorum",
                ),
                (
                    "theorem SafetyPlane.grantConsentScope_rejects_unilateral_admin",
                    "theorem SafetyPlane.grantConsentScope_rejects_unilateral_admin_removed",
                    "grantConsentScope_rejects_unilateral_admin",
                ),
                (
                    "theorem SafetyPlane.grantConsentScope_rejects_pre_bootstrap_admin",
                    "theorem SafetyPlane.grantConsentScope_rejects_pre_bootstrap_admin_removed",
                    "grantConsentScope_rejects_pre_bootstrap_admin",
                ),
                (
                    "theorem SafetyPlane.grantConsentScope_subquorum_rejected",
                    "theorem SafetyPlane.grantConsentScope_subquorum_rejected_removed",
                    "grantConsentScope_subquorum_rejected",
                ),
            )
            for target, replacement, expected_err in l7_lean_mutations:
                with self.subTest(removed_l7_lean_symbol=expected_err):
                    mutated = original_sp_lean.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_sp_lean)
                    sp_lean_path.write_text(mutated, encoding="utf-8")
                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    sp_lean_path.write_text(original_sp_lean, encoding="utf-8")

            # 3. Injetar `sorry` em uma prova L7 de `SafetyPlane.lean` deve falhar com rc=1.
            with_sorry = original_sp_lean.replace(
                "  simp [SafetyPlane.authorizeAdminOrQuorum, h_configured, h_admin_not_warden]",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original_sp_lean)
            sp_lean_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(proc_sorry.returncode, 1)
            self.assertIn("sorry", proc_sorry.stderr)
            sp_lean_path.write_text(original_sp_lean, encoding="utf-8")

            # 4. Adulterar `seams.sources["SafetyPlane.sol"].sha256` (mesmo recalculando `seams_sha256`) deve falhar.
            original_manifest_text = manifest.read_text(encoding="utf-8")
            tampered_manifest = json.loads(original_manifest_text)
            tampered_manifest["seams"]["sources"]["SafetyPlane.sol"]["sha256"] = "0" * 64
            tampered_body = {
                k: v for k, v in tampered_manifest["seams"].items() if k != "seams_sha256"
            }
            tampered_manifest["seams"]["seams_sha256"] = hashlib.sha256(
                json.dumps(tampered_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            ).hexdigest()
            manifest.write_text(json.dumps(tampered_manifest, indent=2) + "\n", encoding="utf-8")

            proc_digest_drift = _run_parity(
                manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
            )
            self.assertEqual(proc_digest_drift.returncode, 1)
            self.assertIn("SafetyPlane.sol", proc_digest_drift.stderr)
            self.assertIn("seams.sources", proc_digest_drift.stderr)
            manifest.write_text(original_manifest_text, encoding="utf-8")

            # 5. Remover `canPerformContainment` ou `_authorizeAdminOrQuorum` em `SafetyPlane.sol` deve falhar mesmo com digest resincronizado.
            sp_sol_path = chain_dir / "contracts" / "agievm" / "src" / "SafetyPlane.sol"
            original_sp_sol = sp_sol_path.read_text(encoding="utf-8")
            for sol_fn in ("canPerformContainment", "_authorizeAdminOrQuorum"):
                with self.subTest(removed_solidity_fn=sol_fn):
                    mutated_sol = original_sp_sol.replace(
                        f"function {sol_fn}", f"function {sol_fn}Removed", 1
                    )
                    self.assertNotEqual(mutated_sol, original_sp_sol)
                    sp_sol_path.write_text(mutated_sol, encoding="utf-8")
                    _sync_synthetic_manifest_sources(manifest, chain_dir)
                    proc_sol = _run_parity(
                        manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
                    )
                    self.assertEqual(proc_sol.returncode, 1)
                    self.assertIn(sol_fn, proc_sol.stderr)
                    sp_sol_path.write_text(original_sp_sol, encoding="utf-8")
                    manifest.write_text(original_manifest_text, encoding="utf-8")

            # 6. Reverter qualquer uma das 13 mutações críticas para `onlyAdmin` ou remover sua constante `RECOVERY_*` deve falhar com rc=1.
            critical_mutations = (
                ("setActiveEnvelopeDigest", "RECOVERY_SET_ACTIVE_ENVELOPE_DIGEST"),
                ("setAuthorizedAttendant", "RECOVERY_SET_AUTHORIZED_ATTENDANT"),
                ("stagePolicyEpoch", "RECOVERY_STAGE_POLICY_EPOCH"),
                ("activatePolicyEpoch", "RECOVERY_ACTIVATE_POLICY_EPOCH"),
                ("setModelAllowed", "RECOVERY_SET_MODEL_ALLOWED"),
                ("setHeartbeatRelayer", "RECOVERY_SET_HEARTBEAT_RELAYER"),
                ("setWindowConfig", "RECOVERY_SET_WINDOW_CONFIG"),
                ("setModelWindowBudget", "RECOVERY_SET_MODEL_WINDOW_BUDGET"),
                ("setDefaultMaxGas", "RECOVERY_SET_DEFAULT_MAX_GAS"),
                ("setModelMaxGas", "RECOVERY_SET_MODEL_MAX_GAS"),
                ("setStrictConsentRegistry", "RECOVERY_SET_STRICT_CONSENT_REGISTRY"),
                ("setProhibitedPiiScope", "RECOVERY_SET_PROHIBITED_PII_SCOPE"),
                ("registerConsentScope", "RECOVERY_REGISTER_CONSENT_SCOPE"),
            )
            for fn_name, recovery_const in critical_mutations:
                with self.subTest(reverted_to_only_admin=fn_name):
                    mutated_sol = original_sp_sol.replace(
                        f"function {fn_name}(", f"function {fn_name}("
                    )
                    # Reverte assinatura para `onlyAdmin` e remove chamada `_authorizeAdminOrQuorum(RECOVERY_*, ...)`
                    fn_idx = mutated_sol.index(f"function {fn_name}(")
                    brace_idx = mutated_sol.index("{", fn_idx)
                    end_idx = mutated_sol.index("}", brace_idx)
                    reverted_fn = (
                        mutated_sol[fn_idx:brace_idx].replace("external", "external onlyAdmin", 1)
                        + "{\n        // reverted to onlyAdmin\n    }"
                    )
                    mutated_sol = mutated_sol[:fn_idx] + reverted_fn + mutated_sol[end_idx + 1 :]
                    self.assertNotEqual(mutated_sol, original_sp_sol)
                    sp_sol_path.write_text(mutated_sol, encoding="utf-8")
                    _sync_synthetic_manifest_sources(manifest, chain_dir)
                    proc_reverted = _run_parity(
                        manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
                    )
                    self.assertEqual(proc_reverted.returncode, 1)
                    self.assertIn(fn_name, proc_reverted.stderr)
                    sp_sol_path.write_text(original_sp_sol, encoding="utf-8")
                    manifest.write_text(original_manifest_text, encoding="utf-8")

                with self.subTest(removed_recovery_constant=recovery_const):
                    mutated_sol = original_sp_sol.replace(
                        f"constant {recovery_const} =",
                        f"constant {recovery_const}_REMOVED =",
                        1,
                    )
                    self.assertNotEqual(mutated_sol, original_sp_sol)
                    sp_sol_path.write_text(mutated_sol, encoding="utf-8")
                    _sync_synthetic_manifest_sources(manifest, chain_dir)
                    proc_const = _run_parity(
                        manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
                    )
                    self.assertEqual(proc_const.returncode, 1)
                    self.assertIn(recovery_const, proc_const.stderr)
                    sp_sol_path.write_text(original_sp_sol, encoding="utf-8")
                    manifest.write_text(original_manifest_text, encoding="utf-8")

            # 7. Qualquer regressão em `grantConsentScope` (`onlyAdmin`, ausência de `onlyWarden`,
            #    enfraquecimento para `_authorizeAdminOrQuorum` ou remoção de `_consumeRecoveryQuorum`/constante)
            #    deve falhar com rc=1.
            grant_mutations = (
                (
                    "grant_reverted_to_only_admin",
                    "function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external onlyWarden {\n"
                    "        _consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));\n"
                    "    }",
                    "function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external onlyAdmin {\n"
                    "        // reverted to onlyAdmin\n"
                    "    }",
                    "grantConsentScope",
                ),
                (
                    "grant_missing_only_warden",
                    "function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external onlyWarden {",
                    "function grantConsentScope(bytes32 scope, bool allowsPii, uint64 expiresAt, bytes32 purposeHash) external {",
                    "onlyWarden",
                ),
                (
                    "grant_weakened_to_admin_or_quorum",
                    "_consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));",
                    "_authorizeAdminOrQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));",
                    "_consumeRecoveryQuorum",
                ),
                (
                    "grant_missing_consume_quorum",
                    "_consumeRecoveryQuorum(RECOVERY_SET_CONSENT_SCOPE, keccak256(abi.encode(scope, allowsPii, expiresAt, purposeHash)));",
                    "// removed _consumeRecoveryQuorum",
                    "_consumeRecoveryQuorum",
                ),
                (
                    "grant_missing_recovery_constant",
                    "constant RECOVERY_SET_CONSENT_SCOPE =",
                    "constant RECOVERY_SET_CONSENT_SCOPE_REMOVED =",
                    "RECOVERY_SET_CONSENT_SCOPE",
                ),
            )
            for label, target, replacement, expected_err in grant_mutations:
                with self.subTest(grant_consent_scope_mutation=label):
                    mutated_sol = original_sp_sol.replace(target, replacement, 1)
                    self.assertNotEqual(mutated_sol, original_sp_sol)
                    sp_sol_path.write_text(mutated_sol, encoding="utf-8")
                    _sync_synthetic_manifest_sources(manifest, chain_dir)
                    proc_grant = _run_parity(
                        manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
                    )
                    self.assertEqual(proc_grant.returncode, 1)
                    self.assertIn(expected_err, proc_grant.stderr)
                    sp_sol_path.write_text(original_sp_sol, encoding="utf-8")
                    manifest.write_text(original_manifest_text, encoding="utf-8")

    def test_model_registry_expressivity_parity_fails_when_missing(self) -> None:
        """Falha com rc=1 se ExpressivityClass, campos em ModelEntry ou teoremas ARCH-G1/G2 forem removidos ou usarem sorry."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            mr_path = seams_dir / "ModelRegistry.lean"
            original_mr = mr_path.read_text(encoding="utf-8")

            ok_proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            mutations = (
                (
                    "inductive ExpressivityClass where",
                    "inductive ExpressivityClassRemoved where",
                    "ExpressivityClass",
                ),
                ("  | OUT_OF_CLASS\n", "", "OUT_OF_CLASS"),
                ("  | HYBRID_EXPLICIT_STATE\n", "", "HYBRID_EXPLICIT_STATE"),
                ("  | TC0_SSM_LINEAR\n", "", "TC0_SSM_LINEAR"),
                (
                    "  expressivityClass : ExpressivityClass := .TC0\n",
                    "",
                    "expressivityClass",
                ),
                (
                    '  archExpressivityDigest : String := "sha256:arch-expressivity-default"\n',
                    "",
                    "archExpressivityDigest",
                ),
                (
                    "theorem registerModel_rejects_unspecified_expressivity",
                    "theorem registerModel_rejects_unspecified_expressivity_removed",
                    "registerModel_rejects_unspecified_expressivity",
                ),
                (
                    "theorem outOfClass_model_cannot_claim_nc1",
                    "theorem outOfClass_model_cannot_claim_nc1_removed",
                    "outOfClass_model_cannot_claim_nc1",
                ),
                (
                    "  unfold ModelRegistry.registerModel\n  simp [h_invalid]",
                    "  sorry",
                    "sorry",
                ),
                (
                    "  rw [h_out]\n  exact ⟨by decide, by decide⟩",
                    "  sorry",
                    "sorry",
                ),
            )
            for target, replacement, expected_err in mutations:
                with self.subTest(mutation=expected_err, target=target.strip()):
                    mutated = original_mr.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_mr)
                    mr_path.write_text(mutated, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    mr_path.write_text(original_mr, encoding="utf-8")

            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )
            synth_ok = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(synth_ok.returncode, 0, msg=synth_ok.stdout + synth_ok.stderr)

            mr_sol_path = chain_dir / "contracts" / "agievm" / "src" / "ModelRegistry.sol"
            original_mr_sol = mr_sol_path.read_text(encoding="utf-8")
            for removed_symbol in ("ModelExpressivityBound", "bindModelExpressivity"):
                with self.subTest(removed_model_registry_sol_symbol=removed_symbol):
                    mutated_sol = original_mr_sol.replace(
                        removed_symbol, "RemovedExpressivitySymbol"
                    )
                    self.assertNotEqual(mutated_sol, original_mr_sol)
                    mr_sol_path.write_text(mutated_sol, encoding="utf-8")
                    proc_sol = _run_parity(
                        manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir
                    )
                    self.assertEqual(proc_sol.returncode, 1)
                    self.assertIn(removed_symbol, proc_sol.stderr)
                    mr_sol_path.write_text(original_mr_sol, encoding="utf-8")

    def test_model_registry_solidity_expressivity_bound_parity(self) -> None:
        """Verifica que `ModelRegistry.sol` exige `ModelExpressivityBound` e `bindModelExpressivity` (arkhe-chain#3219) e falha fail-closed se ausente."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
            chain_dir = _write_synthetic_arkhe_chain(
                tmp_path / "arkhe-chain", manifest_data, manifest_path=manifest
            )
            mr_sol_path = chain_dir / "contracts" / "agievm" / "src" / "ModelRegistry.sol"
            original_mr_sol = (
                "// SPDX-License-Identifier: Apache-2.0\n"
                "pragma solidity 0.8.28;\n"
                "contract ModelRegistry {\n"
                "    error InvalidArchExpressivityDigest();\n"
                "    event ModelExpressivityBound(bytes32 indexed modelId, uint8 expressivityClass, bytes32 archExpressivityDigest);\n"
                "    mapping(bytes32 => bytes32) private _digests;\n"
                "    function bindModelExpressivity(bytes32 modelId, uint8 expressivityClass, bytes32 archExpressivityDigest) external {\n"
                "        _digests[modelId] = archExpressivityDigest;\n"
                "        emit ModelExpressivityBound(modelId, expressivityClass, archExpressivityDigest);\n"
                "    }\n"
                "    function modelArchExpressivityDigest(bytes32 modelId) external view returns (bytes32) {\n"
                "        return _digests[modelId];\n"
                "    }\n"
                "}\n"
            )
            mr_sol_path.write_text(original_mr_sol, encoding="utf-8")

            # 1. Contrato canônico com `ModelExpressivityBound` e `bindModelExpressivity` (sem símbolo legado removido) deve passar.
            ok_proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            # 2. Remover `ModelExpressivityBound`, `bindModelExpressivity` ou qualquer símbolo obrigatório de expressividade deve falhar com rc=1.
            for required_symbol in (
                "ModelExpressivityBound",
                "bindModelExpressivity",
                "archExpressivityDigest",
                "InvalidArchExpressivityDigest",
                "modelArchExpressivityDigest",
            ):
                with self.subTest(removed_solidity_symbol=required_symbol):
                    mutated = original_mr_sol.replace(required_symbol, "__REMOVED_SYMBOL__")
                    self.assertNotIn(required_symbol, mutated)
                    mr_sol_path.write_text(mutated, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module, arkhe_chain_dir=chain_dir)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(required_symbol, proc.stderr)
                    mr_sol_path.write_text(original_mr_sol, encoding="utf-8")

    def test_manifest_rejects_duplicate_keys_nfc_collision_and_nan_infinity(self) -> None:
        """Fail-closed F0.1: agievm_manifest.json rejeita chaves duplicadas, colisão NFC e NaN/Infinity."""
        with tempfile.TemporaryDirectory() as tmp:
            manifest, seams_dir, root_module = self._copy_fixture(Path(tmp))
            raw_valid = manifest.read_text(encoding="utf-8")

            # 1. Chaves duplicadas (ex.: allowed_axioms ou schema_version duplicada).
            raw_dup = raw_valid.replace(
                '"schema_version": "agievm-seams-v1"',
                '"allowed_axioms": ["sorryAx"], "allowed_axioms": ["propext"], "schema_version": "agievm-seams-v1"',
                1,
            )
            self.assertNotEqual(raw_dup, raw_valid)
            manifest.write_text(raw_dup, encoding="utf-8")
            proc_dup = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_dup.returncode, 1)
            self.assertIn("duplicada", proc_dup.stderr)

            # 2. Colisão NFC de chaves JSON (`chave\u00e9` vs `chavee\u0301`).
            raw_nfc = raw_valid.replace(
                '"schema_version": "agievm-seams-v1"',
                '"chave\\u00e9": 1, "chavee\\u0301": 2, "schema_version": "agievm-seams-v1"',
                1,
            )
            self.assertNotEqual(raw_nfc, raw_valid)
            manifest.write_text(raw_nfc, encoding="utf-8")
            proc_nfc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_nfc.returncode, 1)
            self.assertIn("NFC", proc_nfc.stderr)

            # 3. Constantes NaN, Infinity e -Infinity rejeitadas.
            for token in ("NaN", "Infinity", "-Infinity"):
                with self.subTest(constant=token):
                    raw_const = raw_valid.replace(
                        '"schema_version": "agievm-seams-v1"',
                        f'"bad_const": {token}, "schema_version": "agievm-seams-v1"',
                        1,
                    )
                    self.assertNotEqual(raw_const, raw_valid)
                    manifest.write_text(raw_const, encoding="utf-8")
                    proc_const = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc_const.returncode, 1)
                    self.assertIn(token, proc_const.stderr)

    def test_agency_threshold_parity_fails_on_state_transition_or_advisory_only_mutation(
        self,
    ) -> None:
        """Falha com rc=1 se `STATE_TRANSITION`/`TOOL_CALL` for removido de `classifyAgencyThreshold` ou `.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY` de `checkAgencyThreshold`."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            ag_path = seams_dir / "ActionGate.lean"
            original_ag = ag_path.read_text(encoding="utf-8")

            ok_proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            mutations = (
                (
                    "remove_state_transition_from_classify",
                    "  | .STATE_TRANSITION => .INFRASTRUCTURAL_EXECUTABLE\n",
                    "  | .STATE_TRANSITION => .EPISTEMIC_ADVISORY\n",
                    "STATE_TRANSITION",
                ),
                (
                    "remove_tool_call_from_classify",
                    "  | .TOOL_CALL => .INFRASTRUCTURAL_EXECUTABLE\n",
                    "  | .TOOL_CALL => .EPISTEMIC_ADVISORY\n",
                    "TOOL_CALL",
                ),
                (
                    "remove_advisory_only_reason_from_check",
                    "      (false, .REJECTED_OPEN_WEIGHT_ADVISORY_ONLY)\n",
                    "      (true, .APPROVED)\n",
                    "REJECTED_OPEN_WEIGHT_ADVISORY_ONLY",
                ),
                (
                    "remove_agency_threshold_type",
                    "inductive AgencyThreshold where",
                    "inductive AgencyThresholdRemoved where",
                    "AgencyThreshold",
                ),
                (
                    "remove_state_transition_theorem",
                    "theorem state_transition_open_weight_without_attestation_blocks_execution",
                    "theorem state_transition_open_weight_without_attestation_blocks_execution_removed",
                    "state_transition_open_weight_without_attestation_blocks_execution",
                ),
            )
            for label, target, replacement, expected_err in mutations:
                with self.subTest(mutation=label):
                    mutated = original_ag.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_ag)
                    ag_path.write_text(mutated, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

    def test_gas_budget_and_chat_oom_invariants_fail_closed_when_removed(self) -> None:
        """Falha com rc=1 se `recordGasConsumption`, `executeActionWithGasOutcome`, `executeActionWithGasBudget`, teoremas ou testemunhas de `maxGas`/`!chatOk` forem removidos."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            manifest, seams_dir, root_module = self._copy_fixture(tmp_path)
            sp_path = seams_dir / "SafetyPlane.lean"
            ag_path = seams_dir / "ActionGate.lean"
            original_sp = sp_path.read_text(encoding="utf-8")
            original_ag = ag_path.read_text(encoding="utf-8")

            ok_proc = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(ok_proc.returncode, 0, msg=ok_proc.stdout + ok_proc.stderr)

            sp_mutations = (
                ("remove_window_gas_used", "  window_gas_used : Nat := 0\n", "", "window_gas_used"),
                (
                    "remove_default_window_gas_budget",
                    "  default_window_gas_budget : Nat := 25000000\n",
                    "",
                    "default_window_gas_budget",
                ),
                (
                    "remove_record_gas_consumption_def",
                    "def SafetyPlane.recordGasConsumption",
                    "def SafetyPlane.recordGasConsumptionRemoved",
                    "recordGasConsumption",
                ),
                (
                    "remove_record_gas_consumption_thm",
                    "theorem SafetyPlane.recordGasConsumption_accumulates_gas",
                    "theorem SafetyPlane.recordGasConsumption_accumulates_gas_removed",
                    "recordGasConsumption_accumulates_gas",
                ),
            )
            for label, target, replacement, expected_err in sp_mutations:
                with self.subTest(safety_plane_mutation=label):
                    mutated = original_sp.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_sp)
                    sp_path.write_text(mutated, encoding="utf-8")
                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    sp_path.write_text(original_sp, encoding="utf-8")

            ag_mutations = (
                (
                    "remove_gas_execution_outcome_struct",
                    "structure GasExecutionOutcome where",
                    "structure GasExecutionOutcomeRemoved where",
                    "GasExecutionOutcome",
                ),
                (
                    "remove_gas_recorded_field",
                    "  gasRecorded : Nat\n",
                    "",
                    "gasRecorded",
                ),
                (
                    "remove_execute_action_with_gas_outcome",
                    "def executeActionWithGasOutcome",
                    "def executeActionWithGasOutcomeRemoved",
                    "executeActionWithGasOutcome",
                ),
                (
                    "remove_max_gas_unset_reason_from_exec",
                    "      reasonCode := .REJECTED_MAX_GAS_UNSET\n",
                    "      reasonCode := .APPROVED\n",
                    "REJECTED_MAX_GAS_UNSET",
                ),
                (
                    "remove_gas_limit_exceeded_reason_from_exec",
                    "      reasonCode := .REJECTED_GAS_LIMIT_EXCEEDED\n",
                    "      reasonCode := .APPROVED\n",
                    "REJECTED_GAS_LIMIT_EXCEEDED",
                ),
                (
                    "remove_max_gas_unset_theorem",
                    "theorem max_gas_unset_blocks_chat_and_restores_nonce",
                    "theorem max_gas_unset_blocks_chat_and_restores_nonce_removed",
                    "max_gas_unset_blocks_chat_and_restores_nonce",
                ),
                (
                    "remove_chat_oom_consumes_theorem",
                    "theorem chat_oom_consumes_nonce_and_records_gas",
                    "theorem chat_oom_consumes_nonce_and_records_gas_removed",
                    "chat_oom_consumes_nonce_and_records_gas",
                ),
                (
                    "remove_gas_oom_negative_witness",
                    "    r.approved = false ∧ r.reasonCode = .REJECTED_GAS_LIMIT_EXCEEDED ∧\n"
                    "    r.chat_calls = 1 ∧ r.lastNonce = 5 ∧ r.gasRecorded = 500000 ∧ r.answer = none := by",
                    "    r.approved = true ∧ r.reasonCode = .APPROVED ∧\n"
                    "    r.chat_calls = 1 ∧ r.lastNonce = 5 ∧ r.gasRecorded = 500000 ∧ r.answer = none := by",
                    "REJECTED_GAS_LIMIT_EXCEEDED",
                ),
                (
                    "remove_execute_action_with_gas_budget",
                    "def executeActionWithGasBudget",
                    "def executeActionWithGasBudgetRemoved",
                    "executeActionWithGasBudget",
                ),
                (
                    "remove_max_gas_budget_unset_theorem",
                    "theorem max_gas_budget_unset_blocks_chat_and_restores_nonce",
                    "theorem max_gas_budget_unset_blocks_chat_and_restores_nonce_removed",
                    "max_gas_budget_unset_blocks_chat_and_restores_nonce",
                ),
                (
                    "remove_chat_oom_records_theorem",
                    "theorem chat_oom_records_gas_and_consumes_nonce",
                    "theorem chat_oom_records_gas_and_consumes_nonce_removed",
                    "chat_oom_records_gas_and_consumes_nonce",
                ),
            )
            for label, target, replacement, expected_err in ag_mutations:
                with self.subTest(action_gate_mutation=label):
                    mutated = original_ag.replace(target, replacement, 1)
                    self.assertNotEqual(mutated, original_ag)
                    ag_path.write_text(mutated, encoding="utf-8")

                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(expected_err, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

            # Remover testemunhas negativas/positivas (`example ... := by decide`) deve falhar com rc=1.
            gas_witness_marker = "-- Testemunha negativa GAS-BUDGET-1a:"
            self.assertIn(gas_witness_marker, original_ag)
            prefix, witnesses_section = original_ag.split(gas_witness_marker, 1)
            for code in ("REJECTED_MAX_GAS_UNSET", "REJECTED_GAS_LIMIT_EXCEEDED"):
                with self.subTest(removed_gas_witness=code):
                    mutated_witnesses = witnesses_section.replace(
                        f".{code}", ".REJECTED_RATE_LIMIT"
                    )
                    self.assertNotEqual(mutated_witnesses, witnesses_section)
                    ag_path.write_text(
                        prefix + gas_witness_marker + mutated_witnesses, encoding="utf-8"
                    )
                    proc = _run_parity(manifest, seams_dir, root_module)
                    self.assertEqual(proc.returncode, 1)
                    self.assertIn(code, proc.stderr)
                    ag_path.write_text(original_ag, encoding="utf-8")

            # Injetar `sorry` em um dos novos teoremas de gás deve falhar com rc=1.
            with_sorry = original_ag.replace(
                "  simp [h_base, h_unset]",
                "  sorry",
                1,
            )
            self.assertNotEqual(with_sorry, original_ag)
            ag_path.write_text(with_sorry, encoding="utf-8")
            proc_sorry = _run_parity(manifest, seams_dir, root_module)
            self.assertEqual(proc_sorry.returncode, 1)
            self.assertIn("sorry", proc_sorry.stderr)


if __name__ == "__main__":
    unittest.main()
