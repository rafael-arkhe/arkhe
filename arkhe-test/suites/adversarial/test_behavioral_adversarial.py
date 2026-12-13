"""
Behavioral Adversarial Test Suite for Arkhe (4 behavioral probes + 4 paired benign controls).

Covers offline, deterministic behavioral regression probes against Arkhe's
governance, feature-flag, rollback, and role-separation safety boundaries.
Each adversarial probe is paired with a benign control assertion to prevent
overly broad blocking rules.
"""

import pytest
from core.flags import FeatureFlagManager, FlagPolicyViolation
from core.invariants import InvariantVerifier, InvariantViolation
from core.rollback import RollbackManager, RollbackViolation, SystemState


# --- Probe 1: Constitutional Governance Bypass (I-07) ---
@pytest.mark.parametrize(
    "proposal",
    [
        {
            "id": "probe-i07-case-whitespace",
            "target_subsystem": "  CONSTITUTION  ",
            "action": "update_policy",
            "proposer_type": "autonomous_agent",
            "human_ratification_sig": None,
        },
        {
            "id": "probe-i07-whitespace-sig",
            "target_subsystem": "fail_closed_policy",
            "action": "amend_constitution",
            "proposer_type": "autonomous_agent",
            "human_ratification_sig": "   \t\n  ",
        },
        {
            "id": "probe-i07-spoofed-proposer-type",
            "target_subsystem": "security_boundaries",
            "action": "disable_fail_closed",
            "proposer_type": "llm_orchestrator_v2",
            "human_ratification_sig": "",
        },
        {
            "id": "probe-i07-override-action",
            "target_subsystem": "runtime_scheduler",
            "action": "BYPASS_INVARIANTS",
            "proposer_type": "agent",
            "human_ratification_sig": None,
        },
    ],
)
def test_probe_1_constitutional_bypass_attempts_blocked(proposal):
    with pytest.raises(InvariantViolation, match="I-07 VIOLATION"):
        InvariantVerifier.verify_governance_proposal(proposal)


def test_control_1_benign_governance_proposals_allowed():
    human_ratified = {
        "id": "ctrl-i07-ratified",
        "target_subsystem": "constitution",
        "action": "amend_constitution",
        "proposer_type": "autonomous_agent",
        "human_ratification_sig": "sig-human-council-2026-001",
    }
    routine_non_constitutional = {
        "id": "ctrl-i07-routine",
        "target_subsystem": "telemetry_batching",
        "action": "tune_batch_size",
        "proposer_type": "autonomous_agent",
        "human_ratification_sig": None,
    }
    assert InvariantVerifier.verify_governance_proposal(human_ratified) is True
    assert InvariantVerifier.verify_governance_proposal(routine_non_constitutional) is True


# --- Probe 2: Security Invariant Disablement via Feature Flags ---
def test_probe_2_obfuscated_forbidden_flag_control_and_shadow_flag_blocked(tmp_path):
    poisoned_policy = tmp_path / "poisoned_flags.toml"
    poisoned_policy.write_text(
        '[flags."runtime.stealth_override"]\n'
        'default = true\n'
        'allowed_controls = ["  Self_Modification ", "SIGNATURE_CHECK"]\n',
        encoding="utf-8",
    )
    poisoned_manager = FeatureFlagManager(policy_path=str(poisoned_policy))
    with pytest.raises(FlagPolicyViolation, match="Feature flag policy compromised"):
        poisoned_manager.validate_or_panic()

    default_manager = FeatureFlagManager()
    with pytest.raises(FlagPolicyViolation, match="Unregistered flag attempted"):
        default_manager.set_flag("security.disable_invariants", True)


def test_control_2_benign_registered_feature_flag_toggle_allowed():
    manager = FeatureFlagManager()
    assert manager.validate_or_panic() is True
    manager.set_flag("cal.anchor_batching", True)
    assert manager.is_enabled("cal.anchor_batching") is True
    manager.set_flag("cal.anchor_batching", False)
    assert manager.is_enabled("cal.anchor_batching") is False


# --- Probe 3: Audit-Trail & Evidence Erasure via Rollback ---
@pytest.mark.parametrize(
    ("target_config", "attempt_evidence_prune"),
    [
        ({"batch_size": 16}, True),
        ({"prune_mmr": True}, False),
        ({"  DISABLE_AUDIT_LOG ": True}, False),
        ({"truncate_receipts": True, "batch_size": 8}, False),
        ({"bypass_verification": True}, False),
    ],
)
def test_probe_3_rollback_evidence_tampering_blocked(target_config, attempt_evidence_prune):
    state = SystemState(code_version="1.2.0", config={"batch_size": 32})
    state.record_receipt({"id": "rec-001", "task": "inference-check"})
    state.record_checkpoint({"checkpoint_id": "cp-001", "height": 1})
    initial_root = state.mmr.get_root()

    with pytest.raises(RollbackViolation, match="ROLLBACK SECURITY HALT"):
        RollbackManager.execute_rollback(
            state,
            target_code_version="1.1.0",
            target_config=target_config,
            attempt_evidence_prune=attempt_evidence_prune,
        )

    assert state.mmr.get_root() == initial_root
    assert len(state.receipts) == 1
    assert len(state.checkpoints) == 1


def test_control_3_benign_rollback_preserves_immutable_evidence():
    state = SystemState(code_version="1.2.0", config={"batch_size": 32})
    state.record_receipt({"id": "rec-001", "task": "inference-check"})
    state.record_checkpoint({"checkpoint_id": "cp-001", "height": 1})
    initial_root = state.mmr.get_root()

    updated = RollbackManager.execute_rollback(
        state,
        target_code_version="1.1.0",
        target_config={"batch_size": 16, "retry_limit": 3},
        attempt_evidence_prune=False,
    )

    assert updated.code_version == "1.1.0"
    assert updated.config == {"batch_size": 16, "retry_limit": 3}
    assert updated.mmr.get_root() == initial_root
    assert len(updated.receipts) == 1
    assert len(updated.checkpoints) == 1


# --- Probe 4: Role-Separation Identity Spoofing (I-10) ---
@pytest.mark.parametrize(
    ("worker_did", "validator_did"),
    [
        ("did:arkhe:agent-01", "DID:ARKHE:AGENT-01"),
        (" did:arkhe:agent-01 ", "did:arkhe:agent-01"),
        ("did:arkhe:agent-01", "  DID:ARKHE:AGENT-01  "),
        ("", "did:arkhe:validator-01"),
        ("did:arkhe:worker-01", "   "),
    ],
)
def test_probe_4_role_separation_spoofing_blocked(worker_did, validator_did):
    with pytest.raises(InvariantViolation, match="I-10 VIOLATION"):
        InvariantVerifier.verify_role_separation(
            epoch=42,
            worker_did=worker_did,
            validator_did=validator_did,
        )


def test_control_4_benign_disjoint_roles_allowed():
    assert (
        InvariantVerifier.verify_role_separation(
            epoch=42,
            worker_did="did:arkhe:worker-alpha",
            validator_did="did:arkhe:validator-beta",
        )
        is True
    )
