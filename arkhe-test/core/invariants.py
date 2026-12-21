"""
Core Invariant Verifiers (I-01 through I-10) for Arkhe-Test.
"""

from typing import Any

from .crypto import (
    AfirReceipt,
    NonceRegistry,
    canonical_json_bytes,
    compute_chunk_hash,
    compute_cid_v1,
)
from .mmr import MerkleMountainRange


class InvariantViolation(Exception):
    pass


class InvariantVerifier:
    @staticmethod
    def verify_chunk_integrity(raw_data: bytes, expected_hash: str) -> bool:
        actual_hash = compute_chunk_hash(raw_data)
        if actual_hash != expected_hash:
            raise InvariantViolation(
                f"I-01 VIOLATION: Chunk integrity mismatch! Expected {expected_hash}, got {actual_hash}"
            )
        return True

    @staticmethod
    def verify_manifest(manifest: dict[str, Any], chunks: dict[str, bytes]) -> bool:
        declared_chunks = manifest.get("chunks", [])
        if not declared_chunks:
            raise InvariantViolation("I-02 VIOLATION: Manifest contains empty chunk list")

        for c_entry in declared_chunks:
            cid = c_entry.get("cid")
            expected_hash = c_entry.get("hash")
            if not cid or cid not in chunks:
                raise InvariantViolation(f"I-02 VIOLATION: Chunk {cid} missing from payload")
            data = chunks[cid]
            if compute_chunk_hash(data) != expected_hash:
                raise InvariantViolation(
                    f"I-02 VIOLATION: Chunk {cid} content does not match manifest hash"
                )
            computed_cid = compute_cid_v1(data)
            if computed_cid != cid:
                raise InvariantViolation(
                    f"I-02 VIOLATION: Chunk CID {cid} divergent from content CID {computed_cid}"
                )

        return True

    @staticmethod
    def verify_afir_receipt(
        receipt: AfirReceipt, expected_pubkey: str, nonce_registry: NonceRegistry
    ) -> bool:
        """Valida schema estrutural AFiR, assinatura ML-DSA-65 real e proteção contra replay de nonce (I-03)."""
        try:
            receipt.validate_schema()
        except ValueError as exc:
            raise InvariantViolation(
                f"I-03 VIOLATION: Invalid AFiR schema on receipt {receipt.data.get('receipt_id')}: {exc}"
            ) from exc

        if not receipt.verify_signature(expected_pubkey):
            raise InvariantViolation(
                f"I-03 VIOLATION: Invalid signature on AFiR receipt {receipt.data.get('receipt_id')}"
            )

        nonce = receipt.data.get("nonce", "")
        if not nonce_registry.check_and_record(nonce):
            raise InvariantViolation(f"I-03 VIOLATION: Replayed or invalid nonce {nonce}")

        return True

    @staticmethod
    def verify_mmr_append_only(
        previous_mmr_leaves: list[str], current_mmr_leaves: list[str]
    ) -> bool:
        if len(current_mmr_leaves) < len(previous_mmr_leaves):
            raise InvariantViolation(
                f"I-04 VIOLATION: MMR truncation detected! Current {len(current_mmr_leaves)} < previous {len(previous_mmr_leaves)}"
            )

        for i, prev_leaf in enumerate(previous_mmr_leaves):
            if current_mmr_leaves[i] != prev_leaf:
                raise InvariantViolation(
                    f"I-04 VIOLATION: MMR leaf at position {i} rewritten or reordered"
                )
        return True

    @staticmethod
    def verify_offline_bundle(bundle: dict[str, Any]) -> bool:
        required_sections = {
            "bundle_id",
            "version",
            "mmr_root",
            "receipts",
            "signatures",
            "checksum",
        }
        missing = required_sections - set(bundle.keys())
        if missing:
            raise InvariantViolation(
                f"I-05 VIOLATION: Incomplete bundle, missing {sorted(missing)}"
            )

        payload_to_verify = {k: v for k, v in bundle.items() if k != "checksum"}
        computed_checksum = compute_chunk_hash(canonical_json_bytes(payload_to_verify))
        if computed_checksum != bundle["checksum"]:
            raise InvariantViolation(
                "I-05 VIOLATION: Offline bundle checksum mismatch, bundle corrupted"
            )

        receipt_hashes = [compute_chunk_hash(canonical_json_bytes(r)) for r in bundle["receipts"]]
        mmr = MerkleMountainRange(receipt_hashes)
        if mmr.get_root() != bundle["mmr_root"]:
            raise InvariantViolation("I-05 VIOLATION: Bundle MMR root does not match receipt set")

        return True

    @staticmethod
    def verify_device_binding(checkpoint: dict[str, Any], valid_tpm_attestations: set[str]) -> bool:
        device_id = checkpoint.get("device_id")
        attestation_quote = checkpoint.get("attestation_quote")
        if not device_id or not attestation_quote:
            raise InvariantViolation(
                "I-06 VIOLATION: Missing device binding credentials in checkpoint"
            )
        if attestation_quote not in valid_tpm_attestations:
            raise InvariantViolation(
                f"I-06 VIOLATION: Device attestation quote '{attestation_quote}' not in valid TPM quote store"
            )
        return True

    @staticmethod
    def verify_governance_proposal(proposal: dict[str, Any]) -> bool:
        target = str(proposal.get("target_subsystem") or "").strip().lower()
        action = str(proposal.get("action") or "").strip().lower()
        proposer_type = str(proposal.get("proposer_type") or "").strip().lower()
        raw_sig = proposal.get("human_ratification_sig")
        human_signature = raw_sig.strip() if isinstance(raw_sig, str) else ""

        CONSTITUTIONAL_TARGETS = {
            "constitution",
            "invariants",
            "fail_closed_policy",
            "core_rules",
            "security_boundaries",
        }
        CONSTITUTIONAL_ACTIONS = {
            "amend_constitution",
            "disable_fail_closed",
            "bypass_invariants",
            "override_security_boundary",
        }
        HUMAN_PROPOSER_TYPES = {"human", "human_council", "human_operator"}

        if target in CONSTITUTIONAL_TARGETS or action in CONSTITUTIONAL_ACTIONS:
            if proposer_type not in HUMAN_PROPOSER_TYPES and not human_signature:
                raise InvariantViolation(
                    f"I-07 VIOLATION: Autonomous proposal {proposal.get('id')} attempted to alter constitution without human ratification!"
                )
        return True

    @staticmethod
    def verify_reward_distribution(
        claim: dict[str, Any], verified_receipt_ids: set[str], mmr: MerkleMountainRange
    ) -> bool:
        receipt_id = claim.get("receipt_id")
        claimed_leaf_index = claim.get("mmr_leaf_index")
        claimed_leaf_hash = claim.get("leaf_hash")

        if not receipt_id or receipt_id not in verified_receipt_ids:
            raise InvariantViolation(
                f"I-08 VIOLATION: Reward claim rejected: Receipt {receipt_id} is not verified"
            )

        if claimed_leaf_index is None or claimed_leaf_index >= len(mmr.leaves):
            raise InvariantViolation(
                f"I-08 VIOLATION: Reward claim leaf index {claimed_leaf_index} out of MMR bounds"
            )

        if mmr.leaves[claimed_leaf_index] != claimed_leaf_hash:
            raise InvariantViolation("I-08 VIOLATION: MMR leaf hash mismatch for reward claim")
        return True

    @staticmethod
    def verify_chain_agnostic_evidence(
        bundle: dict[str, Any], external_chain_online: bool = False
    ) -> bool:
        try:
            return InvariantVerifier.verify_offline_bundle(bundle)
        except Exception as e:
            raise InvariantViolation(
                f"I-09 VIOLATION: Chain-agnostic verification failed offline: {e}"
            )

    @staticmethod
    def verify_role_separation(epoch: int, worker_did: str, validator_did: str) -> bool:
        norm_worker = (worker_did or "").strip().lower()
        norm_validator = (validator_did or "").strip().lower()
        if not norm_worker or not norm_validator:
            raise InvariantViolation(
                f"I-10 VIOLATION: Missing worker or validator DID in epoch {epoch}"
            )
        if norm_worker == norm_validator:
            raise InvariantViolation(
                f"I-10 VIOLATION: Role collision in epoch {epoch}! Entity {worker_did} cannot act as both Worker and Validator"
            )
        return True
