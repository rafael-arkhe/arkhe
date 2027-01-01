"""Unit and adversarial tests for SafetyEpochLease verification in KernelIsolationEngine."""

import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parent.parent
LIB_DIR = REPO_ROOT / "lib"
GOLDEN_VECTORS_PATH = (
    REPO_ROOT
    / "safe-core-monorepo"
    / "crates"
    / "arkhe-safety-lease-core"
    / "fixtures"
    / "safety_epoch_lease_v2_vectors.json"
)
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

import _arkhe_safety_lease_core  # noqa: E402
from kernel_isolation_engine import (  # noqa: E402
    DEFAULT_MAX_CLOCK_SKEW_SECS,
    SAFETY_EPOCH_LEASE_VERSION,
    KernelIsolationEngine,
    RegionStatus,
    SafetyEpochLease,
    SafetyEpochLeaseVerifier,
    SafetyLeaseError,
    SharedMemoryLeaseBus,
    ZoneType,
)


def make_lease(
    *,
    height: int,
    epoch_id: int,
    issued_at: int,
    ttl_secs: int,
    key_id: str,
    private_key: Ed25519PrivateKey,
    global_estop: bool = False,
    safety_veto_active: bool = False,
    local_estop_revoked: bool = False,
    threshold: int = 1,
) -> SafetyEpochLease:
    block_hash = "juno_block_hash_nominal"
    lease = SafetyEpochLease(
        version=SAFETY_EPOCH_LEASE_VERSION,
        epoch_id=epoch_id,
        juno_block_height=height,
        juno_block_time_secs=issued_at,
        juno_block_hash=block_hash,
        evm_proof_hash=_arkhe_safety_lease_core.derive_evm_proof_hash(
            height,
            issued_at,
            block_hash,
        ),
        global_estop=global_estop,
        safety_veto_active=safety_veto_active,
        local_estop_revoked=local_estop_revoked,
        revocation_reason="local_estop" if local_estop_revoked else None,
        issued_at_unix_secs=issued_at,
        ttl_secs=ttl_secs,
        max_clock_skew_secs=DEFAULT_MAX_CLOCK_SKEW_SECS,
        threshold=threshold,
    )
    lease.sign_with(key_id, private_key)
    return lease


class TestSafetyEpochLease(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.lease_path = Path(self.tmp.name) / "safety_epoch_lease.json"
        self.bus = SharedMemoryLeaseBus(self.lease_path)
        self.k1 = Ed25519PrivateKey.from_private_bytes(bytes([0x11]) * 32)
        self.k2 = Ed25519PrivateKey.from_private_bytes(bytes([0x22]) * 32)
        self.rogue = Ed25519PrivateKey.from_private_bytes(bytes([0x99]) * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_kernel_isolation_engine_requires_valid_lease_for_clearance_and_recovery(self):
        verifier = SafetyEpochLeaseVerifier(
            trusted_keys={"dist-v1": self.k1.public_key()},
            min_threshold=1,
            bus=self.bus,
        )
        engine = KernelIsolationEngine(lease_verifier=verifier)
        engine.add_zone("zone-core", ZoneType.CRITICAL, [989, 954])

        # Missing lease fails closed
        with self.assertRaises(SafetyLeaseError) as ctx:
            engine.issue_safety_clearance("zone-core", "actuate")
        self.assertEqual(ctx.exception.code, "UNAVAILABLE")

        # Valid nominal lease allows clearance
        now = int(time.time())
        self.bus.write_lease(
            make_lease(
                height=100,
                epoch_id=1,
                issued_at=now,
                ttl_secs=30,
                key_id="dist-v1",
                private_key=self.k1,
            )
        )
        clearance = engine.issue_safety_clearance("zone-core", "actuate")
        self.assertTrue(clearance["clearance_seal"].startswith("CLEAR-"))
        self.assertEqual(clearance["juno_block_height"], 100)

        # Emergency lockdown ALWAYS succeeds even after lease is revoked
        self.bus.write_lease(
            make_lease(
                height=101,
                epoch_id=2,
                issued_at=now,
                ttl_secs=30,
                key_id="dist-v1",
                private_key=self.k1,
                local_estop_revoked=True,
            )
        )
        witness = engine.update_zone_status("zone-core", RegionStatus.LOCKED, "local_estop")
        self.assertIsNotNone(witness)
        self.assertEqual(engine.get_zone("zone-core").status, RegionStatus.LOCKED)

        # Recovery back to NOMINAL fails closed while lease is revoked
        with self.assertRaises(SafetyLeaseError) as ctx:
            engine.update_zone_status("zone-core", RegionStatus.NOMINAL, "operator")
        self.assertEqual(ctx.exception.code, "LOCAL_ESTOP_REVOKED")

    def test_adversarial_expired_invalid_sig_unknown_key_veto_replay_and_corrupted(self):
        verifier = SafetyEpochLeaseVerifier(
            trusted_keys={
                "dist-v1": self.k1.public_key(),
                "dist-v2": self.k2.public_key(),
            },
            min_threshold=1,
            bus=self.bus,
        )
        now_unix = 1_700_000_500
        now_mono = 1000.0

        # Advance watermark to height 500
        nominal = make_lease(
            height=500,
            epoch_id=10,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
        )
        verifier.verify_lease_at(nominal, now_unix, now_mono)

        # 1. Expired wall clock
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(nominal, now_unix + 20, now_mono)
        self.assertEqual(ctx.exception.code, "EXPIRED_WALL_CLOCK")

        # 2. Expired local monotonic clock (wall clock frozen/stepped back)
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(nominal, now_unix, now_mono + 20.0)
        self.assertEqual(ctx.exception.code, "EXPIRED_MONOTONIC")

        # 3. Block height replay (499 < 500)
        replay = make_lease(
            height=499,
            epoch_id=11,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
        )
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(replay, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "BLOCK_HEIGHT_REPLAY")

        # 4. Tampered signature
        tampered = make_lease(
            height=501,
            epoch_id=11,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
        )
        tampered.juno_block_height = 502
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(tampered, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        # 5. Unknown key
        unknown = make_lease(
            height=502,
            epoch_id=12,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="rogue-key",
            private_key=self.rogue,
        )
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(unknown, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "UNKNOWN_KEY")

        # 6. On-chain SAFETY_VETO
        vetoed = make_lease(
            height=503,
            epoch_id=13,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            safety_veto_active=True,
        )
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(vetoed, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "ON_CHAIN_VETO_ACTIVE")

        # 7. Tampered local_estop_revoked (true -> false and false -> true) fails with INVALID_SIGNATURE
        tampered_unrevoke = make_lease(
            height=504,
            epoch_id=14,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            local_estop_revoked=True,
        )
        tampered_unrevoke.local_estop_revoked = False
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(tampered_unrevoke, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        tampered_revoke = make_lease(
            height=504,
            epoch_id=14,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            local_estop_revoked=False,
        )
        tampered_revoke.local_estop_revoked = True
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(tampered_revoke, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        tampered_reason = make_lease(
            height=504,
            epoch_id=14,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            local_estop_revoked=True,
        )
        tampered_reason.revocation_reason = "tampered_reason"
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(tampered_reason, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        # 8. Legacy v1 lease rejected fail-closed with UNSUPPORTED_VERSION
        legacy_v1 = make_lease(
            height=505,
            epoch_id=15,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
        )
        legacy_v1.version = 1
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(legacy_v1, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_VERSION")

        # 9. Corrupted file on bus
        self.lease_path.write_text("{corrupt json", encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_from_bus()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 8. Stripping local_estop_revoked or altering revocation_reason invalidates v2 signature
        self.assertEqual(SAFETY_EPOCH_LEASE_VERSION, 2)
        revoked = make_lease(
            height=504,
            epoch_id=14,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            local_estop_revoked=True,
        )
        self.assertTrue(
            revoked.canonical_signing_bytes().startswith(b"ARKHE:SAFETY:EPOCH_LEASE:v2\x00")
        )
        revoked.local_estop_revoked = False
        revoked.revocation_reason = None
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(revoked, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        altered_reason = make_lease(
            height=505,
            epoch_id=15,
            issued_at=now_unix,
            ttl_secs=10,
            key_id="dist-v1",
            private_key=self.k1,
            local_estop_revoked=False,
        )
        altered_reason.revocation_reason = "forged_reason"
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(altered_reason, now_unix, now_mono)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

    def test_cross_repo_golden_vectors_v2_via_pyo3(self):
        vectors = json.loads(GOLDEN_VECTORS_PATH.read_text(encoding="utf-8"))
        verifier = SafetyEpochLeaseVerifier(
            trusted_keys={vectors["signer_key_id"]: vectors["signer_verifying_key_hex"]},
            min_threshold=1,
        )

        # 1. Nominal v2 lease (revocation_reason = None, Option tag 0x00)
        nominal_vec = vectors["nominal_none"]
        nominal = SafetyEpochLease.from_dict(nominal_vec["lease"])
        self.assertEqual(
            nominal.canonical_signing_bytes().hex(),
            nominal_vec["canonical_signing_bytes_hex"],
        )
        verifier.verify_lease_at(nominal, int(nominal_vec["now_unix_secs"]), 100.0)

        # 2. Revoked v2 lease (revocation_reason = Some(...), Option tag 0x01 || len || utf8)
        revoked_vec = vectors["revoked_some"]
        revoked = SafetyEpochLease.from_dict(revoked_vec["lease"])
        self.assertEqual(
            revoked.canonical_signing_bytes().hex(),
            revoked_vec["canonical_signing_bytes_hex"],
        )
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(revoked, int(revoked_vec["now_unix_secs"]), 100.0)
        self.assertEqual(ctx.exception.code, "LOCAL_ESTOP_REVOKED")

        # Stripping local_estop_revoked or altering revocation_reason invalidates Ed25519 signature
        stripped = SafetyEpochLease.from_dict(revoked_vec["lease"])
        stripped.local_estop_revoked = False
        stripped.revocation_reason = None
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(stripped, int(revoked_vec["now_unix_secs"]), 100.0)
        self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        # 3. Legacy v1 lease rejected fail-closed with UNSUPPORTED_VERSION
        legacy_vec = vectors["legacy_v1"]
        legacy = SafetyEpochLease.from_dict(legacy_vec["lease"])
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(legacy, int(legacy_vec["now_unix_secs"]), 100.0)
        self.assertEqual(ctx.exception.code, "UNSUPPORTED_VERSION")

    def test_strict_f01_json_parsing_and_native_crypto_delegation(self):
        self.assertTrue(hasattr(_arkhe_safety_lease_core, "parse_lease_json"))
        self.assertTrue(hasattr(_arkhe_safety_lease_core, "parse_and_verify_lease_json"))
        self.assertTrue(hasattr(_arkhe_safety_lease_core, "derive_evm_proof_hash"))

        verifier = SafetyEpochLeaseVerifier(
            trusted_keys={"dist-v1": self.k1.public_key()},
            min_threshold=1,
            bus=self.bus,
        )
        now = int(time.time())
        valid = make_lease(
            height=600,
            epoch_id=20,
            issued_at=now,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )
        valid_dict = valid.to_dict()

        # 1. Unknown top-level field MUST fail closed with CORRUPTED
        with_unknown_root = dict(valid_dict)
        with_unknown_root["unexpected_field"] = "injected"
        self.lease_path.write_text(json.dumps(with_unknown_root), encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_from_bus()
        self.assertEqual(ctx.exception.code, "CORRUPTED")
        with self.assertRaises(SafetyLeaseError) as ctx:
            SafetyEpochLease.from_dict(with_unknown_root)
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 2. Unknown nested field in signatures entry MUST fail closed with CORRUPTED
        with_unknown_sig = dict(valid_dict)
        with_unknown_sig["signatures"] = [{**valid_dict["signatures"][0], "extra_sig_field": True}]
        self.lease_path.write_text(json.dumps(with_unknown_sig), encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_from_bus()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 3. Duplicate top-level JSON key MUST fail closed with CORRUPTED
        valid_raw = json.dumps(valid_dict)
        dup_root_raw = valid_raw.replace(
            '"local_estop_revoked": false',
            '"local_estop_revoked": true, "local_estop_revoked": false',
            1,
        )
        self.lease_path.write_text(dup_root_raw, encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_from_bus()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 4. Duplicate key via Unicode escape MUST fail closed with CORRUPTED
        dup_unicode_raw = valid_raw.replace(
            '"version": 2',
            '"version": 2, "\\u0076ersion": 2',
            1,
        )
        self.lease_path.write_text(dup_unicode_raw, encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 5. Duplicate key inside nested signatures entry MUST fail closed with CORRUPTED
        dup_nested_raw = valid_raw.replace(
            '"key_id": "dist-v1"',
            '"key_id": "rogue", "key_id": "dist-v1"',
            1,
        )
        self.lease_path.write_text(dup_nested_raw, encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 6. Trailing tokens after root JSON object MUST fail closed with CORRUPTED
        self.lease_path.write_text(valid_raw + "{}", encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # 7. Signed lease with mismatched evm_proof_hash derivation MUST fail closed with INVALID_ANCHOR
        forged_anchor = SafetyEpochLease(
            version=SAFETY_EPOCH_LEASE_VERSION,
            epoch_id=21,
            juno_block_height=601,
            juno_block_time_secs=now,
            juno_block_hash="juno_block_hash_nominal",
            evm_proof_hash="de" * 32,
            global_estop=False,
            safety_veto_active=False,
            local_estop_revoked=False,
            revocation_reason=None,
            issued_at_unix_secs=now,
            ttl_secs=30,
            max_clock_skew_secs=DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold=1,
        )
        forged_anchor.sign_with("dist-v1", self.k1)
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(forged_anchor, now, 100.0)
        self.assertEqual(ctx.exception.code, "INVALID_ANCHOR")

        # 8. Epoch regression MUST fail closed even when juno_block_height advances
        verifier.verify_lease_at(valid, now, 100.0)
        regressed_epoch = make_lease(
            height=602,
            epoch_id=19,
            issued_at=now,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )
        with self.assertRaises(SafetyLeaseError) as ctx:
            verifier.verify_lease_at(regressed_epoch, now, 101.0)
        self.assertEqual(ctx.exception.code, "EPOCH_REPLAY")

    def test_strict_json_rejects_duplicate_keys_and_non_standard_constants(self):
        now_unix = 1_700_000_500
        lease = make_lease(
            height=600,
            epoch_id=20,
            issued_at=now_unix,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )
        base_json = json.dumps(lease.to_dict())

        # Duplicate key at root: global_estop true shadowed by global_estop false
        dup_root = base_json.replace(
            '"global_estop": false',
            '"global_estop": true, "global_estop": false',
            1,
        )
        self.lease_path.write_text(dup_root, encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # Duplicate key inside nested signature object
        dup_sig = base_json.replace(
            '"key_id": "dist-v1"',
            '"key_id": "rogue", "key_id": "dist-v1"',
            1,
        )
        self.lease_path.write_text(dup_sig, encoding="utf-8")
        with self.assertRaises(SafetyLeaseError) as ctx:
            self.bus.read_lease()
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # Non-standard JSON constants: NaN, Infinity, -Infinity
        for bad_const in ("NaN", "Infinity", "-Infinity"):
            bad_json = base_json.replace('"ttl_secs": 30', f'"ttl_secs": {bad_const}', 1)
            self.lease_path.write_text(bad_json, encoding="utf-8")
            with self.assertRaises(SafetyLeaseError) as ctx:
                self.bus.read_lease()
            self.assertEqual(ctx.exception.code, "CORRUPTED")

        # write_lease must reject NaN/Infinity (allow_nan=False) without creating target file
        nan_path = Path(self.tmp.name) / "nan_lease.json"
        nan_bus = SharedMemoryLeaseBus(nan_path)
        bad_lease = make_lease(
            height=601,
            epoch_id=21,
            issued_at=now_unix,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )
        bad_lease.ttl_secs = float("nan")  # type: ignore[assignment]
        with self.assertRaises(ValueError):
            nan_bus.write_lease(bad_lease)
        self.assertFalse(nan_path.exists())

    def test_closed_schema_rejects_unknown_fields_and_bool_int_coercion(self):
        now_unix = 1_700_000_500
        lease = make_lease(
            height=610,
            epoch_id=22,
            issued_at=now_unix,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )

        # Unknown field on SafetyEpochLease
        unknown_root = lease.to_dict()
        unknown_root["unexpected_field"] = "smuggled"
        with self.assertRaises(SafetyLeaseError) as ctx:
            SafetyEpochLease.from_dict(unknown_root)
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # Unknown field on LeaseSignature
        unknown_sig = lease.to_dict()
        unknown_sig["signatures"][0]["extra_sig_field"] = "smuggled"
        with self.assertRaises(SafetyLeaseError) as ctx:
            SafetyEpochLease.from_dict(unknown_sig)
        self.assertEqual(ctx.exception.code, "CORRUPTED")

        # bool must NOT be coerced to int in integer fields
        for int_field, bad_val in (
            ("ttl_secs", True),
            ("epoch_id", False),
            ("version", True),
            ("juno_block_height", True),
            ("juno_block_time_secs", False),
            ("issued_at_unix_secs", True),
            ("max_clock_skew_secs", True),
            ("threshold", True),
        ):
            payload = lease.to_dict()
            payload[int_field] = bad_val
            with self.assertRaises(SafetyLeaseError) as ctx:
                SafetyEpochLease.from_dict(payload)
            self.assertEqual(ctx.exception.code, "CORRUPTED")

        # Non-bool in boolean field must fail closed
        bad_bool = lease.to_dict()
        bad_bool["global_estop"] = "false"
        with self.assertRaises(SafetyLeaseError) as ctx:
            SafetyEpochLease.from_dict(bad_bool)
        self.assertEqual(ctx.exception.code, "CORRUPTED")

    def test_strict_lowercase_hex_rejects_whitespace_and_uppercase(self):
        now_unix = 1_700_000_500
        now_mono = 1000.0
        vk_hex = self.k1.public_key().public_bytes_raw().hex()

        # 1. trusted_keys rejects uppercase, leading/trailing/internal whitespace, newline, and 0x
        for bad_vk in (
            vk_hex.upper(),
            f" {vk_hex}",
            f"{vk_hex} ",
            f"{vk_hex}\n",
            f"{vk_hex[:32]} {vk_hex[32:]}",
            f"0x{vk_hex}",
        ):
            with self.assertRaises(ValueError):
                SafetyEpochLeaseVerifier(trusted_keys={"dist-v1": bad_vk}, min_threshold=1)

        verifier = SafetyEpochLeaseVerifier(
            trusted_keys={"dist-v1": vk_hex},
            min_threshold=1,
        )

        # 2. evm_proof_hash rejects uppercase, 0X prefix, and any whitespace
        valid_proof = _arkhe_safety_lease_core.derive_evm_proof_hash(
            620, now_unix, "juno_block_hash_nominal"
        )
        for bad_proof in (
            valid_proof.upper(),
            f"0X{valid_proof}",
            f" {valid_proof}",
            f"{valid_proof} ",
            f"{valid_proof}\n",
            f"{valid_proof[:32]} {valid_proof[32:]}",
            f"0x {valid_proof}",
        ):
            bad_lease = make_lease(
                height=620,
                epoch_id=30,
                issued_at=now_unix,
                ttl_secs=30,
                key_id="dist-v1",
                private_key=self.k1,
            )
            bad_lease.evm_proof_hash = bad_proof
            with self.assertRaises(SafetyLeaseError) as ctx:
                verifier.verify_lease_at(bad_lease, now_unix, now_mono)
            self.assertEqual(ctx.exception.code, "INVALID_ANCHOR")

        # 3. signature_hex rejects uppercase, 0x prefix, and any whitespace
        base_lease = make_lease(
            height=621,
            epoch_id=31,
            issued_at=now_unix,
            ttl_secs=30,
            key_id="dist-v1",
            private_key=self.k1,
        )
        valid_sig_hex = base_lease.signatures[0].signature_hex
        for bad_sig in (
            valid_sig_hex.upper(),
            f" {valid_sig_hex}",
            f"{valid_sig_hex} ",
            f"{valid_sig_hex}\n",
            f"{valid_sig_hex[:64]} {valid_sig_hex[64:]}",
            f"0x{valid_sig_hex}",
        ):
            mutated = SafetyEpochLease.from_dict(base_lease.to_dict())
            mutated.signatures = [
                type(base_lease.signatures[0])(
                    key_id=base_lease.signatures[0].key_id,
                    verifying_key_hex=base_lease.signatures[0].verifying_key_hex,
                    signature_hex=bad_sig,
                )
            ]
            with self.assertRaises(SafetyLeaseError) as ctx:
                verifier.verify_lease_at(mutated, now_unix, now_mono)
            self.assertEqual(ctx.exception.code, "INVALID_SIGNATURE")

        # Valid lowercase 0x-prefixed evm_proof_hash remains accepted
        prefixed_proof = _arkhe_safety_lease_core.derive_evm_proof_hash(
            622, now_unix, "juno_block_hash_0x"
        )
        prefixed = SafetyEpochLease(
            version=SAFETY_EPOCH_LEASE_VERSION,
            epoch_id=32,
            juno_block_height=622,
            juno_block_time_secs=now_unix,
            juno_block_hash="juno_block_hash_0x",
            evm_proof_hash=f"0x{prefixed_proof}",
            global_estop=False,
            safety_veto_active=False,
            local_estop_revoked=False,
            revocation_reason=None,
            issued_at_unix_secs=now_unix,
            ttl_secs=30,
            max_clock_skew_secs=DEFAULT_MAX_CLOCK_SKEW_SECS,
            threshold=1,
        )
        prefixed.sign_with("dist-v1", self.k1)
        verifier.verify_lease_at(prefixed, now_unix, now_mono)


if __name__ == "__main__":
    unittest.main()
