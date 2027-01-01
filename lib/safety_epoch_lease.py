"""
Canonical SafetyEpochLease v2 verifier and fast-read shared-memory bus for Python runtimes.

Delegates canonical binary encoding (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`) directly to the
compiled Rust PyO3 extension `_arkhe_safety_lease_core` (`arkhe-safety-lease-core`)
in strict fail-closed mode.
"""

from __future__ import annotations

import binascii
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

try:
    import _arkhe_safety_lease_core as _native_lease_core
except ImportError as _exc:
    _native_lease_core = None
    _native_lease_import_error: Exception | None = _exc
else:
    _native_lease_import_error = None

SAFETY_EPOCH_LEASE_DOMAIN = (
    _native_lease_core.SAFETY_EPOCH_LEASE_DOMAIN
    if _native_lease_core is not None
    else b"ARKHE:SAFETY:EPOCH_LEASE:v2\x00"
)
SAFETY_EPOCH_LEASE_VERSION = (
    int(_native_lease_core.SAFETY_EPOCH_LEASE_VERSION) if _native_lease_core is not None else 2
)
DEFAULT_MAX_CLOCK_SKEW_SECS = 5
DEFAULT_SAFETY_LEASE_BUS_PATH = "/dev/shm/arkhe-safety-epoch-lease.json"
SAFETY_LEASE_BUS_PATH_ENV = "ARKHE_SAFETY_LEASE_PATH"

_STRICT_LOWER_HEX_RE = re.compile(r"\A[0-9a-f]+\Z")
_LEASE_SIGNATURE_REQUIRED_KEYS = frozenset({"key_id", "verifying_key_hex", "signature_hex"})
_LEASE_SIGNATURE_ALLOWED_KEYS = _LEASE_SIGNATURE_REQUIRED_KEYS
_SAFETY_EPOCH_LEASE_REQUIRED_KEYS = frozenset(
    {
        "version",
        "epoch_id",
        "juno_block_height",
        "juno_block_time_secs",
        "juno_block_hash",
        "evm_proof_hash",
        "global_estop",
        "safety_veto_active",
        "issued_at_unix_secs",
        "ttl_secs",
        "signatures",
    }
)
_SAFETY_EPOCH_LEASE_OPTIONAL_KEYS = frozenset(
    {
        "local_estop_revoked",
        "revocation_reason",
        "max_clock_skew_secs",
        "threshold",
    }
)
_SAFETY_EPOCH_LEASE_ALLOWED_KEYS = (
    _SAFETY_EPOCH_LEASE_REQUIRED_KEYS | _SAFETY_EPOCH_LEASE_OPTIONAL_KEYS
)


def _require_native_lease_core():
    if _native_lease_core is None:
        raise SafetyLeaseError(
            "NATIVE_EXTENSION_UNAVAILABLE",
            f"FAIL_CLOSED: PyO3 wheel _arkhe_safety_lease_core ausente ou incompatível: {_native_lease_import_error}",
        )
    return _native_lease_core


class SafetyLeaseError(RuntimeError):
    """Fail-closed error raised when SafetyEpochLease verification fails."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _require_strict_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SafetyLeaseError("CORRUPTED", f"{field_name} must be an integer")
    return value


def _require_strict_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise SafetyLeaseError("CORRUPTED", f"{field_name} must be a boolean")
    return value


def _require_strict_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str):
        raise SafetyLeaseError("CORRUPTED", f"{field_name} must be a string")
    return value


def _decode_strict_hex(raw: str, expected_bytes: int, allow_0x: bool = False) -> bytes:
    if not isinstance(raw, str):
        raise ValueError("hex value must be a string")
    hex_str = raw[2:] if allow_0x and raw.startswith("0x") else raw
    if not _STRICT_LOWER_HEX_RE.match(hex_str):
        raise ValueError("hex value must be strict lowercase ASCII [0-9a-f]")
    expected_len = expected_bytes * 2
    if len(hex_str) != expected_len:
        raise ValueError(f"expected {expected_bytes} bytes ({expected_len} hex chars)")
    return binascii.unhexlify(hex_str)


def _loads_strict_json_object(raw: str) -> dict[str, Any]:
    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise SafetyLeaseError("CORRUPTED", f"duplicate JSON key: {key}")
            obj[key] = value
        return obj

    def _reject_non_standard_constant(constant: str) -> Any:
        raise SafetyLeaseError("CORRUPTED", f"non-standard JSON constant not allowed: {constant}")

    try:
        data = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_standard_constant,
        )
    except SafetyLeaseError:
        raise
    except (json.JSONDecodeError, TypeError) as exc:
        raise SafetyLeaseError("CORRUPTED", str(exc)) from exc
    if not isinstance(data, dict):
        raise SafetyLeaseError("CORRUPTED", "lease JSON root must be an object")
    return data


@dataclass(frozen=True)
class LeaseSignature:
    key_id: str
    verifying_key_hex: str
    signature_hex: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LeaseSignature:
        if not isinstance(data, dict):
            raise SafetyLeaseError("CORRUPTED", "signature entry must be an object")
        keys = set(data.keys())
        unknown = keys - _LEASE_SIGNATURE_ALLOWED_KEYS
        if unknown:
            raise SafetyLeaseError("CORRUPTED", f"unknown signature field(s): {sorted(unknown)}")
        missing = _LEASE_SIGNATURE_REQUIRED_KEYS - keys
        if missing:
            raise SafetyLeaseError("CORRUPTED", f"missing signature field(s): {sorted(missing)}")
        return cls(
            key_id=_require_strict_str(data["key_id"], "key_id"),
            verifying_key_hex=_require_strict_str(data["verifying_key_hex"], "verifying_key_hex"),
            signature_hex=_require_strict_str(data["signature_hex"], "signature_hex"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "verifying_key_hex": self.verifying_key_hex,
            "signature_hex": self.signature_hex,
        }


@dataclass
class SafetyEpochLease:
    version: int
    epoch_id: int
    juno_block_height: int
    juno_block_time_secs: int
    juno_block_hash: str
    evm_proof_hash: str
    global_estop: bool
    safety_veto_active: bool
    issued_at_unix_secs: int
    ttl_secs: int
    local_estop_revoked: bool = False
    revocation_reason: str | None = None
    max_clock_skew_secs: int = DEFAULT_MAX_CLOCK_SKEW_SECS
    threshold: int = 1
    signatures: list[LeaseSignature] = field(default_factory=list)

    def canonical_signing_bytes(self) -> bytes:
        """Exact canonical v2 binary payload delegated to Rust `arkhe-safety-lease-core` via PyO3."""
        native = _require_native_lease_core()
        return bytes(
            native.canonical_signing_bytes(
                self.version,
                self.epoch_id,
                self.juno_block_height,
                self.juno_block_time_secs,
                self.juno_block_hash,
                self.evm_proof_hash,
                self.global_estop,
                self.safety_veto_active,
                self.local_estop_revoked,
                self.revocation_reason,
                self.issued_at_unix_secs,
                self.ttl_secs,
                self.max_clock_skew_secs,
                self.threshold,
            )
        )

    def sign_with(self, key_id: str, private_key: Ed25519PrivateKey) -> None:
        payload = self.canonical_signing_bytes()
        sig = private_key.sign(payload)
        vk_hex = private_key.public_key().public_bytes_raw().hex()
        self.signatures.append(
            LeaseSignature(
                key_id=key_id,
                verifying_key_hex=vk_hex,
                signature_hex=sig.hex(),
            )
        )

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "version": self.version,
            "epoch_id": self.epoch_id,
            "juno_block_height": self.juno_block_height,
            "juno_block_time_secs": self.juno_block_time_secs,
            "juno_block_hash": self.juno_block_hash,
            "evm_proof_hash": self.evm_proof_hash,
            "global_estop": self.global_estop,
            "safety_veto_active": self.safety_veto_active,
            "local_estop_revoked": self.local_estop_revoked,
            "issued_at_unix_secs": self.issued_at_unix_secs,
            "ttl_secs": self.ttl_secs,
            "max_clock_skew_secs": self.max_clock_skew_secs,
            "threshold": self.threshold,
            "signatures": [s.to_dict() for s in self.signatures],
        }
        if self.revocation_reason is not None:
            d["revocation_reason"] = self.revocation_reason
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SafetyEpochLease:
        if not isinstance(data, dict):
            raise SafetyLeaseError("CORRUPTED", "lease JSON root must be an object")
        keys = set(data.keys())
        unknown = keys - _SAFETY_EPOCH_LEASE_ALLOWED_KEYS
        if unknown:
            raise SafetyLeaseError("CORRUPTED", f"unknown lease field(s): {sorted(unknown)}")
        missing = _SAFETY_EPOCH_LEASE_REQUIRED_KEYS - keys
        if missing:
            raise SafetyLeaseError("CORRUPTED", f"missing lease field(s): {sorted(missing)}")

        sigs_raw = data["signatures"]
        if not isinstance(sigs_raw, list):
            raise SafetyLeaseError("CORRUPTED", "signatures must be a list")

        revocation_reason = data.get("revocation_reason")
        if revocation_reason is not None and not isinstance(revocation_reason, str):
            raise SafetyLeaseError("CORRUPTED", "revocation_reason must be a string or null")

        return cls(
            version=_require_strict_int(data["version"], "version"),
            epoch_id=_require_strict_int(data["epoch_id"], "epoch_id"),
            juno_block_height=_require_strict_int(data["juno_block_height"], "juno_block_height"),
            juno_block_time_secs=_require_strict_int(
                data["juno_block_time_secs"], "juno_block_time_secs"
            ),
            juno_block_hash=_require_strict_str(data["juno_block_hash"], "juno_block_hash"),
            evm_proof_hash=_require_strict_str(data["evm_proof_hash"], "evm_proof_hash"),
            global_estop=_require_strict_bool(data["global_estop"], "global_estop"),
            safety_veto_active=_require_strict_bool(
                data["safety_veto_active"], "safety_veto_active"
            ),
            local_estop_revoked=_require_strict_bool(
                data.get("local_estop_revoked", False), "local_estop_revoked"
            ),
            revocation_reason=revocation_reason,
            issued_at_unix_secs=_require_strict_int(
                data["issued_at_unix_secs"], "issued_at_unix_secs"
            ),
            ttl_secs=_require_strict_int(data["ttl_secs"], "ttl_secs"),
            max_clock_skew_secs=_require_strict_int(
                data.get("max_clock_skew_secs", DEFAULT_MAX_CLOCK_SKEW_SECS),
                "max_clock_skew_secs",
            ),
            threshold=_require_strict_int(data.get("threshold", 1), "threshold"),
            signatures=[LeaseSignature.from_dict(s) for s in sigs_raw],
        )


class SharedMemoryLeaseBus:
    """Fast-read atomic shared-memory / tmpfs bus for SafetyEpochLease records."""

    def __init__(self, path: str | Path):
        self.path = Path(path)

    @classmethod
    def from_env(cls) -> SharedMemoryLeaseBus | None:
        raw = os.environ.get(SAFETY_LEASE_BUS_PATH_ENV, "").strip()
        return cls(raw) if raw else None

    def write_lease(self, lease: SafetyEpochLease) -> None:
        encoded = json.dumps(lease.to_dict(), allow_nan=False)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(f".tmp.{os.getpid()}.{time.time_ns()}")
        tmp.write_text(encoded, encoding="utf-8")
        os.replace(tmp, self.path)

    def read_lease(self) -> SafetyEpochLease:
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SafetyLeaseError("UNAVAILABLE", f"{self.path}: {exc}") from exc
        data = _loads_strict_json_object(raw)
        return SafetyEpochLease.from_dict(data)


def _validate_evm_proof_hash(raw: str) -> None:
    try:
        proof_bytes = _decode_strict_hex(raw, 32, allow_0x=True)
    except ValueError as exc:
        raise SafetyLeaseError("INVALID_ANCHOR", f"evm_proof_hash is invalid: {exc}") from exc
    if all(b == 0 for b in proof_bytes):
        raise SafetyLeaseError("INVALID_ANCHOR", "evm_proof_hash must be non-zero")


class SafetyEpochLeaseVerifier:
    """Fail-closed verifier with rotatable keys, threshold enforcement, anti-replay, and monotonic TTL."""

    def __init__(
        self,
        trusted_keys: dict[str, bytes | str | Ed25519PublicKey],
        min_threshold: int = 1,
        bus: SharedMemoryLeaseBus | None = None,
    ):
        self.trusted_keys: dict[str, Ed25519PublicKey] = {}
        for key_id, raw_key in trusted_keys.items():
            if isinstance(raw_key, Ed25519PublicKey):
                self.trusted_keys[key_id] = raw_key
            elif isinstance(raw_key, str):
                self.trusted_keys[key_id] = Ed25519PublicKey.from_public_bytes(
                    _decode_strict_hex(raw_key, 32, allow_0x=False)
                )
            elif isinstance(raw_key, (bytes, bytearray)):
                self.trusted_keys[key_id] = Ed25519PublicKey.from_public_bytes(bytes(raw_key))
            else:
                raise TypeError(f"unsupported key type for {key_id}")
        self.min_threshold = max(1, _require_strict_int(min_threshold, "min_threshold"))
        self.bus = bus
        self._max_seen_height: int = 0
        self._max_seen_epoch: int = 0
        self._current_lease_key: tuple[int, int] | None = None
        self._current_lease_observed_mono: float | None = None
        self._current_lease_mono_budget_secs: float = 0.0

    def verify_from_bus(self) -> SafetyEpochLease:
        if self.bus is None:
            raise SafetyLeaseError("UNAVAILABLE", "lease bus not configured")
        lease = self.bus.read_lease()
        self.verify_lease_at(lease, int(time.time()), time.monotonic())
        return lease

    def verify_lease_at(
        self,
        lease: SafetyEpochLease,
        now_unix_secs: int,
        now_monotonic: float,
    ) -> None:
        if lease.version != SAFETY_EPOCH_LEASE_VERSION:
            raise SafetyLeaseError("UNSUPPORTED_VERSION", str(lease.version))
        if lease.juno_block_height <= 0 or lease.juno_block_time_secs <= 0:
            raise SafetyLeaseError("INVALID_ANCHOR", "juno block height/time must be non-zero")
        if not lease.juno_block_hash.strip():
            raise SafetyLeaseError("INVALID_ANCHOR", "juno_block_hash must be non-empty")
        _validate_evm_proof_hash(lease.evm_proof_hash)
        if lease.ttl_secs <= 0:
            raise SafetyLeaseError("INVALID_TTL", "ttl_secs must be greater than zero")

        required_threshold = max(lease.threshold, self.min_threshold)
        payload = lease.canonical_signing_bytes()
        seen_key_ids: set[str] = set()
        valid_sigs = 0

        for sig_entry in lease.signatures:
            if sig_entry.key_id in seen_key_ids:
                raise SafetyLeaseError("INVALID_SIGNATURE", f"duplicate key_id={sig_entry.key_id}")
            seen_key_ids.add(sig_entry.key_id)

            trusted_vk = self.trusted_keys.get(sig_entry.key_id)
            if trusted_vk is None:
                raise SafetyLeaseError("UNKNOWN_KEY", sig_entry.key_id)

            expected_vk_hex = trusted_vk.public_bytes_raw().hex()
            if sig_entry.verifying_key_hex != expected_vk_hex:
                raise SafetyLeaseError(
                    "INVALID_SIGNATURE", f"verifying_key_mismatch for {sig_entry.key_id}"
                )
            try:
                sig_bytes = _decode_strict_hex(sig_entry.signature_hex, 64, allow_0x=False)
            except ValueError as exc:
                raise SafetyLeaseError(
                    "INVALID_SIGNATURE", f"invalid_signature_hex for {sig_entry.key_id}: {exc}"
                ) from exc
            try:
                trusted_vk.verify(sig_bytes, payload)
            except InvalidSignature as exc:
                raise SafetyLeaseError(
                    "INVALID_SIGNATURE", f"signature verification failed for {sig_entry.key_id}"
                ) from exc
            valid_sigs += 1

        if valid_sigs < required_threshold:
            raise SafetyLeaseError(
                "INSUFFICIENT_THRESHOLD",
                f"got {valid_sigs}, required {required_threshold}",
            )

        if lease.local_estop_revoked:
            raise SafetyLeaseError("LOCAL_ESTOP_REVOKED", lease.revocation_reason or "local_estop")
        if lease.global_estop:
            raise SafetyLeaseError("GLOBAL_ESTOP_ACTIVE", "global E-stop flag is active")
        if lease.safety_veto_active:
            raise SafetyLeaseError("ON_CHAIN_VETO_ACTIVE", "on-chain SAFETY_VETO is active")

        if now_unix_secs + lease.max_clock_skew_secs < lease.issued_at_unix_secs:
            raise SafetyLeaseError("FUTURE_ISSUED", "lease issued too far in the future")
        max_valid_unix = lease.issued_at_unix_secs + lease.ttl_secs + lease.max_clock_skew_secs
        if now_unix_secs > max_valid_unix:
            raise SafetyLeaseError("EXPIRED_WALL_CLOCK", "lease TTL expired")

        if lease.juno_block_height < self._max_seen_height:
            raise SafetyLeaseError(
                "BLOCK_HEIGHT_REPLAY",
                f"provided={lease.juno_block_height} < last_seen={self._max_seen_height}",
            )
        if (
            lease.juno_block_height == self._max_seen_height
            and lease.epoch_id < self._max_seen_epoch
        ):
            raise SafetyLeaseError(
                "EPOCH_REPLAY",
                f"provided={lease.epoch_id} < last_seen={self._max_seen_epoch}",
            )

        lease_key = (lease.juno_block_height, lease.epoch_id)
        if self._current_lease_key != lease_key:
            self._max_seen_height = lease.juno_block_height
            self._max_seen_epoch = lease.epoch_id
            self._current_lease_key = lease_key
            self._current_lease_observed_mono = now_monotonic
            remaining_wall = max(0, max_valid_unix - now_unix_secs)
            self._current_lease_mono_budget_secs = float(
                min(remaining_wall, lease.ttl_secs + lease.max_clock_skew_secs)
            )
        elif self._current_lease_observed_mono is not None:
            elapsed = max(0.0, now_monotonic - self._current_lease_observed_mono)
            if elapsed > self._current_lease_mono_budget_secs:
                raise SafetyLeaseError(
                    "EXPIRED_MONOTONIC", "lease expired on local monotonic clock"
                )
