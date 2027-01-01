"""
Canonical SafetyEpochLease v2 verifier and fast-read shared-memory bus for Python runtimes.

Delegates strict F0.1 JSON parsing (`#[serde(deny_unknown_fields)]`, no duplicate keys),
canonical binary encoding (`ARKHE:SAFETY:EPOCH_LEASE:v2\0`), and Ed25519 cryptographic
verification directly to the compiled Rust PyO3 extension `_arkhe_safety_lease_core`
(`arkhe-safety-lease-core`) in strict fail-closed mode.
"""

from __future__ import annotations

import binascii
import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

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


def _require_native_lease_core():
    if _native_lease_core is None:
        raise SafetyLeaseError(
            "NATIVE_EXTENSION_UNAVAILABLE",
            f"FAIL_CLOSED: PyO3 wheel _arkhe_safety_lease_core ausente ou incompatível: {_native_lease_import_error}",
        )
    return _native_lease_core


def _raise_from_native_error(exc: Exception) -> NoReturn:
    text = str(exc)
    if ": " in text:
        code, message = text.split(": ", 1)
        raise SafetyLeaseError(code, message) from exc
    raise SafetyLeaseError("CORRUPTED", text) from exc


def derive_evm_proof_hash(
    juno_block_height: int,
    juno_block_time_secs: int,
    juno_block_hash: str,
) -> str:
    """Derive canonical 32-byte lowercase hex `evm_proof_hash` via Rust PyO3."""
    native = _require_native_lease_core()
    return str(
        native.derive_evm_proof_hash(
            juno_block_height,
            juno_block_time_secs,
            juno_block_hash,
        )
    )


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


@dataclass(frozen=True)
class LeaseSignature:
    key_id: str
    verifying_key_hex: str
    signature_hex: str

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
    def _from_native_dict(cls, parsed: dict[str, Any]) -> SafetyEpochLease:
        return cls(
            version=parsed["version"],
            epoch_id=parsed["epoch_id"],
            juno_block_height=parsed["juno_block_height"],
            juno_block_time_secs=parsed["juno_block_time_secs"],
            juno_block_hash=parsed["juno_block_hash"],
            evm_proof_hash=parsed["evm_proof_hash"],
            global_estop=parsed["global_estop"],
            safety_veto_active=parsed["safety_veto_active"],
            local_estop_revoked=parsed["local_estop_revoked"],
            revocation_reason=parsed["revocation_reason"],
            issued_at_unix_secs=parsed["issued_at_unix_secs"],
            ttl_secs=parsed["ttl_secs"],
            max_clock_skew_secs=parsed["max_clock_skew_secs"],
            threshold=parsed["threshold"],
            signatures=[
                LeaseSignature(
                    key_id=sig["key_id"],
                    verifying_key_hex=sig["verifying_key_hex"],
                    signature_hex=sig["signature_hex"],
                )
                for sig in parsed["signatures"]
            ],
        )

    @classmethod
    def from_json(cls, raw_json: str) -> SafetyEpochLease:
        """Parse a SafetyEpochLease JSON payload strictly via Rust F0.1 parser."""
        native = _require_native_lease_core()
        try:
            parsed = native.parse_lease_json(raw_json)
        except (ValueError, TypeError, OverflowError) as exc:
            _raise_from_native_error(exc)
        return cls._from_native_dict(parsed)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SafetyEpochLease:
        if not isinstance(data, dict):
            raise SafetyLeaseError("CORRUPTED", "lease JSON root must be an object")
        try:
            raw_json = json.dumps(data, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise SafetyLeaseError("CORRUPTED", f"invalid lease field: {exc}") from exc
        return cls.from_json(raw_json)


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

    def read_raw_json(self) -> str:
        try:
            return self.path.read_text(encoding="utf-8")
        except OSError as exc:
            raise SafetyLeaseError("UNAVAILABLE", f"{self.path}: {exc}") from exc

    def read_lease(self) -> SafetyEpochLease:
        return SafetyEpochLease.from_json(self.read_raw_json())


class SafetyEpochLeaseVerifier:
    """Fail-closed verifier delegating F0.1 parsing and Ed25519 verification to Rust PyO3."""

    def __init__(
        self,
        trusted_keys: dict[str, bytes | str | Ed25519PublicKey],
        min_threshold: int = 1,
        bus: SharedMemoryLeaseBus | None = None,
    ):
        self.trusted_keys: dict[str, Ed25519PublicKey] = {}
        self._trusted_keys_hex: dict[str, str] = {}
        for key_id, raw_key in trusted_keys.items():
            if isinstance(raw_key, Ed25519PublicKey):
                vk = raw_key
            elif isinstance(raw_key, str):
                vk = Ed25519PublicKey.from_public_bytes(
                    _decode_strict_hex(raw_key, 32, allow_0x=False)
                )
            elif isinstance(raw_key, (bytes, bytearray)):
                vk = Ed25519PublicKey.from_public_bytes(bytes(raw_key))
            else:
                raise TypeError(f"unsupported key type for {key_id}")
            self.trusted_keys[key_id] = vk
            self._trusted_keys_hex[key_id] = vk.public_bytes_raw().hex()
        self.min_threshold = max(1, _require_strict_int(min_threshold, "min_threshold"))
        self.bus = bus
        self._max_seen_height: int = 0
        self._max_seen_epoch: int = 0
        self._current_lease_key: tuple[int, int] | None = None
        self._current_lease_observed_mono: float | None = None
        self._current_lease_mono_budget_secs: float = 0.0

    def _parse_and_verify_native(self, raw_json: str, now_unix_secs: int) -> SafetyEpochLease:
        native = _require_native_lease_core()
        try:
            parsed = native.parse_and_verify_lease_json(
                raw_json,
                self._trusted_keys_hex,
                self.min_threshold,
                int(now_unix_secs),
            )
        except (ValueError, TypeError, OverflowError) as exc:
            _raise_from_native_error(exc)
        return SafetyEpochLease._from_native_dict(parsed)

    def _check_replay_and_monotonic(
        self,
        lease: SafetyEpochLease,
        now_unix_secs: int,
        now_monotonic: float,
    ) -> None:
        if lease.juno_block_height < self._max_seen_height:
            raise SafetyLeaseError(
                "BLOCK_HEIGHT_REPLAY",
                f"provided={lease.juno_block_height} < last_seen={self._max_seen_height}",
            )
        if lease.epoch_id < self._max_seen_epoch:
            raise SafetyLeaseError(
                "EPOCH_REPLAY",
                f"provided={lease.epoch_id} < last_seen={self._max_seen_epoch}",
            )

        max_valid_unix = lease.issued_at_unix_secs + lease.ttl_secs + lease.max_clock_skew_secs
        lease_key = (lease.juno_block_height, lease.epoch_id)
        if self._current_lease_key != lease_key:
            self._max_seen_height = max(self._max_seen_height, lease.juno_block_height)
            self._max_seen_epoch = max(self._max_seen_epoch, lease.epoch_id)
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

    def verify_from_bus(self) -> SafetyEpochLease:
        if self.bus is None:
            raise SafetyLeaseError("UNAVAILABLE", "lease bus not configured")
        raw_json = self.bus.read_raw_json()
        now_unix_secs = int(time.time())
        now_monotonic = time.monotonic()
        lease = self._parse_and_verify_native(raw_json, now_unix_secs)
        self._check_replay_and_monotonic(lease, now_unix_secs, now_monotonic)
        return lease

    def verify_lease_at(
        self,
        lease: SafetyEpochLease,
        now_unix_secs: int,
        now_monotonic: float,
    ) -> None:
        try:
            raw_json = json.dumps(lease.to_dict(), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise SafetyLeaseError("CORRUPTED", f"invalid lease field: {exc}") from exc
        verified = self._parse_and_verify_native(raw_json, now_unix_secs)
        self._check_replay_and_monotonic(verified, now_unix_secs, now_monotonic)
