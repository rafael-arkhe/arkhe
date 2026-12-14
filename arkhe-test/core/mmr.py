"""
Merkle Mountain Range (MMR) implementation for Arkhe-Test.

Defaults to the normative `AKG-MMR-v2` profile delegated to the canonical
Rust PyO3 kernel (`arkhe_attestation.mmr` -> `arkhe-verify-core`).

Legacy `SHA-256` compatibility is isolated behind an explicit opt-in flag
(`profile=LEGACY_SHA256_PROFILE, allow_legacy_sha256=True`) and is scheduled
for removal on `2027-06-30`.
"""

from __future__ import annotations

import hashlib
import warnings
from typing import Any

from arkhe_attestation.mmr import (
    blake3_digest as _native_blake3_digest,
)
from arkhe_attestation.mmr import (
    blake3_hex as _native_blake3_hex,
)
from arkhe_attestation.mmr import (
    mmr_v2_bag_hash as _native_bag_hash,
)
from arkhe_attestation.mmr import (
    mmr_v2_bag_peaks as _native_bag_peaks,
)
from arkhe_attestation.mmr import (
    mmr_v2_consistency_proof as _native_consistency_proof,
)
from arkhe_attestation.mmr import (
    mmr_v2_empty_root as _native_empty_root,
)
from arkhe_attestation.mmr import (
    mmr_v2_inclusion_proof as _native_inclusion_proof,
)
from arkhe_attestation.mmr import (
    mmr_v2_leaf_hash as _native_leaf_hash,
)
from arkhe_attestation.mmr import (
    mmr_v2_node_hash as _native_node_hash,
)
from arkhe_attestation.mmr import (
    mmr_v2_peaks as _native_peaks,
)
from arkhe_attestation.mmr import (
    mmr_v2_root as _native_root,
)
from arkhe_attestation.mmr import (
    mmr_v2_verify_consistency_proof as _native_verify_consistency_proof,
)
from arkhe_attestation.mmr import (
    mmr_v2_verify_inclusion_proof as _native_verify_inclusion_proof,
)

PROFILE_V2 = "AKG-MMR-v2"
PROFILE_ID = PROFILE_V2
LEGACY_SHA256_PROFILE = "LEGACY-SHA256"
LEGACY_SHA256_REMOVAL_DATE = "2027-06-30"

DOMAIN_LEAF = b"\x00"
DOMAIN_NODE = b"\x01"
DOMAIN_BAG = b"\x02"

MAX_INCLUSION_PROOF_HASHES = 128
MAX_CONSISTENCY_PROOF_VECTOR_LEN = 64


def blake3_digest(data: bytes) -> bytes:
    """Computes a 32-byte BLAKE3 digest via the canonical Rust kernel."""
    return _native_blake3_digest(data)


def blake3_hex(data: bytes) -> str:
    """Computes a 64-char hex BLAKE3 digest via the canonical Rust kernel."""
    return _native_blake3_hex(data)


def empty_root(profile: str = PROFILE_V2, *, allow_legacy_sha256: bool = False) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    if profile == PROFILE_V2:
        return _native_empty_root().hex()
    return hashlib.sha256(b"EMPTY_MMR").hexdigest()


def hash_leaf(data: bytes, profile: str = PROFILE_V2, *, allow_legacy_sha256: bool = False) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    if profile == PROFILE_V2:
        return _native_leaf_hash(data).hex()
    return hashlib.sha256(DOMAIN_LEAF + data).hexdigest()


def hash_nodes(
    left: str,
    right: str,
    profile: str = PROFILE_V2,
    *,
    allow_legacy_sha256: bool = False,
) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    if profile == PROFILE_V2:
        return _native_node_hash(left, right).hex()
    payload = DOMAIN_NODE + bytes.fromhex(left) + bytes.fromhex(right)
    return hashlib.sha256(payload).hexdigest()


def bag_hash(total_leaves: int, right_acc: str, left_peak: str) -> str:
    """Computes `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`."""
    return _native_bag_hash(total_leaves, right_acc, left_peak).hex()


def bag_peaks(total_leaves: int, peaks: list[str]) -> str:
    """Bags peaks right-to-left per `AKG-MMR-v2`."""
    return _native_bag_peaks(total_leaves, peaks).hex()


def mountain_layout(total_leaves: int) -> list[tuple[int, int, int]]:
    """Decomposes `total_leaves` into `(start_leaf_index, leaf_count, height)` left-to-right."""
    layout: list[tuple[int, int, int]] = []
    current_idx = 0
    remaining = total_leaves
    while remaining > 0:
        height = remaining.bit_length() - 1
        size = 1 << height
        layout.append((current_idx, size, height))
        current_idx += size
        remaining -= size
    return layout


def _validate_profile(profile: str | None, *, allow_legacy_sha256: bool) -> None:
    if not isinstance(profile, str) or not profile:
        raise ValueError("MMR profile must be a non-empty string (expected 'AKG-MMR-v2')")
    if profile == PROFILE_V2:
        return
    if profile == LEGACY_SHA256_PROFILE:
        if not allow_legacy_sha256:
            raise ValueError(
                f"Legacy profile '{LEGACY_SHA256_PROFILE}' is disabled by default; "
                f"pass allow_legacy_sha256=True explicitly (removal date: {LEGACY_SHA256_REMOVAL_DATE})"
            )
        warnings.warn(
            f"Using deprecated '{LEGACY_SHA256_PROFILE}' MMR compatibility mode; "
            f"migrate to '{PROFILE_V2}' before {LEGACY_SHA256_REMOVAL_DATE}.",
            DeprecationWarning,
            stacklevel=3,
        )
        return
    raise ValueError(f"Unsupported MMR profile '{profile}'; expected '{PROFILE_V2}'")


class MerkleMountainRange:
    def __init__(
        self,
        initial_leaves: list[str] | None = None,
        *,
        profile: str = PROFILE_V2,
        allow_legacy_sha256: bool = False,
    ):
        _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
        self.profile: str = profile
        self._allow_legacy_sha256: bool = allow_legacy_sha256
        self.leaves: list[str] = []
        self.nodes: list[str] = []
        if initial_leaves:
            for leaf in initial_leaves:
                self.append(leaf)

    def append(self, leaf_hash: str) -> int:
        leaf_idx = len(self.leaves)
        self.leaves.append(leaf_hash)
        self.nodes.append(leaf_hash)
        return leaf_idx

    def get_peaks(self) -> list[str]:
        if not self.leaves:
            return []
        if self.profile == PROFILE_V2:
            return [p.hex() for p in _native_peaks(self.leaves)]

        # Legacy SHA-256 compatibility path (scheduled for removal 2027-06-30)
        layout = mountain_layout(len(self.leaves))
        peaks: list[str] = []
        for start, size, _ in layout:
            subtree_leaves = self.leaves[start : start + size]
            peaks.append(self._merkle_root_legacy_sha256(subtree_leaves))
        return peaks

    def _merkle_root_legacy_sha256(self, leaves: list[str]) -> str:
        if not leaves:
            return hashlib.sha256(b"").hexdigest()
        layer = list(leaves)
        while len(layer) > 1:
            next_layer = []
            for i in range(0, len(layer), 2):
                if i + 1 < len(layer):
                    next_layer.append(
                        hash_nodes(
                            layer[i],
                            layer[i + 1],
                            profile=LEGACY_SHA256_PROFILE,
                            allow_legacy_sha256=True,
                        )
                    )
                else:
                    next_layer.append(layer[i])
            layer = next_layer
        return layer[0]

    def get_root(self) -> str:
        if self.profile == PROFILE_V2:
            return _native_root(self.leaves).hex()

        # Legacy SHA-256 compatibility path (scheduled for removal 2027-06-30)
        if not self.leaves:
            return hashlib.sha256(b"EMPTY_MMR").hexdigest()
        peaks = self.get_peaks()
        if len(peaks) == 1:
            return peaks[0]
        bag = peaks[-1]
        for p in reversed(peaks[:-1]):
            bag = hash_nodes(
                p,
                bag,
                profile=LEGACY_SHA256_PROFILE,
                allow_legacy_sha256=True,
            )
        return hashlib.sha256(bytes.fromhex(bag) + len(self.leaves).to_bytes(8, "big")).hexdigest()

    def generate_inclusion_proof(self, leaf_index: int) -> dict[str, Any]:
        if self.profile != PROFILE_V2:
            raise ValueError("Inclusion proof generation is only supported for AKG-MMR-v2")
        total = len(self.leaves)
        if leaf_index < 0 or leaf_index >= total:
            raise IndexError(f"leaf_index {leaf_index} out of bounds for MMR of size {total}")
        return _native_inclusion_proof(self.leaves, leaf_index)

    def generate_consistency_proof(self, old_size: int) -> dict[str, Any]:
        if self.profile != PROFILE_V2:
            raise ValueError("Consistency proof generation is only supported for AKG-MMR-v2")
        new_size = len(self.leaves)
        if old_size < 0 or old_size > new_size:
            raise ValueError(
                f"Invalid consistency range: old_size ({old_size}) > new_size ({new_size})"
            )
        return _native_consistency_proof(self.leaves, old_size)

    def verify_consistency(self, previous_snapshot_leaves: list[str]) -> tuple[bool, str]:
        prev_len = len(previous_snapshot_leaves)
        curr_len = len(self.leaves)
        if curr_len < prev_len:
            return False, f"Truncation detected: current length {curr_len} < previous {prev_len}"
        for i in range(prev_len):
            if self.leaves[i] != previous_snapshot_leaves[i]:
                return False, f"Tamper detected at leaf index {i}: historical record rewritten"
        return True, "MMR is strictly append-only and consistent"

    def clone(self) -> MerkleMountainRange:
        return MerkleMountainRange(
            list(self.leaves),
            profile=self.profile,
            allow_legacy_sha256=self._allow_legacy_sha256,
        )


def verify_inclusion_proof(leaf_hex: str, proof: dict[str, Any], expected_root_hex: str) -> bool:
    """Strictly verifies an `AKG-MMR-v2` inclusion proof via `arkhe-verify-core`."""
    return _native_verify_inclusion_proof(leaf_hex, proof, expected_root_hex)


def verify_consistency_proof(old_root_hex: str, new_root_hex: str, proof: dict[str, Any]) -> bool:
    """Strictly verifies an `AKG-MMR-v2` M-to-N consistency proof via `arkhe-verify-core`."""
    return _native_verify_consistency_proof(old_root_hex, new_root_hex, proof)
