"""
Thin Merkle Mountain Range (MMR) adapter for Arkhe-Test backed by `arkhe_native`.

Defaults to the normative `AKG-MMR-v2` profile (BLAKE3 with domain separation
`0x00` leaf, `0x01` internal node, `0x02` right-to-left peak bagging with
little-endian `total_leaves`, single peak returned directly, empty root
`BLAKE3("")`), delegating BLAKE3 hashing, MMR state, and inclusion proof
generation/verification to the canonical Rust PyO3 extension `arkhe_native`.

Legacy `SHA-256` compatibility is isolated behind an explicit opt-in flag
(`profile=LEGACY_SHA256_PROFILE, allow_legacy_sha256=True`) and is scheduled
for removal on `2027-06-30`.
"""

from __future__ import annotations

import hashlib
import warnings
from typing import Any

from arkhe_native import (
    AKG_MMR_V2_PROFILE_ID,
    MmrV2,
    blake3_bytes,
    blake3_hex,
    verify_mmr_v2_inclusion,
)

PROFILE_V2 = AKG_MMR_V2_PROFILE_ID
PROFILE_ID = PROFILE_V2
LEGACY_SHA256_PROFILE = "LEGACY-SHA256"
LEGACY_SHA256_REMOVAL_DATE = "2027-06-30"

DOMAIN_LEAF = b"\x00"
DOMAIN_NODE = b"\x01"
DOMAIN_BAG = b"\x02"

MAX_INCLUSION_PROOF_HASHES = 128
MAX_CONSISTENCY_PROOF_VECTOR_LEN = 64


def blake3_digest(data: bytes) -> bytes:
    """Computes a 32-byte BLAKE3 digest via `arkhe_native`."""
    return blake3_bytes(data)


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


def _is_valid_digest_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
        return True
    except ValueError:
        return False


def empty_root(profile: str = PROFILE_V2, *, allow_legacy_sha256: bool = False) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    if profile == PROFILE_V2:
        return blake3_hex(b"")
    return hashlib.sha256(b"EMPTY_MMR").hexdigest()


def hash_leaf(data: bytes, profile: str = PROFILE_V2, *, allow_legacy_sha256: bool = False) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    if profile == PROFILE_V2:
        return blake3_hex(DOMAIN_LEAF + data)
    return hashlib.sha256(DOMAIN_LEAF + data).hexdigest()


def hash_nodes(
    left: str,
    right: str,
    profile: str = PROFILE_V2,
    *,
    allow_legacy_sha256: bool = False,
) -> str:
    _validate_profile(profile, allow_legacy_sha256=allow_legacy_sha256)
    payload = DOMAIN_NODE + bytes.fromhex(left) + bytes.fromhex(right)
    if profile == PROFILE_V2:
        return blake3_hex(payload)
    return hashlib.sha256(payload).hexdigest()


def bag_hash(total_leaves: int, right_acc: str, left_peak: str) -> str:
    """Computes `BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)`."""
    payload = (
        DOMAIN_BAG
        + total_leaves.to_bytes(8, "little")
        + bytes.fromhex(right_acc)
        + bytes.fromhex(left_peak)
    )
    return blake3_hex(payload)


def bag_peaks(total_leaves: int, peaks: list[str]) -> str:
    """Bags peaks right-to-left per `AKG-MMR-v2`."""
    if not peaks:
        return blake3_hex(b"")
    if len(peaks) == 1:
        return peaks[0]
    acc = peaks[-1]
    for peak in reversed(peaks[:-1]):
        acc = bag_hash(total_leaves, acc, peak)
    return acc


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


def _perfect_tree_root_v2(raw_leaves: list[str]) -> str:
    """Computes the root of a power-of-two leaf slice via `arkhe_native.MmrV2`."""
    sub = MmrV2()
    for leaf in raw_leaves:
        sub.append(bytes.fromhex(leaf))
    return sub.root_hex()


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
        self._native: MmrV2 | None = MmrV2() if profile == PROFILE_V2 else None
        if initial_leaves:
            for leaf in initial_leaves:
                self.append(leaf)

    def append(self, leaf_hash: str) -> int:
        leaf_idx = len(self.leaves)
        if self._native is not None:
            self._native.append(bytes.fromhex(leaf_hash))
        self.leaves.append(leaf_hash)
        self.nodes.append(leaf_hash)
        return leaf_idx

    def get_peaks(self) -> list[str]:
        if not self.leaves:
            return []
        if self._native is not None:
            return [peak.hex() for peak in self._native.peaks()]

        # Legacy SHA-256 compatibility path (scheduled for removal 2027-06-30)
        layout = mountain_layout(len(self.leaves))
        return [
            self._merkle_root_legacy_sha256(self.leaves[start : start + size])
            for start, size, _ in layout
        ]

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
        if self._native is not None:
            return self._native.root_hex()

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
        if self._native is None:
            raise ValueError("Inclusion proof generation is only supported for AKG-MMR-v2")
        total = len(self.leaves)
        if leaf_index < 0 or leaf_index >= total:
            raise IndexError(f"leaf_index {leaf_index} out of bounds for MMR of size {total}")
        return dict(self._native.inclusion_proof(leaf_index))

    def generate_consistency_proof(self, old_size: int) -> dict[str, Any]:
        if self._native is None:
            raise ValueError("Consistency proof generation is only supported for AKG-MMR-v2")
        new_size = len(self.leaves)
        if old_size < 0 or old_size > new_size:
            raise ValueError(
                f"Invalid consistency range: old_size ({old_size}) > new_size ({new_size})"
            )
        if old_size == 0 or old_size == new_size:
            return {
                "profile": PROFILE_V2,
                "old_size": old_size,
                "new_size": new_size,
                "old_peaks": [],
                "right_siblings": [],
                "new_peaks": [],
            }

        old_layout = mountain_layout(old_size)
        new_layout = mountain_layout(new_size)
        all_new_peaks = self.get_peaks()

        common = 0
        while (
            common < len(old_layout)
            and common < len(new_layout)
            and old_layout[common] == new_layout[common]
        ):
            common += 1

        old_peaks = list(all_new_peaks[:common])
        right_siblings: list[str] = []

        if common == len(old_layout):
            new_peaks = list(all_new_peaks[common:])
        else:
            qc_start, _, qc_height = new_layout[common]
            for p_start, p_size, _ in old_layout[common:]:
                old_peaks.append(_perfect_tree_root_v2(self.leaves[p_start : p_start + p_size]))

            last_start, last_size, last_height = old_layout[-1]
            cur_start = last_start - qc_start
            h = last_height

            sib_abs = qc_start + cur_start + last_size
            right_siblings.append(
                _perfect_tree_root_v2(self.leaves[sib_abs : sib_abs + last_size])
            )
            h += 1

            while h < qc_height:
                if ((cur_start >> h) & 1) == 1:
                    cur_start -= 1 << h
                else:
                    sib_size = 1 << h
                    sib_abs = qc_start + cur_start + sib_size
                    right_siblings.append(
                        _perfect_tree_root_v2(self.leaves[sib_abs : sib_abs + sib_size])
                    )
                h += 1

            new_peaks = list(all_new_peaks[common + 1 :])

        return {
            "profile": PROFILE_V2,
            "old_size": old_size,
            "new_size": new_size,
            "old_peaks": old_peaks,
            "right_siblings": right_siblings,
            "new_peaks": new_peaks,
        }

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
    """Strictly verifies an `AKG-MMR-v2` inclusion proof via `arkhe_native` without raising."""
    if not isinstance(proof, dict):
        return False
    if proof.get("profile") != PROFILE_V2:
        return False
    if not _is_valid_digest_hex(leaf_hex) or not _is_valid_digest_hex(expected_root_hex):
        return False

    leaf_index = proof.get("leaf_index")
    total_leaves = proof.get("total_leaves")
    hashes = proof.get("hashes")
    directions = proof.get("directions")
    if (
        not isinstance(leaf_index, int)
        or isinstance(leaf_index, bool)
        or not isinstance(total_leaves, int)
        or isinstance(total_leaves, bool)
        or total_leaves <= 0
        or leaf_index < 0
        or leaf_index >= total_leaves
    ):
        return False
    if not isinstance(hashes, list) or not isinstance(directions, list):
        return False
    if len(hashes) != len(directions) or len(hashes) > MAX_INCLUSION_PROOF_HASHES:
        return False
    if not all(_is_valid_digest_hex(h) for h in hashes):
        return False
    if not all(isinstance(d, str) for d in directions):
        return False

    try:
        return bool(
            verify_mmr_v2_inclusion(
                bytes.fromhex(leaf_hex),
                leaf_index,
                total_leaves,
                [h.lower() for h in hashes],
                directions,
                expected_root_hex.lower(),
                PROFILE_V2,
            )
        )
    except (ValueError, TypeError):
        return False


def verify_consistency_proof(old_root_hex: str, new_root_hex: str, proof: dict[str, Any]) -> bool:
    """Strictly verifies an `AKG-MMR-v2` M-to-N consistency proof without raising."""
    if not isinstance(proof, dict):
        return False
    if proof.get("profile") != PROFILE_V2:
        return False
    if not _is_valid_digest_hex(old_root_hex) or not _is_valid_digest_hex(new_root_hex):
        return False

    old_size = proof.get("old_size")
    new_size = proof.get("new_size")
    old_peaks = proof.get("old_peaks")
    right_siblings = proof.get("right_siblings")
    new_peaks = proof.get("new_peaks")

    if (
        not isinstance(old_size, int)
        or isinstance(old_size, bool)
        or not isinstance(new_size, int)
        or isinstance(new_size, bool)
        or old_size < 0
        or new_size < 0
        or old_size > new_size
    ):
        return False
    if (
        not isinstance(old_peaks, list)
        or not isinstance(right_siblings, list)
        or not isinstance(new_peaks, list)
    ):
        return False
    if (
        len(old_peaks) > MAX_CONSISTENCY_PROOF_VECTOR_LEN
        or len(right_siblings) > MAX_CONSISTENCY_PROOF_VECTOR_LEN
        or len(new_peaks) > MAX_CONSISTENCY_PROOF_VECTOR_LEN
    ):
        return False
    if not (
        all(_is_valid_digest_hex(h) for h in old_peaks)
        and all(_is_valid_digest_hex(h) for h in right_siblings)
        and all(_is_valid_digest_hex(h) for h in new_peaks)
    ):
        return False

    old_root_norm = old_root_hex.lower()
    new_root_norm = new_root_hex.lower()
    old_peaks_norm = [h.lower() for h in old_peaks]
    right_siblings_norm = [h.lower() for h in right_siblings]
    new_peaks_norm = [h.lower() for h in new_peaks]

    if old_size == 0:
        if old_peaks_norm or right_siblings_norm or new_peaks_norm:
            return False
        empty = blake3_hex(b"")
        if old_root_norm != empty:
            return False
        if new_size == 0 and new_root_norm != empty:
            return False
        return True

    if old_size == new_size:
        if old_peaks_norm or right_siblings_norm or new_peaks_norm:
            return False
        return old_root_norm == new_root_norm

    old_layout = mountain_layout(old_size)
    new_layout = mountain_layout(new_size)
    if len(old_peaks_norm) != len(old_layout):
        return False
    if bag_peaks(old_size, old_peaks_norm) != old_root_norm:
        return False

    common = 0
    while (
        common < len(old_layout)
        and common < len(new_layout)
        and old_layout[common] == new_layout[common]
    ):
        common += 1

    reconstructed = list(old_peaks_norm[:common])
    if common == len(old_layout):
        if right_siblings_norm:
            return False
        reconstructed.extend(new_peaks_norm)
    else:
        qc_start, _, qc_height = new_layout[common]
        tail_old = list(zip(old_layout[common:], old_peaks_norm[common:]))
        last_start, _, last_height = tail_old[-1][0]
        cur_start = last_start - qc_start
        cur_hash = tail_old[-1][1]
        h = last_height
        sib_idx = 0
        tail_idx = len(tail_old) - 2

        if sib_idx >= len(right_siblings_norm):
            return False
        cur_hash = hash_nodes(cur_hash, right_siblings_norm[sib_idx], profile=PROFILE_V2)
        sib_idx += 1
        h += 1

        while h < qc_height:
            if ((cur_start >> h) & 1) == 1:
                if tail_idx < 0 or tail_old[tail_idx][0][2] != h:
                    return False
                cur_hash = hash_nodes(tail_old[tail_idx][1], cur_hash, profile=PROFILE_V2)
                tail_idx -= 1
                cur_start -= 1 << h
            else:
                if sib_idx >= len(right_siblings_norm):
                    return False
                cur_hash = hash_nodes(cur_hash, right_siblings_norm[sib_idx], profile=PROFILE_V2)
                sib_idx += 1
            h += 1

        if tail_idx != -1 or sib_idx != len(right_siblings_norm):
            return False
        reconstructed.append(cur_hash)
        reconstructed.extend(new_peaks_norm)

    if len(reconstructed) != len(new_layout):
        return False
    return bag_peaks(new_size, reconstructed) == new_root_norm
