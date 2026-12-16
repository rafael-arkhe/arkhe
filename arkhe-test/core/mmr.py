"""
Merkle Mountain Range (MMR) implementation for Arkhe-Test.

ESPELHO TEMPORÁRIO DE VERIFICAÇÃO LOCAL (paridade rastreada com `rafael-arkhe/arkhe-chain`).
Mantido em `arkhe-test/core/mmr.py` para execução offline dos testes do `arkhe-test`
até a adoção do pacote versionado `arkhe-ecosystem`.

Defaults to the normative `AKG-MMR-v2` profile (BLAKE3 with domain separation
`0x00` leaf, `0x01` internal node, `0x02` right-to-left peak bagging with
little-endian `total_leaves`, single peak returned directly, empty root
`BLAKE3("")`).

Legacy `SHA-256` compatibility is isolated behind an explicit opt-in flag
(`profile=LEGACY_SHA256_PROFILE, allow_legacy_sha256=True`) and is scheduled
for removal on `2027-06-30`.
"""

from __future__ import annotations

import hashlib
import struct
import warnings
from typing import Any

try:
    import blake3 as _blake3_ext  # type: ignore[import-not-found]
except ImportError:
    _blake3_ext = None

PROFILE_V2 = "AKG-MMR-v2"
PROFILE_ID = PROFILE_V2
LEGACY_SHA256_PROFILE = "LEGACY-SHA256"
LEGACY_SHA256_REMOVAL_DATE = "2027-06-30"

DOMAIN_LEAF = b"\x00"
DOMAIN_NODE = b"\x01"
DOMAIN_BAG = b"\x02"

MAX_INCLUSION_PROOF_HASHES = 128
MAX_CONSISTENCY_PROOF_VECTOR_LEN = 64

# --- Pure-Python BLAKE3 fallback (spec-compliant, zero external dependencies) ---

_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_BLOCK_LEN = 64
_CHUNK_LEN = 1024
_MASK32 = 0xFFFFFFFF


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & _MASK32


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & _MASK32
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & _MASK32
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: list[int], m: list[int]) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    cv: tuple[int, ...], block: bytes, block_len: int, counter: int, flags: int
) -> list[int]:
    m = list(struct.unpack("<16I", block.ljust(_BLOCK_LEN, b"\x00")))
    state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        _IV[0],
        _IV[1],
        _IV[2],
        _IV[3],
        counter & _MASK32,
        (counter >> 32) & _MASK32,
        block_len,
        flags,
    ]
    for r in range(7):
        _round(state, m)
        if r < 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def _words_to_bytes(words: list[int]) -> bytes:
    return struct.pack("<8I", *words[:8])


def _chunk_cv(chunk: bytes, chunk_counter: int, is_root: bool) -> tuple[int, ...]:
    cv = _IV
    if not chunk:
        flags = _CHUNK_START | _CHUNK_END | (_ROOT if is_root else 0)
        return tuple(_compress(cv, b"", 0, chunk_counter, flags)[:8])
    num_blocks = (len(chunk) + _BLOCK_LEN - 1) // _BLOCK_LEN
    for idx in range(num_blocks):
        block = chunk[idx * _BLOCK_LEN : (idx + 1) * _BLOCK_LEN]
        flags = 0
        if idx == 0:
            flags |= _CHUNK_START
        if idx == num_blocks - 1:
            flags |= _CHUNK_END
            if is_root:
                flags |= _ROOT
        cv = tuple(_compress(cv, block, len(block), chunk_counter, flags)[:8])
    return cv


def _parent_cv(
    left_cv: tuple[int, ...], right_cv: tuple[int, ...], is_root: bool
) -> tuple[int, ...]:
    block = struct.pack("<8I8I", *left_cv, *right_cv)
    flags = _PARENT | (_ROOT if is_root else 0)
    return tuple(_compress(_IV, block, _BLOCK_LEN, 0, flags)[:8])


def blake3_digest(data: bytes) -> bytes:
    """Computes a 32-byte BLAKE3 digest."""
    if _blake3_ext is not None:
        return _blake3_ext.blake3(data).digest()
    if len(data) <= _CHUNK_LEN:
        return _words_to_bytes(list(_chunk_cv(data, 0, is_root=True)))
    cv_stack: list[tuple[int, ...]] = []
    chunk_counter = 0
    offset = 0
    while offset < len(data):
        chunk = data[offset : offset + _CHUNK_LEN]
        offset += _CHUNK_LEN
        cv = _chunk_cv(chunk, chunk_counter, is_root=False)
        chunk_counter += 1
        if offset < len(data):
            total_chunks = chunk_counter
            while (total_chunks & 1) == 0:
                cv = _parent_cv(cv_stack.pop(), cv, is_root=False)
                total_chunks >>= 1
            cv_stack.append(cv)
        else:
            while len(cv_stack) > 1:
                cv = _parent_cv(cv_stack.pop(), cv, is_root=False)
            cv = _parent_cv(cv_stack.pop(), cv, is_root=True)
            return _words_to_bytes(list(cv))
    return _words_to_bytes(list(_chunk_cv(b"", 0, is_root=True)))


def blake3_hex(data: bytes) -> str:
    return blake3_digest(data).hex()


# --- Normative AKG-MMR-v2 hashing primitives ---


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


def _perfect_tree_root_v2(leaf_hashes: list[str]) -> str:
    layer = list(leaf_hashes)
    while len(layer) > 1:
        next_layer = []
        for i in range(0, len(layer), 2):
            next_layer.append(hash_nodes(layer[i], layer[i + 1], profile=PROFILE_V2))
        layer = next_layer
    return layer[0]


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

    def _leaf_hashes_v2(self) -> list[str]:
        return [hash_leaf(bytes.fromhex(leaf), profile=PROFILE_V2) for leaf in self.leaves]

    def get_peaks(self) -> list[str]:
        if not self.leaves:
            return []
        leaf_count = len(self.leaves)
        layout = mountain_layout(leaf_count)
        peaks: list[str] = []
        if self.profile == PROFILE_V2:
            hashed = self._leaf_hashes_v2()
            for start, size, _ in layout:
                peaks.append(_perfect_tree_root_v2(hashed[start : start + size]))
            return peaks

        # Legacy SHA-256 compatibility path (scheduled for removal 2027-06-30)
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
            return bag_peaks(len(self.leaves), self.get_peaks())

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

        hashed = self._leaf_hashes_v2()
        layout = mountain_layout(total)
        peaks = [_perfect_tree_root_v2(hashed[s : s + sz]) for s, sz, _ in layout]

        target_peak_idx = 0
        m_start = 0
        m_size = 0
        for idx, (s, sz, _) in enumerate(layout):
            if s <= leaf_index < s + sz:
                target_peak_idx = idx
                m_start = s
                m_size = sz
                break

        layer = hashed[m_start : m_start + m_size]
        pos = leaf_index - m_start
        hashes: list[str] = []
        directions: list[str] = []
        while len(layer) > 1:
            if pos % 2 == 0:
                hashes.append(layer[pos + 1])
                directions.append("right")
            else:
                hashes.append(layer[pos - 1])
                directions.append("left")
            next_layer = []
            for i in range(0, len(layer), 2):
                next_layer.append(hash_nodes(layer[i], layer[i + 1], profile=PROFILE_V2))
            layer = next_layer
            pos //= 2

        for idx, peak in enumerate(peaks):
            if idx != target_peak_idx:
                hashes.append(peak)
                directions.append(f"bag_peak_{idx}")

        return {
            "profile": PROFILE_V2,
            "leaf_index": leaf_index,
            "total_leaves": total,
            "hashes": hashes,
            "directions": directions,
        }

    def generate_consistency_proof(self, old_size: int) -> dict[str, Any]:
        if self.profile != PROFILE_V2:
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

        hashed = self._leaf_hashes_v2()
        old_layout = mountain_layout(old_size)
        new_layout = mountain_layout(new_size)
        all_new_peaks = [_perfect_tree_root_v2(hashed[s : s + sz]) for s, sz, _ in new_layout]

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
                old_peaks.append(_perfect_tree_root_v2(hashed[p_start : p_start + p_size]))

            last_start, last_size, last_height = old_layout[-1]
            cur_start = last_start - qc_start
            h = last_height

            sib_abs = qc_start + cur_start + last_size
            right_siblings.append(_perfect_tree_root_v2(hashed[sib_abs : sib_abs + last_size]))
            h += 1

            while h < qc_height:
                if ((cur_start >> h) & 1) == 1:
                    cur_start -= 1 << h
                else:
                    sib_size = 1 << h
                    sib_abs = qc_start + cur_start + sib_size
                    right_siblings.append(
                        _perfect_tree_root_v2(hashed[sib_abs : sib_abs + sib_size])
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
    """Strictly verifies an `AKG-MMR-v2` inclusion proof without raising on untrusted input."""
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

    layout = mountain_layout(total_leaves)
    peak_count = len(layout)
    target_peak_idx = -1
    target_height = 0
    local_idx = 0
    for idx, (start, size, height) in enumerate(layout):
        if start <= leaf_index < start + size:
            target_peak_idx = idx
            target_height = height
            local_idx = leaf_index - start
            break
    if target_peak_idx < 0:
        return False

    expected_len = target_height + (peak_count - 1)
    if len(hashes) != expected_len:
        return False

    cur = hash_leaf(bytes.fromhex(leaf_hex), profile=PROFILE_V2)
    for step in range(target_height):
        expected_dir = "left" if ((local_idx >> step) & 1) == 1 else "right"
        if directions[step] != expected_dir:
            return False
        sib = hashes[step].lower()
        if expected_dir == "left":
            cur = hash_nodes(sib, cur, profile=PROFILE_V2)
        else:
            cur = hash_nodes(cur, sib, profile=PROFILE_V2)

    peaks: list[str | None] = [None] * peak_count
    peaks[target_peak_idx] = cur

    for step in range(target_height, expected_len):
        token = directions[step]
        if not isinstance(token, str) or not token.startswith("bag_peak_"):
            return False
        try:
            p_idx = int(token[len("bag_peak_") :])
        except ValueError:
            return False
        if p_idx < 0 or p_idx >= peak_count or p_idx == target_peak_idx or peaks[p_idx] is not None:
            return False
        peaks[p_idx] = hashes[step].lower()

    if any(p is None for p in peaks):
        return False
    recomputed = bag_peaks(total_leaves, [p for p in peaks if p is not None])
    return recomputed == expected_root_hex.lower()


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
