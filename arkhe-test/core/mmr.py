"""
Implementação normativa AKG-MMR-v2 (BLAKE3) de Merkle Mountain Range (MMR) para Arkhe-Test.

Parâmetros normativos (spec/mmr-profile-v2.md):
- Hash: BLAKE3 (32 bytes)
- Folha: LeafHash = BLAKE3(0x00 || leaf)
- Nó interno: NodeHash = BLAKE3(0x01 || left || right)
- Bagging: BagHash = BLAKE3(0x02 || total_leaves_u64_le || right_acc || left_peak)
- Ordem de bagging: direita para a esquerda sobre picos ordenados da esquerda para a direita
- Pico único: retornado diretamente sem BagHash
- Árvore vazia: BLAKE3("")
"""

from typing import List, Optional, Tuple

from blake3 import blake3

PROFILE_ID = "AKG-MMR-v2"
DOMAIN_LEAF = b"\x00"
DOMAIN_NODE = b"\x01"
DOMAIN_BAG = b"\x02"


def hash_leaf(data: bytes) -> str:
    return blake3(DOMAIN_LEAF + data).hexdigest()


def hash_nodes(left: str, right: str) -> str:
    return blake3(DOMAIN_NODE + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def bag_hash(total_leaves: int, right_acc: str, left_peak: str) -> str:
    return blake3(
        DOMAIN_BAG
        + total_leaves.to_bytes(8, "little")
        + bytes.fromhex(right_acc)
        + bytes.fromhex(left_peak)
    ).hexdigest()


def empty_root() -> str:
    return blake3(b"").hexdigest()


class MerkleMountainRange:
    def __init__(self, initial_leaves: Optional[List[str]] = None):
        self.leaves: List[str] = []
        self.nodes: List[str] = []
        if initial_leaves:
            for leaf in initial_leaves:
                self.append(leaf)

    def append(self, leaf_hash: str) -> int:
        leaf_idx = len(self.leaves)
        self.leaves.append(leaf_hash)
        self.nodes.append(leaf_hash)
        return leaf_idx

    def get_peaks(self) -> List[str]:
        if not self.leaves:
            return []
        leaf_count = len(self.leaves)
        bits = []
        temp = leaf_count
        while temp > 0:
            bits.append(temp % 2)
            temp //= 2

        peaks = []
        current_offset = 0
        for power in range(len(bits) - 1, -1, -1):
            if bits[power] == 1:
                size = 1 << power
                subtree_leaves = [
                    hash_leaf(bytes.fromhex(leaf))
                    for leaf in self.leaves[current_offset : current_offset + size]
                ]
                peaks.append(self._merkle_root(subtree_leaves))
                current_offset += size
        return peaks

    def _merkle_root(self, leaves: List[str]) -> str:
        if not leaves:
            return empty_root()
        layer = leaves
        while len(layer) > 1:
            next_layer = []
            for i in range(0, len(layer), 2):
                if i + 1 < len(layer):
                    next_layer.append(hash_nodes(layer[i], layer[i + 1]))
                else:
                    next_layer.append(layer[i])
            layer = next_layer
        return layer[0]

    def get_root(self) -> str:
        if not self.leaves:
            return empty_root()
        peaks = self.get_peaks()
        if len(peaks) == 1:
            return peaks[0]
        total_leaves = len(self.leaves)
        bag = peaks[-1]
        for left_peak in reversed(peaks[:-1]):
            bag = bag_hash(total_leaves, bag, left_peak)
        return bag

    def verify_consistency(self, previous_snapshot_leaves: List[str]) -> Tuple[bool, str]:
        prev_len = len(previous_snapshot_leaves)
        curr_len = len(self.leaves)
        if curr_len < prev_len:
            return False, f"Truncation detected: current length {curr_len} < previous {prev_len}"
        for i in range(prev_len):
            if self.leaves[i] != previous_snapshot_leaves[i]:
                return False, f"Tamper detected at leaf index {i}: historical record rewritten"
        return True, "MMR is strictly append-only and consistent"

    def clone(self) -> "MerkleMountainRange":
        return MerkleMountainRange(list(self.leaves))
