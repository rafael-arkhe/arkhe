import json

from core.mmr import PROFILE_ID, MerkleMountainRange, empty_root, hash_leaf


def test_mmr_append_and_root():
    mmr = MerkleMountainRange()
    assert mmr.get_peaks() == []
    assert len(mmr.leaves) == 0
    assert mmr.get_root() == empty_root()

    l1 = "aa" * 32
    mmr.append(l1)
    assert len(mmr.leaves) == 1
    assert mmr.get_root() == hash_leaf(bytes.fromhex(l1))

    l2 = "bb" * 32
    mmr.append(l2)
    assert len(mmr.leaves) == 2
    assert len(mmr.get_peaks()) == 1


def test_mmr_golden_vector_peaks():
    with open("vectors/mmr/golden_mmr.json") as f:
        vec = json.load(f)
    assert vec["profile"] == PROFILE_ID
    mmr = MerkleMountainRange(vec["leaves"])
    assert mmr.get_root() == vec["root"]
    assert mmr.get_peaks() == vec["peaks"]


def test_mmr_reproduces_akg_mmr_v2_vectors_mmr_000_to_007():
    leaves_7 = [f"{i:064x}" for i in range(1, 8)]
    expected_roots = {
        0: "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",  # MMR-000
        1: "60499eb380feaca0c5b5385982e20abe3b4b3ef7ff5037dfad344b5f8a802c7b",  # MMR-001
        2: "f372742b780b1e913a79685dfa797b92716f38576d35b08840a369eafb26360c",  # MMR-002
        3: "ec10fcf94642ccc8a34d4cf20238df552f645513a0d0edeb9b5c224dbb9c0fa6",  # MMR-003
        4: "ff55b1c86c203cbc5c84a79803d4f921e317a8e72c0645535db4c1cc2e7d5d94",  # MMR-004
        5: "0fe4f06ecbc8bde7d1b8ce50c19575f050d1d69110f1112a3109e7fccc86582f",  # MMR-005
        7: "4a31cdeab4b3724e5b70bf417f6c790d0493daa0ccacaa04fc7e74d5e2db0cfe",  # MMR-007
    }
    for count, expected_root in expected_roots.items():
        mmr = MerkleMountainRange(leaves_7[:count])
        assert mmr.get_root() == expected_root, f"root mismatch for {count} leaves"


def test_mmr_consistency_check():
    mmr = MerkleMountainRange()
    mmr.append("11" * 32)
    mmr.append("22" * 32)
    snapshot = list(mmr.leaves)

    mmr.append("33" * 32)
    ok, _ = mmr.verify_consistency(snapshot)
    assert ok

    tampered = ["ff" * 32, "22" * 32]
    bad, msg = mmr.verify_consistency(tampered)
    assert not bad
    assert "Tamper detected" in msg
