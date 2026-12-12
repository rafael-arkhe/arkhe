import json
import os
import warnings

import pytest
from core.mmr import (
    LEGACY_SHA256_PROFILE,
    LEGACY_SHA256_REMOVAL_DATE,
    PROFILE_V2,
    MerkleMountainRange,
    blake3_hex,
    empty_root,
    hash_leaf,
    verify_consistency_proof,
    verify_inclusion_proof,
)


def _load_v2_vectors():
    with open("vectors/mmr/golden_mmr_v2.json") as f:
        return json.load(f)["vectors"]


def test_blake3_official_vectors():
    vectors = [v for v in _load_v2_vectors() if v["component"] == "BLAKE3"]
    assert len(vectors) == 2
    for v in vectors:
        assert blake3_hex(bytes.fromhex(v["input"]["data_hex"])) == v["expected_output"]["hash_hex"]


def test_mmr_append_and_root_v2_default():
    mmr = MerkleMountainRange()
    assert mmr.profile == PROFILE_V2
    assert mmr.get_peaks() == []
    assert len(mmr.leaves) == 0
    assert mmr.get_root() == empty_root()
    assert mmr.get_root() == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"

    l1 = "aa" * 32
    mmr.append(l1)
    assert len(mmr.leaves) == 1
    assert mmr.get_root() == hash_leaf(bytes.fromhex(l1))

    l2 = "bb" * 32
    mmr.append(l2)
    assert len(mmr.leaves) == 2
    assert len(mmr.get_peaks()) == 1


def test_mmr_v2_golden_vectors_full_parity():
    vectors = _load_v2_vectors()

    # Empty MMR (MMR-000)
    empty_vecs = [v for v in vectors if v["component"] == "WormGraph MMR Empty"]
    assert len(empty_vecs) == 1
    assert MerkleMountainRange([]).get_root() == empty_vecs[0]["expected_output"]["root_hash_hex"]

    # Inclusion proofs (MMR-001 through MMR-008)
    mmr_vecs = [v for v in vectors if v["component"] == "WormGraph MMR"]
    assert len(mmr_vecs) == 7
    for v in mmr_vecs:
        leaves = v["input"]["leaves"]
        target_idx = v["input"]["target_index"]
        expected = v["expected_output"]

        mmr = MerkleMountainRange(leaves)
        assert mmr.get_root() == expected["root_hash_hex"], v["id"]

        proof = mmr.generate_inclusion_proof(target_idx)
        assert proof["profile"] == PROFILE_V2
        assert proof["hashes"] == expected["inclusion_proof_hashes"], v["id"]
        assert proof["directions"] == expected["inclusion_proof_directions"], v["id"]
        assert verify_inclusion_proof(leaves[target_idx], proof, expected["root_hash_hex"]), v["id"]

    # Consistency proofs (MMR-CONS-*)
    cons_vecs = [v for v in vectors if v["component"] == "WormGraph MMR Consistency"]
    assert len(cons_vecs) == 5
    for v in cons_vecs:
        leaves = v["input"]["leaves"]
        old_size = v["input"]["old_size"]
        expected = v["expected_output"]

        old_mmr = MerkleMountainRange(leaves[:old_size])
        new_mmr = MerkleMountainRange(leaves)
        assert old_mmr.get_root() == expected["old_root_hex"], v["id"]
        assert new_mmr.get_root() == expected["new_root_hex"], v["id"]

        proof = new_mmr.generate_consistency_proof(old_size)
        assert proof["profile"] == PROFILE_V2
        assert proof["old_peaks"] == expected["old_peaks"], v["id"]
        assert proof["right_siblings"] == expected["right_siblings"], v["id"]
        assert proof["new_peaks"] == expected["new_peaks"], v["id"]
        assert verify_consistency_proof(
            expected["old_root_hex"], expected["new_root_hex"], proof
        ), v["id"]

    # Negative vectors (MMR-NEG-001 through MMR-NEG-004)
    neg_vecs = [v for v in vectors if v["component"] == "WormGraph MMR Negative"]
    assert len(neg_vecs) == 4
    for v in neg_vecs:
        inp = v["input"]
        if inp["kind"] == "inclusion":
            assert not verify_inclusion_proof(inp["leaf_hex"], inp, inp["expected_root_hex"]), v[
                "id"
            ]
        else:
            assert not verify_consistency_proof(inp["old_root_hex"], inp["new_root_hex"], inp), v[
                "id"
            ]


def test_mmr_default_rejects_v1_and_missing_profile():
    with pytest.raises(ValueError):
        MerkleMountainRange(profile="AKG-MMR-v1")
    with pytest.raises(ValueError):
        MerkleMountainRange(profile="arkhe-mmr/root/v1")
    with pytest.raises(ValueError):
        MerkleMountainRange(profile="")
    with pytest.raises(ValueError):
        MerkleMountainRange(profile=LEGACY_SHA256_PROFILE)

    mmr = MerkleMountainRange(["00" * 31 + "01", "00" * 31 + "02"])
    proof = mmr.generate_inclusion_proof(0)
    root = mmr.get_root()

    no_profile = dict(proof)
    del no_profile["profile"]
    assert not verify_inclusion_proof("00" * 31 + "01", no_profile, root)

    v1_proof = dict(proof, profile="AKG-MMR-v1")
    assert not verify_inclusion_proof("00" * 31 + "01", v1_proof, root)

    root_v1_proof = dict(proof, profile="arkhe-mmr/root/v1")
    assert not verify_inclusion_proof("00" * 31 + "01", root_v1_proof, root)


def test_mmr_golden_vector_peaks():
    with open("vectors/mmr/golden_mmr.json") as f:
        vec = json.load(f)
    assert vec["profile"] == PROFILE_V2
    mmr = MerkleMountainRange(vec["leaves"])
    assert mmr.get_root() == vec["root"]
    assert mmr.get_peaks() == vec["peaks"]


def test_mmr_legacy_sha256_opt_in_with_deprecation_warning():
    with open("vectors/mmr/golden_mmr.json") as f:
        vec = json.load(f)

    # Historical SHA-256 peaks and root for the 5 leaves in golden_mmr.json
    legacy_expected_peaks = [
        "66f5af81486a4bcc19620951d226b2cc4a7d70de8ed6b0f6097f837eda7af09e",
        "73a4c951407bf5efc6af875e9a418a217ddc47340bdd81af90974a4fd0a2e79c",
    ]
    legacy_expected_root = "daccd06d38abbc3cc17244944283692797af6b8bf1b847de8cbde9aee6013718"

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        mmr = MerkleMountainRange(
            vec["leaves"],
            profile=LEGACY_SHA256_PROFILE,
            allow_legacy_sha256=True,
        )
        assert mmr.get_root() == legacy_expected_root
        assert mmr.get_peaks() == legacy_expected_peaks

    dep_warnings = [w for w in caught if issubclass(w.category, DeprecationWarning)]
    assert len(dep_warnings) >= 1
    assert LEGACY_SHA256_REMOVAL_DATE in str(dep_warnings[0].message)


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


def test_cross_repo_golden_vectors_if_present():
    cross_repo_path = os.path.abspath(
        os.path.join(
            os.path.dirname(__file__), "../../../../quadratic-agi/tests/golden_vectors.json"
        )
    )
    if not os.path.exists(cross_repo_path):
        pytest.skip("quadratic-agi sibling checkout not present")
    with open(cross_repo_path) as f:
        all_vecs = json.load(f)["vectors"]
    mmr_vecs = [v for v in all_vecs if v["component"] == "WormGraph MMR"]
    assert len(mmr_vecs) == 7
    for v in mmr_vecs:
        mmr = MerkleMountainRange(v["input"]["leaves"])
        assert mmr.get_root() == v["expected_output"]["root_hash_hex"]
