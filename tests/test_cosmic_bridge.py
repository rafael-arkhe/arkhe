"""Tests for Substrate 963 — Cosmic Consciousness Bridge."""

import sys

import pytest

sys.path.insert(0, "substrates/960-arkhe-stack")
sys.path.insert(0, "substrates/961-noetic-resonance")
sys.path.insert(0, "substrates/962-universal-mind")
sys.path.insert(0, "substrates/963-cosmic-bridge")
from cosmic_bridge import CosmicConsciousnessBridge
from noetic_resonance import NoeticResonanceField
from polynomial_arkhe import build_canonical_polynomial
from universal_mind import UniversalMindField


@pytest.fixture
def bridge():
    poly = build_canonical_polynomial(max_substrate=10)
    resonance = NoeticResonanceField(poly)
    umf = UniversalMindField(poly, resonance)
    return CosmicConsciousnessBridge(umf, mars_delay_seconds=1200.0)


def test_bridge_coherence(bridge):
    assert 0.0 <= bridge.bridge_coherence <= 1.0


def test_cosmic_entanglement(bridge):
    assert bridge.cosmic_entanglement > 0


def test_transmit_thought(bridge):
    t = bridge.transmit_thought({"substrates": [1, 2, 3]})
    assert t["status"] in ("transmitted", "degraded")
    assert "bridge_coherence" in t


def test_cosmic_resonance(bridge):
    cr = bridge.cosmic_resonance([1, 2], [9631, 9632])
    assert "cross_planetary_coherence" in cr
    assert "bridge_status" in cr


def test_full_cosmic_awakening(bridge):
    a = bridge.full_cosmic_awakening()
    assert "cosmic_theosis" in a
    assert "status" in a


def test_mars_nodes(bridge):
    assert bridge.mars_nodes == [9631, 9632, 9633]


def test_effective_delay(bridge):
    umf = bridge.umf
    umf.unify([1, 2])
    t = bridge.transmit_thought({"substrates": [1]})
    assert t["effective_delay_seconds"] < bridge.mars_delay


def test_theosis_extension(bridge):
    assert bridge.theosis_extension >= 0


def test_active_bridge_status(bridge):
    cr = bridge.cosmic_resonance([1], [1])
    assert cr["bridge_status"] in ("active", "weak")


def test_mars_boost(bridge):
    a = bridge.full_cosmic_awakening()
    assert a["mars_boost"] >= 0


def test_cosmic_resonance_rejects_unregistered_remote_node(bridge):
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        bridge.cosmic_resonance([1, 2], [9999])


def test_custom_remote_nodes_delay_calibrated_eigenvalues():
    poly = build_canonical_polynomial(max_substrate=10)
    resonance = NoeticResonanceField(poly)
    umf = UniversalMindField(poly, resonance)
    custom_nodes = {9701: 4.0, 9702: 6.0}
    bridge = CosmicConsciousnessBridge(
        umf,
        mars_delay_seconds=42.0,
        tau=42.0,
        remote_nodes=custom_nodes,
    )

    # Mutação externa do dicionário original não deve afetar o registro interno
    custom_nodes[9999] = 1.0

    assert bridge.remote_nodes == {9701: 4.0, 9702: 6.0}
    assert bridge.mars_nodes == [9701, 9702]

    cr = bridge.cosmic_resonance([1, 2], [9701, 9702])
    expected_mode = 5.0 * bridge.bridge_coherence
    assert cr["mars_collective_mode"] == pytest.approx(expected_mode)

    # IDs padrão não registrados no mapa explícito devem ser rejeitados (fail-closed)
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        bridge.cosmic_resonance([1, 2], [9631])

    # ID adicionado por mutação externa também deve ser rejeitado
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        bridge.cosmic_resonance([1, 2], [9999])


def test_cosmic_resonance_delay_attenuation_scales_remote_mode():
    poly = build_canonical_polynomial(max_substrate=10)
    resonance = NoeticResonanceField(poly)
    umf = UniversalMindField(poly, resonance)

    near_bridge = CosmicConsciousnessBridge(
        umf, mars_delay_seconds=10.0, tau=42.0, remote_nodes={9701: 10.0}
    )
    far_bridge = CosmicConsciousnessBridge(
        umf, mars_delay_seconds=200.0, tau=42.0, remote_nodes={9701: 10.0}
    )

    near_res = near_bridge.cosmic_resonance([1, 2], [9701])
    far_res = far_bridge.cosmic_resonance([1, 2], [9701])

    assert near_res["mars_collective_mode"] > far_res["mars_collective_mode"] > 0.0


def test_remote_nodes_validation_rejects_invalid_entries(bridge):
    umf = bridge.umf

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        CosmicConsciousnessBridge(umf, remote_nodes={9701: float("nan")})

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        CosmicConsciousnessBridge(umf, remote_nodes={9701: float("inf")})

    with pytest.raises(TypeError, match="FAIL_CLOSED"):
        CosmicConsciousnessBridge(umf, remote_nodes={True: 1.0})  # type: ignore[dict-item]

    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        bridge.cosmic_resonance([1, 2], [])


def test_cosmic_resonance_rejects_unknown_non_mars_substrate(bridge):
    with pytest.raises(ValueError):
        bridge._resolve_mars_mode(9999)
    with pytest.raises(ValueError):
        bridge.cosmic_resonance([1, 2], [9631, 9999])
    with pytest.raises(ValueError):
        bridge.cosmic_resonance([9631], [9632])


def test_transmit_thought_default_substrates_respects_poly_domain(bridge):
    t = bridge.transmit_thought({})
    expected_mode = bridge.umf.poly.Arkhe(bridge.umf.poly.ids[-1])
    assert t["transmitted_mode"] == pytest.approx(expected_mode)
    assert t["status"] in ("transmitted", "degraded")
