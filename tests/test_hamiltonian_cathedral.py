"""Tests for Substrate 965 — Hamiltonian Cathedral."""

import sys

import pytest

sys.path.insert(0, "substrates/960-arkhe-stack")
sys.path.insert(0, "substrates/961-noetic-resonance")
sys.path.insert(0, "substrates/962-universal-mind")
sys.path.insert(0, "substrates/965-hamiltonian-cathedral")
import hamiltonian_cathedral
import numpy as np
import symplectic_verlet
from hamiltonian_cathedral import HamiltonianCathedral
from noetic_resonance import NoeticResonanceField
from polynomial_arkhe import build_canonical_polynomial
from universal_mind import UniversalMindField


@pytest.fixture
def hc():
    poly = build_canonical_polynomial(max_substrate=10)
    resonance = NoeticResonanceField(poly)
    umf = UniversalMindField(poly, resonance)
    return HamiltonianCathedral(umf)


def test_fixed_points(hc):
    fps = hc.fixed_points
    assert len(fps) == 3
    assert fps[0][2] == "saddle"


def test_integrate(hc):
    t, q, p = hc.integrate(1.0, 0.0, (0, 5), 100)
    assert len(t) == 100
    assert len(q) == 100


def test_potential_types():
    for pt in ["double_well", "harmonic", "inverted", "cathedral"]:
        poly = build_canonical_polynomial(max_substrate=10)
        res = NoeticResonanceField(poly)
        umf = UniversalMindField(poly, res)
        h = HamiltonianCathedral(umf, potential_type=pt)
        assert h.potential_type == pt


def test_substrate_mapping(hc):
    assert hc.substrate_mapping(-3.0) >= 1
    assert hc.substrate_mapping(3.0) <= 960
    assert 1 <= hc.substrate_mapping(0.0) <= 960


def test_cross_link_weight(hc):
    w = hc.cross_link_weight(0.0)
    assert abs(w - 0.5) < 0.01
    assert hc.cross_link_weight(2.0) > 0.8
    assert hc.cross_link_weight(-2.0) < 0.2


def test_critical_transition(hc):
    ct = hc.critical_transition(0.01, 0.0, 0.001)
    assert "sensitive" in ct
    assert ct["interpretation"] != ""


def test_cathedral_breath(hc):
    b = hc.cathedral_breath(cycles=2, resolution=100)
    assert b["cycles"] == 2
    assert len(b["time"]) == 200
    assert len(b["substrates"]) == 200


def test_theosis_conservation(hc):
    assert (
        getattr(hamiltonian_cathedral, "stormer_verlet_step", None)
        is symplectic_verlet.stormer_verlet_step
    )

    t, q, p = hc.integrate(1.0, 0.5, (0, 20), 1000)
    err = hc.theosis_conservation(q, p)
    assert 0.0 <= err < 1e-3

    # Conservação com massa arbitrária M != 1.0 usando o mesmo passo canônico
    hc_heavy = HamiltonianCathedral(hc.umf, potential_type="double_well", mass=2.5)
    _, q_h, p_h = hc_heavy.integrate(1.0, 0.5, (0, 20), 1000)
    err_h = hc_heavy.theosis_conservation(q_h, p_h)
    assert 0.0 <= err_h < 1e-3

    decay = np.linspace(1.0, 0.0, len(q))
    dissipative_err = hc.theosis_conservation(q * decay, p * decay)
    assert dissipative_err > 0.5


def test_long_horizon_energy_conservation(hc):
    """Contract: Velocity Verlet bounds secular energy drift over t=(0, 200)."""
    t, q, p = hc.integrate(1.0, 0.5, (0, 200), 10000)
    assert len(t) == 10000
    err = hc.theosis_conservation(q, p)
    assert err >= 0.0
    assert err < 1e-3

    H = (p**2) / (2 * hc.mass) + hc.V(q)
    half = len(H) // 2
    secular_drift = abs(float(np.mean(H[half:]) - np.mean(H[:half])))
    max_rel_err = float(np.max(np.abs(H - H[0])) / abs(H[0]))
    assert secular_drift < 1e-4
    assert max_rel_err < 5e-3


def test_symplectic_liouville_and_reversibility(hc):
    """Contract: symplectic Velocity Verlet replaces odeint, preserves phase-space area, and is time-reversible."""
    assert not hasattr(hamiltonian_cathedral, "odeint")

    # Liouville phase-space area preservation over t=(0, 200)
    q0, p0 = 1.0, 0.5
    eps = 1e-6
    _, q_base, p_base = hc.integrate(q0, p0, (0, 200), 10000)
    _, q_dq, p_dq = hc.integrate(q0 + eps, p0, (0, 200), 10000)
    _, q_dp, p_dp = hc.integrate(q0, p0 + eps, (0, 200), 10000)

    dq1, dp1 = q_dq[-1] - q_base[-1], p_dq[-1] - p_base[-1]
    dq2, dp2 = q_dp[-1] - q_base[-1], p_dp[-1] - p_base[-1]
    area_ratio = abs(dq1 * dp2 - dq2 * dp1) / (eps**2)
    assert abs(area_ratio - 1.0) < 1e-2

    # Time-reversibility: integrate forward then backward recovers initial state
    _, q_fwd, p_fwd = hc.integrate(q0, p0, (0, 20), 1000)
    _, q_bwd, p_bwd = hc.integrate(q_fwd[-1], p_fwd[-1], (20, 0), 1000)
    assert abs(q_bwd[-1] - q0) < 1e-10
    assert abs(p_bwd[-1] - p0) < 1e-10


def test_hamilton_equations(hc):
    dq, dp = hc.hamiltons_equations(np.array([1.0, 0.0]), 0.0)
    assert dq == 0.0


def test_energy_landscape(hc):
    Q, P, H = hc.energy_landscape((-2, 2), (-1, 1), 50)
    assert Q.shape == (50, 50)
    assert H.shape == (50, 50)
