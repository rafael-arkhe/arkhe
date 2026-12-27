"""Testes do simulador PIC 2D com saturação DPDM (modos de maior k)."""

import numpy as np
import pytest
from coulomb_explosion_2d import CoulombExplosion2D_DPDM
from scipy.constants import epsilon_0


def test_saturation_metrics_are_bounded():
    sim = CoulombExplosion2D_DPDM(n_ions=200, seed=1)
    for _ in range(100):
        sim.step(dt=1e-14)
    m = sim.get_saturation_metrics()
    assert 0.0 <= m["saturation_fraction"] <= 1.0
    assert m["kinetic_energy_j"] > 0.0
    assert m["max_density_perturb"] >= 0.0
    assert np.isfinite(m["omega_p_eff"])
    assert m["n_modes"] >= 0


def test_modes_not_excited_above_thermal_threshold():
    # Temperatura eletrônica alta → energia cinética abaixo do limiar → sem
    # modos, campo E nulo, ω_p inalterado.
    sim = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=1e6, seed=2)
    for _ in range(50):
        sim.step(dt=1e-14)
    assert sim.k_modes == []
    assert np.all(sim.E_field == 0.0)
    assert sim.omega_p == pytest.approx(1.0, abs=1e-12)


def test_low_thermal_threshold_excites_higher_k_modes():
    # Temperatura eletrônica baixa → energia cinética >> térmica → cascata de
    # modos de maior k com densidade perturbada e ω_p efetiva deslocada.
    sim = CoulombExplosion2D_DPDM(n_ions=300, electron_temp_ev=0.001, seed=3)
    for _ in range(80):
        sim.step(dt=1e-14)
    m = sim.get_saturation_metrics()
    assert m["n_modes"] > 0
    assert m["max_density_perturb"] > 0.0
    assert np.mean(np.abs(sim.E_field)) > 0.0
    assert m["omega_p_eff"] != pytest.approx(1.0, abs=1e-9)


def test_finite_positions_and_velocities():
    sim = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=0.001, seed=4)
    for _ in range(100):
        sim.step(dt=1e-14)
    assert np.isfinite(sim.x).all()
    assert np.isfinite(sim.y).all()
    assert np.isfinite(sim.vx).all()
    assert np.isfinite(sim.vy).all()


def test_radius_expands_over_time():
    sim = CoulombExplosion2D_DPDM(n_ions=300, seed=5)
    r0 = np.sqrt(sim.x**2 + sim.y**2).max()
    for _ in range(120):
        sim.step(dt=1e-14)
    r1 = np.sqrt(sim.x**2 + sim.y**2).max()
    assert r1 > r0


def test_deterministic_with_seed():
    a = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=0.01, seed=7)
    b = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=0.01, seed=7)
    for _ in range(60):
        a.step(dt=1e-14)
        b.step(dt=1e-14)
    assert np.allclose(a.x, b.x)
    assert np.allclose(a.vx, b.vx)


def test_ponderomotive_gradient_matches_analytic_2d():
    sim = CoulombExplosion2D_DPDM(n_ions=64, r_max=1e-6, electron_temp_ev=0.01, seed=42)
    k0 = 2.0 * np.pi / sim.r_max
    sim.k_modes = [
        {"kx": 0.7 * k0, "ky": 1.3 * k0, "amplitude": 0.05, "type": "Langmuir"},
        {"kx": 1.6 * k0, "ky": 0.9 * k0, "amplitude": 0.03, "type": "Ion_Acoustic"},
    ]
    sim._mode_field()
    fx_p, fy_p = sim.compute_ponderomotive_force()

    def e_sq_at(x: np.ndarray, y: np.ndarray) -> np.ndarray:
        ex = np.zeros_like(x)
        ey = np.zeros_like(y)
        for m in sim.k_modes:
            arg = m["kx"] * x + m["ky"] * y
            ex -= m["amplitude"] * m["kx"] * np.cos(arg)
            ey -= m["amplitude"] * m["ky"] * np.cos(arg)
        return ex**2 + ey**2

    # Diferenças finitas centrais espaciais 2D de |E(x, y)|².
    h = 1e-12
    fd_grad_x = (e_sq_at(sim.x + h, sim.y) - e_sq_at(sim.x - h, sim.y)) / (2.0 * h)
    fd_grad_y = (e_sq_at(sim.x, sim.y + h) - e_sq_at(sim.x, sim.y - h)) / (2.0 * h)

    # ω_p em unidades SI físicas: sqrt(n_i * q² / (ε₀ * m_i)) * omega_p_norm.
    n_density = sim.n_ions / ((4.0 / 3.0) * np.pi * sim.r_max**3)
    omega_p_si = np.sqrt(n_density * sim.charge**2 / (epsilon_0 * sim.mass)) * sim.omega_p
    factor_si = sim.charge**2 / (4.0 * sim.mass * omega_p_si**2)

    expected_fx = -factor_si * fd_grad_x
    expected_fy = -factor_si * fd_grad_y

    rel_err_x = np.max(np.abs(fx_p - expected_fx)) / np.max(np.abs(expected_fx))
    rel_err_y = np.max(np.abs(fy_p - expected_fy)) / np.max(np.abs(expected_fy))
    assert rel_err_x < 1e-10
    assert rel_err_y < 1e-10


def test_different_seeds_produce_distinct_k_modes():
    a = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=0.001, seed=1)
    b = CoulombExplosion2D_DPDM(n_ions=200, electron_temp_ev=0.001, seed=999)
    for _ in range(10):
        a.step(dt=1e-14)
        b.step(dt=1e-14)

    assert len(a.k_modes) > 0
    assert len(b.k_modes) > 0
    assert (a.k_modes[0]["kx"], a.k_modes[0]["ky"]) != (
        b.k_modes[0]["kx"],
        b.k_modes[0]["ky"],
    )
    n_cmp = min(len(a.k_modes), len(b.k_modes))
    a_k = np.array([[m["kx"], m["ky"]] for m in a.k_modes[:n_cmp]])
    b_k = np.array([[m["kx"], m["ky"]] for m in b.k_modes[:n_cmp]])
    assert not np.allclose(a_k, b_k)
