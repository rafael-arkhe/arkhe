"""Testes de invariantes físicos para `avalon_stochastic_tut_v2_1.FloquetHoneycombKuramoto`."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

_AVALON_DIR = Path(__file__).resolve().parent.parent / "arkhe-monorepo" / "avalon"
if str(_AVALON_DIR) not in sys.path:
    sys.path.insert(0, str(_AVALON_DIR))

from avalon_stochastic_tut_v2_1 import (  # noqa: E402
    FloquetHoneycombKuramoto,
    SimulationConfig,
    build_honeycomb,
)
from honeycomb_kuramoto_sigma_v2_1 import (  # noqa: E402
    HoneycombKuramotoSigma,
)
from honeycomb_kuramoto_sigma_v2_1 import (  # noqa: E402
    test_i6_equilibrium_entropy as run_i6_equilibrium_entropy,
)


def test_force_matches_negative_gradient_of_potential() -> None:
    """Valida a identidade exata F(theta, t) = -grad_theta V(theta, t) por diferenças finitas."""
    config = SimulationConfig(
        J=1.3,
        omega=1.7,
        amplitude=0.9,
        gamma=0.4,
        temperature=0.5,
        honeycomb_radius=1,
        seed=42,
    )
    rng = np.random.default_rng(config.seed)
    graph = build_honeycomb(config.honeycomb_radius)
    model = FloquetHoneycombKuramoto(graph, config, rng)

    theta = rng.uniform(-2.0, 2.0, size=model.n)
    time = 0.73
    eps = 1e-6

    grad_v = np.empty(model.n, dtype=float)
    for idx in range(model.n):
        step = np.zeros(model.n, dtype=float)
        step[idx] = eps
        v_plus = model.potential(theta + step, time)
        v_minus = model.potential(theta - step, time)
        grad_v[idx] = (v_plus - v_minus) / (2.0 * eps)

    force = model.drift(theta, time)
    max_err = float(np.max(np.abs(force - (-grad_v))))
    assert max_err < 1e-6, f"Inconsistência gradiente-força: ||F - (-∇V)||_∞ = {max_err:.3e}"


def test_noiseless_relaxation_decreases_potential() -> None:
    """Valida que, sem ruído e sem protocolo (A=0, T=0), V(theta_t) decresce monotonicamente."""
    config = SimulationConfig(
        J=1.0,
        omega=0.8,
        amplitude=0.0,
        gamma=1.2,
        temperature=0.0,
        horizon=4.0,
        dt=0.01,
        trajectories=1,
        honeycomb_radius=1,
        seed=7,
    )
    rng = np.random.default_rng(config.seed)
    graph = build_honeycomb(config.honeycomb_radius)
    model = FloquetHoneycombKuramoto(graph, config, rng)

    theta0 = np.zeros(model.n, dtype=float)
    theta = theta0.copy()
    steps = int(round(config.horizon / config.dt))

    energies = [float(model.potential(theta, 0.0))]
    for step_idx in range(steps):
        time = step_idx * config.dt
        theta = theta + model.drift(theta, time) * config.dt
        energies.append(float(model.potential(theta, time + config.dt)))

    diffs = np.diff(energies)
    assert np.all(diffs <= 1e-12), (
        f"Potencial aumentou na relaxação sem ruído: max(ΔV) = {float(np.max(diffs)):.3e}"
    )
    assert energies[-1] < energies[0] - 1e-3, (
        f"Potencial não decresceu estritamente: V0={energies[0]:.6f}, Vf={energies[-1]:.6f}"
    )

    _, work, final_energy = model.run_trajectory(theta0)
    assert np.isclose(work, 0.0, atol=1e-12)
    assert final_energy < energies[0] - 1e-3


def test_protocol_work_midpoint_pre_wrap_no_branch_cut_jump() -> None:
    """Valida trabalho de protocolo no ponto médio pré-wrap sem saltos espúrios de 2*pi em +-pi."""
    graph = build_honeycomb(1)
    n_nodes = graph.number_of_nodes()

    # Caso 1: passo único cruzando a fronteira +pi com J=0, gamma=0, T=0.
    dt = 0.05
    cfg_single = SimulationConfig(
        J=0.0,
        omega=2.0,
        amplitude=1.0,
        gamma=0.0,
        temperature=0.0,
        horizon=dt,
        dt=dt,
        trajectories=1,
        honeycomb_radius=1,
        seed=11,
    )
    model_single = FloquetHoneycombKuramoto(graph, cfg_single, np.random.default_rng(11))
    theta0_cross = np.full(n_nodes, np.pi - 0.01, dtype=float)
    _, work_single, _ = model_single.run_trajectory(theta0_cross)

    dtheta = cfg_single.omega * dt
    theta_mid_expected = theta0_cross + 0.5 * dtheta
    delta_lambda = model_single.protocol(dt) - model_single.protocol(0.0)
    expected_work_single = float(-np.sum(theta_mid_expected) * delta_lambda)

    assert np.isclose(work_single, expected_work_single, rtol=0.0, atol=1e-12), (
        f"Trabalho de passo único divergiu do ponto médio pré-wrap: "
        f"obtido={work_single:.8f}, esperado={expected_work_single:.8f}"
    )

    # Caso 2: múltiplos passos com gamma=0; translação uniforme c cruzando +pi e -pi
    # deve satisfazer exatamente W(theta0 + c) - W(theta0) = -N * c * (lambda(T) - lambda(0)).
    for omega_val, shift in [(1.5, np.pi - 0.04), (-1.5, -(np.pi - 0.04))]:
        cfg_multi = SimulationConfig(
            J=1.0,
            omega=omega_val,
            amplitude=1.0,
            gamma=0.0,
            temperature=0.0,
            horizon=0.2,
            dt=0.02,
            trajectories=1,
            honeycomb_radius=1,
            seed=19,
        )
        rng_base = np.random.default_rng(19)
        theta_base = rng_base.uniform(-0.2, 0.2, size=n_nodes)

        model_a = FloquetHoneycombKuramoto(graph, cfg_multi, np.random.default_rng(19))
        model_b = FloquetHoneycombKuramoto(graph, cfg_multi, np.random.default_rng(19))

        _, work_base, _ = model_a.run_trajectory(theta_base)
        _, work_shifted, _ = model_b.run_trajectory(theta_base + shift)

        delta_lambda_total = model_a.protocol(cfg_multi.horizon) - model_a.protocol(0.0)
        expected_diff = float(-n_nodes * shift * delta_lambda_total)
        observed_diff = float(work_shifted - work_base)

        assert np.isclose(observed_diff, expected_diff, rtol=0.0, atol=1e-10), (
            f"Salto espúrio de ramo ao cruzar +-pi (omega={omega_val}): "
            f"ΔW obtido={observed_diff:.8f}, esperado={expected_diff:.8f}"
        )


def _kuramoto_equilibrium_hamiltonian(
    adj: np.ndarray, coupling_j: float, theta: np.ndarray
) -> float:
    """Hamiltoniano de acoplamento H(theta) = -J Sum_<i,j> cos(theta_j - theta_i) para omega=0."""
    diff = theta[None, :] - theta[:, None]
    return -0.5 * coupling_j * float(np.sum(adj * np.cos(diff)))


def test_honeycomb_kuramoto_coupled_equilibrium_entropy_zero_across_temperatures() -> None:
    """Valida <Sigma_m>_eq ~= 0 e identidade de Seifert em equilíbrio acoplado (J=1, omega=0) para T=1.0 e T=0.5."""
    graph = build_honeycomb(2)
    n_nodes = graph.number_of_nodes()
    dt = 0.005
    burn_in_t = 3.0
    t_max = 4.0
    n_traj = 20

    for temperature in (1.0, 0.5):
        model = HoneycombKuramotoSigma(
            graph=graph,
            J=1.0,
            temperature=temperature,
            omega_std=0.0,
            seed=42,
        )
        sigmas: list[float] = []
        seifert_residuals: list[float] = []
        for _ in range(n_traj):
            burn_in = model.run_trajectory(np.zeros(n_nodes), t_max=burn_in_t, dt=dt)
            h_start = _kuramoto_equilibrium_hamiltonian(model.adj, model.J, burn_in.theta_final)
            result = model.run_trajectory(burn_in.theta_final, t_max=t_max, dt=dt)
            h_end = _kuramoto_equilibrium_hamiltonian(model.adj, model.J, result.theta_final)
            sigmas.append(float(result.Sigma))
            seifert_residuals.append(float(result.Sigma) + (h_end - h_start) / temperature)

        mean_sigma = float(np.mean(sigmas))
        mean_residual = float(np.mean(seifert_residuals))
        assert abs(mean_sigma) < 5.0, (
            f"Entropia de meio espúria em equilíbrio acoplado (J=1.0, omega=0, T={temperature}): "
            f"<Sigma_m>_eq={mean_sigma:.3f} (esperado ~0)"
        )
        assert abs(mean_residual) < 5.0, (
            f"Violação da identidade de Seifert Sigma_m + ΔH/T ~= 0 (T={temperature}): "
            f"resíduo médio={mean_residual:.3f}"
        )


def test_honeycomb_kuramoto_i6_sanity_test_coupled_equilibrium() -> None:
    """Garante que o teste de sanidade I6 embutido valida equilíbrio acoplado e aprova após correção."""
    assert run_i6_equilibrium_entropy() is True
