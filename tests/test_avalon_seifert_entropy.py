"""Testes de consumidor para entropia de meio de Seifert e isolamento de RNG em Avalon."""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np

_AVALON_DIR = Path(__file__).resolve().parent.parent / "arkhe-monorepo" / "avalon"
if str(_AVALON_DIR) not in sys.path:
    sys.path.insert(0, str(_AVALON_DIR))

import avalon_core_v2_3 as avalon_core  # noqa: E402
from honeycomb_kuramoto_sigma_v2_1 import (  # noqa: E402
    HoneycombKuramotoSigma,
    build_honeycomb,
)


def _adjacency_matrix(topology: str, n_nodes: int, **kwargs: int) -> np.ndarray:
    edges, n_graph = avalon_core.TopologyFactory.get_edges(topology, n_nodes, **kwargs)
    adj = np.zeros((n_graph, n_graph), dtype=np.float64)
    for i, j in edges:
        adj[i, j] = 1.0
        adj[j, i] = 1.0
    return adj


def test_coupled_equilibrium_seifert_entropy_zero_mean() -> None:
    """Valida <Sigma_m>_eq ~= 0 em equilíbrio térmico acoplado (J=1, omega=0) para T=1.0 e T=0.5."""
    graph = build_honeycomb(radius=2)
    n_nodes = graph.number_of_nodes()
    dt = 0.01
    burn_in_steps = 200
    measure_steps = 400
    n_traj = 16
    tolerance = 5.0

    # 1. honeycomb_kuramoto_sigma_v2_1
    sigma_means_v21: dict[float, float] = {}
    for temp in (1.0, 0.5):
        model = HoneycombKuramotoSigma(
            graph=graph,
            J=1.0,
            temperature=temp,
            omega_std=0.0,
            seed=42,
        )
        sigmas_v21: list[float] = []
        for _ in range(n_traj):
            burn_in = model.run_trajectory(np.zeros(n_nodes), t_max=burn_in_steps * dt, dt=dt)
            result = model.run_trajectory(burn_in.theta_final, t_max=measure_steps * dt, dt=dt)
            sigmas_v21.append(float(result.Sigma))

        mean_sigma = float(np.mean(sigmas_v21))
        sigma_means_v21[temp] = mean_sigma
        assert abs(mean_sigma) < tolerance, (
            f"Entropia espúria em honeycomb_kuramoto_sigma_v2_1 (J=1.0, omega=0.0, T={temp}): "
            f"<Sigma_m>_eq={mean_sigma:+.3f} (limite |mean| < {tolerance})"
        )

    assert abs(sigma_means_v21[0.5] - sigma_means_v21[1.0]) < tolerance, (
        f"Escalonamento espúrio 1/T detectado em honeycomb_kuramoto_sigma_v2_1: "
        f"T=1.0 -> {sigma_means_v21[1.0]:+.3f}, T=0.5 -> {sigma_means_v21[0.5]:+.3f}"
    )

    # 2. avalon_core_v2_3
    adj = _adjacency_matrix("honeycomb", n_nodes=16, radius=2)
    n_graph = adj.shape[0]
    sigma_means_v23: dict[float, float] = {}
    for temp in (1.0, 0.5):
        theta_init = np.zeros((n_traj, n_graph), dtype=np.float64)
        theta_eq, _, _ = avalon_core.integrate_ensemble(
            theta_init,
            adj,
            J=1.0,
            omega=0.0,
            T_bath=temp,
            dt=dt,
            n_steps=burn_in_steps,
            seed=42,
        )
        _, sigmas_v23, _ = avalon_core.integrate_ensemble(
            theta_eq,
            adj,
            J=1.0,
            omega=0.0,
            T_bath=temp,
            dt=dt,
            n_steps=measure_steps,
            seed=43,
        )
        mean_sigma = float(np.mean(sigmas_v23))
        sigma_means_v23[temp] = mean_sigma
        assert abs(mean_sigma) < tolerance, (
            f"Entropia espúria em avalon_core_v2_3 (J=1.0, omega=0.0, T={temp}): "
            f"<Sigma_m>_eq={mean_sigma:+.3f} (limite |mean| < {tolerance})"
        )

    assert abs(sigma_means_v23[0.5] - sigma_means_v23[1.0]) < tolerance, (
        f"Escalonamento espúrio 1/T detectado em avalon_core_v2_3: "
        f"T=1.0 -> {sigma_means_v23[1.0]:+.3f}, T=0.5 -> {sigma_means_v23[0.5]:+.3f}"
    )


def test_avalon_core_v2_3_does_not_mutate_global_rng() -> None:
    """Garante que avalon_core_v2_3.run_ensemble não muta o estado global de np.random."""
    np.random.seed(202604)
    expected_draws = np.random.randn(8).copy()

    np.random.seed(202604)
    state_before = np.random.get_state()

    res_a = avalon_core.run_ensemble(
        topology="chain",
        n_nodes=6,
        J=1.0,
        T_bath=1.0,
        omega=0.0,
        t_max=0.5,
        dt=0.05,
        n_traj=8,
        seed=77,
    )
    res_b = avalon_core.run_ensemble(
        topology="chain",
        n_nodes=6,
        J=1.0,
        T_bath=1.0,
        omega=0.0,
        t_max=0.5,
        dt=0.05,
        n_traj=8,
        seed=77,
    )

    state_after = np.random.get_state()
    actual_draws = np.random.randn(8)

    assert state_before[0] == state_after[0]
    assert np.array_equal(state_before[1], state_after[1]), (
        "avalon_core_v2_3.run_ensemble mutou o estado interno do RNG global np.random"
    )
    assert state_before[2:] == state_after[2:]
    assert np.array_equal(actual_draws, expected_draws), (
        "Sequência do RNG global np.random foi corrompida após avalon_core_v2_3.run_ensemble"
    )

    # Reprodutibilidade determinística com o mesmo seed deve ser preservada
    assert res_a["avg_sigma"] == res_b["avg_sigma"]
    assert res_a["eps_sq_tut"] == res_b["eps_sq_tut"]
