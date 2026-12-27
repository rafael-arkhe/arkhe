"""Testes de regressão para ``arkhe-monorepo/avalon/tut_bound_module.py``."""

from __future__ import annotations

import importlib.util
import math
from pathlib import Path

import numpy as np
import pytest

_MODULE_PATH = (
    Path(__file__).resolve().parents[1] / "arkhe-monorepo" / "avalon" / "tut_bound_module.py"
)
_SPEC = importlib.util.spec_from_file_location("tut_bound_module", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
_TUT_MODULE = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(_TUT_MODULE)

TUTBound = _TUT_MODULE.TUTBound
TUTResult = _TUT_MODULE.TUTResult


def test_tut_bound_approves_noisy_and_rejects_superprecise_observable() -> None:
    """Guardrail 1: aprova observável ruidoso e rejeita observável super-preciso.

    Para Sigma constante = 1.0, eps_sq_tut = 1 / tanh(0.5) - 1 ~= 1.1640.
    - Observável ruidoso (Var(Q) / <Q>^2 > eps_sq_tut) deve satisfazer o limite.
    - Observável super-preciso (Var(Q) / <Q>^2 < eps_sq_tut) deve violar o limite.
    """
    sigma = np.full(8, 1.0, dtype=float)
    expected_tut = 1.0 / math.tanh(0.5) - 1.0

    # Observável ruidoso: média = 1.0, var(ddof=1) = 4.5714... => eps_sq_obs ~= 4.57 > 1.164
    noisy_q = np.array([-1.0, 3.0, -1.0, 3.0, -1.0, 3.0, -1.0, 3.0], dtype=float)
    expected_noisy_eps_sq = float(np.var(noisy_q, ddof=1)) / (float(np.mean(noisy_q)) ** 2)
    assert expected_noisy_eps_sq > expected_tut

    tut = TUTBound(bootstrap_samples=50, seed=42)
    noisy_res = tut.compute(sigma, noisy_q)

    assert isinstance(noisy_res, TUTResult)
    assert noisy_res.eps_sq_tut == pytest.approx(expected_tut)
    assert noisy_res.eps_sq_observed == pytest.approx(expected_noisy_eps_sq)
    assert noisy_res.bound_satisfied is True

    # Observável super-preciso: média = 10.0, desvio pequeno => eps_sq_obs ~= 0.00011 < 1.164
    precise_q = np.array([9.9, 10.1, 9.9, 10.1, 9.9, 10.1, 9.9, 10.1], dtype=float)
    expected_precise_eps_sq = float(np.var(precise_q, ddof=1)) / (float(np.mean(precise_q)) ** 2)
    assert expected_precise_eps_sq < expected_tut

    precise_res = tut.compute(sigma, precise_q)
    assert precise_res.eps_sq_tut == pytest.approx(expected_tut)
    assert precise_res.eps_sq_observed == pytest.approx(expected_precise_eps_sq)
    assert precise_res.bound_satisfied is False

    # Observável determinístico não-nulo (var_q == 0): eps_sq_obs == 0.0 < eps_sq_tut => False
    constant_q = np.full(8, 5.0, dtype=float)
    constant_res = tut.compute(sigma, constant_q)
    assert constant_res.eps_sq_observed == 0.0
    assert constant_res.bound_satisfied is False


def test_tut_bound_mean_q_approaching_zero_continuity() -> None:
    """Valida consistência contínua no limite <Q> -> 0 e fail-closed em 0/0."""
    sigma = np.full(6, 1.5, dtype=float)
    base_centered = np.array([-1.0, 1.0, -1.0, 1.0, -1.0, 1.0], dtype=float)
    tut = TUTBound(bootstrap_samples=20, seed=7)

    observed_values = []
    for shift in (1.0, 1e-2, 1e-5, 1e-8):
        res = tut.compute(sigma, base_centered + shift)
        observed_values.append(res.eps_sq_observed)
        assert res.bound_satisfied is True

    # Conforme <Q> -> 0 com Var(Q) fixa > 0, eps_sq_observed cresce monotonicamente rumo a +inf
    assert observed_values == sorted(observed_values)
    assert observed_values[-1] > 1e15

    # No limite |<Q>| < 1e-12 com Var(Q) > 0, retorna +inf de forma contínua
    zero_mean_noisy = tut.compute(sigma, base_centered)
    assert math.isinf(zero_mean_noisy.eps_sq_observed)
    assert zero_mean_noisy.eps_sq_observed > 0.0
    assert zero_mean_noisy.bound_satisfied is True

    # Caso degenerado 0/0 (|<Q>| < 1e-12 e Var(Q) == 0): NaN com bound_satisfied fail-closed (False)
    all_zero_q = np.zeros(6, dtype=float)
    zero_mean_zero_var = tut.compute(sigma, all_zero_q)
    assert math.isnan(zero_mean_zero_var.eps_sq_observed)
    assert zero_mean_zero_var.bound_satisfied is False


def test_tut_bound_nonpositive_mean_tanh_sigma() -> None:
    """Valida comportamento quando <tanh(Sigma/2)> <= 0 (eps_sq_tut == +inf)."""
    tut = TUTBound(bootstrap_samples=20, seed=13)
    finite_q = np.array([1.0, 2.0, 3.0, 4.0], dtype=float)

    for sigma in (
        np.zeros(4, dtype=float),
        np.array([-1.0, -0.5, -2.0, -0.2], dtype=float),
    ):
        res_finite = tut.compute(sigma, finite_q)
        assert math.isinf(res_finite.eps_sq_tut)
        assert res_finite.eps_sq_tut > 0.0
        assert math.isfinite(res_finite.eps_sq_observed)
        assert res_finite.bound_satisfied is False

        # Observável com <Q> == 0 e Var(Q) > 0: +inf >= +inf -> True
        res_inf = tut.compute(sigma, np.array([-1.0, 1.0, -1.0, 1.0], dtype=float))
        assert math.isinf(res_inf.eps_sq_observed)
        assert res_inf.bound_satisfied is True

        # Caso 0/0 sob <tanh(Sigma/2)> <= 0: NaN -> fail-closed False
        res_nan = tut.compute(sigma, np.zeros(4, dtype=float))
        assert math.isnan(res_nan.eps_sq_observed)
        assert res_nan.bound_satisfied is False


def test_tut_bound_nan_fail_closed_and_input_validation() -> None:
    """Garante comportamento fail-closed para NaN e validação de entradas inválidas."""
    tut = TUTBound(bootstrap_samples=10, seed=1)

    # NaN em Q ou Sigma nunca pode satisfazer o limite
    res_nan_q = tut.compute(np.array([1.0, 1.0, 1.0]), np.array([1.0, np.nan, 2.0]))
    assert math.isnan(res_nan_q.eps_sq_observed)
    assert res_nan_q.bound_satisfied is False

    res_nan_sigma = tut.compute(np.array([1.0, np.nan, 1.0]), np.array([-1.0, 1.0, -1.0]))
    assert math.isnan(res_nan_sigma.eps_sq_tut)
    assert res_nan_sigma.bound_satisfied is False

    with pytest.raises(ValueError, match="must not be empty"):
        tut.compute(np.array([]), np.array([]))

    with pytest.raises(ValueError, match="same length"):
        tut.compute(np.array([1.0, 2.0]), np.array([1.0]))
