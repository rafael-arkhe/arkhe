"""Testes de regressão para PIDNoiseExplorer e StochasticResilienceValidator em catedral_v28_pid.

Verifica:
- Convergência em malha fechada para planta de ganho negativo (dF/dp < 0)
  com realimentação negativa estável, sem divergência ao teto 0.05;
- Anti-windup por integração condicional nos limites [0.005, 0.05] com
  recuperação rápida após saturação prolongada;
- Determinismo bit-a-bit via seed/rng local em StochasticResilienceValidator.validate
  sem mutação do estado global np.random.get_state().
"""

from __future__ import annotations

import sys
import types
from pathlib import Path

import numpy as np
import pytest

MONOREPO_DIR = Path(__file__).resolve().parent.parent / "arkhe-monorepo"
if str(MONOREPO_DIR) not in sys.path:
    sys.path.insert(0, str(MONOREPO_DIR))

# Permite importar o módulo mesmo em ambientes mínimos sem matplotlib instalado.
if "matplotlib" not in sys.modules:
    try:
        import matplotlib  # noqa: F401
    except ModuleNotFoundError:
        _mpl = types.ModuleType("matplotlib")
        _mpl.use = lambda *_args, **_kwargs: None  # type: ignore[attr-defined]
        _pyplot = types.ModuleType("matplotlib.pyplot")
        _mpl.pyplot = _pyplot  # type: ignore[attr-defined]
        sys.modules["matplotlib"] = _mpl
        sys.modules["matplotlib.pyplot"] = _pyplot

import catedral_v28_pid as v28  # noqa: E402


def _assert_numpy_global_state_equal(state_before: tuple, state_after: tuple) -> None:
    """Compara dois estados retornados por np.random.get_state() sem tolerância."""
    assert state_before[0] == state_after[0]
    assert np.array_equal(state_before[1], state_after[1])
    assert state_before[2:] == state_after[2:]


def test_pid_closed_loop_converges_on_negative_gain_plant() -> None:
    """Planta de ganho negativo (dF/dp < 0): erro positivo deve reduzir p_error e convergir."""
    # Planta determinística com dF/dp = -2.5 < 0:
    # Em p = 0.01 (P_ERROR_BASE), F = 0.965 < 0.97; equilíbrio exato em p* = 0.008 (F = 0.97).
    target_f = 0.97

    def plant_fidelity(p_error: float) -> float:
        return 0.99 - 2.5 * p_error

    pid = v28.PIDNoiseExplorer(target_f=target_f, kp=0.8, ki=0.15, kd=0.1, dt=1.0)
    assert pid.p_error_current == pytest.approx(0.01)

    p_trace = [pid.p_error_current]
    f_trace = []
    for _ in range(120):
        current_f = plant_fidelity(pid.p_error_current)
        f_trace.append(current_f)
        new_p = pid.update(current_f)
        p_trace.append(new_p)

    # Primeiro passo com F < target_f deve reduzir p_error (realimentação negativa), jamais aumentar.
    assert p_trace[1] < p_trace[0], (
        f"Realimentação positiva detectada: p_error subiu de {p_trace[0]} para {p_trace[1]} "
        f"quando F={f_trace[0]:.4f} < target={target_f}"
    )
    # Jamais deve divergir para o teto de ruído 0.05.
    assert max(p_trace) <= 0.01
    # Deve permanecer dentro dos limites físicos [0.005, 0.05].
    assert all(0.005 <= p <= 0.05 for p in p_trace)
    # Convergência em malha fechada para target_f = 0.97 (p* = 0.008).
    assert abs(f_trace[-1] - target_f) < 1e-3
    assert abs(pid.p_error_current - 0.008) < 5e-4


def test_pid_anti_windup_recovers_from_saturation() -> None:
    """Saturação prolongada nos limites [0.005, 0.05] não deve causar windup do integrador."""
    # --- Caso 1: Saturação inferior (p_error = 0.005) com erro positivo prolongado ---
    pid_low = v28.PIDNoiseExplorer(target_f=0.97, kp=0.8, ki=0.15, kd=0.1, dt=1.0)
    for _ in range(60):
        pid_low.update(0.80)  # erro = +0.17, empurrando p_error para baixo (0.005)

    assert pid_low.p_error_current == pytest.approx(0.005)
    # Sem anti-windup, integral seria 60 * 0.17 = 10.2; com anti-windup, fica estritamente limitado.
    assert abs(pid_low.integral) < 2.0, (
        f"Integral sofreu windup na saturação inferior: {pid_low.integral:.4f}"
    )

    # Ao inverter o sinal do erro (F > target_f), o controlador deve sair da saturação rapidamente
    # (em <= 10 passos; sem anti-windup, integral=10.2 exigiria > 400 passos para recuperar).
    recovered_low = [pid_low.update(0.995) for _ in range(10)]
    assert recovered_low[-1] > 0.005, (
        f"Controlador permaneceu preso em 0.005 após reversão do erro: {recovered_low}"
    )

    # --- Caso 2: Saturação superior (p_error = 0.05) com erro negativo prolongado ---
    pid_high = v28.PIDNoiseExplorer(target_f=0.97, kp=0.8, ki=0.15, kd=0.1, dt=1.0)
    pid_high.p_error_current = 0.045
    for _ in range(60):
        pid_high.update(0.999)  # erro = -0.029, empurrando p_error para cima (0.05)

    assert pid_high.p_error_current == pytest.approx(0.05)
    assert abs(pid_high.integral) < 2.0, (
        f"Integral sofreu windup na saturação superior: {pid_high.integral:.4f}"
    )

    recovered_high = [pid_high.update(0.94) for _ in range(5)]
    assert recovered_high[-1] < 0.05, (
        f"Controlador permaneceu preso em 0.05 após reversão do erro: {recovered_high}"
    )


def test_stochastic_resilience_validator_deterministic_without_global_rng() -> None:
    """Validador deve ser reprodutível bit-a-bit por seed/rng sem mutar np.random.get_state()."""

    def dummy_runner(seed: int, p_error: float) -> dict:
        coherence = 0.995 - 0.1 * p_error
        fidelity = 0.985 - 1.5 * p_error
        return {
            "coherence": coherence,
            "fidelity": fidelity,
            "p_error": p_error,
            "seed": seed,
        }

    np.random.seed(123456)
    state_before = np.random.get_state()

    v1 = v28.StochasticResilienceValidator(n_seeds=10, pass_threshold=0.8)
    res1 = v1.validate(dummy_runner, p_error_base=0.01, verbose=False, seed=42)

    state_after_first = np.random.get_state()
    _assert_numpy_global_state_equal(state_before, state_after_first)

    # Mutação deliberada do RNG global não pode afetar a reprodutibilidade com mesma seed.
    _ = np.random.randn(17)
    state_before_second = np.random.get_state()

    v2 = v28.StochasticResilienceValidator(n_seeds=10, pass_threshold=0.8)
    res2 = v2.validate(dummy_runner, p_error_base=0.01, verbose=False, seed=42)

    state_after_second = np.random.get_state()
    _assert_numpy_global_state_equal(state_before_second, state_after_second)

    p_seq_1 = [entry["p_error"] for entry in res1["history"]]
    p_seq_2 = [entry["p_error"] for entry in res2["history"]]
    assert p_seq_1 == p_seq_2
    assert res1["results"] == res2["results"]
    assert res1["pass_rate"] == res2["pass_rate"]

    # Passar rng explicitamente com a mesma seed deve produzir sequência idêntica bit-a-bit.
    v3 = v28.StochasticResilienceValidator(n_seeds=10, pass_threshold=0.8)
    res3 = v3.validate(
        dummy_runner,
        p_error_base=0.01,
        verbose=False,
        rng=np.random.default_rng(42),
    )
    assert [entry["p_error"] for entry in res3["history"]] == p_seq_1

    # Seed distinta deve produzir sequência distinta.
    v4 = v28.StochasticResilienceValidator(n_seeds=10, pass_threshold=0.8)
    res4 = v4.validate(dummy_runner, p_error_base=0.01, verbose=False, seed=99)
    assert [entry["p_error"] for entry in res4["history"]] != p_seq_1

    # Fail-closed ao informar seed e rng simultaneamente.
    v5 = v28.StochasticResilienceValidator(n_seeds=3, pass_threshold=0.8)
    with pytest.raises(ValueError):
        v5.validate(
            dummy_runner,
            p_error_base=0.01,
            verbose=False,
            seed=42,
            rng=np.random.default_rng(42),
        )
