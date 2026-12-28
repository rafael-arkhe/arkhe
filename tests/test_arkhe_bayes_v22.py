"""Testes de contrato e consumidores para arkhe_bayes_v22.

Verifica:
- Simetria do parametro de nuisance ``f_sigma`` entre H1 (sem ressonancia) e
  H1.5/H2 (com ressonancia), evitando falsos positivos em dados nulos com
  barras de erro subestimadas;
- Integracao numerica 1D deterministica em ``run_nested_sampling`` para
  ``ndim == 1`` (H1 com ``f_sigma``), concordando com amostragem aninhada
  ``dynesty`` sem underflow em float64;
- Alinhamento de ``JEFFREYS_SCALE`` e ``interpret_bayes_factor`` a escala
  canonica de Jeffreys (1961) em ``log10(BF)`` com preservacao de sinal e
  qualificacao de direcao quando ``ln_bf < 0``.
"""

from __future__ import annotations

import math
import sys
from pathlib import Path

import numpy as np
import pytest

SFT_DIR = (
    Path(__file__).resolve().parent.parent
    / "arkhe-monorepo"
    / "packages"
    / "arkhe-sft-orchestrator"
)
if str(SFT_DIR) not in sys.path:
    sys.path.insert(0, str(SFT_DIR))

import arkhe_bayes_v22 as bayes  # noqa: E402


def _make_null_dataset(
    *,
    n_points: int = 24,
    sigma_reported: float = 0.02,
    underestimation_factor: float = 2.0,
    seed: int = 12345,
) -> tuple[bayes.Dataset, dict[str, float]]:
    """Constroi dado puramente nulo (somente baseline M1) com erro subestimado."""
    rng = np.random.default_rng(seed)
    E = np.linspace(2.0, 8.0, n_points)
    phi = np.zeros_like(E)

    def pd_base(E_arr: np.ndarray) -> np.ndarray:
        return 0.48 + 0.005 * np.asarray(E_arr, dtype=float)

    sigma_true = underestimation_factor * sigma_reported
    pd_obs = pd_base(E) + rng.normal(0.0, sigma_true, size=E.size)
    pd_err = np.full_like(E, sigma_reported)

    data = bayes.Dataset(
        E=E,
        phi=phi,
        PD_obs=pd_obs,
        PD_err=pd_err,
        pd_base_fn=pd_base,
        phase_averaged=True,
    )
    calib = {
        "eta_mu": 0.5,
        "eta_sigma": 0.15,
        "alpha_mu": 1.0,
        "alpha_sigma": 0.25,
        "beta_mu": 0.05,
        "beta_sigma": 0.1,
    }
    return data, calib


def test_h1_includes_f_sigma_no_false_positive_on_null_data() -> None:
    """H1 inclui f_sigma quando presente nos priors e evita falso positivo em dado nulo."""
    data, calib = _make_null_dataset(
        n_points=24,
        sigma_reported=0.02,
        underestimation_factor=2.0,
        seed=20260806,
    )

    priors_with_f_sigma = bayes.build_priors("calibrated", calib, with_f_sigma=True)
    _, keys_h1 = bayes.make_prior_transform(priors_with_f_sigma, with_resonance=False)
    _, keys_h2 = bayes.make_prior_transform(
        priors_with_f_sigma, with_resonance=True, dip_type="voigt"
    )
    assert keys_h1 == ["f_sigma"], (
        "H1 deve incluir o parametro de nuisance f_sigma quando presente nos priors"
    )
    assert "f_sigma" in keys_h2

    # Quando with_f_sigma=False, H1 deve continuar com keys=[].
    priors_without_f_sigma = bayes.build_priors("calibrated", calib, with_f_sigma=False)
    _, keys_h1_no_fsigma = bayes.make_prior_transform(priors_without_f_sigma, with_resonance=False)
    assert keys_h1_no_fsigma == []

    # Integracao 1D de H1 e deterministica e estritamente maior que H1 com f_sigma=1 fixo
    # quando os erros sao 2x subestimados.
    logz_h1_a, logz_h1_err_a, _ = bayes.run_nested_sampling(
        data,
        priors_with_f_sigma,
        with_resonance=False,
        seed=42,
    )
    logz_h1_b, logz_h1_err_b, _ = bayes.run_nested_sampling(
        data,
        priors_with_f_sigma,
        with_resonance=False,
        seed=999,
    )
    assert math.isfinite(logz_h1_a)
    assert logz_h1_a == pytest.approx(logz_h1_b, rel=0.0, abs=1e-12)
    assert logz_h1_err_a == pytest.approx(logz_h1_err_b, rel=0.0, abs=1e-12)
    assert logz_h1_err_a < 1e-6

    logz_h1_fixed, _, _ = bayes.run_nested_sampling(
        data,
        priors_without_f_sigma,
        with_resonance=False,
        seed=42,
    )
    assert logz_h1_a > logz_h1_fixed + 5.0

    # Em dado puramente nulo com erro 2x subestimado, fator de Occam deve favorecer H1.
    logz_h2, _, _ = bayes.run_nested_sampling(
        data,
        priors_with_f_sigma,
        with_resonance=True,
        dip_type="voigt",
        nlive=150,
        dlogz=0.1,
        seed=42,
    )
    ln_bf_h2_h1 = logz_h2 - logz_h1_a
    assert ln_bf_h2_h1 <= 0.0, (
        f"Dado nulo com erro 2x subestimado nao deve favorecer H2 (ln_BF={ln_bf_h2_h1:.3f})"
    )


def test_jeffreys_scale_log10_thresholds_and_sign() -> None:
    """JEFFREYS_SCALE e interpret_bayes_factor seguem Jeffreys (1961) em log10 com sinal."""
    expected_scale = [
        (0.5, "inconclusivo"),
        (1.0, "evidencia substancial"),
        (1.5, "evidencia forte"),
        (2.0, "evidencia muito forte"),
        (float("inf"), "evidencia decisiva"),
    ]
    assert bayes.JEFFREYS_SCALE == expected_scale

    # BF = 100 -> log10(BF) = +2.0 -> evidencia decisiva.
    label_pos, log10_pos = bayes.interpret_bayes_factor(math.log(100.0))
    assert label_pos == "evidencia decisiva"
    assert log10_pos == pytest.approx(2.0, rel=0.0, abs=1e-12)

    # BF = 0.01 -> log10(BF) = -2.0 -> preserva sinal negativo e qualifica direcao contra.
    label_neg, log10_neg = bayes.interpret_bayes_factor(math.log(0.01))
    assert log10_neg == pytest.approx(-2.0, rel=0.0, abs=1e-12)
    assert "evidencia decisiva" in label_neg
    assert "contra" in label_neg

    # BF = 1 -> inconclusivo, log10(BF) = 0.0.
    label_zero, log10_zero = bayes.interpret_bayes_factor(0.0)
    assert label_zero == "inconclusivo"
    assert log10_zero == pytest.approx(0.0, rel=0.0, abs=1e-12)

    # Faixas intermediarias positivas de Jeffreys (1961).
    positive_cases = [
        (2.0, "inconclusivo"),
        (5.0, "evidencia substancial"),
        (15.0, "evidencia forte"),
        (50.0, "evidencia muito forte"),
        (200.0, "evidencia decisiva"),
    ]
    for bf, expected_label in positive_cases:
        label, log10_val = bayes.interpret_bayes_factor(math.log(bf))
        assert label == expected_label
        assert log10_val == pytest.approx(math.log10(bf), rel=0.0, abs=1e-12)

    # Faixas intermediarias negativas preservam o sinal de log10_BF.
    for bf, base_label in positive_cases:
        label, log10_val = bayes.interpret_bayes_factor(-math.log(bf))
        assert log10_val == pytest.approx(-math.log10(bf), rel=0.0, abs=1e-12)
        if base_label == "inconclusivo":
            assert label == "inconclusivo"
        else:
            assert base_label in label
            assert "contra" in label


def test_h1_1d_quadrature_matches_dynesty_and_avoids_underflow() -> None:
    """Integracao 1D de H1 concorda com dynesty e suporta log-likelihood muito negativa."""
    dynesty = pytest.importorskip("dynesty")
    data, calib = _make_null_dataset(
        n_points=40,
        sigma_reported=0.02,
        underestimation_factor=2.0,
        seed=777,
    )
    priors = bayes.build_priors("independent", calib, with_f_sigma=True)
    logz_quad, logz_quad_err, _ = bayes.run_nested_sampling(
        data,
        priors,
        with_resonance=False,
        seed=42,
    )

    prior_transform, keys = bayes.make_prior_transform(priors, with_resonance=False)
    assert keys == ["f_sigma"]
    loglike = bayes.make_loglikelihood(data, False, keys)
    sampler = dynesty.NestedSampler(
        loglike,
        prior_transform,
        1,
        nlive=300,
        sample="unif",
        rstate=np.random.default_rng(42),
    )
    sampler.run_nested(dlogz=0.01, print_progress=False)
    logz_dyn = float(sampler.results.logz[-1])
    logz_dyn_err = float(sampler.results.logzerr[-1])

    assert abs(logz_quad - logz_dyn) < max(5.0 * (logz_quad_err + logz_dyn_err), 0.1)

    # Verifica ausencia de underflow em float64 quando max(logL) << -700.
    big_data, _ = _make_null_dataset(
        n_points=400,
        sigma_reported=0.005,
        underestimation_factor=2.5,
        seed=888,
    )
    logz_big, logz_big_err, _ = bayes.run_nested_sampling(
        big_data,
        priors,
        with_resonance=False,
        seed=42,
    )
    assert math.isfinite(logz_big)
    assert math.isfinite(logz_big_err)


def test_bayes_factor_analysis_preserves_negative_sign_on_null_data() -> None:
    """Consumidor bayes_factor_analysis propaga sinal negativo em dado nulo."""
    data, calib = _make_null_dataset(
        n_points=20,
        sigma_reported=0.02,
        underestimation_factor=2.0,
        seed=98765,
    )
    out = bayes.bayes_factor_analysis(
        data,
        calib,
        nlive=80,
        dlogz=0.5,
        seed=42,
    )
    for mode in ("independent", "calibrated"):
        res = out[mode]
        assert res["ln_BF_H2_H1"] <= 0.0
        assert res["log10_BF_H2_H1"] <= 0.0
        assert res["log10_BF_H2_H1"] == pytest.approx(
            res["ln_BF_H2_H1"] / math.log(10.0), rel=0.0, abs=1e-12
        )
