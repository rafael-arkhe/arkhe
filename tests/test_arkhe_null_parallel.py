"""Testes consumidores e de contrato para arkhe_null_parallel e arkhe_pipeline_full.

Verifica:
- Remoção do gerador global mutável DEFAULT_RNG e determinismo via SeedSequence(seed);
- p-valor Monte Carlo de Phipson & Smyth (2010), estritamente positivo;
- Substituição do z_score gaussiano linear pelo Z-score equivalente de cauda de
  Rayleigh Z_eq = Phi^{-1}(1 - p_exact) sem underflow em caudas extremas;
- Média/percentis nulos e correção de viés de Rice para PD;
- Validação cruzada entre estatísticas analíticas de Rayleigh e Monte Carlo;
- Consumo do contrato atualizado do dicionário ``null`` por arkhe_pipeline_full.
"""

from __future__ import annotations

import math
import sys
import types
from pathlib import Path

import numpy as np
import pytest
from scipy.special import ndtri_exp
from scipy.stats import norm

SFT_DIR = (
    Path(__file__).resolve().parent.parent
    / "arkhe-monorepo"
    / "packages"
    / "arkhe-sft-orchestrator"
)
if str(SFT_DIR) not in sys.path:
    sys.path.insert(0, str(SFT_DIR))

# Permite importar os módulos estatísticos em ambientes de CI sem astropy instalado.
if "astropy" not in sys.modules:
    try:
        import astropy.io.fits  # noqa: F401
    except ModuleNotFoundError:
        _astropy = types.ModuleType("astropy")
        _astropy_io = types.ModuleType("astropy.io")
        _astropy_fits = types.ModuleType("astropy.io.fits")
        _astropy.io = _astropy_io
        _astropy_io.fits = _astropy_fits
        sys.modules["astropy"] = _astropy
        sys.modules["astropy.io"] = _astropy_io
        sys.modules["astropy.io.fits"] = _astropy_fits

import arkhe_null_parallel as null_mod  # noqa: E402
import arkhe_pipeline_full as pipeline_mod  # noqa: E402


def _synthetic_obs(
    *,
    observed_pd: float = 47.4,
    stokes_i: float = 1000.0,
    mu_eff: float = 0.4,
    sigma_q: float = 12.0,
    sigma_u: float = 12.0,
    pa_deg: float = 75.0,
    pd_err: float = 2.9,
    mdp99: float = 12.0,
) -> dict[str, object]:
    """Constrói um dicionário ``obs`` compatível com extract_stokes."""
    # Divide ss_Q e ss_U igualmente entre 3 detectores IXPE.
    ss_q_per_det = (sigma_q**2) / 3.0
    ss_u_per_det = (sigma_u**2) / 3.0
    return {
        "data_dir": "/synthetic",
        "dets": [
            {"det": f"det{idx}", "n_src": 200, "ss_Q": ss_q_per_det, "ss_U": ss_u_per_det}
            for idx in (1, 2, 3)
        ],
        "I": float(stokes_i),
        "Q": 0.0,
        "U": 0.0,
        "n_src": 600,
        "mu_eff": float(mu_eff),
        "modulation_A": float(observed_pd * mu_eff / 100.0),
        "PD": float(observed_pd),
        "PD_err": float(pd_err),
        "PA_deg": float(pa_deg),
        "PA_err_deg": 1.8,
        "MDP99": float(mdp99),
        "significance": float(observed_pd / pd_err) if pd_err > 0 else 0.0,
    }


def _patch_extraction(monkeypatch: pytest.MonkeyPatch, obs: dict[str, object]) -> None:
    """Isola run_null_test da leitura de arquivos FITS."""
    monkeypatch.setattr(null_mod, "extract_stokes", lambda *args, **kwargs: obs)
    monkeypatch.setattr(
        null_mod,
        "energy_binned_pd",
        lambda *args, **kwargs: {
            "E": [2.5, 3.5, 4.5, 5.5],
            "E_lo": [2.0, 3.0, 4.0, 5.0],
            "E_hi": [3.0, 4.0, 5.0, 6.0],
            "PD": [46.0, 47.5, 48.0, 47.0],
            "PD_err": [3.0, 2.8, 3.1, 3.5],
            "n_src": [150, 180, 150, 120],
        },
    )


def test_rayleigh_tail_equivalent_z_and_determinism(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Guardrail principal: SeedSequence, Phipson & Smyth, Z_eq de Rayleigh, Rice e pipeline."""
    # 1. DEFAULT_RNG global mutável não pode existir.
    assert not hasattr(null_mod, "DEFAULT_RNG"), "DEFAULT_RNG global deve ser removido"

    # Parâmetros com sigma_rayleigh = 100 * 12 / (1000 * 0.4) = 3.0%.
    obs = _synthetic_obs(observed_pd=15.0, stokes_i=1000.0, mu_eff=0.4, sigma_q=12.0, sigma_u=12.0)
    _patch_extraction(monkeypatch, obs)

    res1 = null_mod.run_null_test("/synthetic", n_sims=2000, seed=260115452)
    res2 = null_mod.run_null_test("/synthetic", n_sims=2000, seed=260115452)
    res_other = null_mod.run_null_test("/synthetic", n_sims=2000, seed=999999)

    # 2. Determinismo exato para a mesma seed e divergência para seed diferente.
    np.testing.assert_array_equal(res1["null_samples"], res2["null_samples"])
    assert res1["null"] == res2["null"]
    assert not np.array_equal(res1["null_samples"], res_other["null_samples"])

    null_stats = res1["null"]
    # 3. Contrato substitui z_score gaussiano por z_eq de cauda de Rayleigh.
    assert "z_score" not in null_stats, "z_score gaussiano linear deve ser removido do contrato"
    assert null_stats["seed"] == 260115452
    assert null_stats["n_sims"] == 2000

    # 4. Phipson & Smyth (2010): p_mc = (k + 1) / (n_sims + 1) nunca é zero.
    k_exceed = int(np.sum(res1["null_samples"] >= obs["PD"]))
    expected_p_mc = (k_exceed + 1) / (2000 + 1)
    assert null_stats["p_value"] == pytest.approx(expected_p_mc, rel=0.0, abs=1e-15)
    assert null_stats["p_value"] >= 1.0 / 2001.0

    # 5. Z_eq = Phi^{-1}(1 - p_exact) para Rayleigh com PD/sigma_R = 15/3 = 5.
    sigma_r = 3.0
    expected_log_p = -0.5 * (15.0 / sigma_r) ** 2
    expected_p_exact = math.exp(expected_log_p)
    expected_z_eq = float(-ndtri_exp(expected_log_p))
    naive_gaussian_z = 15.0 / null_stats["sigma_null"]

    assert null_stats["sigma_rayleigh"] == pytest.approx(sigma_r, rel=1e-12)
    assert null_stats["log_p_value_exact"] == pytest.approx(expected_log_p, rel=1e-12)
    assert null_stats["p_value_exact"] == pytest.approx(expected_p_exact, rel=1e-12)
    assert null_stats["z_eq"] == pytest.approx(expected_z_eq, rel=1e-12)
    # O z linear antigo inflava ~7.6 sigma contra ~4.48 sigma real da cauda de Rayleigh.
    assert null_stats["z_eq"] < naive_gaussian_z - 2.0

    # 6. Média/percentis nulos e correção de viés de Rice para PD.
    assert null_stats["mean_null"] == pytest.approx(float(np.mean(res1["null_samples"])), rel=1e-12)
    assert set(null_stats["pd_percentiles"].keys()) == {"50", "90", "95", "99", "max"}
    expected_rice = math.sqrt(15.0**2 - sigma_r**2)
    assert null_stats["pd_rice_debiased"] == pytest.approx(expected_rice, rel=1e-12)
    assert null_stats["rice_bias"] == pytest.approx(15.0 - expected_rice, rel=1e-12)

    # 7. Consumidores de arkhe_pipeline_full funcionam com o novo contrato.
    validation = pipeline_mod.validate(res1)
    assert validation["summary"]["z_eq"] == pytest.approx(expected_z_eq, rel=1e-12)
    assert validation["summary"]["p_value_exact"] == pytest.approx(expected_p_exact, rel=1e-12)
    assert validation["summary"]["pd_rice_debiased"] == pytest.approx(expected_rice, rel=1e-12)
    assert validation["summary"]["mean_null"] == pytest.approx(null_stats["mean_null"], rel=1e-12)

    fig_path = tmp_path / "pipeline_figure.png"
    pipeline_mod.build_figure(res1, str(fig_path))
    assert fig_path.exists()
    assert fig_path.stat().st_size > 1000


def test_cross_validation_rayleigh_analytic_vs_monte_carlo(monkeypatch: pytest.MonkeyPatch) -> None:
    """Validação cruzada de p_exact, Z_eq, média e percentis de Rayleigh contra Monte Carlo."""
    # Escolhe PD_obs = 2.0 * sigma_R (p_exact = exp(-2) ~ 0.1353) para cauda bem amostrada.
    sigma_r = 2.5
    observed_pd = 2.0 * sigma_r
    obs = _synthetic_obs(
        observed_pd=observed_pd, stokes_i=1000.0, mu_eff=0.4, sigma_q=10.0, sigma_u=10.0
    )
    _patch_extraction(monkeypatch, obs)

    n_sims = 20000
    res = null_mod.run_null_test("/synthetic", n_sims=n_sims, seed=123456789)
    null_stats = res["null"]

    # p_mc (Phipson & Smyth) deve concordar com p_exact dentro de 4 erros-padrão binomiais.
    p_exact = null_stats["p_value_exact"]
    se_p = math.sqrt(p_exact * (1.0 - p_exact) / n_sims)
    assert abs(null_stats["p_value"] - p_exact) < 4.0 * se_p

    # Z_eq empírico derivado de p_mc concorda com Z_eq analítico.
    z_mc = float(norm.isf(null_stats["p_value"]))
    assert abs(z_mc - null_stats["z_eq"]) < 0.05

    # Média teórica de Rayleigh: sigma_R * sqrt(pi / 2).
    expected_mean = sigma_r * math.sqrt(math.pi / 2.0)
    assert null_stats["mean_null"] == pytest.approx(expected_mean, rel=0.02)

    # Desvio-padrão teórico de Rayleigh: sigma_R * sqrt(2 - pi / 2).
    expected_std = sigma_r * math.sqrt(2.0 - math.pi / 2.0)
    assert null_stats["sigma_null"] == pytest.approx(expected_std, rel=0.02)

    # Percentis teóricos de Rayleigh: Q(q) = sigma_R * sqrt(-2 ln(1 - q)).
    for label, q in (("50", 0.50), ("90", 0.90), ("95", 0.95), ("99", 0.99)):
        expected_q = sigma_r * math.sqrt(-2.0 * math.log(1.0 - q))
        assert null_stats["pd_percentiles"][label] == pytest.approx(expected_q, rel=0.03)


def test_extreme_tail_no_float64_underflow_and_rice_debiasing() -> None:
    """Z_eq permanece finito e preciso mesmo quando exp(-r^2/(2s^2)) sofre underflow."""
    # r / sigma_R = 40 -> log_p = -800, exp(-800) == 0.0 em float64.
    stats_extreme = null_mod.rayleigh_tail_stats(observed_pd=120.0, sigma_rayleigh=3.0)
    assert stats_extreme["log_p_value_exact"] == pytest.approx(-800.0, rel=1e-12)
    assert stats_extreme["p_value_exact"] == 0.0
    assert math.isfinite(stats_extreme["z_eq"])
    assert stats_extreme["z_eq"] == pytest.approx(float(-ndtri_exp(-800.0)), rel=1e-12)
    assert 39.5 < stats_extreme["z_eq"] < 40.0

    # Correção de viés de Rice: zera abaixo de sigma_R e reduz viés positivo em alto SNR.
    assert null_mod.rice_debiased_pd(2.0, 3.0) == 0.0
    assert null_mod.rice_debiased_pd(3.0, 3.0) == 0.0
    assert null_mod.rice_debiased_pd(5.0, 3.0) == pytest.approx(4.0, rel=1e-12)

    # Verificação Monte Carlo de que Rice remove o viés de primeira ordem em alto SNR.
    rng = np.random.default_rng(np.random.SeedSequence(424242))
    pd_true = 20.0
    sigma_r = 2.0
    q_sim = rng.normal(pd_true, sigma_r, 30000)
    u_sim = rng.normal(0.0, sigma_r, 30000)
    pd_raw = np.hypot(q_sim, u_sim)
    pd_deb = np.sqrt(np.maximum(0.0, pd_raw**2 - sigma_r**2))
    assert abs(float(np.mean(pd_deb)) - pd_true) < abs(float(np.mean(pd_raw)) - pd_true)
    assert float(np.mean(pd_deb)) == pytest.approx(pd_true, abs=0.05)


def test_fail_closed_invalid_inputs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Entradas inválidas falham fechadas (ValueError) sem mascarar resultados."""
    obs = _synthetic_obs(observed_pd=10.0)
    _patch_extraction(monkeypatch, obs)

    with pytest.raises(ValueError, match="n_sims"):
        null_mod.run_null_test("/synthetic", n_sims=0, seed=1)

    with pytest.raises(ValueError, match="observed_pd"):
        null_mod.rayleigh_tail_stats(observed_pd=-1.0, sigma_rayleigh=2.0)

    with pytest.raises(ValueError, match="stokes_i"):
        null_mod.rayleigh_scale_pd(10.0, 10.0, stokes_i=0.0, mu_eff=0.4)

    with pytest.raises(ValueError, match="mu_eff"):
        null_mod.rayleigh_scale_pd(10.0, 10.0, stokes_i=1000.0, mu_eff=0.0)


def test_pipeline_rejects_legacy_gaussian_null_contract(tmp_path: Path) -> None:
    """Consumidores de arkhe_pipeline_full rejeitam dicionário null legado sem z_eq."""
    legacy_result = {
        "observed": _synthetic_obs(observed_pd=47.4),
        "null": {
            "n_sims": 1000,
            "p_value": 0.0,
            "z_score": 25.0,
            "sigma_null": 1.9,
            "pd_percentiles": {"50": 3.5, "90": 6.4, "99": 9.1, "max": 10.5},
        },
        "null_samples": np.array([1.0, 2.0, 3.0]),
        "m1_fit": None,
        "profile": {"E": [2.5, 4.5], "PD": [47.0, 48.0], "PD_err": [3.0, 3.0]},
    }
    with pytest.raises(KeyError):
        pipeline_mod.validate(legacy_result)

    with pytest.raises(KeyError):
        pipeline_mod.build_figure(legacy_result, str(tmp_path / "legacy.png"))


def test_run_null_test_single_worker_determinism(monkeypatch: pytest.MonkeyPatch) -> None:
    """Garante determinismo quando ``os.cpu_count()`` resulta em 1 worker local."""
    obs = _synthetic_obs(observed_pd=10.0)
    _patch_extraction(monkeypatch, obs)
    monkeypatch.setattr(null_mod.os, "cpu_count", lambda: 1)

    res_1 = null_mod.run_null_test("/synthetic", n_sims=500, seed=42)
    res_2 = null_mod.run_null_test("/synthetic", n_sims=500, seed=42)

    assert np.array_equal(res_1["null_samples"], res_2["null_samples"])
    assert res_1["null"] == res_2["null"]
    assert "mean_null" in res_1["null"]
    assert "z_eq" in res_1["null"]
    assert "z_score" not in res_1["null"]
    assert res_1["null"]["p_value"] >= 1.0 / 501.0
