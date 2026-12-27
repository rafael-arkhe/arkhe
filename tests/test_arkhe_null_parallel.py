"""Testes de contrato e consumidor para ``arkhe_null_parallel.run_null_test``.

Valida os invariantes estatísticos e de reprodutibilidade consumidos pelo
fluxo ``arkhe_pipeline_full.py::run_null_test``:

1. Ausência de estado global mutável ``DEFAULT_RNG`` e determinismo exato por
   ``seed`` entre chamadas repetidas (incluindo derivação ``SeedSequence``).
2. Exposição de ``mean_null`` no payload ``null`` e cálculo não viesado
   ``z_score = (observed_pd - mean_null) / sigma_null`` (``|z(mu_null)| < 0.05``).
3. Estimador exato de Phipson & Smyth (2010):
   ``p_value = (sum(samples >= observed_pd) + 1) / (n_sims + 1) >= 1 / (n_sims + 1)``.
"""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

import numpy as np
import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_PKG_DIR = _REPO_ROOT / "arkhe-monorepo" / "packages" / "arkhe-sft-orchestrator"


def _load_arkhe_null_parallel():
    """Carrega ``arkhe_null_parallel`` sem exigir astropy/scipy opcionais."""
    pkg_str = str(_PKG_DIR)
    if pkg_str not in sys.path:
        sys.path.insert(0, pkg_str)

    if "extract_ixpe_stokes" not in sys.modules:
        stub_stokes = types.ModuleType("extract_ixpe_stokes")
        stub_stokes.extract_stokes = lambda *args, **kwargs: {}  # pragma: no cover
        sys.modules["extract_ixpe_stokes"] = stub_stokes

    if "magthomscatt_wrapper" not in sys.modules:
        stub_m1 = types.ModuleType("magthomscatt_wrapper")
        stub_m1.fit_m1 = lambda *args, **kwargs: {}  # pragma: no cover
        sys.modules["magthomscatt_wrapper"] = stub_m1

    if "arkhe_null_parallel" in sys.modules:
        return importlib.reload(sys.modules["arkhe_null_parallel"])
    return importlib.import_module("arkhe_null_parallel")


def _make_fake_obs(observed_pd: float) -> dict[str, object]:
    """Cria uma extração de Stokes sintética compatível com o pipeline."""
    return {
        "I": 1000.0,
        "PD": float(observed_pd),
        "PA_deg": 75.8,
        "PD_err": 2.5,
        "significance": 10.0,
        "MDP99": 5.0,
        "mu_eff": 0.4,
        "n_src": 1000,
        "dets": [
            {"ss_Q": 200.0, "ss_U": 200.0},
            {"ss_Q": 200.0, "ss_U": 200.0},
        ],
    }


def test_run_null_test_unbiased_z_phipson_smyth_and_seed_determinism(monkeypatch):
    """Garante RNG local determinístico, z-score centrado em mean_null e p-valor Phipson-Smyth."""
    mod = _load_arkhe_null_parallel()

    # 1. Estado global mutável DEFAULT_RNG deve ter sido removido.
    assert not hasattr(mod, "DEFAULT_RNG"), (
        "DEFAULT_RNG global mutável viola reprodutibilidade e deve ser removido"
    )

    monkeypatch.setattr(
        mod, "energy_binned_pd", lambda _data_dir: {"E": [], "PD": [], "PD_err": []}
    )

    n_sims = 2000
    seed = 42

    # 2. Determinismo por seed: duas chamadas consecutivas com seed=42 devem coincidir exatamente.
    monkeypatch.setattr(mod, "extract_stokes", lambda *_a, **_kw: _make_fake_obs(observed_pd=50.0))
    res_a = mod.run_null_test("synthetic", n_sims=n_sims, seed=seed)
    res_b = mod.run_null_test("synthetic", n_sims=n_sims, seed=seed)

    assert np.array_equal(res_a["null_samples"], res_b["null_samples"]), (
        "Chamadas repetidas com a mesma seed devem gerar amostras idênticas"
    )
    assert res_a["null"]["p_value"] == res_b["null"]["p_value"]
    assert res_a["null"]["z_score"] == res_b["null"]["z_score"]

    # Seeds distintas devem produzir distribuições distintas.
    res_other = mod.run_null_test("synthetic", n_sims=n_sims, seed=seed + 1)
    assert not np.array_equal(res_a["null_samples"], res_other["null_samples"])

    # 3. Contrato do schema `null`: `mean_null` presente e consistente com `null_samples`.
    null_payload = res_a["null"]
    assert "mean_null" in null_payload, "Payload `null` deve expor `mean_null`"
    expected_mean = float(np.mean(res_a["null_samples"]))
    expected_sigma = float(np.std(res_a["null_samples"], ddof=1))
    assert null_payload["mean_null"] == pytest.approx(expected_mean)
    assert null_payload["sigma_null"] == pytest.approx(expected_sigma)

    # 4. Estimador exato de Phipson & Smyth (2010): nunca retorna 0.0 mesmo sob PD extremo.
    min_p_value = 1.0 / (n_sims + 1)
    assert null_payload["p_value"] >= min_p_value
    assert null_payload["p_value"] == pytest.approx(min_p_value)

    # 5. z-score não viesado: quando observed_pd == mu_null, |z_score| < 0.05 (exatamente 0).
    monkeypatch.setattr(
        mod, "extract_stokes", lambda *_a, **_kw: _make_fake_obs(observed_pd=expected_mean)
    )
    res_at_mean = mod.run_null_test("synthetic", n_sims=n_sims, seed=seed)
    assert abs(res_at_mean["null"]["z_score"]) < 0.05, (
        f"z_score viesado em observed_pd == mean_null: {res_at_mean['null']['z_score']}"
    )
    expected_p_at_mean = (int(np.sum(res_at_mean["null_samples"] >= expected_mean)) + 1) / (
        n_sims + 1
    )
    assert res_at_mean["null"]["p_value"] == pytest.approx(expected_p_at_mean)
    assert res_at_mean["null"]["p_value"] >= min_p_value


def test_run_null_test_single_worker_determinism(monkeypatch):
    """Garante determinismo quando `os.cpu_count()` resulta em 1 worker local."""
    mod = _load_arkhe_null_parallel()
    monkeypatch.setattr(mod.os, "cpu_count", lambda: 1)
    monkeypatch.setattr(
        mod, "energy_binned_pd", lambda _data_dir: {"E": [], "PD": [], "PD_err": []}
    )
    monkeypatch.setattr(mod, "extract_stokes", lambda *_a, **_kw: _make_fake_obs(observed_pd=10.0))

    res_1 = mod.run_null_test("synthetic", n_sims=500, seed=42)
    res_2 = mod.run_null_test("synthetic", n_sims=500, seed=42)

    assert np.array_equal(res_1["null_samples"], res_2["null_samples"])
    assert "mean_null" in res_1["null"]
    assert res_1["null"]["p_value"] >= 1.0 / 501.0
