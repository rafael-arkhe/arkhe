"""Teste de hipótese nula para detecção de polarização IXPE.

Sob H0 (fonte não polarizada, PD = 0), as somas líquidas de Stokes Q e U de um
grande conjunto seguem distribuições gaussianas de média zero com variâncias
iguais à soma dos quadrados dos pesos de Stokes por evento (incluindo a
contribuição escalada do fundo). Realizamos ``n_sims`` amostras independentes
de (Q, U) a partir de ``np.random.SeedSequence(seed)`` para determinismo
completo, calculamos o p-valor Monte Carlo de Phipson & Smyth (2010),
substituímos o z-score gaussiano linear pelo Z-score equivalente de cauda de
Rayleigh :math:`Z_{\\text{eq}} = \\Phi^{-1}(1 - p_{\\text{exact}})` e reportamos
média/percentis nulos e a correção de viés de Rice para ``PD``.

MPI é utilizado se ``mpi4py`` estiver disponível e ``MPI.COMM_WORLD.size > 1``;
caso contrário, utiliza-se ``multiprocessing.Pool`` (ou execução direta quando
``n_cpu == 1``).
"""

from __future__ import annotations

import argparse
import json
import math
import os

import numpy as np
from scipy.special import ndtri_exp

try:
    import mpi4py.MPI as MPI

    HAVE_MPI = True
except Exception:
    HAVE_MPI = False

from extract_ixpe_stokes import extract_stokes
from magthomscatt_wrapper import fit_m1


def null_pd_samples(
    rng, sigma_q: float, sigma_u: float, stokes_i: float, mu_eff: float, n: int
) -> np.ndarray:
    """Valores de PD (em percentual) amostrados sob a distribuição nula (Rayleigh)."""
    q = rng.normal(0.0, sigma_q, n)
    u = rng.normal(0.0, sigma_u, n)
    return 100.0 * np.hypot(q, u) / (stokes_i * mu_eff)


def rayleigh_scale_pd(sigma_q: float, sigma_u: float, stokes_i: float, mu_eff: float) -> float:
    """Escala efetiva de Rayleigh ``sigma_R`` em unidades percentuais de PD."""
    if stokes_i <= 0.0:
        raise ValueError(f"stokes_i deve ser positivo, recebido {stokes_i}")
    if mu_eff <= 0.0:
        raise ValueError(f"mu_eff deve ser positivo, recebido {mu_eff}")
    if sigma_q < 0.0 or sigma_u < 0.0:
        raise ValueError(
            f"sigma_q e sigma_u devem ser não negativos, recebidos ({sigma_q}, {sigma_u})"
        )
    return float(100.0 * math.sqrt(0.5 * (sigma_q**2 + sigma_u**2)) / (stokes_i * mu_eff))


def phipson_smyth_p_value(samples: np.ndarray, observed_pd: float) -> float:
    """p-valor Monte Carlo de Phipson & Smyth (2010): ``(1 + k) / (n + 1)``."""
    arr = np.asarray(samples, dtype=float)
    n_sims = int(arr.size)
    if n_sims < 1:
        raise ValueError(f"samples deve conter ao menos 1 elemento, recebido {n_sims}")
    exceed = int(np.sum(arr >= observed_pd))
    return float((exceed + 1) / (n_sims + 1))


def rayleigh_tail_stats(observed_pd: float, sigma_rayleigh: float) -> dict[str, float]:
    """Calcula ``log_p_value_exact``, ``p_value_exact`` e ``z_eq`` para a cauda de Rayleigh.

    Usa ``-scipy.special.ndtri_exp(log_p_exact)`` para preservar precisão em
    caudas extremas onde ``exp(log_p_exact)`` sofre underflow em ``float64``.
    """
    if observed_pd < 0.0:
        raise ValueError(f"observed_pd deve ser não negativo, recebido {observed_pd}")
    if sigma_rayleigh < 0.0:
        raise ValueError(f"sigma_rayleigh deve ser não negativo, recebido {sigma_rayleigh}")

    if sigma_rayleigh == 0.0:
        if observed_pd > 0.0:
            return {
                "log_p_value_exact": float("-inf"),
                "p_value_exact": 0.0,
                "z_eq": float("inf"),
            }
        return {
            "log_p_value_exact": 0.0,
            "p_value_exact": 1.0,
            "z_eq": float("-inf"),
        }

    log_p_exact = float(-0.5 * (observed_pd / sigma_rayleigh) ** 2)
    p_exact = float(math.exp(log_p_exact)) if log_p_exact > -745.0 else 0.0
    if observed_pd == 0.0:
        z_eq = float("-inf")
    else:
        z_eq = float(-ndtri_exp(log_p_exact))

    return {
        "log_p_value_exact": log_p_exact,
        "p_value_exact": p_exact,
        "z_eq": z_eq,
    }


def rice_debiased_pd(observed_pd: float, sigma_rayleigh: float) -> float:
    """Correção de viés de Rice (Wardle & Kronberg): ``sqrt(max(0, PD^2 - sigma_R^2))``."""
    if observed_pd < 0.0:
        raise ValueError(f"observed_pd deve ser não negativo, recebido {observed_pd}")
    if sigma_rayleigh < 0.0:
        raise ValueError(f"sigma_rayleigh deve ser não negativo, recebido {sigma_rayleigh}")
    return float(math.sqrt(max(0.0, observed_pd**2 - sigma_rayleigh**2)))


def _worker_impl(task) -> np.ndarray:
    child_seed, chunk, sQ, sU, stokes_i, mu_eff = task
    rng = np.random.default_rng(child_seed)
    return null_pd_samples(rng, sQ, sU, stokes_i, mu_eff, chunk)


def energy_binned_pd(
    data_dir: str, pi_lo: int = 96, pi_hi: int = 287, bin_width_pi: int = 24
) -> dict[str, object]:
    """Binned PD(E) profile used for the M1 and Bayesian model comparison."""
    edges = list(range(pi_lo, pi_hi + bin_width_pi, bin_width_pi))
    E, PD, E_lo, E_hi, PDerr, n = [], [], [], [], [], []
    for lo, hi in zip(edges[:-1], edges[1:]):
        r = extract_stokes(data_dir, pi_lo=lo, pi_hi=hi)
        if r["n_src"] < 30 or r["mu_eff"] <= 0:
            continue
        E.append(0.5 * (lo + hi) * 0.02 + 0.05)
        E_lo.append(lo * 0.02 + 0.05)
        E_hi.append(hi * 0.02 + 0.05)
        PD.append(r["PD"])
        PDerr.append(r["PD_err"])
        n.append(r["n_src"])
    return {"E": E, "E_lo": E_lo, "E_hi": E_hi, "PD": PD, "PD_err": PDerr, "n_src": n}


def run_null_test(
    data_dir: str, n_sims: int = 1000, seed: int = 260115452, pi_lo: int = 96, pi_hi: int = 287
) -> dict[str, object]:
    """Executa o teste de hipótese nula contra a extração de Stokes observada."""
    if n_sims < 1:
        raise ValueError(f"n_sims deve ser >= 1, recebido {n_sims}")

    obs = extract_stokes(data_dir, pi_lo=pi_lo, pi_hi=pi_hi)
    stokes_i = float(obs["I"])
    # Variâncias das somas de Stokes sob H0 (soma dos quadrados dos pesos por evento)
    sQ = float(np.sqrt(sum(d.get("ss_Q", 0.0) for d in obs["dets"])))
    sU = float(np.sqrt(sum(d.get("ss_U", 0.0) for d in obs["dets"])))
    mu_eff = float(obs["mu_eff"])
    observed_pd = float(obs["PD"])

    sigma_rayleigh = rayleigh_scale_pd(sQ, sU, stokes_i, mu_eff)
    root_ss = np.random.SeedSequence(seed)

    if HAVE_MPI and MPI.COMM_WORLD.size > 1:
        comm = MPI.COMM_WORLD
        rank = comm.Get_rank()
        size = comm.Get_size()
        child_seeds = root_ss.spawn(size)
        base, rem = divmod(n_sims, size)
        local_n = base + (1 if rank < rem else 0)
        local_rng = np.random.default_rng(child_seeds[rank])
        local = null_pd_samples(local_rng, sQ, sU, stokes_i, mu_eff, local_n)
        all_samples = None
        if rank == 0:
            all_samples = np.concatenate(comm.gather(local, root=0))
    else:
        import multiprocessing as mp

        n_cpu = min(16, max(1, (os.cpu_count() or 1) - 1), n_sims)
        child_seeds = root_ss.spawn(n_cpu)
        base, rem = divmod(n_sims, n_cpu)
        tasks = [
            (child_seeds[i], base + (1 if i < rem else 0), sQ, sU, stokes_i, mu_eff)
            for i in range(n_cpu)
        ]
        if n_cpu == 1:
            all_samples = _worker_impl(tasks[0])
        else:
            with mp.Pool(n_cpu) as pool:
                parts = pool.map(_worker_impl, tasks)
            all_samples = np.concatenate(parts)

    p_value = phipson_smyth_p_value(all_samples, observed_pd)
    tail = rayleigh_tail_stats(observed_pd, sigma_rayleigh)
    mean_null = float(np.mean(all_samples))
    sigma = float(np.std(all_samples, ddof=1)) if len(all_samples) > 1 else 0.0
    pd_debiased = rice_debiased_pd(observed_pd, sigma_rayleigh)
    rice_bias = float(observed_pd - pd_debiased)

    # Compara contra o modelo analítico M1 no perfil em energia
    prof = energy_binned_pd(data_dir)
    m1 = None
    if len(prof["E"]) >= 3:
        m1 = fit_m1(prof["E"], prof["PD"], prof["PD_err"])

    return {
        "observed": obs,
        "null": {
            "seed": int(seed),
            "n_sims": int(len(all_samples)),
            "p_value": p_value,
            "p_value_exact": tail["p_value_exact"],
            "log_p_value_exact": tail["log_p_value_exact"],
            "z_eq": tail["z_eq"],
            "mean_null": mean_null,
            "sigma_null": float(sigma),
            "sigma_rayleigh": sigma_rayleigh,
            "pd_rice_debiased": pd_debiased,
            "rice_bias": rice_bias,
            "sigma_Q": float(sQ),
            "sigma_U": float(sU),
            "mu_eff": float(mu_eff),
            "pd_percentiles": {
                "50": float(np.percentile(all_samples, 50)),
                "90": float(np.percentile(all_samples, 90)),
                "95": float(np.percentile(all_samples, 95)),
                "99": float(np.percentile(all_samples, 99)),
                "max": float(all_samples.max()),
            },
        },
        "null_samples": all_samples,
        "m1_fit": m1,
        "profile": prof,
    }


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--n-sims", type=int, default=1000)
    ap.add_argument("--seed", type=int, default=260115452)
    ap.add_argument("--out-json", default=None)
    args = ap.parse_args()
    result = run_null_test(args.data_dir, args.n_sims, args.seed)
    print(json.dumps(result, indent=2, default=float))
    if args.out_json:
        with open(args.out_json, "w") as fh:
            json.dump(result, fh, indent=2, default=float)


if __name__ == "__main__":
    main()
