"""
interference_transformer.py — Does the RSI "membrane" help a transformer?
============================================================================
Honest, param-matched ablation of the ONE genuinely valid idea in the
"transformers/tensors/LLM" essay: the second-order interference term

    M(a, b) = R(B a + B b) - R(B a) - R(B b)     [R = 2-layer tanh MLP]

which measures the NON-ADDITIVITY of R (how much the joint input differs from
the sum of parts). This is a real interaction feature -- but it is NOT
attention (it does no token mixing), so here it sits ON TOP of a standard
self-attention sublayer, in place of the usual first-order feed-forward.

We compare, with IDENTICAL parameter sets and identical initialization:

  baseline     : z = LN(x + Attn(x));  g = R(B z);                       out = LN(z + g)
  interference : z = LN(x + Attn(x));  g = R(Bz + Bx) - R(Bz) - R(Bx);   out = LN(z + g)

Only the functional form of g differs (interference costs 3 R-evals vs 1).
Same params B, W1, b1, W2, b2 in both.

Two synthetic tasks over sequences with exactly two "marked" tokens p, q whose
scalar features a_p, a_q ~ N(0,1):
  * MUL  (second-order): y = a_p * a_q     -> should favor interference
  * ADD  (first-order) : y = a_p + a_q     -> control; interference should NOT help

If interference wins on MUL but ties on ADD, the advantage is specifically the
non-additivity, not just "more compute". If it wins on both or neither, we say so.

Run:  python interference_transformer.py [--suite {stress,order-trend,all}]
============================================================================
"""

import argparse
import json
import math
import os
import sys
from functools import partial
from pathlib import Path

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import jax  # noqa: E402
import jax.numpy as jnp  # noqa: E402
import numpy as np  # noqa: E402
import rsi_provenance  # noqa: E402
from jax import jit, random, value_and_grad, vmap  # noqa: E402

# ---------------------------------------------------------------------------
# hyperparams
# ---------------------------------------------------------------------------
SCRIPT_VERSION = "interference-transformer-v1"
STATS_SCHEMA_VERSION = 2
D_MODEL = 32
SEQ_LEN = 10
N_MARK = 2
STEPS = 1500
BATCH = 256
EVAL_N = 4096
LR = 2e-3
DEFAULT_SEEDS = tuple(range(10))
DEFAULT_MAX_GRAD_NORM = 1.0
DEFAULT_ALPHA = 0.05
DEFAULT_BOOTSTRAP_RESAMPLES = 10_000
DEFAULT_BOOTSTRAP_SEED = 0

# ---------------------------------------------------------------------------
# data: sequences with two marked tokens; targets add / mul of their features
# ---------------------------------------------------------------------------


def make_batch(key, n, task, seq_len=SEQ_LEN, n_mark=N_MARK):
    """Returns feats (n, L, 2) = [a_i, marker_i], and target y (n,).

    Exactly n_mark positions are marked (marker=1); their a-values determine y.
    """
    k_a, k_m = random.split(key)
    a = random.normal(k_a, (n, seq_len))  # scalar feature
    # choose n_mark distinct marked positions per row
    marks = jnp.argsort(random.uniform(k_m, (n, seq_len)), axis=1)[:, :n_mark]
    marker = jax.nn.one_hot(marks, seq_len).sum(axis=1)  # (n, L) 0/1
    a_marked = jnp.take_along_axis(a, marks, axis=1)  # (n, n_mark)
    if task == "mul":
        y = jnp.prod(a_marked, axis=1)
    else:  # add
        y = jnp.sum(a_marked, axis=1)
    feats = jnp.stack([a, marker], axis=-1)  # (n, L, 2)
    return feats, y


def pos_encoding(seq_len, d):
    pos = np.arange(seq_len)[:, None]
    i = np.arange(d)[None, :]
    ang = pos / np.power(10000.0, (2 * (i // 2)) / d)
    pe = np.where(i % 2 == 0, np.sin(ang), np.cos(ang))
    return jnp.asarray(pe, dtype=jnp.float32)  # (L, d)


# ---------------------------------------------------------------------------
# params (identical shape set for both variants)
# ---------------------------------------------------------------------------


def init_params(key, d=D_MODEL):
    ks = random.split(key, 12)

    def g(k, shp, s):
        return random.normal(k, shp) * s

    return {
        "Win": g(ks[0], (2, d), 0.5),
        "Wq": g(ks[1], (d, d), 1 / jnp.sqrt(d)),
        "Wk": g(ks[2], (d, d), 1 / jnp.sqrt(d)),
        "Wv": g(ks[3], (d, d), 1 / jnp.sqrt(d)),
        "Wo": g(ks[4], (d, d), 1 / jnp.sqrt(d)),
        "B": g(ks[5], (d, d), 1 / jnp.sqrt(d)),
        "W1": g(ks[6], (d, d), 1 / jnp.sqrt(d)),
        "b1": jnp.zeros(d),
        "W2": g(ks[7], (d, d), 1 / jnp.sqrt(d)),
        "b2": jnp.zeros(d),
        "g1": jnp.ones(d),
        "be1": jnp.zeros(d),  # LayerNorm 1
        "g2": jnp.ones(d),
        "be2": jnp.zeros(d),  # LayerNorm 2
        "w_out": g(ks[8], (d,), 1 / jnp.sqrt(d)),
        "b_out": jnp.zeros(()),
    }


# ---------------------------------------------------------------------------
# model (single example: x is (L, d)); vmap over batch
# ---------------------------------------------------------------------------


def layernorm(x, g, be, eps=1e-5):
    mu = x.mean(-1, keepdims=True)
    var = x.var(-1, keepdims=True)
    return g * (x - mu) / jnp.sqrt(var + eps) + be


def R(x, p):
    h = jnp.tanh(x @ p["W1"] + p["b1"])
    return jnp.tanh(h @ p["W2"] + p["b2"])


def attention(x, p):
    d = x.shape[-1]
    Q, K, V = x @ p["Wq"], x @ p["Wk"], x @ p["Wv"]
    scores = (Q @ K.T) / jnp.sqrt(d)  # (L, L)
    A = jax.nn.softmax(scores, axis=-1)
    return (A @ V) @ p["Wo"]  # (L, d)


def forward_single(p, feats, interference, pe):
    x = feats @ p["Win"] + pe  # (L, d)
    z = layernorm(x + attention(x, p), p["g1"], p["be1"])
    Bz, Bx = z @ p["B"], x @ p["B"]
    if interference:
        g = R(Bz + Bx, p) - R(Bz, p) - R(Bx, p)  # second-order
    else:
        g = R(Bz, p)  # first-order (same params)
    out = layernorm(z + g, p["g2"], p["be2"])
    pooled = out.mean(axis=0)  # (d,)
    return pooled @ p["w_out"] + p["b_out"]  # scalar


def predict(p, feats, interference, pe):
    return vmap(lambda f: forward_single(p, f, interference, pe))(feats)


def mse_loss(p, feats, y, interference, pe):
    pred = predict(p, feats, interference, pe)
    return jnp.mean((pred - y) ** 2)


_ATTN_KEYS = ("Wq", "Wk", "Wv", "Wo")

# ---------------------------------------------------------------------------
# stability diagnostics
# ---------------------------------------------------------------------------


class NonFiniteError(RuntimeError):
    """Raised when a non-finite loss, gradient, parameter, or eval metric occurs."""

    def __init__(self, regime, variant, seed, step, metric, value):
        self.regime = regime
        self.variant = variant
        self.seed = seed
        self.step = step
        self.metric = metric
        self.value = value
        super().__init__(
            f"Non-finite {metric}={value} detected in "
            f"regime={regime!r}, variant={variant!r}, seed={seed}, step={step}"
        )

    def to_dict(self):
        return {
            "regime": self.regime,
            "variant": self.variant,
            "seed": self.seed,
            "step": self.step,
            "metric": self.metric,
            "value": str(self.value),
            "message": str(self),
        }


# ---------------------------------------------------------------------------
# Adam + global-norm gradient clipping
# ---------------------------------------------------------------------------


def adam_init(p):
    z = jax.tree_util.tree_map(jnp.zeros_like, p)
    return z, jax.tree_util.tree_map(jnp.zeros_like, p), jnp.asarray(0, jnp.int32)


def clip_grads_by_global_norm(grads, max_grad_norm):
    """Clips a pytree of gradients so its global L2 norm <= max_grad_norm.

    Returns (clipped_grads, raw_grad_norm, clipped_grad_norm).
    """
    grad_norm_sq = sum(jnp.sum(g * g) for g in jax.tree_util.tree_leaves(grads))
    raw_grad_norm = jnp.sqrt(grad_norm_sq)
    scale = jnp.where(
        raw_grad_norm > max_grad_norm,
        max_grad_norm / jnp.maximum(raw_grad_norm, 1e-12),
        1.0,
    )
    clipped_grads = jax.tree_util.tree_map(lambda g: g * scale, grads)
    clipped_norm_sq = sum(jnp.sum(g * g) for g in jax.tree_util.tree_leaves(clipped_grads))
    clipped_grad_norm = jnp.sqrt(clipped_norm_sq)
    return clipped_grads, raw_grad_norm, clipped_grad_norm


@partial(jit, static_argnames=("interference", "freeze_attn"))
def train_step(
    p,
    m,
    v,
    t,
    feats,
    y,
    lr,
    pe,
    interference,
    freeze_attn,
    max_grad_norm=DEFAULT_MAX_GRAD_NORM,
):
    loss, grads = value_and_grad(mse_loss)(p, feats, y, interference, pe)
    if freeze_attn:  # attention held at init
        for k in _ATTN_KEYS:
            grads[k] = jnp.zeros_like(grads[k])
    grads, grad_norm, clipped_grad_norm = clip_grads_by_global_norm(grads, max_grad_norm)
    t = t + 1
    b1, b2, eps = 0.9, 0.999, 1e-8
    m = jax.tree_util.tree_map(lambda mm, g: b1 * mm + (1 - b1) * g, m, grads)
    v = jax.tree_util.tree_map(lambda vv, g: b2 * vv + (1 - b2) * g * g, v, grads)
    mc = 1 - b1**t
    vc = 1 - b2**t
    p = jax.tree_util.tree_map(
        lambda pp, mm, vv: pp - lr * (mm / mc) / (jnp.sqrt(vv / vc) + eps), p, m, v
    )
    params_finite = jax.tree_util.tree_reduce(
        jnp.logical_and,
        jax.tree_util.tree_map(lambda x: jnp.all(jnp.isfinite(x)), p),
    )
    return p, m, v, t, loss, grad_norm, clipped_grad_norm, params_finite


# ---------------------------------------------------------------------------
# train one model on one task
# ---------------------------------------------------------------------------


def run(
    seed,
    task,
    interference,
    steps=STEPS,
    dim=D_MODEL,
    seq_len=SEQ_LEN,
    n_mark=N_MARK,
    freeze_attn=False,
    lr=LR,
    max_grad_norm=DEFAULT_MAX_GRAD_NORM,
    regime_name="",
    return_diagnostics=False,
):
    variant = "interference" if interference else "baseline"
    key = random.PRNGKey(seed)
    key, ki = random.split(key)
    p = init_params(ki, dim)  # SAME init for both variants
    pe = pos_encoding(seq_len, dim)
    m, v, t = adam_init(p)
    max_raw_grad_norm = 0.0
    max_clipped_grad_norm = 0.0

    for step_idx in range(1, steps + 1):
        key, kb = random.split(key)
        feats, y = make_batch(kb, BATCH, task, seq_len, n_mark)
        p, m, v, t, loss, grad_norm, clipped_grad_norm, params_finite = train_step(
            p, m, v, t, feats, y, lr, pe, interference, freeze_attn, max_grad_norm
        )
        loss_val = float(loss)
        grad_norm_val = float(grad_norm)
        clipped_grad_norm_val = float(clipped_grad_norm)
        if not math.isfinite(loss_val):
            raise NonFiniteError(regime_name, variant, seed, step_idx, "loss", loss_val)
        if not math.isfinite(grad_norm_val):
            raise NonFiniteError(regime_name, variant, seed, step_idx, "grad_norm", grad_norm_val)
        if not math.isfinite(clipped_grad_norm_val):
            raise NonFiniteError(
                regime_name,
                variant,
                seed,
                step_idx,
                "clipped_grad_norm",
                clipped_grad_norm_val,
            )
        if not bool(params_finite):
            raise NonFiniteError(regime_name, variant, seed, step_idx, "params", float("nan"))
        if grad_norm_val > max_raw_grad_norm:
            max_raw_grad_norm = grad_norm_val
        if clipped_grad_norm_val > max_clipped_grad_norm:
            max_clipped_grad_norm = clipped_grad_norm_val

    key, ke = random.split(key)
    fe, ye = make_batch(ke, EVAL_N, task, seq_len, n_mark)
    mse = float(mse_loss(p, fe, ye, interference, pe))
    if not math.isfinite(mse):
        raise NonFiniteError(regime_name, variant, seed, "eval", "eval_mse", mse)
    var_y = float(jnp.var(ye))
    r2 = 1.0 - mse / var_y if var_y > 0.0 else float("nan")
    if not math.isfinite(r2):
        raise NonFiniteError(regime_name, variant, seed, "eval", "eval_r2", r2)

    if return_diagnostics:
        return (
            mse,
            r2,
            {
                "max_raw_grad_norm": max_raw_grad_norm,
                "max_clipped_grad_norm": max_clipped_grad_norm,
                "non_finite_count": 0,
            },
        )
    return mse, r2


# ---------------------------------------------------------------------------
# pure-NumPy / stdlib paired statistics (paired t-test + bootstrap CI)
# ---------------------------------------------------------------------------


def _betacf(a, b, x, max_iter=200, eps=3.0e-12):
    """Continued fraction for incomplete beta I_x(a, b) via modified Lentz."""
    fpmin = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < fpmin:
        d = fpmin
    d = 1.0 / d
    h = d
    for m in range(1, max_iter + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        h *= d * c

        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < fpmin:
            d = fpmin
        c = 1.0 + aa / c
        if abs(c) < fpmin:
            c = fpmin
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < eps:
            break
    return h


def _reg_incomplete_beta(x, a, b):
    """Regularized incomplete beta function I_x(a, b) for 0 <= x <= 1."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_bt = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    bt = math.exp(log_bt)
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def paired_t_test(deltas):
    """Two-sided one-sample Student's t-test on paired deltas (H0: mean == 0).

    Returns (t_stat, p_value).
    """
    arr = np.asarray(deltas, dtype=np.float64)
    n = arr.size
    if n < 2:
        return 0.0, 1.0
    mean = float(np.mean(arr))
    if np.all(arr == arr[0]):
        if mean == 0.0:
            return 0.0, 1.0
        return (math.copysign(math.inf, mean), 0.0)
    sd = float(np.std(arr, ddof=1))
    if sd == 0.0:
        if mean == 0.0:
            return 0.0, 1.0
        return (math.copysign(math.inf, mean), 0.0)
    t_stat = mean / (sd / math.sqrt(n))
    df = n - 1
    x = df / (df + t_stat * t_stat)
    p_value = _reg_incomplete_beta(x, 0.5 * df, 0.5)
    p_value = max(0.0, min(1.0, p_value))
    return float(t_stat), float(p_value)


def bootstrap_ci(
    deltas,
    n_resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    alpha=DEFAULT_ALPHA,
    seed=DEFAULT_BOOTSTRAP_SEED,
):
    """Deterministic percentile bootstrap CI for the mean of paired deltas."""
    arr = np.asarray(deltas, dtype=np.float64)
    n = arr.size
    if n == 0:
        return float("nan"), float("nan")
    if n == 1:
        val = float(arr[0])
        return val, val
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, n, size=(n_resamples, n))
    boot_means = arr[idx].mean(axis=1)
    lo = float(np.percentile(boot_means, 100.0 * (alpha / 2.0)))
    hi = float(np.percentile(boot_means, 100.0 * (1.0 - alpha / 2.0)))
    return lo, hi


def summarize_paired(
    baseline_mses,
    interference_mses,
    alpha=DEFAULT_ALPHA,
    n_resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    bootstrap_seed=DEFAULT_BOOTSTRAP_SEED,
    n_comparisons=1,
):
    """Computes paired per-seed statistics and statistical verdict (schema v2).

    Delta is defined as (baseline_mse - interference_mse), so positive delta
    means interference achieved lower (better) MSE than baseline.
    Always reports both the nominal (1 - alpha) bootstrap CI (`ci_nominal`) and
    the Bonferroni-adjusted (1 - alpha / n_comparisons) bootstrap CI (`ci_adjusted`).
    """
    if n_comparisons < 1:
        raise ValueError("n_comparisons must be >= 1")
    family_size = int(n_comparisons)
    alpha_f = float(alpha)
    alpha_adjusted = alpha_f / family_size

    b = np.asarray(baseline_mses, dtype=np.float64)
    i = np.asarray(interference_mses, dtype=np.float64)
    if b.shape != i.shape:
        raise ValueError("baseline_mses and interference_mses must have equal length")
    deltas = b - i
    n = int(deltas.size)
    mean_delta = float(np.mean(deltas)) if n > 0 else 0.0
    std_delta = float(np.std(deltas, ddof=1)) if n > 1 else 0.0
    base_mean = float(np.mean(b)) if n > 0 else 0.0
    rel_reduction_pct = 100.0 * mean_delta / (base_mean + 1e-12)
    t_stat, p_value = paired_t_test(deltas)
    p_value_bonferroni = float(min(1.0, p_value * family_size))
    ci_nom_low, ci_nom_high = bootstrap_ci(
        deltas, n_resamples=n_resamples, alpha=alpha_f, seed=bootstrap_seed
    )
    ci_adj_low, ci_adj_high = bootstrap_ci(
        deltas, n_resamples=n_resamples, alpha=alpha_adjusted, seed=bootstrap_seed
    )
    interference_wins = int(np.sum(deltas > 0.0))
    baseline_wins = int(np.sum(deltas < 0.0))
    ties = int(np.sum(deltas == 0.0))

    verdict, separated = _verdict_for_p_value(n, p_value, ci_adj_low, ci_adj_high, alpha_adjusted)

    return {
        "stats_schema_version": STATS_SCHEMA_VERSION,
        "n_seeds": n,
        "deltas": [float(x) for x in deltas],
        "mean_delta": mean_delta,
        "std_delta": std_delta,
        "rel_reduction_pct": float(rel_reduction_pct),
        "t_stat": float(t_stat),
        "p_value": float(p_value),
        "p_value_raw": float(p_value),
        "p_value_bonferroni": p_value_bonferroni,
        "p_value_adjusted": p_value_bonferroni,
        "ci_nominal": {
            "level_pct": float(100.0 * (1.0 - alpha_f)),
            "low": float(ci_nom_low),
            "high": float(ci_nom_high),
            "method": "bootstrap_percentile",
        },
        "ci_adjusted": {
            "level_pct": float(100.0 * (1.0 - alpha_adjusted)),
            "low": float(ci_adj_low),
            "high": float(ci_adj_high),
            "method": "bonferroni",
        },
        "interference_wins": interference_wins,
        "baseline_wins": baseline_wins,
        "ties": ties,
        "alpha": alpha_f,
        "alpha_adjusted": float(alpha_adjusted),
        "family_size": family_size,
        "n_comparisons": family_size,
        "n_tests": family_size,
        "verdict": verdict,
        "separated": separated,
        "significant_holm": separated,
        "significant_bh": separated,
        "verdict_holm": verdict,
        "verdict_bh": verdict,
    }


def holm_bonferroni_adjust(p_values):
    """Step-down Holm-Bonferroni adjusted p-values preserving input order."""
    p = [float(x) for x in p_values]
    m = len(p)
    if m == 0:
        return []
    for val in p:
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            raise ValueError(f"p-values must be finite numbers in [0, 1], got {val!r}")
    order = sorted(range(m), key=lambda idx: p[idx])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, idx in enumerate(order):
        scaled = (m - rank) * p[idx]
        running_max = min(1.0, max(running_max, scaled))
        adjusted[idx] = running_max
    return adjusted


def benjamini_hochberg_adjust(p_values):
    """Step-up Benjamini-Hochberg FDR adjusted p-values (q-values) preserving input order."""
    p = [float(x) for x in p_values]
    m = len(p)
    if m == 0:
        return []
    for val in p:
        if not math.isfinite(val) or val < 0.0 or val > 1.0:
            raise ValueError(f"p-values must be finite numbers in [0, 1], got {val!r}")
    order = sorted(range(m), key=lambda idx: p[idx])
    adjusted = [0.0] * m
    running_min = 1.0
    for rank in range(m - 1, -1, -1):
        idx = order[rank]
        scaled = (m / (rank + 1)) * p[idx]
        running_min = min(running_min, min(1.0, scaled))
        adjusted[idx] = running_min
    return adjusted


def _verdict_for_p_value(n_seeds, p_val, ci_low, ci_high, alpha):
    if n_seeds < 2:
        return "TIE (insufficient seeds)", False
    if p_val < alpha and ci_low > 0.0:
        return "interference BETTER", True
    if p_val < alpha and ci_high < 0.0:
        return "baseline BETTER", True
    return "TIE (not significant)", False


def apply_multiple_testing_corrections(
    regimes,
    alpha=DEFAULT_ALPHA,
    n_resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    bootstrap_seed=DEFAULT_BOOTSTRAP_SEED,
):
    """Apply unified Bonferroni, Holm-Bonferroni, and Benjamini-Hochberg adjustments."""
    if not regimes:
        return regimes
    alpha_f = float(alpha)
    raw_p = [float(r["paired"]["p_value"]) for r in regimes]
    holm_p = holm_bonferroni_adjust(raw_p)
    bh_p = benjamini_hochberg_adjust(raw_p)
    n_tests = len(regimes)
    alpha_adjusted = alpha_f / n_tests
    adj_level_pct = float(100.0 * (1.0 - alpha_adjusted))

    for res, p_raw, p_holm, p_bh in zip(regimes, raw_p, holm_p, bh_p):
        p = res["paired"]
        n_seeds = int(p["n_seeds"])
        p["stats_schema_version"] = STATS_SCHEMA_VERSION

        if "deltas" in p and p.get("n_comparisons") != n_tests:
            ci_adj_low, ci_adj_high = bootstrap_ci(
                p["deltas"],
                n_resamples=n_resamples,
                alpha=alpha_adjusted,
                seed=bootstrap_seed,
            )
            p["ci_adjusted"] = {
                "level_pct": adj_level_pct,
                "low": float(ci_adj_low),
                "high": float(ci_adj_high),
                "method": "bonferroni",
            }
        else:
            ci_adj = p.get("ci_adjusted")
            if not isinstance(ci_adj, dict):
                raise ValueError(
                    f"Regime {res.get('id', '<unknown>')!r} missing schema v2 'ci_adjusted' block"
                )
            ci_adj["level_pct"] = adj_level_pct
            ci_adj.setdefault("method", "bonferroni")
            ci_adj_low = float(ci_adj["low"])
            ci_adj_high = float(ci_adj["high"])

        verdict_bonf, sig_bonf = _verdict_for_p_value(
            n_seeds, p_raw, ci_adj_low, ci_adj_high, alpha_adjusted
        )
        verdict_holm, sig_holm = _verdict_for_p_value(
            n_seeds, p_holm, ci_adj_low, ci_adj_high, alpha_f
        )
        verdict_bh, sig_bh = _verdict_for_p_value(n_seeds, p_bh, ci_adj_low, ci_adj_high, alpha_f)

        p["alpha"] = alpha_f
        p["alpha_adjusted"] = float(alpha_adjusted)
        p["family_size"] = n_tests
        p["n_comparisons"] = n_tests
        p["n_tests"] = n_tests
        p["p_value_raw"] = p_raw
        p["p_value_bonferroni"] = float(min(1.0, p_raw * n_tests))
        p["p_value_adjusted"] = p_holm
        p["p_value_holm"] = p_holm
        p["p_value_bh"] = p_bh
        p["verdict"] = verdict_bonf
        p["separated"] = sig_bonf
        p["significant_holm"] = sig_holm
        p["significant_bh"] = sig_bh
        p["verdict_holm"] = verdict_holm
        p["verdict_bh"] = verdict_bh
    return regimes


# ---------------------------------------------------------------------------
# suite definitions
# ---------------------------------------------------------------------------

STRESS_REGIMES = (
    {
        "id": "R0",
        "label": "R0  MUL d=32, attention TRAINED (reference)",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": False,
    },
    {
        "id": "R0_ADD",
        "label": "R0_ADD  ADD d=32, attention TRAINED (control for R0)",
        "task": "add",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": False,
    },
    {
        "id": "Ra",
        "label": "Ra  MUL d=32, attention FROZEN at init",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": True,
    },
    {
        "id": "Ra_ADD",
        "label": "Ra_ADD  ADD d=32, attention FROZEN at init (control for Ra)",
        "task": "add",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": True,
    },
    {
        "id": "Rb",
        "label": "Rb  MUL3 y=a_p*a_q*a_r, d=32, 3 markers, attention trained",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 3,
        "freeze_attn": False,
    },
    {
        "id": "Rb_ADD",
        "label": "Rb_ADD  ADD3 y=a_p+a_q+a_r, d=32, 3 markers, attention trained (control for Rb)",
        "task": "add",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 3,
        "freeze_attn": False,
    },
    {
        "id": "Rc",
        "label": "Rc  MUL d=8 (tight capacity), attention trained",
        "task": "mul",
        "dim": 8,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": False,
    },
    {
        "id": "Rc_ADD",
        "label": "Rc_ADD  ADD d=8 (tight capacity), attention trained (control for Rc)",
        "task": "add",
        "dim": 8,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": False,
    },
)

ORDER_TREND_REGIMES = (
    {
        "id": "2-way",
        "label": "2-way MUL (n_mark=2, d=32, attention trained)",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 2,
        "freeze_attn": False,
    },
    {
        "id": "3-way",
        "label": "3-way MUL (n_mark=3, d=32, attention trained)",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 3,
        "freeze_attn": False,
    },
    {
        "id": "4-way",
        "label": "4-way MUL (n_mark=4, d=32, attention trained)",
        "task": "mul",
        "dim": 32,
        "seq_len": SEQ_LEN,
        "n_mark": 4,
        "freeze_attn": False,
    },
)


# ---------------------------------------------------------------------------
# evaluation & reporting helpers
# ---------------------------------------------------------------------------


def parse_seeds(seed_tokens=None, num_seeds=None):
    """Parses --seeds tokens (ints, comma lists, or 'a..b' ranges) or --num-seeds."""
    if seed_tokens is not None and num_seeds is not None:
        raise ValueError("--seeds and --num-seeds are mutually exclusive")
    if num_seeds is not None:
        if num_seeds < 1:
            raise ValueError("--num-seeds must be >= 1")
        return list(range(num_seeds))
    if seed_tokens is None:
        return list(DEFAULT_SEEDS)

    seeds = []
    for token in seed_tokens:
        for part in str(token).split(","):
            part = part.strip()
            if not part:
                continue
            if ".." in part:
                bounds = part.split("..")
                if len(bounds) != 2:
                    raise ValueError(f"Invalid seed range: {part!r}")
                start, end = int(bounds[0]), int(bounds[1])
                if end < start:
                    raise ValueError(f"Invalid descending seed range: {part!r}")
                seeds.extend(range(start, end + 1))
            else:
                seeds.append(int(part))
    if not seeds:
        raise ValueError("At least one seed must be specified")
    seen = set()
    duplicates = []
    for s in seeds:
        if s in seen:
            duplicates.append(s)
        seen.add(s)
    if duplicates:
        raise ValueError(f"Duplicate seeds are not allowed: {sorted(set(duplicates))}")
    return seeds


def _get_git_commit(repo_dir=None):
    return rsi_provenance.get_git_commit(repo_dir)


def _build_provenance(repo_dir=None):
    return rsi_provenance.build_provenance(
        jax_module=jax,
        numpy_module=np,
        repo_dir=repo_dir,
    )


def _run_regime(
    spec,
    suite_name,
    seeds,
    steps,
    lr=LR,
    max_grad_norm=DEFAULT_MAX_GRAD_NORM,
    alpha=DEFAULT_ALPHA,
    bootstrap_resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
    bootstrap_seed=DEFAULT_BOOTSTRAP_SEED,
    n_comparisons=1,
):
    dim = spec["dim"]
    seq_len = spec["seq_len"]
    n_mark = spec["n_mark"]
    freeze_attn = spec["freeze_attn"]
    task = spec["task"]
    regime_id = spec["id"]

    n_params = sum(
        int(np.prod(x.shape))
        for x in jax.tree_util.tree_leaves(init_params(random.PRNGKey(0), dim))
    )

    per_variant = {}
    for interference in (False, True):
        vname = "interference" if interference else "baseline"
        mses, r2s = [], []
        max_raw_gn = 0.0
        max_clip_gn = 0.0
        for s in seeds:
            mse, r2, diag = run(
                s,
                task,
                interference,
                steps=steps,
                dim=dim,
                seq_len=seq_len,
                n_mark=n_mark,
                freeze_attn=freeze_attn,
                lr=lr,
                max_grad_norm=max_grad_norm,
                regime_name=regime_id,
                return_diagnostics=True,
            )
            mses.append(mse)
            r2s.append(r2)
            max_raw_gn = max(max_raw_gn, diag["max_raw_grad_norm"])
            max_clip_gn = max(max_clip_gn, diag["max_clipped_grad_norm"])
        per_variant[vname] = {
            "mse_per_seed": mses,
            "r2_per_seed": r2s,
            "mse_mean": float(np.mean(mses)),
            "mse_std": float(np.std(mses)),
            "r2_mean": float(np.mean(r2s)),
            "r2_std": float(np.std(r2s)),
            "max_raw_grad_norm": float(max_raw_gn),
            "max_clipped_grad_norm": float(max_clip_gn),
        }

    paired = summarize_paired(
        per_variant["baseline"]["mse_per_seed"],
        per_variant["interference"]["mse_per_seed"],
        alpha=alpha,
        n_resamples=bootstrap_resamples,
        bootstrap_seed=bootstrap_seed,
        n_comparisons=n_comparisons,
    )

    return {
        "id": regime_id,
        "label": spec["label"],
        "suite": suite_name,
        "task": task,
        "dim": dim,
        "seq_len": seq_len,
        "n_mark": n_mark,
        "freeze_attn": freeze_attn,
        "n_params": n_params,
        "seeds": list(seeds),
        "baseline": per_variant["baseline"],
        "interference": per_variant["interference"],
        "paired": paired,
        "non_finite_count": 0,
    }


def parse_regimes(regime_tokens, suite="all"):
    """Parse --regimes tokens (e.g. 'R0,R0_ADD') and validate against the selected suite."""
    if suite == "stress":
        allowed_specs = STRESS_REGIMES
    elif suite == "order-trend":
        allowed_specs = ORDER_TREND_REGIMES
    elif suite == "all":
        allowed_specs = STRESS_REGIMES + ORDER_TREND_REGIMES
    else:
        raise ValueError(f"Unknown suite: {suite!r}")

    if regime_tokens is None:
        return [spec["id"] for spec in allowed_specs]

    allowed_ids = {spec["id"] for spec in allowed_specs}
    requested = []
    seen = set()
    for token in regime_tokens:
        for part in str(token).split(","):
            rid = part.strip()
            if not rid:
                continue
            if rid not in allowed_ids:
                raise ValueError(
                    f"Unknown regime {rid!r} for suite {suite!r} "
                    f"(allowed: {[s['id'] for s in allowed_specs]})"
                )
            if rid in seen:
                raise ValueError(f"Duplicate regime ID is not allowed: {rid!r}")
            seen.add(rid)
            requested.append(rid)

    if not requested:
        raise ValueError("At least one regime ID must be specified with --regimes")
    # Preserve canonical suite ordering for deterministic output
    return [spec["id"] for spec in allowed_specs if spec["id"] in seen]


_MERGE_COMPAT_HYPERPARAM_KEYS = (
    "steps",
    "batch_size",
    "eval_n",
    "lr",
    "max_grad_norm",
    "seq_len",
    "alpha",
    "bootstrap_resamples",
    "bootstrap_seed",
    "weight_decay",
    "max_weight_norm",
    "warmup_steps",
)


def merge_ablation_reports(reports):
    """Merge partial sharded ablation reports with matching provenance and apply global FWER."""
    if not reports:
        raise ValueError("At least one partial report is required for merging")

    first = reports[0]
    ref_commit = first.get("git_commit") or (first.get("provenance") or {}).get("git_commit")
    if not isinstance(ref_commit, str) or not ref_commit.strip():
        raise ValueError("Shard report 0 is missing a valid 'git_commit'")
    ref_seeds = first.get("seeds")
    if not isinstance(ref_seeds, list) or not ref_seeds:
        raise ValueError("Shard report 0 is missing a valid 'seeds' list")
    ref_hp = first.get("hyperparams")
    if not isinstance(ref_hp, dict):
        raise ValueError("Shard report 0 is missing a valid 'hyperparams' dict")
    ref_versions = first.get("versions") or (first.get("provenance") or {}).get("versions")

    collected_by_id = {}
    suites_seen = set()
    total_non_finite = 0

    for idx, rep in enumerate(reports):
        if rep.get("status") != "ok":
            raise ValueError(f"Shard report {idx} has status={rep.get('status')!r} != 'ok'")
        nf = int(rep.get("non_finite_count", -1))
        if nf != 0:
            raise ValueError(f"Shard report {idx} has non_finite_count={nf} != 0")
        total_non_finite += nf

        schema_ver = rep.get("stats_schema_version")
        if schema_ver != STATS_SCHEMA_VERSION:
            raise ValueError(
                f"Shard report {idx} has stats_schema_version={schema_ver!r} "
                f"(expected {STATS_SCHEMA_VERSION})"
            )

        commit = rep.get("git_commit") or (rep.get("provenance") or {}).get("git_commit")
        if commit != ref_commit:
            raise ValueError(
                f"Provenance mismatch in shard {idx}: git_commit={commit!r} != {ref_commit!r}"
            )

        seeds = rep.get("seeds")
        if seeds != ref_seeds:
            raise ValueError(
                f"Provenance mismatch in shard {idx}: seeds={seeds!r} != {ref_seeds!r}"
            )

        hp = rep.get("hyperparams")
        if not isinstance(hp, dict):
            raise ValueError(f"Shard report {idx} is missing 'hyperparams'")
        for key in _MERGE_COMPAT_HYPERPARAM_KEYS:
            if hp.get(key) != ref_hp.get(key):
                raise ValueError(
                    f"Hyperparameter mismatch in shard {idx} for '{key}': "
                    f"{hp.get(key)!r} != {ref_hp.get(key)!r}"
                )

        regimes = rep.get("regimes")
        if not isinstance(regimes, list) or not regimes:
            raise ValueError(f"Shard report {idx} contains no regimes")
        for reg in regimes:
            rid = reg.get("id")
            if rid in collected_by_id:
                raise ValueError(f"Duplicate regime ID {rid!r} across shards")
            collected_by_id[rid] = json.loads(json.dumps(reg))
            suites_seen.add(reg.get("suite"))

    canonical_order = [s["id"] for s in STRESS_REGIMES] + [s["id"] for s in ORDER_TREND_REGIMES]
    ordered_regimes = [collected_by_id[rid] for rid in canonical_order if rid in collected_by_id]
    # Preserve any non-standard regime IDs deterministically if ever present
    extra_ids = sorted(set(collected_by_id.keys()) - set(canonical_order))
    for rid in extra_ids:
        ordered_regimes.append(collected_by_id[rid])

    n_comparisons = len(ordered_regimes)
    alpha = float(ref_hp.get("alpha", DEFAULT_ALPHA))
    alpha_adjusted = alpha / n_comparisons
    n_resamples = int(ref_hp.get("bootstrap_resamples", DEFAULT_BOOTSTRAP_RESAMPLES))
    bootstrap_seed = int(ref_hp.get("bootstrap_seed", DEFAULT_BOOTSTRAP_SEED))

    for reg in ordered_regimes:
        reg["paired"] = summarize_paired(
            reg["baseline"]["mse_per_seed"],
            reg["interference"]["mse_per_seed"],
            alpha=alpha,
            n_resamples=n_resamples,
            bootstrap_seed=bootstrap_seed,
            n_comparisons=n_comparisons,
        )

    apply_multiple_testing_corrections(
        ordered_regimes,
        alpha=alpha,
        n_resamples=n_resamples,
        bootstrap_seed=bootstrap_seed,
    )

    suites_out = {}
    stress_regs = [r for r in ordered_regimes if r.get("suite") == "stress"]
    order_regs = [r for r in ordered_regimes if r.get("suite") == "order-trend"]
    if stress_regs:
        suites_out["stress"] = stress_regs
    if order_regs:
        suites_out["order-trend"] = order_regs

    if stress_regs and order_regs:
        merged_suite = "all"
    elif stress_regs:
        merged_suite = "stress"
    elif order_regs:
        merged_suite = "order-trend"
    else:
        merged_suite = str(first.get("suite", "all"))

    merged_hp = dict(ref_hp)
    merged_hp["n_comparisons"] = n_comparisons
    merged_hp["alpha_adjusted"] = float(alpha_adjusted)

    return rsi_provenance.build_interference_report(
        status="ok",
        suite=merged_suite,
        seeds=ref_seeds,
        hyperparams=merged_hp,
        suites=suites_out,
        regimes=ordered_regimes,
        non_finite_count=total_non_finite,
        stats_schema_version=STATS_SCHEMA_VERSION,
        script_version=str(first.get("script_version", SCRIPT_VERSION)),
        git_commit=ref_commit,
        versions=ref_versions,
        jax_module=jax,
        numpy_module=np,
    )


def format_stress_regime(res):
    b = res["baseline"]
    i = res["interference"]
    p = res["paired"]
    ci_nom = p["ci_nominal"]
    ci_adj = p["ci_adjusted"]
    lines = [
        f"--- {res['label']} ---",
        (
            f"    (task={res['task']}, d={res['dim']}, markers={res['n_mark']}, "
            f"freeze_attn={res['freeze_attn']}, params={res['n_params']})"
        ),
        (
            f"    baseline    : test MSE = {b['mse_mean']:.4f} +/- {b['mse_std']:.4f}   "
            f"R^2 = {b['r2_mean']:.3f} +/- {b['r2_std']:.3f}"
        ),
        (
            f"    interference: test MSE = {i['mse_mean']:.4f} +/- {i['mse_std']:.4f}   "
            f"R^2 = {i['r2_mean']:.3f} +/- {i['r2_std']:.3f}"
        ),
        (
            f"    => paired delta (base - interf): {p['mean_delta']:+.4f} "
            f"({p['rel_reduction_pct']:+.1f}%) | "
            f"{ci_nom['level_pct']:.1f}% CI (nominal) [{ci_nom['low']:+.4f}, {ci_nom['high']:+.4f}] | "
            f"{ci_adj['level_pct']:.2f}% CI ({ci_adj['method']}) "
            f"[{ci_adj['low']:+.4f}, {ci_adj['high']:+.4f}] | "
            f"family_size={p['n_tests']} | "
            f"p_raw={p['p_value']:.4g} p_holm={p['p_value_holm']:.4g} p_bh={p['p_value_bh']:.4g} | "
            f"wins(interf/base/tie)={p['interference_wins']}/{p['baseline_wins']}/{p['ties']} | "
            f"bonf=[{p['verdict']}] holm=[{p['verdict_holm']}] bh=[{p['verdict_bh']}]"
        ),
        "",
    ]
    return "\n".join(lines)


def format_order_trend_table(results):
    if results:
        ci_nom_lvl = results[0]["paired"]["ci_nominal"]["level_pct"]
        ci_adj_lvl = results[0]["paired"]["ci_adjusted"]["level_pct"]
        ci_adj_method = results[0]["paired"]["ci_adjusted"]["method"]
        nom_hdr = f"{ci_nom_lvl:.1f}% nominal CI"
        adj_hdr = f"{ci_adj_lvl:.2f}% {ci_adj_method} CI"
    else:
        nom_hdr = "nominal CI"
        adj_hdr = "adjusted CI"

    header = (
        "order | baseline MSE       | interference MSE   | reduction | "
        f"paired delta ({nom_hdr})      | {adj_hdr:<22} | "
        "p_raw    | p_holm   | p_bh     | wins  | verdicts (bonf / holm / bh)"
    )
    sep = "-" * len(header)
    lines = [header, sep]
    for res in results:
        b = res["baseline"]
        i = res["interference"]
        p = res["paired"]
        ci_nom = p["ci_nominal"]
        ci_adj = p["ci_adjusted"]
        wins_str = f"{p['interference_wins']}/{p['n_seeds']}"
        verdict_str = f"bonf={p['verdict']} | holm={p['verdict_holm']} | bh={p['verdict_bh']}"
        delta_nom = f"{p['mean_delta']:+.4f} [{ci_nom['low']:+.4f}, {ci_nom['high']:+.4f}]"
        adj_ci_str = f"[{ci_adj['low']:+.4f}, {ci_adj['high']:+.4f}]"
        base_str = f"{b['mse_mean']:.4f} +/- {b['mse_std']:.4f}"
        interf_str = f"{i['mse_mean']:.4f} +/- {i['mse_std']:.4f}"
        lines.append(
            f"{res['id']:<5} | "
            f"{base_str:<18} | "
            f"{interf_str:<18} | "
            f"{p['rel_reduction_pct']:+8.1f}% | "
            f"{delta_nom:<33} | "
            f"{adj_ci_str:<22} | "
            f"{p['p_value']:<8.4g} | "
            f"{p['p_value_holm']:<8.4g} | "
            f"{p['p_value_bh']:<8.4g} | "
            f"{wins_str:<5} | "
            f"{verdict_str}"
        )
    lines.append("")
    return "\n".join(lines)


def build_arg_parser():
    ap = argparse.ArgumentParser(
        description="Param-matched paired ablation harness for the interference transformer."
    )
    ap.add_argument(
        "--suite",
        choices=("stress", "order-trend", "all"),
        default="stress",
        help="Benchmark suite to run (default: stress).",
    )
    ap.add_argument(
        "--regimes",
        type=str,
        nargs="+",
        default=None,
        help="Optional subset of regime IDs to run (e.g. 'R0,R0_ADD' or 'R0 R0_ADD').",
    )
    ap.add_argument(
        "--merge-reports",
        type=str,
        nargs="+",
        default=None,
        help=(
            "Merge partial JSON reports from sharded --regimes runs with matching provenance "
            "and apply global multiple-testing corrections across the combined family."
        ),
    )
    ap.add_argument("--steps", type=int, default=STEPS, help="Training steps per run.")
    ap.add_argument("--lr", type=float, default=LR, help="Adam learning rate.")
    ap.add_argument(
        "--max-grad-norm",
        type=float,
        default=DEFAULT_MAX_GRAD_NORM,
        help="Global L2 gradient clipping threshold (default: 1.0).",
    )
    seed_group = ap.add_mutually_exclusive_group()
    seed_group.add_argument(
        "--seeds",
        type=str,
        nargs="+",
        default=None,
        help="Explicit seeds (e.g. '0 1 2', '0,1,2', or '0..9'). Default: 0..9.",
    )
    seed_group.add_argument(
        "--num-seeds",
        type=int,
        default=None,
        help="Number of seeds 0..N-1 to run (mutually exclusive with --seeds).",
    )
    ap.add_argument(
        "--json-out",
        type=str,
        default=None,
        help="Optional path to write structured JSON report.",
    )
    ap.add_argument(
        "--text-out",
        type=str,
        default=None,
        help="Optional path to write human-readable text report.",
    )
    return ap


def _write_text(path_str, content):
    path = Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_json(path_str, payload):
    path = Path(path_str)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _format_full_report_text(
    suite_name, steps, lr, max_grad_norm, seeds, n_comparisons, suites_out
):
    alpha_adjusted = DEFAULT_ALPHA / n_comparisons
    lines = [
        "=" * 72,
        "PAIRED ABLATION HARNESS: interference term vs param-matched baseline",
        (
            f"suite={suite_name} | steps={steps} | lr={lr:g} | "
            f"max_grad_norm={max_grad_norm:g} | seeds={seeds} | "
            f"alpha={DEFAULT_ALPHA:g} (Bonferroni alpha/{n_comparisons}={alpha_adjusted:.4g})"
        ),
        "=" * 72,
        "",
    ]
    if "stress" in suites_out:
        lines.append("### SUITE: stress (MUL regimes + paired ADD controls) ###")
        lines.append("")
        for res in suites_out["stress"]:
            lines.append(format_stress_regime(res))
    if "order-trend" in suites_out:
        lines.append("### SUITE: order-trend (2-way, 3-way, 4-way MUL scaling) ###")
        lines.append("")
        lines.append(format_order_trend_table(suites_out["order-trend"]))
    lines.extend(
        [
            "=" * 72,
            "Read: 'interference BETTER' on MUL with 'TIE' on paired ADD control =",
            "      specific non-additivity gain rather than extra compute.",
            "=" * 72,
        ]
    )
    return "\n".join(lines)


def main(argv=None):
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    if args.merge_reports is not None:
        if args.regimes is not None:
            ap.error("--merge-reports cannot be combined with --regimes")
        partial_reports = []
        for path_str in args.merge_reports:
            p = Path(path_str)
            if not p.exists():
                ap.error(f"Partial report not found: {p}")
            try:
                partial_reports.append(json.loads(p.read_text(encoding="utf-8")))
            except json.JSONDecodeError as exc:
                ap.error(f"Invalid JSON in partial report {p}: {exc}")
        try:
            merged = merge_ablation_reports(partial_reports)
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            sys.exit(1)

        hp = merged["hyperparams"]
        text_report = _format_full_report_text(
            suite_name=merged["suite"],
            steps=hp["steps"],
            lr=hp["lr"],
            max_grad_norm=hp["max_grad_norm"],
            seeds=merged["seeds"],
            n_comparisons=hp["n_comparisons"],
            suites_out=merged["suites"],
        )
        print(text_report)
        if args.text_out:
            _write_text(args.text_out, text_report + "\n")
        if args.json_out:
            rsi_provenance.write_provenance_json(args.json_out, merged)
        return

    if args.steps < 1:
        ap.error("--steps must be >= 1")
    if args.lr <= 0.0 or not math.isfinite(args.lr):
        ap.error("--lr must be a finite positive number")
    if args.max_grad_norm <= 0.0 or not math.isfinite(args.max_grad_norm):
        ap.error("--max-grad-norm must be a finite positive number")

    try:
        seeds = parse_seeds(args.seeds, args.num_seeds)
        selected_ids = set(parse_regimes(args.regimes, suite=args.suite))
    except ValueError as exc:
        ap.error(str(exc))

    stress_specs = (
        [spec for spec in STRESS_REGIMES if spec["id"] in selected_ids]
        if args.suite in ("stress", "all")
        else []
    )
    order_specs = (
        [spec for spec in ORDER_TREND_REGIMES if spec["id"] in selected_ids]
        if args.suite in ("order-trend", "all")
        else []
    )

    n_comparisons = len(stress_specs) + len(order_specs)
    alpha_adjusted = DEFAULT_ALPHA / n_comparisons

    hyperparams = rsi_provenance.build_interference_hyperparams(
        steps=args.steps,
        batch_size=BATCH,
        eval_n=EVAL_N,
        lr=args.lr,
        max_grad_norm=args.max_grad_norm,
        seq_len=SEQ_LEN,
        alpha=DEFAULT_ALPHA,
        alpha_adjusted=alpha_adjusted,
        n_comparisons=n_comparisons,
        bootstrap_resamples=DEFAULT_BOOTSTRAP_RESAMPLES,
        bootstrap_seed=DEFAULT_BOOTSTRAP_SEED,
    )

    suites_out = {}
    all_regimes = []

    try:
        if stress_specs:
            stress_results = []
            for spec in stress_specs:
                res = _run_regime(
                    spec,
                    "stress",
                    seeds,
                    args.steps,
                    lr=args.lr,
                    max_grad_norm=args.max_grad_norm,
                    n_comparisons=n_comparisons,
                )
                stress_results.append(res)
                all_regimes.append(res)
            suites_out["stress"] = stress_results

        if order_specs:
            order_results = []
            for spec in order_specs:
                res = _run_regime(
                    spec,
                    "order-trend",
                    seeds,
                    args.steps,
                    lr=args.lr,
                    max_grad_norm=args.max_grad_norm,
                    n_comparisons=n_comparisons,
                )
                order_results.append(res)
                all_regimes.append(res)
            suites_out["order-trend"] = order_results

        apply_multiple_testing_corrections(all_regimes, alpha=DEFAULT_ALPHA)

    except NonFiniteError as exc:
        err_msg = f"ERROR: {exc}"
        print(err_msg, file=sys.stderr)
        if args.json_out:
            fail_envelope = rsi_provenance.build_interference_report(
                status="failed",
                suite=args.suite,
                seeds=seeds,
                hyperparams=hyperparams,
                suites=suites_out,
                regimes=all_regimes,
                non_finite_count=1,
                stats_schema_version=STATS_SCHEMA_VERSION,
                script_version=SCRIPT_VERSION,
                error=exc.to_dict(),
                jax_module=jax,
                numpy_module=np,
            )
            rsi_provenance.write_provenance_json(args.json_out, fail_envelope)
        if args.text_out:
            _write_text(args.text_out, err_msg + "\n")
        sys.exit(1)

    text_report = _format_full_report_text(
        suite_name=args.suite,
        steps=args.steps,
        lr=args.lr,
        max_grad_norm=args.max_grad_norm,
        seeds=seeds,
        n_comparisons=n_comparisons,
        suites_out=suites_out,
    )
    print(text_report)

    if args.text_out:
        _write_text(args.text_out, text_report + "\n")

    if args.json_out:
        report = rsi_provenance.build_interference_report(
            status="ok",
            suite=args.suite,
            seeds=seeds,
            hyperparams=hyperparams,
            suites=suites_out,
            regimes=all_regimes,
            non_finite_count=sum(r["non_finite_count"] for r in all_regimes),
            stats_schema_version=STATS_SCHEMA_VERSION,
            script_version=SCRIPT_VERSION,
            jax_module=jax,
            numpy_module=np,
        )
        rsi_provenance.write_provenance_json(args.json_out, report)


if __name__ == "__main__":
    main()
