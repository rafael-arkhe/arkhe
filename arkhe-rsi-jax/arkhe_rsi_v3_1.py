"""
ARKHE-RSI-v3.1 — Recursao de Interferencia com Adam, Modos e Visualizacao
============================================================================
Modos:
  sharp   : minimiza S(rho) -> estado puro   -> coerencia maxima (default)
  explore : maximiza S(rho) -> estado misto  -> exploracao do espaco de fases

Otimizadores:
  adam : Adam (beta1=0.9, beta2=0.999, eps=1e-8) + gradient clipping global
  sgd  : SGD com momentum (mu=0.9)             + gradient clipping global

Medicao honesta:
  A loss e o historico de metricas usam uma chave de ensemble FIXA, de modo que
  a evolucao reflete DINAMICA pura; o piso de ruido de amostragem e medido
  separadamente ao final (re-amostrando com o estado treinado).

Integracao Nostr:
  prepare_nostr_event(...) gera um evento kind:39000 com as metricas finais.

Uso:
  python arkhe_rsi_v3_1.py --mode sharp   --steps 100 --interactive
  python arkhe_rsi_v3_1.py --mode explore --steps 200 --no-plot --output ./results
  python arkhe_rsi_v3_1.py --mode sharp   --optimizer sgd --lr 0.3 --nostr --no-plot
============================================================================

Notas de implementacao (correcoes sobre o rascunho v3.1):
  - jax.tree_map / jax.tree_flatten removidos no JAX>=0.10 -> jax.tree_util.*
  - Adam opera sobre a TUPLA de parametros (grad via argnums), nunca sobre o
    RSIState inteiro (que incluiria I,J e quebraria a estrutura do pytree).
  - AdamState/SgdState sao NamedTuple => pytrees validos e jit-compativeis.
  - @dataclass removido (nao era importado); SGD de fato implementado.
  - Modo interativo troca para backend GUI se houver display; senao, degrada
    para figura estatica sem travar.
"""

import os
import sys
import json
import argparse
import datetime
import platform
import subprocess
from importlib import metadata as importlib_metadata
from functools import partial
from typing import NamedTuple, Any
import warnings

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import agi_params  # noqa: E402
import rsi_evidence
import rsi_provenance

warnings.filterwarnings("ignore", category=UserWarning, module="matplotlib")

import jax
import jax.numpy as jnp
from jax import vmap, random, jit, value_and_grad
import numpy as np

try:
    import matplotlib
    matplotlib.use("Agg")  # padrao headless-safe; trocado sob --interactive
    import matplotlib.pyplot as plt
    from matplotlib.widgets import Slider, Button
    _HAVE_MPL = True
except Exception as _e:  # pragma: no cover - ambiente sem matplotlib
    _HAVE_MPL = False
    _MPL_ERR = _e

# ==============================================================================
# CONFIGURACAO
# ==============================================================================
DEFAULT_DIM = 127
DEFAULT_ENSEMBLE_N = 64
DEFAULT_SEED = 42
DEFAULT_PERT = 0.5
DEFAULT_LR = 0.02
DEFAULT_STEPS = 80
DEFAULT_MODE = "sharp"
DEFAULT_OPTIMIZER = "adam"
DEFAULT_OUTPUT_DIR = "."
DEFAULT_CLIP_NORM = 10.0
DEFAULT_WEIGHT_DECAY = 1e-2
DEFAULT_MAX_WEIGHT_NORM = 25.0
DEFAULT_MAX_SPECTRAL_NORM = 2.5
DEFAULT_MAX_1D_RMS = 1.0
DEFAULT_WARMUP_STEPS = 5
DEFAULT_MAX_BACKTRACK_STEPS = 10
HIGH_DIM_SHARP_WARMUP_THRESHOLD = 64
HIGH_DIM_SHARP_MIN_WARMUP_STEPS = 10
STEP_BOUND_MARGIN = 1e-4
SCRIPT_VERSION = "RSI-v3.1"
FIXED_ENSEMBLE_KEY = random.PRNGKey(2024)  # chave fixa p/ compatibilidade de testes

# ==============================================================================
# ESTADO RSI (pytree registrado)
# ==============================================================================


class RSIState:
    __slots__ = ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim")

    def __init__(self, dim, key=None):
        if key is None:
            key = random.PRNGKey(DEFAULT_SEED)
        k_B, k_W1, k_W2, k_L, k_I, k_J = random.split(key, 6)
        self.B = random.normal(k_B, (dim, dim)) * 0.05
        self.W1 = random.normal(k_W1, (dim, dim)) * 0.1
        self.b1 = jnp.zeros(dim)
        self.W2 = random.normal(k_W2, (dim, dim)) * 0.1
        self.b2 = jnp.zeros(dim)
        self.Lambda = random.normal(k_L, (dim,)) * 0.1
        # CHAVES INDEPENDENTES -> I != J
        self.I = self.Lambda + random.normal(k_I, (dim,)) * DEFAULT_PERT
        self.J = self.Lambda + random.normal(k_J, (dim,)) * DEFAULT_PERT
        self.dim = dim

    def tree_flatten(self):
        children = (self.B, self.W1, self.b1, self.W2, self.b2,
                    self.Lambda, self.I, self.J)
        return children, {"dim": self.dim}

    @classmethod
    def tree_unflatten(cls, aux, children):
        obj = cls.__new__(cls)
        (obj.B, obj.W1, obj.b1, obj.W2, obj.b2,
         obj.Lambda, obj.I, obj.J) = children
        obj.dim = aux["dim"]
        return obj

    def replace(self, **kw):
        obj = RSIState.__new__(RSIState)
        obj.B = kw.get("B", self.B)
        obj.W1 = kw.get("W1", self.W1)
        obj.b1 = kw.get("b1", self.b1)
        obj.W2 = kw.get("W2", self.W2)
        obj.b2 = kw.get("b2", self.b2)
        obj.Lambda = kw.get("Lambda", self.Lambda)
        obj.I = kw.get("I", self.I)
        obj.J = kw.get("J", self.J)
        obj.dim = kw.get("dim", self.dim)
        return obj


jax.tree_util.register_pytree_node(
    RSIState, lambda s: s.tree_flatten(), RSIState.tree_unflatten)

# ==============================================================================
# OPERADORES / ENSEMBLE / MATRIZ DE DENSIDADE
# ==============================================================================


def R_operator(x, W1, b1, W2, b2):
    h = jnp.tanh(W1 @ x + b1)
    return jnp.tanh(W2 @ h + b2)


def membrane(I, J, B, W1, b1, W2, b2):
    BI, BJ = B @ I, B @ J
    return (R_operator(BI + BJ, W1, b1, W2, b2)
            - R_operator(BI, W1, b1, W2, b2)
            - R_operator(BJ, W1, b1, W2, b2))


def sample_pair(Lambda, key, pert=DEFAULT_PERT):
    k1, k2 = random.split(key)
    I = Lambda + random.normal(k1, Lambda.shape) * pert
    J = Lambda + random.normal(k2, Lambda.shape) * pert
    return I, J


def _normalized_membrane(Lambda, B, W1, b1, W2, b2, key, pert):
    I, J = sample_pair(Lambda, key, pert)
    M = membrane(I, J, B, W1, b1, W2, b2)
    return M / jnp.sqrt(jnp.dot(M, M) + 1e-10)


def _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key,
                               n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    """Constroi matriz U de forma (N, d) com linhas M_k / sqrt(||M_k||^2 + 1e-10)."""
    keys = random.split(key, n_samples)
    return vmap(lambda k: _normalized_membrane(Lambda, B, W1, b1, W2, b2, k, pert))(keys)


@partial(jit, static_argnames=("n_samples", "pert"))
def density_matrix(Lambda, B, W1, b1, W2, b2, key,
                   n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    rho = U.T @ U
    rho = (rho + rho.T) / 2
    return rho / (jnp.trace(rho) + 1e-10)


@partial(jit, static_argnames=("n_samples", "pert"))
def gram_matrix(Lambda, B, W1, b1, W2, b2, key,
                n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    """Matriz de Gram dual G = (U @ U.T) / (Tr(U @ U.T) + 1e-10) de forma (N, N)."""
    U = _normalized_membrane_batch(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    G = U @ U.T
    G = (G + G.T) / 2
    return G / (jnp.trace(G) + 1e-10)

# ==============================================================================
# METRICAS
# ==============================================================================


def von_neumann_entropy(rho):
    ev = jnp.linalg.eigvalsh(rho)
    mask = ev > 1e-12
    ev_safe = jnp.where(mask, ev, 1.0)
    return -jnp.sum(jnp.where(mask, ev_safe * jnp.log(ev_safe), 0.0))


def entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key,
                          n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    """Calcula S(rho) via matriz de Gram dual (N x N) quando N < dim."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        G = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
        return von_neumann_entropy(G)
    rho = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(rho)


def purity(rho):
    return jnp.trace(rho @ rho)


def fidelity(I, J):
    return jnp.abs(jnp.dot(I, J)) ** 2 / (jnp.dot(I, I) * jnp.dot(J, J) + 1e-10)


def visibility(M):
    M2 = M ** 2
    hi, lo = jnp.max(M2), jnp.min(M2)
    return (hi - lo) / (hi + lo + 1e-10)


def eigenvalue_ratio(rho):
    ev = jnp.sort(jnp.linalg.eigvalsh(rho))[::-1]
    return ev[0] / (ev[1] + 1e-10)


def effective_rank(rho):
    """Rank de participacao 1/Tr(rho^2) = 1/P (robusto, sem threshold)."""
    return 1.0 / (purity(rho) + 1e-10)

# ==============================================================================
# LOSS SOBRE A TUPLA DE PARAMETROS (grad estruturalmente consistente)
# ==============================================================================
# params = (B, W1, b1, W2, b2, Lambda)


def _entropy_from_params(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    return entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)


def _loss(params, key, n_samples, pert, sign):
    # sign=+1 -> minimiza S (sharp); sign=-1 -> minimiza -S == maximiza S (explore)
    return sign * _entropy_from_params(params, key, n_samples, pert)

# ==============================================================================
# OTIMIZADORES (NamedTuple => pytree valido e jit-compativel)
# ==============================================================================


class AdamState(NamedTuple):
    m: Any
    v: Any
    t: Any


class SgdState(NamedTuple):
    v: Any  # velocidade (momentum)


def adam_init(params):
    z = jax.tree_util.tree_map(jnp.zeros_like, params)
    return AdamState(m=z, v=jax.tree_util.tree_map(jnp.zeros_like, params),
                     t=jnp.asarray(0, dtype=jnp.int32))


def sgd_init(params):
    return SgdState(v=jax.tree_util.tree_map(jnp.zeros_like, params))


def _cap_param_norm(p, max_weight_norm, max_spectral_norm, max_1d_rms):
    """Aplica tetos de norma espectral/Frobenius em matrizes (>=2D) e RMS em vetores 1D."""
    if p.ndim >= 2:
        if max_spectral_norm is not None and max_spectral_norm > 0.0:
            sigma = jnp.linalg.svd(p, compute_uv=False)[0]
            scale = jnp.where(
                jnp.isfinite(sigma),
                jnp.minimum(1.0, max_spectral_norm / (sigma + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        if max_weight_norm is not None and max_weight_norm > 0.0:
            norm = jnp.linalg.norm(p)
            scale = jnp.where(
                jnp.isfinite(norm),
                jnp.minimum(1.0, max_weight_norm / (norm + 1e-10)),
                jnp.nan,
            )
            p = p * scale
        return p
    if p.ndim == 1 and max_1d_rms is not None and max_1d_rms > 0.0:
        rms = jnp.sqrt(jnp.mean(p * p))
        scale = jnp.where(
            jnp.isfinite(rms),
            jnp.minimum(1.0, max_1d_rms / (rms + 1e-10)),
            jnp.nan,
        )
        return p * scale
    return p


@partial(
    jit,
    static_argnames=("beta1", "beta2", "eps", "max_weight_norm", "max_spectral_norm", "max_1d_rms"),
)
def adam_update(
    params,
    grads,
    st,
    lr,
    beta1=0.9,
    beta2=0.999,
    eps=1e-8,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """AdamW com weight decay desacoplado e tetos de norma espectral, Frobenius e RMS 1D."""
    t = st.t + 1
    new_m = jax.tree_util.tree_map(lambda m, g: beta1 * m + (1 - beta1) * g, st.m, grads)
    new_v = jax.tree_util.tree_map(lambda v, g: beta2 * v + (1 - beta2) * g * g, st.v, grads)
    bc1 = 1 - beta1**t
    bc2 = 1 - beta2**t

    def _step_param(p, m, v):
        decay = lr * weight_decay * p
        p_new = p - decay - lr * (m / bc1) / (jnp.sqrt(v / bc2) + eps)
        return _cap_param_norm(p_new, max_weight_norm, max_spectral_norm, max_1d_rms)

    new_params = jax.tree_util.tree_map(_step_param, params, new_m, new_v)
    return new_params, AdamState(m=new_m, v=new_v, t=t)


@partial(jit, static_argnames=("mu", "max_weight_norm", "max_spectral_norm", "max_1d_rms"))
def sgd_update(
    params,
    grads,
    st,
    lr,
    mu=0.9,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
):
    """SGD com momentum, decay L2 e tetos de norma espectral, Frobenius e RMS 1D."""
    eff_grads = jax.tree_util.tree_map(lambda p, g: g + weight_decay * p, params, grads)
    new_v = jax.tree_util.tree_map(lambda v, g: mu * v - lr * g, st.v, eff_grads)
    new_params = jax.tree_util.tree_map(
        lambda p, v: _cap_param_norm(p + v, max_weight_norm, max_spectral_norm, max_1d_rms),
        params,
        new_v,
    )
    return new_params, SgdState(v=new_v)


def _all_finite(pytree):
    """Retorna True se todos os elementos de todas as folhas forem finitos."""
    return all(bool(jnp.all(jnp.isfinite(x))) for x in jax.tree_util.tree_leaves(pytree))


def _global_norm(grads):
    leaves = jax.tree_util.tree_leaves(grads)
    return jnp.sqrt(sum(jnp.sum(g * g) for g in leaves))


def _clip(grads, clip_norm):
    gnorm = _global_norm(grads)
    coeff = jnp.minimum(1.0, clip_norm / (gnorm + 1e-10))
    return jax.tree_util.tree_map(lambda g: g * coeff, grads), gnorm


def _scheduled_step_lr(lr, step, warmup_steps, mode, dim):
    """Cronograma de learning rate com warmup gradual para sharp em alta dimensao."""
    if warmup_steps <= 0:
        return lr
    eff_warmup = warmup_steps
    if mode == "sharp" and dim >= HIGH_DIM_SHARP_WARMUP_THRESHOLD:
        eff_warmup = max(warmup_steps, HIGH_DIM_SHARP_MIN_WARMUP_STEPS)
    if step >= eff_warmup:
        return lr
    frac = (step + 1) / eff_warmup
    if mode == "sharp":
        return lr * (frac * frac)
    return lr * frac


def _eval_ensemble_entropy_and_purity(
    Lambda, B, W1, b1, W2, b2, key, n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT
):
    """Avalia S(rho) e P=Tr(rho^2) em uma unica passagem (Gram dual quando N < dim)."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        mat = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    else:
        mat = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(mat), purity(mat)


# ==============================================================================
# TREINO
# ==============================================================================


def train(
    state,
    key,
    steps=DEFAULT_STEPS,
    lr=DEFAULT_LR,
    mode=DEFAULT_MODE,
    optimizer=DEFAULT_OPTIMIZER,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    clip_norm=DEFAULT_CLIP_NORM,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
    warmup_steps=DEFAULT_WARMUP_STEPS,
    eval_key=None,
    max_backtrack_steps=DEFAULT_MAX_BACKTRACK_STEPS,
):
    """Treina minimizando (sharp) ou maximizando (explore) S(rho)."""
    sign = 1.0 if mode == "sharp" else -1.0
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    if eval_key is None:
        key, eval_key = random.split(key)

    if optimizer == "adam":
        opt_state, opt_update = adam_init(params), adam_update
    else:
        opt_state, opt_update = sgd_init(params), sgd_update

    hist = {
        k: []
        for k in (
            "S",
            "P",
            "V",
            "F",
            "lambda_ratio",
            "eff_rank",
            "loss",
            "global_norm",
            "weight_norm",
            "states",
        )
    }
    hist["aborted"] = False
    hist["abort_reason"] = None

    max_purity_delta = agi_params.PERTURBATION_TOLERANCE - STEP_BOUND_MARGIN
    max_loss_delta = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN

    for step in range(steps):
        key, k_loss, k_pair = random.split(key, 3)
        loss, grads = value_and_grad(_loss)(params, k_loss, n_samples, pert, sign)

        if not bool(jnp.isfinite(loss)):
            hist["aborted"] = True
            hist["abort_reason"] = f"non-finite loss at step {step}"
            print(f"    [!] Abortando treino: {hist['abort_reason']}")
            break
        if not _all_finite(grads):
            hist["aborted"] = True
            hist["abort_reason"] = f"non-finite grads at step {step}"
            print(f"    [!] Abortando treino: {hist['abort_reason']}")
            break

        grads, gnorm = _clip(grads, clip_norm)
        step_lr = _scheduled_step_lr(lr, step, warmup_steps, mode, state.dim)
        prev_P = hist["P"][-1] if hist["P"] else None
        prev_loss = hist["loss"][-1] if hist["loss"] else None

        cand_lr = step_lr
        accepted = False
        aborted_step = False
        cand_params = params
        cand_opt_state = opt_state
        S_val = None
        eval_loss = None

        for _ in range(max_backtrack_steps + 1):
            cand_params, cand_opt_state = opt_update(
                params,
                grads,
                opt_state,
                cand_lr,
                weight_decay=weight_decay,
                max_weight_norm=max_weight_norm,
                max_spectral_norm=max_spectral_norm,
                max_1d_rms=max_1d_rms,
            )

            if not _all_finite(cand_params):
                hist["aborted"] = True
                hist["abort_reason"] = f"non-finite params at step {step}"
                print(f"    [!] Abortando treino: {hist['abort_reason']}")
                aborted_step = True
                break

            B, W1, b1, W2, b2, Lambda = cand_params
            # metricas com chave held-out fixa -> dinamica pura sem vazamento
            S_val, P_val = _eval_ensemble_entropy_and_purity(
                Lambda, B, W1, b1, W2, b2, eval_key, n_samples, pert
            )
            if not (bool(jnp.isfinite(S_val)) and bool(jnp.isfinite(P_val))):
                hist["aborted"] = True
                hist["abort_reason"] = f"non-finite S at step {step}"
                print(f"    [!] Abortando treino: {hist['abort_reason']}")
                aborted_step = True
                break

            eval_loss = sign * float(S_val)
            if prev_P is None:
                accepted = True
                break

            purity_ok = abs(float(P_val) - prev_P) <= max_purity_delta
            loss_ok = (eval_loss - prev_loss) <= max_loss_delta
            if purity_ok and loss_ok:
                accepted = True
                break

            cand_lr *= 0.5

        if aborted_step:
            break

        if not accepted:
            cand_params, cand_opt_state = params, opt_state
            S_val = hist["S"][-1]
            eval_loss = prev_loss

        params, opt_state = cand_params, cand_opt_state
        B, W1, b1, W2, b2, Lambda = params
        newI, newJ = sample_pair(Lambda, k_pair, pert)
        st = state.replace(B=B, W1=W1, b1=b1, W2=W2, b2=b2, Lambda=Lambda, I=newI, J=newJ)

        rho = density_matrix(Lambda, B, W1, b1, W2, b2, eval_key, n_samples, pert)
        M = membrane(newI, newJ, B, W1, b1, W2, b2)
        hist["S"].append(float(S_val))
        hist["P"].append(float(purity(rho)))
        hist["V"].append(float(visibility(M)))
        hist["F"].append(float(fidelity(newI, newJ)))
        hist["lambda_ratio"].append(float(eigenvalue_ratio(rho)))
        hist["eff_rank"].append(float(effective_rank(rho)))
        hist["loss"].append(float(eval_loss))
        hist["global_norm"].append(float(gnorm))
        weight_norm = float(jnp.sqrt(jnp.sum(B * B) + jnp.sum(W1 * W1) + jnp.sum(W2 * W2)))
        hist["weight_norm"].append(weight_norm)
        hist["states"].append(st)

    if len(hist["states"]) == 0:
        hist["states"].append(state)

    return hist

# ==============================================================================
# VISUALIZACAO
# ==============================================================================


def _spiral_xy(M):
    theta = jnp.linspace(0, 4 * jnp.pi, 500)
    r = jnp.linspace(0.1, 5, 500)
    amp = 1 + 0.3 * jnp.sin(theta * 3 + jnp.linalg.norm(M[:2]) * theta)
    return r * jnp.cos(theta) * amp, r * jnp.sin(theta) * amp


def _spiral_M(st, n_samples, pert):
    return membrane(st.I, st.J, st.B, st.W1, st.b1, st.W2, st.b2)


def plot_static(hist, out_path, n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT):
    steps = len(hist["S"])
    if steps == 0:
        print("    [!] Sem dados de metricas para gerar figura estatica.")
        return
    fig, ax = plt.subplots(2, 2, figsize=(14, 12))
    x, y = _spiral_xy(_spiral_M(hist["states"][-1], n_samples, pert))
    ax[0, 0].plot(x, y, lw=0.8, color="#00d4ff")
    ax[0, 0].set_title("Arkhe Spiral (final)"); ax[0, 0].axis("off")
    ax[0, 0].set_aspect("equal")

    ax[0, 1].plot(hist["S"], "o-", color="#ff6b6b", ms=3)
    ax[0, 1].set_title("Entropia S(rho)"); ax[0, 1].grid(True, alpha=0.3)
    ax[0, 1].set_xlabel("passo"); ax[0, 1].set_ylabel("S(rho)")

    ax[1, 0].plot(hist["P"], "o-", color="#4ecdc4", ms=3, label="P")
    ax[1, 0].plot(hist["V"], "s-", color="#ffe66d", ms=3, label="V")
    ax[1, 0].set_title("Pureza P e Visibilidade V"); ax[1, 0].legend()
    ax[1, 0].grid(True, alpha=0.3); ax[1, 0].set_xlabel("passo")

    sc = ax[1, 1].scatter(hist["F"], hist["S"], c=range(steps),
                          cmap="viridis", s=40)
    ax[1, 1].set_title("Fidelidade vs Entropia")
    ax[1, 1].set_xlabel("Fidelidade |<I|J>|^2"); ax[1, 1].set_ylabel("S(rho)")
    ax[1, 1].grid(True, alpha=0.3); fig.colorbar(sc, ax=ax[1, 1], label="passo")

    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
    plt.close(fig)
    print(f"    figura salva em {out_path}")


def _try_gui_backend():
    """Tenta um backend interativo; retorna True se conseguiu."""
    for backend in ("QtAgg", "Qt5Agg", "TkAgg"):
        try:
            matplotlib.use(backend, force=True)
            import matplotlib.pyplot as _p  # re-bind
            globals()["plt"] = _p
            return True
        except Exception:
            continue
    return False


def interactive_plot(hist, out_path=None, n_samples=DEFAULT_ENSEMBLE_N,
                     pert=DEFAULT_PERT):
    steps = len(hist["S"])
    if steps == 0:
        print("Sem dados para visualizar."); return
    if not _try_gui_backend():
        print("    [!] Nenhum backend GUI disponivel (headless); "
              "gerando figura estatica em vez da interativa.")
        if out_path:
            plot_static(hist, out_path, n_samples, pert)
        return

    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    plt.subplots_adjust(left=0.08, bottom=0.25, right=0.95, top=0.93)
    ax_sp, ax_S, ax_P, ax_sc = axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]

    ax_slider = plt.axes([0.15, 0.10, 0.65, 0.03])
    slider = Slider(ax_slider, "Passo", 0, steps - 1, valinit=steps - 1,
                    valfmt="%d", valstep=1)

    ax_S.plot(range(steps), hist["S"], "-", color="#ff6b6b", lw=1.5)
    ax_S.set_title("Entropia S(rho)"); ax_S.grid(True, alpha=0.3)
    ax_P.plot(range(steps), hist["P"], "-", color="#4ecdc4", lw=1.5, label="P")
    ax_P.plot(range(steps), hist["V"], "-", color="#ffe66d", lw=1.5, label="V")
    ax_P.set_title("Pureza / Visibilidade"); ax_P.legend(); ax_P.grid(True, alpha=0.3)
    sc = ax_sc.scatter(hist["F"], hist["S"], c=range(steps), cmap="viridis", s=40)
    ax_sc.set_title("Fidelidade vs Entropia"); ax_sc.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax_sc, label="passo")

    vS = ax_S.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    vP = ax_P.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    dS, = ax_S.plot([steps - 1], [hist["S"][-1]], "ro", ms=8)
    dP, = ax_P.plot([steps - 1], [hist["P"][-1]], "ro", ms=8)

    x, y = _spiral_xy(_spiral_M(hist["states"][-1], n_samples, pert))
    sp_line, = ax_sp.plot(x, y, lw=0.8, color="#00d4ff")
    ax_sp.set_title(f"Arkhe Spiral — S={hist['S'][-1]:.4f}")
    ax_sp.set_aspect("equal"); ax_sp.axis("off")

    def update(_):
        i = int(slider.val)
        xx, yy = _spiral_xy(_spiral_M(hist["states"][i], n_samples, pert))
        sp_line.set_data(xx, yy)
        ax_sp.set_title(f"Arkhe Spiral — S={hist['S'][i]:.4f}")
        dS.set_data([i], [hist["S"][i]]); dP.set_data([i], [hist["P"][i]])
        vS.set_xdata([i]); vP.set_xdata([i])
        sizes = np.full(steps, 30); sizes[i] = 140
        sc.set_sizes(sizes)
        fig.canvas.draw_idle()

    slider.on_changed(update)
    ax_reset = plt.axes([0.85, 0.05, 0.08, 0.04])
    btn = Button(ax_reset, "Reset")
    btn.on_clicked(lambda _e: slider.set_val(steps - 1))
    if out_path:
        plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
        print(f"    figura salva em {out_path}")
    plt.show()

# ==============================================================================
# EVENTO NOSTR (kind 39000) — apenas montagem local; NAO publica nada
# ==============================================================================


def prepare_nostr_event(state, key, n_samples=DEFAULT_ENSEMBLE_N,
                        pert=DEFAULT_PERT, mode="trained",
                        accumulator_hash=None, delta_bundle_digest=None,
                        bundle_header_digest=None, private_key_hex=None,
                        created_at=None, tags=None):
    rho = density_matrix(state.Lambda, state.B, state.W1, state.b1,
                         state.W2, state.b2, key, n_samples, pert)
    M = membrane(state.I, state.J, state.B, state.W1, state.b1, state.W2, state.b2)
    s_val = float(von_neumann_entropy(rho))
    p_val = float(purity(rho))
    v_val = float(visibility(M))
    lr_val = float(eigenvalue_ratio(rho))
    er_val = float(effective_rank(rho))
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    ts_iso = now_dt.isoformat().replace("+00:00", "Z")
    ts_unix = int(now_dt.timestamp()) if created_at is None else int(created_at)
    header_digest = bundle_header_digest or rsi_evidence.ZERO_DIGEST_HEX
    state_digest = rsi_evidence.compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=int(state.dim),
        effective_rank=er_val,
        lambda_ratio=lr_val,
        mode=mode,
        purity=p_val,
        s_measure=s_val,
        timestamp=ts_iso,
        version=SCRIPT_VERSION,
        visibility=v_val,
    )
    content = {
        "bundle_header_digest": header_digest,
        "s_measure": s_val,
        "purity": p_val,
        "visibility": v_val,
        "lambda_ratio": lr_val,
        "effective_rank": er_val,
        "timestamp": ts_iso,
        "version": SCRIPT_VERSION,
        "dim": int(state.dim),
        "mode": mode,
        "schema_version": rsi_evidence.SCHEMA_VERSION,
        "state_digest": state_digest,
    }
    if accumulator_hash is not None:
        content["accumulator_hash"] = accumulator_hash
    if delta_bundle_digest is not None:
        content["delta_bundle_digest"] = delta_bundle_digest
    privkey = (
        private_key_hex
        or os.environ.get("ARKHE_NOSTR_PRIVKEY_HEX")
        or rsi_evidence.generate_nostr_private_key_hex()
    )
    event_tags = (
        tags
        if tags is not None
        else [["d", f"arkhe-rsi:{SCRIPT_VERSION}:{mode}"], ["schema", rsi_evidence.SCHEMA_VERSION]]
    )
    return rsi_evidence.sign_nostr_event(
        content,
        privkey,
        created_at=ts_unix,
        kind=rsi_evidence.NOSTR_KIND_RSI_EVIDENCE,
        tags=event_tags,
    )

# ==============================================================================
# PROVENIENCIA / METADADOS SIDECAR
# ==============================================================================


def _get_git_commit(repo_dir=None):
    return rsi_provenance.get_git_commit(repo_dir)


def build_metadata(args):
    hyperparams = rsi_provenance.build_training_hyperparams(
        seed=int(args.seed),
        dim=int(args.dim),
        n_samples=int(args.ensemble),
        pert=float(DEFAULT_PERT),
        steps=int(args.steps),
        lr=float(args.lr),
        mode=args.mode,
        optimizer=args.optimizer,
        clip_norm=float(DEFAULT_CLIP_NORM),
        eig_jitter=0.0,
        train_key_mode="stochastic",
        weight_decay=float(getattr(args, "weight_decay", DEFAULT_WEIGHT_DECAY)),
        max_weight_norm=float(
            getattr(args, "max_weight_norm", DEFAULT_MAX_WEIGHT_NORM)
        ),
        warmup_steps=int(getattr(args, "warmup_steps", DEFAULT_WARMUP_STEPS)),
    )
    return rsi_provenance.build_training_metadata(
        script_version=SCRIPT_VERSION,
        hyperparams=hyperparams,
        git_commit=_get_git_commit(),
        jax_module=jax,
        numpy_module=np,
    )


def write_metadata_sidecar(state_path, metadata):
    stem, _ = os.path.splitext(state_path)
    meta_path = f"{stem}_metadata.json"
    return str(rsi_provenance.write_provenance_json(meta_path, metadata))


# ==============================================================================
# MAIN
# ==============================================================================


def main():
    p = argparse.ArgumentParser(description="ARKHE-RSI-v3.1")
    p.add_argument("--mode", default=DEFAULT_MODE, choices=["sharp", "explore"])
    p.add_argument("--steps", type=int, default=DEFAULT_STEPS)
    p.add_argument("--lr", type=float, default=DEFAULT_LR)
    p.add_argument("--optimizer", default=DEFAULT_OPTIMIZER, choices=["adam", "sgd"])
    p.add_argument("--ensemble", type=int, default=DEFAULT_ENSEMBLE_N)
    p.add_argument("--dim", type=int, default=DEFAULT_DIM)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--weight-decay", type=float, default=DEFAULT_WEIGHT_DECAY)
    p.add_argument("--max-weight-norm", type=float, default=DEFAULT_MAX_WEIGHT_NORM)
    p.add_argument("--max-spectral-norm", type=float, default=DEFAULT_MAX_SPECTRAL_NORM)
    p.add_argument("--max-1d-rms", type=float, default=DEFAULT_MAX_1D_RMS)
    p.add_argument("--warmup-steps", type=int, default=DEFAULT_WARMUP_STEPS)
    p.add_argument("--output", default=DEFAULT_OUTPUT_DIR)
    p.add_argument("--interactive", action="store_true")
    p.add_argument("--no-plot", action="store_true")
    p.add_argument("--nostr", action="store_true")
    p.add_argument("--nostr-privkey-env", default="ARKHE_NOSTR_PRIVKEY_HEX",
                   help="variavel de ambiente contendo chave privada secp256k1 (hex, nunca registrada)")
    p.add_argument("--nostr-privkey-file", default=None,
                   help="caminho para arquivo contendo chave privada secp256k1 (hex, nunca registrada)")
    p.add_argument("--evidence-out", default=None,
                   help="caminho para gravar bundle canonico de evidencias step-delta (JSON)")
    args = p.parse_args()

    os.makedirs(args.output, exist_ok=True)
    print("=" * 70)
    print(
        f"ARKHE-RSI-v3.1 — modo={args.mode}  opt={args.optimizer}  "
        f"dim={args.dim}  N={args.ensemble}"
    )
    print("=" * 70)

    root_key = random.PRNGKey(args.seed)
    k_init, k_train, k_eval, k_noise, k_nostr = random.split(root_key, 5)
    state = RSIState(args.dim, k_init)

    print(
        f"\n[1] Treinando ({args.mode}, {args.steps} passos, lr={args.lr}, "
        f"wd={args.weight_decay}, max_norm={args.max_weight_norm}, "
        f"max_spec={args.max_spectral_norm}, max_1d_rms={args.max_1d_rms}, "
        f"warmup={args.warmup_steps})..."
    )
    hist = train(
        state,
        k_train,
        steps=args.steps,
        lr=args.lr,
        mode=args.mode,
        optimizer=args.optimizer,
        n_samples=args.ensemble,
        weight_decay=args.weight_decay,
        max_weight_norm=args.max_weight_norm,
        max_spectral_norm=args.max_spectral_norm,
        max_1d_rms=args.max_1d_rms,
        warmup_steps=args.warmup_steps,
        eval_key=k_eval,
    )
    if hist["aborted"]:
        print(f"    [!] Treino abortado: {hist['abort_reason']}")
    if len(hist["S"]) > 0:
        S0, Sf = hist["S"][0], hist["S"][-1]
        print(f"    S(rho): {S0:.4f} -> {Sf:.4f}   (delta {Sf - S0:+.4f})")
        print(f"    P:      {hist['P'][0]:.4f} -> {hist['P'][-1]:.4f}")
        print(f"    V:      {hist['V'][0]:.4f} -> {hist['V'][-1]:.4f}")
        print(f"    eff_rank: {hist['eff_rank'][0]:.2f} -> {hist['eff_rank'][-1]:.2f}")
    else:
        S0 = Sf = None
        print("    [!] Nenhum passo valido registrado; preservando estado inicial.")

    # piso de ruido nos parametros treinados
    final = hist["states"][-1]
    noise = []
    noise_key = k_noise
    for _ in range(20):
        noise_key, k = random.split(noise_key)
        noise.append(float(entropy_from_ensemble(
            final.Lambda, final.B, final.W1, final.b1,
            final.W2, final.b2, k, args.ensemble)))
    nstd = float(jnp.std(jnp.array(noise)))
    print(f"\n[2] Piso de ruido (params treinados): std(S) = {nstd:.4f}")
    if S0 is not None and Sf is not None:
        dom = abs(Sf - S0) > 3 * nstd
        print(f"    => delta S {'DOMINA' if dom else 'e comparavel a'} "
              f"o ruido (3*std = {3 * nstd:.4f})")

    nostr_privkey = os.environ.get(args.nostr_privkey_env)
    if not nostr_privkey and args.nostr_privkey_file:
        with open(args.nostr_privkey_file, "r", encoding="utf-8") as fh:
            nostr_privkey = fh.read().strip()
    if (args.nostr or args.evidence_out) and not nostr_privkey:
        nostr_privkey = rsi_evidence.generate_nostr_private_key_hex()

    nostr_ev = None
    if args.nostr or args.evidence_out:
        nostr_ev = prepare_nostr_event(
            final,
            k_nostr,
            args.ensemble,
            mode=args.mode,
            private_key_hex=nostr_privkey,
        )

    if args.evidence_out:
        bundle = rsi_evidence.build_evidence_bundle(
            initial_state=state,
            hist=hist,
            script_version=SCRIPT_VERSION,
            mode=args.mode,
            optimizer=args.optimizer,
            dim=args.dim,
            n_samples=args.ensemble,
            seed=args.seed,
            nostr_event=nostr_ev,
            nostr_private_key_hex=nostr_privkey,
        )
        ev_path = rsi_evidence.write_evidence_bundle(args.evidence_out, bundle)
        nostr_ev = bundle["nostr_event"]
        print(f"\n[3b] Evidencia canonica step-delta salva em {ev_path}")
        print(f"     final_accumulator_hash = {bundle['final_accumulator_hash']}")

    if args.nostr:
        c = rsi_evidence.parse_nostr_content(nostr_ev)
        print("\n[3] Evento Nostr (kind 39000, NIP-01/BIP-340) [montado localmente, NAO publicado]:")
        for kk in ("s_measure", "purity", "visibility", "lambda_ratio",
                   "effective_rank"):
            print(f"    {kk:14s}= {c[kk]:.6f}")
        print(f"    state_digest  = {c['state_digest']}")
        print(f"    timestamp     = {c['timestamp']}")
        print(f"    pubkey        = {nostr_ev['pubkey']}")
        print(f"    event_id      = {nostr_ev['id']}")

    if not args.no_plot:
        out_png = os.path.join(args.output, f"arkhe_rsi_v3_1_{args.mode}.png")
        if not _HAVE_MPL:
            print(f"\n[4] matplotlib indisponivel ({_MPL_ERR!r}); pulando a figura.")
        elif args.interactive:
            print("\n[4] Visualizacao interativa...")
            interactive_plot(hist, out_png, args.ensemble)
        else:
            print("\n[4] Figura estatica...")
            plot_static(hist, out_png, args.ensemble)

    state_path = os.path.join(args.output,
                              f"arkhe_rsi_v3_1_{args.mode}_state.npz")
    np.savez(state_path, B=np.asarray(final.B), W1=np.asarray(final.W1),
             b1=np.asarray(final.b1), W2=np.asarray(final.W2),
             b2=np.asarray(final.b2), Lambda=np.asarray(final.Lambda),
             I=np.asarray(final.I), J=np.asarray(final.J), dim=final.dim)
    meta_path = write_metadata_sidecar(state_path, build_metadata(args))
    print(f"\n[5] Estado final salvo em {state_path}")
    print(f"    Metadados salvos em {meta_path}")
    print("\n" + "=" * 70)
    print("ARKHE-RSI-v3.1 — COMPLETO")
    print("=" * 70)


if __name__ == "__main__":
    main()
