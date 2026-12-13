"""
ARKHE-RSI-v3.3 — Recursao de Interferencia com Ensemble
============================================================================
Aprimoramentos sobre v3.1 (as tres melhorias acordadas):
  1. --eig-jitter EPS : rho <- (1-eps)*rho + eps*I/dim antes de eigvalsh,
     estabilizando o gradiente perto de autovalores degenerados (0 = off).
  2. Modo "explore" : MAXIMIZA o rank efetivo (1/Tr rho^2). Implementado como
     MINIMIZAR a pureza Tr(rho^2) -- objetivo suave e estavel, matematicamente
     equivalente a maximizar 1/P, mas sem o 1/P^2 explosivo no gradiente.
     (Modo "sharp" continua minimizando S(rho) -> estado puro.)
  3. Visualizacao interativa : todas as espirais sao PRE-COMPUTADAS em arrays
     NumPy; o callback do slider so faz set_data/set_sizes -- zero JAX no GUI.

Otimizadores: adam (default) e sgd-momentum, ambos com gradient clipping global.
Medicao honesta: a chave de ensemble do treino e controlada por --train-key-mode
(stochastic = subchave nova por passo, default em sharp; fixed = chave fixa de
treino disjunta de eval_key para estabilidade, default em explore). As metricas
de trajetoria sempre avaliam density_matrix em uma eval_key held-out derivada de
--seed que nunca se sobrepoe ao calculo de gradiente; inicializacao, piso de
ruido e evento Nostr recebem subchaves independentes.

Uso:
  python arkhe_rsi_v3_3.py --mode sharp   --steps 80  --eig-jitter 1e-6
  python arkhe_rsi_v3_3.py --mode explore --steps 150 --optimizer adam
  python arkhe_rsi_v3_3.py --mode sharp   --steps 60  --interactive
============================================================================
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
DEFAULT_EIG_JITTER = 0.0
SCRIPT_VERSION = "RSI-v3.3"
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
        self.I = self.Lambda + random.normal(k_I, (dim,)) * DEFAULT_PERT  # I != J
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
        for f in ("B", "W1", "b1", "W2", "b2", "Lambda", "I", "J", "dim"):
            setattr(obj, f, kw.get(f, getattr(self, f)))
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


def von_neumann_entropy(rho, eig_jitter=0.0):
    """S(rho) = -Tr(rho log rho) usando padrao double-where do JAX.

    eig_jitter>0 (depreciado, default=0.0): mantido por compatibilidade.
    """
    if eig_jitter > 0.0:
        d = rho.shape[0]
        rho = (1.0 - eig_jitter) * rho + eig_jitter * jnp.eye(d) / d
    ev = jnp.linalg.eigvalsh(rho)
    mask = ev > 1e-12
    ev_safe = jnp.where(mask, ev, 1.0)
    return -jnp.sum(jnp.where(mask, ev_safe * jnp.log(ev_safe), 0.0))


def entropy_from_ensemble(Lambda, B, W1, b1, W2, b2, key,
                          n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT,
                          eig_jitter=DEFAULT_EIG_JITTER):
    """Calcula S(rho) via matriz de Gram dual (N x N) quando N < dim."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        G = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
        return von_neumann_entropy(G, eig_jitter)
    rho = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(rho, eig_jitter)


def purity(rho):
    return jnp.trace(rho @ rho)


def effective_rank(rho):
    """Rank de participacao 1/Tr(rho^2) — sem threshold, robusto."""
    return 1.0 / (purity(rho) + 1e-10)


def fidelity(I, J):
    return jnp.abs(jnp.dot(I, J)) ** 2 / (jnp.dot(I, I) * jnp.dot(J, J) + 1e-10)


def visibility(M):
    M2 = M ** 2
    hi, lo = jnp.max(M2), jnp.min(M2)
    return (hi - lo) / (hi + lo + 1e-10)

# ==============================================================================
# LOSS SOBRE A TUPLA DE PARAMETROS
# ==============================================================================
# params = (B, W1, b1, W2, b2, Lambda)


def _rho_from_params(params, key, n_samples, pert):
    B, W1, b1, W2, b2, Lambda = params
    return density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)


def _loss(params, key, n_samples, pert, mode, eig_jitter):
    if mode == "sharp":
        B, W1, b1, W2, b2, Lambda = params
        return entropy_from_ensemble(
            Lambda, B, W1, b1, W2, b2, key, n_samples, pert, eig_jitter)
    # explore: minimizar pureza == maximizar rank efetivo (1/P). Suave/estavel.
    rho = _rho_from_params(params, key, n_samples, pert)
    return purity(rho)

# ==============================================================================
# OTIMIZADORES (NamedTuple => pytrees validos, jit-compativeis)
# ==============================================================================


class AdamState(NamedTuple):
    m: Any
    v: Any
    t: Any


class SgdState(NamedTuple):
    v: Any


def adam_init(params):
    z = lambda: jax.tree_util.tree_map(jnp.zeros_like, params)
    return AdamState(m=z(), v=z(), t=jnp.asarray(0, jnp.int32))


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
    m = jax.tree_util.tree_map(lambda m, g: beta1 * m + (1 - beta1) * g, st.m, grads)
    v = jax.tree_util.tree_map(lambda v, g: beta2 * v + (1 - beta2) * g * g, st.v, grads)
    bc1, bc2 = 1 - beta1**t, 1 - beta2**t

    def _step_param(p, mm, vv):
        decay = lr * weight_decay * p
        p_new = p - decay - lr * (mm / bc1) / (jnp.sqrt(vv / bc2) + eps)
        return _cap_param_norm(p_new, max_weight_norm, max_spectral_norm, max_1d_rms)

    new = jax.tree_util.tree_map(_step_param, params, m, v)
    return new, AdamState(m=m, v=v, t=t)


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
    v = jax.tree_util.tree_map(lambda v, g: mu * v - lr * g, st.v, eff_grads)
    new = jax.tree_util.tree_map(
        lambda p, vv: _cap_param_norm(p + vv, max_weight_norm, max_spectral_norm, max_1d_rms),
        params,
        v,
    )
    return new, SgdState(v=v)


def _all_finite(pytree):
    """Retorna True se todos os elementos de todas as folhas forem finitos."""
    return all(bool(jnp.all(jnp.isfinite(x))) for x in jax.tree_util.tree_leaves(pytree))


def _global_norm(grads):
    return jnp.sqrt(sum(jnp.sum(g * g) for g in jax.tree_util.tree_leaves(grads)))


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
    Lambda,
    B,
    W1,
    b1,
    W2,
    b2,
    key,
    n_samples=DEFAULT_ENSEMBLE_N,
    pert=DEFAULT_PERT,
    eig_jitter=DEFAULT_EIG_JITTER,
):
    """Avalia S(rho) e P=Tr(rho^2) em uma unica passagem (Gram dual quando N < dim)."""
    dim = Lambda.shape[0]
    if n_samples < dim:
        mat = gram_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    else:
        mat = density_matrix(Lambda, B, W1, b1, W2, b2, key, n_samples, pert)
    return von_neumann_entropy(mat, eig_jitter), purity(mat)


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
    eig_jitter=DEFAULT_EIG_JITTER,
    weight_decay=DEFAULT_WEIGHT_DECAY,
    max_weight_norm=DEFAULT_MAX_WEIGHT_NORM,
    max_spectral_norm=DEFAULT_MAX_SPECTRAL_NORM,
    max_1d_rms=DEFAULT_MAX_1D_RMS,
    warmup_steps=DEFAULT_WARMUP_STEPS,
    eval_key=None,
    train_key_mode=None,
    max_backtrack_steps=DEFAULT_MAX_BACKTRACK_STEPS,
):
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)
    if eval_key is None:
        key, eval_key = random.split(key)
    if train_key_mode is None:
        train_key_mode = "fixed" if mode == "explore" else "stochastic"
    if train_key_mode == "fixed":
        key, train_ensemble_key = random.split(key)
    else:
        train_ensemble_key = None

    opt_state, opt_update = (
        (adam_init(params), adam_update) if optimizer == "adam" else (sgd_init(params), sgd_update)
    )

    hist = {
        k: []
        for k in (
            "S",
            "P",
            "eff_rank",
            "F",
            "V",
            "M_norm",
            "loss",
            "grad_norm",
            "weight_norm",
            "states",
        )
    }
    hist["aborted"] = False
    hist["abort_reason"] = None

    max_purity_delta = agi_params.PERTURBATION_TOLERANCE - STEP_BOUND_MARGIN
    max_loss_delta = agi_params.MAX_STEP_DELTA - STEP_BOUND_MARGIN

    for step in range(steps):
        if train_key_mode == "stochastic":
            key, k_loss, k_pair = random.split(key, 3)
            loss_key = k_loss
        else:
            key, k_pair = random.split(key)
            loss_key = train_ensemble_key

        # Gradiente com loss_key (estocastica por passo ou fixa de treino),
        # sempre disjunta da eval_key held-out usada na avaliacao da trajetoria.
        loss, grads = value_and_grad(_loss)(params, loss_key, n_samples, pert, mode, eig_jitter)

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

        grads, gnorm = _clip(grads, clip_norm)  # gnorm = norma REAL do grad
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
            S_val, P_val = _eval_ensemble_entropy_and_purity(
                Lambda, B, W1, b1, W2, b2, eval_key, n_samples, pert, eig_jitter
            )
            if not (bool(jnp.isfinite(S_val)) and bool(jnp.isfinite(P_val))):
                hist["aborted"] = True
                hist["abort_reason"] = f"non-finite S at step {step}"
                print(f"    [!] Abortando treino: {hist['abort_reason']}")
                aborted_step = True
                break

            eval_loss = float(S_val) if mode == "sharp" else float(P_val)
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
        newI, newJ = sample_pair(Lambda, k_pair, pert)  # chave variavel -> F varia
        st = state.replace(B=B, W1=W1, b1=b1, W2=W2, b2=b2, Lambda=Lambda, I=newI, J=newJ)

        rho = density_matrix(Lambda, B, W1, b1, W2, b2, eval_key, n_samples, pert)
        M = membrane(newI, newJ, B, W1, b1, W2, b2)
        hist["S"].append(float(S_val))
        hist["P"].append(float(purity(rho)))
        hist["eff_rank"].append(float(effective_rank(rho)))
        hist["F"].append(float(fidelity(newI, newJ)))
        hist["V"].append(float(visibility(M)))
        hist["M_norm"].append(float(jnp.linalg.norm(M)))
        hist["loss"].append(float(eval_loss))
        hist["grad_norm"].append(float(gnorm))
        weight_norm = float(jnp.sqrt(jnp.sum(B * B) + jnp.sum(W1 * W1) + jnp.sum(W2 * W2)))
        hist["weight_norm"].append(weight_norm)
        hist["states"].append(st)

    if len(hist["states"]) == 0:
        hist["states"].append(state)

    return hist

# ==============================================================================
# VISUALIZACAO
# ==============================================================================


def _precompute_spirals(states):
    """Pre-computa (x,y) de cada espiral em NumPy puro (zero JAX no callback)."""
    theta = np.linspace(0, 4 * np.pi, 500)
    r = np.linspace(0.1, 5, 500)
    out = []
    for st in states:
        M = np.asarray(membrane(st.I, st.J, st.B, st.W1, st.b1, st.W2, st.b2))
        amp = 1 + 0.3 * np.sin(theta * 3 + np.linalg.norm(M[:2]) * theta)
        out.append((r * np.cos(theta) * amp, r * np.sin(theta) * amp))
    return out


def plot_static(hist, out_path, mode):
    steps = len(hist["S"])
    if steps == 0:
        print("    [!] Sem dados de metricas para gerar figura estatica.")
        return
    x, y = _precompute_spirals(hist["states"][-1:])[0]
    fig, ax = plt.subplots(2, 3, figsize=(18, 10))
    ax[0, 0].plot(x, y, lw=0.8, color="#00d4ff")
    ax[0, 0].set_title("Arkhe Spiral (final)"); ax[0, 0].axis("off")
    ax[0, 0].set_aspect("equal")
    ax[0, 1].plot(hist["S"], "o-", color="#ff6b6b", ms=3)
    ax[0, 1].set_title(f"S(rho) — {mode}"); ax[0, 1].grid(True, alpha=0.3)
    ax[0, 2].plot(hist["P"], "o-", color="#4ecdc4", ms=3)
    ax[0, 2].set_title("Pureza P = Tr(rho^2)"); ax[0, 2].grid(True, alpha=0.3)
    ax[1, 0].plot(hist["eff_rank"], "o-", color="#a29bfe", ms=3)
    ax[1, 0].set_title("Rank efetivo 1/P"); ax[1, 0].grid(True, alpha=0.3)
    ax[1, 1].plot(hist["F"], "^-", color="#ffe66d", ms=3, label="F")
    ax[1, 1].plot(hist["V"], "d-", color="#ff8c42", ms=3, label="V")
    ax[1, 1].set_title("Fidelidade / Visibilidade"); ax[1, 1].legend()
    ax[1, 1].grid(True, alpha=0.3)
    sc = ax[1, 2].scatter(hist["F"], hist["S"], c=range(steps), cmap="viridis", s=40)
    ax[1, 2].set_title("Fidelidade vs S(rho)"); ax[1, 2].grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax[1, 2], label="passo")
    plt.tight_layout()
    plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
    plt.close(fig)
    print(f"    figura salva em {out_path}")


def _try_gui_backend():
    for backend in ("QtAgg", "Qt5Agg", "TkAgg"):
        try:
            matplotlib.use(backend, force=True)
            import matplotlib.pyplot as _p
            globals()["plt"] = _p
            return True
        except Exception:
            continue
    return False


def interactive_plot(hist, out_path=None, mode="sharp"):
    steps = len(hist["S"])
    if steps == 0:
        print("Sem dados."); return
    spirals = _precompute_spirals(hist["states"])  # pre-computa ANTES do GUI
    if not _try_gui_backend():
        print("    [!] Sem backend GUI (headless); gerando figura estatica.")
        if out_path:
            plot_static(hist, out_path, mode)
        return

    S, P, F, V = hist["S"], hist["P"], hist["F"], hist["V"]
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    plt.subplots_adjust(left=0.08, bottom=0.25, right=0.95, top=0.93)
    ax_sp, ax_S, ax_P, ax_sc = axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]

    slider = Slider(plt.axes([0.15, 0.10, 0.65, 0.03]), "Passo",
                    0, steps - 1, valinit=steps - 1, valfmt="%d", valstep=1)
    xx, yy = spirals[-1]
    sp_line, = ax_sp.plot(xx, yy, lw=0.8, color="#00d4ff")
    ax_sp.set_title(f"Arkhe Spiral — S={S[-1]:.4f}")
    ax_sp.set_aspect("equal"); ax_sp.axis("off")
    ax_S.plot(range(steps), S, "-", color="#ff6b6b", lw=1.5)
    ax_S.set_title("Entropia S(rho)"); ax_S.grid(True, alpha=0.3)
    ax_P.plot(range(steps), P, "-", color="#4ecdc4", lw=1.5, label="P")
    ax_P.plot(range(steps), V, "-", color="#ffe66d", lw=1.5, label="V")
    ax_P.set_title("Pureza / Visibilidade"); ax_P.legend(); ax_P.grid(True, alpha=0.3)
    sc = ax_sc.scatter(F, S, c=range(steps), cmap="viridis", s=40)
    ax_sc.set_title("Fidelidade vs Entropia"); ax_sc.grid(True, alpha=0.3)
    fig.colorbar(sc, ax=ax_sc, label="passo")
    vS = ax_S.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    vP = ax_P.axvline(steps - 1, color="gray", ls="--", alpha=0.5)
    dS, = ax_S.plot([steps - 1], [S[-1]], "ro", ms=8)
    dP, = ax_P.plot([steps - 1], [P[-1]], "ro", ms=8)

    def update(_):  # PURO NumPy — nenhuma chamada JAX aqui
        i = int(slider.val)
        x, y = spirals[i]
        sp_line.set_data(x, y)
        ax_sp.set_title(f"Arkhe Spiral — S={S[i]:.4f}")
        dS.set_data([i], [S[i]]); dP.set_data([i], [P[i]])
        vS.set_xdata([i]); vP.set_xdata([i])
        sizes = np.full(steps, 30); sizes[i] = 140
        sc.set_sizes(sizes)
        fig.canvas.draw_idle()

    slider.on_changed(update)
    btn = Button(plt.axes([0.85, 0.05, 0.08, 0.04]), "Reset")
    btn.on_clicked(lambda _e: slider.set_val(steps - 1))
    if out_path:
        plt.savefig(out_path, dpi=150, bbox_inches="tight", facecolor="#0a0a0a")
        print(f"    figura salva em {out_path}")
    plt.show()

# ==============================================================================
# EVENTO NOSTR (kind 39000) — apenas montagem local; NAO publica
# ==============================================================================


def prepare_nostr_event(state, key, n_samples=DEFAULT_ENSEMBLE_N, pert=DEFAULT_PERT,
                        mode="trained", accumulator_hash=None, delta_bundle_digest=None,
                        bundle_header_digest=None, private_key_hex=None, created_at=None,
                        tags=None):
    rho = density_matrix(state.Lambda, state.B, state.W1, state.b1,
                         state.W2, state.b2, key, n_samples, pert)
    M = membrane(state.I, state.J, state.B, state.W1, state.b1, state.W2, state.b2)
    s_val = float(von_neumann_entropy(rho))
    p_val = float(purity(rho))
    er_val = float(effective_rank(rho))
    v_val = float(visibility(M))
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    ts_iso = now_dt.isoformat().replace("+00:00", "Z")
    ts_unix = int(now_dt.timestamp()) if created_at is None else int(created_at)
    header_digest = bundle_header_digest or rsi_evidence.ZERO_DIGEST_HEX
    state_digest = rsi_evidence.compute_nostr_state_digest(
        bundle_header_digest=header_digest,
        dim=int(state.dim),
        effective_rank=er_val,
        lambda_ratio=None,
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
        "effective_rank": er_val,
        "visibility": v_val,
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
        eig_jitter=float(args.eig_jitter),
        train_key_mode=args.train_key_mode,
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
    p = argparse.ArgumentParser(description="ARKHE-RSI-v3.3")
    p.add_argument("--mode", default=DEFAULT_MODE, choices=["sharp", "explore"])
    p.add_argument("--optimizer", default=DEFAULT_OPTIMIZER, choices=["adam", "sgd"])
    p.add_argument("--steps", type=int, default=DEFAULT_STEPS)
    p.add_argument("--lr", type=float, default=None,
                   help="taxa de aprendizagem (default: 0.02 para sharp e explore)")
    p.add_argument("--ensemble", type=int, default=DEFAULT_ENSEMBLE_N)
    p.add_argument("--dim", type=int, default=DEFAULT_DIM)
    p.add_argument("--seed", type=int, default=DEFAULT_SEED)
    p.add_argument("--weight-decay", type=float, default=DEFAULT_WEIGHT_DECAY)
    p.add_argument("--max-weight-norm", type=float, default=DEFAULT_MAX_WEIGHT_NORM)
    p.add_argument("--max-spectral-norm", type=float, default=DEFAULT_MAX_SPECTRAL_NORM)
    p.add_argument("--max-1d-rms", type=float, default=DEFAULT_MAX_1D_RMS)
    p.add_argument("--warmup-steps", type=int, default=DEFAULT_WARMUP_STEPS)
    p.add_argument(
        "--eig-jitter",
        type=float,
        default=DEFAULT_EIG_JITTER,
        help="[depreciado] eps p/ rho<-(1-eps)rho+eps I/dim (default=0.0)",
    )
    p.add_argument(
        "--train-key-mode",
        default=None,
        choices=["stochastic", "fixed"],
        help="chave de ensemble no treino: stochastic (default em sharp) "
        "ou fixed (chave fixa disjunta de eval_key; default em explore)",
    )
    p.add_argument("--output", default=DEFAULT_OUTPUT_DIR)
    p.add_argument("--interactive", action="store_true")
    p.add_argument("--no-plot", action="store_true")
    p.add_argument("--nostr", action="store_true")
    p.add_argument("--nostr-privkey-env", default="ARKHE_NOSTR_PRIVKEY_HEX",
                   help="variavel de ambiente contendo a chave privada secp256k1 (64 hex) para assinatura NIP-01/BIP-340")
    p.add_argument("--evidence-out", default=None,
                   help="caminho para gravar bundle canonico de evidencias step-delta (JSON)")
    p.add_argument("--envelope-out", default=None,
                   help="caminho para gravar SignedRsiEvidenceEnvelope assinado com Ed25519 (JSON)")
    p.add_argument("--signing-key-hex", default=None,
                   help="semente privada Ed25519 de 32 bytes em hex (64 chars) para assinar o envelope")
    p.add_argument("--signing-key-file", default=None,
                   help="arquivo contendo semente privada Ed25519 (32 bytes raw ou 64 chars hex)")
    args = p.parse_args()
    if args.lr is None:
        args.lr = DEFAULT_LR
    if args.train_key_mode is None:
        args.train_key_mode = "fixed" if args.mode == "explore" else "stochastic"

    os.makedirs(args.output, exist_ok=True)
    print("=" * 70)
    print(f"ARKHE-RSI-v3.3 — modo={args.mode}  opt={args.optimizer}  "
          f"eig_jitter={args.eig_jitter}  train_key_mode={args.train_key_mode}")
    print("=" * 70)

    root_key = random.PRNGKey(args.seed)
    k_init, k_train, k_eval, k_noise, k_nostr = random.split(root_key, 5)
    state = RSIState(args.dim, k_init)

    obj = "S(rho)" if args.mode == "sharp" else "rank efetivo (via pureza)"
    print(
        f"\n[1] Treinando ({args.mode}: {obj}, {args.steps} passos, "
        f"lr={args.lr}, wd={args.weight_decay}, max_norm={args.max_weight_norm}, "
        f"max_spec={args.max_spectral_norm}, max_1d_rms={args.max_1d_rms}, "
        f"warmup={args.warmup_steps}, train_key_mode={args.train_key_mode})..."
    )
    hist = train(
        state,
        k_train,
        steps=args.steps,
        lr=args.lr,
        mode=args.mode,
        optimizer=args.optimizer,
        n_samples=args.ensemble,
        eig_jitter=args.eig_jitter,
        weight_decay=args.weight_decay,
        max_weight_norm=args.max_weight_norm,
        max_spectral_norm=args.max_spectral_norm,
        max_1d_rms=args.max_1d_rms,
        warmup_steps=args.warmup_steps,
        eval_key=k_eval,
        train_key_mode=args.train_key_mode,
    )

    if hist["aborted"]:
        print(f"    [!] Treino abortado: {hist['abort_reason']}")
    if len(hist["S"]) > 0:
        print(f"    S(rho):    {hist['S'][0]:.4f} -> {hist['S'][-1]:.4f}  "
              f"(delta {hist['S'][-1]-hist['S'][0]:+.4f})")
        print(f"    P:         {hist['P'][0]:.4f} -> {hist['P'][-1]:.4f}")
        print(f"    eff_rank:  {hist['eff_rank'][0]:.2f} -> {hist['eff_rank'][-1]:.2f}"
              f"  (delta {hist['eff_rank'][-1]-hist['eff_rank'][0]:+.2f})")
        print(f"    ||grad||:  {hist['grad_norm'][0]:.4e} -> {hist['grad_norm'][-1]:.4e}")
        print(f"    F: [{min(hist['F']):.4f}, {max(hist['F']):.4f}]  "
              f"({'varia => sem bug de chave fixa' if max(hist['F'])-min(hist['F'])>1e-3 else 'CONSTANTE!'})")
    else:
        print("    [!] Nenhum passo valido registrado; preservando estado inicial.")

    # piso de ruido no objetivo pertinente ao modo
    final = hist["states"][-1]
    key_series = k_noise
    if args.mode == "sharp":
        vals = []
        for _ in range(20):
            key_series, k = random.split(key_series)
            vals.append(float(entropy_from_ensemble(
                final.Lambda, final.B, final.W1, final.b1,
                final.W2, final.b2, k, args.ensemble,
                eig_jitter=args.eig_jitter)))
        nstd = float(jnp.std(jnp.array(vals)))
        delta = abs(hist["S"][-1] - hist["S"][0]) if len(hist["S"]) > 0 else None
        name = "S"
    else:
        vals = []
        for _ in range(20):
            key_series, k = random.split(key_series)
            rho_n = density_matrix(final.Lambda, final.B, final.W1, final.b1,
                                   final.W2, final.b2, k, args.ensemble)
            vals.append(float(effective_rank(rho_n)))
        nstd = float(jnp.std(jnp.array(vals)))
        delta = abs(hist["eff_rank"][-1] - hist["eff_rank"][0]) if len(hist["eff_rank"]) > 0 else None
        name = "eff_rank"
    print(f"\n[2] Piso de ruido ({name}): std = {nstd:.4f}")
    if delta is not None:
        print(f"    => delta {name} {'DOMINA' if delta > 3*nstd else 'e comparavel a'}"
              f" o ruido (3*std = {3*nstd:.4f})")

    nostr_privkey = os.environ.get(args.nostr_privkey_env)
    if (args.nostr or args.evidence_out or args.envelope_out) and not nostr_privkey:
        nostr_privkey = rsi_evidence.generate_nostr_private_key_hex()

    nostr_ev = None
    signing_key_hex = None
    if args.nostr or args.evidence_out or args.envelope_out:
        nostr_ev = prepare_nostr_event(
            final,
            k_nostr,
            args.ensemble,
            mode=args.mode,
            private_key_hex=nostr_privkey,
        )

    bundle = None
    if args.evidence_out or args.envelope_out:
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
        nostr_ev = bundle["nostr_event"]

    if args.evidence_out:
        ev_path = rsi_evidence.write_evidence_bundle(args.evidence_out, bundle)
        print(f"\n[3b] Evidencia canonica step-delta salva em {ev_path}")
        print(f"     final_accumulator_hash = {bundle['final_accumulator_hash']}")

    if args.envelope_out:
        key_seed = args.signing_key_hex or os.environ.get("ARKHE_RSI_ED25519_SEED_HEX")
        if key_seed is None and args.signing_key_file:
            raw_key = open(args.signing_key_file, "rb").read()
            key_seed = raw_key if len(raw_key) == 32 else raw_key.decode("utf-8").strip()
        if not key_seed:
            raise SystemExit(
                "Erro: --envelope-out requer --signing-key-hex, --signing-key-file "
                "ou ARKHE_RSI_ED25519_SEED_HEX"
            )
        envelope = rsi_evidence.sign_evidence_envelope(bundle, key_seed)
        env_path = rsi_evidence.write_signed_envelope(args.envelope_out, envelope)
        print(f"\n[3c] Envelope assinado (Ed25519) salvo em {env_path}")
        print(f"     envelope_digest = {envelope['envelope_digest']}")
        print(f"     public_key_hex  = {envelope['attestation']['public_key_hex']}")

    if args.nostr:
        c = rsi_evidence.parse_nostr_content(nostr_ev)
        print("\n[3] Evento Nostr (kind 39000, NIP-01/BIP-340) [montado localmente, NAO publicado]:")
        for kk in ("s_measure", "purity", "effective_rank", "visibility"):
            print(f"    {kk:14s}= {c[kk]:.6f}")
        print(f"    state_digest  = {c['state_digest']}")
        print(f"    pubkey        = {nostr_ev['pubkey']}")
        print(f"    event_id      = {nostr_ev['id']}")

    if not args.no_plot:
        out_png = os.path.join(args.output,
                               f"arkhe_rsi_v3_3_{args.mode}_{args.optimizer}.png")
        if not _HAVE_MPL:
            print(f"\n[4] matplotlib indisponivel ({_MPL_ERR!r}); pulando a figura.")
        elif args.interactive:
            print("\n[4] Visualizacao interativa...")
            interactive_plot(hist, out_png, args.mode)
        else:
            print("\n[4] Figura estatica...")
            plot_static(hist, out_png, args.mode)

    sp = os.path.join(args.output,
                      f"arkhe_rsi_v3_3_{args.mode}_{args.optimizer}_state.npz")
    np.savez(sp, B=np.asarray(final.B), W1=np.asarray(final.W1),
             b1=np.asarray(final.b1), W2=np.asarray(final.W2),
             b2=np.asarray(final.b2), Lambda=np.asarray(final.Lambda),
             I=np.asarray(final.I), J=np.asarray(final.J), dim=final.dim)
    meta_path = write_metadata_sidecar(sp, build_metadata(args))
    print(f"\n[5] Estado salvo em {sp}")
    print(f"    Metadados salvos em {meta_path}")
    print("\n" + "=" * 70)
    print("ARKHE-RSI-v3.3 — COMPLETO")
    print("=" * 70)


if __name__ == "__main__":
    main()
