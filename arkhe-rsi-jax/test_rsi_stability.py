"""Numerical stability tests for arkhe_rsi_v3_1 and arkhe_rsi_v3_3."""

import os
import sys

import jax
import jax.numpy as jnp
from jax import random, value_and_grad
import numpy as np
import pytest

sys.path.insert(0, os.path.dirname(__file__))

import arkhe_rsi_v3_1 as v31
import arkhe_rsi_v3_3 as v33

MODULES = [
    pytest.param(v31, id="v3_1"),
    pytest.param(v33, id="v3_3"),
]


def _layer1_sech2(state):
    """Compute Layer 1 sech^2 = 1 - tanh(W1 @ (B @ x) + b1)^2 on I, J, I+J."""
    BI = state.B @ state.I
    BJ = state.B @ state.J
    vals = []
    for x in (BI, BJ, BI + BJ):
        h = jnp.tanh(state.W1 @ x + state.b1)
        vals.append(1.0 - h * h)
    return jnp.concatenate(vals)


# ==============================================================================
# 1. NaN guards and abort diagnostics
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_abort_on_nan_loss_step0_preserves_initial_state(mod, monkeypatch, tmp_path):
    key = random.PRNGKey(0)
    state = mod.RSIState(dim=16, key=key)

    def _nan_loss(*args, **kwargs):
        return jnp.asarray(jnp.nan, dtype=jnp.float32)

    monkeypatch.setattr(mod, "_loss", _nan_loss)
    hist = mod.train(state, key, steps=5, n_samples=8)

    assert hist["aborted"] is True
    assert hist["abort_reason"] is not None
    assert "loss" in hist["abort_reason"]
    assert len(hist["S"]) == 0
    assert len(hist["states"]) == 1
    assert np.allclose(np.asarray(hist["states"][-1].W1), np.asarray(state.W1))

    # plot_static must handle empty metric lists without raising
    out_png = str(tmp_path / "empty.png")
    if mod is v31:
        mod.plot_static(hist, out_png, n_samples=8)
    else:
        mod.plot_static(hist, out_png, mode="sharp")
    assert not os.path.exists(out_png)


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_abort_on_nan_grads_mid_run_preserves_last_valid_state(mod, monkeypatch):
    key = random.PRNGKey(1)
    state = mod.RSIState(dim=16, key=key)
    real_vag = mod.value_and_grad
    call_count = {"n": 0}

    def _patched_vag(fn):
        base = real_vag(fn)

        def _wrapped(*args, **kwargs):
            loss, grads = base(*args, **kwargs)
            call_count["n"] += 1
            if call_count["n"] == 3:
                bad_grads = (
                    jnp.full_like(grads[0], jnp.nan),
                    *grads[1:],
                )
                return loss, bad_grads
            return loss, grads

        return _wrapped

    monkeypatch.setattr(mod, "value_and_grad", _patched_vag)
    hist = mod.train(state, key, steps=6, n_samples=8)

    assert hist["aborted"] is True
    assert hist["abort_reason"] is not None
    assert "grads" in hist["abort_reason"]
    assert len(hist["S"]) == 2
    assert len(hist["states"]) == 2
    last_state = hist["states"][-1]
    assert mod._all_finite((
        last_state.B, last_state.W1, last_state.b1,
        last_state.W2, last_state.b2, last_state.Lambda,
    ))


# ==============================================================================
# 2. Weight decay, Frobenius norm cap, and unpenalized biases
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("optimizer", ["adam", "sgd"])
def test_weight_decay_and_norm_cap_only_penalize_matrices(mod, optimizer):
    dim = 8
    B = jnp.ones((dim, dim), dtype=jnp.float32) * 5.0   # norm = 40.0
    W1 = jnp.ones((dim, dim), dtype=jnp.float32) * 5.0  # norm = 40.0
    b1 = jnp.ones((dim,), dtype=jnp.float32) * 3.0
    W2 = jnp.ones((dim, dim), dtype=jnp.float32) * 5.0  # norm = 40.0
    b2 = jnp.ones((dim,), dtype=jnp.float32) * 3.0
    Lambda = jnp.ones((dim,), dtype=jnp.float32) * 3.0
    params = (B, W1, b1, W2, b2, Lambda)
    zero_grads = jax.tree_util.tree_map(jnp.zeros_like, params)

    if optimizer == "adam":
        st = mod.adam_init(params)
        new_params, _ = mod.adam_update(
            params, zero_grads, st, lr=0.1, weight_decay=0.1, max_weight_norm=10.0)
    else:
        st = mod.sgd_init(params)
        new_params, _ = mod.sgd_update(
            params, zero_grads, st, lr=0.1, weight_decay=0.1, max_weight_norm=10.0)

    nB, nW1, nb1, nW2, nb2, nLambda = new_params
    # Matrices capped at <= 10.0
    for mat in (nB, nW1, nW2):
        assert float(jnp.linalg.norm(mat)) <= 10.0 + 1e-5
    # Biases and Lambda unpenalized when grad == 0
    assert np.allclose(np.asarray(nb1), np.asarray(b1))
    assert np.allclose(np.asarray(nb2), np.asarray(b2))
    assert np.allclose(np.asarray(nLambda), np.asarray(Lambda))


# ==============================================================================
# 3. 80-step stability: bounded norms and non-zero Layer 1 sech^2
# ==============================================================================


@pytest.mark.slow
@pytest.mark.parametrize("mod", MODULES)
@pytest.mark.parametrize("mode", ["sharp", "explore"])
def test_80_steps_bounded_norms_and_nonzero_sech2(mod, mode):
    key = random.PRNGKey(mod.DEFAULT_SEED)
    state = mod.RSIState(dim=mod.DEFAULT_DIM, key=key)

    hist = mod.train(
        state,
        key,
        steps=80,
        lr=mod.DEFAULT_LR,
        mode=mode,
        optimizer="adam",
        n_samples=mod.DEFAULT_ENSEMBLE_N,
    )

    assert hist["aborted"] is False
    assert hist["abort_reason"] is None
    assert len(hist["S"]) == 80
    assert np.all(np.isfinite(hist["S"]))
    assert np.all(np.isfinite(hist["P"]))
    assert np.all(np.isfinite(hist["loss"]))

    final = hist["states"][-1]
    for mat_name, mat in (("B", final.B), ("W1", final.W1), ("W2", final.W2)):
        norm = float(jnp.linalg.norm(mat))
        assert np.isfinite(norm), f"{mat_name} norm is not finite"
        assert norm <= mod.DEFAULT_MAX_WEIGHT_NORM + 1e-4, (
            f"{mat_name} norm {norm:.3f} exceeded cap {mod.DEFAULT_MAX_WEIGHT_NORM}"
        )

    sech2 = np.asarray(_layer1_sech2(final))
    assert np.all(np.isfinite(sech2))
    assert float(np.mean(sech2)) > 1e-3, (
        f"Layer 1 sech^2 collapsed to {float(np.mean(sech2)):.3e}"
    )
    assert float(np.mean(sech2 > 0.0)) > 0.05


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_lr_warmup_scales_initial_step(mod):
    key = random.PRNGKey(3)
    state = mod.RSIState(dim=16, key=key)

    hist_warm = mod.train(
        state, key, steps=1, lr=0.05, n_samples=8, warmup_steps=5)
    hist_nowarm = mod.train(
        state, key, steps=1, lr=0.05, n_samples=8, warmup_steps=0)

    d_warm = float(jnp.linalg.norm(hist_warm["states"][-1].W1 - state.W1))
    d_nowarm = float(jnp.linalg.norm(hist_nowarm["states"][-1].W1 - state.W1))
    assert d_warm < d_nowarm


# ==============================================================================
# 4. Dual Gram matrix eigenvalue parity and finite gradients
# ==============================================================================


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_gram_matrix_eigenvalue_parity_and_finite_grads(mod):
    key = random.PRNGKey(42)
    dim = 64
    n_samples = 16  # n_samples < dim -> dual Gram path
    state = mod.RSIState(dim=dim, key=key)
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    rho = mod.density_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2,
        mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples)
    G = mod.gram_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2,
        mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples)

    assert rho.shape == (dim, dim)
    assert G.shape == (n_samples, n_samples)

    ev_rho = np.sort(np.asarray(jnp.linalg.eigvalsh(rho)))[::-1]
    ev_G = np.sort(np.asarray(jnp.linalg.eigvalsh(G)))[::-1]

    # Top N eigenvalues of rho must match all N eigenvalues of G
    assert np.allclose(ev_rho[:n_samples], ev_G, atol=1e-5, rtol=1e-4)
    # Remaining dim - N eigenvalues of rho are structurally zero
    assert np.allclose(ev_rho[n_samples:], 0.0, atol=1e-5)

    # Entropy parity
    S_rho = float(mod.von_neumann_entropy(rho))
    S_G = float(mod.von_neumann_entropy(G))
    S_ens = float(mod.entropy_from_ensemble(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2,
        mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples))
    assert np.isclose(S_rho, S_G, atol=1e-5)
    assert np.isclose(S_ens, S_G, atol=1e-6)

    # Gradients through dual Gram entropy are finite
    def _ent(p):
        B, W1, b1, W2, b2, Lambda = p
        return mod.entropy_from_ensemble(
            Lambda, B, W1, b1, W2, b2, mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples)

    val, grads = value_and_grad(_ent)(params)
    assert bool(jnp.isfinite(val))
    assert mod._all_finite(grads)

    # Rank-deficient case (all-zero W2 -> identical/zero membranes) still yields finite grads
    zero_params = (state.B, state.W1, state.b1, jnp.zeros_like(state.W2), state.b2, state.Lambda)
    val_z, grads_z = value_and_grad(_ent)(zero_params)
    assert bool(jnp.isfinite(val_z))
    assert mod._all_finite(grads_z)


@pytest.mark.fast
@pytest.mark.parametrize("mod", MODULES)
def test_entropy_fallback_when_n_samples_ge_dim(mod):
    key = random.PRNGKey(7)
    dim = 12
    n_samples = 20  # n_samples >= dim -> fallback to d x d rho
    state = mod.RSIState(dim=dim, key=key)
    params = (state.B, state.W1, state.b1, state.W2, state.b2, state.Lambda)

    rho = mod.density_matrix(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2,
        mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples)
    S_rho = float(mod.von_neumann_entropy(rho))
    S_ens = float(mod.entropy_from_ensemble(
        state.Lambda, state.B, state.W1, state.b1, state.W2, state.b2,
        mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples))
    assert np.isclose(S_ens, S_rho, atol=1e-6)

    def _ent(p):
        B, W1, b1, W2, b2, Lambda = p
        return mod.entropy_from_ensemble(
            Lambda, B, W1, b1, W2, b2, mod.FIXED_ENSEMBLE_KEY, n_samples=n_samples)

    val, grads = value_and_grad(_ent)(params)
    assert bool(jnp.isfinite(val))
    assert mod._all_finite(grads)
