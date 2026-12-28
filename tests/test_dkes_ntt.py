import numpy as np
import pytest as _pt

_pt.importorskip("torch")  # dep pesada opcional
import os
import sys

import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from dkes_ntt_arkhe_rtl_100t import (
    DKES_NTT,
    ARKHE_RTL_Wrapper,
    MKELDualSolver,
    ModelBridge100T,
    NTTEngine,
    RKHSKernel,
)

DIM = 64


# --- NTT ---
def test_ntt_multiply_identity():
    ntt = NTTEngine(n=64)
    a = np.random.randn(64)
    impulse = np.zeros(64)
    impulse[0] = 1.0
    c = ntt.multiply(a, impulse)
    assert c.shape == (64,)
    assert np.allclose(c, a, atol=1e-5)


def test_ntt_batch_inner():
    ntt = NTTEngine(n=32)
    X = np.random.randn(4, 16)
    Y = np.random.randn(3, 16)
    result = ntt.batch_inner_products(X, Y)
    assert result.shape == (4, 3)
    expected = X @ Y.T
    assert np.allclose(result, expected, atol=1e-5)


def test_ntt_batch_inner_large():
    ntt = NTTEngine(n=64)
    X = np.random.randn(3, 512)
    Y = np.random.randn(2, 512)
    result = ntt.batch_inner_products(X, Y)
    expected = X @ Y.T
    assert np.allclose(result, expected, atol=1e-4)


def test_ntt_batch_inner_products_matches_matmul_high_dim():
    """Falha se batch_inner_products usar convolução circular em D > 512."""
    ntt = NTTEngine(n=256)
    rng = np.random.default_rng(12345)
    for dim in (1024, 600):
        X = rng.standard_normal((4, dim))
        Y = rng.standard_normal((3, dim))
        result = ntt.batch_inner_products(X, Y)
        expected = X @ Y.T
        assert result.shape == (4, 3)
        assert np.allclose(result, expected, atol=1e-5)


def test_main_calls_cpu_before_numpy(monkeypatch, capsys):
    """Garante que main() transfere tensores com .cpu() antes de .numpy()."""
    import dkes_ntt_arkhe_rtl_100t as mod

    cpu_calls = []
    orig_cpu = torch.Tensor.cpu

    def tracked_cpu(self, *args, **kwargs):
        cpu_calls.append(tuple(self.shape))
        return orig_cpu(self, *args, **kwargs)

    monkeypatch.setattr(torch.Tensor, "cpu", tracked_cpu)
    mod.main()
    captured = capsys.readouterr()
    assert "Expert weights:" in captured.out
    assert "Quantized score:" in captured.out
    assert len(cpu_calls) >= 2


# --- KERNEL ---
def test_kernel_rbf():
    k = RKHSKernel(kernel_type="rbf", gamma=1.0)
    x1 = torch.randn(4, DIM)
    x2 = torch.randn(3, DIM)
    out = k(x1, x2)
    assert out.shape == (4, 3)
    assert out.min() >= 0.0
    assert out.max() <= 1.0


def test_kernel_polynomial():
    k = RKHSKernel(kernel_type="polynomial", gamma=0.1, degree=3)
    x1 = torch.randn(4, DIM)
    x2 = torch.randn(3, DIM)
    out = k(x1, x2)
    assert out.shape == (4, 3)


def test_kernel_linear():
    k = RKHSKernel(kernel_type="linear")
    x1 = torch.randn(4, DIM)
    x2 = torch.randn(3, DIM)
    out = k(x1, x2)
    assert out.shape == (4, 3)


# --- DUAL SOLVER ---
def test_dual_solver():
    solver = MKELDualSolver(C=100.0, max_iter=10, lr=0.1)
    N = 16
    K_stack = torch.stack([torch.randn(N, N) ** 2 for _ in range(3)])
    K_stack = K_stack / K_stack.max()
    y = 2.0 * (torch.rand(N) > 0.5).float() - 1.0
    w = torch.ones(3) / 3
    beta, alphas = solver(K_stack, y, w)
    assert beta.shape == (N,)
    assert beta.min() >= 0.0
    assert len(alphas) == 3


# --- DKES_NTT ---
def test_dkes_init():
    dkes = DKES_NTT(dim=DIM, num_experts=6, num_prototypes=32)
    assert dkes.dim == DIM
    assert dkes.num_experts == 6
    assert len(dkes.kernels) == 6


def test_dkes_forward():
    dkes = DKES_NTT(dim=DIM, num_experts=6, num_prototypes=32)
    query = torch.randn(2, DIM)
    score, info = dkes(query)
    assert score.shape == (2,)
    assert "beta" in info
    assert "w" in info
    assert "theosis_diversity" in info
    assert info["w"].shape == (6,)


def test_dkes_forward_custom_data():
    dkes = DKES_NTT(dim=DIM, num_experts=6, num_prototypes=0, use_ntt=False)
    prototypes = torch.randn(16, DIM)
    labels = 2.0 * (torch.rand(16) > 0.5).float() - 1.0
    query = torch.randn(1, DIM)
    score, info = dkes(query, prototype_override=prototypes, labels_override=labels)
    assert score.shape == (1,)


def test_dkes_diversity():
    dkes = DKES_NTT(dim=DIM, num_experts=6, num_prototypes=16)
    K = torch.randn(6, 16, 16)
    K = K @ K.transpose(1, 2)
    w = torch.ones(6) / 6
    div = dkes._compute_diversity(K, w)
    assert div >= 0.0


# --- ARKHE-RTL ---
def test_rtl_init():
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=16)
    rtl = ARKHE_RTL_Wrapper(dkes, bit_width=16, fractional_bits=8)
    assert rtl.bit_width == 16


def test_rtl_quantize():
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=8, use_ntt=False)
    rtl = ARKHE_RTL_Wrapper(dkes, bit_width=8, fractional_bits=4)
    prototypes = torch.randn(8, DIM)
    labels = 2.0 * (torch.rand(8) > 0.5).float() - 1.0
    dkes.prototypes = prototypes
    dkes.prototype_labels = labels
    query = torch.randn(1, DIM)
    score, info = rtl(query)
    assert score.shape == (1,)


# --- 100T BRIDGE ---
def test_bridge_init():
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=8)
    bridge = ModelBridge100T("deepseek-v4-pro", dkes)
    assert bridge.model_name == "deepseek-v4-pro"
    assert bridge.config["params"] == 1.6e12


def test_bridge_forward():
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=8, use_ntt=False)
    bridge = ModelBridge100T("deepseek-v4-pro", dkes)
    hidden = torch.randn(1, 2, 8192)
    results = bridge(hidden)
    assert results["scores"].shape == (1, 2)
    assert results["w"].shape == (4,)
    assert isinstance(results["diversity"], torch.Tensor)


def test_bridge_unknown_model():
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=8)
    bridge = ModelBridge100T("unknown-model", dkes)
    assert bridge.config["dim"] == 2048


def test_dkes_eval_no_grad_and_autograd_continuity(cuda_sync_guard):
    """Valida inferência em eval()+no_grad() sem backward interno e continuidade de autograd em N > 64."""
    torch.manual_seed(42)
    n_prototypes = 80
    assert n_prototypes > 64

    model = DKES_NTT(
        dim=32,
        num_experts=6,
        num_prototypes=n_prototypes,
        ntt_threshold=64,
        use_ntt=True,
    )
    # Rótulos balanceados para garantir solução dual não trivial
    labels = torch.ones(n_prototypes)
    labels[n_prototypes // 2 :] = -1.0
    model.prototype_labels.copy_(labels)

    query = torch.randn(3, 32)

    # 1. Inferência em eval() + torch.no_grad() + guarda de sync CUDA (falha se backward() ou .item()/.numpy() existir)
    model.eval()
    with torch.no_grad(), cuda_sync_guard():
        eval_score, eval_info = model(query)
    assert eval_score.shape == (3,)
    assert torch.isfinite(eval_score).all()
    assert eval_info["beta"].shape == (n_prototypes,)

    # 2. compute_gram_ntt em N = 80 > 64 preserva grad_fn e equivalência com cdist
    x_gram = torch.randn(n_prototypes, 32, requires_grad=True)
    gamma_param = torch.nn.Parameter(torch.tensor(0.5))
    K_ntt = model.compute_gram_ntt(x_gram, gamma_param)
    assert K_ntt.grad_fn is not None
    K_ref = torch.exp(-gamma_param * (torch.cdist(x_gram, x_gram, p=2) ** 2))
    assert torch.allclose(K_ntt, K_ref, atol=1e-5)
    K_ntt.sum().backward()
    assert x_gram.grad is not None
    assert gamma_param.grad is not None

    # 3. Fluxo completo train() + loss.backward() em N = 80 > 64
    model.train()
    model.zero_grad()
    score, _ = model(query)
    loss = score.sum()
    loss.backward()

    assert model.domain_projectors[0].weight.grad is not None
    assert torch.isfinite(model.domain_projectors[0].weight.grad).all()
    assert model.domain_projectors[0].weight.grad.abs().sum().item() > 0.0

    assert model.kernels[0].gamma.grad is not None
    assert torch.isfinite(model.kernels[0].gamma.grad).all()
    assert model.kernels[0].gamma.grad.abs().sum().item() > 0.0


def test_model_bridge_is_module_batched_no_host_sync(cuda_sync_guard):
    """Valida ModelBridge100T como nn.Module, chamada única em lote de dkes e ausência de .item()."""
    torch.manual_seed(7)
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=16, use_ntt=False)
    bridge = ModelBridge100T("unknown-model", dkes)

    assert isinstance(bridge, torch.nn.Module)
    submodules = dict(bridge.named_modules())
    assert "adapter" in submodules
    assert "dkes" in submodules

    # Verifica que .to(...) propaga para adapter e dkes
    bridge.to(dtype=torch.float64)
    assert bridge.adapter.weight.dtype == torch.float64
    assert bridge.dkes.w_raw.dtype == torch.float64
    bridge.to(dtype=torch.float32)

    dkes_calls = []

    def _record_call(_module, inputs, _output):
        dkes_calls.append(tuple(inputs[0].shape))

    handle = bridge.dkes.register_forward_hook(_record_call)
    try:
        B, S = 2, 4
        hidden = torch.randn(B, S, bridge.config["dim"])
        bridge.eval()
        with torch.no_grad(), cuda_sync_guard():
            results = bridge(hidden)
    finally:
        handle.remove()

    assert len(dkes_calls) == 1, f"esperada 1 chamada em lote a dkes, obtidas {len(dkes_calls)}"
    assert dkes_calls[0] == (B * S, DIM)
    assert isinstance(results["scores"], torch.Tensor)
    assert results["scores"].shape == (B, S)
    assert torch.isfinite(results["scores"]).all()
    assert isinstance(results["w"], torch.Tensor)
    assert results["w"].shape == (4,)
    assert isinstance(results["diversity"], torch.Tensor)


def test_rtl_quantize_ste_gradient_nonzero():
    """Valida que o Straight-Through Estimator preserva gradientes não-nulos em _quantize e forward."""
    torch.manual_seed(11)
    dkes = DKES_NTT(dim=DIM, num_experts=4, num_prototypes=16, use_ntt=False)
    rtl = ARKHE_RTL_Wrapper(dkes, bit_width=16, fractional_bits=8)

    x = torch.linspace(-1.0, 1.0, 16, requires_grad=True)
    q = rtl._quantize(x)
    expected_q = torch.round(x.detach() * rtl.scale) / rtl.scale
    assert torch.allclose(q.detach(), expected_q)

    q.sum().backward()
    assert x.grad is not None
    assert torch.isfinite(x.grad).all()
    assert x.grad.abs().sum().item() > 0.0
    assert torch.allclose(x.grad, torch.ones_like(x))

    query = torch.randn(3, DIM, requires_grad=True)
    q_score, _ = rtl(query)
    q_score.sum().backward()
    assert query.grad is not None
    assert torch.isfinite(query.grad).all()
    assert query.grad.abs().sum().item() > 0.0
