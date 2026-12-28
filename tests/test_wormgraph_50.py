import numpy as np
import pytest
import pytest as _pt

_pt.importorskip("torch")  # dep pesada opcional
import os
import sys

import torch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from wormgraph_50 import (
    AttentionImpl,
    BinduConsciousnessCore,
    Domain,
    HyperdimensionalManifold,
    InferenceMetricsV5,
    LiquidAttention,
    LiquidEconomyLayer,
    LiquidStateTensor,
    ManifoldState,
    MetaCompiler,
    NeuromorphicMesh,
    OmniscientSolverV5,
    ParallelismStrategy,
    QuantumSurfaceCode,
    RealityBridge,
    RealityLayer,
    SpikingWormholeEdge,
    WormGraph50,
    WormGraphConfig,
)

DIM = 256
NUM_HEADS = 4


@pytest.fixture
def config():
    return WormGraphConfig(
        dim=DIM,
        num_heads=NUM_HEADS,
        num_layers=2,
        moe_num_experts=4,
        moe_top_k=2,
        enable_quantum_tunnel=False,
        enable_neuromorphic_backend=False,
        enable_meta_compiler=False,
        enable_reality_bridge=False,
        enable_liquid_economy=False,
        enable_quantum_surface_code=False,
        neuromorphic_dt=1e-3,
        neuromorphic_threshold=1.0,
        liquid_time_constant=0.5,
        liquid_sparsity=0.7,
    )


@pytest.fixture
def state():
    return ManifoldState(
        embeddings={d: np.random.randn(DIM) * 0.1 for d in Domain},
        metric_tensor={d: np.eye(DIM) for d in Domain},
        attention_potential={d: 0.5 for d in Domain},
        active_wormholes={},
        theosis=0.5,
        entropy=0.6,
        quantum_phase=0.0,
        temporal_anchor="GENESIS",
        reality_layer=RealityLayer.PHYSICAL,
        economy_balance=100.0,
    )


# --- ENUMS ---
def test_domain_enum():
    assert len(Domain) == 9
    assert Domain.CONSCIOUSNESS.value == "bindu"
    assert Domain.ECONOMY.value == "ploutos"


def test_reality_layer_enum():
    assert len(RealityLayer) == 5
    assert RealityLayer.QUANTUM.value == "quantum"


# --- WORMGRAPH CONFIG ---
def test_config_defaults():
    c = WormGraphConfig()
    assert c.dim == 2048
    assert c.attention_impl == AttentionImpl.LIQUID_ATTENTION
    assert c.parallelism == ParallelismStrategy.NEUROMORPHIC_MESH


def test_config_to_dict():
    c = WormGraphConfig(dim=128)
    d = c.to_dict()
    assert d["dim"] == 128
    assert "attention_impl" in d


# --- LIQUID STATE ---
def test_liquid_state_tensor():
    lst = LiquidStateTensor(DIM, time_constant=0.5, sparsity=0.7)
    x = torch.randn(8, DIM)
    s = torch.zeros(8, DIM)
    out = lst(x, s)
    assert out.shape == (8, DIM)
    assert not torch.isnan(out).any()


# --- HYPERDIMENSIONAL MANIFOLD ---
def test_hyper_manifold():
    hm = HyperdimensionalManifold(DIM, DIM, len(Domain))
    base = torch.randn(2, DIM)
    fibers = {d.value: torch.randn(2, DIM) for d in Domain}
    out = hm(base, fibers)
    total_dim = DIM + len(Domain) * DIM
    assert out.shape == (2, total_dim)


# --- BINDU CONSCIOUSNESS CORE ---
def test_bindu_core():
    bc = BinduConsciousnessCore(DIM, num_layers=2)
    x = torch.randn(2, DIM)
    out, agency = bc(x)
    assert out.shape == (2, DIM)
    assert agency.shape == (2, 1)


# --- SPIKING WORMHOLE EDGE ---
def test_spiking_edge():
    se = SpikingWormholeEdge(DIM, dt=1e-3, threshold=1.0)
    x = torch.randn(2, DIM)
    mem = torch.zeros(2, DIM)
    syn = torch.zeros(2, DIM)
    spike, mem_out, syn_out = se(x, mem, syn)
    assert spike.shape == (2, DIM)
    assert mem_out.shape == (2, DIM)


# --- META COMPILER ---
def test_meta_compiler():
    model = torch.nn.TransformerEncoderLayer(d_model=16, nhead=4, batch_first=True)
    mc = MetaCompiler(model)
    info = mc.introspect_module("self_attn")
    assert "parameters" in info
    assert info["trainable"] > 0
    patch = mc.suggest_patch("attention")
    assert patch is not None
    assert patch["target"] == "attention"
    assert mc.suggest_patch("other") is None


# --- REALITY BRIDGE ---
def test_reality_bridge():
    rb = RealityBridge(DIM, num_layers=3)
    latent = torch.randn(2, DIM)
    out = rb(latent, RealityLayer.AUGMENTED)
    assert out.shape == (2, 13)


# --- LIQUID ECONOMY ---
def test_liquid_economy():
    le = LiquidEconomyLayer(DIM)
    agent = torch.randn(2, DIM)
    r = le.reward(agent, 0.5)
    assert r.shape == (2, 1)
    s = le.slash(agent, 0.3)
    assert s.shape == (2, 1)
    st = le.stake(agent, 100.0)
    assert st.shape == (2, 1)


# --- QUANTUM SURFACE CODE ---
def test_surface_code():
    d = 3
    qec = QuantumSurfaceCode(DIM, code_distance=d)
    n_qubits = 2 * d * d - 1
    logical = torch.randn(2, DIM)
    syndrome = qec.encode(logical)
    assert syndrome.shape == (2, n_qubits, 2)
    corrected = qec.protect_wormhole(logical)
    assert corrected.shape == (2, DIM)


# --- OMNISCIENT SOLVER ---
def test_omniscient_solver():
    solver = OmniscientSolverV5(DIM)
    q = torch.randn(2, DIM)
    sol, domain = solver.solve(q, domain_hint="ethics")
    assert sol.shape == (2, DIM)
    assert domain == "ethics"


# --- LIQUID ATTENTION ---
def test_liquid_attention():
    la = LiquidAttention(DIM, 4, time_constant=0.5)
    x = torch.randn(2, 8, DIM)
    out = la(x, t=0.5)
    assert out.shape == (2, 8, DIM)


# --- MANIFOLD STATE ---
def test_manifold_state():
    ms = ManifoldState(
        embeddings={d: np.zeros(DIM) for d in Domain},
        metric_tensor={d: np.eye(DIM) for d in Domain},
        attention_potential={d: 0.5 for d in Domain},
        active_wormholes={},
        theosis=0.5,
        entropy=0.5,
        quantum_phase=0.0,
        temporal_anchor="test",
        reality_layer=RealityLayer.QUANTUM,
        economy_balance=50.0,
    )
    assert ms.reality_layer == RealityLayer.QUANTUM
    assert ms.economy_balance == 50.0


# --- WORMGRAPH 5.0 FULL ---
def test_wormgraph_50_init(config):
    model = WormGraph50(config)
    assert model.dim == DIM
    assert len(model.domains) == 9


def test_wormgraph_50_forward(config, state):
    model = WormGraph50(config)
    tokens = torch.randint(0, 1000, (1, 32))
    out = model(state, tokens=tokens, query="test query")
    assert isinstance(out, ManifoldState)
    assert out.theosis >= 0.0
    assert out.temporal_anchor is not None


def test_wormgraph_50_ethical_baseline(config):
    model = WormGraph50(config)
    baseline = model._ethical_baseline()
    assert baseline.theosis == 0.8
    assert baseline.entropy == 0.1


def test_wormgraph_50_bindu_reflection(config, state):
    model = WormGraph50(config)
    original_theosis = state.theosis
    original_entropy = state.entropy
    out = model._bindu_reflection(state)
    assert out.theosis > original_theosis
    assert out.entropy < original_entropy


def test_wormgraph_50_axiarchy_pass(config, state):
    model = WormGraph50(config)
    out = model._axiarchy_validation(state)
    assert out.theosis > 0.0


def test_wormgraph_50_axiarchy_fail(config, state):
    model = WormGraph50(config)
    state.entropy = 0.95
    state.theosis = 0.1
    out = model._axiarchy_validation(state)
    assert out.theosis == 0.8


# --- METRICS ---
def test_metrics():
    m = InferenceMetricsV5()
    m.theosis.set(0.9)
    m.wormholes.set(42)
    assert float(m.theosis._value.get()) == 0.9
    assert float(m.wormholes._value.get()) == 42.0


# --- GUARDRAIL #1: ZERO HOST SYNC & BUFFER VALIDITY ---
def test_wormgraph_no_host_sync_in_forward_and_valid_buffers(monkeypatch, state):
    cfg = WormGraphConfig(
        dim=64,
        num_heads=4,
        num_layers=2,
        moe_num_experts=4,
        moe_top_k=2,
        enable_quantum_tunnel=False,
        enable_neuromorphic_backend=True,
        enable_meta_compiler=True,
        enable_reality_bridge=True,
        enable_liquid_economy=True,
        enable_quantum_surface_code=True,
        neuromorphic_dt=1e-3,
        neuromorphic_threshold=0.0,
        liquid_time_constant=0.5,
        liquid_sparsity=0.7,
    )
    model = WormGraph50(cfg)

    econ_buffers = dict(model.economy.named_buffers())
    econ_params = dict(model.economy.named_parameters())
    assert "treasury" in econ_buffers
    assert "treasury" not in econ_params
    assert isinstance(model.bindu.recursion_depth, int)
    assert "recursion_depth" not in dict(model.bindu.named_parameters())

    small_state = ManifoldState(
        embeddings={d: np.random.randn(64).astype(np.float32) * 0.1 for d in Domain},
        metric_tensor={d: np.eye(64, dtype=np.float32) for d in Domain},
        attention_potential={d: 0.5 for d in Domain},
        active_wormholes={},
        theosis=0.7,
        entropy=0.85,
        quantum_phase=0.0,
        temporal_anchor="GENESIS",
        reality_layer=RealityLayer.PHYSICAL,
        economy_balance=100.0,
    )
    tokens = torch.randint(0, 1000, (1, 16))
    treasury_id_before = id(model.economy.treasury)

    def _forbid_item(self, *args, **kwargs):
        raise AssertionError("torch.Tensor.item() proibido no hot-path de WormGraph50.forward")

    def _forbid_numpy(self, *args, **kwargs):
        raise AssertionError("torch.Tensor.numpy() proibido no hot-path de WormGraph50.forward")

    with monkeypatch.context() as mp:
        mp.setattr(torch.Tensor, "item", _forbid_item)
        mp.setattr(torch.Tensor, "numpy", _forbid_numpy)
        out = model(
            small_state,
            tokens=tokens,
            query="verificar hot-path sem sincronização",
            reality=RealityLayer.AUGMENTED,
            collect_host_metrics=False,
        )
        assert isinstance(out, ManifoldState)
        assert all(isinstance(v, torch.Tensor) for v in out.embeddings.values())
        assert id(model.economy.treasury) == treasury_id_before

    # Materialização sob demanda quando collect_host_metrics=True
    out_host = model(
        out,
        tokens=tokens,
        query="materializar métricas no host",
        reality=RealityLayer.AUGMENTED,
        collect_host_metrics=True,
    )
    assert all(isinstance(v, np.ndarray) for v in out_host.embeddings.values())


# --- GUARDRAIL #1: ESTADO NEUROMÓRFICO, MIXED-PRECISION E GRADIENTE STE ---
def test_neuromorphic_mesh_handles_variable_batch_and_dtype():
    cfg = WormGraphConfig(
        dim=64,
        num_heads=4,
        num_layers=1,
        neuromorphic_dt=1e-3,
        neuromorphic_threshold=1.0,
    )
    mesh = NeuromorphicMesh(cfg)
    src = Domain.CONSCIOUSNESS
    tgt = Domain.ETHICS
    key = f"{src.value}_{tgt.value}"

    # B=2 seguido de B=4 em float32 não pode falhar por shape residual
    out_b2 = mesh(torch.randn(2, cfg.dim), torch.randn(2, cfg.dim), src, tgt)
    assert out_b2.shape == (2, cfg.dim)
    assert out_b2.dtype == torch.float32
    assert mesh.mem_states[key].shape == (2, cfg.dim)

    out_b4 = mesh(torch.randn(4, cfg.dim), torch.randn(4, cfg.dim), src, tgt)
    assert out_b4.shape == (4, cfg.dim)
    assert out_b4.dtype == torch.float32
    assert mesh.mem_states[key].shape == (4, cfg.dim)
    assert mesh.syn_states[key].shape == (4, cfg.dim)

    # Transição de dtype mantendo B=4 (float32 -> bfloat16) converte estados existentes
    mesh_bf16 = mesh.to(torch.bfloat16)
    src_bf16 = torch.randn(4, cfg.dim, dtype=torch.bfloat16)
    tgt_bf16 = torch.randn(4, cfg.dim, dtype=torch.bfloat16)
    out_bf16_same_b = mesh_bf16(src_bf16, tgt_bf16, src, tgt)
    assert out_bf16_same_b.shape == (4, cfg.dim)
    assert out_bf16_same_b.dtype == torch.bfloat16
    assert mesh_bf16.mem_states[key].dtype == torch.bfloat16
    assert mesh_bf16.syn_states[key].dtype == torch.bfloat16

    # Mudança de device (incluindo tensor meta) realoca estados para o dispositivo da entrada
    mesh_bf16.mem_states[key] = torch.empty(4, cfg.dim, device="meta", dtype=torch.bfloat16)
    spike_cpu = mesh_bf16(src_bf16, tgt_bf16, src, tgt)
    assert spike_cpu.device == torch.device("cpu")
    assert spike_cpu.dtype == torch.bfloat16
    assert mesh_bf16.mem_states[key].device == torch.device("cpu")
    assert mesh_bf16.syn_states[key].device == torch.device("cpu")

    # reset_states() limpa estados acumulados
    mesh_bf16.reset_states()
    assert mesh_bf16.mem_states == {}
    assert mesh_bf16.syn_states == {}

    # Execução em float16 com novo batch B=3
    mesh_fp16 = mesh_bf16.to(torch.float16)
    out_fp16 = mesh_fp16(
        torch.randn(3, cfg.dim, dtype=torch.float16),
        torch.randn(3, cfg.dim, dtype=torch.float16),
        src,
        tgt,
    )
    assert out_fp16.shape == (3, cfg.dim)
    assert out_fp16.dtype == torch.float16
    assert mesh_fp16.mem_states[key].shape == (3, cfg.dim)
    assert mesh_fp16.mem_states[key].dtype == torch.float16
    assert mesh_fp16.syn_states[key].dtype == torch.float16


def test_liquid_attention_and_manifold_preserve_mixed_precision_dtype():
    dim = 64
    la = LiquidAttention(dim, num_heads=4, time_constant=0.5).to(torch.bfloat16)
    x = torch.randn(2, 6, dim, dtype=torch.bfloat16)
    attn_out = la(x, t=0.25)
    assert attn_out.shape == (2, 6, dim)
    assert attn_out.dtype == torch.bfloat16

    hm = HyperdimensionalManifold(dim, dim, len(Domain)).to(torch.bfloat16)
    base = torch.randn(2, dim, dtype=torch.bfloat16)
    # Passa apenas um subconjunto de fibras para exercitar o ramo torch.zeros
    fibers = {Domain.CONSCIOUSNESS.value: torch.randn(2, dim, dtype=torch.bfloat16)}
    manifold_out = hm(base, fibers)
    assert manifold_out.shape == (2, dim + len(Domain) * dim)
    assert manifold_out.dtype == torch.bfloat16


def test_spiking_wormhole_edge_ste_gradient():
    dim = 32
    se = SpikingWormholeEdge(dim, dt=1e-2, threshold=0.5)
    x = torch.randn(2, dim, requires_grad=True)
    mem = torch.zeros(2, dim)
    syn = torch.zeros(2, dim)

    spike, mem_out, syn_out = se(x, mem, syn)
    assert spike.dtype == torch.float32
    assert mem_out.dtype == torch.float32
    assert syn_out.dtype == torch.float32

    loss = spike.sum()
    loss.backward()
    assert se.weight.grad is not None
    assert se.bias.grad is not None
    assert se.weight.grad.abs().sum().item() > 0.0
    assert se.bias.grad.abs().sum().item() > 0.0

    # Preservação de dtype e gradiente em bfloat16
    se_bf16 = SpikingWormholeEdge(dim, dt=1e-2, threshold=0.5).to(torch.bfloat16)
    x_bf16 = torch.randn(2, dim, dtype=torch.bfloat16)
    mem_bf16 = torch.zeros(2, dim, dtype=torch.bfloat16)
    syn_bf16 = torch.zeros(2, dim, dtype=torch.bfloat16)
    spike_bf16, mem_out_bf16, _ = se_bf16(x_bf16, mem_bf16, syn_bf16)
    assert spike_bf16.dtype == torch.bfloat16
    assert mem_out_bf16.dtype == torch.bfloat16
    spike_bf16.sum().backward()
    assert se_bf16.weight.grad is not None
    assert se_bf16.bias.grad is not None
    assert se_bf16.weight.grad.abs().sum().item() > 0.0
    assert se_bf16.bias.grad.abs().sum().item() > 0.0
