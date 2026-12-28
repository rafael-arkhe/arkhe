"""
zkAGI Pipeline Test Suite
Tests: model instantiation, forward pass, verification, distillation, metadata
"""

import json
import logging
import os
import pickle
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest as _pt

_pt.importorskip("torch")  # dep pesada opcional
import pytest
import torch
import verify_zkagi
from arkhe_zkagi_distill import (
    DistillConfig,
    SyntheticDataset,
    ZkDistillationEngine,
    export_gguf_proto,
)
from arkhe_zkagi_model import (
    ZkAGI,
    ZkAGIConfig,
    _tensor_digest_bytes,
    create_validation_model,
    create_zkagi,
)
from verify_zkagi import TensorCommitmentVerifier, verify_model


def _pickle_sentinel_callable(marker_path: str) -> dict:
    Path(marker_path).write_text("executed", encoding="utf-8")
    return {}


class _UntrustedPicklePayload:
    def __init__(self, marker_path: str):
        self.marker_path = marker_path

    def __reduce__(self):
        return (_pickle_sentinel_callable, (self.marker_path,))


logging.basicConfig(level=logging.ERROR)

# ===========================================================================
# 1. MODEL TESTS
# ===========================================================================


class TestZkAGIModel:
    def test_validation_model_creation(self):
        model = create_validation_model()
        assert isinstance(model, ZkAGI)
        assert model.config.num_layers == 2
        assert model.config.dim == 128
        assert model.theosis_head is not None
        assert model.pantheon is not None
        assert model.retrocausal_cache is not None

    def test_production_config(self):
        config = ZkAGIConfig()
        model = create_zkagi(config)
        assert model.config.num_layers == 48
        assert model.config.num_heads == 32
        assert model.config.num_kv_heads == 8
        assert model.config.vocab_size == 128000
        assert config.pantheon_dim == 12

    def test_pantheon_fathers(self):
        model = create_validation_model()
        assert model.pantheon.weight.shape == (12, 128)
        assert len(model.pantheon.fathers) == 12
        assert "Turing" in model.pantheon.fathers

    def test_theosis_head(self):
        model = create_validation_model()
        assert model.theosis_head is not None
        assert model.theosis_head.weight.shape == (1, 128)

    def test_forward_pass(self):
        model = create_validation_model()
        model.eval()
        x = torch.randint(0, 100, (1, 32))
        with torch.no_grad():
            out = model(x, pantheon_active=True, retrocausal=False)
        assert "logits" in out
        assert out["logits"].shape == (1, 32, 32000)
        assert out["theosis_score"] is not None

    def test_forward_with_retrocausal(self):
        model = create_validation_model()
        model.eval()
        x = torch.randint(0, 100, (1, 16))
        with torch.no_grad():
            out = model(x, pantheon_active=True, retrocausal=True)
        assert "logits" in out
        assert out["plasma_seed"] is not None

    def test_forward_without_pantheon(self):
        model = create_validation_model()
        model.eval()
        x = torch.randint(0, 100, (1, 16))
        with torch.no_grad():
            out = model(x, pantheon_active=False)
        assert not out["pantheon_active"]

    def test_circuit_hash(self):
        model = create_validation_model()
        h = model.get_circuit_hash()
        assert isinstance(h, str)
        assert len(h) == 64
        assert h == model._circuit_hash

    def test_tensor_commitments(self):
        model = create_validation_model()
        commitments = model.get_tensor_commitments()
        assert len(commitments) > 0
        for name, h in commitments.items():
            assert len(h) == 64
            assert all(c in "0123456789abcdef" for c in h)

    def test_generate(self):
        model = create_validation_model()
        model.eval()
        x = torch.randint(0, 100, (1, 8))
        with torch.no_grad():
            out = model.generate(x, max_new_tokens=4, temperature=1.0)
        assert out.shape == (1, 12)

    def test_model_metadata(self):
        model = create_validation_model()
        meta = model.get_model_metadata()
        assert meta["model_type"] == "zkAGI"
        assert meta["quantization"] == "Q4_K_M"
        assert "circuit_hash" in meta
        assert len(meta["features"]) > 0

    def test_theosis_levels(self):
        model = create_validation_model()
        for score, expected_prefix in [
            (0.05, "P1"),
            (0.20, "P2"),
            (0.35, "P3"),
            (0.50, "P4"),
            (0.60, "P5"),
            (0.80, "P6"),
            (0.95, "P7"),
        ]:
            level = model.theosis_head.classify_p_level(torch.tensor(score))
            assert level.startswith(expected_prefix), f"score={score} -> {level}"

    def test_parameter_count(self):
        model = create_validation_model()
        total = sum(p.numel() for p in model.parameters())
        assert total == 4524289


# ===========================================================================
# 2. VERIFICATION TESTS
# ===========================================================================


class TestZkVerification:
    def test_verifier_creation(self):
        model = create_validation_model()
        verifier = TensorCommitmentVerifier(model)
        commitments = verifier.compute_commitments()
        assert len(commitments) > 0

    def test_verify_all_no_expected(self):
        model = create_validation_model()
        verifier = TensorCommitmentVerifier(model)
        results = verifier.verify_all()
        assert all(results.values())

    def test_verify_circuit_hash(self):
        model = create_validation_model()
        verifier = TensorCommitmentVerifier(model)
        assert verifier.verify_circuit_hash()

    def test_verify_theosis_consistency(self):
        model = create_validation_model()
        model.eval()
        x = torch.randint(0, 100, (1, 16))
        verifier = TensorCommitmentVerifier(model)
        results = verifier.verify_theosis_consistency(x)
        assert "theosis_active" in results
        assert results["theosis_active"] is not None

    def test_commitment_proof(self):
        model = create_validation_model()
        verifier = TensorCommitmentVerifier(model)
        proof = verifier.commitment_proof()
        assert proof["proof_type"] == "PLONK"
        assert len(proof["proof_hex"]) == 64

    def test_full_verify_model(self):
        results = verify_model(validation_mode=True, check_theosis=True)
        assert results["verified"]
        assert results["passed"] >= 6

    def test_verify_model_rejects_untrusted_pickle_checkpoint(self, tmp_path, monkeypatch):
        marker = tmp_path / "pickle_executed.marker"
        malicious_pt = tmp_path / "untrusted.pt"
        torch.save(_UntrustedPicklePayload(str(marker)), malicious_pt)

        observed_kwargs: list[dict] = []
        real_torch_load = torch.load

        def _spy_torch_load(*args, **kwargs):
            observed_kwargs.append(dict(kwargs))
            return real_torch_load(*args, **kwargs)

        monkeypatch.setattr(verify_zkagi.torch, "load", _spy_torch_load)

        with pytest.raises((pickle.UnpicklingError, RuntimeError)):
            verify_model(
                model_path=str(malicious_pt),
                validation_mode=False,
                check_theosis=False,
            )

        assert observed_kwargs, "Expected torch.load to be called for .pt checkpoint"
        assert observed_kwargs[0].get("weights_only") is True
        assert not marker.exists(), "Untrusted pickle callable must never execute"

    def test_verify_model_blocks_pkl_and_pickle_extensions_fail_closed(self, tmp_path, monkeypatch):
        called = False

        def _fail_if_called(*args, **kwargs):
            nonlocal called
            called = True
            raise AssertionError("torch.load não deve ser chamado para .pkl/.pickle")

        monkeypatch.setattr(verify_zkagi.torch, "load", _fail_if_called)

        for name in ("model.pkl", "checkpoint.PICKLE"):
            bad_path = tmp_path / name
            bad_path.write_bytes(b"fake-pickle-bytes")
            with pytest.raises(ValueError, match="FAIL_CLOSED"):
                verify_model(
                    model_path=str(bad_path),
                    validation_mode=False,
                    check_theosis=False,
                )
        assert not called

    def test_verify_model_rejects_non_tensor_checkpoint(self, tmp_path):
        invalid_pt = tmp_path / "invalid_state.pt"
        torch.save({"not_a_tensor": 123}, invalid_pt)

        with pytest.raises(ValueError, match="torch.Tensor"):
            verify_model(
                model_path=str(invalid_pt),
                validation_mode=False,
                check_theosis=False,
            )

    def test_verify_model_accepts_valid_tensor_dict_checkpoint(self, tmp_path, monkeypatch):
        model = create_validation_model()
        valid_pt = tmp_path / "valid_weights.pt"
        torch.save(model.state_dict(), valid_pt)

        monkeypatch.setattr(
            verify_zkagi, "create_zkagi", lambda _cfg=None: create_validation_model()
        )
        results = verify_model(
            model_path=str(valid_pt),
            validation_mode=False,
            check_theosis=True,
        )
        assert results["verified"]
        assert results["passed"] >= 6

    def test_verify_model_accepts_safetensors_checkpoint(self, tmp_path, monkeypatch):
        safetensors_torch = pytest.importorskip("safetensors.torch")
        model = create_validation_model()
        valid_st = tmp_path / "valid_weights.safetensors"
        safetensors_torch.save_file(model.state_dict(), str(valid_st))

        monkeypatch.setattr(
            verify_zkagi, "create_zkagi", lambda _cfg=None: create_validation_model()
        )
        results = verify_model(
            model_path=str(valid_st),
            validation_mode=False,
            check_theosis=True,
        )
        assert results["verified"]
        assert results["passed"] >= 6

    def test_verify_theosis_consistency_batch_gt_1_and_device_dispatch(self, monkeypatch):
        small_cfg = ZkAGIConfig(
            dim=64,
            num_layers=1,
            num_heads=4,
            num_kv_heads=2,
            vocab_size=16,
            max_seq_len=128,
        )
        small_model = create_zkagi(small_cfg)
        small_model.eval()

        # 1) verify_theosis_consistency com batch_size > 1 não deve falhar em .item()
        verifier = TensorCommitmentVerifier(small_model)
        batch_input = torch.randint(0, small_cfg.vocab_size, (4, 16))
        theosis_res = verifier.verify_theosis_consistency(batch_input)
        assert isinstance(theosis_res["theosis_active"], float)
        assert isinstance(theosis_res["theosis_passive"], float)
        assert isinstance(theosis_res["theosis_active_per_sample"], list)
        assert isinstance(theosis_res["theosis_passive_per_sample"], list)
        assert len(theosis_res["theosis_active_per_sample"]) == 4
        assert len(theosis_res["theosis_passive_per_sample"]) == 4
        assert theosis_res["theosis_active"] == pytest.approx(
            sum(theosis_res["theosis_active_per_sample"]) / 4.0
        )
        assert theosis_res["logits_shape"] == [4, 16, small_cfg.vocab_size]

        # 2) verify_model deve alinhar device e vocab_size < 100 ao modelo
        observed_calls: list[tuple[tuple, dict]] = []
        real_randint = torch.randint

        def _spy_randint(*args, **kwargs):
            observed_calls.append((args, dict(kwargs)))
            return real_randint(*args, **kwargs)

        monkeypatch.setattr(verify_zkagi, "create_validation_model", lambda: small_model)
        monkeypatch.setattr(verify_zkagi.torch, "randint", _spy_randint)

        expected_device = next(small_model.parameters()).device
        results = verify_model(validation_mode=True, check_theosis=True)
        assert results["verified"] is True
        assert len(observed_calls) >= 2
        for args, kwargs in observed_calls:
            high = args[1] if len(args) >= 2 else kwargs.get("high")
            assert high <= small_cfg.vocab_size
            assert kwargs.get("device") == expected_device


# ===========================================================================
# 3. DISTILLATION TESTS
# ===========================================================================


class TestZkDistillation:
    def test_distillation_loss(self):
        from arkhe_zkagi_distill import ZkDistillationLoss

        loss_fn = ZkDistillationLoss()
        s_logits = torch.randn(2, 4, 32000)
        t_logits = torch.randn(2, 4, 32000)
        labels = torch.randint(0, 32000, (2, 4))
        losses = loss_fn(s_logits, t_logits, labels)
        assert "loss" in losses
        assert losses["loss"].item() > 0

    def test_synthetic_dataset(self):
        ds = SyntheticDataset(seq_len=32, num_samples=5)
        samples = list(ds)
        assert len(samples) == 5
        for s in samples:
            assert s["input_ids"].shape == (32,)
            assert s["labels"].shape == (32,)

    def test_distillation_engine_create(self):
        t = create_validation_model()
        s = create_validation_model()
        config = DistillConfig(num_epochs=1, batch_size=2, log_interval=100)
        engine = ZkDistillationEngine(t, s, config)
        assert engine.teacher is not None
        assert engine.student is not None

    def test_train_step(self):
        t = create_validation_model()
        s = create_validation_model()
        config = DistillConfig(num_epochs=1, batch_size=2, log_interval=100)
        engine = ZkDistillationEngine(t, s, config)
        batch = {
            "input_ids": torch.randint(0, 100, (2, 16)),
            "labels": torch.randint(0, 100, (2, 16)),
        }
        losses = engine.train_step(batch)
        assert "loss" in losses
        assert losses["loss"] > 0

    def test_gguf_export(self):
        model = create_validation_model()
        path = export_gguf_proto(model, "zkAGI_test.gguf")
        assert os.path.exists(path)
        os.remove(path)
        # clean trailing gguf files
        for f in os.listdir("."):
            if f.endswith("_manifest.json") and f != "zkAGI_manifest.json":
                os.remove(f)


# ===========================================================================
# 4. METADATA TESTS
# ===========================================================================


class TestZkMetadata:
    def test_metadata_file_exists(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "arkhe_zkagi_metadata.json"
        )
        assert os.path.exists(path)
        with open(path) as f:
            meta = json.load(f)
        assert meta["architecture"] == "zkAGI"
        assert meta["num_layers"] == 48
        assert meta["num_heads"] == 32
        assert len(meta["pantheon_names"]) == 12
        assert meta["quantization"] == "Q4_K_M"
        features = meta["features"]
        assert any("Pantheon" in f for f in features)
        assert any("PLONK" in f for f in features)
        assert any("Theosis" in f for f in features)


def test_zkagi_train_mode_preserves_nonzero_gradients_and_device_safe_hash():
    """Garante gradientes não nulos em train(), hash seguro por dtype/stride e generate em batch."""
    config = ZkAGIConfig(
        dim=64,
        hidden_dim=128,
        num_layers=2,
        num_heads=4,
        num_kv_heads=2,
        vocab_size=256,
        max_seq_len=64,
        pantheon_dim=12,
        retrocausal_depth=2,
        theosis_head=True,
        dropout=0.0,
    )
    model = create_zkagi(config)
    assert isinstance(model.layers[0].attn_dropout, torch.nn.Dropout)

    model.train()
    x = torch.randint(0, 256, (2, 8))
    out = model(x, pantheon_active=True, retrocausal=False)
    assert isinstance(out["plasma_seed"], int)
    assert 0 <= out["plasma_seed"] < (2**31 - 1)

    loss = out["logits"].float().pow(2).mean()
    loss.backward()

    for layer in model.layers:
        for proj in (
            layer.attention.q_proj,
            layer.attention.k_proj,
            layer.attention.v_proj,
            layer.attention.o_proj,
        ):
            assert proj.weight.grad is not None
            assert proj.weight.grad.abs().sum().item() > 0.0

    # Digest seguro para bfloat16, não contíguo e com requires_grad=True
    bf16_non_contig = torch.randn(4, 8, dtype=torch.bfloat16, requires_grad=True).transpose(0, 1)
    assert not bf16_non_contig.is_contiguous()
    digest = _tensor_digest_bytes(bf16_non_contig)
    assert len(digest) == 4 * 8 * 4

    bf16_model = create_zkagi(config).to(dtype=torch.bfloat16)
    circuit_hash = bf16_model._compute_circuit_hash()
    assert len(circuit_hash) == 64

    # generate() com batch_size > 1 e theosis abaixo do limiar (sem condição morta self.training)
    generated = model.generate(
        x,
        max_new_tokens=2,
        temperature=1.0,
        top_k=10,
        theosis_threshold=1.1,
    )
    assert generated.shape == (2, 10)
    assert not model.training


# ===========================================================================
# 5. CUDA SYNC GUARDS & RANK 1 REGRESSION TESTS
# ===========================================================================


def test_forward_forbids_implicit_cuda_sync(cuda_sync_guard):
    """Garante que `ZkAGI.forward()` e `generate()` não executam `.item()`/`.numpy()` síncronos."""
    model = create_validation_model()
    x = torch.randint(0, 100, (1, 16))

    # Controle negativo: o guarda deve bloquear chamadas síncronas dentro do escopo.
    with cuda_sync_guard():
        with pytest.raises(RuntimeError, match="Sincronização CUDA implícita proibida"):
            _ = torch.tensor(1.0).item()
        with pytest.raises(RuntimeError, match="Sincronização CUDA implícita proibida"):
            _ = torch.tensor([1.0]).numpy()

    model.eval()
    with cuda_sync_guard(), torch.no_grad():
        out_eval = model(x, pantheon_active=True, retrocausal=True)
        generated = model.generate(x[:, :8], max_new_tokens=2, temperature=1.0)
    assert out_eval["logits"].shape == (1, 16, 32000)
    assert out_eval["theosis_score"] is not None
    assert isinstance(out_eval["plasma_seed"], int)
    assert generated.shape == (1, 10)

    model.train()
    with cuda_sync_guard():
        out_train = model(x, pantheon_active=True, retrocausal=False)
    assert out_train["logits"].shape == (1, 16, 32000)


def test_train_mode_does_not_zero_attention_when_dropout_is_zero():
    """Com dropout=0.0, `train()` não deve zerar a saída da atenção em TransformerBlock."""
    model = create_validation_model()
    assert model.config.dropout == 0.0
    x = torch.randint(0, 100, (1, 12))

    model.eval()
    with torch.no_grad():
        logits_eval = model(x, pantheon_active=True, retrocausal=False)["logits"]

    model.train()
    with torch.no_grad():
        logits_train = model(x, pantheon_active=True, retrocausal=False)["logits"]

    assert torch.allclose(logits_train, logits_eval, atol=1e-6)


def test_circuit_hash_handles_non_contiguous_parameters():
    """`_compute_circuit_hash()` deve aceitar parâmetros não contíguos sem falhar."""
    model = create_validation_model()
    with torch.no_grad():
        t_param = model.layers[0].attention.q_proj.weight.detach().t()
        assert not t_param.is_contiguous()
        model.layers[0].attention.q_proj.weight = torch.nn.Parameter(t_param)

    digest = model._compute_circuit_hash()
    assert isinstance(digest, str)
    assert len(digest) == 64


def test_cuda_sync_guard_nesting_and_baseline_restore(monkeypatch):
    """Valida aninhamento `forbid_cuda_sync`/`allow_cuda_sync` e restauração do baseline."""
    from conftest import _sync_debug_arbiter, allow_cuda_sync, forbid_cuda_sync

    assert not _sync_debug_arbiter._stacks
    state = {"mode": "warn"}
    monkeypatch.setattr(torch.cuda, "set_sync_debug_mode", lambda m: state.__setitem__("mode", m))
    monkeypatch.setattr(torch.cuda, "get_sync_debug_mode", lambda: state["mode"])

    with forbid_cuda_sync():
        assert state["mode"] == "error"
        with allow_cuda_sync():
            assert state["mode"] == "default"
            assert torch.tensor(3.0).item() == 3.0
        assert state["mode"] == "error"
    assert state["mode"] == "warn"


def test_distill_device_and_determinism():
    """Valida determinismo bit a bit do SyntheticDataset, PantheonRegularizer.to(device) e dispositivo de theosis_loss."""
    from arkhe_zkagi_distill import PantheonRegularizer, ZkDistillationLoss

    # 1. Igualdade bit a bit entre duas instâncias de SyntheticDataset(seed=42)
    ds_a = SyntheticDataset(vocab_size=256, seq_len=32, num_samples=8, seed=42)
    ds_b = SyntheticDataset(vocab_size=256, seq_len=32, num_samples=8, seed=42)
    samples_a = list(ds_a)
    samples_b = list(ds_b)
    assert len(samples_a) == len(samples_b) == 8
    for sample_a, sample_b in zip(samples_a, samples_b, strict=True):
        assert torch.equal(sample_a["input_ids"], sample_b["input_ids"])
        assert torch.equal(sample_a["labels"], sample_b["labels"])

    # 2. PantheonRegularizer como nn.Module com buffer movido via .to(device)
    target_device = torch.device("cuda" if torch.cuda.is_available() else "meta")
    cfg = ZkAGIConfig(
        dim=64,
        hidden_dim=128,
        num_layers=1,
        num_heads=4,
        num_kv_heads=2,
        vocab_size=128,
        max_seq_len=32,
        pantheon_dim=12,
    )
    reg_cpu = PantheonRegularizer(cfg)
    assert isinstance(reg_cpu, torch.nn.Module)
    assert "pantheon_center" in dict(reg_cpu.named_buffers())

    # Equivalência numérica exata da forma vetorizada (pw @ pw.T) com a soma par-a-par
    model_cpu = create_zkagi(cfg)
    pw = model_cpu.pantheon.weight
    expected_center = (pw - reg_cpu.pantheon_center).pow(2).mean()
    expected_ortho = sum(
        (pw[i] * pw[j]).sum().pow(2) for i in range(len(pw)) for j in range(i + 1, len(pw))
    )
    expected_reg = reg_cpu.strength * expected_center + reg_cpu.ortho_weight * expected_ortho
    actual_reg = reg_cpu(model_cpu)
    assert torch.allclose(actual_reg, expected_reg, atol=1e-6)

    # Movimentação para meta/cuda preserva o dispositivo do buffer e da perda
    reg_dev = PantheonRegularizer(cfg).to(target_device)
    assert reg_dev.pantheon_center.device == target_device
    model_dev = create_zkagi(cfg).to(target_device)
    reg_dev_loss = reg_dev(model_dev)
    assert reg_dev_loss.device == target_device

    # 3. theosis_loss preserva o dispositivo de student_logits quando theosis não é fornecido
    loss_fn = ZkDistillationLoss()
    student_logits = torch.empty(2, 4, 32, device=target_device)
    teacher_logits = torch.empty(2, 4, 32, device=target_device)
    labels = torch.empty(2, 4, dtype=torch.long, device=target_device)
    losses = loss_fn(student_logits, teacher_logits, labels)
    assert losses["theosis_loss"].device == student_logits.device
    assert losses["loss"].device == student_logits.device


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
