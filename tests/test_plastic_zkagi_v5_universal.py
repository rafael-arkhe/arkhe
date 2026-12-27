"""Testes de regressão para identidade de buffers e vetorização em plastic_zkagi_v5_universal."""

import pytest

pytest.importorskip("torch")  # dep pesada opcional
import torch
from plastic_zkagi_v5_universal import PlasticZkAGI_v5


def test_plasticity_preserves_registered_buffer_identity_and_vectorized_update(monkeypatch):
    model = PlasticZkAGI_v5.create(
        dim=64,
        num_layers=2,
        vocab_size=128,
        max_reasoning_steps=4,
        memory_slots=32,
    )
    model.train()

    history_id_before = id(model.plastic_layer.domain_theosis_history)
    weights_id_before = id(model.plastic_layer.plastic_weights)
    events_id_before = id(model.plastic_layer.plasticity_events)
    weights_before = model.plastic_layer.plastic_weights.clone()

    def _forbid_item(self, *args, **kwargs):
        raise AssertionError(
            "torch.Tensor.item() proibido no hot-path de PlasticZkAGI_v5.forward/_apply_plasticity"
        )

    batch_size = 4
    n_domains = model.n_domains
    logits = torch.linspace(0.1, 2.0, steps=batch_size * n_domains).view(batch_size, n_domains)
    domain_probs = torch.softmax(logits, dim=-1)
    theosis_values = torch.full((batch_size, 1), 0.9)
    input_ids = torch.randint(0, 128, (batch_size, 8))

    with monkeypatch.context() as mp:
        mp.setattr(torch.Tensor, "item", _forbid_item)

        model._apply_plasticity(domain_probs, theosis_values)

        assert id(model.plastic_layer.domain_theosis_history) == history_id_before
        assert id(model.plastic_layer.plastic_weights) == weights_id_before
        assert id(model.plastic_layer.plasticity_events) == events_id_before

        out = model(
            input_ids,
            enable_reasoning=True,
            enable_memory=True,
            ethical_check=True,
        )
        assert out["logits"].shape == (batch_size, 8, 128)
        assert out["reasoning"]["steps"] == 4
        assert id(model.plastic_layer.domain_theosis_history) == history_id_before

    state_dict = model.state_dict()
    assert torch.equal(
        state_dict["plastic_layer.domain_theosis_history"],
        model.plastic_layer.domain_theosis_history,
    )
    assert model.plastic_layer.domain_theosis_history.abs().sum().item() > 0.0
    assert int(model.plastic_layer.plasticity_events.item()) >= batch_size
    assert not torch.equal(model.plastic_layer.plastic_weights, weights_before)
