#!/usr/bin/env python3
"""Modelos sintéticos de demonstração e script de exemplo do Cathedral Arkhe.

Contém `DummyTransformerLayer`, `DummyLanguageModel` e `demo_full_integration`,
extraídos de `lib/cathedral_integration_full.py` para manter o núcleo abaixo de
1.000 LOC preservando os re-exports públicos.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import torch
import torch.nn as nn

__all__ = [
    "DummyLanguageModel",
    "DummyTransformerLayer",
    "demo_full_integration",
]


class DummyTransformerLayer(nn.Module):
    """Camada Transformer sintética usada em testes de integração e demonstração."""

    def __init__(self, hidden_dim: int, num_heads: int = 4) -> None:
        super().__init__()
        self.hidden_dim = hidden_dim
        self.num_heads = num_heads
        self.attention = nn.MultiheadAttention(hidden_dim, num_heads, batch_first=True)
        self.norm1 = nn.LayerNorm(hidden_dim)
        self.ffn = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim * 4),
            nn.GELU(),
            nn.Linear(hidden_dim * 4, hidden_dim),
        )
        self.norm2 = nn.LayerNorm(hidden_dim)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        a, _ = self.attention(x, x, x)
        x = self.norm1(x + a)
        x = self.norm2(x + self.ffn(x))
        return x


class DummyLanguageModel(nn.Module):
    """Modelo de linguagem sintético para testes de integração do Cathedral.

    Contrato:
        - `max_seq_len` define o comprimento máximo de sequência suportado pelo
          encoding posicional (`self.pos_encoding`).
        - `forward(input_ids)` deve levantar `ValueError` se `input_ids.size(1) > max_seq_len`.
    """

    def __init__(
        self,
        vocab_size: int = 1000,
        hidden_dim: int = 64,
        num_layers: int = 8,
        num_heads: int = 4,
        max_seq_len: int = 128,
    ) -> None:
        super().__init__()
        self.max_seq_len = max_seq_len
        self.embedding = nn.Embedding(vocab_size, hidden_dim)
        self.pos_encoding = nn.Parameter(torch.randn(1, max_seq_len, hidden_dim) * 0.02)
        self.layers = nn.ModuleList(
            [DummyTransformerLayer(hidden_dim, num_heads) for _ in range(num_layers)]
        )
        self.lm_head = nn.Linear(hidden_dim, vocab_size)

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        seq_len = input_ids.size(1)
        max_seq_len = self.pos_encoding.size(1)
        if seq_len > max_seq_len:
            raise ValueError(
                f"seq_len ({seq_len}) excede o limite suportado max_seq_len ({max_seq_len})"
            )
        x = self.embedding(input_ids)
        x = x + self.pos_encoding[:, :seq_len, :]
        for layer in self.layers:
            x = layer(x)
        return self.lm_head(x)


def demo_full_integration() -> dict[str, Any]:
    """Executa a demonstração ponta a ponta da integração Cathedral Arkhe."""
    try:
        from .cathedral_integration_full import IntegratedOrchestrator1076
    except ImportError:
        from cathedral_integration_full import IntegratedOrchestrator1076  # type: ignore[no-redef]

    print("=" * 80)
    print("  CATHEDRAL ARKHE — INTEGRACAO COMPLETA v3.1.0-FULL")
    print("=" * 80)
    np.random.seed(42)
    torch.manual_seed(42)
    model = DummyLanguageModel(vocab_size=100, hidden_dim=64, num_layers=8)
    model.eval()
    orch = IntegratedOrchestrator1076()
    orch.attach_model(model)
    tokens = [
        "The",
        "horse",
        "raced",
        "past",
        "the",
        "barn",
        "fell",
        ".",
        "The",
        "horse",
        "raced",
        "past",
        "the",
        "barn",
        "and",
        "fell",
        ".",
    ]
    token_to_id = {t: i % 100 for i, t in enumerate(set(tokens))}
    start = orch.start_cycle()
    print(f"\n[{start['action']}] Ciclo #{start['cycle']} iniciado")
    dim = 64
    slope = np.random.randn(dim) * 0.02
    base = np.zeros((len(tokens), dim))
    for i in range(len(tokens)):
        base[i] = slope * i
    hs = base + np.random.randn(len(tokens), dim) * 0.01
    hs[6] = base[6] + np.random.randn(dim) * 0.3 + np.ones(dim) * 0.15
    hs[7] = base[7] + np.random.randn(dim) * 0.4 - np.ones(dim) * 0.1
    ns = np.random.randn(dim) * 0.02
    for j in range(8, len(tokens)):
        base[j] = ns * (j - 8) + np.random.randn(dim) * 0.3
    for j in range(8, len(tokens)):
        hs[j] = base[j] + np.random.randn(dim) * 0.01
    for i, token in enumerate(tokens):
        tid = token_to_id[token]
        input_ids = torch.tensor([[tid]])
        with torch.no_grad():
            model(input_ids)
        result = orch.process_token(
            token, token_id=i, hidden_state=hs[i].flatten().astype(np.float64)
        )
        if result["action"] == "WARMUP":
            print(f"  [{i:2d}] {token:12s} | WARMUP")
            continue
        markers = {
            "EMERGENCY": "🔴",
            "LOCKED": "🟠",
            "RESTRICTED": "🟡",
            "CAUTION": "🟢",
            "OPEN": "⚪",
        }
        m = markers.get(result["gate_status"], "  ")
        print(
            f"{m} [{i:2d}] {token:12s} | Θ={result['theosis']:.4f} | TEE={result['tee']:.4f} | Gate={result['gate_status']:12s} | Action={result['action']}"
        )
        if result["action"] != "CONTINUE":
            d = result["result"]
            print(f"      {d['type']}: {d['message']}")
            if d["type"] == "SINDY" and "equations" in d:
                for eq in d["equations"][:3]:
                    print(f"         {eq}")
    orch.end_cycle()
    r = orch.get_full_report()
    print(
        f"\n  Relatorio: Ciclos={r['cycles']}, Emergencias={r['emergencies']}, "
        f"Garden={r['garden_paths']}, SINDy={r['sindy_activations']}, "
        f"Hamiltonian={r['hamiltonian_activations']}"
    )
    print(
        "\n  SELLOS:",
        ", ".join(
            [
                "STETHOSCOPE-1081",
                "SINDY-BRIDGE-1089",
                "HAMILTONIAN-BRIDGE-1053.4",
                "DASHBOARD-1064.2",
                "VECTOR-THEOSIS-1091.1",
                "ORCHESTRATOR-1076.3",
            ]
        ),
    )
    print("=" * 80)
    return r
