#!/usr/bin/env python3
"""Modelos sintéticos de demonstração e script de exemplo do Cathedral Arkhe.

Contém `DummyTransformerLayer`, `DummyLanguageModel` e `demo_full_integration`,
extraídos de `lib/cathedral_integration_full.py` para manter o núcleo abaixo de
1.000 LOC preservando os re-exports públicos.
"""

from __future__ import annotations

from typing import Any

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
        raise NotImplementedError("Implementação movida no commit seguinte.")

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        raise NotImplementedError("Implementação movida no commit seguinte.")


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
        raise NotImplementedError("Implementação movida no commit seguinte.")

    def forward(self, input_ids: torch.Tensor) -> torch.Tensor:
        raise NotImplementedError("Implementação movida no commit seguinte.")


def demo_full_integration() -> dict[str, Any]:
    """Executa a demonstração ponta a ponta da integração Cathedral Arkhe."""
    raise NotImplementedError("Implementação movida no commit seguinte.")
