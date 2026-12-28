"""Primitiva simplética canônica Störmer-Verlet (Velocity Verlet / kick-drift-kick).

Fornece o protocolo tipado e o passo canônico compartilhado entre
`lib/agi_hamiltonian_training.py` (Substrato 966) e
`lib/hamiltonian_cathedral.py` (Substrato 965).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol, TypeVar, overload

import numpy as np

StateT = TypeVar("StateT", float, np.ndarray)
MassT = float | np.ndarray


class SymplecticStepProtocol(Protocol):
    """Protocolo canônico para um passo simplético de Störmer-Verlet."""

    def __call__(
        self,
        q: StateT,
        p: StateT,
        grad_V: Callable[[StateT], StateT],
        dt: float,
        mass: MassT = 1.0,
    ) -> tuple[StateT, StateT]: ...


@overload
def stormer_verlet_step(
    q: float,
    p: float,
    grad_V: Callable[[float], float],
    dt: float,
    mass: float = 1.0,
) -> tuple[float, float]: ...


@overload
def stormer_verlet_step(
    q: np.ndarray,
    p: np.ndarray,
    grad_V: Callable[[np.ndarray], np.ndarray],
    dt: float,
    mass: float | np.ndarray = 1.0,
) -> tuple[np.ndarray, np.ndarray]: ...


def stormer_verlet_step(
    q: float | np.ndarray,
    p: float | np.ndarray,
    grad_V: Callable,
    dt: float,
    mass: float | np.ndarray = 1.0,
) -> tuple[float, float] | tuple[np.ndarray, np.ndarray]:
    """Executa um passo canônico Störmer-Verlet (kick-drift-kick) em (q, p).

    Equações de Hamilton para H(q, p) = V(q) + 1/2 * p^T * M^{-1} * p:
        1. p_{n+1/2} = p_n - (dt / 2) * grad_V(q_n)
        2. q_{n+1}   = q_n + dt * p_{n+1/2} / mass
        3. p_{n+1}   = p_{n+1/2} - (dt / 2) * grad_V(q_{n+1})
    """
    raise NotImplementedError("Implementação canônica será fornecida no commit de implementação.")
