"""Primitiva simplética canônica Störmer-Verlet (Velocity Verlet / kick-drift-kick).

Fornece o protocolo tipado e o passo canônico compartilhado entre
`lib/agi_hamiltonian_training.py` (Substrato 966) e
`lib/hamiltonian_cathedral.py` (Substrato 965).
"""

from __future__ import annotations

import math
from collections.abc import Callable
from typing import Protocol, TypeAlias, TypeVar, overload

import numpy as np

StateT = TypeVar("StateT", float, np.ndarray)
MassT: TypeAlias = float | np.ndarray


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
    dt_f = float(dt)
    if not math.isfinite(dt_f):
        raise ValueError("dt deve ser finito")

    if (
        isinstance(q, (int, float))
        and isinstance(p, (int, float))
        and isinstance(mass, (int, float))
    ):
        mass_f = float(mass)
        if not math.isfinite(mass_f) or mass_f <= 0.0:
            raise ValueError("mass deve ser finito e estritamente positivo")
        half_dt = 0.5 * dt_f
        q_f = float(q)
        p_f = float(p)
        p_half = p_f - half_dt * float(grad_V(q_f))
        q_new = q_f + dt_f * (p_half / mass_f)
        p_new = p_half - half_dt * float(grad_V(q_new))
        return q_new, p_new

    q_arr = np.asarray(q, dtype=float)
    p_arr = np.asarray(p, dtype=float)
    mass_arr = np.asarray(mass, dtype=float)
    if np.any(~np.isfinite(mass_arr)) or np.any(mass_arr <= 0.0):
        raise ValueError("mass deve ser finito e estritamente positivo")

    half_dt = 0.5 * dt_f
    p_half = p_arr - half_dt * np.asarray(grad_V(q_arr), dtype=float)
    q_new_arr = q_arr + dt_f * (p_half / mass_arr)
    p_new_arr = p_half - half_dt * np.asarray(grad_V(q_new_arr), dtype=float)
    return q_new_arr, p_new_arr
