"""Tipos base e execução CLI do verificador Lean 4 compartilhados (L3)."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class InvariantStatus(Enum):
    VERIFIED = "verified"
    VIOLATED = "violated"
    PENDING = "pending"
    UNAVAILABLE = "unavailable"


@dataclass
class VerificationReport:
    checks: List[Tuple[str, InvariantStatus, str]] = field(default_factory=list)

    @property
    def all_verified(self) -> bool:
        return all(s == InvariantStatus.VERIFIED for _, s, _ in self.checks)

    @property
    def any_violated(self) -> bool:
        return any(s == InvariantStatus.VIOLATED for _, s, _ in self.checks)

    def to_dict(self) -> Dict:
        return {
            label: {"status": status.value, "detail": detail}
            for label, status, detail in self.checks
        }


def run_lean_verification(
    theorem_file: str,
    timeout: int = 60,
    lean_bin: str = "lean",
    *,
    compiled_label: Optional[str] = None,
    not_found_msg: str = "lean não instalado no PATH",
    timeout_msg: str = "timeout na verificação",
) -> Tuple[InvariantStatus, str]:
    """Executa o binário Lean 4 sobre `theorem_file` e retorna status e detalhe."""
    if not os.path.exists(theorem_file):
        return InvariantStatus.UNAVAILABLE, f"teorema ausente: {theorem_file}"
    try:
        proc = subprocess.run(
            [lean_bin, theorem_file],
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=os.path.dirname(theorem_file) or ".",
        )
    except FileNotFoundError:
        return InvariantStatus.UNAVAILABLE, not_found_msg
    except subprocess.TimeoutExpired:
        return InvariantStatus.UNAVAILABLE, timeout_msg
    if proc.returncode == 0:
        label = compiled_label or os.path.basename(theorem_file)
        return InvariantStatus.VERIFIED, f"{label} compilado"
    summary = (proc.stderr or proc.stdout or "").strip().splitlines()
    return InvariantStatus.VIOLATED, "; ".join(summary[-3:])


class BaseLeanValidator:
    """Classe base para validadores Lean em tempo real (L3)."""

    _LEAN_NOT_FOUND_MSG = "lean não instalado no PATH"
    _LEAN_TIMEOUT_MSG = "timeout na verificação"
    _COMPILED_LABEL: Optional[str] = None

    def __init__(self, theorem_file: str):
        self.theorem_file = theorem_file

    def verify_with_lean(
        self, timeout: int = 60, lean_bin: str = "lean"
    ) -> Tuple[InvariantStatus, str]:
        """Checa o arquivo formal com o verificador Lean 4 (se instalado)."""
        return run_lean_verification(
            self.theorem_file,
            timeout=timeout,
            lean_bin=lean_bin,
            compiled_label=self._COMPILED_LABEL,
            not_found_msg=self._LEAN_NOT_FOUND_MSG,
            timeout_msg=self._LEAN_TIMEOUT_MSG,
        )


__all__ = [
    "InvariantStatus",
    "VerificationReport",
    "run_lean_verification",
    "BaseLeanValidator",
]
