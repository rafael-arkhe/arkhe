# validation/__init__.py
"""Validação dos invariantes I238-I241 e I255-I257 (L3) — v280.0."""

from validation.lean_validator import (
    InvariantStatus,
    MiniLeanValidator,
    VerificationReport,
)

VALIDATION_VERSION = "v280.0"

__all__ = [
    "MiniLeanValidator",
    "InvariantStatus",
    "VerificationReport",
    "VALIDATION_VERSION",
]
