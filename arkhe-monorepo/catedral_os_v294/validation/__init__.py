# validation/__init__.py
"""Validação dos invariantes I319-I323 (L3) — v294.0."""

from validation.lean_validator import (
    InvariantStatus,
    MiniLeanValidator,
    VerificationReport,
)

VALIDATION_VERSION = "v294.0"

__all__ = [
    "MiniLeanValidator",
    "InvariantStatus",
    "VerificationReport",
    "VALIDATION_VERSION",
]
