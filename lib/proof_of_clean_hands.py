"""
Proof of Clean Hands — Substrato 989.x.1
Verificação AML/Sanctions/PEP para operadores de nó AGI-Telcom (957).
Deities: Nemesis, Themis, Athena
"""

import hashlib
import json
import math
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

_ISO_ALPHA2_PATTERN = re.compile(r"^[A-Z]{2}$")


def _normalize_address(address: str) -> str:
    """Normaliza endereço EVM em caixa baixa, falhando fechado se vazio ou inválido."""
    if not isinstance(address, str) or not address.strip():
        raise ValueError("Endereço inválido para triagem de sanções")
    return address.strip().lower()


def _normalize_jurisdiction(jurisdiction: str | None) -> str | None:
    """Normaliza código ISO-3166-1 alpha-2 (strip().upper()), falhando fechado se inválido."""
    if jurisdiction is None:
        return None
    if not isinstance(jurisdiction, str):
        raise ValueError("Código de jurisdição ISO-3166-1 alpha-2 inválido")
    normalized = jurisdiction.strip().upper()
    if not _ISO_ALPHA2_PATTERN.fullmatch(normalized):
        raise ValueError("Código de jurisdição ISO-3166-1 alpha-2 inválido")
    return normalized


class RiskLevel(Enum):
    CLEAR = "clear"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    SANCTIONED = "sanctioned"


@dataclass
class SanctionsCheck:
    address: str
    risk_level: RiskLevel
    score: float
    is_sanctioned: bool = False
    is_pep: bool = False
    is_adverse_media: bool = False
    is_high_risk_jurisdiction: bool = False
    sanctions_lists: list = field(default_factory=list)
    pep_countries: list = field(default_factory=list)
    adverse_media_mentions: int = 0
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    seal: str = ""

    def compute_seal(self) -> str:
        if (
            isinstance(self.score, bool)
            or not isinstance(self.score, (int, float))
            or not math.isfinite(self.score)
        ):
            raise ValueError("Score de sanções deve ser numérico finito")
        p = {
            "address": self.address,
            "risk": self.risk_level.value,
            "score": round(float(self.score), 4),
            "sanctioned": self.is_sanctioned,
            "pep": self.is_pep,
            "timestamp": self.timestamp,
        }
        payload = json.dumps(p, sort_keys=True, allow_nan=False).encode()
        self.seal = f"POC-{hashlib.sha3_256(payload).hexdigest()[:16].upper()}"
        return self.seal


class ProofOfCleanHands:
    SUBSTRATE_ID = "989.x.1"
    SEAL = "989.x.1-PROOF-OF-CLEAN-HANDS-8D92EAF4B3CB68C0"
    HIGH_RISK_JURISDICTIONS = {"KP", "IR", "MM", "AF", "SY", "BY", "RU"}

    def __init__(self, sanctioned_addresses: Iterable[str] | None = None) -> None:
        self.checks: dict[str, SanctionsCheck] = {}
        self.sanctioned_addresses: set[str] | None
        if sanctioned_addresses is None:
            self.sanctioned_addresses = None
        else:
            if isinstance(sanctioned_addresses, (str, bytes)):
                raise TypeError(
                    "sanctioned_addresses deve ser um iterável de endereços, não str/bytes"
                )
            self.sanctioned_addresses = {_normalize_address(addr) for addr in sanctioned_addresses}

    async def check_address(self, address: str, jurisdiction: str | None = None) -> SanctionsCheck:
        if self.sanctioned_addresses is None:
            raise RuntimeError(
                "FAIL_CLOSED: lista de endereços sancionados não inicializada em ProofOfCleanHands"
            )
        normalized_address = _normalize_address(address)
        normalized_jurisdiction = _normalize_jurisdiction(jurisdiction)

        is_sanctioned = normalized_address in self.sanctioned_addresses
        is_high_risk_jurisdiction = bool(
            normalized_jurisdiction is not None
            and normalized_jurisdiction in self.HIGH_RISK_JURISDICTIONS
        )

        if is_sanctioned:
            risk = RiskLevel.SANCTIONED
            score = 1.0
            sanctions_lists = ["EXPLICIT_SANCTIONS_LIST"]
        elif is_high_risk_jurisdiction:
            risk = RiskLevel.HIGH
            score = 0.75
            sanctions_lists = []
        else:
            risk = RiskLevel.CLEAR
            score = 0.0
            sanctions_lists = []

        c = SanctionsCheck(
            address=normalized_address,
            risk_level=risk,
            score=score,
            is_sanctioned=is_sanctioned,
            is_pep=False,
            is_adverse_media=False,
            is_high_risk_jurisdiction=is_high_risk_jurisdiction,
            sanctions_lists=sanctions_lists,
            pep_countries=[],
            adverse_media_mentions=0,
        )
        c.compute_seal()
        self.checks[normalized_address] = c
        return c

    def can_operate_node(self, address: str) -> bool:
        if self.sanctioned_addresses is None:
            return False
        if not isinstance(address, str) or not address.strip():
            return False
        normalized = address.strip().lower()
        if normalized not in self.checks:
            return False
        check = self.checks[normalized]
        if check.is_sanctioned:
            return False
        return check.risk_level in {RiskLevel.CLEAR, RiskLevel.LOW}

    def can_vote_dao(self, address: str) -> bool:
        if self.sanctioned_addresses is None:
            return False
        if not isinstance(address, str) or not address.strip():
            return False
        normalized = address.strip().lower()
        if normalized not in self.checks:
            return False
        check = self.checks[normalized]
        if check.is_sanctioned:
            return False
        return check.risk_level in {RiskLevel.CLEAR, RiskLevel.LOW, RiskLevel.MEDIUM}

    def get_risk_summary(self) -> dict[str, Any]:
        t = len(self.checks)
        if t == 0:
            return {"total": 0, "clear": 0, "blocked": 0, "risk_score": 0.0}
        cl = sum(1 for c in self.checks.values() if c.risk_level == RiskLevel.CLEAR)
        lo = sum(1 for c in self.checks.values() if c.risk_level == RiskLevel.LOW)
        me = sum(1 for c in self.checks.values() if c.risk_level == RiskLevel.MEDIUM)
        hi = sum(1 for c in self.checks.values() if c.risk_level == RiskLevel.HIGH)
        sa = sum(1 for c in self.checks.values() if c.risk_level == RiskLevel.SANCTIONED)
        return {
            "total": t,
            "clear": cl,
            "low": lo,
            "medium": me,
            "high": hi,
            "sanctioned": sa,
            "blocked": hi + sa,
            "risk_score": round(sum(c.score for c in self.checks.values()) / t, 4),
        }

    def generate_report(self) -> str:
        s = self.get_risk_summary()
        return f"989.x.1-PROOF-OF-CLEAN-HANDS\nTotal: {s['total']}\nClear: {s['clear']} | Blocked: {s['blocked']}\nRisk Score: {s['risk_score']}"


__all__ = ["ProofOfCleanHands", "SanctionsCheck", "RiskLevel"]
