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
from typing import Any, Protocol, runtime_checkable

_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-f]{40}$")
_ISO_ALPHA2_RE = re.compile(r"^[A-Z]{2}$")


@runtime_checkable
class SanctionsFeed(Protocol):
    """Contrato determinístico e verificável de feed/lista de sanções (OFAC/UN)."""

    @property
    def sanctioned_addresses(self) -> frozenset[str]:
        """Conjunto canônico de endereços EVM sancionados."""
        ...

    @property
    def version(self) -> str:
        """Versão identificável do snapshot da lista de sanções."""
        ...

    @property
    def source_name(self) -> str:
        """Nome da fonte autoritativa (ex.: OFAC/UN)."""
        ...


@dataclass(frozen=True)
class StaticSanctionsFeed:
    """Implementação determinística imutável de `SanctionsFeed` baseada em snapshot."""

    sanctioned_addresses: frozenset[str]
    version: str = "1.0"
    source_name: str = "OFAC/UN"
    sanctions_lists: tuple[str, ...] = ("OFAC", "UN")


def _normalize_address(address: str) -> str:
    """Normaliza endereço em caixa baixa, falhando fechado se vazio ou inválido."""
    if not isinstance(address, str) or not address.strip():
        raise ValueError("Endereço inválido para triagem de sanções")
    return address.strip().lower()


def _normalize_evm_address(address: Any) -> str | None:
    """Normaliza endereço EVM para minúsculas e valida formato canônico `^0x[0-9a-f]{40}$`."""
    if not isinstance(address, str):
        return None
    normalized = address.strip().lower()
    if not _EVM_ADDRESS_RE.fullmatch(normalized):
        return None
    return normalized


def _normalize_jurisdiction(jurisdiction: str | None) -> str | None:
    """Normaliza código ISO-3166-1 alpha-2 (strip().upper()), falhando fechado se inválido."""
    if jurisdiction is None:
        return None
    if not isinstance(jurisdiction, str):
        raise ValueError("Código de jurisdição ISO-3166-1 alpha-2 inválido")
    normalized = jurisdiction.strip().upper()
    if not _ISO_ALPHA2_RE.fullmatch(normalized):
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
    sanctions_lists: list[str] = field(default_factory=list)
    pep_countries: list[str] = field(default_factory=list)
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
            "is_high_risk_jurisdiction": self.is_high_risk_jurisdiction,
            "sanctions_lists": list(self.sanctions_lists),
            "timestamp": self.timestamp,
        }
        payload = json.dumps(p, sort_keys=True, ensure_ascii=False, allow_nan=False)
        self.seal = f"POC-{hashlib.sha3_256(payload.encode('utf-8')).hexdigest()[:16].upper()}"
        return self.seal


class ProofOfCleanHands:
    SUBSTRATE_ID = "989.x.1"
    SEAL = "989.x.1-PROOF-OF-CLEAN-HANDS-8D92EAF4B3CB68C0"
    HIGH_RISK_JURISDICTIONS = frozenset({"KP", "IR", "MM", "AF", "SY", "BY", "RU"})

    def __init__(
        self,
        sanctions_feed: SanctionsFeed | None = None,
        sanctioned_addresses: Iterable[str] | None = None,
    ) -> None:
        """
        Inicializa o verificador de sanções sobre a fonte única `SanctionsFeed`.

        `sanctioned_addresses` é mantido apenas como atalho de compatibilidade e
        deve converter internamente para `StaticSanctionsFeed(source_name="EXPLICIT_SANCTIONS_LIST",
        version="inline", sanctioned_addresses=frozenset(...))`, preservando o
        contrato fail-closed de `sanctions_feed`.
        """
        if sanctions_feed is not None and sanctioned_addresses is not None:
            raise ValueError("Configure apenas sanctions_feed ou sanctioned_addresses, não ambos")
        self.sanctions_feed: SanctionsFeed | None = sanctions_feed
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

    @classmethod
    def _parse_jurisdiction(cls, jurisdiction: str | None) -> tuple[bool, bool]:
        """Valida código ISO-3166-1 alpha-2 (`^[A-Z]{2}$`) e identifica alto risco."""
        if jurisdiction is None:
            return True, False
        if not isinstance(jurisdiction, str):
            return False, False
        normalized = jurisdiction.strip().upper()
        if not _ISO_ALPHA2_RE.fullmatch(normalized):
            return False, False
        return True, normalized in cls.HIGH_RISK_JURISDICTIONS

    def _resolve_sanctions_feed(self) -> tuple[frozenset[str], list[str]] | None:
        """
        Carrega e normaliza o conjunto de endereços sancionados do feed configurado.
        Retorna None (fail-closed) se nenhum feed estiver configurado, se o feed
        estiver vazio, malformado ou indisponível.
        """
        feed = self.sanctions_feed
        if feed is None:
            return None
        try:
            source_name = feed.source_name
            version = feed.version
            raw_addresses = feed.sanctioned_addresses
        except Exception:
            return None

        if not isinstance(source_name, str) or not source_name.strip():
            return None
        if not isinstance(version, str) or not version.strip():
            return None
        if isinstance(raw_addresses, (str, bytes)) or not isinstance(
            raw_addresses, (frozenset, set, tuple, list)
        ):
            return None
        if len(raw_addresses) == 0:
            return None

        normalized_addresses: set[str] = set()
        for raw_addr in raw_addresses:
            norm_addr = _normalize_evm_address(raw_addr)
            if norm_addr is None:
                return None
            normalized_addresses.add(norm_addr)

        raw_lists = getattr(feed, "sanctions_lists", None)
        if (
            isinstance(raw_lists, (tuple, list, frozenset, set))
            and len(raw_lists) > 0
            and all(isinstance(item, str) and item.strip() for item in raw_lists)
        ):
            sanctions_lists = [item.strip() for item in raw_lists]
        else:
            sanctions_lists = [source_name.strip()]

        return frozenset(normalized_addresses), sanctions_lists

    async def check_address(self, address: str, jurisdiction: str | None = None) -> SanctionsCheck:
        if self.sanctions_feed is None and self.sanctioned_addresses is None:
            raise RuntimeError(
                "FAIL_CLOSED: lista/feed de endereços sancionados não inicializado em ProofOfCleanHands"
            )

        if self.sanctioned_addresses is not None:
            stored_addr = _normalize_address(address)
            normalized_jurisdiction = _normalize_jurisdiction(jurisdiction)
            is_sanctioned = stored_addr in self.sanctioned_addresses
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
        else:
            norm_addr = _normalize_evm_address(address)
            jurisdiction_valid, is_high_risk_jurisdiction = self._parse_jurisdiction(jurisdiction)
            resolved_feed = self._resolve_sanctions_feed()
            stored_addr = (
                norm_addr
                if norm_addr is not None
                else (address.strip().lower() if isinstance(address, str) else "")
            )
            if resolved_feed is None or norm_addr is None:
                risk = RiskLevel.HIGH
                score = 0.85
                is_sanctioned = False
                sanctions_lists = []
            else:
                sanctioned_set, feed_lists = resolved_feed
                if norm_addr in sanctioned_set:
                    risk = RiskLevel.SANCTIONED
                    score = 1.0
                    is_sanctioned = True
                    sanctions_lists = list(feed_lists)
                elif not jurisdiction_valid or is_high_risk_jurisdiction:
                    risk = RiskLevel.HIGH
                    score = 0.85
                    is_sanctioned = False
                    sanctions_lists = []
                else:
                    risk = RiskLevel.CLEAR
                    score = 0.0
                    is_sanctioned = False
                    sanctions_lists = []

        c = SanctionsCheck(
            address=stored_addr,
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
        self.checks[stored_addr] = c
        return c

    def _lookup_checked(self, address: str) -> SanctionsCheck | None:
        if self.sanctions_feed is None and self.sanctioned_addresses is None:
            return None
        if self.sanctions_feed is not None:
            normalized = _normalize_evm_address(address)
        else:
            if not isinstance(address, str) or not address.strip():
                return None
            normalized = address.strip().lower()
        if normalized is None or normalized not in self.checks:
            return None
        return self.checks[normalized]

    def can_operate_node(self, address: str) -> bool:
        check = self._lookup_checked(address)
        if check is None or check.is_sanctioned or check.is_high_risk_jurisdiction:
            return False
        return check.risk_level in {RiskLevel.CLEAR, RiskLevel.LOW}

    def can_vote_dao(self, address: str) -> bool:
        check = self._lookup_checked(address)
        if check is None or check.is_sanctioned or check.is_high_risk_jurisdiction:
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


__all__ = [
    "ProofOfCleanHands",
    "SanctionsCheck",
    "SanctionsFeed",
    "StaticSanctionsFeed",
    "RiskLevel",
]
