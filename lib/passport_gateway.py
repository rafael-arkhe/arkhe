#!/usr/bin/env python3
"""
Passport Gateway — Substrato 989.x
Verificação de humanidade via Gitcoin Passport + ORCID para governança DAO e acesso à malha.
Arquiteto ORCID: 0009-0005-2697-4668
Cross-links: 979, 954, 982, 983, 957, 958, 923, 972, 972.1, 972.4
Deities: Themis, Athena, Hermes
Status: CANONIZED_PROVISIONAL
Seal: 989-PASSPORT-GATEWAY-4B3CB68C02D21E5A
"""

import hashlib
import json
import os
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from urllib.parse import quote

import aiohttp

try:
    from .http_egress_guard import (
        DEFAULT_MAX_JSON_BYTES,
        DEFAULT_MAX_TEXT_BYTES,
        HttpEgressGuardError,
        parse_finite_float,
        read_bounded_aiohttp_json,
        read_bounded_aiohttp_text,
        validate_outbound_base_url,
    )
except ImportError:
    from http_egress_guard import (  # type: ignore[no-redef]
        DEFAULT_MAX_JSON_BYTES,
        DEFAULT_MAX_TEXT_BYTES,
        HttpEgressGuardError,
        parse_finite_float,
        read_bounded_aiohttp_json,
        read_bounded_aiohttp_text,
        validate_outbound_base_url,
    )

ProofOfCleanHands: Any
try:
    from .proof_of_clean_hands import ProofOfCleanHands as _ProofOfCleanHands
except ImportError:
    try:
        from proof_of_clean_hands import (  # type: ignore[no-redef]
            ProofOfCleanHands as _ProofOfCleanHands,
        )
    except ImportError:
        _ProofOfCleanHands = None  # type: ignore[assignment,misc]
ProofOfCleanHands = _ProofOfCleanHands

_ORCID_PATTERN = re.compile(r"^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$")
_EVM_ADDRESS_PATTERN = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SCORER_ID_PATTERN = re.compile(r"^[0-9]+$")
MAX_RESPONSE_BYTES = DEFAULT_MAX_JSON_BYTES


def _is_valid_orcid(orcid_id: str) -> bool:
    """Valida formato canônico ORCID (XXXX-XXXX-XXXX-XXX[0-9X])."""
    return isinstance(orcid_id, str) and bool(_ORCID_PATTERN.fullmatch(orcid_id.strip()))


def _is_valid_evm_address(address: str) -> bool:
    """Valida endereço EVM canônico (0x seguido de 40 dígitos hexadecimais)."""
    return isinstance(address, str) and bool(_EVM_ADDRESS_PATTERN.fullmatch(address.strip()))


def _is_valid_scorer_id(scorer_id: str) -> bool:
    """Valida identificador numérico de scorer do Gitcoin Passport."""
    return isinstance(scorer_id, str) and bool(_SCORER_ID_PATTERN.fullmatch(scorer_id.strip()))


def _validate_evm_address(address: str) -> str:
    """Normaliza e valida endereço EVM canônico, lançando ValueError se inválido."""
    if not _is_valid_evm_address(address):
        raise ValueError("Endereço EVM inválido")
    return address.strip()


def _validate_scorer_id(scorer_id: str) -> str:
    """Normaliza e valida scorer_id canônico, lançando ValueError se inválido."""
    if not _is_valid_scorer_id(scorer_id):
        raise ValueError("Scorer ID inválido")
    return scorer_id.strip()


def _validate_orcid(orcid_id: str) -> str:
    """Normaliza e valida ORCID ID canônico, lançando ValueError se inválido."""
    if not _is_valid_orcid(orcid_id):
        raise ValueError("ORCID ID inválido")
    return orcid_id.strip()


def _validate_base_url(raw_url: str, *, allow_loopback_http: bool = False) -> str:
    """Delega validação fail-closed de URL base para `http_egress_guard`."""
    return validate_outbound_base_url(raw_url, allow_http_loopback=allow_loopback_http)


async def _read_bounded_text(resp: Any, max_bytes: int = DEFAULT_MAX_TEXT_BYTES) -> str:
    """Lê corpo HTTP textual limitado em bytes via `http_egress_guard`."""
    try:
        return await read_bounded_aiohttp_text(resp, max_bytes=max_bytes)
    except HttpEgressGuardError as exc:
        raise PassportGatewayError(str(exc)) from exc


async def _read_bounded_json(resp: Any, max_bytes: int = MAX_RESPONSE_BYTES) -> Any:
    """Lê e decodifica JSON HTTP limitado em bytes (F0.1) via `http_egress_guard`."""
    try:
        return await read_bounded_aiohttp_json(resp, max_bytes=max_bytes)
    except HttpEgressGuardError as exc:
        raise PassportGatewayError(str(exc)) from exc


def _parse_finite_non_negative_float(raw: Any) -> float:
    """Converte score para float finito e não-negativo via `http_egress_guard`."""
    return parse_finite_float(raw, field_name="score", min_value=0.0)


# ═══════════════════════════════════════════════════════════════════
# Configuração de ambiente
# ═══════════════════════════════════════════════════════════════════
PASSPORT_API_KEY = os.environ.get("PASSPORT_API_KEY", "")
PASSPORT_SCORER_ID = os.environ.get("PASSPORT_SCORER_ID", "1")
ORCID_CLIENT_ID = os.environ.get("ORCID_CLIENT_ID", "")
ORCID_CLIENT_SECRET = os.environ.get("ORCID_CLIENT_SECRET", "")
PASSPORT_BASE_URL = os.environ.get("PASSPORT_BASE_URL", "https://api.scorer.gitcoin.co")
ORCID_BASE_URL = os.environ.get("ORCID_BASE_URL", "https://pub.orcid.org/v3.0")

# Thresholds canônicos da Catedral
MIN_HUMANITY_SCORE = float(os.environ.get("ARKHE_MIN_HUMANITY_SCORE", "0.75"))
MIN_PASSPORT_SCORE = float(os.environ.get("ARKHE_MIN_PASSPORT_SCORE", "20.0"))


def _validated_passport_base_url() -> str:
    """Valida e normaliza `PASSPORT_BASE_URL` antes de qualquer egresso HTTP."""
    return validate_outbound_base_url(PASSPORT_BASE_URL, allow_http_loopback=True)


def _validated_orcid_base_url() -> str:
    """Valida e normaliza `ORCID_BASE_URL` antes de qualquer egresso HTTP."""
    return validate_outbound_base_url(ORCID_BASE_URL, allow_http_loopback=True)


class VerificationStatus(Enum):
    VERIFIED = "verified"
    PENDING = "pending"
    REJECTED = "rejected"
    ERROR = "error"


@dataclass
class StampCredential:
    """Credential verificada do Passport."""

    provider: str
    issuance_date: str | None = None
    expiration_date: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class HumanityProof:
    """Prova de humanidade canônica da Catedral."""

    address: str
    is_human: bool
    score: float  # 0.0 – 1.0
    raw_passport_score: float  # Score bruto do Passport
    stamps: list[StampCredential]
    orcid_verified: bool
    orcid_id: str | None = None
    sanctions_clear: bool = False  # Proof of Clean Hands (fail-closed)
    status: VerificationStatus = VerificationStatus.PENDING
    timestamp: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    seal: str = ""
    temporal_anchor: str | None = None  # Ref. TemporalChain (923)

    def compute_seal(self) -> str:
        """Gera seal SHA3-256 canônico."""
        finite_score = parse_finite_float(self.score, field_name="score")
        payload = {
            "address": self.address,
            "is_human": self.is_human,
            "score": round(finite_score, 4),
            "orcid": self.orcid_verified,
            "sanctions": self.sanctions_clear,
            "timestamp": self.timestamp,
        }
        json_str = json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
        self.seal = f"HP-{hashlib.sha3_256(json_str.encode()).hexdigest()[:16].upper()}"
        return self.seal

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["status"] = self.status.value
        d["stamps"] = [asdict(s) for s in self.stamps]
        return d


class PassportGatewayError(Exception):
    """Erro canônico do Passport Gateway."""

    pass


class PassportGateway:
    """
    Gateway de verificação de humanidade.
    Integra Gitcoin Passport (Stamps + Scorer) e ORCID (982).
    """

    SUBSTRATE_ID = 989
    VARIANT = "x"
    SEAL = "989-PASSPORT-GATEWAY-4B3CB68C02D21E5A"

    def __init__(
        self,
        api_key: str | None = None,
        scorer_id: str | None = None,
        orcid_client_id: str | None = None,
        orcid_client_secret: str | None = None,
        session: aiohttp.ClientSession | None = None,
        orcid_bindings: dict[str, str] | None = None,
        clean_hands: Any | None = None,
        sanctions_feed: Any | None = None,
    ):
        self.api_key = api_key if api_key is not None else PASSPORT_API_KEY
        self.scorer_id = scorer_id if scorer_id is not None else PASSPORT_SCORER_ID
        self.orcid_client_id = orcid_client_id if orcid_client_id is not None else ORCID_CLIENT_ID
        self.orcid_client_secret = (
            orcid_client_secret if orcid_client_secret is not None else ORCID_CLIENT_SECRET
        )
        self._session = session
        self._owned_session = session is None
        self._orcid_bindings: dict[str, str] = {}
        if orcid_bindings:
            for addr, bound_orcid in orcid_bindings.items():
                self.register_orcid_binding(addr, bound_orcid)
        if clean_hands is not None:
            self._clean_hands = clean_hands
        elif ProofOfCleanHands is not None:
            self._clean_hands = ProofOfCleanHands(sanctions_feed=sanctions_feed)
        else:
            self._clean_hands = None

    def register_orcid_binding(self, address: str, orcid_id: str) -> None:
        """Registra vínculo canônico verificado entre endereço EVM e ORCID."""
        if not isinstance(address, str) or not address.strip():
            raise ValueError("Endereço EVM inválido para vínculo ORCID")
        if not _is_valid_orcid(orcid_id):
            raise ValueError("ORCID ID inválido")
        self._orcid_bindings[address.strip().lower()] = orcid_id.strip()

    @property
    def session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
            )
        return self._session

    async def start(self) -> None:
        """Inicializa o gateway (idempotente)."""
        _ = self.session

    async def stop(self) -> None:
        """Encerra sessões HTTP."""
        if self._owned_session and self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    # ───────────────────────────────────────────────────────────────
    # Gitcoin Passport — Scorer API
    # ───────────────────────────────────────────────────────────────
    async def get_passport_score(self, address: str) -> dict[str, Any]:
        """Obtém score de humanidade via Passport Scorer API."""
        clean_address = _validate_evm_address(address)
        clean_scorer_id = _validate_scorer_id(self.scorer_id)
        if not self.api_key:
            raise PassportGatewayError("PASSPORT_API_KEY não configurada")
        base_url = _validated_passport_base_url()
        encoded_scorer_id = quote(clean_scorer_id, safe="")
        encoded_address = quote(clean_address, safe="")
        url = f"{base_url}/registry/score/{encoded_scorer_id}/{encoded_address}"
        headers = {"X-API-Key": self.api_key}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(
                    f"Redirecionamento HTTP bloqueado ({resp.status}) em Passport API"
                )
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Passport API retornou payload JSON não-objeto")
                return data
            if resp.status == 401:
                raise PassportGatewayError("API Key inválida")
            if resp.status == 404:
                return {"score": 0, "status": "NOT_FOUND", "address": clean_address}
            text = await _read_bounded_text(resp)
            raise PassportGatewayError(f"Passport API HTTP {resp.status}: {text}")

    async def get_passport_stamps(self, address: str) -> list[StampCredential]:
        """Retorna stamps verificados de um endereço EVM."""
        clean_address = _validate_evm_address(address)
        _validate_scorer_id(self.scorer_id)
        if not self.api_key:
            raise PassportGatewayError("PASSPORT_API_KEY não configurada")
        base_url = _validated_passport_base_url()
        encoded_address = quote(clean_address, safe="")
        url = f"{base_url}/registry/stamps/{encoded_address}"
        headers = {"X-API-Key": self.api_key}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(
                    f"Redirecionamento HTTP bloqueado ({resp.status}) em Passport Stamps"
                )
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Passport Stamps retornou payload JSON não-objeto")
                items = data.get("items", [])
                stamps = []
                for item in items:
                    cred = item.get("credential", {})
                    subj = cred.get("credentialSubject", {})
                    stamps.append(
                        StampCredential(
                            provider=subj.get("provider", "unknown"),
                            issuance_date=cred.get("issuanceDate"),
                            expiration_date=cred.get("expirationDate"),
                            metadata=item,
                        )
                    )
                return stamps
            if resp.status == 404:
                return []
            text = await _read_bounded_text(resp)
            raise PassportGatewayError(f"Passport Stamps HTTP {resp.status}: {text}")

    async def submit_passport(self, address: str) -> dict[str, Any]:
        """Submete endereço para scoring (caso ainda não tenha score)."""
        clean_address = _validate_evm_address(address)
        clean_scorer_id = _validate_scorer_id(self.scorer_id)
        if not self.api_key:
            raise PassportGatewayError("PASSPORT_API_KEY não configurada")
        base_url = _validated_passport_base_url()
        url = f"{base_url}/registry/submit-passport"
        payload = {
            "address": clean_address,
            "scorer_id": clean_scorer_id,
            "signature": "",  # preenchido se necessário
            "nonce": "",
        }
        headers = {"X-API-Key": self.api_key}
        async with self.session.post(
            url, json=payload, headers=headers, allow_redirects=False
        ) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(
                    f"Redirecionamento HTTP bloqueado ({resp.status}) em Submit Passport"
                )
            if resp.status in (200, 201):
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Submit Passport retornou payload JSON não-objeto")
                return data
            text = await _read_bounded_text(resp)
            raise PassportGatewayError(f"Submit Passport HTTP {resp.status}: {text}")

    # ───────────────────────────────────────────────────────────────
    # ORCID — Substrato 982
    # ───────────────────────────────────────────────────────────────
    async def get_orcid_record(self, orcid_id: str) -> dict[str, Any]:
        """Consulta registro público ORCID v3.0."""
        clean_orcid_id = _validate_orcid(orcid_id)
        base_url = _validated_orcid_base_url()
        encoded_orcid_id = quote(clean_orcid_id, safe="")
        url = f"{base_url}/{encoded_orcid_id}/record"
        headers = {"Accept": "application/json"}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(
                    f"Redirecionamento HTTP bloqueado ({resp.status}) em ORCID"
                )
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("ORCID retornou payload JSON não-objeto")
                return data
            if resp.status == 404:
                return {}
            text = await _read_bounded_text(resp)
            raise PassportGatewayError(f"ORCID HTTP {resp.status}: {text}")

    async def verify_orcid_link(self, address: str, orcid_id: str | None = None) -> bool:
        """
        Verifica vínculo explícito e canônico entre endereço EVM e ORCID.
        Falha fechada: nunca aprova por prefixo de endereço nem pela mera
        existência de um registro ORCID público sem prova de posse.
        """
        if not isinstance(address, str) or not address.strip():
            return False
        addr_norm = address.strip().lower()
        bound_orcid = self._orcid_bindings.get(addr_norm)
        if not bound_orcid or not _is_valid_orcid(bound_orcid):
            return False
        if orcid_id is not None:
            if not _is_valid_orcid(orcid_id):
                return False
            return bound_orcid == orcid_id.strip()
        return True

    async def _check_sanctions(self, address: str, jurisdiction: str | None = None) -> bool:
        """
        Executa triagem de sanções via Proof of Clean Hands (989.x.1).
        Falha fechada (False) se o serviço estiver indisponível, falhar ou
        sinalizar risco alto/sanção.
        """
        if not isinstance(address, str) or not address.strip():
            return False
        if self._clean_hands is None:
            return False
        try:
            if jurisdiction is None:
                check = await self._clean_hands.check_address(address)
            else:
                check = await self._clean_hands.check_address(address, jurisdiction=jurisdiction)
        except Exception:
            return False
        if check is None:
            return False
        if getattr(check, "is_sanctioned", True):
            return False
        if getattr(check, "is_high_risk_jurisdiction", False):
            return False
        risk_level = getattr(check, "risk_level", None)
        if risk_level is None:
            return False
        risk_value = risk_level.value if hasattr(risk_level, "value") else str(risk_level).lower()
        if risk_value in ("high", "sanctioned"):
            return False
        return True

    # ───────────────────────────────────────────────────────────────
    # Verificação canônica de humanidade
    # ───────────────────────────────────────────────────────────────
    async def is_human(
        self,
        address: str,
        min_score: float | None = None,
        orcid_id: str | None = None,
        jurisdiction: str | None = None,
    ) -> HumanityProof:
        """
        Verifica se endereço é humano via Passport + ORCID canônico.
        Falha fechada em erros de API ou ausência de vínculo verificável.
        Retorna HumanityProof com seal canônico.
        """
        threshold = parse_finite_float(
            min_score if min_score is not None else MIN_HUMANITY_SCORE,
            field_name="min_score",
            min_value=0.0,
        )
        raw_score = 0.0
        stamps: list[StampCredential] = []
        status = VerificationStatus.PENDING
        passport_ok = False

        try:
            score_data = await self.get_passport_score(address)
            if not isinstance(score_data, dict):
                raise PassportGatewayError("Resposta de score inválida")
            raw_score = _parse_finite_non_negative_float(score_data.get("score", 0))
            stamps = await self.get_passport_stamps(address)
            passport_ok = True
            status = VerificationStatus.VERIFIED
        except (TimeoutError, PassportGatewayError, aiohttp.ClientError, TypeError, ValueError):
            raw_score = 0.0
            stamps = []
            passport_ok = False
            status = VerificationStatus.ERROR

        normalized = (
            min(raw_score / MIN_PASSPORT_SCORE, 1.0)
            if (passport_ok and MIN_PASSPORT_SCORE > 0)
            else 0.0
        )
        passport_verified = passport_ok and (normalized >= threshold)
        orcid_ok = await self.verify_orcid_link(address, orcid_id)
        if not passport_ok and orcid_ok:
            status = VerificationStatus.VERIFIED

        sanctions_clear = await self._check_sanctions(address, jurisdiction=jurisdiction)
        is_human = passport_verified or orcid_ok

        verified_orcid = (
            self._orcid_bindings.get(address.strip().lower())
            if orcid_ok and isinstance(address, str)
            else None
        )

        proof = HumanityProof(
            address=address,
            is_human=is_human,
            score=normalized,
            raw_passport_score=raw_score,
            stamps=stamps,
            orcid_verified=orcid_ok,
            orcid_id=verified_orcid,
            sanctions_clear=sanctions_clear,
            status=status,
        )
        proof.compute_seal()
        return proof

    # ───────────────────────────────────────────────────────────────
    # Integração DAO (979) — verificação de eleitor
    # ───────────────────────────────────────────────────────────────
    async def verify_dao_voter(
        self,
        address: str,
        orcid_id: str | None = None,
        jurisdiction: str | None = None,
    ) -> bool:
        """
        Um endereço pode votar na DAO se:
        - É considerado humano pelo Passport (score ≥ threshold)
        - OU possui ORCID verificado
        - Não está em lista de sanções (Proof of Clean Hands)
        """
        proof = await self.is_human(address, orcid_id=orcid_id, jurisdiction=jurisdiction)
        return proof.is_human and proof.sanctions_clear

    # ───────────────────────────────────────────────────────────────
    # Integração Malha (972) — controle de acesso a nós
    # ───────────────────────────────────────────────────────────────
    async def verify_node_access(
        self,
        address: str,
        orcid_id: str | None = None,
        jurisdiction: str | None = None,
    ) -> bool:
        """Operador de nó deve ser humano verificado ou ter ORCID."""
        return await self.verify_dao_voter(address, orcid_id=orcid_id, jurisdiction=jurisdiction)

    # ───────────────────────────────────────────────────────────────
    # Integração Axiarchy (954) — validação ética
    # ───────────────────────────────────────────────────────────────
    async def axiarchy_validate(
        self,
        address: str,
        action_type: str = "vote",
        jurisdiction: str | None = None,
    ) -> dict[str, Any]:
        """
        Valida se ação do endereço passa no gate ético Axiarchy.
        action_type: vote | node_access | treasury | proposal
        """
        proof = await self.is_human(address, jurisdiction=jurisdiction)
        approved = proof.is_human and proof.sanctions_clear

        return {
            "address": address,
            "action": action_type,
            "approved": approved,
            "humanity_score": proof.score,
            "orcid_verified": proof.orcid_verified,
            "sanctions_clear": proof.sanctions_clear,
            "seal": proof.seal,
            "substrate": f"{self.SUBSTRATE_ID}.{self.VARIANT}",
        }

    # ───────────────────────────────────────────────────────────────
    # Relatório canônico
    # ───────────────────────────────────────────────────────────────
    def generate_report(self) -> str:
        """Gera relatório canônico do substrato."""
        return f"""
╔══════════════════════════════════════════════════════════════════╗
║  ARKHE CATHEDRAL — SUBSTRATO {self.SUBSTRATE_ID}.{self.VARIANT}: PASSPORT-GATEWAY        ║
║  Themis julga; Athena sabe; Hermes entrega a identidade           ║
╠══════════════════════════════════════════════════════════════════╣
  Seal: {self.SEAL}
  Status: CANONIZED_PROVISIONAL
  Cross-links: [979, 954, 982, 983, 957, 958, 923, 972, 972.1, 972.4]
  Deities: Themis, Athena, Hermes
  Threshold Humanity Score: {MIN_HUMANITY_SCORE}
  Min Passport Score: {MIN_PASSPORT_SCORE}
  API Key configurada: {"Sim" if self.api_key else "Não (modo simulação)"}
  ORCID Client configurado: {"Sim" if self.orcid_client_id else "Não"}
╚══════════════════════════════════════════════════════════════════╝
"""
