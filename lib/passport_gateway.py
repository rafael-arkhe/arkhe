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
import ipaddress
import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from urllib.parse import quote, urlsplit

import aiohttp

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
_BLOCKED_METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata.goog"})
MAX_RESPONSE_BYTES = 1_048_576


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
    """
    Valida URL base de serviço externo em modo fail-closed contra SSRF e injeção.
    Exige https:// fora de loopback explícito, bloqueia user:pass@, query/fragment,
    IPs privados/RFC 1918/link-local/metadata/não-globais e caracteres de controle.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL base inválida: deve ser string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_url):
        raise ValueError("URL base inválida: caracteres de controle proibidos")
    cleaned = raw_url.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError("URL base inválida: vazia ou contém espaços")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"Esquema de URL base proibido: {scheme or '<vazio>'}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL base inválida: credenciais embutidas (user:pass@) são proibidas")
    if parsed.query or parsed.fragment:
        raise ValueError("URL base inválida: query e fragment são proibidos")

    # Valida porta explícita (lança ValueError para portas fora de 1..65535 ou malformadas)
    _ = parsed.port

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL base inválida: hostname ausente")
    host_norm = hostname.rstrip(".").lower()
    if not host_norm or host_norm in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Hostname de URL base proibido: {hostname}")

    is_explicit_loopback = host_norm == "localhost" or host_norm.endswith(".localhost")
    if not is_explicit_loopback:
        try:
            ip = ipaddress.ip_address(host_norm)
        except ValueError:
            ip = None
        if ip is not None:
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                ip = ip.ipv4_mapped
            if ip.is_loopback:
                is_explicit_loopback = True
            elif (
                ip.is_private
                or ip.is_link_local
                or ip.is_unspecified
                or ip.is_multicast
                or ip.is_reserved
                or not ip.is_global
            ):
                raise ValueError(f"Endereço IP proibido em URL base: {hostname}")

    if is_explicit_loopback:
        if not allow_loopback_http:
            raise ValueError("Loopback HTTP/URL exige allow_loopback_http=True explícito")
    elif scheme != "https":
        raise ValueError("URL base externa exige esquema https://")

    return cleaned.rstrip("/")


def _reject_non_finite_json_constant(value: str) -> Any:
    """Rejeita constantes JSON não-finitas (NaN, Infinity, -Infinity) em modo estrito F0.1."""
    raise ValueError(f"Constante JSON não-finita proibida: {value}")


def _extract_content_length(headers: Any) -> int | None:
    """Extrai e valida o cabeçalho Content-Length de forma case-insensitive."""
    if not isinstance(headers, Mapping):
        return None
    raw_value: Any = None
    for key, val in headers.items():
        if isinstance(key, str) and key.lower() == "content-length":
            raw_value = val
            break
    if raw_value is None:
        return None
    raw_str = str(raw_value).strip()
    if not raw_str:
        return None
    try:
        parsed = int(raw_str)
    except ValueError as exc:
        raise PassportGatewayError(f"Cabeçalho Content-Length inválido: {raw_str}") from exc
    if parsed < 0:
        raise PassportGatewayError(f"Cabeçalho Content-Length negativo: {parsed}")
    return parsed


async def _read_bounded_bytes(resp: Any, max_bytes: int = MAX_RESPONSE_BYTES) -> bytes:
    """Lê corpo HTTP em chunks com teto explícito de bytes em modo fail-closed."""
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise ValueError("max_bytes deve ser inteiro positivo")
    content_length = _extract_content_length(getattr(resp, "headers", None))
    if content_length is not None and content_length > max_bytes:
        raise PassportGatewayError(
            f"Resposta HTTP excede o limite de {max_bytes} bytes (Content-Length={content_length})"
        )

    content = getattr(resp, "content", None)
    if content is None or not hasattr(content, "iter_chunked"):
        raise PassportGatewayError("Resposta HTTP sem fluxo de leitura em chunks")

    chunk_size = min(65_536, max_bytes)
    buf = bytearray()
    async for chunk in content.iter_chunked(chunk_size):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise PassportGatewayError(f"Resposta HTTP excede o limite de {max_bytes} bytes")
        buf.extend(chunk)
    return bytes(buf)


async def _read_bounded_text(resp: Any, max_bytes: int = MAX_RESPONSE_BYTES) -> str:
    """Lê corpo HTTP de texto com limite explícito de bytes."""
    raw = await _read_bounded_bytes(resp, max_bytes=max_bytes)
    return raw.decode("utf-8", errors="replace")


async def _read_bounded_json(resp: Any, max_bytes: int = MAX_RESPONSE_BYTES) -> Any:
    """Lê e decodifica JSON HTTP limitado em bytes com rejeição F0.1 de NaN/Infinity."""
    raw = await _read_bounded_bytes(resp, max_bytes=max_bytes)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PassportGatewayError("Resposta JSON com codificação UTF-8 inválida") from exc
    try:
        return json.loads(text, parse_constant=_reject_non_finite_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PassportGatewayError(f"Resposta JSON inválida: {exc}") from exc


def _parse_finite_non_negative_float(raw: Any) -> float:
    """
    Converte valor de score para float finito e não-negativo em modo fail-closed.
    Rejeita bool, None, tipos inválidos, NaN, inf, -inf e valores < 0 com ValueError.
    """
    if isinstance(raw, bool) or raw is None:
        raise ValueError("Score inválido: booleano ou nulo não permitido")
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            raise ValueError("Score inválido: string vazia")
        candidate: Any = stripped
    elif isinstance(raw, (int, float)):
        candidate = raw
    else:
        raise ValueError(f"Score inválido: tipo não suportado ({type(raw).__name__})")

    try:
        value = float(candidate)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Score numérico inválido: {raw!r}") from exc

    if not math.isfinite(value) or value < 0.0:
        raise ValueError(f"Score deve ser finito e não-negativo: {raw!r}")
    return 0.0 if value == 0.0 else value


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
        payload = {
            "address": self.address,
            "is_human": self.is_human,
            "score": round(self.score, 4),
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
            self._clean_hands = ProofOfCleanHands()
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
        base_url = _validate_base_url(PASSPORT_BASE_URL, allow_loopback_http=True)
        encoded_scorer_id = quote(clean_scorer_id, safe="")
        encoded_address = quote(clean_address, safe="")
        url = f"{base_url}/registry/score/{encoded_scorer_id}/{encoded_address}"
        headers = {"X-API-Key": self.api_key}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(f"Redirecionamento HTTP bloqueado ({resp.status})")
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Passport API retornou payload JSON inesperado")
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
        base_url = _validate_base_url(PASSPORT_BASE_URL, allow_loopback_http=True)
        encoded_address = quote(clean_address, safe="")
        url = f"{base_url}/registry/stamps/{encoded_address}"
        headers = {"X-API-Key": self.api_key}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(f"Redirecionamento HTTP bloqueado ({resp.status})")
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Passport Stamps retornou payload JSON inesperado")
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
        base_url = _validate_base_url(PASSPORT_BASE_URL, allow_loopback_http=True)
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
                raise PassportGatewayError(f"Redirecionamento HTTP bloqueado ({resp.status})")
            if resp.status in (200, 201):
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("Submit Passport retornou payload JSON inesperado")
                return data
            text = await _read_bounded_text(resp)
            raise PassportGatewayError(f"Submit Passport HTTP {resp.status}: {text}")

    # ───────────────────────────────────────────────────────────────
    # ORCID — Substrato 982
    # ───────────────────────────────────────────────────────────────
    async def get_orcid_record(self, orcid_id: str) -> dict[str, Any]:
        """Consulta registro público ORCID v3.0."""
        clean_orcid_id = _validate_orcid(orcid_id)
        base_url = _validate_base_url(ORCID_BASE_URL, allow_loopback_http=True)
        encoded_orcid_id = quote(clean_orcid_id, safe="")
        url = f"{base_url}/{encoded_orcid_id}/record"
        headers = {"Accept": "application/json"}
        async with self.session.get(url, headers=headers, allow_redirects=False) as resp:
            if 300 <= resp.status < 400:
                raise PassportGatewayError(f"Redirecionamento HTTP bloqueado ({resp.status})")
            if resp.status == 200:
                data = await _read_bounded_json(resp)
                if not isinstance(data, dict):
                    raise PassportGatewayError("ORCID retornou payload JSON inesperado")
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

    async def _check_sanctions(self, address: str) -> bool:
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
            check = await self._clean_hands.check_address(address)
        except Exception:
            return False
        if check is None:
            return False
        if getattr(check, "is_sanctioned", True):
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
    ) -> HumanityProof:
        """
        Verifica se endereço é humano via Passport + ORCID canônico.
        Falha fechada em erros de API ou ausência de vínculo verificável.
        Retorna HumanityProof com seal canônico.
        """
        threshold = min_score if min_score is not None else MIN_HUMANITY_SCORE
        raw_score = 0.0
        stamps: list[StampCredential] = []
        status = VerificationStatus.PENDING
        passport_ok = False

        try:
            score_data = await self.get_passport_score(address)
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

        sanctions_clear = await self._check_sanctions(address)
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
    async def verify_dao_voter(self, address: str, orcid_id: str | None = None) -> bool:
        """
        Um endereço pode votar na DAO se:
        - É considerado humano pelo Passport (score ≥ threshold)
        - OU possui ORCID verificado
        - Não está em lista de sanções (Proof of Clean Hands)
        """
        proof = await self.is_human(address, orcid_id=orcid_id)
        return proof.is_human and proof.sanctions_clear

    # ───────────────────────────────────────────────────────────────
    # Integração Malha (972) — controle de acesso a nós
    # ───────────────────────────────────────────────────────────────
    async def verify_node_access(self, address: str, orcid_id: str | None = None) -> bool:
        """Operador de nó deve ser humano verificado ou ter ORCID."""
        return await self.verify_dao_voter(address, orcid_id)

    # ───────────────────────────────────────────────────────────────
    # Integração Axiarchy (954) — validação ética
    # ───────────────────────────────────────────────────────────────
    async def axiarchy_validate(self, address: str, action_type: str = "vote") -> dict[str, Any]:
        """
        Valida se ação do endereço passa no gate ético Axiarchy.
        action_type: vote | node_access | treasury | proposal
        """
        proof = await self.is_human(address)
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
