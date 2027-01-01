"""Interface pública e contrato canônico do subsistema LedgerV0616 (v0.6.16).

Este módulo define a fronteira de contrato (Protocolos, constantes de escopo
epistêmico e registro SHA-256 dos artefatos canônicos) separadamente da
implementação concreta dos módulos `crypto_and_locks_v0616`,
`domain_semantics_v0616` e `ledger_v0616`.
"""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from .crypto_and_locks_v0616 import (
    HEX64_RE,
    HEX128_RE,
    SAFE_ID_RE,
    AdjudicationError,
    AuthorityTrustStore,
    FaultInjectedError,
    IntegrityError,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    canonical_bytes,
    canonical_json,
    is_hex64,
    sha256_bytes,
    sha256_file,
    sha256_json,
    strict_json_load,
    strict_json_load_v0616,
    strict_json_loads,
    strict_json_loads_v0616,
    validate_hex64,
    validate_identifier,
    validate_sig_hex,
)
from .domain_semantics_v0616 import (
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
)
from .ledger_v0616 import (
    AnchorAuthorityService,
    LedgerV0616,
    activate_reserved_ledger,
    quarantine_and_recover_segment,
    register_new_ledger,
    reserve_new_ledger,
)

CONTRACT_VERSION = "0.6.16"
POLICY_VERSION = "ocrh-policy-v0.6.16"
AUTHORITY_SCOPE = "ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM"
ANCHOR_DEPLOYMENT_SCOPE = "LOCAL_SIGNED_ANCHOR_FILE_NOT_REMOTE_IMMUTABLE_SERVICE"

CANONICAL_SOURCE_SHA256: dict[str, str] = {
    "crypto_and_locks_v0616.py": (
        "c2689cf6844e2f21fb07d36a4a757a6398a56f18eec0860a0d4782e59cffce8f"
    ),
    "domain_semantics_v0616.py": (
        "e28aea2dee98091ab5550b97555dda63cfa6287a4206edc1a1ea42b0278d7b96"
    ),
    "ledger_v0616.py": ("e0935a4f5e22f6de76803de2a2026f128efff25886f92044087e26b529a7f3ee"),
    "test_ledger_v0616.py": ("e1da2eeba997bb954418156afc4049fffb079e81b6b43e8532bcb9dfc98cb9af"),
}


@runtime_checkable
class PrincipalSignerProtocol(Protocol):
    """Contrato mínimo de assinante Ed25519 por principal."""

    principal_id: str
    role: str

    def public_key_hex(self) -> str: ...

    def sign_obj(self, domain: str, obj: dict[str, Any]) -> str: ...


@runtime_checkable
class AuthorityTrustStoreProtocol(Protocol):
    """Contrato mínimo do repositório público de confiança Ed25519."""

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Any,
        active: bool = True,
    ) -> None: ...

    def trust_store_digest(self) -> str: ...


@runtime_checkable
class AnchorAuthorityProtocol(Protocol):
    """Contrato mínimo do serviço local de ancoragem assinada."""

    allowed_root: str
    trust_store: Any

    def initialize_empty_registry(self) -> dict[str, Any]: ...

    def get_entry(self, ledger_path: str) -> dict[str, Any] | None: ...


@runtime_checkable
class LedgerV0616Protocol(Protocol):
    """Contrato operacional público do LedgerV0616 (H-165..H-172)."""

    persist_path: str

    def register_evidence(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def adjudicate_evidence(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def issue_m4_receipt(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def transition(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def register_dependency(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def close_dependency(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def open_mandatory_inv(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def close_mandatory_inv(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def resume_from_recovery(self, *args: Any, **kwargs: Any) -> dict[str, Any]: ...

    def verify_ledger_integrity(self) -> dict[str, Any]: ...


__all__ = [
    "ANCHOR_DEPLOYMENT_SCOPE",
    "AUTHORITY_SCOPE",
    "AdjudicationError",
    "AnchorAuthorityProtocol",
    "AnchorAuthorityService",
    "AuthorityTrustStore",
    "AuthorityTrustStoreProtocol",
    "CANONICAL_SOURCE_SHA256",
    "CONTRACT_VERSION",
    "FaultInjectedError",
    "HEX64_RE",
    "HEX128_RE",
    "IntegrityError",
    "KernelFileLock",
    "LedgerV0616",
    "LedgerV0616Protocol",
    "MultiKernelFileLock",
    "POLICY_VERSION",
    "PrincipalSigner",
    "PrincipalSignerProtocol",
    "ProjectionV0616",
    "SAFE_ID_RE",
    "activate_reserved_ledger",
    "apply_event_semantic",
    "canonical_bytes",
    "canonical_json",
    "compute_m4_pass",
    "is_hex64",
    "quarantine_and_recover_segment",
    "register_new_ledger",
    "replay_v0616",
    "reserve_new_ledger",
    "sha256_bytes",
    "sha256_file",
    "sha256_json",
    "sign_and_finalize_event",
    "strict_json_load",
    "strict_json_load_v0616",
    "strict_json_loads",
    "strict_json_loads_v0616",
    "validate_hex64",
    "validate_identifier",
    "validate_sig_hex",
]
