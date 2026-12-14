# =============================================================================
# BLOCO 470 v13 — DID via DNS / did:web (O2)
# did_web_server_v13.py
#
# Servidor para hosting e resolução de DIDs did:web com suporte a DNS e DNSSEC.
#
# Requer: pip install flask flask-cors dnspython requests
# Env:    DID_DOMAIN, DID_DOCUMENTS_DIR, DNS_SERVER, DID_ADMIN_TOKEN, DID_CORS_ORIGINS
# Uso:    python did_web_server_v13.py
# =============================================================================
import hashlib
import hmac
import json
import logging
import os
import re
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import dns.rdatatype
import dns.resolver
from flask import Flask, jsonify, request
from flask_cors import CORS

try:
    from .did_web_security import (
        DIDResolutionError,
        DIDResponseSizeError,
        DIDTargetValidationError,
        fetch_did_document,
        parse_and_validate_did_web,
        validate_did_web_target,
    )
except ImportError:
    from did_web_security import (
        DIDResolutionError,
        DIDResponseSizeError,
        DIDTargetValidationError,
        fetch_did_document,
        parse_and_validate_did_web,
        validate_did_web_target,
    )

logger = logging.getLogger(__name__)


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated explicit HTTP(S) CORS origins, rejecting wildcards and malformed entries."""
    if not raw:
        return ()
    origins: list[str] = []
    seen: set[str] = set()
    for entry in raw.split(","):
        trimmed = entry.strip()
        if not trimmed:
            continue
        if "*" in trimmed:
            logger.warning("Ignoring wildcard CORS origin entry in DID_CORS_ORIGINS: %s", trimmed)
            continue
        if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in trimmed):
            logger.warning("Ignoring invalid CORS origin entry in DID_CORS_ORIGINS: %s", trimmed)
            continue
        if "?" in trimmed or "#" in trimmed:
            logger.warning("Ignoring invalid CORS origin entry in DID_CORS_ORIGINS: %s", trimmed)
            continue
        parsed = urllib.parse.urlsplit(trimmed)
        try:
            _ = parsed.port
        except ValueError:
            logger.warning("Ignoring invalid CORS origin entry in DID_CORS_ORIGINS: %s", trimmed)
            continue
        valid_scheme = parsed.scheme in ("http", "https")
        has_host = bool(parsed.hostname) and not parsed.netloc.endswith(":")
        has_userinfo = parsed.username is not None or parsed.password is not None
        has_no_path_or_query = parsed.path == "" and parsed.query == "" and parsed.fragment == ""
        if not valid_scheme or not has_host or has_userinfo or not has_no_path_or_query:
            logger.warning("Ignoring invalid CORS origin entry in DID_CORS_ORIGINS: %s", trimmed)
            continue
        if trimmed not in seen:
            seen.add(trimmed)
            origins.append(trimmed)
    return tuple(origins)


def _get_allowed_cors_origins() -> tuple[str, ...]:
    """Return configured explicit CORS allowlist for /api/* routes from DID_CORS_ORIGINS."""
    return _parse_cors_origins(os.environ.get("DID_CORS_ORIGINS"))


app = Flask(__name__)
CORS(
    app,
    resources={
        r"^/\.well-known/did\.json$": {
            "origins": "*",
            "methods": ["GET"],
            "send_wildcard": True,
        },
        r"^/(?!api/).+/did\.json$": {
            "origins": "*",
            "methods": ["GET"],
            "send_wildcard": True,
        },
    },
)


@app.after_request
def _apply_api_cors_headers(response):
    """Apply explicit non-wildcard CORS allowlist to /api/* routes (deny-by-default)."""
    if not request.path.startswith("/api/"):
        return response
    origin = request.headers.get("Origin")
    if origin and origin in _get_allowed_cors_origins():
        response.headers["Access-Control-Allow-Origin"] = origin
        response.vary.add("Origin")
        if request.method == "OPTIONS":
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = (
                "Authorization, Content-Type, X-API-Key"
            )
    return response


# ============================================================================
# CONFIGURAÇÃO
# ============================================================================

DID_DOCUMENTS_DIR = os.environ.get(
    "DID_DOCUMENTS_DIR", os.path.join(os.path.dirname(__file__), "documents")
)
DOMAIN = os.environ.get("DID_DOMAIN", "catedral.os")
DNS_SERVER = os.environ.get("DNS_SERVER", "8.8.8.8")

_DID_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]*$")


def _normalize_did_path_segments(
    path: str | None,
    *,
    allow_colon_separator: bool = False,
) -> tuple[str, ...]:
    """Validate and split a relative DID path into safe path segments."""
    if path is None:
        return ()

    if not isinstance(path, str):
        raise ValueError("DID path must be a string")

    if not path or "\x00" in path or "\\" in path:
        raise ValueError("Invalid DID path")

    if path.startswith("/") or path.endswith("/"):
        raise ValueError("DID path must not start or end with '/'")

    if allow_colon_separator:
        if path.startswith(":") or path.endswith(":"):
            raise ValueError("DID path must not start or end with ':'")
        normalized = path.replace(":", "/")
    else:
        normalized = path

    segments = normalized.split("/")
    for segment in segments:
        if not segment or segment in {".", ".."} or segment.startswith("."):
            raise ValueError(f"Invalid DID path segment: {segment!r}")
        if not _DID_SEGMENT_RE.match(segment):
            raise ValueError(f"Disallowed characters in DID path segment: {segment!r}")

    return tuple(segments)


def _resolve_did_file_path(
    path: str | None = None,
    *,
    allow_colon_separator: bool = False,
) -> Path:
    """Resolve a DID document path strictly confined inside DID_DOCUMENTS_DIR."""
    base_dir = Path(DID_DOCUMENTS_DIR).resolve()

    if path is None:
        target = base_dir / ".well-known" / "did.json"
    else:
        segments = _normalize_did_path_segments(
            path,
            allow_colon_separator=allow_colon_separator,
        )
        target = base_dir.joinpath(*segments, "did.json")

    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(base_dir) or resolved_target == base_dir:
        raise ValueError("Resolved DID path escapes DID_DOCUMENTS_DIR")

    return resolved_target


def _verify_admin_auth():
    """Verify constant-time Bearer token or X-API-Key against DID_ADMIN_TOKEN."""
    expected_token = os.environ.get("DID_ADMIN_TOKEN", "").strip()
    if not expected_token:
        return jsonify({"error": "DID creation authentication is not configured"}), 503

    provided_token = ""
    auth_header = request.headers.get("Authorization", "").strip()
    if auth_header:
        parts = auth_header.split(None, 1)
        if len(parts) == 2 and parts[0].lower() == "bearer":
            provided_token = parts[1].strip()
    else:
        provided_token = request.headers.get("X-API-Key", "").strip()

    if not provided_token or not hmac.compare_digest(provided_token, expected_token):
        return jsonify({"error": "Unauthorized"}), 401

    return None


# ============================================================================
# GERENCIAMENTO DE DID DOCUMENTS
# ============================================================================


class DIDWebManager:
    """
    Gerenciador de DIDs did:web com suporte a DNS e DNSSEC.
    Conforme a especificação W3C did:web.
    """

    @staticmethod
    def create_did_document(did: str, public_key: str, services: list = None) -> dict:
        """Cria um documento DID W3C."""
        return {
            "@context": "https://www.w3.org/ns/did/v1",
            "id": did,
            "verification_method": [
                {
                    "id": f"{did}#key-1",
                    "type": "Ed25519VerificationKey2020",
                    "controller": did,
                    "publicKeyMultibase": public_key,
                }
            ],
            "authentication": [f"{did}#key-1"],
            "assertionMethod": [f"{did}#key-1"],
            "service": services or [],
            "created": datetime.now(timezone.utc).isoformat(),
            "updated": datetime.now(timezone.utc).isoformat(),
        }

    @staticmethod
    def host_did(domain: str, did_document: dict, path: str | None = None) -> str:
        """
        Hospeda um documento DID no domínio especificado.
        - path None  -> /.well-known/did.json  (did:web:example.com)
        - path "u/a" -> /u/a/did.json          (did:web:example.com:u:a)
        - path "u:a" -> /u/a/did.json          (did:web:example.com:u:a)
        """
        file_path = _resolve_did_file_path(path, allow_colon_separator=True)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        base_dir = Path(DID_DOCUMENTS_DIR).resolve()
        resolved_target = file_path.resolve()
        if not resolved_target.is_relative_to(base_dir) or resolved_target == base_dir:
            raise ValueError("Resolved DID path escapes DID_DOCUMENTS_DIR")
        with open(resolved_target, "w", encoding="utf-8") as f:
            json.dump(did_document, f, indent=2)
        return str(resolved_target)

    @staticmethod
    def resolve_did_web(did: str, use_dns: bool = True) -> dict:
        """
        Resolve um DID did:web via DNS/HTTPS com validação de alvo outbound.
        did:web:example.com        -> https://example.com/.well-known/did.json
        did:web:example.com:u:a    -> https://example.com/u/a/did.json
        """
        hostname, _port, _path, _url = parse_and_validate_did_web(did)

        # Resolve via DNS primeiro (TXT _did.<domain>), se configurado
        if use_dns:
            dns_result = DIDWebManager._resolve_via_dns(hostname)
            if dns_result:
                return dns_result

        # Fallback: HTTPS com validação de IP global e pinagem contra DNS rebinding
        try:
            target = validate_did_web_target(did)
        except DIDResolutionError as e:
            print(f"DNS resolution failed: {e}")
            return None

        try:
            return fetch_did_document(target, timeout=10)
        except (DIDResponseSizeError, Exception) as e:
            print(f"HTTP resolution failed: {e}")

        return None

    @staticmethod
    def check_dnssec(domain: str) -> bool:
        """Verifica se a zona responde com AD bit (DNSSEC validado)."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [DNS_SERVER]
            resolver.use_edns(0, 4096, True)
            answers = resolver.resolve(domain, "A", want_dnssec=True)
            return "ad" in str(answers.response.flags)
        except Exception:
            return False

    @staticmethod
    def _resolve_via_dns(domain: str) -> dict:
        """Resolve DID via DNS TXT com suporte a DNSSEC e validação de alvo."""
        hostname, _port, _path, _url = parse_and_validate_did_web(f"did:web:{domain}")
        try:
            resolver = dns.resolver.Resolver()
            resolver.nameservers = [DNS_SERVER]

            answers = resolver.resolve(
                f"_did.{hostname}", dns.rdatatype.TXT, raise_on_no_answer=False
            )
            if answers:
                for answer in answers:
                    for string in answer.strings:
                        txt_value = string.decode("utf-8", errors="strict").strip()
                        if txt_value.startswith("did:web:"):
                            return DIDWebManager.resolve_did_web(txt_value, use_dns=False)

            # Fallback: arquivo .well-known
            target = validate_did_web_target(f"did:web:{hostname}")
            return fetch_did_document(target, timeout=5)
        except DIDTargetValidationError:
            raise
        except (dns.resolver.NoAnswer, DIDResolutionError):
            pass
        except Exception as e:
            print(f"DNS resolution failed: {e}")

        return None

    @staticmethod
    def did_hash(did: str) -> str:
        """Hash auxiliar para rastreamento no TemporalChain."""
        return hashlib.sha256(did.encode()).hexdigest()


# ============================================================================
# ENDPOINTS PARA DID WEB
# ============================================================================


@app.route("/.well-known/did.json", methods=["GET"])
def serve_did_json():
    """Serve o documento DID para o domínio raiz."""
    try:
        file_path = _resolve_did_file_path(None)
        with open(file_path, encoding="utf-8") as f:
            return jsonify(json.load(f))
    except ValueError:
        return jsonify({"error": "Invalid DID path"}), 400
    except FileNotFoundError:
        return jsonify({"error": "DID document not found"}), 404


@app.route("/<path:path>/did.json", methods=["GET"])
def serve_did_path(path):
    """Serve o documento DID para um path específico."""
    try:
        file_path = _resolve_did_file_path(path, allow_colon_separator=False)
        with open(file_path, encoding="utf-8") as f:
            return jsonify(json.load(f))
    except ValueError:
        return jsonify({"error": "Invalid DID path"}), 400
    except FileNotFoundError:
        return jsonify({"error": "DID document not found"}), 404


@app.route("/api/did/web/create", methods=["POST"])
def create_did_web():
    """Cria e hospeda um novo DID web."""
    auth_error = _verify_admin_auth()
    if auth_error is not None:
        return auth_error

    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid JSON payload"}), 400

    domain = data.get("domain", DOMAIN)
    public_key = data.get("public_key")
    raw_path = data.get("path")

    if not public_key:
        return jsonify({"error": "public_key required"}), 400

    try:
        segments = _normalize_did_path_segments(raw_path, allow_colon_separator=True)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    did = f"did:web:{domain}"
    if segments:
        did = f"{did}:{':'.join(segments)}"

    document = DIDWebManager.create_did_document(did, public_key, data.get("services"))
    try:
        DIDWebManager.host_did(domain, document, "/".join(segments) if segments else None)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    url = (
        f"https://{domain}/{'/'.join(segments)}/did.json"
        if segments
        else f"https://{domain}/.well-known/did.json"
    )

    return jsonify(
        {
            "did": did,
            "document": document,
            "url": url,
            "sha256": DIDWebManager.did_hash(did),
        }
    )


@app.route("/api/did/web/resolve/<path:did>", methods=["GET"])
def resolve_did_web(did):
    """Resolve um DID web."""
    if not did.startswith("did:web:"):
        did = f"did:web:{did}"

    try:
        document = DIDWebManager.resolve_did_web(did)
    except DIDTargetValidationError as exc:
        return jsonify({"error": f"Invalid DID target: {exc}"}), 400

    if document:
        return jsonify(document)
    return jsonify({"error": "DID not found"}), 404


@app.route("/api/did/web/dnssec/<domain>", methods=["GET"])
def did_dnssec_status(domain):
    """Verifica o estado DNSSEC do domínio que publica o DID."""
    return jsonify(
        {
            "domain": domain,
            "ad_bit": DIDWebManager.check_dnssec(domain),
        }
    )


if __name__ == "__main__":
    os.makedirs(os.path.join(DID_DOCUMENTS_DIR, ".well-known"), exist_ok=True)
    app.run(host="0.0.0.0", port=8020)
