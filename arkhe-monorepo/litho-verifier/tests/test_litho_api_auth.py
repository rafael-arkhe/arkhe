#!/usr/bin/env python3
"""Testes de consumidor/integração para bind loopback e autenticação Bearer da Litho API."""

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

LITHO_DIR = Path(__file__).resolve().parent.parent
if str(LITHO_DIR) not in sys.path:
    sys.path.insert(0, str(LITHO_DIR))

import litho_api  # noqa: E402

SAMPLE_SPEC = "Quantum X Shape: feature_size_xy = 100 nm"


def test_validate_rejects_missing_or_invalid_bearer_token(monkeypatch: pytest.MonkeyPatch) -> None:
    """POST /validate falha fechado (503 sem token configurado; 401 sem/com Bearer inválido)."""
    client = TestClient(litho_api.app)

    # Sem LITHO_API_TOKEN configurado: fail-closed (503)
    monkeypatch.delenv("LITHO_API_TOKEN", raising=False)
    resp_unconfigured = client.post(
        "/validate",
        json={"text": SAMPLE_SPEC, "output_format": "json"},
    )
    assert resp_unconfigured.status_code == 503

    # Com LITHO_API_TOKEN configurado: rejeita ausente, esquema inválido e token errado (401)
    monkeypatch.setenv("LITHO_API_TOKEN", "segredo-litho-teste-123")

    resp_missing = client.post(
        "/validate",
        json={"text": SAMPLE_SPEC, "output_format": "json"},
    )
    assert resp_missing.status_code == 401
    assert resp_missing.headers.get("www-authenticate") == "Bearer"

    resp_wrong_scheme = client.post(
        "/validate",
        json={"text": SAMPLE_SPEC, "output_format": "json"},
        headers={"Authorization": "Basic dXNlcjpwYXNz"},
    )
    assert resp_wrong_scheme.status_code == 401

    resp_invalid = client.post(
        "/validate",
        json={"text": SAMPLE_SPEC, "output_format": "json"},
        headers={"Authorization": "Bearer token-incorreto"},
    )
    assert resp_invalid.status_code == 401

    # Com Bearer válido: aceita (200)
    resp_valid = client.post(
        "/validate",
        json={"text": SAMPLE_SPEC, "output_format": "json"},
        headers={"Authorization": "Bearer segredo-litho-teste-123"},
    )
    assert resp_valid.status_code == 200
    assert resp_valid.json()["status"] == "ok"


def test_validate_file_and_equipment_require_bearer_token(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """POST /validate/file e GET /equipment exigem Bearer; GET / e /health seguem públicos."""
    client = TestClient(litho_api.app)

    # Sem LITHO_API_TOKEN configurado
    monkeypatch.delenv("LITHO_API_TOKEN", raising=False)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200
    assert client.get("/equipment").status_code == 503
    assert (
        client.post(
            "/validate/file",
            files={"file": ("spec.txt", SAMPLE_SPEC.encode("utf-8"), "text/plain")},
            data={"output_format": "json"},
        ).status_code
        == 503
    )

    # Com LITHO_API_TOKEN configurado
    monkeypatch.setenv("LITHO_API_TOKEN", "segredo-litho-teste-456")

    assert client.get("/equipment").status_code == 401
    assert (
        client.get(
            "/equipment",
            headers={"Authorization": "Bearer invalido"},
        ).status_code
        == 401
    )
    resp_equip = client.get(
        "/equipment",
        headers={"Authorization": "Bearer segredo-litho-teste-456"},
    )
    assert resp_equip.status_code == 200
    assert len(resp_equip.json()["equipment"]) > 0

    assert (
        client.post(
            "/validate/file",
            files={"file": ("spec.txt", SAMPLE_SPEC.encode("utf-8"), "text/plain")},
            data={"output_format": "json"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/validate/file",
            files={"file": ("spec.txt", SAMPLE_SPEC.encode("utf-8"), "text/plain")},
            data={"output_format": "json"},
            headers={"Authorization": "Bearer invalido"},
        ).status_code
        == 401
    )
    resp_file = client.post(
        "/validate/file",
        files={"file": ("spec.txt", SAMPLE_SPEC.encode("utf-8"), "text/plain")},
        data={"output_format": "json"},
        headers={"Authorization": "Bearer segredo-litho-teste-456"},
    )
    assert resp_file.status_code == 200
    assert resp_file.json()["status"] == "ok"


def test_resolve_bind_config_defaults_to_loopback() -> None:
    """Host padrão deve ser 127.0.0.1 na porta 8000 sem token obrigatório em loopback."""
    cfg = litho_api.resolve_bind_config({})
    assert cfg == litho_api.LithoAuthConfig(
        bind_host="127.0.0.1",
        bind_port=8000,
        api_token=None,
    )


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1", "[::1]"])
def test_resolve_bind_config_allows_loopback_variants_without_token(host: str) -> None:
    """Variantes de loopback são permitidas sem LITHO_API_TOKEN."""
    cfg = litho_api.resolve_bind_config({"LITHO_BIND_HOST": host})
    assert cfg.bind_host == host
    assert cfg.api_token is None


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.10", "example.com"])
def test_resolve_bind_config_fails_closed_for_non_loopback_without_token(host: str) -> None:
    """Bind em host não-loopback sem LITHO_API_TOKEN deve falhar fechado."""
    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        litho_api.resolve_bind_config({"LITHO_BIND_HOST": host})


def test_resolve_bind_config_allows_non_loopback_with_token() -> None:
    """Bind em host não-loopback com LITHO_API_TOKEN válido é permitido."""
    cfg = litho_api.resolve_bind_config(
        {
            "LITHO_BIND_HOST": "0.0.0.0",
            "LITHO_BIND_PORT": "9000",
            "LITHO_API_TOKEN": "token-producao-seguro",
        }
    )
    assert cfg == litho_api.LithoAuthConfig(
        bind_host="0.0.0.0",
        bind_port=9000,
        api_token="token-producao-seguro",
    )


def test_resolve_bind_config_rejects_invalid_port() -> None:
    """Porta inválida ou fora da faixa falha fechado."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        litho_api.resolve_bind_config({"LITHO_BIND_PORT": "abc"})
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        litho_api.resolve_bind_config({"LITHO_BIND_PORT": "70000"})
