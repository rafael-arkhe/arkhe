"""Testes consumidores fail-closed para o contrato de métricas de dashboards do repositório arkhe.

Valida:
1. Contrato `MetricPayload` / `KpiDefinition` sob `None`, HTTP 503, exceções de rede,
   JSON inválido, campos obrigatórios ausentes e payloads válidos.
2. Bloqueio de exportação de relatórios (`build_guarded_report`) quando qualquer fonte
   estiver `UNAVAILABLE` ou ausente (emissão de JSON demo proibida).
3. Ausência definitiva dos dashboards protótipo descontinuados no PR #1233
   (`manifold-8/dashboard/app.py`, `bloco_470/dashboard/operator_dashboard_v13.py` e
   `bloco_470/dashboard/dashboard_bls_v15.py`) e higiene estática do contrato.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from lib.dashboard_metrics_contract import (  # noqa: E402
    KpiDefinition,
    MetricStatus,
    build_guarded_report,
    fetch_metric_payload,
    format_unavailable_message,
)

CONTRACT_PATH = REPO_ROOT / "lib/dashboard_metrics_contract.py"
DISCONTINUED_PROTOTYPE_DASHBOARDS = (
    REPO_ROOT / "arkhe-monorepo/manifold-8/dashboard/app.py",
    REPO_ROOT / "arkhe-monorepo/bloco_470/dashboard/operator_dashboard_v13.py",
    REPO_ROOT / "arkhe-monorepo/bloco_470/dashboard/dashboard_bls_v15.py",
)


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_kpi_definition_rejects_empty_required_fields() -> None:
    with pytest.raises(ValueError, match="kpi_id"):
        KpiDefinition(
            kpi_id=" ",
            label="Provas BLS12-381",
            unit="count",
            source_uri="http://localhost:8008/api/governance/bls/metrics",
            definition_version="1.0.0",
            window_utc="realtime",
        )


def test_metric_payload_contract_fail_closed_and_valid() -> None:
    kpi = KpiDefinition(
        kpi_id="bls.total_proofs",
        label="Provas BLS12-381",
        unit="count",
        source_uri="http://localhost:8008/api/governance/bls/metrics",
        definition_version="1.0.0",
        window_utc="realtime",
    )

    unavailable_no_client = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=None,
        now_fn=lambda: "2026-12-29T11:59:59Z",
    )
    assert unavailable_no_client.status is MetricStatus.UNAVAILABLE
    assert not unavailable_no_client.is_available
    assert unavailable_no_client.fetched_at == "2026-12-29T11:59:59Z"

    unavailable_none = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=lambda *_args, **_kwargs: None,
        now_fn=lambda: "2026-12-29T12:00:00Z",
    )
    assert unavailable_none.status is MetricStatus.UNAVAILABLE
    assert not unavailable_none.is_available
    assert unavailable_none.fetched_at == "2026-12-29T12:00:00Z"
    assert unavailable_none.source_uri == kpi.source_uri
    msg = format_unavailable_message(unavailable_none, "Métricas BLS12-381")
    assert "FAIL_CLOSED:" in msg
    assert "UNAVAILABLE" in msg
    assert kpi.source_uri in msg
    assert "2026-12-29T12:00:00Z" in msg

    unavailable_503 = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=lambda *_args, **_kwargs: _FakeResponse(503, {"error": "down"}),
        now_fn=lambda: "2026-12-29T12:00:01Z",
    )
    assert unavailable_503.status is MetricStatus.UNAVAILABLE
    assert unavailable_503.http_status == 503

    def _raise_connection_error(*_args: Any, **_kwargs: Any) -> Any:
        raise ConnectionError("timeout")

    unavailable_exc = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=_raise_connection_error,
        now_fn=lambda: "2026-12-29T12:00:01Z",
    )
    assert unavailable_exc.status is MetricStatus.UNAVAILABLE
    assert unavailable_exc.error is not None and "timeout" in unavailable_exc.error

    unavailable_bad_json = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=lambda *_args, **_kwargs: _FakeResponse(200, ValueError("invalid json")),
        now_fn=lambda: "2026-12-29T12:00:01Z",
    )
    assert unavailable_bad_json.status is MetricStatus.UNAVAILABLE

    unavailable_non_mapping = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        requester=lambda *_args, **_kwargs: _FakeResponse(200, [1, 2, 3]),
        now_fn=lambda: "2026-12-29T12:00:01Z",
    )
    assert unavailable_non_mapping.status is MetricStatus.UNAVAILABLE

    unavailable_missing_key = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        required_keys=("total_bls_proofs",),
        requester=lambda *_args, **_kwargs: _FakeResponse(200, {"other": 1}),
        now_fn=lambda: "2026-12-29T12:00:01Z",
    )
    assert unavailable_missing_key.status is MetricStatus.UNAVAILABLE
    assert unavailable_missing_key.error is not None
    assert "total_bls_proofs" in unavailable_missing_key.error

    valid = fetch_metric_payload(
        kpi.source_uri,
        definition_version=kpi.definition_version,
        window_utc=kpi.window_utc,
        kpis=(kpi,),
        required_keys=("total_bls_proofs",),
        requester=lambda *_args, **_kwargs: _FakeResponse(200, {"total_bls_proofs": 17}),
        now_fn=lambda: "2026-12-29T12:00:02Z",
    )
    assert valid.status is MetricStatus.AVAILABLE
    assert valid.is_available
    assert valid.data == {"total_bls_proofs": 17}
    meta = valid.to_metadata_dict()
    assert meta["status"] == "AVAILABLE"
    assert meta["source_uri"] == kpi.source_uri

    empty_report, empty_reason = build_guarded_report({}, report_version="1.0.0")
    assert empty_report is None
    assert empty_reason is not None and "UNAVAILABLE" in empty_reason

    blocked_report, blocked_reason = build_guarded_report(
        {"bls": unavailable_503},
        report_version="1.0.0",
    )
    assert blocked_report is None
    assert blocked_reason is not None
    assert "UNAVAILABLE" in blocked_reason

    ok_report, ok_reason = build_guarded_report({"bls": valid}, report_version="1.0.0")
    assert ok_reason is None
    assert ok_report is not None
    assert ok_report["status"] == "AVAILABLE"
    assert ok_report["data"]["bls"]["total_bls_proofs"] == 17


def test_discontinued_prototype_dashboards_remain_absent() -> None:
    """Os três dashboards protótipo removidos no PR #1233 devem permanecer ausentes."""
    for path in DISCONTINUED_PROTOTYPE_DASHBOARDS:
        assert not path.exists(), (
            f"FAIL_CLOSED: dashboard protótipo descontinuado não deve ser reintroduzido: {path}"
        )


def test_dashboard_contract_has_no_asserts_or_synthetic_generators() -> None:
    """O contrato de produção não pode depender de `assert` nem importar `random`."""
    source = CONTRACT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(CONTRACT_PATH))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Assert), (
            "lib/dashboard_metrics_contract.py não deve usar `assert` em código de produção."
        )
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "random"
        if isinstance(node, ast.ImportFrom):
            assert node.module != "random"
    assert "random.random" not in source
    assert "hash(str(" not in source
