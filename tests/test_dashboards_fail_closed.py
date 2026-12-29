"""Testes consumidores fail-closed para os dashboards Streamlit do repositório arkhe.

Valida:
1. Contrato `MetricPayload` / `KpiDefinition` sob `None`, HTTP 503 e payloads válidos.
2. `test_dashboards_fail_closed_without_fabricated_metrics`: garante que
   `manifold-8/dashboard/app.py`, `bloco_470/dashboard/operator_dashboard_v13.py`
   e `bloco_470/dashboard/dashboard_bls_v15.py` não renderizam KPIs fabricados,
   retornam estado `UNAVAILABLE` com endpoint esperado e timestamp UTC, e
   bloqueiam exportação de relatório JSON demo.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import types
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

MANIFOLD_DASHBOARD = REPO_ROOT / "arkhe-monorepo/manifold-8/dashboard/app.py"
OPERATOR_DASHBOARD = REPO_ROOT / "arkhe-monorepo/bloco_470/dashboard/operator_dashboard_v13.py"
BLS_DASHBOARD = REPO_ROOT / "arkhe-monorepo/bloco_470/dashboard/dashboard_bls_v15.py"

FORBIDDEN_FABRICATED_TOKENS = (
    "124.5 TB",
    "98.7%",
    "19.80 PFLOPS",
    "genesis_20260817",
    "Catedral-PR",
    "Catedral-SP",
    "Catedral-RJ",
    "JOB-001",
    "relatório demo",
)


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None) -> None:
        self.status_code = status_code
        self._payload = payload

    def json(self) -> Any:
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeContext:
    def __init__(self, recorder: _FakeStreamlit) -> None:
        self._st = recorder

    def __enter__(self) -> _FakeContext:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._st, name)


class _FakeStreamlit:
    """Stub determinístico do Streamlit para capturar todas as chamadas de renderização."""

    def __init__(
        self,
        *,
        buttons: dict[str, bool] | None = None,
        text_inputs: dict[str, str] | None = None,
    ) -> None:
        self.buttons = buttons or {}
        self.text_inputs = text_inputs or {}
        self.metrics: list[tuple[str, Any, Any]] = []
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.infos: list[str] = []
        self.successes: list[str] = []
        self.writes: list[Any] = []
        self.charts: list[Any] = []
        self.dataframes: list[Any] = []
        self.downloads: list[dict[str, Any]] = []
        self.progress_calls: list[Any] = []
        self.codes: list[str] = []
        self.stopped = False
        self.sidebar = _FakeContext(self)

    def cache_data(self, ttl: int = 0) -> Any:
        def _decorator(fn: Any) -> Any:
            return fn

        return _decorator

    def set_page_config(self, **kwargs: Any) -> None:
        return None

    def title(self, text: str) -> None:
        self.writes.append(text)

    def header(self, text: str) -> None:
        self.writes.append(text)

    def subheader(self, text: str) -> None:
        self.writes.append(text)

    def markdown(self, text: str) -> None:
        self.writes.append(text)

    def caption(self, text: str) -> None:
        self.writes.append(text)

    def divider(self) -> None:
        return None

    def metric(self, label: str, value: Any, delta: Any = None) -> None:
        self.metrics.append((label, value, delta))

    def error(self, text: str) -> None:
        self.errors.append(str(text))

    def warning(self, text: str) -> None:
        self.warnings.append(str(text))

    def info(self, text: str) -> None:
        self.infos.append(str(text))

    def success(self, text: str) -> None:
        self.successes.append(str(text))

    def write(self, *args: Any) -> None:
        self.writes.extend(args)

    def code(self, text: str) -> None:
        self.codes.append(str(text))

    def json(self, obj: Any) -> None:
        self.writes.append(obj)

    def columns(self, count: int) -> list[_FakeContext]:
        return [_FakeContext(self) for _ in range(count)]

    def tabs(self, labels: list[str]) -> list[_FakeContext]:
        return [_FakeContext(self) for _ in labels]

    def expander(self, label: str) -> _FakeContext:
        return _FakeContext(self)

    def spinner(self, label: str) -> _FakeContext:
        return _FakeContext(self)

    def button(self, label: str, **kwargs: Any) -> bool:
        return bool(self.buttons.get(label, False))

    def download_button(self, label: str, data: Any = None, **kwargs: Any) -> bool:
        self.downloads.append({"label": label, "data": data, **kwargs})
        return True

    def text_input(self, label: str, value: str = "", **kwargs: Any) -> str:
        return self.text_inputs.get(label, value)

    def text_area(self, label: str, value: str = "", **kwargs: Any) -> str:
        return self.text_inputs.get(label, value)

    def plotly_chart(self, fig: Any, **kwargs: Any) -> None:
        self.charts.append(fig)

    def dataframe(self, df: Any, **kwargs: Any) -> None:
        self.dataframes.append(df)

    def progress(self, value: float, text: str = "") -> None:
        self.progress_calls.append((value, text))

    def stop(self) -> None:
        self.stopped = True
        raise SystemExit(0)

    def rendered_corpus(self) -> str:
        parts: list[str] = []
        parts.extend(f"{lbl} {val} {delta}" for lbl, val, delta in self.metrics)
        parts.extend(self.errors)
        parts.extend(self.warnings)
        parts.extend(self.infos)
        parts.extend(self.successes)
        parts.extend(str(item) for item in self.writes)
        parts.extend(self.codes)
        parts.extend(str(item) for item in self.downloads)
        return "\n".join(parts)


def _install_ui_stubs(monkeypatch: pytest.MonkeyPatch, fake_st: _FakeStreamlit) -> None:
    """Instala stubs mínimos para importar dashboards mesmo sem streamlit/plotly/pandas."""
    monkeypatch.setitem(sys.modules, "streamlit", fake_st)

    if "requests" not in sys.modules:
        fake_requests = types.ModuleType("requests")
        fake_requests.get = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        fake_requests.post = lambda *args, **kwargs: None  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "requests", fake_requests)

    if "pandas" not in sys.modules:
        fake_pd = types.ModuleType("pandas")
        fake_pd.DataFrame = lambda rows=None, **kwargs: list(rows or [])  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pandas", fake_pd)

    if "plotly" not in sys.modules:
        fake_plotly = types.ModuleType("plotly")
        fake_go = types.ModuleType("plotly.graph_objects")
        fake_px = types.ModuleType("plotly.express")

        class _FakeFigure:
            def __init__(self, data: Any = None) -> None:
                self.data = list(data) if isinstance(data, list) else ([data] if data else [])
                self.layout: dict[str, Any] = {}

            def add_trace(self, trace: Any) -> None:
                self.data.append(trace)

            def add_hline(self, **kwargs: Any) -> None:
                return None

            def update_layout(self, **kwargs: Any) -> None:
                self.layout.update(kwargs)

        fake_go.Figure = _FakeFigure  # type: ignore[attr-defined]
        fake_go.Pie = lambda **kwargs: {"type": "pie", **kwargs}  # type: ignore[attr-defined]
        fake_go.Indicator = lambda **kwargs: {"type": "indicator", **kwargs}  # type: ignore[attr-defined]
        fake_go.Scatter = lambda **kwargs: {"type": "scatter", **kwargs}  # type: ignore[attr-defined]
        fake_px.bar = lambda *args, **kwargs: _FakeFigure({"type": "bar", **kwargs})  # type: ignore[attr-defined]
        fake_px.pie = lambda *args, **kwargs: _FakeFigure({"type": "pie", **kwargs})  # type: ignore[attr-defined]
        fake_plotly.graph_objects = fake_go  # type: ignore[attr-defined]
        fake_plotly.express = fake_px  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "plotly", fake_plotly)
        monkeypatch.setitem(sys.modules, "plotly.graph_objects", fake_go)
        monkeypatch.setitem(sys.modules, "plotly.express", fake_px)


def _load_module(path: Path, module_name: str) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Não foi possível carregar o módulo {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def test_metric_payload_contract_fail_closed_and_valid() -> None:
    kpi = KpiDefinition(
        kpi_id="bls.total_proofs",
        label="Provas BLS12-381",
        unit="count",
        source_uri="http://localhost:8008/api/governance/bls/metrics",
        definition_version="1.0.0",
        window_utc="realtime",
    )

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


@pytest.mark.parametrize(
    "failure_requester",
    [
        pytest.param(lambda *_args, **_kwargs: None, id="none_response"),
        pytest.param(
            lambda *_args, **_kwargs: _FakeResponse(503, {"detail": "service unavailable"}),
            id="http_503",
        ),
    ],
)
def test_dashboards_fail_closed_without_fabricated_metrics(
    monkeypatch: pytest.MonkeyPatch,
    failure_requester: Any,
) -> None:
    """Nenhum dashboard pode renderizar métricas fabricadas ou emitir relatório demo sob falha."""
    # 1. Manifold-8 dashboard
    st_manifold = _FakeStreamlit()
    _install_ui_stubs(monkeypatch, st_manifold)
    manifold_mod = _load_module(MANIFOLD_DASHBOARD, "test_manifold_dashboard_app")
    assert hasattr(manifold_mod, "render_dashboard"), (
        "manifold-8/dashboard/app.py deve expor render_dashboard() com contrato MetricPayload."
    )
    manifold_states = manifold_mod.render_dashboard(
        st_module=st_manifold,
        requester=failure_requester,
    )
    assert manifold_states
    assert all(p.status is MetricStatus.UNAVAILABLE for p in manifold_states.values())
    assert st_manifold.metrics == []
    assert st_manifold.charts == []
    assert st_manifold.dataframes == []
    assert st_manifold.progress_calls == []
    assert st_manifold.errors
    assert all("UNAVAILABLE" in err for err in st_manifold.errors)
    corpus_manifold = st_manifold.rendered_corpus()
    for token in FORBIDDEN_FABRICATED_TOKENS:
        assert token not in corpus_manifold

    # 2. Bloco 470 — Operator Dashboard v13 (incluindo bloqueio de exportação de relatório demo)
    st_operator = _FakeStreamlit(
        buttons={"📊 Exportar Relatório": True},
        text_inputs={"Operator ID": "op-audit", "API Key": "secret-token"},
    )
    _install_ui_stubs(monkeypatch, st_operator)
    operator_mod = _load_module(OPERATOR_DASHBOARD, "test_operator_dashboard_v13")
    monkeypatch.setattr(
        operator_mod.requests,
        "post",
        lambda *_args, **_kwargs: _FakeResponse(200, {"authenticated": True}),
    )
    monkeypatch.setattr(operator_mod.requests, "get", failure_requester)
    operator_states = operator_mod.main()
    assert isinstance(operator_states, dict) and operator_states
    assert all(p.status is MetricStatus.UNAVAILABLE for p in operator_states.values())
    assert st_operator.metrics == []
    assert st_operator.charts == []
    assert st_operator.dataframes == []
    assert st_operator.downloads == [], "Exportação deve bloquear emissão de JSON demo."
    assert st_operator.errors
    assert any("exportação" in err.lower() and "UNAVAILABLE" in err for err in st_operator.errors)
    corpus_operator = st_operator.rendered_corpus()
    for token in FORBIDDEN_FABRICATED_TOKENS:
        assert token not in corpus_operator

    # 3. Bloco 470 — BLS12-381 Dashboard v15
    st_bls = _FakeStreamlit()
    _install_ui_stubs(monkeypatch, st_bls)
    bls_mod = _load_module(BLS_DASHBOARD, "test_dashboard_bls_v15")
    monkeypatch.setattr(bls_mod.requests, "get", failure_requester)
    bls_states = bls_mod.main()
    assert isinstance(bls_states, dict) and bls_states
    assert all(p.status is MetricStatus.UNAVAILABLE for p in bls_states.values())
    assert st_bls.metrics == []
    assert st_bls.charts == []
    assert st_bls.dataframes == []
    assert st_bls.errors
    assert all("UNAVAILABLE" in err for err in st_bls.errors)
    corpus_bls = st_bls.rendered_corpus()
    for token in FORBIDDEN_FABRICATED_TOKENS:
        assert token not in corpus_bls


def test_dashboard_sources_have_no_synthetic_generators_or_hardcoded_demo_literals() -> None:
    """Inspeção estática garante remoção definitiva de geradores sintéticos e literais demo."""
    for path in (MANIFOLD_DASHBOARD, OPERATOR_DASHBOARD, BLS_DASHBOARD):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name != "random", f"{path} não deve importar 'random'."
            if isinstance(node, ast.ImportFrom):
                assert node.module != "random", f"{path} não deve importar de 'random'."
        assert "random.random" not in source
        assert "hash(str(" not in source
        assert "[40, 60]" not in source
        assert "relatório demo" not in source
        assert "124.5 TB" not in source
        assert "98.7%" not in source
