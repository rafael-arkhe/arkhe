"""Dashboard integrado fail-closed para monitoramento do ecossistema Arkhe 8.1."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.graph_objects as go
import requests
import streamlit as st

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from lib.dashboard_metrics_contract import (  # noqa: E402
    KpiDefinition,
    MetricPayload,
    fetch_metric_payload,
    format_unavailable_message,
)

API_BASE = os.environ.get("VERBAL_API_URL", "http://localhost:8000")
GLASS5D_API = os.environ.get("ARKHE_API_URL", "http://localhost:8082")
ROQUO_API = os.environ.get("ROQUO_API_URL", "http://localhost:8081")
DASHBOARD_REFRESH_MS = 30_000
DEFINITION_VERSION = "1.0.0"

MANIFOLD_KPIS: tuple[KpiDefinition, ...] = (
    KpiDefinition(
        kpi_id="manifold.engrams_processed",
        label="Engramas Processados",
        unit="count",
        source_uri=f"{API_BASE}/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="glass5d.used_tb",
        label="Glass5D Usado",
        unit="TB",
        source_uri=f"{GLASS5D_API}/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="roquo.jobs_total",
        label="ROQUO Jobs",
        unit="count",
        source_uri=f"{ROQUO_API}/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
)


def load_manifold_payloads(
    requester: Callable[..., Any] = requests.get,
) -> dict[str, MetricPayload]:
    """Carrega todos os payloads do Manifold 8.1 sob contrato fail-closed."""
    return {
        "event_health": fetch_metric_payload(
            f"{API_BASE}/health",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            requester=requester,
            timeout=5.0,
            required_keys=("status",),
        ),
        "glass5d_health": fetch_metric_payload(
            f"{GLASS5D_API}/health",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            requester=requester,
            timeout=5.0,
            required_keys=("status",),
        ),
        "roquo_health": fetch_metric_payload(
            f"{ROQUO_API}/health",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            requester=requester,
            timeout=5.0,
            required_keys=("status",),
        ),
        "manifold_metrics": fetch_metric_payload(
            f"{API_BASE}/metrics",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            kpis=(MANIFOLD_KPIS[0],),
            requester=requester,
            timeout=5.0,
            required_keys=("engrams_processed", "session_id"),
        ),
        "verbal_stats": fetch_metric_payload(
            f"{API_BASE}/verbal/stats",
            definition_version=DEFINITION_VERSION,
            window_utc="24h",
            requester=requester,
            timeout=5.0,
            required_keys=("polarity_counts",),
        ),
        "glass5d_datasets": fetch_metric_payload(
            f"{GLASS5D_API}/datasets",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            requester=requester,
            timeout=10.0,
            required_keys=("datasets",),
        ),
        "glass5d_metrics": fetch_metric_payload(
            f"{GLASS5D_API}/metrics",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            kpis=(MANIFOLD_KPIS[1],),
            requester=requester,
            timeout=5.0,
            required_keys=("used_tb", "total_tb", "redundancy_layers"),
        ),
        "roquo_jobs": fetch_metric_payload(
            f"{ROQUO_API}/jobs",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            requester=requester,
            timeout=5.0,
            required_keys=("jobs",),
        ),
        "roquo_metrics": fetch_metric_payload(
            f"{ROQUO_API}/metrics",
            definition_version=DEFINITION_VERSION,
            window_utc="realtime",
            kpis=(MANIFOLD_KPIS[2],),
            requester=requester,
            timeout=5.0,
            required_keys=(
                "total_jobs",
                "active_jobs",
                "allocated_nodes",
                "total_nodes",
                "gpus_in_use",
                "total_gpus",
            ),
        ),
    }


def render_dashboard(
    *,
    st_module: Any = st,
    requester: Callable[..., Any] = requests.get,
    post_requester: Callable[..., Any] = requests.post,
) -> dict[str, MetricPayload]:
    """Renderiza o dashboard Manifold 8.1 sem KPIs hardcoded ou fallbacks fictícios."""
    st_module.set_page_config(page_title="Arkhe Dashboard 8.1", page_icon="🌌", layout="wide")
    st_module.title("🌌 Arkhe Manifold 8.1 — Dashboard Integrado")
    st_module.markdown(
        "**O ecossistema completo: Verbal Chemistry + Event Processor + Glass5D + ROQUO**"
    )
    st_module.caption(f"Atualizado: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}")

    payloads = load_manifold_payloads(requester=requester)

    with st_module.sidebar:
        st_module.header("🔮 Controles")
        st_module.button("🔄 Atualizar", key="refresh")
        st_module.divider()
        st_module.subheader("Status do Sistema")

        for label, key in (
            ("Event Processor", "event_health"),
            ("Glass5D", "glass5d_health"),
            ("ROQUO", "roquo_health"),
        ):
            health_payload = payloads[key]
            if health_payload.is_available and health_payload.data is not None:
                st_module.success(f"✅ {label}: {health_payload.data.get('status')}")
            else:
                st_module.error(format_unavailable_message(health_payload, label))

    manifold_metrics = payloads["manifold_metrics"]
    glass5d_metrics = payloads["glass5d_metrics"]
    roquo_metrics = payloads["roquo_metrics"]

    col1, col2, col3, col4 = st_module.columns(4)
    if manifold_metrics.is_available and manifold_metrics.data is not None:
        col1.metric(
            "🧬 Engramas Processados",
            manifold_metrics.data["engrams_processed"],
            manifold_metrics.data.get("engrams_delta"),
        )
        col4.metric(
            "🔮 Sessão",
            manifold_metrics.data["session_id"],
            manifold_metrics.data.get("session_status"),
        )
    else:
        col1.error(format_unavailable_message(manifold_metrics, "Engramas Processados"))
        col4.error(format_unavailable_message(manifold_metrics, "Sessão Manifold"))

    if glass5d_metrics.is_available and glass5d_metrics.data is not None:
        used_tb = float(glass5d_metrics.data["used_tb"])
        total_tb = float(glass5d_metrics.data["total_tb"])
        pct = (used_tb / total_tb * 100.0) if total_tb > 0 else 0.0
        col2.metric("💎 Glass5D Usado", f"{used_tb:.1f} TB", f"{pct:.1f}%")
    else:
        col2.error(format_unavailable_message(glass5d_metrics, "Glass5D Usado"))

    if roquo_metrics.is_available and roquo_metrics.data is not None:
        col3.metric(
            "🖥️ ROQUO Jobs",
            roquo_metrics.data["total_jobs"],
            f"{roquo_metrics.data['active_jobs']} ativos",
        )
    else:
        col3.error(format_unavailable_message(roquo_metrics, "ROQUO Jobs"))

    tab1, tab2, tab3, tab4 = st_module.tabs(
        ["🧬 Verbal Chemistry", "💎 Glass5D Archive", "🖥️ ROQUO HPC", "🌌 Manifold Status"]
    )

    with tab1:
        st_module.header("Análise Verbal em Tempo Real")
        t1_col1, t1_col2 = st_module.columns(2)
        with t1_col1:
            text_input = st_module.text_area(
                "Insira sua autofala:",
                "",
            )
            if st_module.button("🔬 Analisar Impacto Bioquímico", type="primary"):
                try:
                    response = post_requester(
                        f"{API_BASE}/verbal/analyze", json={"text": text_input}, timeout=10
                    )
                    if response is None or getattr(response, "status_code", 200) >= 400:
                        st_module.error(
                            f"FAIL_CLOSED: Análise Verbal | status = UNAVAILABLE | "
                            f"endpoint esperado: {API_BASE}/verbal/analyze"
                        )
                    else:
                        result = response.json()
                        st_module.subheader("Análise")
                        polarity = result.get("polarity", "unknown")
                        color = (
                            "🟢"
                            if polarity == "COHERENT"
                            else "🔴"
                            if polarity == "TOXIC"
                            else "🟡"
                        )
                        st_module.write(f"{color} Polaridade: **{polarity}**")
                        st_module.write(
                            f"📊 Carga Emocional: {result.get('emotional_charge', 0):+.2f}"
                        )
                        bio = result.get("biochemical_impact", {})
                        if bio:
                            st_module.write("**Efeitos Bioquímicos:**")
                            for key, value in bio.items():
                                if value != 0:
                                    arrow = "↑" if value > 0 else "↓"
                                    st_module.write(f"  • {key}: {value:+.1%} {arrow}")
                except Exception as exc:
                    st_module.error(
                        f"FAIL_CLOSED: Análise Verbal | status = UNAVAILABLE | detalhe: {exc}"
                    )

        with t1_col2:
            st_module.subheader("Estatísticas Verbais")
            verbal_stats = payloads["verbal_stats"]
            if verbal_stats.is_available and verbal_stats.data is not None:
                polarity_data = verbal_stats.data.get("polarity_counts", {})
                if isinstance(polarity_data, dict) and polarity_data:
                    fig = go.Figure(
                        data=[
                            go.Pie(
                                labels=list(polarity_data.keys()),
                                values=list(polarity_data.values()),
                                hole=0.3,
                                marker_colors=[
                                    "#00CC96",
                                    "#FFA15A",
                                    "#636EFA",
                                    "#EF553B",
                                    "#FF6B6B",
                                ],
                            )
                        ]
                    )
                    fig.update_layout(height=300, margin=dict(l=20, r=20, t=30, b=20))
                    st_module.plotly_chart(fig, use_container_width=True)
                else:
                    st_module.info("Nenhuma estatística verbal registrada na janela atual.")
            else:
                st_module.error(format_unavailable_message(verbal_stats, "Estatísticas Verbais"))

    with tab2:
        st_module.header("📦 Arquivo Eterno — Glass5D")
        t2_col1, t2_col2 = st_module.columns(2)
        with t2_col1:
            st_module.subheader("Últimos Engramas")
            datasets_payload = payloads["glass5d_datasets"]
            if datasets_payload.is_available and datasets_payload.data is not None:
                datasets = datasets_payload.data.get("datasets", [])
                if datasets:
                    st_module.dataframe(pd.DataFrame(datasets))
                else:
                    st_module.info("Nenhum engrama encontrado no Glass5D.")
            else:
                st_module.error(format_unavailable_message(datasets_payload, "Datasets Glass5D"))

        with t2_col2:
            st_module.subheader("Uso do Glass5D")
            if glass5d_metrics.is_available and glass5d_metrics.data is not None:
                used = float(glass5d_metrics.data["used_tb"])
                total = float(glass5d_metrics.data["total_tb"])
                percentage = (used / total * 100.0) if total > 0 else 0.0
                fig = go.Figure(
                    go.Indicator(
                        mode="gauge+number",
                        value=percentage,
                        domain={"x": [0, 1], "y": [0, 1]},
                        title={"text": "Capacidade Utilizada"},
                        gauge={
                            "axis": {"range": [0, 100]},
                            "bar": {"color": "#636EFA"},
                            "steps": [
                                {"range": [0, 50], "color": "#00CC96"},
                                {"range": [50, 80], "color": "#FFA15A"},
                                {"range": [80, 100], "color": "#EF553B"},
                            ],
                            "threshold": {
                                "line": {"color": "red", "width": 4},
                                "thickness": 0.75,
                                "value": 90,
                            },
                        },
                    )
                )
                fig.update_layout(height=250, margin=dict(l=20, r=20, t=30, b=20))
                st_module.plotly_chart(fig, use_container_width=True)
                st_module.metric("Total Armazenado", f"{used:.1f} TB / {total:.0f} TB")
                st_module.metric(
                    "Camadas de Redundância",
                    str(glass5d_metrics.data["redundancy_layers"]),
                    glass5d_metrics.data.get("storage_mode"),
                )
            else:
                st_module.error(format_unavailable_message(glass5d_metrics, "Uso do Glass5D"))

    with tab3:
        st_module.header("🖥️ ROQUO — Supercomputador Quântico-Híbrido")
        t3_col1, t3_col2 = st_module.columns(2)
        with t3_col1:
            st_module.subheader("Jobs Ativos")
            jobs_payload = payloads["roquo_jobs"]
            if jobs_payload.is_available and jobs_payload.data is not None:
                active_jobs = jobs_payload.data.get("jobs", [])
                if active_jobs:
                    for job in active_jobs:
                        progress = float(job.get("progress", 0))
                        st_module.progress(
                            max(0.0, min(1.0, progress / 100.0)),
                            text=f"{job.get('job_id', 'sem-id')} — {job.get('status', 'desconhecido')} ({progress:.0f}%)",
                        )
                else:
                    st_module.info("Nenhum job ativo no ROQUO.")
            else:
                st_module.error(format_unavailable_message(jobs_payload, "Jobs ROQUO"))

        with t3_col2:
            st_module.subheader("Recursos")
            if roquo_metrics.is_available and roquo_metrics.data is not None:
                data = roquo_metrics.data
                if "processing_power" in data:
                    st_module.metric(
                        "Poder de Processamento",
                        str(data["processing_power"]),
                        data.get("processing_power_note"),
                    )
                st_module.metric(
                    "Nós Alocados",
                    f"{data['allocated_nodes']}/{data['total_nodes']}",
                )
                st_module.metric(
                    "GPUs em Uso",
                    f"{data['gpus_in_use']}/{data['total_gpus']}",
                )
                if "quantum_backend" in data:
                    st_module.metric(
                        "Backend Quântico",
                        str(data["quantum_backend"]),
                        data.get("quantum_backend_status"),
                    )
            else:
                st_module.error(format_unavailable_message(roquo_metrics, "Recursos ROQUO"))

    with tab4:
        st_module.header("🌌 Manifold Arkhe 8.1 — Status do Ecossistema")
        t4_col1, t4_col2 = st_module.columns(2)
        with t4_col1:
            st_module.subheader("Componentes")
            for comp_name, key in (
                ("Event Processor", "event_health"),
                ("Glass5D", "glass5d_health"),
                ("ROQUO", "roquo_health"),
            ):
                health_payload = payloads[key]
                if health_payload.is_available and health_payload.data is not None:
                    st_module.write(f"**{comp_name}:** 🟢 {health_payload.data.get('status')}")
                else:
                    st_module.error(format_unavailable_message(health_payload, comp_name))

        with t4_col2:
            st_module.subheader("Métricas do Sistema")
            if manifold_metrics.is_available and manifold_metrics.data is not None:
                st_module.metric(
                    "Engramas Processados",
                    str(manifold_metrics.data["engrams_processed"]),
                )
                if "success_rate" in manifold_metrics.data:
                    st_module.metric(
                        "Taxa de Sucesso",
                        f"{float(manifold_metrics.data['success_rate']):.1f}%",
                    )
                st_module.metric("Sessão Atual", str(manifold_metrics.data["session_id"]))
            else:
                st_module.error(format_unavailable_message(manifold_metrics, "Métricas do Sistema"))

    st_module.divider()
    st_module.caption("🌌 Arkhe Manifold 8.1 — © 2026. Todos os dados são WORM no Glass5D.")
    return payloads


if __name__ == "__main__":
    render_dashboard()
