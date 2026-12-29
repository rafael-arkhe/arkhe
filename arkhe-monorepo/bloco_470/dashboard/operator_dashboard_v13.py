# =============================================================================
# BLOCO 470 v13 — DASHBOARD PARA OPERADORES (O6)
# operator_dashboard_v13.py
#
# Dashboard Streamlit fail-closed com métricas operacionais de governança.
#
# Requer: pip install streamlit pandas plotly requests
# Uso:    streamlit run operator_dashboard_v13.py
# =============================================================================
from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import requests
import streamlit as st

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from lib.dashboard_metrics_contract import (  # noqa: E402
    KpiDefinition,
    MetricPayload,
    build_guarded_report,
    fetch_metric_payload,
    format_unavailable_message,
)

GOVERNANCE_API = os.environ.get("GOVERNANCE_API_URL", "http://localhost:8008/api/governance")
PROLOG_API = os.environ.get("PROLOG_API_URL", "http://localhost:8000")
DEFINITION_VERSION = "1.0.0"

OPERATOR_KPIS: tuple[KpiDefinition, ...] = (
    KpiDefinition(
        kpi_id="governance.pending_prs",
        label="PRs em Análise",
        unit="count",
        source_uri=f"{GOVERNANCE_API}/operator/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="governance.avg_phi",
        label="Coerência Média",
        unit="ratio",
        source_uri=f"{GOVERNANCE_API}/operator/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="governance.active_alerts",
        label="Alertas Ativos",
        unit="count",
        source_uri=f"{GOVERNANCE_API}/alerts/history",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
)


def operator_auth() -> bool:
    """Autenticação específica para operadores."""
    st.sidebar.markdown("### 🔐 Acesso de Operador")

    operator_id = st.sidebar.text_input("Operator ID", placeholder="op-001")
    api_key = st.sidebar.text_input("API Key", type="password")

    if operator_id and api_key:
        try:
            response = requests.post(
                f"{GOVERNANCE_API}/auth/operator",
                json={"operator_id": operator_id, "api_key": api_key},
                timeout=5,
            )
            if response is not None and response.status_code == 200:
                st.sidebar.success(f"✅ Conectado como {operator_id}")
                return True
        except Exception:
            pass
        st.sidebar.error("❌ Credenciais inválidas ou serviço de autenticação indisponível")
        return False

    st.sidebar.info("👤 Insira suas credenciais de operador")
    return False


def _load_operator_metrics(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/operator/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        kpis=(OPERATOR_KPIS[0], OPERATOR_KPIS[1]),
        requester=requester,
        timeout=5.0,
        required_keys=(
            "pending_prs",
            "avg_review_time",
            "avg_phi",
            "active_alerts",
            "active_peers",
            "total_peers",
        ),
    )


def _load_coherence_history(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/operator/coherence/history",
        definition_version=DEFINITION_VERSION,
        window_utc="24h",
        requester=requester,
        timeout=5.0,
        required_keys=("points",),
    )


def _load_peer_status(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/federation/status",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        requester=requester,
        timeout=5.0,
        required_keys=("peers",),
    )


def _load_alert_history(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/alerts/history",
        definition_version=DEFINITION_VERSION,
        window_utc="24h",
        kpis=(OPERATOR_KPIS[2],),
        requester=requester,
        timeout=5.0,
        required_keys=("alerts",),
    )


def _load_zk_stats(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{PROLOG_API}/zk_stats",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        requester=requester,
        timeout=5.0,
        required_keys=("total_proofs", "onchain_verified", "verification_rate", "active_circuits"),
    )


@st.cache_data(ttl=10)
def fetch_operator_metrics() -> MetricPayload:
    """Obtém métricas específicas para operadores sob contrato fail-closed."""
    return _load_operator_metrics(requests.get)


@st.cache_data(ttl=30)
def fetch_coherence_history() -> MetricPayload:
    """Obtém série histórica de coerência das últimas 24h."""
    return _load_coherence_history(requests.get)


@st.cache_data(ttl=30)
def fetch_peer_status() -> MetricPayload:
    """Obtém status dos peers federados."""
    return _load_peer_status(requests.get)


@st.cache_data(ttl=60)
def fetch_alert_history() -> MetricPayload:
    """Obtém histórico de alertas."""
    return _load_alert_history(requests.get)


@st.cache_data(ttl=300)
def fetch_zk_stats() -> MetricPayload:
    """Obtém estatísticas de provas ZK."""
    return _load_zk_stats(requests.get)


def main() -> dict[str, MetricPayload]:
    """Renderiza o dashboard de operadores em modo estritamente fail-closed."""
    st.set_page_config(
        page_title="🏛️ Catedral OS — Painel de Operadores",
        page_icon="⚙️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.title("⚙️ Catedral OS — Painel de Operadores")
    st.caption(
        f"🕒 Última atualização (UTC): {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )

    if not operator_auth():
        st.stop()

    metrics_payload = fetch_operator_metrics()
    coherence_payload = fetch_coherence_history()
    peer_payload = fetch_peer_status()
    alerts_payload = fetch_alert_history()
    zk_payload = fetch_zk_stats()

    payloads: dict[str, MetricPayload] = {
        "operator_metrics": metrics_payload,
        "coherence_history": coherence_payload,
        "peer_status": peer_payload,
        "alert_history": alerts_payload,
        "zk_stats": zk_payload,
    }

    # KPI ROW
    if metrics_payload.is_available and metrics_payload.data is not None:
        metrics = metrics_payload.data
        col1, col2, col3, col4, col5 = st.columns(5)

        with col1:
            st.metric(
                "🔄 PRs em Análise",
                metrics["pending_prs"],
                delta=metrics.get("pending_delta"),
            )
        with col2:
            st.metric(
                "⏳ Tempo Médio",
                f"{float(metrics['avg_review_time']):.1f}m",
                delta=(
                    f"{float(metrics['review_time_delta']):.1f}m"
                    if "review_time_delta" in metrics
                    else None
                ),
            )
        with col3:
            st.metric(
                "📊 Coerência Média",
                f"{float(metrics['avg_phi']) * 100:.1f}%",
                delta=(
                    f"{float(metrics['phi_delta']) * 100:.1f}%" if "phi_delta" in metrics else None
                ),
            )
        with col4:
            st.metric(
                "🚨 Alertas Ativos",
                metrics["active_alerts"],
                delta=metrics.get("alert_delta"),
            )
        with col5:
            st.metric(
                "🌐 Peers Ativos",
                f"{metrics['active_peers']}/{metrics['total_peers']}",
                delta=metrics.get("peer_delta"),
            )
    else:
        st.error(format_unavailable_message(metrics_payload, "Métricas Operacionais"))

    # GRÁFICOS OPERACIONAIS
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### 📈 Evolução da Coerência (Últimas 24h)")
        if coherence_payload.is_available and coherence_payload.data is not None:
            points = coherence_payload.data.get("points", [])
            if points:
                hours = [p.get("hour", idx) for idx, p in enumerate(points)]
                phi_values = [float(p["phi"]) for p in points if "phi" in p]
                if len(phi_values) == len(hours):
                    fig = go.Figure()
                    fig.add_trace(
                        go.Scatter(
                            x=hours,
                            y=phi_values,
                            mode="lines+markers",
                            name="Φ Médio",
                            line=dict(color="#e94560", width=2),
                            marker=dict(size=8),
                        )
                    )
                    fig.add_hline(
                        y=0.85,
                        line_dash="dash",
                        line_color="#00ff88",
                        annotation_text="Limiar",
                    )
                    fig.add_hline(
                        y=0.70,
                        line_dash="dot",
                        line_color="#ffaa00",
                        annotation_text="Alerta",
                    )
                    fig.update_layout(
                        template="plotly_dark",
                        height=300,
                        margin=dict(l=0, r=0, t=20, b=0),
                        xaxis_title="Hora (UTC)",
                        yaxis_title="Coerência (Φ)",
                        yaxis_range=[0, 1],
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.error(
                        format_unavailable_message(coherence_payload, "Série de Coerência 24h")
                    )
            else:
                st.info("Nenhum ponto de coerência registrado nas últimas 24h.")
        else:
            st.error(format_unavailable_message(coherence_payload, "Série de Coerência 24h"))

    with col2:
        st.markdown("### 🚦 Status dos Peers")
        if peer_payload.is_available and peer_payload.data is not None:
            peers = peer_payload.data.get("peers", {})
            if peers:
                df_peers = pd.DataFrame(
                    [
                        {
                            "Peer": name,
                            "Trust": info.get("trust_score", 0),
                            "Status": "🟢 Ativo" if info.get("active", False) else "🔴 Inativo",
                        }
                        for name, info in peers.items()
                    ]
                )
                fig = px.bar(
                    df_peers,
                    x="Peer",
                    y="Trust",
                    color="Status",
                    color_discrete_map={"🟢 Ativo": "#00ff88", "🔴 Inativo": "#ff4444"},
                    title="Pontuação de Confiança dos Peers",
                )
                fig.add_hline(
                    y=0.5, line_dash="dash", line_color="#ffaa00", annotation_text="Alerta"
                )
                fig.add_hline(
                    y=0.3, line_dash="dash", line_color="#ff4444", annotation_text="Crítico"
                )
                fig.update_layout(
                    template="plotly_dark", height=300, margin=dict(l=0, r=0, t=30, b=0)
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.info("Nenhum peer federado reportado pela API.")
        else:
            st.error(format_unavailable_message(peer_payload, "Status dos Peers Federados"))

    # TABELAS OPERACIONAIS
    st.markdown("### 📋 Alertas Ativos")
    if alerts_payload.is_available and alerts_payload.data is not None:
        alert_items = alerts_payload.data.get("alerts", [])
        if alert_items:
            df_alerts = pd.DataFrame(
                [
                    {
                        "ID": a.get("id", ""),
                        "Severidade": a.get("severity", ""),
                        "Peer": a.get("peer", ""),
                        "Trust Score": f"{float(a.get('trust_score', 0)):.2f}",
                        "Limiar": f"{float(a.get('threshold', 0)):.2f}",
                        "Timestamp": a.get("timestamp", ""),
                        "Status": "✅ Reconhecido" if a.get("acknowledged") else "⏳ Pendente",
                    }
                    for a in alert_items[:10]
                ]
            )
            st.dataframe(df_alerts, use_container_width=True)
        else:
            st.info("Nenhum alerta ativo no período consultado.")
    else:
        st.error(format_unavailable_message(alerts_payload, "Histórico de Alertas"))

    # ZK STATS
    st.markdown("### 🔐 Estatísticas de Provas ZK")
    if zk_payload.is_available and zk_payload.data is not None:
        zk_stats = zk_payload.data
        z1, z2, z3, z4 = st.columns(4)
        with z1:
            st.metric("Provas Geradas", zk_stats["total_proofs"])
        with z2:
            st.metric("Verificadas On-Chain", zk_stats["onchain_verified"])
        with z3:
            rate = float(zk_stats["verification_rate"]) * 100.0
            st.metric("Taxa de Verificação", f"{rate:.1f}%")
        with z4:
            st.metric("Circuitos Ativos", zk_stats["active_circuits"])

        circuits = zk_stats.get("circuit_stats", {})
        if circuits:
            df_circuits = pd.DataFrame([{"Circuito": k, "Provas": v} for k, v in circuits.items()])
            fig = px.pie(
                df_circuits,
                values="Provas",
                names="Circuito",
                title="Distribuição de Provas por Circuito",
                hole=0.4,
            )
            fig.update_layout(template="plotly_dark", height=300)
            st.plotly_chart(fig, use_container_width=True)
    else:
        st.error(format_unavailable_message(zk_payload, "Estatísticas de Provas ZK"))

    # AÇÕES DO OPERADOR
    with st.expander("🛠️ Ações do Operador"):
        a1, a2, a3 = st.columns(3)

        with a1:
            if st.button("🔄 Sincronizar Federação"):
                try:
                    response = requests.post(f"{GOVERNANCE_API}/federation/sync", timeout=10)
                    if response is not None and response.status_code == 200:
                        st.success("✅ Sincronização concluída")
                    else:
                        code = getattr(response, "status_code", "sem resposta")
                        st.error(
                            f"FAIL_CLOSED: Sincronização de Federação | status = UNAVAILABLE | "
                            f"endpoint esperado: {GOVERNANCE_API}/federation/sync | detalhe: HTTP {code}"
                        )
                except Exception as exc:
                    st.error(
                        f"FAIL_CLOSED: Sincronização de Federação | status = UNAVAILABLE | "
                        f"endpoint esperado: {GOVERNANCE_API}/federation/sync | detalhe: {exc}"
                    )

        with a2:
            if st.button("📊 Exportar Relatório"):
                report, blocked_reason = build_guarded_report(
                    payloads,
                    report_version=DEFINITION_VERSION,
                )
                if report is None:
                    st.error(
                        blocked_reason or "FAIL_CLOSED: exportação bloqueada | status = UNAVAILABLE"
                    )
                else:
                    st.download_button(
                        "📥 Baixar Relatório",
                        data=json.dumps(report, ensure_ascii=False, indent=2),
                        file_name=f"governance_report_{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}.json",
                        mime="application/json",
                    )

        with a3:
            if st.button("🚨 Testar Alerta"):
                try:
                    response = requests.post(f"{GOVERNANCE_API}/alerts/test", timeout=10)
                    if response is not None and response.status_code == 200:
                        st.success("✅ Alerta de teste enviado pela API de governança")
                    else:
                        code = getattr(response, "status_code", "sem resposta")
                        st.error(
                            f"FAIL_CLOSED: Envio de Alerta de Teste | status = UNAVAILABLE | "
                            f"endpoint esperado: {GOVERNANCE_API}/alerts/test | detalhe: HTTP {code}"
                        )
                except Exception as exc:
                    st.error(
                        f"FAIL_CLOSED: Envio de Alerta de Teste | status = UNAVAILABLE | "
                        f"endpoint esperado: {GOVERNANCE_API}/alerts/test | detalhe: {exc}"
                    )

    st.markdown("---")
    st.caption(
        f"🧬 Bloco 470 v13 — Painel de Operadores | "
        f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )
    return payloads


if __name__ == "__main__":
    main()
