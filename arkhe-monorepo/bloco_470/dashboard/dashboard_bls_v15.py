# =============================================================================
# BLOCO 470 v15 — DASHBOARD BLS12-381 (V1)
# dashboard_bls_v15.py
#
# Dashboard Streamlit fail-closed com:
#   - Métricas de provas BLS12-381
#   - Comparação BN254 vs BLS12-381 obtida da API
#   - Gráficos de provas por dia e distribuição por curva
#   - Status do verificador em Sepolia (EIP-2537)
#   - Verificação de prova on-chain
#
# Requer: pip install streamlit pandas plotly requests
# Uso:    streamlit run dashboard_bls_v15.py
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

GOVERNANCE_API = os.environ.get("GOVERNANCE_API_URL", "http://localhost:8008/api/governance")
PROLOG_API = os.environ.get("PROLOG_API_URL", "http://localhost:8000")
DEFINITION_VERSION = "1.0.0"

# Permite importar bls_verifier_v15 (em onchain/) independentemente do CWD.
_ONCHAIN_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "onchain")
if _ONCHAIN_DIR not in sys.path:
    sys.path.insert(0, _ONCHAIN_DIR)

BLS_KPIS: tuple[KpiDefinition, ...] = (
    KpiDefinition(
        kpi_id="bls.total_proofs",
        label="Provas BLS12-381",
        unit="count",
        source_uri=f"{GOVERNANCE_API}/bls/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="bls.verified_onchain",
        label="Verificadas On-Chain",
        unit="count",
        source_uri=f"{GOVERNANCE_API}/bls/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
    ),
)


def _load_bls_metrics(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/bls/metrics",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        kpis=BLS_KPIS,
        requester=requester,
        timeout=5.0,
        required_keys=("total_bls_proofs", "bls_verified", "verification_rate", "verifier_address"),
    )


def _load_curve_comparison(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/curve/comparison",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        requester=requester,
        timeout=5.0,
        required_keys=("curves",),
    )


def _load_bls_daily_series(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/bls/daily",
        definition_version=DEFINITION_VERSION,
        window_utc="30d",
        requester=requester,
        timeout=5.0,
        required_keys=("series",),
    )


def _load_bls_verifier_status(requester: Callable[..., Any]) -> MetricPayload:
    return fetch_metric_payload(
        f"{GOVERNANCE_API}/bls/verifier/status",
        definition_version=DEFINITION_VERSION,
        window_utc="realtime",
        requester=requester,
        timeout=5.0,
        required_keys=("network", "status", "eip2537_supported", "address"),
    )


@st.cache_data(ttl=10)
def fetch_bls_metrics() -> MetricPayload:
    """Obtém métricas BLS12-381 sob contrato fail-closed."""
    return _load_bls_metrics(requests.get)


@st.cache_data(ttl=30)
def fetch_curve_comparison() -> MetricPayload:
    """Obtém comparação entre curvas sob contrato fail-closed."""
    return _load_curve_comparison(requests.get)


@st.cache_data(ttl=30)
def fetch_bls_daily_series() -> MetricPayload:
    """Obtém série diária real de provas BLS12-381 e BN254."""
    return _load_bls_daily_series(requests.get)


@st.cache_data(ttl=60)
def fetch_bls_verifier_status() -> MetricPayload:
    """Obtém status do verificador BLS12-381 sob contrato fail-closed."""
    return _load_bls_verifier_status(requests.get)


def main() -> dict[str, MetricPayload]:
    """Renderiza o dashboard BLS12-381 em modo estritamente fail-closed."""
    st.set_page_config(
        page_title="🏛️ Catedral OS — Painel de Governança BLS12-381",
        page_icon="🔐",
        layout="wide",
    )
    st.title("🔐 Painel de Governança BLS12-381")
    st.caption(
        f"🕒 Última atualização (UTC): {datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )

    metrics_payload = fetch_bls_metrics()
    comparison_payload = fetch_curve_comparison()
    daily_payload = fetch_bls_daily_series()
    verifier_payload = fetch_bls_verifier_status()

    payloads: dict[str, MetricPayload] = {
        "bls_metrics": metrics_payload,
        "curve_comparison": comparison_payload,
        "bls_daily": daily_payload,
        "verifier_status": verifier_payload,
    }

    # MÉTRICAS BLS12-381
    if metrics_payload.is_available and metrics_payload.data is not None:
        metrics = metrics_payload.data
        col1, col2, col3, col4 = st.columns(4)

        with col1:
            delta_val = metrics.get("bls_delta")
            st.metric(
                "🔐 Provas BLS12-381",
                metrics["total_bls_proofs"],
                delta=f"+{delta_val}" if delta_val is not None else None,
            )
        with col2:
            st.metric(
                "✅ Verificadas On-Chain",
                metrics["bls_verified"],
                delta=f"{float(metrics['verification_rate']) * 100:.1f}%",
            )
        with col3:
            addr = str(metrics["verifier_address"])
            st.metric("⛓️ Contrato BLS", (addr[:10] + "..." if len(addr) > 10 else addr))
        with col4:
            st.metric("📊 Curva Ativa", str(metrics.get("active_curve", "BLS12-381 (EIP-2537)")))
    else:
        st.error(format_unavailable_message(metrics_payload, "Métricas BLS12-381"))

    # COMPARAÇÃO DE CURVAS
    st.markdown("### 📊 Comparação BN254 vs BLS12-381")
    if comparison_payload.is_available and comparison_payload.data is not None:
        curves = comparison_payload.data.get("curves", [])
        if curves:
            st.dataframe(pd.DataFrame(curves), use_container_width=True)
        else:
            st.info("Nenhuma curva reportada pela API de comparação.")
    else:
        st.error(format_unavailable_message(comparison_payload, "Comparação BN254 vs BLS12-381"))

    # VISUALIZAÇÃO BLS12-381
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("### 📈 Provas BLS12-381 por Dia")
        if daily_payload.is_available and daily_payload.data is not None:
            series = daily_payload.data.get("series", [])
            if series:
                dates = [row["date"] for row in series if "date" in row]
                bls_proofs = [row["bls12_381"] for row in series if "bls12_381" in row]
                bn_proofs = [row["bn254"] for row in series if "bn254" in row]
                if len(dates) == len(bls_proofs) == len(bn_proofs):
                    fig = go.Figure()
                    fig.add_trace(
                        go.Scatter(
                            x=dates,
                            y=bls_proofs,
                            mode="lines+markers",
                            name="BLS12-381",
                            line=dict(color="#e94560", width=2),
                            marker=dict(size=6),
                        )
                    )
                    fig.add_trace(
                        go.Scatter(
                            x=dates,
                            y=bn_proofs,
                            mode="lines+markers",
                            name="BN254",
                            line=dict(color="#00ff88", width=2, dash="dash"),
                            marker=dict(size=6),
                        )
                    )
                    fig.update_layout(
                        template="plotly_dark",
                        height=350,
                        margin=dict(l=0, r=0, t=20, b=0),
                        xaxis_title="Data (UTC)",
                        yaxis_title="Número de Provas",
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.error(format_unavailable_message(daily_payload, "Série Diária de Provas"))
            else:
                st.info("Nenhuma prova diária registrada na janela de 30 dias.")
        else:
            st.error(format_unavailable_message(daily_payload, "Série Diária de Provas"))

    with col2:
        st.markdown("### 🎯 Distribuição por Curva")
        if metrics_payload.is_available and metrics_payload.data is not None:
            distribution = metrics_payload.data.get("curve_distribution")
            if isinstance(distribution, dict) and distribution:
                fig = go.Figure(
                    data=[
                        go.Pie(
                            labels=list(distribution.keys()),
                            values=list(distribution.values()),
                            hole=0.4,
                            marker=dict(colors=["#e94560", "#00ff88"]),
                        )
                    ]
                )
                fig.update_layout(
                    template="plotly_dark", height=350, margin=dict(l=0, r=0, t=20, b=0)
                )
                st.plotly_chart(fig, use_container_width=True)
            else:
                st.error(
                    format_unavailable_message(
                        metrics_payload,
                        "Distribuição por Curva (campo curve_distribution ausente)",
                    )
                )
        else:
            st.error(format_unavailable_message(metrics_payload, "Distribuição por Curva"))

    # STATUS DO VERIFICADOR
    st.markdown("### ⛓️ Status do Verificador BLS12-381")
    if verifier_payload.is_available and verifier_payload.data is not None:
        verifier_status = verifier_payload.data
        v1, v2, v3 = st.columns(3)

        with v1:
            st.metric("Rede", str(verifier_status["network"]))
        with v2:
            status = verifier_status["status"]
            st.metric("Status", "🟢 Ativo" if status == "active" else "🔴 Inativo")
        with v3:
            st.metric(
                "EIP-2537",
                "✅ Suportado" if verifier_status["eip2537_supported"] else "❌ Não Suportado",
            )

        st.code(
            f"Endereço do Verificador: {verifier_status['address']}\n"
            f"Implantado em:           {verifier_status.get('deployed_at', 'N/A')}\n"
            f"Bloco:                   {verifier_status.get('block', 'N/A')}"
        )
    else:
        st.error(format_unavailable_message(verifier_payload, "Status do Verificador BLS12-381"))

    # VERIFICAÇÃO BLS12-381
    with st.expander("🔐 Verificar Prova BLS12-381"):
        p1, p2 = st.columns(2)

        with p1:
            st.text_input("ID da Prova", "")
            proof_data = st.text_area("Dados da Prova (JSON)", "")

        with p2:
            if st.button("🔍 Verificar"):
                with st.spinner("Verificando on-chain..."):
                    try:
                        payload = json.loads(proof_data)
                    except json.JSONDecodeError:
                        payload = None

                    if isinstance(payload, dict) and "proof" in payload:
                        from bls_verifier_v15 import BLSVerifierOnChain

                        try:
                            result = BLSVerifierOnChain().verify(payload)
                        except Exception as exc:
                            result = {"verified": False, "error": str(exc)}
                    else:
                        result = {
                            "verified": False,
                            "error": "JSON inválido ou campo 'proof' ausente.",
                            "curve": "BLS12-381",
                            "eip": "EIP-2537",
                            "timestamp": datetime.now(UTC).isoformat(),
                        }

                    if result.get("verified"):
                        st.success("✅ Prova verificada com sucesso!")
                    else:
                        st.error(f"❌ Verificação falhou: {result.get('error', 'não verificada')}")

                    st.json(result)

    st.markdown("---")
    st.caption(
        f"🧬 Bloco 470 v15 — Painel BLS12-381 | "
        f"{datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )
    return payloads


if __name__ == "__main__":
    main()
