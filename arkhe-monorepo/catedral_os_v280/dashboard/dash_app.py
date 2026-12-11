# dashboard/dash_app.py
"""
L5 — Dashboard web interativo (v280.0).

Dashboard Plotly dos tuneis de coerencia. Quando o Dash esta instalado, o
servidor web completo e iniciado em `run_dashboard`; sem Dash, o fallback
honesto exporta o HTML estatico com a mesma figura 3D via Plotly e
instrucoes de instalacao — nada de falso-verde.
"""

from __future__ import annotations

import html as html_escape
import json
import logging
import math
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

logger = logging.getLogger(__name__)

try:
    import dash  # type: ignore
    from dash import Input, Output, State, ctx, dcc, html  # type: ignore

    DASH_AVAILABLE = True
except ImportError:  # pragma: no cover - ambiente sem dash
    DASH_AVAILABLE = False

import plotly.graph_objs as go  # type: ignore

CURRENT_STATE: Dict = {
    "phi_total": None,
    "phi_star": 0.85,
    "warp": 0.0,
    "handovers": 0,
    "tunnel_grid": np.zeros((16, 16)),
    "chain_ok": True,
    "validation": {},
}

MODEBAR_STYLE: Dict[str, str] = {
    "bgcolor": "#ffffff",
    "color": "#1a2433",
    "activecolor": "#0b57d0",
}

DEFAULT_CAMERA_EYE: Dict[str, float] = {"x": 1.45, "y": 1.45, "z": 0.95}

_FALLBACK_PTBR_MESSAGES: Dict[str, str] = {
    "common.a11y_controls_label": "Controles de atualização e acessibilidade",
    "common.metrics": "Métricas",
    "catedral.v280.camera_active": "Câmera ativa: {label}",
    "catedral.v280.camera_active_default": "Câmera ativa: Vista Padrão",
    "catedral.v280.camera_preset_default": "Vista Padrão",
    "catedral.v280.camera_preset_top": "Vista Superior",
    "catedral.v280.camera_preset_front": "Vista Frontal",
    "catedral.v280.camera_preset_side": "Vista Lateral",
    "catedral.v280.camera_preset_rotate_left": "Girar Esquerda",
    "catedral.v280.camera_preset_rotate_right": "Girar Direita",
    "catedral.v280.camera_preset_reset": "Redefinir",
    "catedral.v280.camera_toolbar_aria": "Controles de câmera 3D",
    "catedral.v280.coherence_phi": "Coerência Phi",
    "catedral.v280.empty_table": "Nenhum dado de grade disponível.",
    "catedral.v280.graph_aria": "Gráfico de superfície 3D de Coerência Phi com Phi_total igual a {phi}",
    "catedral.v280.handovers_label": "Handovers:",
    "catedral.v280.interval_1s": "Intervalo: 1s",
    "catedral.v280.interval_2s": "Intervalo: 2s",
    "catedral.v280.interval_5s": "Intervalo: 5s",
    "catedral.v280.interval_10s": "Intervalo: 10s",
    "catedral.v280.interval_label": "Intervalo:",
    "catedral.v280.interval_paused": "Intervalo: Pausado",
    "catedral.v280.ledger_alert": "Alerta crítico: integridade do ledger comprometida (chain_ok = False).",
    "catedral.v280.ledger_intact_label": "Ledger íntegro:",
    "catedral.v280.metrics_aria": "Métricas do sistema",
    "catedral.v280.no": "NÃO",
    "catedral.v280.page_title": "Catedral OS — Painel do Túnel de Coerência",
    "catedral.v280.pause_updates": "Pausar atualizações",
    "catedral.v280.phi_star_label": "Phi* (alvo):",
    "catedral.v280.phi_total_label": "Phi_total:",
    "catedral.v280.refresh_now": "Atualizar agora",
    "catedral.v280.resume_updates": "Retomar atualizações",
    "catedral.v280.status_active": "Status: Atualizações ativas ({seconds}s)",
    "catedral.v280.status_active_default": "Status: Atualizações ativas (1s)",
    "catedral.v280.status_paused": "Status: Atualizações pausadas",
    "catedral.v280.summary_empty": "Superfície 3D de Coerência Phi (Phi_total = {phi}): sem dados disponíveis na grade.",
    "catedral.v280.summary_stats": "Superfície 3D {rows}x{cols} de Coerência Phi: média {mean}, mínimo {min}, máximo {max}.",
    "catedral.v280.table_caption": "Valores de Coerência Phi na grade {rows}x{cols} (eixos Y e X)",
    "catedral.v280.table_caption_empty": "Valores de Coerência Phi (grade vazia)",
    "catedral.v280.table_region_aria": "Tabela rolável de Coerência Phi",
    "catedral.v280.table_summary": "Dados da grade {rows}x{cols} (Coerência Phi)",
    "catedral.v280.table_summary_empty": "Dados da grade (Coerência Phi)",
    "catedral.v280.tunnel_heading": "Túnel de Coerência 3D — Phi_total = {phi}",
    "catedral.v280.warp_label": "Warp:",
    "catedral.v280.yes": "SIM",
}


def _load_ptbr_messages() -> Dict[str, str]:
    """Carrega rótulos pt-BR dos catálogos externos common.pt-BR.json e catedral.pt-BR.json."""
    messages = dict(_FALLBACK_PTBR_MESSAGES)
    repo_root = Path(__file__).resolve().parents[3]
    catalogs_dir = repo_root / "i18n" / "catalogs"
    for filename in ("common.pt-BR.json", "catedral.pt-BR.json"):
        catalog_path = catalogs_dir / filename
        if catalog_path.is_file():
            try:
                data = json.loads(catalog_path.read_text(encoding="utf-8"))
                if isinstance(data, dict) and isinstance(data.get("messages"), dict):
                    for key, value in data["messages"].items():
                        if isinstance(value, str):
                            messages[key] = value
            except Exception as exc:  # pragma: no cover - fallback seguro
                logger.warning("Falha ao carregar catálogo %s: %s", catalog_path, exc)
    return messages


PTBR_MESSAGES: Dict[str, str] = _load_ptbr_messages()


def _t(key: str, **kwargs: Any) -> str:
    template = PTBR_MESSAGES.get(key, key)
    return template.format(**kwargs) if kwargs else template


_PRESET_DEFAULT: str = _t("catedral.v280.camera_preset_default")
_PRESET_TOP: str = _t("catedral.v280.camera_preset_top")
_PRESET_FRONT: str = _t("catedral.v280.camera_preset_front")
_PRESET_SIDE: str = _t("catedral.v280.camera_preset_side")
_PRESET_ROTATE_LEFT: str = _t("catedral.v280.camera_preset_rotate_left")
_PRESET_ROTATE_RIGHT: str = _t("catedral.v280.camera_preset_rotate_right")
_PRESET_RESET: str = _t("catedral.v280.camera_preset_reset")

CAMERA_PRESET_ORDER: Tuple[str, ...] = (
    _PRESET_DEFAULT,
    _PRESET_TOP,
    _PRESET_FRONT,
    _PRESET_SIDE,
    _PRESET_ROTATE_LEFT,
    _PRESET_ROTATE_RIGHT,
    _PRESET_RESET,
)

CAMERA_PRESET_EYES: Dict[str, Dict[str, float]] = {
    _PRESET_DEFAULT: {"x": 1.45, "y": 1.45, "z": 0.95},
    _PRESET_TOP: {"x": 0.01, "y": 0.01, "z": 2.3},
    _PRESET_FRONT: {"x": 0.01, "y": 2.2, "z": 0.35},
    _PRESET_SIDE: {"x": 2.2, "y": 0.01, "z": 0.35},
    _PRESET_RESET: {"x": 1.45, "y": 1.45, "z": 0.95},
}

CAMERA_ROTATION_STEP_RAD: float = 0.35

UPDATE_INTERVAL_OPTIONS: Tuple[Dict[str, Any], ...] = (
    {"label": _t("catedral.v280.interval_1s"), "value": 1000},
    {"label": _t("catedral.v280.interval_2s"), "value": 2000},
    {"label": _t("catedral.v280.interval_5s"), "value": 5000},
    {"label": _t("catedral.v280.interval_10s"), "value": 10000},
    {"label": _t("catedral.v280.interval_paused"), "value": 0},
)
DEFAULT_UPDATE_INTERVAL_MS: int = 1000
LEDGER_ALERT_MESSAGE: str = _t("catedral.v280.ledger_alert")


def compute_update_controls_state(
    triggered_id: Optional[str],
    selected_interval: Optional[int],
    current_state: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Calcula o proximo estado dos controles de pausa e intervalo do Dash."""
    state = dict(
        current_state
        or {"paused": False, "interval_ms": DEFAULT_UPDATE_INTERVAL_MS}
    )
    interval_ms = int(state.get("interval_ms") or DEFAULT_UPDATE_INTERVAL_MS)
    paused = bool(state.get("paused", False))

    if triggered_id == "updates-toggle-btn":
        paused = not paused
    elif triggered_id == "interval-select":
        val = int(selected_interval) if selected_interval is not None else 0
        if val <= 0:
            paused = True
        else:
            paused = False
            interval_ms = val

    dropdown_value = 0 if paused else interval_ms
    button_label = (
        _t("catedral.v280.resume_updates")
        if paused
        else _t("catedral.v280.pause_updates")
    )
    aria_pressed = "true" if paused else "false"
    status_text = (
        _t("catedral.v280.status_paused")
        if paused
        else _t("catedral.v280.status_active", seconds=interval_ms // 1000)
    )
    return {
        "paused": paused,
        "interval_ms": interval_ms,
        "interval_disabled": paused,
        "dropdown_value": dropdown_value,
        "button_label": button_label,
        "aria_pressed": aria_pressed,
        "status_text": status_text,
    }


def compute_ledger_alert_state(
    chain_ok: bool, previous_chain_ok: Optional[bool]
) -> Tuple[Optional[str], bool]:
    """Retorna (mensagem_ou_None_se_sem_mudanca, novo_chain_ok) para role='alert'."""
    current_ok = bool(chain_ok)
    if not current_ok:
        if previous_chain_ok is False:
            return None, False
        return LEDGER_ALERT_MESSAGE, False
    if previous_chain_ok is False:
        return "", True
    return None, True


def update_state(new_state: Dict) -> None:
    """Atualiza o espelho do estado para o dashboard."""
    CURRENT_STATE.update(new_state)


# ------------------------------------------------------------------ #
def get_metrics() -> Dict:
    metrics = {
        "phi_total": CURRENT_STATE.get("phi_total"),
        "phi_star": CURRENT_STATE.get("phi_star", 0.85),
        "warp": CURRENT_STATE.get("warp", 0.0),
        "handovers": CURRENT_STATE.get("handovers", 0),
        "chain_ok": CURRENT_STATE.get("chain_ok", True),
    }
    return metrics


def _format_phi(phi: Optional[float]) -> str:
    return f"{phi if phi is not None else 0.0:.3f}"


def _normalize_grid(grid: Any = None) -> np.ndarray:
    """Normaliza a grade de coerencia para um ndarray 2D de float64 seguro."""
    if grid is None:
        grid = CURRENT_STATE.get("tunnel_grid", np.zeros((16, 16)))
    arr = np.asarray(grid, dtype=np.float64)
    if arr.size == 0:
        return np.empty((0, 0), dtype=np.float64)
    if arr.ndim == 1:
        return arr.reshape(1, -1)
    if arr.ndim > 2:
        return arr.reshape(arr.shape[0], -1)
    return arr


def summarize_tunnel_grid(
    grid: Any = None, phi_total: Optional[float] = None
) -> Dict[str, Any]:
    """Calcula estatisticas (min, max, media) e texto acessivel da grade Phi."""
    arr = _normalize_grid(grid)
    phi_val = (
        phi_total
        if phi_total is not None
        else get_metrics().get("phi_total")
    )
    rows, cols = arr.shape
    if arr.size == 0:
        return {
            "rows": 0,
            "cols": 0,
            "min": None,
            "max": None,
            "mean": None,
            "phi_total": phi_val,
            "text": _t("catedral.v280.summary_empty", phi=_format_phi(phi_val)),
        }

    min_val = float(np.nanmin(arr))
    max_val = float(np.nanmax(arr))
    mean_val = float(np.nanmean(arr))
    summary_text = _t(
        "catedral.v280.summary_stats",
        rows=rows,
        cols=cols,
        mean=f"{mean_val:.3f}",
        min=f"{min_val:.3f}",
        max=f"{max_val:.3f}",
    )
    return {
        "rows": rows,
        "cols": cols,
        "min": min_val,
        "max": max_val,
        "mean": mean_val,
        "phi_total": phi_val,
        "text": summary_text,
    }


def format_tunnel_table_data(grid: Any = None) -> Dict[str, Any]:
    """Formata a grade de coerencia em cabecalhos e linhas semanticas."""
    arr = _normalize_grid(grid)
    rows, cols = arr.shape
    if arr.size == 0:
        return {
            "rows": 0,
            "cols": 0,
            "summary_label": _t("catedral.v280.table_summary_empty"),
            "caption": _t("catedral.v280.table_caption_empty"),
            "col_headers": [],
            "body_rows": [],
        }

    col_headers = [f"X{c}" for c in range(cols)]
    body_rows: List[Tuple[str, List[str]]] = [
        (f"Y{r}", [f"{float(arr[r, c]):.3f}" for c in range(cols)])
        for r in range(rows)
    ]
    return {
        "rows": rows,
        "cols": cols,
        "summary_label": _t("catedral.v280.table_summary", rows=rows, cols=cols),
        "caption": _t("catedral.v280.table_caption", rows=rows, cols=cols),
        "col_headers": col_headers,
        "body_rows": body_rows,
    }


def compute_camera_eye(
    preset: str, current_eye: Optional[Dict[str, float]] = None
) -> Tuple[Dict[str, float], str]:
    """Calcula a nova posicao da camera 3D e o rotulo ativo para um preset."""
    eye = dict(current_eye or DEFAULT_CAMERA_EYE)
    if preset in (_PRESET_ROTATE_LEFT, _PRESET_ROTATE_RIGHT):
        angle = (
            CAMERA_ROTATION_STEP_RAD
            if preset == _PRESET_ROTATE_LEFT
            else -CAMERA_ROTATION_STEP_RAD
        )
        cos_a = math.cos(angle)
        sin_a = math.sin(angle)
        nx = eye["x"] * cos_a - eye["y"] * sin_a
        ny = eye["x"] * sin_a + eye["y"] * cos_a
        return {"x": round(nx, 4), "y": round(ny, 4), "z": eye["z"]}, preset

    target = CAMERA_PRESET_EYES.get(preset, DEFAULT_CAMERA_EYE)
    label = _PRESET_DEFAULT if preset == _PRESET_RESET else preset
    if preset not in CAMERA_PRESET_EYES:
        label = _PRESET_DEFAULT
    return dict(target), label


def create_tunnel_figure(
    camera: Optional[Dict[str, Any]] = None,
    uirevision: str = "tunnel-camera",
) -> go.Figure:
    """Cria a figura de superficie 3D do tunel com contraste WCAG e reflow."""
    grid = _normalize_grid()
    if grid.size == 0:
        plot_grid = np.zeros((2, 2), dtype=np.float64)
    else:
        plot_grid = grid

    x = np.linspace(-1, 1, plot_grid.shape[1])
    y = np.linspace(-1, 1, plot_grid.shape[0])
    X, Y = np.meshgrid(x, y)

    scene_cfg: Dict[str, Any] = dict(
        xaxis=dict(
            title="X",
            backgroundcolor="#eef4fc",
            gridcolor="#c3c6d7",
            showbackground=True,
            zerolinecolor="#737686",
        ),
        yaxis=dict(
            title="Y",
            backgroundcolor="#eef4fc",
            gridcolor="#c3c6d7",
            showbackground=True,
            zerolinecolor="#737686",
        ),
        zaxis=dict(
            title=_t("catedral.v280.coherence_phi"),
            backgroundcolor="#eef4fc",
            gridcolor="#c3c6d7",
            showbackground=True,
            zerolinecolor="#737686",
        ),
    )
    if camera is not None:
        scene_cfg["camera"] = camera
    else:
        scene_cfg["camera"] = {"eye": dict(DEFAULT_CAMERA_EYE)}

    fig = go.Figure(
        data=[
            go.Surface(
                z=plot_grid,
                x=X,
                y=Y,
                colorscale="Plasma",
                opacity=0.9,
                colorbar=dict(
                    title=dict(text=_t("catedral.v280.coherence_phi"), font=dict(color="#1a2433")),
                    tickfont=dict(color="#434655"),
                    len=0.82,
                    y=0.45,
                ),
            )
        ]
    )
    fig.update_layout(
        title=None,
        scene=scene_cfg,
        autosize=True,
        paper_bgcolor="#ffffff",
        font=dict(color="#1a2433"),
        margin=dict(l=10, r=20, b=10, t=36),
        modebar=dict(
            bgcolor=MODEBAR_STYLE["bgcolor"],
            color=MODEBAR_STYLE["color"],
            activecolor=MODEBAR_STYLE["activecolor"],
        ),
        uirevision=uirevision,
    )
    return fig


def _render_static_table_html(table_data: Dict[str, Any]) -> str:
    """Renderiza o <details> expansivel com tabela semantica 16x16 em HTML."""
    summary_label = html_escape.escape(table_data["summary_label"])
    caption = html_escape.escape(table_data["caption"])
    if not table_data["body_rows"]:
        return (
            '<details class="data-disclosure">\n'
            f"    <summary>{summary_label}</summary>\n"
            '    <div class="table-scroll">\n'
            f'        <p class="empty-table-msg">{html_escape.escape(_t("catedral.v280.empty_table"))}</p>\n'
            "    </div>\n"
            "</details>"
        )

    col_ths = "".join(
        f'<th scope="col">{html_escape.escape(col)}</th>'
        for col in table_data["col_headers"]
    )
    row_trs = []
    for row_label, values in table_data["body_rows"]:
        cells = "".join(
            f"<td>{html_escape.escape(val)}</td>" for val in values
        )
        row_trs.append(
            f'<tr><th scope="row">{html_escape.escape(row_label)}</th>{cells}</tr>'
        )
    tbody_html = "\n".join(row_trs)
    table_region_aria = html_escape.escape(_t("catedral.v280.table_region_aria"))
    return (
        '<details class="data-disclosure">\n'
        f"    <summary>{summary_label}</summary>\n"
        f'    <div class="table-scroll" tabindex="0" role="region" aria-label="{table_region_aria}">\n'
        '        <table id="coherence-table">\n'
        f"            <caption>{caption}</caption>\n"
        "            <thead>\n"
        f'                <tr><th scope="col">Y \\ X</th>{col_ths}</tr>\n'
        "            </thead>\n"
        "            <tbody>\n"
        f"{tbody_html}\n"
        "            </tbody>\n"
        "        </table>\n"
        "    </div>\n"
        "</details>"
    )


def _render_static_camera_toolbar_html() -> str:
    """Renderiza a barra de ferramentas de presets de camera operavel por teclado."""
    buttons_html = []
    for preset in CAMERA_PRESET_ORDER:
        is_default = preset == _PRESET_DEFAULT
        pressed = "true" if is_default else "false"
        active_cls = " camera-btn--active" if is_default else ""
        escaped = html_escape.escape(preset)
        buttons_html.append(
            f'<button type="button" class="camera-btn{active_cls}" '
            f'data-preset="{escaped}" aria-pressed="{pressed}">{escaped}</button>'
        )
    toolbar_aria = html_escape.escape(_t("catedral.v280.camera_toolbar_aria"))
    camera_active_default = html_escape.escape(_t("catedral.v280.camera_active_default"))
    return (
        '<div class="toolbar-row">\n'
        f'    <div class="camera-toolbar" role="toolbar" aria-label="{toolbar_aria}">\n'
        f'        {" ".join(buttons_html)}\n'
        "    </div>\n"
        '    <p id="camera-status" class="camera-status" role="status" aria-live="polite">'
        f"{camera_active_default}</p>\n"
        "</div>"
    )


def export_static_html(path: str = "dashboard.html") -> str:
    """Exporta o HTML estatico acessivel (WCAG 2.2 AA) da figura atual."""
    metrics = get_metrics()
    phi_str = _format_phi(metrics["phi_total"])
    summary = summarize_tunnel_grid(phi_total=metrics["phi_total"])
    table_data = format_tunnel_table_data()

    fig = create_tunnel_figure()
    plot_div_id = "tunnel-3d-plot"
    plot_fragment = fig.to_html(
        full_html=False,
        include_plotlyjs="cdn",
        div_id=plot_div_id,
        config={"responsive": True, "displayModeBar": True, "displaylogo": False},
    )

    page_title = _t("catedral.v280.page_title")
    section_heading = _t("catedral.v280.tunnel_heading", phi=phi_str)
    graph_aria_label = _t("catedral.v280.graph_aria", phi=phi_str)
    presets_json = json.dumps(CAMERA_PRESET_EYES, ensure_ascii=False)
    default_eye_json = json.dumps(DEFAULT_CAMERA_EYE)

    toolbar_html = _render_static_camera_toolbar_html()
    table_html = _render_static_table_html(table_data)
    chain_label = _t("catedral.v280.yes") if metrics["chain_ok"] else _t("catedral.v280.no")

    html_doc = (
        "<!DOCTYPE html>\n"
        '<html lang="pt-BR">\n'
        "<head>\n"
        '    <meta charset="utf-8" />\n'
        '    <meta name="viewport" content="width=device-width, initial-scale=1.0" />\n'
        f"    <title>{html_escape.escape(page_title)}</title>\n"
        "    <style>\n"
        "        *, *::before, *::after { box-sizing: border-box; }\n"
        "        body {\n"
        "            margin: 0;\n"
        "            font-family: Inter, system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;\n"
        "            background: #ffffff;\n"
        "            color: #161c22;\n"
        "            line-height: 1.5;\n"
        "        }\n"
        "        header {\n"
        "            border-bottom: 1px solid #c3c6d7;\n"
        "            padding: 14px 20px;\n"
        "            background: #ffffff;\n"
        "        }\n"
        "        h1 {\n"
        "            font-size: 1.125rem;\n"
        "            font-weight: 600;\n"
        "            margin: 0;\n"
        "            line-height: 1.3;\n"
        "            overflow-wrap: anywhere;\n"
        "        }\n"
        "        h2 {\n"
        "            font-size: 1.125rem;\n"
        "            font-weight: 600;\n"
        "            margin: 0 0 12px 0;\n"
        "            line-height: 1.3;\n"
        "            color: #161c22;\n"
        "            overflow-wrap: anywhere;\n"
        "        }\n"
        "        .layout {\n"
        "            display: flex;\n"
        "            flex-wrap: wrap;\n"
        "            align-items: flex-start;\n"
        "            width: 100%;\n"
        "            max-width: 100%;\n"
        "        }\n"
        "        aside {\n"
        "            flex: 1 1 240px;\n"
        "            min-width: 0;\n"
        "            max-width: 100%;\n"
        "            padding: 20px;\n"
        "            border-bottom: 1px solid #c3c6d7;\n"
        "            background: #ffffff;\n"
        "        }\n"
        "        aside h2 {\n"
        "            font-size: 0.75rem;\n"
        "            text-transform: uppercase;\n"
        "            letter-spacing: 0.04em;\n"
        "            color: #434655;\n"
        "            margin-bottom: 12px;\n"
        "        }\n"
        "        .metrics-list {\n"
        "            margin: 0;\n"
        "            border-top: 1px solid #c3c6d7;\n"
        "            border-bottom: 1px solid #c3c6d7;\n"
        "        }\n"
        "        .metric-row {\n"
        "            display: flex;\n"
        "            justify-content: space-between;\n"
        "            align-items: center;\n"
        "            gap: 8px;\n"
        "            padding: 10px 0;\n"
        "            border-bottom: 1px solid #e3e9f1;\n"
        "        }\n"
        "        .metric-row:last-child { border-bottom: 0; }\n"
        "        .metric-row dt { color: #434655; font-size: 0.875rem; }\n"
        "        .metric-row dd { margin: 0; font-weight: 600; font-size: 0.875rem; font-variant-numeric: tabular-nums; color: #161c22; }\n"
        "        .metric-row dd.metric-ok { color: #0b57d0; }\n"
        "        main {\n"
        "            flex: 999 1 300px;\n"
        "            min-width: 0;\n"
        "            max-width: 100%;\n"
        "            padding: 20px;\n"
        "            display: flex;\n"
        "            flex-direction: column;\n"
        "            gap: 16px;\n"
        "        }\n"
        "        @media (min-width: 860px) {\n"
        "            aside {\n"
        "                flex: 0 0 260px;\n"
        "                border-bottom: 0;\n"
        "                border-right: 1px solid #c3c6d7;\n"
        "                min-height: calc(100vh - 54px);\n"
        "            }\n"
        "        }\n"
        "        .toolbar-row {\n"
        "            display: flex;\n"
        "            flex-wrap: wrap;\n"
        "            align-items: center;\n"
        "            justify-content: space-between;\n"
        "            gap: 12px;\n"
        "        }\n"
        "        .camera-toolbar {\n"
        "            display: flex;\n"
        "            flex-wrap: wrap;\n"
        "            gap: 8px;\n"
        "            max-width: 100%;\n"
        "        }\n"
        "        .camera-btn {\n"
        "            appearance: none;\n"
        "            font: inherit;\n"
        "            font-size: 0.8125rem;\n"
        "            font-weight: 500;\n"
        "            padding: 6px 12px;\n"
        "            border-radius: 6px;\n"
        "            border: 1px solid #737686;\n"
        "            background: #ffffff;\n"
        "            color: #161c22;\n"
        "            cursor: pointer;\n"
        "            line-height: 1.3;\n"
        "        }\n"
        "        .camera-btn:hover { background: #eef4fc; }\n"
        "        .camera-btn--active {\n"
        "            background: #0b57d0;\n"
        "            color: #ffffff;\n"
        "            border-color: #0b57d0;\n"
        "        }\n"
        "        .camera-btn--active:hover { background: #0842a0; }\n"
        "        .camera-btn:focus-visible,\n"
        "        summary:focus-visible,\n"
        "        .table-scroll:focus-visible {\n"
        "            outline: 2px solid #0b57d0;\n"
        "            outline-offset: 2px;\n"
        "        }\n"
        "        .camera-status {\n"
        "            margin: 0;\n"
        "            font-size: 0.8125rem;\n"
        "            color: #434655;\n"
        "        }\n"
        "        .plot-card {\n"
        "            border: 1px solid #c3c6d7;\n"
        "            border-radius: 8px;\n"
        "            padding: 12px;\n"
        "            background: #ffffff;\n"
        "            max-width: 100%;\n"
        "            overflow: hidden;\n"
        "        }\n"
        "        .plot-wrapper {\n"
        "            width: 100%;\n"
        "            min-height: 360px;\n"
        "        }\n"
        "        .tunnel-summary {\n"
        "            margin: 0;\n"
        "            font-size: 0.875rem;\n"
        "            color: #434655;\n"
        "        }\n"
        "        .data-disclosure {\n"
        "            border: 1px solid #c3c6d7;\n"
        "            border-radius: 8px;\n"
        "            background: #ffffff;\n"
        "            max-width: 100%;\n"
        "            overflow: hidden;\n"
        "        }\n"
        "        .data-disclosure summary {\n"
        "            padding: 12px 16px;\n"
        "            background: #eef4fc;\n"
        "            font-weight: 600;\n"
        "            font-size: 0.9375rem;\n"
        "            color: #161c22;\n"
        "            cursor: pointer;\n"
        "        }\n"
        "        .data-disclosure[open] summary { border-bottom: 1px solid #c3c6d7; }\n"
        "        .table-scroll {\n"
        "            overflow-x: auto;\n"
        "            max-width: 100%;\n"
        "            max-height: 320px;\n"
        "        }\n"
        "        table {\n"
        "            width: 100%;\n"
        "            border-collapse: collapse;\n"
        "            font-size: 0.8125rem;\n"
        "            font-variant-numeric: tabular-nums;\n"
        "            text-align: right;\n"
        "        }\n"
        "        caption {\n"
        "            text-align: left;\n"
        "            padding: 8px 12px;\n"
        "            font-size: 0.8125rem;\n"
        "            color: #434655;\n"
        "            background: #ffffff;\n"
        "        }\n"
        "        thead th {\n"
        "            position: sticky;\n"
        "            top: 0;\n"
        "            background: #eef4fc;\n"
        "            color: #161c22;\n"
        "            font-weight: 600;\n"
        "            padding: 8px 10px;\n"
        "            border-bottom: 1px solid #c3c6d7;\n"
        "            white-space: nowrap;\n"
        "        }\n"
        "        tbody th {\n"
        "            position: sticky;\n"
        "            left: 0;\n"
        "            background: #eef4fc;\n"
        "            color: #161c22;\n"
        "            font-weight: 600;\n"
        "            text-align: left;\n"
        "            padding: 6px 10px;\n"
        "            border-right: 1px solid #c3c6d7;\n"
        "            border-bottom: 1px solid #e3e9f1;\n"
        "            white-space: nowrap;\n"
        "        }\n"
        "        tbody td {\n"
        "            padding: 6px 10px;\n"
        "            border-bottom: 1px solid #e3e9f1;\n"
        "            white-space: nowrap;\n"
        "        }\n"
        "        .empty-table-msg { padding: 12px 16px; margin: 0; color: #434655; }\n"
        "        .modebar { background-color: #ffffff !important; border: 1px solid #c3c6d7; border-radius: 6px; }\n"
        "        .modebar-btn path { fill: #1a2433 !important; }\n"
        "        .modebar-btn:hover path, .modebar-btn.active path { fill: #0b57d0 !important; }\n"
        "    </style>\n"
        "</head>\n"
        "<body>\n"
        "    <header>\n"
        f"        <h1>{html_escape.escape(page_title)}</h1>\n"
        "    </header>\n"
        '    <div class="layout">\n'
        f'        <aside aria-label="{html_escape.escape(_t("catedral.v280.metrics_aria"))}">\n'
        f"            <h2>{html_escape.escape(_t('common.metrics'))}</h2>\n"
        '            <dl class="metrics-list">\n'
        f'                <div class="metric-row"><dt>{html_escape.escape(_t("catedral.v280.phi_total_label"))}</dt><dd>{phi_str}</dd></div>\n'
        f'                <div class="metric-row"><dt>{html_escape.escape(_t("catedral.v280.phi_star_label"))}</dt><dd>{metrics["phi_star"]:.3f}</dd></div>\n'
        f'                <div class="metric-row"><dt>{html_escape.escape(_t("catedral.v280.warp_label"))}</dt><dd>{metrics["warp"]:.3f}</dd></div>\n'
        f'                <div class="metric-row"><dt>{html_escape.escape(_t("catedral.v280.handovers_label"))}</dt><dd>{metrics["handovers"]}</dd></div>\n'
        f'                <div class="metric-row"><dt>{html_escape.escape(_t("catedral.v280.ledger_intact_label"))}</dt><dd class="metric-ok">{html_escape.escape(chain_label)}</dd></div>\n'
        "            </dl>\n"
        "        </aside>\n"
        "        <main>\n"
        f"            <h2>{html_escape.escape(section_heading)}</h2>\n"
        f"            {toolbar_html}\n"
        '            <div class="plot-card">\n'
        f'                <div class="plot-wrapper" role="img" aria-label="{html_escape.escape(graph_aria_label)}" aria-describedby="tunnel-summary">\n'
        f"                    {plot_fragment}\n"
        "                </div>\n"
        "            </div>\n"
        f'            <p id="tunnel-summary" class="tunnel-summary">{html_escape.escape(summary["text"])}</p>\n'
        f"            {table_html}\n"
        "        </main>\n"
        "    </div>\n"
        "    <script>\n"
        "    (function () {\n"
        f"        const plotId = {json.dumps(plot_div_id)};\n"
        f"        const presets = {presets_json};\n"
        f"        let currentEye = {default_eye_json};\n"
        f"        const rotStep = {CAMERA_ROTATION_STEP_RAD};\n"
        "        const buttons = document.querySelectorAll('.camera-btn');\n"
        "        const statusEl = document.getElementById('camera-status');\n"
        "        function setActive(activeBtn) {\n"
        "            buttons.forEach(function (btn) {\n"
        "                const active = btn === activeBtn;\n"
        "                btn.setAttribute('aria-pressed', active ? 'true' : 'false');\n"
        "                btn.classList.toggle('camera-btn--active', active);\n"
        "            });\n"
        "        }\n"
        "        buttons.forEach(function (btn) {\n"
        "            btn.addEventListener('click', function () {\n"
        f"                const name = btn.getAttribute('data-preset') || {json.dumps(_PRESET_DEFAULT, ensure_ascii=False)};\n"
        f"                if (name === {json.dumps(_PRESET_ROTATE_LEFT, ensure_ascii=False)} || name === {json.dumps(_PRESET_ROTATE_RIGHT, ensure_ascii=False)}) {{\n"
        f"                    const angle = name === {json.dumps(_PRESET_ROTATE_LEFT, ensure_ascii=False)} ? rotStep : -rotStep;\n"
        "                    const cosA = Math.cos(angle);\n"
        "                    const sinA = Math.sin(angle);\n"
        "                    currentEye = {\n"
        "                        x: currentEye.x * cosA - currentEye.y * sinA,\n"
        "                        y: currentEye.x * sinA + currentEye.y * cosA,\n"
        "                        z: currentEye.z\n"
        "                    };\n"
        "                } else if (presets[name]) {\n"
        "                    currentEye = Object.assign({}, presets[name]);\n"
        "                }\n"
        "                const plotEl = document.getElementById(plotId);\n"
        "                if (typeof Plotly !== 'undefined' && plotEl) {\n"
        "                    Plotly.relayout(plotEl, { 'scene.camera.eye': currentEye });\n"
        "                }\n"
        f"                const label = name === {json.dumps(_PRESET_RESET, ensure_ascii=False)} ? {json.dumps(_PRESET_DEFAULT, ensure_ascii=False)} : name;\n"
        "                if (statusEl) {\n"
        '                    statusEl.textContent = "Câmera ativa: " + label;\n'
        "                }\n"
        "                setActive(btn);\n"
        "            });\n"
        "        });\n"
        "    })();\n"
        "    </script>\n"
        "</body>\n"
        "</html>\n"
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(html_doc)
    logger.info("Dashboard estatico exportado para %s", path)
    return path


def _build_dash_table(table_data: Dict[str, Any]):
    """Constroi o componente <details>/<table> semantico para Dash."""
    if not table_data["body_rows"]:
        table_content = html.P(
            _t("catedral.v280.empty_table"),
            style={"padding": "12px 16px", "margin": 0, "color": "#434655"},
        )
    else:
        header_cells = [
            html.Th(
                "Y \\ X",
                scope="col",
                style={
                    "padding": "8px 10px",
                    "textAlign": "left",
                    "backgroundColor": "#eef4fc",
                    "borderBottom": "1px solid #c3c6d7",
                    "whiteSpace": "nowrap",
                },
            )
        ] + [
            html.Th(
                col,
                scope="col",
                style={
                    "padding": "8px 10px",
                    "textAlign": "right",
                    "backgroundColor": "#eef4fc",
                    "borderBottom": "1px solid #c3c6d7",
                    "whiteSpace": "nowrap",
                },
            )
            for col in table_data["col_headers"]
        ]
        body_rows = [
            html.Tr(
                [
                    html.Th(
                        row_label,
                        scope="row",
                        style={
                            "padding": "6px 10px",
                            "textAlign": "left",
                            "backgroundColor": "#eef4fc",
                            "borderRight": "1px solid #c3c6d7",
                            "borderBottom": "1px solid #e3e9f1",
                            "whiteSpace": "nowrap",
                        },
                    )
                ]
                + [
                    html.Td(
                        val,
                        style={
                            "padding": "6px 10px",
                            "textAlign": "right",
                            "borderBottom": "1px solid #e3e9f1",
                            "whiteSpace": "nowrap",
                        },
                    )
                    for val in values
                ]
            )
            for row_label, values in table_data["body_rows"]
        ]
        table_content = html.Table(
            [
                html.Caption(
                    table_data["caption"],
                    style={
                        "textAlign": "left",
                        "padding": "8px 12px",
                        "fontSize": "0.8125rem",
                        "color": "#434655",
                    },
                ),
                html.Thead(html.Tr(header_cells)),
                html.Tbody(body_rows),
            ],
            id="coherence-table",
            style={
                "width": "100%",
                "borderCollapse": "collapse",
                "fontSize": "0.8125rem",
                "fontVariantNumeric": "tabular-nums",
            },
        )

    return html.Details(
        [
            html.Summary(
                table_data["summary_label"],
                className="data-summary",
                style={
                    "padding": "12px 16px",
                    "backgroundColor": "#eef4fc",
                    "fontWeight": 600,
                    "cursor": "pointer",
                    "color": "#161c22",
                },
            ),
            html.Div(
                table_content,
                className="table-scroll",
                tabIndex=0,
                role="region",
                **{"aria-label": _t("catedral.v280.table_region_aria")},
                style={
                    "overflowX": "auto",
                    "maxWidth": "100%",
                    "maxHeight": "320px",
                },
            ),
        ],
        id="coherence-details",
        style={
            "border": "1px solid #c3c6d7",
            "borderRadius": "8px",
            "backgroundColor": "#ffffff",
            "maxWidth": "100%",
            "overflow": "hidden",
        },
    )


def _camera_btn_id(preset: str) -> str:
    return "camera-btn-" + preset.lower().replace(" ", "-")


def _camera_btn_style(active: bool) -> Dict[str, Any]:
    if active:
        return {
            "padding": "6px 12px",
            "borderRadius": "6px",
            "border": "1px solid #0b57d0",
            "backgroundColor": "#0b57d0",
            "color": "#ffffff",
            "fontSize": "0.8125rem",
            "fontWeight": 500,
            "cursor": "pointer",
        }
    return {
        "padding": "6px 12px",
        "borderRadius": "6px",
        "border": "1px solid #737686",
        "backgroundColor": "#ffffff",
        "color": "#161c22",
        "fontSize": "0.8125rem",
        "fontWeight": 500,
        "cursor": "pointer",
    }


def _render_dash_metrics(metrics: Dict[str, Any]):
    row_style = {
        "display": "flex",
        "justifyContent": "space-between",
        "alignItems": "center",
        "gap": "8px",
        "padding": "10px 0",
        "borderBottom": "1px solid #e3e9f1",
    }
    dt_style = {"color": "#434655", "fontSize": "0.875rem"}
    dd_style = {
        "margin": 0,
        "fontWeight": 600,
        "fontSize": "0.875rem",
        "fontVariantNumeric": "tabular-nums",
        "color": "#161c22",
    }
    return html.Dl(
        [
            html.Div(
                [
                    html.Dt("Phi_total:", style=dt_style),
                    html.Dd(_format_phi(metrics["phi_total"]), style=dd_style),
                ],
                style=row_style,
            ),
            html.Div(
                [
                    html.Dt("Phi* (alvo):", style=dt_style),
                    html.Dd(f"{metrics['phi_star']:.3f}", style=dd_style),
                ],
                style=row_style,
            ),
            html.Div(
                [
                    html.Dt("Warp:", style=dt_style),
                    html.Dd(f"{metrics['warp']:.3f}", style=dd_style),
                ],
                style=row_style,
            ),
            html.Div(
                [
                    html.Dt("Handovers:", style=dt_style),
                    html.Dd(f"{metrics['handovers']}", style=dd_style),
                ],
                style=row_style,
            ),
            html.Div(
                [
                    html.Dt(_t("catedral.v280.ledger_intact_label"), style=dt_style),
                    html.Dd(
                        _t("catedral.v280.yes") if metrics["chain_ok"] else _t("catedral.v280.no"),
                        style={**dd_style, "color": "#0b57d0"},
                    ),
                ],
                style={**row_style, "borderBottom": "0"},
            ),
        ],
        style={
            "margin": 0,
            "borderTop": "1px solid #c3c6d7",
            "borderBottom": "1px solid #c3c6d7",
        },
    )


# ------------------------------------------------------------------ #
def build_app():
    """Constrói o app Dash acessivel (requer dash instalado)."""
    if not DASH_AVAILABLE:
        raise ImportError(
            "dash nao instalado. `pip install dash` para o servidor web; "
            "use export_static_html() como fallback."
        )

    app = dash.Dash(__name__, title=_t("catedral.v280.page_title"))
    app.index_string = (
        "<!DOCTYPE html>\n"
        '<html lang="pt-BR">\n'
        "<head>\n"
        "    {%metas%}\n"
        "    <title>{%title%}</title>\n"
        "    {%favicon%}\n"
        "    {%css%}\n"
        "    <style>\n"
        "        *, *::before, *::after { box-sizing: border-box; }\n"
        "        body { margin: 0; font-family: Inter, system-ui, -apple-system, sans-serif; background: #ffffff; color: #161c22; }\n"
        "        .camera-btn:focus-visible, .a11y-btn:focus-visible, .data-summary:focus-visible, .table-scroll:focus-visible { outline: 2px solid #0b57d0; outline-offset: 2px; }\n"
        "        .modebar { background-color: #ffffff !important; border: 1px solid #c3c6d7; border-radius: 6px; }\n"
        "        .modebar-btn path { fill: #1a2433 !important; }\n"
        "        .modebar-btn:hover path, .modebar-btn.active path { fill: #0b57d0 !important; }\n"
        "    </style>\n"
        "</head>\n"
        "<body>\n"
        "    {%app_entry%}\n"
        "    <footer>{%config%}{%scripts%}{%renderer%}</footer>\n"
        "</body>\n"
        "</html>\n"
    )

    initial_metrics = get_metrics()
    initial_phi = _format_phi(initial_metrics["phi_total"])
    initial_summary = summarize_tunnel_grid(phi_total=initial_metrics["phi_total"])
    initial_table = format_tunnel_table_data()
    initial_camera_state = {
        "eye": dict(DEFAULT_CAMERA_EYE),
        "preset": _PRESET_DEFAULT,
        "revision": 0,
    }

    camera_buttons = [
        html.Button(
            preset,
            id=_camera_btn_id(preset),
            type="button",
            className="camera-btn",
            **{"aria-pressed": "true" if preset == _PRESET_DEFAULT else "false"},
            style=_camera_btn_style(preset == _PRESET_DEFAULT),
        )
        for preset in CAMERA_PRESET_ORDER
    ]

    app.layout = html.Main(
        [
            html.H1(
                _t("catedral.v280.page_title"),
                style={
                    "fontSize": "1.25rem",
                    "fontWeight": 600,
                    "margin": "0 0 12px 0",
                    "paddingBottom": "12px",
                    "borderBottom": "1px solid #c3c6d7",
                    "overflowWrap": "anywhere",
                },
            ),
            html.Section(
                [
                    html.Div(
                        [
                            html.Button(
                                _t("catedral.v280.pause_updates"),
                                id="updates-toggle-btn",
                                type="button",
                                className="a11y-btn",
                                **{"aria-pressed": "false"},
                                style={
                                    "padding": "6px 12px",
                                    "borderRadius": "6px",
                                    "border": "1px solid #0b57d0",
                                    "backgroundColor": "#ffffff",
                                    "color": "#0b57d0",
                                    "fontSize": "0.8125rem",
                                    "fontWeight": 600,
                                    "cursor": "pointer",
                                },
                            ),
                            html.Div(
                                [
                                    html.Label(
                                        "Intervalo:",
                                        htmlFor="interval-select",
                                        style={
                                            "fontSize": "0.8125rem",
                                            "color": "#161c22",
                                            "fontWeight": 500,
                                        },
                                    ),
                                    dcc.Dropdown(
                                        id="interval-select",
                                        options=list(UPDATE_INTERVAL_OPTIONS),
                                        value=DEFAULT_UPDATE_INTERVAL_MS,
                                        clearable=False,
                                        searchable=False,
                                        style={
                                            "minWidth": "170px",
                                            "fontSize": "0.8125rem",
                                            "color": "#161c22",
                                        },
                                    ),
                                ],
                                style={
                                    "display": "flex",
                                    "alignItems": "center",
                                    "gap": "6px",
                                },
                            ),
                            html.Button(
                                "Atualizar agora",
                                id="refresh-now-btn",
                                type="button",
                                className="a11y-btn",
                                style={
                                    "padding": "6px 12px",
                                    "borderRadius": "6px",
                                    "border": "1px solid #737686",
                                    "backgroundColor": "#ffffff",
                                    "color": "#161c22",
                                    "fontSize": "0.8125rem",
                                    "fontWeight": 500,
                                    "cursor": "pointer",
                                },
                            ),
                        ],
                        style={
                            "display": "flex",
                            "flexWrap": "wrap",
                            "alignItems": "center",
                            "gap": "10px",
                        },
                    ),
                    html.P(
                        _t("catedral.v280.status_active_default"),
                        id="updates-status",
                        role="status",
                        **{"aria-live": "polite", "aria-atomic": "true"},
                        style={
                            "margin": 0,
                            "fontSize": "0.8125rem",
                            "color": "#434655",
                        },
                    ),
                ],
                id="updates-control-bar",
                **{"aria-label": _t("common.a11y_controls_label")},
                style={
                    "display": "flex",
                    "flexWrap": "wrap",
                    "alignItems": "center",
                    "justifyContent": "space-between",
                    "gap": "12px",
                    "padding": "10px 14px",
                    "marginBottom": "12px",
                    "border": "1px solid #c3c6d7",
                    "borderRadius": "8px",
                    "backgroundColor": "#f7f9fc",
                },
            ),
            html.Div(
                "" if initial_metrics["chain_ok"] else LEDGER_ALERT_MESSAGE,
                id="ledger-alert",
                role="alert",
                **{"aria-live": "assertive", "aria-atomic": "true"},
                style={
                    "marginBottom": "12px",
                    "fontSize": "0.875rem",
                    "fontWeight": 600,
                    "color": "#b3261e",
                },
            ),
            html.Div(
                [
                    html.Section(
                        [
                            html.H2(
                                _t("common.metrics"),
                                style={
                                    "fontSize": "0.875rem",
                                    "textTransform": "uppercase",
                                    "letterSpacing": "0.04em",
                                    "color": "#434655",
                                    "margin": "0 0 12px 0",
                                },
                            ),
                            html.Div(
                                id="metrics-display",
                                children=_render_dash_metrics(initial_metrics),
                            ),
                        ],
                        style={
                            "flex": "1 1 240px",
                            "minWidth": 0,
                            "maxWidth": "100%",
                        },
                    ),
                    html.Section(
                        [
                            html.H2(
                                _t("catedral.v280.tunnel_heading", phi=initial_phi),
                                id="tunnel-heading",
                                style={
                                    "fontSize": "1.125rem",
                                    "fontWeight": 600,
                                    "margin": "0 0 12px 0",
                                    "overflowWrap": "anywhere",
                                },
                            ),
                            html.Div(
                                [
                                    html.Div(
                                        camera_buttons,
                                        role="toolbar",
                                        **{"aria-label": _t("catedral.v280.camera_toolbar_aria")},
                                        style={
                                            "display": "flex",
                                            "flexWrap": "wrap",
                                            "gap": "8px",
                                            "maxWidth": "100%",
                                        },
                                    ),
                                    html.P(
                                        _t("catedral.v280.camera_active_default"),
                                        id="camera-status",
                                        role="status",
                                        **{"aria-live": "polite"},
                                        style={
                                            "margin": 0,
                                            "fontSize": "0.8125rem",
                                            "color": "#434655",
                                        },
                                    ),
                                ],
                                style={
                                    "display": "flex",
                                    "flexWrap": "wrap",
                                    "alignItems": "center",
                                    "justifyContent": "space-between",
                                    "gap": "12px",
                                    "marginBottom": "12px",
                                },
                            ),
                            html.Div(
                                [
                                    dcc.Graph(
                                        id="tunnel-3d",
                                        figure=create_tunnel_figure(
                                            camera={"eye": initial_camera_state["eye"]},
                                            uirevision="camera-0",
                                        ),
                                        style={"height": "440px", "width": "100%"},
                                        config={
                                            "responsive": True,
                                            "displayModeBar": True,
                                            "displaylogo": False,
                                        },
                                    )
                                ],
                                id="tunnel-3d-wrapper",
                                role="img",
                                **{
                                    "aria-label": _t("catedral.v280.graph_aria", phi=initial_phi),
                                    "aria-describedby": "tunnel-summary",
                                },
                                style={
                                    "border": "1px solid #c3c6d7",
                                    "borderRadius": "8px",
                                    "padding": "12px",
                                    "backgroundColor": "#ffffff",
                                    "maxWidth": "100%",
                                    "overflow": "hidden",
                                },
                            ),
                            html.P(
                                initial_summary["text"],
                                id="tunnel-summary",
                                style={
                                    "margin": "12px 0",
                                    "fontSize": "0.875rem",
                                    "color": "#434655",
                                },
                            ),
                            html.Div(
                                id="tunnel-table-container",
                                children=_build_dash_table(initial_table),
                            ),
                        ],
                        style={
                            "flex": "999 1 300px",
                            "minWidth": 0,
                            "maxWidth": "100%",
                        },
                    ),
                ],
                style={
                    "display": "flex",
                    "flexWrap": "wrap",
                    "gap": "16px",
                    "alignItems": "flex-start",
                    "minWidth": 0,
                    "maxWidth": "100%",
                },
            ),
            dcc.Store(id="camera-state", data=initial_camera_state),
            dcc.Store(
                id="updates-state",
                data={"paused": False, "interval_ms": DEFAULT_UPDATE_INTERVAL_MS},
            ),
            dcc.Store(
                id="ledger-alert-state",
                data={"chain_ok": bool(initial_metrics["chain_ok"])},
            ),
            dcc.Interval(
                id="interval",
                interval=DEFAULT_UPDATE_INTERVAL_MS,
                disabled=False,
            ),
            html.Div(id="hidden-div", style={"display": "none"}),
        ],
        style={
            "maxWidth": "100%",
            "padding": "16px 20px",
            "backgroundColor": "#ffffff",
            "color": "#161c22",
        },
    )

    button_id_to_preset = {_camera_btn_id(p): p for p in CAMERA_PRESET_ORDER}

    @app.callback(
        Output("camera-state", "data"),
        Output("camera-status", "children"),
        *[Output(_camera_btn_id(p), "aria-pressed") for p in CAMERA_PRESET_ORDER],
        *[Output(_camera_btn_id(p), "style") for p in CAMERA_PRESET_ORDER],
        *[Input(_camera_btn_id(p), "n_clicks") for p in CAMERA_PRESET_ORDER],
        State("camera-state", "data"),
        prevent_initial_call=True,
    )
    def update_camera_preset(*args):
        current_state = args[-1] or dict(initial_camera_state)
        triggered_id = ctx.triggered_id
        preset = button_id_to_preset.get(triggered_id, _PRESET_DEFAULT)
        new_eye, label = compute_camera_eye(preset, current_state.get("eye"))
        next_state = {
            "eye": new_eye,
            "preset": preset,
            "revision": int(current_state.get("revision", 0)) + 1,
        }
        pressed_values = [
            "true" if p == preset else "false" for p in CAMERA_PRESET_ORDER
        ]
        style_values = [
            _camera_btn_style(p == preset) for p in CAMERA_PRESET_ORDER
        ]
        return (
            next_state,
            _t("catedral.v280.camera_active", label=label),
            *pressed_values,
            *style_values,
        )

    @app.callback(
        Output("interval", "disabled"),
        Output("interval", "interval"),
        Output("updates-toggle-btn", "children"),
        Output("updates-toggle-btn", "aria-pressed"),
        Output("interval-select", "value"),
        Output("updates-status", "children"),
        Output("updates-state", "data"),
        Input("updates-toggle-btn", "n_clicks"),
        Input("interval-select", "value"),
        State("updates-state", "data"),
        prevent_initial_call=True,
    )
    def control_updates(_toggle_clicks, selected_interval, current_updates_state):
        next_ctrl = compute_update_controls_state(
            ctx.triggered_id,
            selected_interval,
            current_updates_state,
        )
        return (
            next_ctrl["interval_disabled"],
            next_ctrl["interval_ms"],
            next_ctrl["button_label"],
            next_ctrl["aria_pressed"],
            next_ctrl["dropdown_value"],
            next_ctrl["status_text"],
            {
                "paused": next_ctrl["paused"],
                "interval_ms": next_ctrl["interval_ms"],
            },
        )

    @app.callback(
        Output("tunnel-3d", "figure"),
        Output("tunnel-heading", "children"),
        Output("tunnel-summary", "children"),
        Output("tunnel-table-container", "children"),
        Input("interval", "n_intervals"),
        Input("refresh-now-btn", "n_clicks"),
        Input("camera-state", "data"),
    )
    def update_tunnel(_n, _manual_clicks, camera_state):
        state = camera_state or initial_camera_state
        metrics = get_metrics()
        phi_str = _format_phi(metrics["phi_total"])
        summary = summarize_tunnel_grid(phi_total=metrics["phi_total"])
        table_data = format_tunnel_table_data()
        fig = create_tunnel_figure(
            camera={"eye": state.get("eye", DEFAULT_CAMERA_EYE)},
            uirevision=f"camera-{state.get('revision', 0)}",
        )
        return (
            fig,
            _t("catedral.v280.tunnel_heading", phi=phi_str),
            summary["text"],
            _build_dash_table(table_data),
        )

    @app.callback(
        Output("metrics-display", "children"),
        Output("ledger-alert", "children"),
        Output("ledger-alert-state", "data"),
        Input("interval", "n_intervals"),
        Input("refresh-now-btn", "n_clicks"),
        State("ledger-alert-state", "data"),
    )
    def update_metrics(_n, _manual_clicks, alert_state):
        metrics = get_metrics()
        prev_ok = (alert_state or {}).get("chain_ok")
        alert_msg, next_ok = compute_ledger_alert_state(
            bool(metrics["chain_ok"]), prev_ok
        )
        alert_output = dash.no_update if alert_msg is None else alert_msg
        return (
            _render_dash_metrics(metrics),
            alert_output,
            {"chain_ok": next_ok},
        )

    return app


def run_dashboard(debug: bool = False, port: int = 8050,
                  static_fallback: bool = True) -> None:
    """Inicia o dashboard (Dash ou fallback estatico)."""
    if DASH_AVAILABLE:
        app = build_app()
        logger.info("Dashboard web em http://localhost:%s", port)
        if hasattr(app, "run"):
            app.run(debug=debug, port=port, use_reloader=False)
        else:
            app.run_server(debug=debug, port=port, use_reloader=False)
        return
    if static_fallback:
        path = export_static_html("dashboard.html")
        logger.info(
            "Dash ausente. HTML estatico exportado em %s. "
            "`pip install dash plotly numpy` para o servidor web.",
            path,
        )
        return
    raise ImportError("dash nao instalado e fallback estatico desativado")


# ------------------------------------------------------------------ #
if __name__ == "__main__":
    run_dashboard()