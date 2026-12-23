#!/usr/bin/env python3
"""
litho_api.py — FastAPI backend para litho_verifier v3.1.0

Endpoints:
  POST /validate         → valida texto ou arquivo
  POST /validate/file    → upload de arquivo
  GET  /health           → healthcheck
  GET  /                 → interface HTML
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import tempfile
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

# Importar do litho_verifier (deve estar no mesmo diretório)
from litho_verifier_v310 import (
    DEFAULT_EQUIPMENT_DB,
    run,
    to_markdown,
)
from pydantic import BaseModel

logger = logging.getLogger(__name__)

DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_BIND_PORT = 8000
MAX_SPEC_BYTES = int(os.environ.get("LITHO_MAX_SPEC_BYTES", 1024 * 1024))
MAX_JSON_BYTES = int(os.environ.get("LITHO_MAX_JSON_BYTES", 512 * 1024))
UPLOAD_CHUNK_SIZE = 64 * 1024
ALLOWED_SPEC_SUFFIXES = frozenset({".txt", ".md", ".spec"})


@dataclass(frozen=True)
class LithoAuthConfig:
    """Configuração de bind e autenticação Bearer da API Litho Verifier."""

    bind_host: str = DEFAULT_BIND_HOST
    bind_port: int = DEFAULT_BIND_PORT
    api_token: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "LithoAuthConfig":
        source = os.environ if env is None else env
        raw_host = source.get("LITHO_BIND_HOST", DEFAULT_BIND_HOST).strip()
        bind_host = raw_host or DEFAULT_BIND_HOST
        raw_port = source.get("LITHO_BIND_PORT", str(DEFAULT_BIND_PORT)).strip()
        try:
            bind_port = int(raw_port) if raw_port else DEFAULT_BIND_PORT
        except ValueError as exc:
            raise ValueError(f"FAIL_CLOSED: LITHO_BIND_PORT inválido: {raw_port!r}") from exc
        if not (1 <= bind_port <= 65535):
            raise ValueError(
                f"FAIL_CLOSED: LITHO_BIND_PORT fora da faixa permitida (1-65535): {bind_port}"
            )
        raw_token = source.get("LITHO_API_TOKEN", "").strip()
        api_token = raw_token or None
        return cls(bind_host=bind_host, bind_port=bind_port, api_token=api_token)


def _is_loopback_host(host: str) -> bool:
    """Retorna True apenas se o host informado representar um endereço de loopback."""
    normalized = host.strip().lower().strip("[]")
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


def resolve_bind_config(env: Mapping[str, str] | None = None) -> LithoAuthConfig:
    """Resolve bind/auth falhando fechado para host não-loopback sem LITHO_API_TOKEN."""
    config = LithoAuthConfig.from_env(env)
    if not _is_loopback_host(config.bind_host) and not config.api_token:
        raise RuntimeError(
            "FAIL_CLOSED: LITHO_API_TOKEN é obrigatório quando "
            f"LITHO_BIND_HOST={config.bind_host!r} não é loopback."
        )
    return config


def require_litho_token(authorization: str | None = Header(default=None)) -> None:
    """Valida Authorization: Bearer <token> em tempo constante (fail-closed)."""
    expected_token = LithoAuthConfig.from_env().api_token
    if not expected_token:
        raise HTTPException(
            status_code=503,
            detail="FAIL_CLOSED: LITHO_API_TOKEN não configurado",
        )
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Token Bearer ausente ou inválido",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1]:
        raise HTTPException(
            status_code=401,
            detail="Token Bearer ausente ou inválido",
            headers={"WWW-Authenticate": "Bearer"},
        )
    provided_token = parts[1]
    if not hmac.compare_digest(
        provided_token.encode("utf-8"),
        expected_token.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Token Bearer ausente ou inválido",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _sanitize_spec_suffix(filename: str | None) -> str:
    """Restringe o sufixo do arquivo temporário a extensões seguras."""
    if not filename:
        return ".txt"
    suffix = Path(filename).suffix.lower()
    return suffix if suffix in ALLOWED_SPEC_SUFFIXES else ".txt"


async def _save_upload_to_temp(upload: UploadFile, max_bytes: int, suffix: str) -> Path:
    """Lê um UploadFile em blocos fixos, aplicando limite de tamanho e limpeza em caso de erro."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", suffix=suffix, delete=False) as f:
            tmp_path = Path(f.name)
            total = 0
            while True:
                chunk = await upload.read(UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(status_code=413, detail="Payload too large")
                f.write(chunk)
        return tmp_path
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


app = FastAPI(
    title="Litho Verifier API",
    description="Validação automática de especificações de litografia 3D",
    version="3.1.0",
)


@app.middleware("http")
async def add_security_headers(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    return response


class ValidateRequest(BaseModel):
    text: str
    equipment_db: dict | None = None
    tolerances: dict | None = None
    output_format: str = "json"  # json | markdown


class ValidateResponse(BaseModel):
    status: str
    report: dict
    markdown: str | None = None


@app.get("/", response_class=HTMLResponse)
async def root():
    return HTMLResponse(
        content=HTML_INTERFACE,
        status_code=200,
        headers=HTML_SECURITY_HEADERS,
    )


@app.get("/health")
async def health():
    return {"status": "ok", "version": "3.1.0", "equipment_count": len(DEFAULT_EQUIPMENT_DB)}


@app.post("/validate", dependencies=[Depends(require_litho_token)])
async def validate(request: ValidateRequest):
    """Valida texto inline."""
    tmp_path: Path | None = None
    equip_file: Path | None = None
    tol_file: Path | None = None
    try:
        if len(request.text.encode("utf-8")) > MAX_SPEC_BYTES:
            raise HTTPException(status_code=413, detail="Payload too large")

        equip_json: str | None = None
        if request.equipment_db:
            equip_json = json.dumps(request.equipment_db)
            if len(equip_json.encode("utf-8")) > MAX_JSON_BYTES:
                raise HTTPException(status_code=413, detail="Payload too large")

        tol_json: str | None = None
        if request.tolerances:
            tol_json = json.dumps(request.tolerances)
            if len(tol_json.encode("utf-8")) > MAX_JSON_BYTES:
                raise HTTPException(status_code=413, detail="Payload too large")

        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", delete=False, encoding="utf-8"
        ) as f:
            tmp_path = Path(f.name)
            f.write(request.text)

        # Se equipment_db customizado fornecido, salvar temporariamente
        if equip_json is not None:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8"
            ) as f:
                equip_file = Path(f.name)
                f.write(equip_json)

        if tol_json is not None:
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", delete=False, encoding="utf-8"
            ) as f:
                tol_file = Path(f.name)
                f.write(tol_json)

        report = run(tmp_path, equip_file, tol_file)
        md = to_markdown(report)

        if request.output_format == "markdown":
            return PlainTextResponse(content=md, media_type="text/markdown")
        return JSONResponse(content={"status": "ok", "report": report, "markdown": md})

    except HTTPException:
        raise
    except Exception:
        logger.exception("Erro interno ao validar texto")
        raise HTTPException(status_code=500, detail="Internal validation error")
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        if equip_file is not None:
            equip_file.unlink(missing_ok=True)
        if tol_file is not None:
            tol_file.unlink(missing_ok=True)


@app.post("/validate/file", dependencies=[Depends(require_litho_token)])
async def validate_file(
    file: UploadFile = File(...),
    output_format: str = Form("json"),
    equipment_file: UploadFile | None = File(None),
):
    """Valida arquivo uploadado."""
    tmp_path: Path | None = None
    equip_path: Path | None = None
    try:
        suffix = _sanitize_spec_suffix(file.filename)
        tmp_path = await _save_upload_to_temp(file, MAX_SPEC_BYTES, suffix)

        if equipment_file:
            equip_path = await _save_upload_to_temp(equipment_file, MAX_JSON_BYTES, ".json")

        report = run(tmp_path, equip_path)
        md = to_markdown(report)

        if output_format == "markdown":
            return PlainTextResponse(content=md, media_type="text/markdown")
        return JSONResponse(content={"status": "ok", "report": report, "markdown": md})

    except HTTPException:
        raise
    except Exception:
        logger.exception("Erro interno ao validar arquivo")
        raise HTTPException(status_code=500, detail="Internal validation error")
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        if equip_path is not None:
            equip_path.unlink(missing_ok=True)


@app.get("/equipment", dependencies=[Depends(require_litho_token)])
async def list_equipment():
    """Lista equipamentos disponíveis."""
    return {
        "equipment": [
            {
                "name": name,
                "manufacturer": data.get("manufacturer", ""),
                "technology": data.get("technology", ""),
                "parameters": list(data.get("parameters", {}).keys()),
                "metadata": data.get("metadata", {}),
            }
            for name, data in DEFAULT_EQUIPMENT_DB.items()
        ]
    }


# ============================================================
# INTERFACE HTML EMBUTIDA
# ============================================================


def _csp_sha256(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return f"'sha256-{base64.b64encode(digest).decode('ascii')}'"


STYLE_CSS = """
        :root {
            --bg: #0d1117; --fg: #c9d1d9; --accent: #58a6ff;
            --card: #161b22; --border: #30363d; --ok: #238636;
            --warn: #9e6a03; --err: #da3633;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
            background: var(--bg); color: var(--fg); line-height: 1.6;
            min-height: 100vh; padding: 2rem;
        }
        .container { max-width: 900px; margin: 0 auto; }
        h1 { font-size: 2rem; margin-bottom: 0.5rem; color: var(--accent); }
        .subtitle { color: #8b949e; margin-bottom: 2rem; }
        .card {
            background: var(--card); border: 1px solid var(--border);
            border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem;
        }
        .card-title { margin-bottom: 1rem; }
        .muted-note { font-size: 0.8rem; color: #8b949e; }
        .drop-hint { color: #8b949e; font-size: 0.8rem; margin-top: 0.5rem; }
        .tabs { display: flex; gap: 0.5rem; margin-bottom: 1rem; }
        .tab {
            padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer;
            background: var(--border); border: none; color: var(--fg);
            font-size: 0.9rem; transition: all 0.2s;
        }
        .tab.active { background: var(--accent); color: #fff; }
        .tab:hover:not(.active) { background: #30363d; }
        textarea, input[type="file"] {
            width: 100%; background: var(--bg); color: var(--fg);
            border: 1px solid var(--border); border-radius: 8px;
            padding: 0.75rem; font-family: "SF Mono", Monaco, monospace;
            font-size: 0.85rem; resize: vertical;
        }
        textarea { min-height: 200px; }
        button[type="submit"] {
            background: var(--ok); color: #fff; border: none;
            padding: 0.75rem 1.5rem; border-radius: 8px;
            font-size: 1rem; cursor: pointer; margin-top: 1rem;
            transition: opacity 0.2s;
        }
        button[type="submit"]:hover { opacity: 0.85; }
        .output {
            background: var(--bg); border: 1px solid var(--border);
            border-radius: 8px; padding: 1rem; margin-top: 1rem;
            font-family: "SF Mono", monospace; font-size: 0.8rem;
            white-space: pre-wrap; max-height: 600px; overflow-y: auto;
            display: none;
        }
        .output.show { display: block; }
        .badges-row { margin-bottom: 1rem; }
        .badge {
            display: inline-block; padding: 0.25rem 0.5rem;
            border-radius: 4px; font-size: 0.75rem; font-weight: 600;
            margin-right: 0.5rem;
        }
        .badge.ok { background: rgba(35,134,54,0.2); color: #3fb950; }
        .badge.warn { background: rgba(158,106,3,0.2); color: #d29922; }
        .badge.err { background: rgba(218,54,51,0.2); color: #f85149; }
        .badge.unverifiable { background: rgba(139,148,158,0.2); color: #8b949e; }
        .report-meta { color: #8b949e; font-size: 0.75rem; margin-bottom: 1rem; }
        .report-divider { border-color: var(--border); margin: 1rem 0; }
        .result-card {
            margin-bottom: 1rem; padding: 0.75rem;
            border-left: 3px solid #8b949e;
            background: rgba(255,255,255,0.02);
            border-radius: 0 6px 6px 0;
        }
        .result-card.status-confirmed { border-left-color: #3fb950; }
        .result-card.status-warning { border-left-color: #d29922; }
        .result-card.status-error { border-left-color: #f85149; }
        .result-card.status-unverifiable { border-left-color: #8b949e; }
        .result-title { color: #8b949e; }
        .result-title.status-confirmed { color: #3fb950; }
        .result-title.status-warning { color: #d29922; }
        .result-title.status-error { color: #f85149; }
        .result-title.status-unverifiable { color: #8b949e; }
        .result-claim { color: #8b949e; font-size: 0.8rem; }
        .result-detail { font-size: 0.8rem; }
        .result-rationale { font-size: 0.75rem; color: #58a6ff; }
        .stats { display: flex; gap: 1rem; margin-bottom: 1rem; flex-wrap: wrap; }
        .stat-box {
            background: var(--bg); border: 1px solid var(--border);
            border-radius: 8px; padding: 0.75rem 1rem; flex: 1; min-width: 120px;
        }
        .stat-box .number { font-size: 1.5rem; font-weight: 700; }
        .stat-box .label { font-size: 0.75rem; color: #8b949e; text-transform: uppercase; }
        .loading { display: none; color: var(--accent); margin-top: 1rem; }
        .loading.show { display: block; }
        .hidden { display: none; }
        #drop-zone {
            border: 2px dashed var(--border); border-radius: 12px;
            padding: 2rem; text-align: center; cursor: pointer;
            transition: all 0.2s; margin-bottom: 1rem;
        }
        #drop-zone.dragover { border-color: var(--accent); background: rgba(88,166,255,0.05); }
        #file-input { display: none; }
        .filename { color: var(--accent); margin-top: 0.5rem; font-size: 0.85rem; }
"""

SCRIPT_JS = """
        let currentFile = null;

        function switchTab(tab, activeBtn) {
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            if (activeBtn) activeBtn.classList.add('active');
            document.getElementById('form-text').classList.toggle('hidden', tab !== 'text');
            document.getElementById('form-file').classList.toggle('hidden', tab !== 'file');
            document.getElementById('output').classList.remove('show');
        }

        function fileSelected(e) {
            currentFile = e.target.files[0] || null;
            document.getElementById('filename').textContent = currentFile ? currentFile.name : '';
        }

        document.querySelectorAll('.tab').forEach(btn => {
            btn.addEventListener('click', () => switchTab(btn.dataset.tab, btn));
        });
        document.getElementById('form-text').addEventListener('submit', submitText);
        document.getElementById('form-file').addEventListener('submit', submitFile);
        document.getElementById('file-input').addEventListener('change', fileSelected);

        const dropZone = document.getElementById('drop-zone');
        dropZone.addEventListener('click', () => document.getElementById('file-input').click());
        dropZone.addEventListener('dragover', e => { e.preventDefault(); dropZone.classList.add('dragover'); });
        dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
        dropZone.addEventListener('drop', e => {
            e.preventDefault(); dropZone.classList.remove('dragover');
            currentFile = e.dataTransfer.files[0] || null;
            document.getElementById('filename').textContent = currentFile ? currentFile.name : '';
        });

        async function submitText(e) {
            e.preventDefault();
            const text = document.getElementById('input-text').value;
            if (!text.trim()) return alert('Cole o texto das especificações.');
            await doValidate('/validate', { text, output_format: 'json' });
        }

        async function submitFile(e) {
            e.preventDefault();
            if (!currentFile) return alert('Selecione um arquivo.');
            const formData = new FormData();
            formData.append('file', currentFile);
            formData.append('output_format', 'json');
            await doValidate('/validate/file', formData, true);
        }

        async function doValidate(url, body, isForm = false) {
            document.getElementById('loading').classList.add('show');
            document.getElementById('output').classList.remove('show');
            try {
                const opts = isForm ? { method: 'POST', body } : {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body)
                };
                const res = await fetch(url, opts);
                const data = await res.json();
                renderOutput(data.report);
            } catch (err) {
                document.getElementById('output').textContent = 'Erro: ' + err.message;
                document.getElementById('output').classList.add('show');
            } finally {
                document.getElementById('loading').classList.remove('show');
            }
        }

        function createBadge(className, text) {
            const span = document.createElement('span');
            span.className = className;
            span.textContent = text;
            return span;
        }

        function renderOutput(report) {
            const out = document.getElementById('output');
            out.replaceChildren();

            const safeReport = report || {};
            const counts = safeReport.status_counts || {};
            const results = Array.isArray(safeReport.validation_results) ? safeReport.validation_results : [];

            const badgesRow = document.createElement('div');
            badgesRow.className = 'badges-row';
            badgesRow.appendChild(createBadge('badge ok', `CONFIRMED: ${counts.CONFIRMED ?? 0}`));
            badgesRow.appendChild(createBadge('badge warn', `WARNING: ${counts.WARNING ?? 0}`));
            badgesRow.appendChild(createBadge('badge err', `ERROR: ${counts.ERROR ?? 0}`));
            badgesRow.appendChild(createBadge('badge unverifiable', `UNVERIFIABLE: ${counts.UNVERIFIABLE ?? 0}`));
            out.appendChild(badgesRow);

            const meta = document.createElement('div');
            meta.className = 'report-meta';
            meta.textContent = `${safeReport.n_claims ?? 0} afirmações analisadas | ${safeReport.n_validations ?? 0} validações | ${safeReport.generated_at_utc ?? ''}`;
            out.appendChild(meta);

            const divider = document.createElement('hr');
            divider.className = 'report-divider';
            out.appendChild(divider);

            for (const r of results) {
                const statusMeta = r.status === 'CONFIRMED'
                    ? { emoji: '✅', cls: 'status-confirmed' }
                    : r.status === 'WARNING'
                        ? { emoji: '⚠️', cls: 'status-warning' }
                        : r.status === 'ERROR'
                            ? { emoji: '❌', cls: 'status-error' }
                            : { emoji: '🔍', cls: 'status-unverifiable' };

                const card = document.createElement('div');
                card.className = `result-card ${statusMeta.cls}`;

                const title = document.createElement('strong');
                title.className = `result-title ${statusMeta.cls}`;
                title.textContent = `${statusMeta.emoji} ${r.equipment || 'N/I'} — ${r.param_name ?? ''}`;
                card.appendChild(title);
                card.appendChild(document.createElement('br'));

                const claimEl = document.createElement('span');
                claimEl.className = 'result-claim';
                claimEl.textContent = r.claim ?? '';
                card.appendChild(claimEl);
                card.appendChild(document.createElement('br'));

                const detailEl = document.createElement('span');
                detailEl.className = 'result-detail';
                detailEl.textContent = r.detail ?? '';
                card.appendChild(detailEl);
                card.appendChild(document.createElement('br'));

                const rationaleEl = document.createElement('span');
                rationaleEl.className = 'result-rationale';
                rationaleEl.textContent = r.rationale ?? '';
                card.appendChild(rationaleEl);

                out.appendChild(card);
            }

            out.classList.add('show');
        }

        fetch('/health').then(r => r.json()).then(d => {
            document.getElementById('stat-equip').textContent = d.equipment_count;
            document.getElementById('stat-status').textContent = d.status === 'ok' ? '✅' : '❌';
        });
        fetch('/equipment').then(r => r.json()).then(d => {
            const total = d.equipment.reduce((s, e) => s + e.parameters.length, 0);
            document.getElementById('stat-params').textContent = total;
        });
"""

CONTENT_SECURITY_POLICY = (
    f"default-src 'self'; "
    f"script-src 'self' {_csp_sha256(SCRIPT_JS)}; "
    f"script-src-attr 'none'; "
    f"style-src 'self' {_csp_sha256(STYLE_CSS)}; "
    f"object-src 'none'; "
    f"base-uri 'none'; "
    f"form-action 'self'; "
    f"frame-ancestors 'none'"
)

HTML_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    "Vary": "Cookie, Authorization",
}

HTML_INTERFACE = f"""
<!DOCTYPE html>
<html lang="pt-BR">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Litho Verifier v3.1.0</title>
    <style>{STYLE_CSS}</style>
</head>
<body>
    <div class="container">
        <h1>Litho Verifier</h1>
        <p class="subtitle">Validação automática de especificações de litografia 3D — v3.1.0</p>

        <div class="card">
            <div class="tabs">
                <button type="button" class="tab active" data-tab="text">Texto</button>
                <button type="button" class="tab" data-tab="file">Arquivo</button>
            </div>

            <form id="form-text">
                <textarea id="input-text" placeholder="Cole aqui as especificações técnicas...

Exemplo:
Quantum X Shape: feature_size_xy = 100 nm
scan_speed: 6.25 m/s"></textarea>
                <button type="submit">Validar Especificações</button>
            </form>

            <form id="form-file" class="hidden">
                <div id="drop-zone">
                    <p>Arraste um arquivo ou clique para selecionar</p>
                    <p class="drop-hint">.md, .txt, .spec</p>
                    <p class="filename" id="filename"></p>
                </div>
                <input type="file" id="file-input" accept=".md,.txt,.spec">
                <button type="submit">Validar Arquivo</button>
            </form>

            <div class="loading" id="loading">Processando...</div>

            <div class="output" id="output"></div>
        </div>

        <div class="card">
            <h3 class="card-title">Estatísticas do Banco</h3>
            <div class="stats" id="stats">
                <div class="stat-box"><div class="number" id="stat-equip">6</div><div class="label">Equipamentos</div></div>
                <div class="stat-box"><div class="number" id="stat-params">—</div><div class="label">Parâmetros</div></div>
                <div class="stat-box"><div class="number" id="stat-status">✅</div><div class="label">API Status</div></div>
            </div>
            <p class="muted-note">
                Banco atualizado em: 2026-08-15 | Fontes: Nanoscribe, UpNano, Heidelberg Instruments, Raith
            </p>
        </div>
    </div>

    <script>{SCRIPT_JS}</script>
</body>
</html>
"""

if __name__ == "__main__":
    import uvicorn

    bind_config = resolve_bind_config()
    uvicorn.run(app, host=bind_config.bind_host, port=bind_config.bind_port)
