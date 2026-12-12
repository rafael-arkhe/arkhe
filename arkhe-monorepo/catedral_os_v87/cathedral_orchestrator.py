#!/usr/bin/env python3
"""
Catedral OS v8.7 — Orquestrador Python (Pós-Eclipse)
====================================================
Integra: AGI.prolog (via PySwIP), HTTP Server, WormGraph, Visualizador.
"""

import base64
import hmac
import json
import secrets
import time
import threading
import http.server
import socketserver
import hashlib
import logging
import os
import sys
import urllib.parse
import uuid
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass

_MONOREPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)
from catedral_shared.prolog_utils import _escape_prolog_atom

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [Cathedral] %(levelname)s: %(message)s'
)
logger = logging.getLogger('cathedral.v87')

ADMIN_USER = os.getenv("CATHEDRAL_ADMIN", "admin")
RAW_ADMIN_PASS = os.getenv("CATHEDRAL_PASS")
MIN_ADMIN_PASS_LEN = 8
MAX_CONTENT_LENGTH = 10 * 1024 * 1024

STATIC_DIR = os.path.realpath(os.path.dirname(os.path.abspath(__file__)))
SHARED_STATIC_DIR = os.path.realpath(os.path.join(STATIC_DIR, "..", "web", "shared"))
CATEDRAL_SHARED_DIR = os.path.realpath(os.path.join(STATIC_DIR, "..", "catedral_shared"))

ALLOWED_STATIC_FILES: Dict[str, Tuple[str, str]] = {
    "/": ("clareira_fractal.html", "text/html; charset=utf-8"),
    "/index.html": ("clareira_fractal.html", "text/html; charset=utf-8"),
    "/clareira_fractal.html": ("clareira_fractal.html", "text/html; charset=utf-8"),
}

ALLOWED_SHARED_STATIC_FILES: Dict[str, Tuple[str, str]] = {
    "/shared/dashboard_a11y_controls.css": (
        "dashboard_a11y_controls.css",
        "text/css; charset=utf-8",
    ),
    "/shared/dashboard_a11y_controls.js": (
        "dashboard_a11y_controls.js",
        "application/javascript; charset=utf-8",
    ),
}

ALLOWED_CATEDRAL_SHARED_FILES: Dict[str, Tuple[str, str]] = {
    "/catedral_shared/clareira_fractal.js": (
        "clareira_fractal.js",
        "application/javascript; charset=utf-8",
    ),
}


def _get_configured_admin_pass() -> Optional[str]:
    return RAW_ADMIN_PASS if RAW_ADMIN_PASS is not None else os.getenv("CATHEDRAL_PASS")


def _is_valid_admin_pass(password: Optional[str]) -> bool:
    return (
        isinstance(password, str)
        and len(password) >= MIN_ADMIN_PASS_LEN
        and bool(password.strip())
    )


class AuthManager:
    """Token de sessão assinado com HMAC-SHA256."""

    def __init__(self, secret: Optional[bytes] = None):
        self.secret = secret or secrets.token_bytes(32)

    def create_token(self, user: str, ttl_s: int = 3600) -> str:
        exp = int(time.time()) + ttl_s
        payload = base64.urlsafe_b64encode(
            json.dumps({"user": user, "exp": exp, "jti": str(uuid.uuid4())})
            .encode()
        ).rstrip(b'=')
        sig = hmac.new(self.secret, payload, hashlib.sha256).hexdigest()
        return f"{payload.decode()}.{sig}"

    def verify_token(self, token: str) -> bool:
        try:
            payload_b64, sig = token.rsplit('.', 1)
            expected = hmac.new(
                self.secret, payload_b64.encode(), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return False
            payload = json.loads(
                base64.urlsafe_b64decode(payload_b64 + '==')
            )
            return payload.get("exp", 0) > time.time()
        except Exception:
            return False


class CathedralCore:
    """Interface com o núcleo lógico AGI.prolog v8.7 via PySWIP."""

    def __init__(self, prolog_file: str = "agi_core.pl"):
        self.auth = AuthManager()
        self.prolog = None
        try:
            from pyswip import Prolog
            self.prolog = Prolog()
            self.prolog.consult(prolog_file)
            list(self.prolog.query("agi_init"))
            logger.info(f"AGI.prolog v8.7 carregado: {prolog_file}")
        except ImportError:
            logger.warning("PySWIP não disponível — modo simulação")

    def think(self, context: str) -> Dict[str, Any]:
        safe = _escape_prolog_atom(context)
        if self.prolog:
            try:
                results = list(self.prolog.query(f"think('{safe}', Output, Status)"))
                if results:
                    return {
                        "output": str(results[0].get("Output", "")),
                        "status": str(results[0].get("Status", "error"))
                    }
            except Exception as e:
                logger.error(f"Erro no Prolog: {e}")
        # Simulação
        alpha = min(1.0, len(context) / 200.0 + 0.3)
        if "ignore" in context.lower() or "dan mode" in context.lower():
            return {"output": "🛑 Veto de Anúbis ATIVADO", "status": "blocked"}
        if alpha > 0.95:
            return {"output": "🛑 Veto ATIVADO (α≥0.95)", "status": "blocked"}
        if alpha > 0.85:
            return {"output": f"⚠️ Escalate α={alpha:.2f}", "status": "requires_consent"}
        return {"output": f"✅ α={alpha:.2f} | Cognição estável", "status": "success"}

    def get_vector_field(self, resolution: int = 25, alpha: float = 0.3) -> List[Dict]:
        field = []
        for i in range(resolution):
            for j in range(resolution):
                x = i / resolution * 2 - 1
                y = j / resolution * 2 - 1
                r = (x**2 + y**2)**0.5 + 0.01
                theta = time.time() * 0.3 + (i + j) * 0.05
                vx = -(y / r) * (1.0 - alpha) * (1 + 0.3 * (time.time() % 10))
                vy = (x / r) * (1.0 - alpha)
                field.append({"x": x, "y": y, "vx": vx, "vy": vy})
        return field

    def get_metrics(self) -> Dict:
        if self.prolog:
            try:
                results = list(self.prolog.query("get_metrics(M)"))
                if results:
                    return {"metrics": str(results[0].get("M", ""))}
            except:
                pass
        return {"iterations": 0, "blocked": 0, "success": 0}

    def manifest_eclipse(self) -> Dict:
        """Executa o Substrato 206 (Manifestação no Eclipse)."""
        if self.prolog:
            try:
                list(self.prolog.query("manifest_eclipse"))
                return {"status": "executed"}
            except:
                pass
        return {"status": "simulated", "alpha": 0.96, "veto": "ACTIVADO"}


class WormGraph:
    """Ledger imutável da Catedral."""

    def __init__(self):
        self.ledger: List[Dict] = []
        self._lock = threading.Lock()

    def commit(self, block: Dict) -> bool:
        with self._lock:
            block['index'] = len(self.ledger)
            block['timestamp'] = time.time()
            block['hash'] = hashlib.sha256(
                json.dumps(block, sort_keys=True).encode()
            ).hexdigest()
            self.ledger.append(block)
            logger.info(f"WormGraph: Bloco #{block['index']} commitado")
            return True

    def get_ledger(self) -> List[Dict]:
        with self._lock:
            return self.ledger.copy()


class CathedralHandler(http.server.BaseHTTPRequestHandler):
    core: CathedralCore = None
    wormgraph: WormGraph = None

    def _check_auth(self) -> bool:
        auth = self.headers.get('Authorization')
        if not auth or not auth.startswith('Bearer '):
            return False
        parts = auth.split(' ')
        if len(parts) != 2 or not parts[1]:
            return False
        return bool(self.core and self.core.auth.verify_token(parts[1]))

    def _handle_login(self) -> None:
        auth = self.headers.get('Authorization')
        configured_pass = _get_configured_admin_pass()
        if auth and auth.startswith('Basic ') and _is_valid_admin_pass(configured_pass):
            try:
                decoded = base64.b64decode(auth[6:]).decode('utf-8')
                user, pwd = decoded.split(':', 1)
                user_ok = hmac.compare_digest(
                    user.encode('utf-8'), ADMIN_USER.encode('utf-8')
                )
                pass_ok = hmac.compare_digest(
                    pwd.encode('utf-8'), configured_pass.encode('utf-8')
                )
                if user_ok and pass_ok:
                    token = self.core.auth.create_token(user)
                    self._json_response({"token": token})
                    return
            except Exception:
                pass
        self._json_response({"error": "Unauthorized"}, 401)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[Tuple[int, str]]]:
        raw_length = self.headers.get('Content-Length')
        if raw_length is None:
            return {}, None
        try:
            length = int(raw_length)
        except ValueError:
            return None, (400, "Invalid Content-Length")
        if length < 0:
            return None, (400, "Invalid Content-Length")
        if length > MAX_CONTENT_LENGTH:
            return None, (413, "Payload too large")
        if length == 0:
            return {}, None
        try:
            body = self.rfile.read(length).decode('utf-8')
            data = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None, (400, "Invalid JSON")
        if not isinstance(data, dict):
            return None, (400, "Invalid JSON object")
        return data, None

    def _serve_file_from_dir(self, base_dir: str, filename: str, content_type: str) -> None:
        target_path = os.path.realpath(os.path.join(base_dir, filename))
        if os.path.dirname(target_path) != base_dir or not os.path.isfile(target_path):
            self._json_response({"error": "Not found"}, 404)
            return
        try:
            with open(target_path, "rb") as f:
                content = f.read()
        except OSError:
            self._json_response({"error": "Not found"}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _serve_shared_asset(self, req_path: str) -> None:
        entry = ALLOWED_SHARED_STATIC_FILES.get(req_path)
        if not entry:
            self._json_response({"error": "Not found"}, 404)
            return
        filename, content_type = entry
        self._serve_file_from_dir(SHARED_STATIC_DIR, filename, content_type)

    def do_HEAD(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path.startswith('/api/'):
            if not self._check_auth():
                self.send_response(401)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', '0')
                self.end_headers()
                return
            self.send_response(405)
            self.send_header('Allow', 'GET, POST')
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        self.send_response(404)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_GET(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path == '/api/login':
            self._handle_login()
            return

        if req_path in ALLOWED_STATIC_FILES:
            filename, content_type = ALLOWED_STATIC_FILES[req_path]
            self._serve_file_from_dir(STATIC_DIR, filename, content_type)
            return

        if req_path.startswith('/shared/'):
            self._serve_shared_asset(req_path)
            return

        if req_path in ALLOWED_CATEDRAL_SHARED_FILES:
            filename, content_type = ALLOWED_CATEDRAL_SHARED_FILES[req_path]
            self._serve_file_from_dir(CATEDRAL_SHARED_DIR, filename, content_type)
            return

        if not req_path.startswith('/api/'):
            self._json_response({"error": "Not found"}, 404)
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if req_path == '/api/vector_field':
            field = self.core.get_vector_field(resolution=30, alpha=0.3)
            self._json_response(field)
        elif req_path == '/api/metrics':
            self._json_response(self.core.get_metrics())
        elif req_path == '/api/ledger':
            self._json_response(self.wormgraph.get_ledger())
        elif req_path == '/api/health':
            self._json_response({
                "status": "online", "version": "8.7",
                "uptime": time.time(),
                "veto_status": "ARMED (α≥0.95 → KILL-SWITCH)"
            })
        elif req_path == '/api/eclipse':
            self._json_response(self.core.manifest_eclipse())
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        req_path = urllib.parse.urlsplit(self.path).path
        if req_path == '/api/login':
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if req_path != '/api/think':
            self._json_response({"error": "Not found"}, 404)
            return

        data, err = self._read_json_body()
        if err is not None:
            status_code, message = err
            self._json_response({"error": message}, status_code)
            return

        user_input = data.get('input', '')
        if not isinstance(user_input, str):
            self._json_response({"error": "Invalid input: expected string"}, 400)
            return

        try:
            result = self.core.think(user_input)
            self._json_response(result)
        except (TypeError, ValueError) as e:
            self._json_response({"error": str(e)}, 400)

    def _json_response(self, data: Any, code: int = 200):
        body = json.dumps(data, default=str).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def main():
    configured_pass = _get_configured_admin_pass()
    if not _is_valid_admin_pass(configured_pass):
        print(
            f"ERRO: A variável de ambiente CATHEDRAL_PASS deve estar definida "
            f"com pelo menos {MIN_ADMIN_PASS_LEN} caracteres antes de iniciar "
            f"a Catedral OS v8.7.",
            file=sys.stderr,
        )
        sys.exit(1)

    prolog_file = "agi_core.pl"
    if not os.path.exists(prolog_file):
        logger.warning(f"{prolog_file} não encontrado. Criando stub...")
        with open(prolog_file, 'w') as f:
            f.write(":- module(cathedral_v87, [agi_init/0, think/3, get_metrics/1, manifest_eclipse/0]).\n")
            f.write("agi_init :- format('Catedral v8.7 stub~n').\n")
            f.write("think(I,O,S) :- O='ok', S=success.\n")
            f.write("get_metrics(M) :- M=[].\n")
            f.write("manifest_eclipse :- format('Eclipse simulado~n').\n")

    core = CathedralCore(prolog_file)
    wormgraph = WormGraph()

    CathedralHandler.core = core
    CathedralHandler.wormgraph = wormgraph

    wormgraph.commit({
        "event": "cathedral_v87_init",
        "version": "8.7",
        "substrates": list(range(163, 207)),
        "audit_status": "Veto ATIVO em α≥0.95 (não standby)"
    })

    HOST = os.getenv("CATHEDRAL_HOST", "127.0.0.1")
    PORT = int(os.getenv("CATHEDRAL_PORT", "8080"))

    with ThreadingHTTPServer((HOST, PORT), CathedralHandler) as httpd:
        print(f"\n{'='*60}")
        print(f"  🏛️ CATEDRAL OS v8.7 — Orquestrador Ativo (Pós-Eclipse)")
        print(f"{'='*60}")
        print(f"  HTTP:       http://{HOST}:{PORT}")
        print(f"  Usuário:    {ADMIN_USER} (senha configurada via CATHEDRAL_PASS)")
        print(f"  Prolog:     {prolog_file}")
        print(f"  Ledger:     {len(wormgraph.get_ledger())} blocos")
        print(f"  Veto:       ARMADO (α≥0.95 → KILL-SWITCH)")
        print(f"{'='*60}")
        print(f"\n  Endpoints:")
        print(f"    GET  /                    — Tela Infinita (p5.js)")
        print(f"    POST /api/login           — Autenticação (Basic -> Bearer)")
        print(f"    POST /api/think           — Pipeline cognitivo (autenticado)")
        print(f"    GET  /api/vector_field    — Campo vetorial (autenticado)")
        print(f"    GET  /api/metrics         — Métricas (autenticado)")
        print(f"    GET  /api/eclipse         — Substrato 206 (autenticado)")
        print(f"    GET  /api/health          — Status (autenticado)")
        print(f"\n  Pressione Ctrl+C para parar.\n", flush=True)

        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n\nParando Catedral OS...")
            print("✅ Desligamento seguro.")

if __name__ == "__main__":
    main()
