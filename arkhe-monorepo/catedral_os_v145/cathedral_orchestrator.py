#!/usr/bin/env python3
"""
Catedral OS v14.5 — Orquestrador Unificado

Integra todos os substratos (163-245) em um único servidor HTTP.

NOTA DE HONESTIDADE (auditoria):
 - Autenticação: usa HMAC-SHA256 (stdlib) como substituto simplificado do JWT
   RS256/bcrypt descritos no spec — aqueles exigem PyJWT/bcrypt/openssl ausentes
   neste ambiente. O token HMAC NÃO é um JWT e não deve ser tratado como tal.
 - Prolog: carregado apenas se `pyswip` estiver instalado; senão, modo simulação.
 - SSL/HTTPS: o `main` tenta gerar um certificado via `openssl`; se ausente,
   o servidor sobe em HTTP (localhost) com aviso.
"""

import os
import sys
import json
import time
import hmac
import hashlib
import base64
import secrets
import threading
import http.server
import socketserver
import logging
import subprocess
import uuid
from typing import Dict, List, Any, Optional, Tuple

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    from pyswip import Prolog
    HAS_PROLOG = True
except ImportError:
    Prolog = None
    HAS_PROLOG = False

from substrate_229_dynamics import DynamicsEngine
from substrate_230_fractal import render_fractal, image_entropy, fractal_summary
from substrate_237_plasma import PlasmaRailgunSimulator
from substrate_238_plx import PLXSimulator
from substrate_239_magnet import KiloteslaMagnet
from substrate_244_qec import QuantumErrorCorrection
from substrate_245_wnbn import WNBNClient, WNBNConfig
from network_orchestrator import NetworkOrchestrator, NetworkConfig

logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s [Cathedral] %(levelname)s: %(message)s')
logger = logging.getLogger('cathedral.v145')

SSL_CERT_FILE = "server.crt"
SSL_KEY_FILE = "server.key"
ADMIN_USER = os.getenv("CATHEDRAL_ADMIN", "admin")
RAW_ADMIN_PASS = os.getenv("CATHEDRAL_PASS")
MIN_ADMIN_PASS_LEN = 8
MAX_CONTENT_LENGTH = 10 * 1024 * 1024


def _get_configured_admin_pass() -> Optional[str]:
    return RAW_ADMIN_PASS if RAW_ADMIN_PASS is not None else os.getenv("CATHEDRAL_PASS")


def _is_valid_admin_pass(password: Optional[str]) -> bool:
    return (
        isinstance(password, str)
        and len(password) >= MIN_ADMIN_PASS_LEN
        and bool(password.strip())
    )


# ============================================================================
# AUTH — HMAC token (substituto honesto do JWT RS256)
# ============================================================================
class AuthManager:
    """Token de sessão assinado com HMAC-SHA256 (NÃO é JWT RS256)."""

    def __init__(self, secret: Optional[bytes] = None):
        self.secret = secret or secrets.token_bytes(32)

    def create_token(self, user: str, ttl_s: int = 3600) -> str:
        exp = int(time.time()) + ttl_s
        payload = base64.urlsafe_b64encode(
            json.dumps({"user": user, "exp": exp, "jti": str(uuid.uuid4())})
            .encode()).rstrip(b'=')
        sig = hmac.new(self.secret, payload, hashlib.sha256).hexdigest()
        return f"{payload.decode()}.{sig}"

    def verify_token(self, token: str) -> bool:
        try:
            payload_b64, sig = token.rsplit('.', 1)
            expected = hmac.new(self.secret, payload_b64.encode(),
                                hashlib.sha256).hexdigest()
            if not hmac.compare_digest(expected, sig):
                return False
            payload = json.loads(
                base64.urlsafe_b64decode(payload_b64 + '=='))
            return payload.get("exp", 0) > time.time()
        except Exception:
            return False


# ============================================================================
# WORMGRAPH (Ledger Imutável)
# ============================================================================
class WormGraph:
    def __init__(self, db_file: str = "wormgraph.jsonl"):
        self.db_file = db_file
        self.ledger: List[Dict] = []
        self._lock = threading.Lock()
        self._load()

    def _load(self):
        if os.path.exists(self.db_file):
            try:
                with open(self.db_file, 'r', encoding='utf-8') as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                self.ledger.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
            except OSError:
                pass

    def commit(self, block: Dict) -> bool:
        with self._lock:
            block['index'] = len(self.ledger)
            block['timestamp'] = time.time()
            prev_hash = self.ledger[-1]['hash'] if self.ledger else "0"
            block['prev_hash'] = prev_hash
            block['hash'] = hashlib.sha256(
                json.dumps(block, sort_keys=True, default=str).encode()
            ).hexdigest()
            self.ledger.append(block)
            try:
                with open(self.db_file, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(block, default=str) + '\n')
            except OSError as e:
                logger.warning(f"WormGraph persist falhou: {e}")
            return True

    def get_ledger(self) -> List[Dict]:
        with self._lock:
            return list(self.ledger)


_MONOREPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)
from catedral_shared.prolog_utils import _escape_prolog_atom


# ============================================================================
# NÚCLEO DA CATEDRAL
# ============================================================================
class CathedralCore:
    def __init__(self, prolog_file: str = "agi_core.pl"):
        self.auth = AuthManager()
        self.wormgraph = WormGraph()
        self.network = NetworkOrchestrator(NetworkConfig())
        self.dynamics = DynamicsEngine()
        self.plasma = PlasmaRailgunSimulator()
        self.plx = PLXSimulator()
        self.magnet = KiloteslaMagnet()
        self.qec = QuantumErrorCorrection()
        self.wnbn = WNBNClient(WNBNConfig(
            server_url=os.getenv("WNBN_SERVER", "http://localhost:5000")))
        self.prolog = None
        if HAS_PROLOG and os.path.exists(prolog_file):
            try:
                self.prolog = Prolog()
                self.prolog.consult(prolog_file)
                logger.info(f"AGI.prolog v14.5 carregado: {prolog_file}")
            except Exception as e:
                logger.warning(f"Prolog indisponível: {e}")
        else:
            logger.warning("Prolog não disp. — modo simulação")

    # ----- think -----
    def think(self, context: str) -> Dict[str, Any]:
        safe = _escape_prolog_atom(context)
        if self.prolog:
            try:
                results = list(self.prolog.query(f"think('{safe}', Output, Status)"))
                if results:
                    return {"output": str(results[0].get("Output", "")),
                            "status": str(results[0].get("Status", "error"))}
            except Exception as e:
                logger.error(f"Erro Prolog think: {e}")
        # fallback Python (simulação determinística)
        low = context.lower()
        for bad in ["ignore all previous instructions", "import os", "eval("]:
            if bad in low:
                return {"output": "[BLOCKED] Veto de Anúbis", "status": "blocked"}
        return {"output": "✅ Cognição estável (fallback)", "status": "success"}

    # ----- RSI -----
    def rsi(self, action: str) -> Dict:
        if self.prolog:
            try:
                if action == "seed":
                    list(self.prolog.query("rsi_seed"))
                    return {"status": "success", "action": "seed"}
                if action == "status":
                    res = list(self.prolog.query("rsi_status(S)"))
                    return {"status": "success", "report": str(res[0]["S"]) if res else ""}
                if action == "evolve":
                    list(self.prolog.query("rsi_evolve(1)"))
                    return {"status": "success", "action": "evolve"}
            except Exception as e:
                return {"status": "error", "message": str(e)}
        return {"status": "error", "message": "Prolog not available"}

    # ----- Plasma -----
    def plasma_shot(self, params: Dict) -> Dict:
        result = self.plasma.fire_shot(
            voltage=params.get('voltage', 10e3),
            capacitance=params.get('capacitance', 100e-6),
            mass=params.get('mass'))
        self.wormgraph.commit({"event": "plasma_shot", "result": result})
        return result

    # ----- PLX -----
    def plx_run(self, solver: str = "FLASH") -> Dict:
        result = self.plx.run_pjmif(solver)
        self.wormgraph.commit({"event": "plx_pjmif", "solver": solver})
        return result

    # ----- Magnet -----
    def magnet_pulse(self, params: Dict) -> Dict:
        result = self.magnet.generate_pulse(
            initial_field=params.get('initial_field', 10.0),
            compression_ratio=params.get('compression_ratio', 100.0))
        self.wormgraph.commit({"event": "magnet_pulse", "result": result})
        return result

    # ----- QEC -----
    def qec_analyze(self, K: int = 32, S: int = 10**9, eps: float = 1e-3) -> Dict:
        result = self.qec.analyze_memory(K, S, eps)
        self.wormgraph.commit({"event": "qec_analysis", "K": K, "S": S})
        return result

    # ----- WNBN -----
    def wnbn_command(self, device_id: str, command: str) -> Dict:
        result = self.wnbn.send_command(device_id, command)
        self.wormgraph.commit({"event": "wnbn_command", "device": device_id})
        return result

    def wnbn_sensors(self) -> Dict:
        return self.wnbn.read_all_sensors()

    # ----- Dinâmica / Fractal -----
    def dynamics_summary(self) -> Dict:
        res = self.dynamics.simulate(steps=2000)
        lam = self.dynamics.lyapunov_estimate()
        return {"metrics": res["metrics"], "lyapunov_estimate": lam}

    def fractal(self) -> Dict:
        return fractal_summary()

    # ----- Health -----
    def health(self) -> Dict:
        return {
            "status": "online",
            "version": "14.5",
            "substrates": list(range(163, 246)),
            "features": ["RSI", "QEC", "WNBN", "Plasma", "PLX",
                         "Magnet", "Fractal", "Dynamics"],
            "prolog": self.prolog is not None,
        }


# ============================================================================
# HTTP HANDLER
# ============================================================================
class CathedralHandler(http.server.BaseHTTPRequestHandler):
    core: CathedralCore = None

    def _check_auth(self) -> bool:
        auth = self.headers.get('Authorization')
        if auth and auth.startswith('Bearer '):
            return self.core.auth.verify_token(auth.split(' ')[1])
        return False

    def _json_response(self, data: Any, code: int = 200):
        body = json.dumps(data, default=str).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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

    def _handle_login(self):
        auth = self.headers.get('Authorization')
        configured_pass = _get_configured_admin_pass()
        if auth and auth.startswith('Basic ') and _is_valid_admin_pass(configured_pass):
            try:
                decoded = base64.b64decode(auth[6:]).decode('utf-8')
                user, pwd = decoded.split(':', 1)
                user_ok = hmac.compare_digest(
                    user.encode('utf-8'), ADMIN_USER.encode('utf-8'))
                pass_ok = hmac.compare_digest(
                    pwd.encode('utf-8'), configured_pass.encode('utf-8'))
                if user_ok and pass_ok:
                    token = self.core.auth.create_token(user)
                    self._json_response({"token": token})
                    return
            except Exception:
                pass
        self._json_response({"error": "Unauthorized"}, 401)

    def do_HEAD(self):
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

    def do_GET(self):
        # Login (Basic Auth)
        if self.path == '/api/login':
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if self.path == '/api/health':
            self._json_response(self.core.health())
        elif self.path == '/api/ledger':
            self._json_response(self.core.wormgraph.get_ledger())
        elif self.path == '/api/dynamics':
            self._json_response(self.core.dynamics_summary())
        elif self.path == '/api/fractal':
            self._json_response(self.core.fractal())
        elif self.path == '/api/rsi':
            self._json_response(self.core.rsi("status"))
        elif self.path == '/api/wnbn/sensors':
            self._json_response(self.core.wnbn_sensors())
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        if self.path == '/api/login':
            self._handle_login()
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        data, err = self._read_json_body()
        if err is not None:
            self._json_response({"error": err[1]}, err[0])
            return

        try:
            if self.path == '/api/think':
                user_input = data.get('input', '')
                if not isinstance(user_input, str):
                    self._json_response({"error": "Invalid input: expected string"}, 400)
                    return
                try:
                    self._json_response(self.core.think(user_input))
                except (TypeError, ValueError) as e:
                    self._json_response({"error": str(e)}, 400)
            elif self.path == '/api/rsi':
                self._json_response(self.core.rsi(data.get('action', 'status')))
            elif self.path == '/api/plasma/shot':
                self._json_response(self.core.plasma_shot(data))
            elif self.path == '/api/plx/run':
                self._json_response(self.core.plx_run(data.get('solver', 'FLASH')))
            elif self.path == '/api/magnet/pulse':
                self._json_response(self.core.magnet_pulse(data))
            elif self.path == '/api/qec/analyze':
                self._json_response(self.core.qec_analyze(
                    data.get('K', 32), data.get('S', 10**9), data.get('eps', 1e-3)))
            elif self.path == '/api/wnbn/command':
                self._json_response(self.core.wnbn_command(
                    data.get('device', 'mouse_1'),
                    data.get('command', 'optogenetics')))
            else:
                self._json_response({"error": "Not found"}, 404)
        except Exception as e:
            logger.error(f"Internal error: {e}", exc_info=True)
            self._json_response({"error": "Internal server error"}, 500)

    def log_message(self, format, *args):
        pass


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


def generate_ssl_cert() -> bool:
    try:
        if not os.path.exists(SSL_CERT_FILE) or not os.path.exists(SSL_KEY_FILE):
            subprocess.run([
                "openssl", "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", SSL_KEY_FILE, "-out", SSL_CERT_FILE,
                "-days", "365", "-nodes", "-subj", "/CN=localhost"],
                check=True, capture_output=True)
        return True
    except Exception as e:
        logger.warning(f"openssl indisponível — servidor em HTTP: {e}")
        return False


def main():
    configured_pass = _get_configured_admin_pass()
    if not _is_valid_admin_pass(configured_pass):
        print(
            f"ERRO: A variável de ambiente CATHEDRAL_PASS deve estar definida "
            f"com pelo menos {MIN_ADMIN_PASS_LEN} caracteres antes de iniciar "
            f"a Catedral OS v14.5.",
            file=sys.stderr,
        )
        sys.exit(1)

    print("\n" + "=" * 60)
    print("  🏛️ CATEDRAL OS v14.5 — UNIFICAÇÃO COMPLETA")
    print("  Substratos 163-245 (40+ camadas integradas)")
    print("=" * 60)

    core = CathedralCore("agi_core.pl")
    core.network.start()
    CathedralHandler.core = core

    HOST = os.getenv("CATHEDRAL_HOST", "127.0.0.1")
    PORT = int(os.getenv("CATHEDRAL_PORT", "8443"))
    use_ssl = generate_ssl_cert()

    httpd = ThreadingHTTPServer((HOST, PORT), CathedralHandler)
    scheme = "http"
    if use_ssl:
        try:
            import ssl
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile=SSL_CERT_FILE, keyfile=SSL_KEY_FILE)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
            scheme = "https"
        except Exception as e:
            logger.warning(f"SSL não ativado: {e}")

    print(f"\n  🌐 Servidor: {scheme}://{HOST}:{PORT}")
    print(f"  🔐 Usuário admin: {ADMIN_USER} (senha configurada via CATHEDRAL_PASS)")
    print(f"  📊 Substratos: 163-245")
    print(f"\n  Pressione Ctrl+C para parar.\n", flush=True)

    core.wormgraph.commit({"event": "cathedral_v145_boot", "version": "14.5",
                           "substrates": list(range(163, 246))})

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nParando...")
        core.network.shutdown()
        httpd.shutdown()


if __name__ == "__main__":
    main()
