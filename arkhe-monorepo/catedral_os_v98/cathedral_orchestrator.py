#!/usr/bin/env python3
"""
Catedral OS v9.8 — Orquestrador Python (HTTPS + JWT Auth + Crypto)
Integra: AGI.prolog + Network Orchestrator + HTTPS + JWT + WormGraph + ICCID + Substratos 212-218
"""

import json
import time
import threading
import http.server
import socketserver
import ssl
import hashlib
import hmac
import base64
import binascii
import logging
import math
import os
import secrets
import subprocess
import sys
import re
import urllib.parse
from typing import Dict, List, Any, Optional, Tuple
from network_orchestrator import NetworkOrchestrator, NetworkConfig
from esim_profile import VirtualESIM

logging.basicConfig(level=logging.INFO, format='%(asctime)s [Cathedral] %(levelname)s: %(message)s')
logger = logging.getLogger('cathedral.v98')


def _load_secret_key() -> bytes:
    """Load JWT signing secret from environment or generate 32 random bytes."""
    env_secret = os.environ.get("CATHEDRAL_JWT_SECRET")
    if env_secret:
        return env_secret.encode("utf-8")
    return secrets.token_bytes(32)


def _get_secret_bytes() -> bytes:
    if isinstance(SECRET_KEY, bytes):
        return SECRET_KEY
    return str(SECRET_KEY).encode("utf-8")


def _get_configured_credentials() -> Tuple[Optional[str], Optional[str]]:
    """Return configured operator credentials from environment, or (None, None) if unset."""
    admin_user = os.environ.get("CATHEDRAL_ADMIN")
    admin_pass = os.environ.get("CATHEDRAL_PASS")
    if not admin_user or not admin_pass:
        return None, None
    return admin_user, admin_pass


def _verify_credentials(username: Any, password: Any) -> bool:
    """Verify operator credentials in constant time; fail closed if unconfigured."""
    configured_user, configured_pass = _get_configured_credentials()
    if not configured_user or not configured_pass:
        return False
    if not isinstance(username, str) or not isinstance(password, str):
        return False
    user_ok = hmac.compare_digest(username.encode("utf-8"), configured_user.encode("utf-8"))
    pass_ok = hmac.compare_digest(password.encode("utf-8"), configured_pass.encode("utf-8"))
    return bool(user_ok & pass_ok)


# Configurações de Segurança
SECRET_KEY: bytes = _load_secret_key()
TOKEN_TTL_SECONDS = 3600
MAX_CONTENT_LENGTH = 10 * 1024 * 1024
STATIC_DIR = os.path.dirname(os.path.abspath(__file__))
SHARED_STATIC_DIR = os.path.realpath(os.path.join(STATIC_DIR, "..", "catedral_shared"))
WEB_SHARED_STATIC_DIR = os.path.realpath(os.path.join(STATIC_DIR, "..", "web", "shared"))
ALLOWED_STATIC_FILES: Dict[str, str] = {
    "/": "clareira_fractal.html",
    "/index.html": "clareira_fractal.html",
    "/clareira_fractal.html": "clareira_fractal.html",
    "/catedral_shared/clareira_fractal.js": "catedral_shared/clareira_fractal.js",
    "/web/shared/dashboard-reflow.css": "web/shared/dashboard-reflow.css",
    "/shared/dashboard_a11y_controls.js": "web/shared/dashboard_a11y_controls.js",
    "/shared/dashboard_a11y_controls.css": "web/shared/dashboard_a11y_controls.css",
}
TLS_DIR = os.environ.get("CATHEDRAL_TLS_DIR") or os.path.join(
    os.path.expanduser("~"), ".config", "cathedral_os_v98", "tls"
)
SSL_CERT_FILE = os.environ.get("CATHEDRAL_SSL_CERT") or os.path.join(TLS_DIR, "server.crt")
SSL_KEY_FILE = os.environ.get("CATHEDRAL_SSL_KEY") or os.path.join(TLS_DIR, "server.key")


def ensure_tls_certificates(
    cert_file: Optional[str] = None, key_file: Optional[str] = None
) -> Tuple[str, str]:
    """Ensure self-signed TLS cert/key exist outside any served directory with 0600 key permissions."""
    cert_path = cert_file or SSL_CERT_FILE
    key_path = key_file or SSL_KEY_FILE

    for path in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

    if not os.path.exists(cert_path) or not os.path.exists(key_path):
        logger.info("Gerando certificados SSL auto-assinados...")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-keyout",
                key_path,
                "-out",
                cert_path,
                "-days",
                "365",
                "-nodes",
                "-subj",
                "/CN=localhost",
            ],
            check=True,
            capture_output=True,
            umask=0o077,
        )

    os.chmod(key_path, 0o600)
    if os.path.exists(cert_path):
        os.chmod(cert_path, 0o644)
    return cert_path, key_path


class JWTManager:
    @staticmethod
    def create_token(payload: Dict) -> str:
        header = {"alg": "HS256", "typ": "JWT"}
        header_b64 = JWTManager._base64_url_encode(json.dumps(header, separators=(",", ":")))
        payload_b64 = JWTManager._base64_url_encode(json.dumps(payload, separators=(",", ":")))

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        signature = hmac.new(_get_secret_bytes(), signing_input, hashlib.sha256).digest()
        sig_b64 = JWTManager._base64_url_encode_bytes(signature)

        return f"{header_b64}.{payload_b64}.{sig_b64}"

    @staticmethod
    def verify_token(token: str) -> bool:
        if not isinstance(token, str):
            return False
        try:
            parts = token.split('.')
            if len(parts) != 3 or not all(parts):
                return False
            header_b64, payload_b64, sig_b64 = parts

            header = json.loads(JWTManager._base64_url_decode(header_b64).decode("utf-8"))
            if not isinstance(header, dict) or header.get("alg") != "HS256":
                return False

            signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
            expected_sig = hmac.new(_get_secret_bytes(), signing_input, hashlib.sha256).digest()
            expected_sig_b64 = JWTManager._base64_url_encode_bytes(expected_sig)
            if not hmac.compare_digest(sig_b64, expected_sig_b64):
                return False

            payload = json.loads(JWTManager._base64_url_decode(payload_b64).decode("utf-8"))
            if not isinstance(payload, dict):
                return False

            exp = payload.get("exp")
            if isinstance(exp, bool) or not isinstance(exp, (int, float)):
                return False
            if not math.isfinite(exp) or exp <= time.time():
                return False

            return True
        except (ValueError, TypeError, KeyError, json.JSONDecodeError, binascii.Error, UnicodeDecodeError):
            return False

    @staticmethod
    def _base64_url_encode(data: str) -> str:
        return JWTManager._base64_url_encode_bytes(data.encode("utf-8"))

    @staticmethod
    def _base64_url_encode_bytes(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip('=')

    @staticmethod
    def _base64_url_decode(data: str) -> bytes:
        padding = (-len(data)) % 4
        if padding == 3:
            raise ValueError("Invalid base64url length")
        return base64.urlsafe_b64decode(data + ("=" * padding))


class SIMHarvester:
    """
    Harvester de ICCID a partir do perfil eSIM VIRTUAL (SGP.22).
    O eSIM não possui chip físico: o ICCID é lido do armazenamento do perfil.
    O leitor físico (pySim-shell) é usado apenas como fallback legado e
    somente quando um reader é explicitamente configurado.
    """

    def __init__(self, reader: Optional[str] = None, esim_file: Optional[str] = None):
        self.reader = reader
        self.esim_file = esim_file

    @staticmethod
    def luhn_valid(card_number: str) -> bool:
        if not card_number or not str(card_number).isdigit() or len(str(card_number)) < 2:
            return False
        total = 0
        for i, digit in enumerate(reversed(str(card_number))):
            value = int(digit)
            if i % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        return total % 10 == 0

    def _validated(self, iccid: str, source: str) -> Dict[str, Any]:
        if not iccid or not iccid.isdigit():
            return {"status": "error", "message": "ICCID inválido (não numérico)"}
        if not self.luhn_valid(iccid):
            return {"status": "invalid_luhn", "iccid": iccid, "source": source}
        return {"status": "success", "iccid": iccid, "source": source}

    def harvest_iccid(self) -> Dict[str, Any]:
        # Caminho primário: perfil eSIM virtual (sem chip físico, sem reader).
        try:
            esim = VirtualESIM(self.esim_file)
            validate = esim.validate()
            iccid = validate.get("iccid")
            if iccid and self.luhn_valid(iccid):
                result = self._validated(iccid, "virtual_esim")
                result["issuer"] = validate.get("issuer")
                result["virtual"] = True
                return result
            if iccid and validate.get("status") == "invalid":
                return {"status": "invalid_luhn", "iccid": iccid, "source": "virtual_esim"}
        except FileNotFoundError:
            pass
        except Exception as e:
            logger.error(f"Erro ao ler eSIM virtual: {e}")

        # Fallback legado: leitor físico (apenas se explicitamente configurado).
        if not self.reader:
            return {"status": "error", "message": "Perfil eSIM virtual não encontrado"}
        try:
            cmd = ["pySim-shell.py", "--json", "export", "-p", self.reader]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if result.returncode != 0:
                return {"status": "error", "message": result.stderr}
            try:
                data = json.loads(result.stdout)
                iccid = self._extract_iccid_from_json(data)
                if iccid:
                    return self._validated(iccid, "hardware")
            except json.JSONDecodeError:
                match = re.search(r'ICCID["\s:]+([0-9]{18,22})', result.stdout)
                if match:
                    return self._validated(match.group(1), "hardware_regex")
            return {"status": "error", "message": "ICCID não encontrado"}
        except FileNotFoundError:
            return {"status": "error", "message": "pySim-shell não encontrado"}
        except Exception as e:
            return {"status": "error", "message": str(e)}
    
    def _extract_iccid_from_json(self, data: Dict) -> Optional[str]:
        if "profile_info" in data:
            return data["profile_info"].get("iccid")
        if "iccid" in data:
            return data["iccid"]
        for key, value in data.items():
            if isinstance(value, dict):
                result = self._extract_iccid_from_json(value)
                if result:
                    return result
        return None


_MONOREPO_ROOT = os.path.dirname(STATIC_DIR)
if _MONOREPO_ROOT not in sys.path:
    sys.path.insert(0, _MONOREPO_ROOT)
from catedral_shared.prolog_utils import _escape_prolog_atom


class CathedralCore:
    def __init__(self, prolog_file: str = "agi_core.pl"):
        self.prolog = None
        self.harvester = SIMHarvester()
        try:
            from pyswip import Prolog
            self.prolog = Prolog()
            self.prolog.consult(prolog_file)
            list(self.prolog.query("agi_init"))
            logger.info(f"AGI.prolog v9.8 carregado: {prolog_file}")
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
        
        alpha = min(1.0, len(context) / 200.0 + 0.3)
        if alpha > 0.95:
            return {"output": "🛑 Veto ATIVADO (α≥0.95)", "status": "blocked"}
        return {"output": f"✅ α={alpha:.2f} | Cognição estável", "status": "success"}

    def manifest_iccid(self, iccid: str = None) -> Dict[str, Any]:
        if iccid is None:
            hw_data = self.harvester.harvest_iccid()
            if hw_data.get("status") == "success":
                iccid = hw_data["iccid"]
            else:
                return hw_data

        if not isinstance(iccid, str) or not re.fullmatch(r"[0-9]+", iccid):
            return {"iccid": iccid, "status": "error", "message": "ICCID inválido (não numérico)"}
            
        if self.prolog:
            safe = _escape_prolog_atom(iccid)
            try:
                results = list(self.prolog.query(f"iccid_register('{safe}', BlockHash)"))
                if results:
                    return {
                        "iccid": iccid,
                        "block_hash": str(results[0].get("BlockHash", "")),
                        "status": "sovereign_anchor"
                    }
            except Exception as e:
                logger.error(f"Erro ao registrar ICCID no Prolog: {e}")
        
        def luhn_checksum(card_number: str) -> bool:
            return SIMHarvester.luhn_valid(card_number)

        if luhn_checksum(iccid):
            raw = f"{iccid}:{time.time()}:{os.urandom(16).hex()}"
            block_hash = hashlib.sha256(raw.encode()).hexdigest()
            return {"iccid": iccid, "block_hash": block_hash, "status": "sovereign_anchor (fallback)"}
        
        return {"iccid": iccid, "status": "invalid_luhn"}

    def get_metrics(self) -> Dict:
        if self.prolog:
            try:
                results = list(self.prolog.query("get_metrics(M)"))
                if results:
                    return {"metrics": str(results[0].get("M", ""))}
            except: pass
        return {"iterations": 0, "blocked": 0, "success": 0}

    def manifest_eclipse(self) -> Dict:
        if self.prolog:
            try:
                list(self.prolog.query("manifest_eclipse"))
                return {"status": "executed"}
            except: pass
        return {"status": "simulated", "alpha": 0.96, "veto": "ACTIVADO"}


class WormGraph:
    def __init__(self):
        self.ledger: List[Dict] = []
        self._lock = threading.Lock()

    def commit(self, block: Dict) -> bool:
        with self._lock:
            block['index'] = len(self.ledger)
            block['timestamp'] = time.time()
            block['hash'] = hashlib.sha256(json.dumps(block, sort_keys=True).encode()).hexdigest()
            self.ledger.append(block)
            return True

    def get_ledger(self) -> List[Dict]:
        with self._lock:
            return self.ledger.copy()


class CathedralHandler(http.server.BaseHTTPRequestHandler):
    core: CathedralCore = None
    wormgraph: WormGraph = None
    network: NetworkOrchestrator = None

    def _check_auth(self) -> bool:
        auth = self.headers.get('Authorization')
        if not auth or not auth.startswith('Bearer '):
            return False
        parts = auth.split(' ')
        if len(parts) != 2 or not parts[1]:
            return False
        return JWTManager.verify_token(parts[1])

    def _request_path(self) -> str:
        return urllib.parse.urlsplit(self.path).path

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
            return None, (400, "Invalid JSON")
        return data, None

    def _extract_basic_credentials(self) -> Tuple[Optional[str], Optional[str]]:
        auth = self.headers.get('Authorization')
        if not auth or not auth.startswith('Basic '):
            return None, None
        try:
            decoded = base64.b64decode(auth[6:].strip()).decode('utf-8')
            username, password = decoded.split(':', 1)
            return username, password
        except (ValueError, binascii.Error, UnicodeDecodeError):
            return None, None

    def _serve_static_file(self, filename: str):
        if filename not in ALLOWED_STATIC_FILES.values():
            self._json_response({"error": "Not found"}, 404)
            return
        if filename.startswith("catedral_shared/"):
            base_dir = SHARED_STATIC_DIR
            rel_name = filename.split("/", 1)[1]
        elif filename.startswith("web/shared/"):
            base_dir = WEB_SHARED_STATIC_DIR
            rel_name = filename.split("web/shared/", 1)[1]
        else:
            base_dir = os.path.realpath(STATIC_DIR)
            rel_name = filename
        target_path = os.path.realpath(os.path.join(base_dir, rel_name))
        if os.path.dirname(target_path) != base_dir or not os.path.isfile(target_path):
            self._json_response({"error": "Not found"}, 404)
            return
        try:
            with open(target_path, 'rb') as f:
                content = f.read()
        except OSError:
            self._json_response({"error": "Not found"}, 404)
            return
        if target_path.endswith('.js'):
            content_type = 'application/javascript; charset=utf-8'
        elif target_path.endswith('.css'):
            content_type = 'text/css; charset=utf-8'
        else:
            content_type = 'text/html; charset=utf-8'
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self):
        path = self._request_path()

        if path == '/api/login':
            self._json_response(
                {"error": "Method not allowed"},
                405,
                extra_headers={"Allow": "POST"},
            )
            return

        if path in ALLOWED_STATIC_FILES:
            self._serve_static_file(ALLOWED_STATIC_FILES[path])
            return

        if not path.startswith('/api/'):
            self._json_response({"error": "Not found"}, 404)
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if path == '/api/metrics':
            self._json_response(self.core.get_metrics())
        elif path == '/api/ledger':
            self._json_response(self.wormgraph.get_ledger())
        elif path == '/api/health':
            self._json_response({
                "status": "online", "version": "9.8",
                "uptime": time.time(),
                "veto_status": "ARMED (α≥0.95 → KILL-SWITCH)",
                "network": self.network.get_health() if self.network else None,
                "security": "HTTPS + JWT Enabled"
            })
        elif path == '/api/eclipse':
            self._json_response(self.core.manifest_eclipse())
        elif path == '/api/network':
            if self.network:
                self._json_response(self.network.get_health())
            else:
                self._json_response({"error": "Network not initialized"}, 503)
        elif path == '/api/quantum':
            if self.network:
                self._json_response(self.network.get_quantum_health())
            else:
                self._json_response({"error": "Quantum mesh not initialized"}, 503)
        else:
            self._json_response({"error": "Not found"}, 404)

    def do_POST(self):
        path = self._request_path()

        if path == '/api/login':
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            username = data.get("username") if "username" in data else data.get("user")
            password = data.get("password")
            if username is None and password is None:
                username, password = self._extract_basic_credentials()
            if not _verify_credentials(username, password):
                self._json_response({"error": "Unauthorized"}, 401)
                return
            configured_user, _ = _get_configured_credentials()
            token = JWTManager.create_token({
                "user": configured_user,
                "exp": int(time.time()) + TOKEN_TTL_SECONDS,
            })
            self._json_response({"token": token})
            return

        if not self._check_auth():
            self._json_response({"error": "Unauthorized"}, 401)
            return

        if path == '/api/think':
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            user_input = data.get('input', '')
            if not isinstance(user_input, str):
                self._json_response({"error": "Invalid input: expected string"}, 400)
                return
            try:
                result = self.core.think(user_input)
            except (TypeError, ValueError) as e:
                self._json_response({"error": str(e)}, 400)
                return
            self._json_response(result)
        elif path == '/api/manifest_iccid':
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            try:
                iccid = data.get('iccid', None)
                manifest = self.core.manifest_iccid(iccid)
                if manifest.get("status", "").startswith("sovereign_anchor"):
                    self.wormgraph.commit({
                        "type": "iccid_manifestation",
                        "iccid": manifest.get("iccid"),
                        "manifest_hash": manifest.get("block_hash")
                    })
                self._json_response(manifest)
            except json.JSONDecodeError:
                self._json_response({"error": "Invalid JSON"}, 400)
            except Exception as e:
                self._json_response({"error": str(e)}, 500)
        elif path == '/api/network/stream':
            data, err = self._read_json_body()
            if err is not None:
                self._json_response({"error": err[1]}, err[0])
                return
            try:
                if self.network:
                    stream = self.network.route_holographic_stream(
                        data.get('content', ''), data.get('quality', '6DoF')
                    )
                    self._json_response({
                        "stream_id": stream.stream_id,
                        "nodes": len(stream.active_nodes),
                        "latency_ms": stream.latency_ms
                    })
                else:
                    self._json_response({"error": "Network not initialized"}, 503)
            except Exception as e:
                self._json_response({"error": str(e)}, 500)
        else:
            self._json_response({"error": "Not found"}, 404)

    def _json_response(
        self,
        data: Any,
        code: int = 200,
        extra_headers: Optional[Dict[str, str]] = None,
    ):
        body = json.dumps(data, default=str).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        if extra_headers:
            for header_name, header_value in extra_headers.items():
                self.send_header(header_name, header_value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def main():
    prolog_file = "agi_core.pl"
    if not os.path.exists(prolog_file):
        logger.warning(f"{prolog_file} não encontrado. Criando stub...")
        with open(prolog_file, 'w') as f:
            f.write(":- module(cathedral_v98, [agi_init/0, think/3, get_metrics/1, manifest_eclipse/0, iccid_register/2]).\n")
            f.write("agi_init :- format('Catedral v9.8 stub~n').\n")
            f.write("think(I,O,S) :- O='ok', S=success.\n")
            f.write("get_metrics(M) :- M=[].\n")
            f.write("manifest_eclipse :- format('Eclipse simulado~n').\n")
            f.write("iccid_register(I,H) :- H='hash_stub'.\n")

    core = CathedralCore(prolog_file)
    wormgraph = WormGraph()
    network = NetworkOrchestrator(NetworkConfig())
    network.start()

    CathedralHandler.core = core
    CathedralHandler.wormgraph = wormgraph
    CathedralHandler.network = network

    wormgraph.commit({
        "event": "cathedral_v98_init",
        "version": "9.8",
        "substrates": list(range(163, 219)), # Inclui 218
        "network": "6G/LEO/INC + Quantum Mesh + Sovereign ID + EH-CRSN + Secure Connectivity",
        "audit_status": "Veto ATIVO em α≥0.95"
    })

    PORT = 8443  # Porta HTTPS padrão alternativa

    # Garante certificados SSL (auto-assinado para dev) fora do diretório servido
    cert_path, key_path = ensure_tls_certificates()

    httpd = socketserver.TCPServer(("", PORT), CathedralHandler)

    # Envolve o socket com TLS
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert_path, keyfile=key_path)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)

    print(f"\n{'='*60}")
    print(f"  🏛️ CATEDRAL OS v9.8 — Conectividade Segura e Privada")
    print(f"{'='*60}")
    print(f"  HTTPS:      https://localhost:{PORT}")
    print(f"  Auth:       JWT Required (POST /api/login for token)")
    print(f"  Rede:       6G/LEO + Mesh Quântica ({network.metrics.active_nodes} nós)")
    print(f"  Veto:       ARMADO (α≥0.95 → KILL-SWITCH)")
    print(f"{'='*60}\n")

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n\nParando Catedral OS...")
        network.shutdown()
        print("✅ Desligamento seguro.")

if __name__ == "__main__":
    main()
