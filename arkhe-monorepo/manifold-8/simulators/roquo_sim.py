"""
Simulador do ROQUO — expõe a API de submissão e consulta de jobs.

Rota externa esperada pelo ArkheBridge:
  GET  /health          → 200 {"status": "ok"}
  POST /jobs            → 202 {"job_id": ..., "status": "queued"}
  GET  /jobs/{job_id}   → 200 {"job_id": ..., "status": "completed"}
"""

import json
import os
import time
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional
from urllib.parse import urlsplit

try:
    from .http_security import (
        InvalidContentLengthError,
        PayloadTooLargeError,
        parse_content_length,
        verify_bearer_token,
    )
except ImportError:
    from http_security import (
        InvalidContentLengthError,
        PayloadTooLargeError,
        parse_content_length,
        verify_bearer_token,
    )

HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8080"))
JOBS: dict = {}


class RoquoHandler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: dict, extra_headers: Optional[dict] = None) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if extra_headers:
            for key, value in extra_headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self) -> bool:
        if not verify_bearer_token(self.headers.get("Authorization")):
            self._send(401, {"error": "unauthorized"}, {"WWW-Authenticate": "Bearer"})
            return False
        return True

    def _read_body(self) -> dict:
        length = parse_content_length(self.headers.get("Content-Length"))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        data = json.loads(raw or b"{}")
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/health":
            return self._send(200, {"status": "ok"})

        if not self._require_auth():
            return

        if path.startswith("/jobs/"):
            job_id = path.split("/")[2]
            job = JOBS.get(job_id)
            if not job:
                return self._send(404, {"error": "job not found"})
            job["status"] = "completed"
            return self._send(200, job)

        self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._require_auth():
            return

        path = urlsplit(self.path).path
        if path == "/jobs":
            try:
                body = self._read_body()
            except PayloadTooLargeError:
                self.close_connection = True
                return self._send(413, {"error": "request body too large"})
            except InvalidContentLengthError:
                self.close_connection = True
                return self._send(400, {"error": "invalid Content-Length header"})
            except (json.JSONDecodeError, ValueError):
                return self._send(400, {"error": "invalid JSON body"})

            job_id = f"roquo-sim-{uuid.uuid4().hex[:8]}"
            JOBS[job_id] = {
                "job_id": job_id,
                "status": "queued",
                "priority": body.get("priority", "normal"),
                "payload": body.get("payload"),
                "submitted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            return self._send(202, dict(JOBS[job_id]))

        self._send(404, {"error": "not found"})

    def log_message(self, fmt, *args) -> None:
        print(f"[roquo-sim] {fmt % args}")


def main() -> None:
    server = HTTPServer((HOST, PORT), RoquoHandler)
    print(f"ROQUO simulator listening on {HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()