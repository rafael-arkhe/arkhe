"""Testes de integração Python `ctypes` para validadores compilados em Lean 4."""

from __future__ import annotations

import base64
import importlib.util
import json
import math
import os
import pathlib
import socket
import statistics
import sys
import threading
import unittest
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
GOVERNANCE_PY_DIR = REPO_ROOT / "tools" / "governance_py"

for _candidate in (
    REPO_ROOT / ".arkhe-validators" / "python" / "arkhe-validators" / "src",
    REPO_ROOT.parent / "arkhe-chain" / "python" / "arkhe-validators" / "src",
):
    if _candidate.is_dir() and str(_candidate) not in sys.path:
        sys.path.insert(0, str(_candidate))

if importlib.util.find_spec("arkhe_validators") is None:
    raise ImportError(
        "Pacote canônico 'arkhe_validators' não encontrado; "
        "instale `arkhe-validators` ou disponibilize `.arkhe-validators/python/arkhe-validators/src`."
    )

from arkhe_validators import (  # noqa: E402
    cluster_client,
    governance_validators,
    likelihood_analysis,
    toon_ledger,
)


class TestLeanGovernanceValidators(unittest.TestCase):
    def test_toon_ledger_delegates_to_lean(self) -> None:
        ledger = toon_ledger.ToonLedger()
        ledger.append({"type": "change", "target": "algorithm", "phi_c": 0.91})
        ledger.append({"type": "change", "target": "ontology", "phi_c": 0.87})
        self.assertTrue(ledger.verify_chain())

        # Adulteração de índice (quebra de altura contígua no Lean)
        ledger.chain[1]["index"] = 5
        self.assertFalse(ledger.verify_chain())

        # Adulteração de conteúdo (quebra de hash no Lean)
        ledger2 = toon_ledger.ToonLedger()
        ledger2.append({"type": "change", "target": "rng", "phi_c": 0.82})
        ledger2.chain[1]["record"]["phi_c"] = 0.99
        self.assertFalse(ledger2.verify_chain())
        self.assertFalse(ledger2.verify_block(1))

    def test_arpa_verifiable_validators(self) -> None:
        req_nz = "0x" + "ca" * 32
        rnd_nz = "0x00000104d814a6765bb19d2433869cb9346aa48762dff4a1b83e189382aa84f0"
        zero = "0x" + "00" * 32

        self.assertTrue(governance_validators.validate_arpa_fulfillment(req_nz, rnd_nz))
        self.assertFalse(governance_validators.validate_arpa_fulfillment(req_nz, zero))
        self.assertTrue(governance_validators.validate_arpa_fulfillment(zero, zero))

        self.assertEqual(
            governance_validators.arpa_seed_bits(0xFFFFFFFFFFFFFFFF),
            (1 << 53) - 1,
        )
        self.assertEqual(
            governance_validators.arpa_seed_bits(0x00000104D814A676), 0x00000104D814A676 >> 11
        )

    def test_likelihood_validators_and_analysis(self) -> None:
        self.assertTrue(
            governance_validators.validate_likelihood_report(250_000, 1_000, 5_000, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(250_000, 9_000, 5_000, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(250_000, 1_000, 1_000_001, 6_250, 42)
        )
        self.assertFalse(
            governance_validators.validate_likelihood_report(1_000_001, 1_000, 5_000, 6_250, 42)
        )

        # Porta dupla IsSignal: sig > 2500 (2.5σ) E mu_hat > 100_000 (0.1)
        self.assertTrue(governance_validators.likelihood_is_signal(2_501, 100_001))
        self.assertFalse(governance_validators.likelihood_is_signal(2_500, 200_000))
        self.assertFalse(governance_validators.likelihood_is_signal(3_500, 100_000))

        # Execução ponta a ponta em likelihood_analysis.py
        r_bg = likelihood_analysis.analyze(likelihood_analysis._fill(False), 0.85, toy_seed=0xCACA)
        self.assertFalse(r_bg.is_signal)
        r_sig = likelihood_analysis.analyze(likelihood_analysis._fill(True), 0.85, toy_seed=0xCACA)
        self.assertTrue(r_sig.is_signal)

    def test_likelihood_canonical_source_and_numerical_parity(self) -> None:
        self.assertFalse(
            (GOVERNANCE_PY_DIR / "likelihood_analysis.py").exists(),
            "Espelho duplicado tools/governance_py/likelihood_analysis.py deve permanecer removido",
        )
        self.assertEqual(likelihood_analysis.__name__, "arkhe_validators.likelihood_analysis")

        self.assertEqual(likelihood_analysis.norm_ppf(0.0), -8.0)
        self.assertEqual(likelihood_analysis.norm_ppf(1.0), 8.0)
        nd = statistics.NormalDist()
        for p in (1e-6, 0.01, 0.05, 0.08, 0.25, 0.5, 0.75, 0.92, 0.95, 0.99, 1.0 - 1e-6):
            self.assertLess(abs(likelihood_analysis.norm_ppf(p) - nd.inv_cdf(p)), 1e-8)

        self.assertEqual(
            likelihood_analysis.pdf_er(-10.0, 3.785, 0.85),
            likelihood_analysis.pdf_er(0.0, 3.785, 0.85),
        )

        rng = likelihood_analysis.Xorshift64Star(0xCACA)
        self.assertEqual(
            [rng.next_u64() for _ in range(4)],
            [
                0x371ACC4A3DCEE07B,
                0x3F97ABE791319004,
                0x8F9FE6E415157832,
                0xF4324384EEEDD01D,
            ],
        )
        self.assertTrue(math.isnan(likelihood_analysis.norm_ppf(math.nan)))

    def test_cluster_protocol_validators_and_client(self) -> None:
        self.assertEqual(governance_validators.cluster_price_per_chat_mills(), 3)

        valid_resp = {
            "choices": [{"finish_reason": "stop", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
        }
        self.assertTrue(cluster_client.ClusterClient.validate_response(valid_resp, max_tokens=64))

        # completion_tokens > total_tokens deve ser rejeitado
        bad_comp = {
            "choices": [{"finish_reason": "stop", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 50, "total_tokens": 30},
        }
        self.assertFalse(cluster_client.ClusterClient.validate_response(bad_comp, max_tokens=64))

        # total_tokens > max_tokens + 100 deve ser rejeitado
        over_budget = {
            "choices": [{"finish_reason": "length", "message": {"content": "OK"}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 100, "total_tokens": 200},
        }
        self.assertFalse(cluster_client.ClusterClient.validate_response(over_budget, max_tokens=64))

        # Conteúdo vazio deve ser rejeitado
        empty_content = {
            "choices": [{"finish_reason": "stop", "message": {"content": ""}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 0, "total_tokens": 10},
        }
        self.assertFalse(
            cluster_client.ClusterClient.validate_response(empty_content, max_tokens=64)
        )

        client = cluster_client.ClusterClient(cluster_client.ClusterConfig(use_x402=True))
        client._record_cost(valid_resp)
        self.assertAlmostEqual(client.estimated_cost_usdc, 0.003, places=6)

    @staticmethod
    def _load_local_cluster_client() -> Any:
        """Carrega diretamente `tools/governance_py/cluster_client.py` para auditar seus controles."""
        gov_dir = str(GOVERNANCE_PY_DIR)
        if gov_dir not in sys.path:
            sys.path.insert(0, gov_dir)
        spec = importlib.util.spec_from_file_location(
            "local_governance_cluster_client",
            GOVERNANCE_PY_DIR / "cluster_client.py",
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @staticmethod
    @contextmanager
    def _local_http_server(handler_cls: type[BaseHTTPRequestHandler]) -> Any:
        server = HTTPServer(("127.0.0.1", 0), handler_cls)
        raw_host = server.server_address[0]
        host = (
            raw_host.decode("ascii") if isinstance(raw_host, (bytes, bytearray)) else str(raw_host)
        )
        port = int(server.server_address[1])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server, f"http://{host}:{port}"
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

    def test_cluster_client_rejects_imds_private_userinfo_and_dns_rebinding(self) -> None:
        """Rejeita IMDS, faixas privadas/CGNAT/ULA, userinfo, HTTP público e DNS rebinding."""
        local_cc = self._load_local_cluster_client()

        blocked_urls = (
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "https://[::ffff:169.254.169.254]/v1",
            "https://[fd00:ec2::254]/v1",
            "https://metadata.google.internal/computeMetadata/v1/",
            "http://10.0.0.1:8080",
            "https://10.0.0.1/v1",
            "https://172.16.0.1/v1",
            "https://192.168.1.10/v1",
            "https://100.64.0.1/v1",
            "https://[fc00::1]/v1",
            "https://[fe80::1]/v1",
            "https://224.0.0.1/v1",
            "https://[ff02::1]/v1",
            "https://0.0.0.0/v1",
            "https://[::]/v1",
            "https://user:pass@evil.example",
            "https://secret@api.clusterprotocol.ai",
            "http://api.clusterprotocol.ai",
            "file:///etc/passwd",
            "http://127.0.0.1:8080",
            "https://localhost:8080",
            "https://[::1]:8080",
            "https://api.clusterprotocol.ai\r\nX-Injected: 1",
            "",
        )
        for bad_url in blocked_urls:
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    local_cc.ClusterClient(local_cc.ClusterConfig(base_url=bad_url))

        # allow_loopback=True libera apenas loopback; IMDS, RFC1918, userinfo e HTTP público seguem bloqueados
        cfg_loop = local_cc.ClusterConfig(base_url="http://127.0.0.1:8080/", allow_loopback=True)
        self.assertEqual(cfg_loop.base_url, "http://127.0.0.1:8080")
        cfg_localhost = local_cc.ClusterConfig(
            base_url="http://localhost:8080/", allow_loopback=True
        )
        self.assertEqual(cfg_localhost.base_url, "http://localhost:8080")

        for still_blocked in (
            "http://169.254.169.254/latest/meta-data",
            "https://[fd00:ec2::254]/v1",
            "https://10.0.0.1/v1",
            "https://100.64.0.1/v1",
            "https://[fc00::1]/v1",
            "https://user:pass@127.0.0.1:8080",
            "http://api.clusterprotocol.ai",
        ):
            with self.subTest(still_blocked=still_blocked):
                with self.assertRaises(ValueError):
                    local_cc.ClusterConfig(base_url=still_blocked, allow_loopback=True)

        # DNS rebinding: domínio público resolvendo para IMDS, privado, CGNAT, ULA ou loopback
        for resolved_ip, family in (
            ("169.254.169.254", socket.AF_INET),
            ("fd00:ec2::254", socket.AF_INET6),
            ("10.0.0.5", socket.AF_INET),
            ("100.64.0.10", socket.AF_INET),
            ("fc00::42", socket.AF_INET6),
            ("127.0.0.1", socket.AF_INET),
        ):
            sockaddr: tuple[Any, ...] = (
                (resolved_ip, 443, 0, 0) if family == socket.AF_INET6 else (resolved_ip, 443)
            )

            def _fake_resolver(
                _host: str,
                _port: Any,
                *_args: Any,
                _family: int = family,
                _sockaddr: tuple[Any, ...] = sockaddr,
                **_kwargs: Any,
            ) -> list[tuple[Any, ...]]:
                return [(_family, socket.SOCK_STREAM, 6, "", _sockaddr)]

            with self.subTest(resolved_ip=resolved_ip):
                with self.assertRaises(ValueError):
                    local_cc.validate_cluster_base_url(
                        "https://rebind.clusterprotocol.test",
                        resolver=_fake_resolver,
                    )

        # Falha DNS (OSError) e resposta vazia devem ser fail-closed
        def _failing_resolver(_host: str, _port: Any, *_args: Any, **_kwargs: Any) -> Any:
            raise socket.gaierror("DNS lookup failed")

        with self.assertRaises(ValueError):
            local_cc.validate_cluster_base_url(
                "https://unresolvable.clusterprotocol.test",
                resolver=_failing_resolver,
            )

        with self.assertRaises(ValueError):
            local_cc.validate_cluster_base_url(
                "https://empty.clusterprotocol.test",
                resolver=lambda _h, _p, *_a, **_kw: [],
            )

        # Domínio público resolvendo para IP público válido é aceito
        public_ok = local_cc.validate_cluster_base_url(
            "https://api.clusterprotocol.ai/",
            resolver=lambda _h, _p, *_a, **_kw: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
            ],
        )
        self.assertEqual(public_ok, "https://api.clusterprotocol.ai")

    def test_cluster_client_disables_trust_env_and_redirects(self) -> None:
        """Exige `trust_env=False` (imune a HTTP_PROXY) e `allow_redirects=False` em todos os POSTs."""
        local_cc = self._load_local_cluster_client()

        proxy_hits: list[dict[str, str]] = []
        target_headers: list[dict[str, str]] = []
        redirect_sink_hits: list[str] = []

        ok_body = json.dumps(
            {
                "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                "usage": {"prompt_tokens": 4, "completion_tokens": 2, "total_tokens": 6},
            }
        ).encode("utf-8")

        class TrapProxyHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                proxy_hits.append(dict(self.headers.items()))
                self.send_response(500)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                del format, args

        class TargetHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                captured = {k.lower(): v for k, v in self.headers.items()}
                target_headers.append(captured)

                if "authorization" in captured or "x-payment" in captured:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(ok_body)))
                    self.end_headers()
                    self.wfile.write(ok_body)
                    return

                payment_b64 = base64.b64encode(json.dumps({"amount": "0.003"}).encode()).decode()
                body = b'{"error":"payment required"}'
                self.send_response(402)
                self.send_header("payment-required", payment_b64)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                del format, args

        class RedirectSinkHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                redirect_sink_hits.append(f"GET {self.path}")
                self.send_response(200)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                redirect_sink_hits.append(f"POST {self.path}")
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                del format, args

        with (
            self._local_http_server(TrapProxyHandler) as (_, proxy_url),
            self._local_http_server(TargetHandler) as (_, target_url),
            self._local_http_server(RedirectSinkHandler) as (_, sink_url),
        ):

            class RedirectingHandler(BaseHTTPRequestHandler):
                def do_POST(self) -> None:  # noqa: N802
                    length = int(self.headers.get("Content-Length", "0"))
                    if length:
                        self.rfile.read(length)
                    self.send_response(302)
                    self.send_header("Location", f"{sink_url}/steal")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, format: str, *args: Any) -> None:
                    del format, args

            with (
                self._local_http_server(RedirectingHandler) as (_, redirect_url),
                mock.patch.dict(
                    os.environ,
                    {
                        "HTTP_PROXY": proxy_url,
                        "HTTPS_PROXY": proxy_url,
                        "http_proxy": proxy_url,
                        "https_proxy": proxy_url,
                    },
                    clear=False,
                ),
                mock.patch.object(
                    local_cc.ClusterClient,
                    "validate_response",
                    return_value=True,
                ),
                mock.patch.object(
                    local_cc.ClusterClient,
                    "_record_cost",
                    return_value=None,
                ),
            ):
                # 1. Bearer: trust_env=False + allow_redirects=False registrados
                bearer_client = local_cc.ClusterClient(
                    local_cc.ClusterConfig(
                        base_url=target_url,
                        api_key="sk-secret-bearer-token",
                        max_retries=1,
                        allow_loopback=True,
                    )
                )
                self.assertIsNotNone(bearer_client.session)
                self.assertFalse(bearer_client.session.trust_env)

                post_calls: list[dict[str, Any]] = []
                orig_post = bearer_client.session.post

                def _spy_post(*args: Any, **kwargs: Any) -> Any:
                    post_calls.append(dict(kwargs))
                    return orig_post(*args, **kwargs)

                with mock.patch.object(bearer_client.session, "post", side_effect=_spy_post):
                    res_bearer = bearer_client.chat_completion(
                        [{"role": "user", "content": "ping"}]
                    )
                self.assertEqual(res_bearer["choices"][0]["message"]["content"], "ok")
                self.assertTrue(post_calls)
                self.assertTrue(all(call.get("allow_redirects") is False for call in post_calls))

                # 2. x402 (chamada inicial 402 + retry com X-PAYMENT): trust_env=False + allow_redirects=False
                x402_client = local_cc.ClusterClient(
                    local_cc.ClusterConfig(
                        base_url=target_url,
                        use_x402=True,
                        x402_payment_header="signed-x402-proof",
                        max_retries=1,
                        allow_loopback=True,
                    )
                )
                self.assertFalse(x402_client.session.trust_env)
                x402_calls: list[dict[str, Any]] = []
                orig_x402_post = x402_client.session.post

                def _spy_x402_post(*args: Any, **kwargs: Any) -> Any:
                    x402_calls.append(dict(kwargs))
                    return orig_x402_post(*args, **kwargs)

                with mock.patch.object(x402_client.session, "post", side_effect=_spy_x402_post):
                    res_x402 = x402_client.chat_completion([{"role": "user", "content": "ping"}])
                self.assertEqual(res_x402["choices"][0]["message"]["content"], "ok")
                self.assertEqual(len(x402_calls), 2)
                self.assertTrue(all(call.get("allow_redirects") is False for call in x402_calls))

                # 3. Redirect 302 não é seguido em Bearer, x402 nem stream_chunks
                redirect_bearer = local_cc.ClusterClient(
                    local_cc.ClusterConfig(
                        base_url=redirect_url,
                        api_key="sk-do-not-leak",
                        max_retries=1,
                        allow_loopback=True,
                    )
                )
                res_302 = redirect_bearer.chat_completion([{"role": "user", "content": "hi"}])
                self.assertEqual(res_302.get("error"), "HTTP_302")

                redirect_x402 = local_cc.ClusterClient(
                    local_cc.ClusterConfig(
                        base_url=redirect_url,
                        use_x402=True,
                        x402_payment_header="x402-do-not-leak",
                        max_retries=1,
                        allow_loopback=True,
                    )
                )
                res_x402_302 = redirect_x402.chat_completion([{"role": "user", "content": "hi"}])
                self.assertEqual(res_x402_302.get("error"), "HTTP_302")

                stream_calls: list[dict[str, Any]] = []
                orig_stream_post = redirect_bearer.session.post

                def _spy_stream_post(*args: Any, **kwargs: Any) -> Any:
                    stream_calls.append(dict(kwargs))
                    return orig_stream_post(*args, **kwargs)

                with mock.patch.object(
                    redirect_bearer.session, "post", side_effect=_spy_stream_post
                ):
                    with self.assertRaises(local_cc.ClusterError) as ctx:
                        list(redirect_bearer.stream_chunks([{"role": "user", "content": "hi"}]))
                self.assertEqual(ctx.exception.status_code, 302)
                self.assertTrue(stream_calls)
                self.assertTrue(all(call.get("allow_redirects") is False for call in stream_calls))

        self.assertEqual(proxy_hits, [])
        self.assertEqual(redirect_sink_hits, [])
        self.assertTrue(
            any(h.get("authorization") == "Bearer sk-secret-bearer-token" for h in target_headers)
        )
        self.assertTrue(any(h.get("x-payment") == "signed-x402-proof" for h in target_headers))

    def test_cluster_client_enforces_max_response_bytes(self) -> None:
        """Exige leitura incremental acotada por `max_response_bytes` em `_parse_json()` e `stream_chunks()`."""
        local_cc = self._load_local_cluster_client()

        for bad_limit in (0, -1, True):
            with self.subTest(bad_limit=bad_limit):
                with self.assertRaises(ValueError):
                    local_cc.ClusterConfig(max_response_bytes=bad_limit)

        small_limit = 1024

        class BoundedPayloadHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b"{}"
                req = json.loads(raw.decode("utf-8"))
                prompt = (req.get("messages") or [{}])[0].get("content", "")

                if prompt == "json-overflow":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    try:
                        self.wfile.write(b'{"choices":[{"message":{"content":"')
                        for _ in range(32):
                            self.wfile.write(b"a" * 512)
                            self.wfile.flush()
                        self.wfile.write(b'"}}]}')
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    return

                if prompt == "header-overflow":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(small_limit + 512))
                    self.end_headers()
                    return

                if prompt == "sse-overflow":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    try:
                        # Flood sem quebra de linha para garantir corte em O(M)
                        for _ in range(32):
                            self.wfile.write(b"data: " + (b"x" * 512))
                            self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    return

                if prompt == "sse-ok":
                    payload = (
                        'data: {"choices":[{"delta":{"content":"olá "}}]}\n\n'
                        'data: {"choices":[{"delta":{"content":"arkhe"}}]}\n\n'
                        "data: [DONE]\n\n"
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                body = json.dumps(
                    {
                        "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                        "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                del format, args

        with self._local_http_server(BoundedPayloadHandler) as (_, server_url):
            client = local_cc.ClusterClient(
                local_cc.ClusterConfig(
                    base_url=server_url,
                    api_key="sk-test",
                    max_retries=1,
                    allow_loopback=True,
                    max_response_bytes=small_limit,
                )
            )

            res_overflow = client.chat_completion([{"role": "user", "content": "json-overflow"}])
            self.assertEqual(res_overflow.get("error"), "HTTP_413")

            res_header = client.chat_completion([{"role": "user", "content": "header-overflow"}])
            self.assertEqual(res_header.get("error"), "HTTP_413")

            with self.assertRaises(local_cc.ClusterError) as ctx:
                list(client.stream_chunks([{"role": "user", "content": "sse-overflow"}]))
            self.assertEqual(ctx.exception.status_code, 413)

            chunks = list(client.stream_chunks([{"role": "user", "content": "sse-ok"}]))
            self.assertEqual("".join(chunks), "olá arkhe")

    def test_thermodynamics_and_metatron_validators(self) -> None:
        self.assertTrue(governance_validators.validate_thermo_landauer(64, 32))
        self.assertTrue(governance_validators.validate_thermo_landauer(32, 32))
        self.assertFalse(governance_validators.validate_thermo_landauer(1, 999))

        self.assertTrue(governance_validators.validate_thermo_monotonic_step(100, 50))
        self.assertFalse(governance_validators.validate_thermo_monotonic_step((1 << 64) - 1, 1))
        self.assertTrue(governance_validators.thermo_mean_div_le_self(7, 9))

        self.assertTrue(governance_validators.validate_metatron_cube(500_000, 1_000_000))
        self.assertFalse(governance_validators.validate_metatron_cube(1_000_001, 1_000_000))
        self.assertFalse(governance_validators.validate_metatron_cube(500_000, 999_999))

        self.assertTrue(
            governance_validators.validate_metatron_evolution(
                500_000,
                1_000_000,
                1,
                400_000,
                1_000_000,
                4,
                3,
            )
        )
        self.assertFalse(
            governance_validators.validate_metatron_evolution(
                500_000,
                1_000_000,
                1,
                400_000,
                1_000_000,
                5,
                3,
            )
        )


if __name__ == "__main__":
    unittest.main()
