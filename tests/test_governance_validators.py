"""Testes de integração Python `ctypes` para validadores compilados em Lean 4."""

from __future__ import annotations

import importlib.util
import math
import pathlib
import statistics
import sys
import types
import unittest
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


def _load_local_cluster_client() -> types.ModuleType:
    """Carrega explicitamente o módulo local tools/governance_py/cluster_client.py."""
    module_path = GOVERNANCE_PY_DIR / "cluster_client.py"
    gov_dir = str(GOVERNANCE_PY_DIR)
    added = gov_dir not in sys.path
    if added:
        sys.path.insert(0, gov_dir)
    try:
        spec = importlib.util.spec_from_file_location("_local_cluster_client", module_path)
        if spec is None or spec.loader is None:
            raise ImportError(f"Não foi possível carregar {module_path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if added and gov_dir in sys.path:
            sys.path.remove(gov_dir)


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

    def test_cluster_client_disables_trust_env_and_redirects(self) -> None:
        local_client_mod = _load_local_cluster_client()
        recorded_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

        class _FakeResponse:
            def __init__(
                self,
                status_code: int = 200,
                payload: dict[str, object] | None = None,
                headers: dict[str, str] | None = None,
                lines: list[str] | None = None,
            ) -> None:
                self.status_code = status_code
                self._payload = payload or {}
                self.headers = headers or {}
                self.text = ""
                self._lines = lines or []

            def json(self) -> dict[str, object]:
                return self._payload

            def iter_lines(self, decode_unicode: bool = True) -> list[str]:
                return list(self._lines)

            def __enter__(self) -> _FakeResponse:
                return self

            def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
                return None

        responses = [
            # 1) _chat_with_api_key
            _FakeResponse(
                200,
                {
                    "choices": [{"message": {"content": "ok"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                },
            ),
            # 2) _chat_with_x402 (402 payment required)
            _FakeResponse(402, {}, headers={"payment-required": ""}),
            # 3) _chat_with_x402 (retry com X-PAYMENT)
            _FakeResponse(
                200,
                {
                    "choices": [{"message": {"content": "paid"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                },
            ),
            # 4) stream_chunks (SSE)
            _FakeResponse(
                200,
                lines=[
                    'data: {"choices": [{"delta": {"content": "delta-ok"}}]}',
                    "data: [DONE]",
                ],
            ),
        ]

        class _FakeSession:
            def __init__(self) -> None:
                self.trust_env = True
                self.headers: dict[str, str] = {}

            def post(self, *args: object, **kwargs: object) -> _FakeResponse:
                recorded_calls.append((args, kwargs))
                return responses.pop(0)

        fake_requests = types.SimpleNamespace(
            Session=_FakeSession,
            exceptions=types.SimpleNamespace(RequestException=RuntimeError),
        )

        with mock.patch.object(local_client_mod, "requests", fake_requests):
            cfg = local_client_mod.ClusterConfig(
                base_url="https://api.clusterprotocol.ai",
                api_key="test-key",
                use_x402=True,
                x402_payment_header="signed-payment-token",
            )
            client = local_client_mod.ClusterClient(cfg)
            self.assertIsNotNone(client.session)
            self.assertFalse(client.session.trust_env)

            url = f"{cfg.base_url}/v1/chat/completions"
            payload = {"model": "m", "messages": [{"role": "user", "content": "ping"}]}
            self.assertEqual(
                client._chat_with_api_key(payload, url, stream=False)["choices"][0]["message"][
                    "content"
                ],
                "ok",
            )
            self.assertEqual(
                client._chat_with_x402(payload, url)["choices"][0]["message"]["content"],
                "paid",
            )
            self.assertEqual(
                list(client.stream_chunks([{"role": "user", "content": "ping"}])),
                ["delta-ok"],
            )

        self.assertEqual(len(recorded_calls), 4)
        for idx, (_args, kwargs) in enumerate(recorded_calls, start=1):
            self.assertIs(
                kwargs.get("allow_redirects"),
                False,
                f"Chamada session.post #{idx} deve fixar allow_redirects=False",
            )

    def test_cluster_client_rejects_imds_and_userinfo_urls(self) -> None:
        local_client_mod = _load_local_cluster_client()

        blocked_urls = [
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "https://[fd00:ec2::254]/v1",
            "http://10.0.0.1:8080",
            "https://10.0.0.1:8080",
            "https://172.16.0.1/v1",
            "https://192.168.1.10/v1",
            "https://100.64.0.1/v1",
            "https://127.0.0.1/v1",
            "https://[::1]/v1",
            "https://[::ffff:169.254.169.254]/v1",
            "https://user:pass@evil.example",
            "http://api.clusterprotocol.ai",
            "https://localhost/v1",
        ]

        for bad_url in blocked_urls:
            with self.subTest(base_url=bad_url):
                with self.assertRaises(ValueError):
                    local_client_mod.ClusterClient(
                        local_client_mod.ClusterConfig(base_url=bad_url, use_x402=True)
                    )

        # Mutação pós-construção de ClusterConfig também deve falhar fechado em ClusterClient
        cfg = local_client_mod.ClusterConfig(
            base_url="https://api.clusterprotocol.ai/", use_x402=True
        )
        self.assertEqual(cfg.base_url, "https://api.clusterprotocol.ai")
        cfg.base_url = "https://169.254.169.254"
        with self.assertRaises(ValueError):
            local_client_mod.ClusterClient(cfg)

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
