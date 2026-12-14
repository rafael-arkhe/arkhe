import sys
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

DNSSEC_DIR = Path(__file__).resolve().parents[1] / "dnssec"
if str(DNSSEC_DIR) not in sys.path:
    sys.path.insert(0, str(DNSSEC_DIR))

import dnssec_monitor_v15 as monitor_mod  # noqa: E402

TEST_API_TOKEN = "test-dnssec-monitor-secret-token"


def _auth_headers(token: str = TEST_API_TOKEN) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _fake_validate(self):
    return {
        "domain": self.domain,
        "checkedAt": "2026-01-01T00:00:00",
        "dsAtParent": {
            "found": True,
            "parentDomain": self.domain,
            "recordCount": 1,
            "records": [],
            "issues": [],
        },
        "dnskey": {
            "found": True,
            "keyCount": 1,
            "keySigningKeys": [{"keyTag": "1", "algorithm": "13"}],
            "zoneSigningKeys": [],
            "issues": [],
        },
        "rrsigCoverage": {
            "checked": ["A"],
            "signed": ["A"],
            "unsigned": [],
            "details": [],
            "issues": [],
        },
        "adBitCheck": {"supported": True, "issues": []},
        "score": 100,
        "grade": "A",
        "issues": [],
        "recommendations": [],
    }


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("DNSSEC_API_TOKEN", TEST_API_TOKEN)
    monkeypatch.setattr(monitor_mod.DNSSECMonitor, "validate", _fake_validate)
    monitor_mod.app.config["TESTING"] = True

    with monitor_mod.monitors_lock:
        for mon in list(monitor_mod.monitors.values()):
            mon.stop()
        monitor_mod.monitors.clear()

    with monitor_mod.app.test_client() as test_client:
        yield test_client

    with monitor_mod.monitors_lock:
        for mon in list(monitor_mod.monitors.values()):
            mon.stop()
        monitor_mod.monitors.clear()


class TestAuthentication:
    @pytest.mark.parametrize(
        "method,path,payload",
        [
            ("post", "/api/dnssec/monitor", {"domain": "example.com", "interval": 60}),
            ("post", "/api/dnssec/validate", {"domain": "example.com"}),
            ("post", "/api/dnssec/stop/example.com", None),
        ],
    )
    def test_fails_closed_with_503_when_token_unconfigured(
        self, client, monkeypatch, method, path, payload
    ):
        monkeypatch.delenv("DNSSEC_API_TOKEN", raising=False)
        resp = getattr(client, method)(path, json=payload)
        assert resp.status_code == 503

    @pytest.mark.parametrize(
        "method,path,payload",
        [
            ("post", "/api/dnssec/monitor", {"domain": "example.com", "interval": 60}),
            ("post", "/api/dnssec/validate", {"domain": "example.com"}),
            ("post", "/api/dnssec/stop/example.com", None),
        ],
    )
    def test_rejects_missing_auth_with_401(self, client, method, path, payload):
        resp = getattr(client, method)(path, json=payload)
        assert resp.status_code == 401
        assert len(monitor_mod.monitors) == 0

    @pytest.mark.parametrize(
        "headers",
        [
            {"Authorization": "Bearer wrong-token"},
            {"Authorization": f"Basic {TEST_API_TOKEN}"},
            {"Authorization": TEST_API_TOKEN},
            {"Authorization": "Bearer "},
            {"X-API-Key": TEST_API_TOKEN},
        ],
    )
    def test_rejects_invalid_or_non_bearer_auth_with_401(self, client, headers):
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": 60},
            headers=headers,
        )
        assert resp.status_code == 401
        assert len(monitor_mod.monitors) == 0

    def test_authorized_lifecycle_start_status_validate_stop(self, client):
        start_resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "Example.COM", "interval": 60},
            headers=_auth_headers(),
        )
        assert start_resp.status_code == 200
        assert start_resp.get_json() == {
            "status": "started",
            "domain": "example.com",
            "interval": 60,
        }

        status_resp = client.get("/api/dnssec/status/example.com")
        assert status_resp.status_code == 200
        assert status_resp.get_json()["domain"] == "example.com"

        val_resp = client.post(
            "/api/dnssec/validate",
            json={"domain": "example.com"},
            headers={"Authorization": f"bearer {TEST_API_TOKEN}"},
        )
        assert val_resp.status_code == 200
        assert val_resp.get_json()["score"] == 100

        stop_resp = client.post(
            "/api/dnssec/stop/example.com",
            headers=_auth_headers(),
        )
        assert stop_resp.status_code == 200
        assert stop_resp.get_json() == {"status": "stopped", "domain": "example.com"}
        assert "example.com" not in monitor_mod.monitors


class TestInputValidation:
    @pytest.mark.parametrize(
        "bad_domain",
        [
            "",
            None,
            123,
            True,
            ["example.com"],
            "localhost",
            "127.0.0.1",
            "-example.com",
            "example-.com",
            ".example.com",
            "example.com.",
            "example..com",
            "example.com\n",
            "example.com;id",
            "bad domain.com",
            "a" * 64 + ".com",
            ("a" * 63 + ".") * 4 + "com",  # 259 chars > 253
        ],
    )
    def test_rejects_invalid_domain_on_start_and_validate(self, client, bad_domain):
        start_resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": bad_domain, "interval": 60},
            headers=_auth_headers(),
        )
        assert start_resp.status_code == 400
        assert len(monitor_mod.monitors) == 0

        val_resp = client.post(
            "/api/dnssec/validate",
            json={"domain": bad_domain},
            headers=_auth_headers(),
        )
        assert val_resp.status_code == 400

    def test_accepts_max_length_253_fqdn(self, client):
        # 4 labels of 61 chars + 3 dots = 247, plus ".com" (4) = 251 <= 253;
        # craft exact 253-char FQDN: 63 + 1 + 63 + 1 + 63 + 1 + 57 + 1 + 3 = 253
        domain_253 = f"{'a' * 63}.{'b' * 63}.{'c' * 63}.{'d' * 57}.com"
        assert len(domain_253) == 253

        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": domain_253, "interval": 60},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        assert resp.get_json()["domain"] == domain_253

    @pytest.mark.parametrize(
        "bad_interval",
        [
            -60,
            -1,
            0,
            1,
            59,
            86401,
            1000000,
            True,
            False,
            60.0,
            60.5,
            "60",
            None,
            [60],
            {"seconds": 60},
        ],
    )
    def test_rejects_invalid_interval_with_400(self, client, bad_interval):
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": bad_interval},
            headers=_auth_headers(),
        )
        assert resp.status_code == 400
        assert len(monitor_mod.monitors) == 0

    @pytest.mark.parametrize(
        "bad_interval",
        [float("nan"), float("inf"), float("-inf"), -10, 0, 59, 86401, True, False, "60"],
    )
    def test_monitor_constructor_rejects_invalid_interval(self, bad_interval):
        with pytest.raises(ValueError):
            monitor_mod.DNSSECMonitor("example.com", bad_interval)

    def test_rejects_non_object_json_body(self, client):
        resp = client.post(
            "/api/dnssec/monitor",
            json=["example.com"],
            headers=_auth_headers(),
        )
        assert resp.status_code == 400


class TestResourceCapsAndConcurrency:
    def test_enforces_max_monitors_with_429(self, client, monkeypatch):
        monkeypatch.setattr(monitor_mod, "MAX_MONITORS", 2)

        r1 = client.post(
            "/api/dnssec/monitor",
            json={"domain": "one.example.com", "interval": 60},
            headers=_auth_headers(),
        )
        r2 = client.post(
            "/api/dnssec/monitor",
            json={"domain": "two.example.com", "interval": 60},
            headers=_auth_headers(),
        )
        r3 = client.post(
            "/api/dnssec/monitor",
            json={"domain": "three.example.com", "interval": 60},
            headers=_auth_headers(),
        )

        assert r1.status_code == 200
        assert r2.status_code == 200
        assert r3.status_code == 429
        assert len(monitor_mod.monitors) == 2
        assert "three.example.com" not in monitor_mod.monitors

        # Stopping one frees a slot
        stop_r = client.post("/api/dnssec/stop/one.example.com", headers=_auth_headers())
        assert stop_r.status_code == 200

        r4 = client.post(
            "/api/dnssec/monitor",
            json={"domain": "three.example.com", "interval": 60},
            headers=_auth_headers(),
        )
        assert r4.status_code == 200
        assert len(monitor_mod.monitors) == 2

    def test_concurrent_starts_do_not_exceed_cap_or_duplicate(self, client, monkeypatch):
        monkeypatch.setattr(monitor_mod, "MAX_MONITORS", 3)
        start_calls = []
        orig_start = monitor_mod.DNSSECMonitor.start

        def tracked_start(self):
            start_calls.append(self.domain)
            return orig_start(self)

        monkeypatch.setattr(monitor_mod.DNSSECMonitor, "start", tracked_start)

        def post_domain(domain: str) -> int:
            with monitor_mod.app.test_client() as local_client:
                resp = local_client.post(
                    "/api/dnssec/monitor",
                    json={"domain": domain, "interval": 60},
                    headers=_auth_headers(),
                )
                return resp.status_code

        # Duplicate domain race
        with ThreadPoolExecutor(max_workers=6) as pool:
            dup_statuses = list(pool.map(post_domain, ["race.example.com"] * 6))

        assert dup_statuses.count(200) == 1
        assert dup_statuses.count(400) == 5
        assert start_calls.count("race.example.com") == 1

        # Cap boundary race across distinct domains
        distinct_domains = [f"d{i}.example.com" for i in range(8)]
        with ThreadPoolExecutor(max_workers=8) as pool:
            cap_statuses = list(pool.map(post_domain, distinct_domains))

        assert cap_statuses.count(200) == 2  # 1 already occupied by race.example.com
        assert cap_statuses.count(429) == 6
        assert len(monitor_mod.monitors) == 3


class TestBoundedAlerts:
    def test_alerts_deque_is_bounded_to_100_and_get_status_slices_safely(self):
        monitor = monitor_mod.DNSSECMonitor("example.com", check_interval=60)
        assert isinstance(monitor._alerts, deque)
        assert monitor._alerts.maxlen == 100

        for i in range(150):
            monitor._check_alerts(
                {
                    "score": 40,
                    "grade": "F",
                    "issues": [f"issue-{i}"],
                }
            )

        assert len(monitor._alerts) == 100
        status = monitor.get_status()
        assert status["alert_count"] == 100
        assert len(status["alerts"]) == 10
        assert status["alerts"][0]["issues"] == ["issue-140"]
        assert status["alerts"][-1]["issues"] == ["issue-149"]


class TestServerBindConfig:
    def test_defaults_to_localhost(self, monkeypatch):
        monkeypatch.delenv("DNSSEC_MONITOR_HOST", raising=False)
        monkeypatch.delenv("DNSSEC_MONITOR_PORT", raising=False)
        assert monitor_mod.get_server_config() == ("127.0.0.1", 8010)

    def test_respects_env_overrides(self, monkeypatch):
        monkeypatch.setenv("DNSSEC_MONITOR_HOST", "0.0.0.0")
        monkeypatch.setenv("DNSSEC_MONITOR_PORT", "9090")
        assert monitor_mod.get_server_config() == ("0.0.0.0", 9090)

    def test_invalid_port_falls_back_to_default(self, monkeypatch):
        monkeypatch.setenv("DNSSEC_MONITOR_PORT", "not-a-port")
        assert monitor_mod.get_server_config() == ("127.0.0.1", 8010)
