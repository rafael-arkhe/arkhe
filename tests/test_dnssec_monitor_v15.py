"""Unit tests for arkhe-monorepo/bloco_470/dnssec/dnssec_monitor_v15.py."""

from collections import deque
import importlib.util
from pathlib import Path
import threading
from unittest.mock import patch

import pytest


MODULE_PATH = (
    Path(__file__).resolve().parent.parent
    / "arkhe-monorepo"
    / "bloco_470"
    / "dnssec"
    / "dnssec_monitor_v15.py"
)


def _load_module():
    spec = importlib.util.spec_from_file_location("dnssec_monitor_v15", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


dnssec_mod = _load_module()

TEST_TOKEN = "test-secret-dnssec-token-12345"
AUTH_HEADERS = {"Authorization": f"Bearer {TEST_TOKEN}"}


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    """Reset monitor registry and configure API token for every test."""
    monkeypatch.setenv("DNSSEC_API_TOKEN", TEST_TOKEN)
    with dnssec_mod.monitors_lock:
        existing = list(dnssec_mod.monitors.values())
        dnssec_mod.monitors.clear()
    for mon in existing:
        mon.stop()
    yield
    with dnssec_mod.monitors_lock:
        existing = list(dnssec_mod.monitors.values())
        dnssec_mod.monitors.clear()
    for mon in existing:
        mon.stop()


@pytest.fixture
def client():
    dnssec_mod.app.config["TESTING"] = True
    return dnssec_mod.app.test_client()


class TestAuthentication:
    """Verify bearer token authentication on mutating/expensive endpoints."""

    @pytest.mark.parametrize(
        "path,payload",
        [
            ("/api/dnssec/monitor", {"domain": "example.com", "interval": 60}),
            ("/api/dnssec/validate", {"domain": "example.com"}),
            ("/api/dnssec/stop/example.com", None),
        ],
    )
    def test_missing_auth_header_returns_401(self, client, path, payload):
        resp = client.post(path, json=payload)
        assert resp.status_code == 401
        assert resp.get_json() == {"error": "Unauthorized"}

    @pytest.mark.parametrize(
        "header_value",
        [
            "",
            "Basic dXNlcjpwYXNz",
            "Bearer",
            "Bearer ",
            "Bearer wrong-token",
            TEST_TOKEN,
        ],
    )
    def test_invalid_auth_header_returns_401(self, client, header_value):
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": 60},
            headers={"Authorization": header_value},
        )
        assert resp.status_code == 401

    def test_unset_api_token_env_fails_closed(self, client, monkeypatch):
        monkeypatch.delenv("DNSSEC_API_TOKEN", raising=False)
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": 60},
            headers=AUTH_HEADERS,
        )
        assert resp.status_code == 401

    def test_empty_api_token_env_fails_closed(self, client, monkeypatch):
        monkeypatch.setenv("DNSSEC_API_TOKEN", "")
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": 60},
            headers={"Authorization": "Bearer "},
        )
        assert resp.status_code == 401

    def test_authorized_monitor_validate_and_stop(self, client):
        fake_result = {"domain": "example.com", "score": 100, "grade": "A", "issues": []}
        with patch.object(dnssec_mod.DNSSECMonitor, "start", return_value=None), patch.object(
            dnssec_mod.DNSSECMonitor, "validate", return_value=fake_result
        ):
            start_resp = client.post(
                "/api/dnssec/monitor",
                json={"domain": "example.com", "interval": 120},
                headers=AUTH_HEADERS,
            )
            assert start_resp.status_code == 200
            assert start_resp.get_json() == {
                "status": "started",
                "domain": "example.com",
                "interval": 120,
            }

            validate_resp = client.post(
                "/api/dnssec/validate",
                json={"domain": "example.com"},
                headers=AUTH_HEADERS,
            )
            assert validate_resp.status_code == 200
            assert validate_resp.get_json() == fake_result

            stop_resp = client.post(
                "/api/dnssec/stop/example.com",
                headers=AUTH_HEADERS,
            )
            assert stop_resp.status_code == 200
            assert stop_resp.get_json() == {
                "status": "stopped",
                "domain": "example.com",
            }


class TestInputValidation:
    """Verify strict FQDN and interval validation."""

    @pytest.mark.parametrize(
        "invalid_domain",
        [
            "",
            None,
            12345,
            ["example.com"],
            "localhost",
            "127.0.0.1",
            "-bad.example.com",
            "bad-.example.com",
            "bad..example.com",
            "bad space.example.com",
            "example.com\n",
            "example.com;rm -rf /",
            f"{'a' * 64}.example.com",
            ".".join(["a" * 50] * 6) + ".com",  # > 253 chars
        ],
    )
    def test_invalid_domain_rejected_with_400(self, client, invalid_domain):
        resp_monitor = client.post(
            "/api/dnssec/monitor",
            json={"domain": invalid_domain, "interval": 60},
            headers=AUTH_HEADERS,
        )
        assert resp_monitor.status_code == 400

        resp_validate = client.post(
            "/api/dnssec/validate",
            json={"domain": invalid_domain},
            headers=AUTH_HEADERS,
        )
        assert resp_validate.status_code == 400

    @pytest.mark.parametrize(
        "invalid_interval",
        [
            0,
            -1,
            -60,
            59,
            86401,
            True,
            False,
            60.5,
            "60",
            None,
            [60],
        ],
    )
    def test_invalid_interval_rejected_with_400(self, client, invalid_interval):
        resp = client.post(
            "/api/dnssec/monitor",
            json={"domain": "example.com", "interval": invalid_interval},
            headers=AUTH_HEADERS,
        )
        assert resp.status_code == 400
        assert "example.com" not in dnssec_mod.monitors

    @pytest.mark.parametrize(
        "bad_interval",
        [0, -5, 59, 86401, True, False, 60.5, float("nan"), float("inf"), "60", None],
    )
    def test_dnssec_monitor_init_rejects_invalid_interval(self, bad_interval):
        with pytest.raises(ValueError):
            dnssec_mod.DNSSECMonitor("example.com", check_interval=bad_interval)

    @pytest.mark.parametrize("valid_interval", [60, 3600, 86400])
    def test_valid_interval_boundaries_accepted(self, client, valid_interval):
        with patch.object(dnssec_mod.DNSSECMonitor, "start", return_value=None):
            resp = client.post(
                "/api/dnssec/monitor",
                json={"domain": f"i{valid_interval}.example.com", "interval": valid_interval},
                headers=AUTH_HEADERS,
            )
            assert resp.status_code == 200
            assert resp.get_json()["interval"] == valid_interval


class TestMonitorBoundsAndConcurrency:
    """Verify MAX_MONITORS cap and thread-safe registration."""

    def test_exceeding_max_monitors_returns_429(self, client, monkeypatch):
        monkeypatch.setattr(dnssec_mod, "MAX_MONITORS", 2)
        with patch.object(dnssec_mod.DNSSECMonitor, "start", return_value=None):
            r1 = client.post(
                "/api/dnssec/monitor",
                json={"domain": "one.example.com", "interval": 60},
                headers=AUTH_HEADERS,
            )
            r2 = client.post(
                "/api/dnssec/monitor",
                json={"domain": "two.example.com", "interval": 60},
                headers=AUTH_HEADERS,
            )
            r3 = client.post(
                "/api/dnssec/monitor",
                json={"domain": "three.example.com", "interval": 60},
                headers=AUTH_HEADERS,
            )
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r3.status_code == 429
            assert len(dnssec_mod.monitors) == 2

            # Stopping one monitor frees capacity for another.
            stop_resp = client.post("/api/dnssec/stop/one.example.com", headers=AUTH_HEADERS)
            assert stop_resp.status_code == 200

            r4 = client.post(
                "/api/dnssec/monitor",
                json={"domain": "three.example.com", "interval": 60},
                headers=AUTH_HEADERS,
            )
            assert r4.status_code == 200
            assert len(dnssec_mod.monitors) == 2

    def test_concurrent_requests_respect_lock_and_cap(self, monkeypatch):
        monkeypatch.setattr(dnssec_mod, "MAX_MONITORS", 3)
        dnssec_mod.app.config["TESTING"] = True
        statuses = []
        statuses_lock = threading.Lock()
        barrier = threading.Barrier(6)

        def worker(domain):
            c = dnssec_mod.app.test_client()
            barrier.wait()
            resp = c.post(
                "/api/dnssec/monitor",
                json={"domain": domain, "interval": 60},
                headers=AUTH_HEADERS,
            )
            with statuses_lock:
                statuses.append(resp.status_code)

        with patch.object(dnssec_mod.DNSSECMonitor, "start", return_value=None):
            threads = [
                threading.Thread(target=worker, args=(f"host{i}.example.com",))
                for i in range(6)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        assert statuses.count(200) == 3
        assert statuses.count(429) == 3
        assert len(dnssec_mod.monitors) == 3

    def test_concurrent_same_domain_creates_single_monitor(self):
        dnssec_mod.app.config["TESTING"] = True
        statuses = []
        statuses_lock = threading.Lock()
        barrier = threading.Barrier(5)

        def worker():
            c = dnssec_mod.app.test_client()
            barrier.wait()
            resp = c.post(
                "/api/dnssec/monitor",
                json={"domain": "race.example.com", "interval": 60},
                headers=AUTH_HEADERS,
            )
            with statuses_lock:
                statuses.append(resp.status_code)

        with patch.object(dnssec_mod.DNSSECMonitor, "start", return_value=None) as mock_start:
            threads = [threading.Thread(target=worker) for _ in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        assert statuses.count(200) == 1
        assert statuses.count(400) == 4
        assert mock_start.call_count == 1
        assert len(dnssec_mod.monitors) == 1

    def test_stop_interrupts_monitor_thread_promptly(self):
        monitor = dnssec_mod.DNSSECMonitor("stop.example.com", check_interval=3600)
        validated = threading.Event()

        def fake_validate():
            validated.set()
            return {"domain": "stop.example.com", "score": 100, "grade": "A", "issues": []}

        with patch.object(monitor, "validate", side_effect=fake_validate):
            monitor.start()
            assert validated.wait(timeout=2)
            monitor.stop()
            assert not monitor._running
            assert monitor._thread is not None
            assert not monitor._thread.is_alive()


class TestBoundedAlertsAndDefaults:
    """Verify bounded alert deque and localhost default bind host."""

    def test_alerts_are_bounded_to_100_and_status_serializes(self, client):
        monitor = dnssec_mod.DNSSECMonitor("alerts.example.com", check_interval=60)
        assert isinstance(monitor._alerts, deque)
        assert monitor._alerts.maxlen == 100

        for idx in range(150):
            monitor._check_alerts(
                {
                    "score": 40,
                    "grade": "F",
                    "issues": [f"issue-{idx}"],
                }
            )

        assert len(monitor._alerts) == 100
        assert monitor._alerts[0]["issues"] == ["issue-50"]
        assert monitor._alerts[-1]["issues"] == ["issue-149"]

        status = monitor.get_status()
        assert status["alert_count"] == 100
        assert len(status["alerts"]) == 10
        assert status["alerts"][0]["issues"] == ["issue-140"]
        assert status["alerts"][-1]["issues"] == ["issue-149"]

        with dnssec_mod.monitors_lock:
            dnssec_mod.monitors["alerts.example.com"] = monitor

        resp = client.get("/api/dnssec/status/alerts.example.com")
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["alert_count"] == 100
        assert len(body["alerts"]) == 10
        assert body["alerts"][-1]["issues"] == ["issue-149"]

    def test_default_host_binds_to_localhost(self):
        assert dnssec_mod.DEFAULT_HOST == "127.0.0.1"
