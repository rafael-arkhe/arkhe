"""Unit tests for timezone-aware UTC timestamps across bloco_470 modules."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

BLOCO_470_DIR = Path(__file__).resolve().parents[1]
for _subdir in ("did", "dnssec", "monitor", "stark"):
    _path = str(BLOCO_470_DIR / _subdir)
    if _path not in sys.path:
        sys.path.insert(0, _path)

import did_cache_v13  # noqa: E402
import did_cache_v15  # noqa: E402
import did_web_server_v13  # noqa: E402
import dnssec_monitor_v15  # noqa: E402
import stark_prover_v13  # noqa: E402
import trust_monitor_v13  # noqa: E402


class FakeRedis:
    """Minimal in-memory Redis mock supporting get, setex, ttl, and delete."""

    def __init__(self):
        self.store: dict[str, tuple[str, int]] = {}

    def get(self, key: str):
        entry = self.store.get(key)
        return entry[0] if entry else None

    def setex(self, key: str, ttl: int, value: str):
        self.store[key] = (value, ttl)

    def ttl(self, key: str) -> int:
        entry = self.store.get(key)
        return entry[1] if entry else -2

    def delete(self, key: str):
        return 1 if self.store.pop(key, None) is not None else 0


def _assert_utc_iso(ts: str) -> datetime:
    parsed = datetime.fromisoformat(ts)
    assert parsed.tzinfo is not None, f"Expected timezone-aware ISO timestamp, got {ts!r}"
    assert parsed.utcoffset() == timedelta(0), f"Expected UTC offset, got {ts!r}"
    return parsed


def _make_cache(cache_cls, fake_redis: FakeRedis):
    with patch("redis.from_url", return_value=fake_redis):
        return cache_cls(ttl=300)


@pytest.mark.parametrize("cache_cls", [did_cache_v15.DIDCacheV15, did_cache_v13.DIDCache])
class TestDIDCacheTimestamps:
    def test_set_writes_utc_cached_at_timestamp(self, cache_cls):
        fake_redis = FakeRedis()
        cache = _make_cache(cache_cls, fake_redis)
        doc = {"id": "did:key:z6MkTest"}

        cache.set("did:key:z6MkTest", doc)

        _assert_utc_iso(doc["_cachedAt"])
        raw = fake_redis.get("resolver:obj:did:key:z6MkTest")
        assert raw is not None
        _assert_utc_iso(json.loads(raw)["_cachedAt"])

    @pytest.mark.parametrize(
        "valid_until_factory",
        [
            lambda now: (now + timedelta(minutes=10)).replace(tzinfo=None).isoformat(),
            lambda now: (now + timedelta(minutes=10)).isoformat(),
            lambda now: (
                (now + timedelta(minutes=10)).astimezone(timezone(timedelta(hours=2))).isoformat()
            ),
        ],
        ids=["naive_utc", "aware_utc", "aware_plus_0200"],
    )
    def test_set_and_get_with_future_valid_until(self, cache_cls, valid_until_factory):
        fake_redis = FakeRedis()
        cache = _make_cache(cache_cls, fake_redis)
        now = datetime.now(timezone.utc)
        did = "did:web:example.com"
        doc = {"id": did, "validUntil": valid_until_factory(now)}

        cache.set(did, doc)

        ttl = fake_redis.ttl(f"resolver:obj:{did}")
        assert 500 <= ttl <= 600

        cached = cache.get(did)
        assert cached is not None
        assert cached["id"] == did

    @pytest.mark.parametrize(
        "valid_until_factory",
        [
            lambda now: (now - timedelta(minutes=5)).replace(tzinfo=None).isoformat(),
            lambda now: (now - timedelta(minutes=5)).isoformat(),
            lambda now: (
                (now - timedelta(minutes=5)).astimezone(timezone(timedelta(hours=-3))).isoformat()
            ),
        ],
        ids=["naive_expired", "aware_utc_expired", "aware_minus_0300_expired"],
    )
    def test_get_evicts_expired_valid_until_and_set_uses_default_ttl(
        self, cache_cls, valid_until_factory
    ):
        fake_redis = FakeRedis()
        cache = _make_cache(cache_cls, fake_redis)
        now = datetime.now(timezone.utc)
        did = "did:web:expired.example.com"
        doc = {"id": did, "validUntil": valid_until_factory(now)}

        cache.set(did, doc)
        assert fake_redis.ttl(f"resolver:obj:{did}") == 300

        assert cache.get(did) is None
        assert fake_redis.get(f"resolver:obj:{did}") is None


class TestTrustMonitorTimestamps:
    def _make_monitor(self, score: float = 0.2):
        peer = SimpleNamespace(name="peer-1", trust_score=score)
        federation = SimpleNamespace(_peers={"peer-1": peer})
        monitor = trust_monitor_v13.TrustMonitor(federation)
        return monitor, peer

    def test_create_alert_sets_utc_timestamp_and_enforces_cooldown(self):
        monitor, _ = self._make_monitor(score=0.2)
        alert = monitor._create_alert(
            peer="peer-1",
            severity=trust_monitor_v13.AlertSeverity.CRITICAL,
            message="low trust",
            trust_score=0.2,
            threshold=0.3,
        )
        assert alert is not None
        assert alert.timestamp.tzinfo == timezone.utc
        _assert_utc_iso(alert.timestamp.isoformat())

        # Within cooldown window -> suppressed
        suppressed = monitor._create_alert(
            peer="peer-1",
            severity=trust_monitor_v13.AlertSeverity.CRITICAL,
            message="still low",
            trust_score=0.15,
            threshold=0.3,
        )
        assert suppressed is None

    @pytest.mark.parametrize("naive", [True, False], ids=["naive_existing", "aware_existing"])
    def test_cooldown_handles_naive_and_aware_existing_timestamps(self, naive):
        monitor, _ = self._make_monitor(score=0.2)
        recent_ts = datetime.now(timezone.utc) - timedelta(seconds=10)
        if naive:
            recent_ts = recent_ts.replace(tzinfo=None)

        existing = trust_monitor_v13.Alert(
            id="alert-1",
            severity=trust_monitor_v13.AlertSeverity.WARNING,
            peer="peer-1",
            message="initial",
            trust_score=0.4,
            threshold=0.5,
            timestamp=recent_ts,
            channel=trust_monitor_v13.AlertChannel.CONSOLE,
        )
        monitor.alerts[existing.id] = existing

        # Within cooldown -> returns None without TypeError
        assert (
            monitor._create_alert(
                peer="peer-1",
                severity=trust_monitor_v13.AlertSeverity.CRITICAL,
                message="update",
                trust_score=0.2,
                threshold=0.3,
            )
            is None
        )

        # Past cooldown -> refreshes existing alert with UTC-aware timestamp
        expired_ts = datetime.now(timezone.utc) - timedelta(
            seconds=monitor.thresholds.cooldown_seconds + 5
        )
        existing.timestamp = expired_ts.replace(tzinfo=None) if naive else expired_ts

        refreshed = monitor._create_alert(
            peer="peer-1",
            severity=trust_monitor_v13.AlertSeverity.CRITICAL,
            message="refreshed",
            trust_score=0.2,
            threshold=0.3,
        )
        assert refreshed is existing
        assert refreshed.timestamp.tzinfo == timezone.utc
        assert refreshed.severity == trust_monitor_v13.AlertSeverity.CRITICAL

    def test_recovery_sets_utc_resolved_at_and_webhook_formats_iso(self):
        monitor, peer = self._make_monitor(score=0.2)
        monitor._check_peer("peer-1", peer)
        active = monitor._get_active_alert("peer-1")
        assert active is not None

        peer.trust_score = 0.8
        monitor._check_peer("peer-1", peer)
        assert active.resolved is True
        assert active.resolved_at is not None
        assert active.resolved_at.tzinfo == timezone.utc

        with patch("trust_monitor_v13.requests.post") as mock_post:
            handler = trust_monitor_v13.AlertHandlers.webhook_handler(
                "https://hooks.example.com/alert"
            )
            handler(active, "recovered")
            mock_post.assert_called_once()
            payload = mock_post.call_args.kwargs["json"]
            _assert_utc_iso(payload["timestamp"])


class TestISOTimestampsAcrossOtherModules:
    def test_dnssec_monitor_validate_and_alerts_emit_utc_iso(self):
        monitor = dnssec_monitor_v15.DNSSECMonitor("example.com", check_interval=60)
        with (
            patch.object(monitor, "_check_ds", return_value={"found": False, "issues": []}),
            patch.object(
                monitor,
                "_check_dnskey",
                return_value={
                    "found": False,
                    "keySigningKeys": [],
                    "zoneSigningKeys": [],
                    "issues": [],
                },
            ),
            patch.object(
                monitor,
                "_check_rrsig",
                return_value={
                    "checked": [],
                    "signed": [],
                    "unsigned": [],
                    "details": [],
                    "issues": [],
                },
            ),
            patch.object(monitor, "_check_ad_bit", return_value={"supported": False, "issues": []}),
        ):
            result = monitor.validate()

        _assert_utc_iso(result["checkedAt"])
        monitor._check_alerts(result)
        status = monitor.get_status()
        assert status["alert_count"] == 1
        _assert_utc_iso(status["alerts"][0]["timestamp"])

    def test_did_web_manager_create_document_emits_utc_iso(self):
        doc = did_web_server_v13.DIDWebManager.create_did_document(
            "did:web:example.com", "z6MkTestKey"
        )
        _assert_utc_iso(doc["created"])
        _assert_utc_iso(doc["updated"])

    def test_stark_prover_prove_emits_utc_iso(self, tmp_path, monkeypatch):
        monkeypatch.setattr(stark_prover_v13.StarkProver, "PROOF_DIR", tmp_path)

        def fake_subprocess_run(cmd, capture_output=True, text=True):
            proof_path = Path(cmd[cmd.index("--output") + 1])
            public_path = Path(cmd[cmd.index("--public-output") + 1])
            proof_path.write_text(json.dumps({"proof": "ok"}), encoding="utf-8")
            public_path.write_text(json.dumps({"public": 1}), encoding="utf-8")
            return SimpleNamespace(returncode=0, stderr="")

        with (
            patch.object(
                stark_prover_v13.StarkProver,
                "compile_cairo",
                return_value={
                    "sierra": tmp_path / "p.sierra.json",
                    "casm": tmp_path / "p.casm.json",
                },
            ),
            patch("stark_prover_v13.subprocess.run", side_effect=fake_subprocess_run),
        ):
            result = stark_prover_v13.StarkProver.prove("governance_consensus", {"x": 1})

        _assert_utc_iso(result["timestamp"])
