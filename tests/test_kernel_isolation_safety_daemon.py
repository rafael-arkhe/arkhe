"""Testes de propagação fail-closed do kill-switch de kernel_isolation_engine para arkhe-safety-daemon."""

from __future__ import annotations

import json
import socket
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))

from kernel_isolation_engine import (  # noqa: E402
    SAFETY_DAEMON_SOCKET_ENV,
    CanonicalSafetyDaemonClient,
    KernelIsolationEngine,
    RegionStatus,
    SafetyDaemonPropagationError,
    ZoneType,
)


class _StubCanonicalSafetyDaemon:
    """Servidor AF_UNIX mínimo falando o protocolo canônico JSON delimitado por nova linha."""

    def __init__(self, sock_path: Path, reject_estop: bool = False):
        self.sock_path = sock_path
        self.reject_estop = reject_estop
        self.received_commands: list[dict] = []
        self.estop_active = False
        self._stop = threading.Event()
        self._server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._server.bind(str(sock_path))
        self._server.listen(16)
        self._server.settimeout(0.1)
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._server.close()
        self._thread.join(timeout=1.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._server.accept()
            except OSError:
                continue
            with conn:
                raw = conn.recv(65536)
                if not raw:
                    continue
                line = raw.split(b"\n", 1)[0]
                cmd = json.loads(line.decode("utf-8"))
                self.received_commands.append(cmd)
                if cmd.get("command") == "trigger_e_stop":
                    if self.reject_estop:
                        resp = {
                            "ok": False,
                            "allowed": True,
                            "code": "REJECTED_AUTHORITY_VIOLATION",
                            "safety_state": "NOMINAL",
                            "hardware_estop_active": False,
                            "sto_latched": False,
                            "quick_stop_latched": False,
                        }
                    else:
                        self.estop_active = True
                        resp = {
                            "ok": True,
                            "allowed": False,
                            "code": "ESTOP_TRIGGERED",
                            "safety_state": "ACTIVE_STOP",
                            "hardware_estop_active": True,
                            "sto_latched": True,
                            "quick_stop_latched": True,
                        }
                else:
                    resp = {
                        "ok": not self.estop_active,
                        "allowed": not self.estop_active,
                        "code": "ESTOP_TRIGGERED" if self.estop_active else "OK",
                        "safety_state": "ACTIVE_STOP" if self.estop_active else "NOMINAL",
                        "hardware_estop_active": self.estop_active,
                        "sto_latched": self.estop_active,
                        "quick_stop_latched": self.estop_active,
                    }
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))


def test_trigger_kill_switch_propagates_canonical_trigger_e_stop_and_locks_zone(tmp_path):
    sock_path = tmp_path / "canonical-safety.sock"
    daemon = _StubCanonicalSafetyDaemon(sock_path)
    daemon.start()
    try:
        engine = KernelIsolationEngine(safety_daemon_socket=str(sock_path))
        engine.add_zone("zone-core", ZoneType.CRITICAL, [989, 954])
        ks = engine.create_kill_switch("zone-core")
        assert ks.arm() is True

        resp = engine.trigger_kill_switch(ks.switch_id, reason="breach:memory_fence")
        assert resp is not None
        assert resp["safety_state"] == "ACTIVE_STOP"
        assert resp["sto_latched"] is True
        assert daemon.estop_active is True
        assert daemon.received_commands == [
            {"command": "trigger_e_stop", "reason": "breach:memory_fence"}
        ]
        assert engine.get_zone("zone-core").status == RegionStatus.LOCKED
        assert len(engine.witnesses) == 1
        assert engine.witnesses[0].triggered_by == f"kill_switch:{ks.switch_id}"

        status = engine.safety_client.status()
        assert status["safety_state"] == "ACTIVE_STOP"
    finally:
        daemon.stop()


def test_kill_switch_fails_closed_when_safety_daemon_socket_unavailable(tmp_path):
    missing_sock = tmp_path / "nonexistent-safety.sock"
    engine = KernelIsolationEngine(
        safety_daemon_socket=str(missing_sock), safety_daemon_timeout_s=0.5
    )
    engine.add_zone("zone-core", ZoneType.CRITICAL, [989])
    ks = engine.create_kill_switch("zone-core")
    ks.arm()

    with pytest.raises(SafetyDaemonPropagationError, match="FAIL_CLOSED:"):
        engine.trigger_kill_switch(ks.switch_id, reason="unreachable_daemon_test")

    # Even on propagation failure, local kill-switch remains latched fail-closed.
    assert ks.triggered is True
    assert ks.armed is False


def test_kill_switch_fails_closed_when_daemon_rejects_trigger_e_stop(tmp_path):
    sock_path = tmp_path / "rejecting-safety.sock"
    daemon = _StubCanonicalSafetyDaemon(sock_path, reject_estop=True)
    daemon.start()
    try:
        engine = KernelIsolationEngine(safety_daemon_socket=str(sock_path))
        engine.add_zone("zone-core", ZoneType.CRITICAL, [989])
        ks = engine.create_kill_switch("zone-core")
        ks.arm()

        with pytest.raises(SafetyDaemonPropagationError, match="FAIL_CLOSED:"):
            ks.trigger(reason="unauthorized_attempt")
    finally:
        daemon.stop()


def test_env_var_socket_resolution_without_explicit_path(tmp_path, monkeypatch):
    sock_path = tmp_path / "env-safety.sock"
    daemon = _StubCanonicalSafetyDaemon(sock_path)
    daemon.start()
    monkeypatch.setenv(SAFETY_DAEMON_SOCKET_ENV, str(sock_path))
    try:
        client = CanonicalSafetyDaemonClient()
        assert client.socket_path == str(sock_path)

        engine = KernelIsolationEngine()
        engine.add_zone("zone-env", ZoneType.CRITICAL, [989])
        ks = engine.create_kill_switch("zone-env")
        ks.arm()
        assert ks.trigger() is True
        assert daemon.estop_active is True
        assert daemon.received_commands[0]["command"] == "trigger_e_stop"
    finally:
        daemon.stop()
