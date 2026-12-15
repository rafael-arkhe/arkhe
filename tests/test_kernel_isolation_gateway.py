"""Testes do cliente Unix-socket fail-closed de E-stop global no KernelIsolationEngine."""

import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from kernel_isolation_engine import (
    SAFETY_GATEWAY_ADMIN_SOCKET_ENV,
    KernelIsolationEngine,
    RegionStatus,
    SafetyGatewayClient,
    ZoneType,
)


class MockGatewayAdminServer:
    """Servidor Unix-socket simulando o endpoint admin do arkhe-safety-gateway."""

    def __init__(self, socket_path: Path) -> None:
        self.socket_path = socket_path
        self.estop_active = False
        self.safety_state = "Nominal"
        self.external_heartbeat_fresh = True
        self.received_commands: list[dict[str, Any]] = []
        self.force_eof = False
        self.force_invalid_json = False
        self.delay_secs = 0.0
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        if socket_path.exists():
            socket_path.unlink()
        self._sock.bind(os.fspath(socket_path))
        os.chmod(socket_path, 0o600)
        self._sock.listen(8)
        self._sock.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                data = conn.recv(4096)
                if not data:
                    continue
                if self.delay_secs > 0:
                    time.sleep(self.delay_secs)
                if self.force_eof:
                    continue
                if self.force_invalid_json:
                    conn.sendall(b"{not-valid-json\n")
                    continue
                cmd = json.loads(data.decode("utf-8").strip())
                self.received_commands.append(cmd)
                if cmd.get("command") == "trigger_e_stop":
                    self.estop_active = True
                    self.safety_state = "ActiveStop"
                    resp = {
                        "ok": False,
                        "code": "ACTIVE_STOP_TRIGGERED",
                        "estop_active": True,
                        "safety_state": self.safety_state,
                        "watchdog_level": "NORMAL",
                        "hardware_estop_active": False,
                        "external_heartbeat_fresh": self.external_heartbeat_fresh,
                        "peer_uid": os.getuid(),
                    }
                else:
                    nominal = (not self.estop_active) and self.external_heartbeat_fresh
                    resp = {
                        "ok": nominal,
                        "code": "OK" if nominal else "ESTOP_ACTIVE",
                        "estop_active": not nominal,
                        "safety_state": self.safety_state,
                        "watchdog_level": "NORMAL",
                        "hardware_estop_active": False,
                        "external_heartbeat_fresh": self.external_heartbeat_fresh,
                        "external_heartbeat_ttl_remaining_secs": 42
                        if self.external_heartbeat_fresh
                        else 0,
                        "peer_uid": os.getuid(),
                    }
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=1.0)
        if self.socket_path.exists():
            self.socket_path.unlink()


def test_nominal_status_and_trigger_global_estop_propagates(tmp_path: Path) -> None:
    sock_path = tmp_path / "gateway-admin.sock"
    server = MockGatewayAdminServer(sock_path)
    try:
        client = SafetyGatewayClient(sock_path, timeout_ms=500)
        engine = KernelIsolationEngine(gateway_client=client)
        engine.add_zone("z-core", ZoneType.CRITICAL, [1, 2])
        ks = engine.create_kill_switch("z-core")

        status = engine.query_global_estop_status()
        assert status.is_nominal is True
        assert status.estop_active is False
        assert status.external_heartbeat_ttl_remaining_secs == 42
        assert engine.is_execution_allowed() is True

        # Acionar E-stop global deve travar zonas locais, disparar kill switch e propagar ao gateway.
        estop_status = engine.trigger_global_estop("anomalia_critica_teste")
        assert estop_status.estop_active is True
        assert estop_status.is_nominal is False
        assert engine.get_zone("z-core").status == RegionStatus.LOCKED
        assert ks.triggered is True
        assert engine.is_execution_allowed() is False
        assert any(
            c.get("command") == "trigger_e_stop" and c.get("reason") == "anomalia_critica_teste"
            for c in server.received_commands
        )
    finally:
        server.close()


def test_zero_optimistic_cache_and_fail_closed_on_gateway_crash(tmp_path: Path) -> None:
    sock_path = tmp_path / "gateway-crash.sock"
    server = MockGatewayAdminServer(sock_path)
    client = SafetyGatewayClient(sock_path, timeout_ms=200)
    engine = KernelIsolationEngine(gateway_client=client)

    assert engine.is_execution_allowed() is True

    # Heartbeat expirado no gateway -> bloqueia imediatamente sem cache otimista.
    server.external_heartbeat_fresh = False
    assert engine.is_execution_allowed() is False
    server.external_heartbeat_fresh = True
    assert engine.is_execution_allowed() is True

    # Queda abrupta do gateway -> falha fechado.
    server.close()
    crashed = engine.query_global_estop_status()
    assert crashed.fail_closed is True
    assert crashed.estop_active is True
    assert crashed.is_nominal is False
    assert crashed.error is not None and crashed.error.startswith("FAIL_CLOSED:")
    assert engine.is_execution_allowed() is False


def test_fail_closed_on_eof_invalid_json_and_timeout(tmp_path: Path) -> None:
    sock_path = tmp_path / "gateway-faults.sock"
    server = MockGatewayAdminServer(sock_path)
    try:
        client = SafetyGatewayClient(sock_path, timeout_ms=100)

        server.force_eof = True
        eof_status = client.query_status()
        assert eof_status.fail_closed is True
        assert eof_status.estop_active is True

        server.force_eof = False
        server.force_invalid_json = True
        bad_json = client.query_status()
        assert bad_json.fail_closed is True
        assert bad_json.estop_active is True

        server.force_invalid_json = False
        server.delay_secs = 0.3
        timed_out = client.query_status()
        assert timed_out.fail_closed is True
        assert timed_out.estop_active is True
    finally:
        server.close()


def test_from_env_discovery(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sock_path = tmp_path / "env-admin.sock"
    monkeypatch.setenv(SAFETY_GATEWAY_ADMIN_SOCKET_ENV, os.fspath(sock_path))
    server = MockGatewayAdminServer(sock_path)
    try:
        engine = KernelIsolationEngine()
        assert engine.gateway_client is not None
        assert engine.query_global_estop_status().is_nominal is True
    finally:
        server.close()


def test_is_execution_allowed_fails_closed_without_gateway(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(SAFETY_GATEWAY_ADMIN_SOCKET_ENV, raising=False)
    engine = KernelIsolationEngine()
    assert engine.gateway_client is None
    assert engine.is_execution_allowed() is False
