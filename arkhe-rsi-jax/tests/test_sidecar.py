"""Testes de isolamento, persistência, carga e supervisão do sidecar JAX."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SIDECAR_DIR = Path(__file__).resolve().parent.parent
if str(SIDECAR_DIR) not in sys.path:
    sys.path.insert(0, str(SIDECAR_DIR))

import sidecar  # noqa: E402


class TestJaxSidecar(unittest.TestCase):
    def test_sanitize_environment_strips_host_secrets(self) -> None:
        dirty = {
            "DATABASE_URL": "postgres://secret@db/arkhe",
            "ARKHE_SIGNING_KEY": "deadbeef",
            "AWS_SECRET_ACCESS_KEY": "topsecret",
            "HOME": "/root",
            "PYTHONPATH": "/app/arkhe/arkhe-rsi-jax",
            "ARKHE_SIDECAR_MAX_MEMORY_MB": "512",
            "XLA_FLAGS": "--xla_cpu_multi_thread_eigen=false",
            "OMP_NUM_THREADS": "2",
        }
        clean = sidecar.sanitize_environment(dirty)
        self.assertNotIn("DATABASE_URL", clean)
        self.assertNotIn("ARKHE_SIGNING_KEY", clean)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
        self.assertNotIn("HOME", clean)
        self.assertEqual(clean["PYTHONPATH"], "/app/arkhe/arkhe-rsi-jax")
        self.assertEqual(clean["ARKHE_SIDECAR_MAX_MEMORY_MB"], "512")
        self.assertEqual(clean["XLA_FLAGS"], "--xla_cpu_multi_thread_eigen=false")
        self.assertEqual(clean["OMP_NUM_THREADS"], "2")

    def test_apply_resource_limits_returns_rss_limit_without_setting_rlimit_as(self) -> None:
        if sidecar.resource is None:
            self.skipTest("módulo resource indisponível nesta plataforma")
        with mock.patch.object(sidecar.resource, "setrlimit") as mock_setrlimit:
            limit_bytes = sidecar.apply_resource_limits(max_memory_mb=1024, cpu_limit_secs=0)
        self.assertEqual(limit_bytes, 1024 * 1024 * 1024)
        mock_setrlimit.assert_not_called()

    def test_current_rss_bytes_reads_proc_vmrss_and_falls_back_to_rusage(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-proc-status-") as tmpdir:
            status_file = Path(tmpdir) / "status"
            status_file.write_text(
                "Name:\tpython3\nVmSize:\t2034688 kB\nVmRSS:\t  217088 kB\n",
                encoding="utf-8",
            )
            self.assertEqual(sidecar._read_proc_vmrss_bytes(status_file), 217088 * 1024)

        with mock.patch.object(sidecar, "_read_proc_vmrss_bytes", return_value=None):
            fallback_rss = sidecar.current_rss_bytes()
        if sidecar.resource is not None:
            self.assertGreater(fallback_rss, 0)

    def test_health_payload_marks_degraded_when_rss_exceeds_memory_limit(self) -> None:
        server = sidecar.JaxSidecarServer("/tmp/unused-sidecar.sock", max_memory_mb=64)
        server.memory_limit_bytes = 64 * 1024 * 1024

        with mock.patch.object(sidecar, "current_rss_bytes", return_value=64 * 1024 * 1024):
            ok_health = server._health_payload()
        self.assertEqual(ok_health["status"], "ok")
        self.assertEqual(ok_health["rss_bytes"], 64 * 1024 * 1024)
        self.assertEqual(ok_health["memory_limit_bytes"], 64 * 1024 * 1024)

        with mock.patch.object(sidecar, "current_rss_bytes", return_value=65 * 1024 * 1024):
            degraded_health = server._health_payload()
        self.assertEqual(degraded_health["status"], "degraded")
        self.assertEqual(degraded_health["rss_bytes"], 65 * 1024 * 1024)
        self.assertEqual(degraded_health["memory_limit_bytes"], 64 * 1024 * 1024)

    def test_supervisor_forwards_xla_and_omp_env_vars_and_restarts_on_degraded(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-env-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            env_patch = {
                "XLA_FLAGS": "--xla_cpu_multi_thread_eigen=false",
                "OMP_NUM_THREADS": "2",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                supervisor = sidecar.SidecarSupervisor(
                    sock_path,
                    max_memory_mb=1024,
                    startup_timeout_secs=10.0,
                )
                try:
                    supervisor.start_worker()
                    health = sidecar.query_sidecar(sock_path, {"op": "health"})
                    self.assertEqual(health["status"], "ok")
                    self.assertIn("XLA_FLAGS", health["env_keys_seen"])
                    self.assertIn("OMP_NUM_THREADS", health["env_keys_seen"])
                    first_pid = health["pid"]

                    # Simula sonda de saúde degradada por estouro de RSS e valida reinício.
                    with mock.patch.object(
                        sidecar,
                        "query_sidecar",
                        side_effect=[
                            {"status": "degraded", "rss_bytes": 2 * 1024**3},
                            {"status": "shutting_down", "pid": first_pid},
                        ],
                    ):
                        with mock.patch.object(supervisor, "start_worker") as mock_start:
                            restarted = supervisor.check_and_restart_if_needed()
                    self.assertTrue(restarted)
                    self.assertEqual(supervisor.restarts, 1)
                    mock_start.assert_called_once()
                finally:
                    supervisor.stop()

    def test_sidecar_serves_multiple_consecutive_proposals_without_reloading_python(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-test-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            os.environ["DATABASE_URL"] = "postgres://should-never-leak@localhost/db"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=1024,
                startup_timeout_secs=10.0,
            )
            try:
                supervisor.start_worker()
                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["jax_warm"])
                self.assertNotIn("DATABASE_URL", health["env_keys_seen"])
                worker_pid = health["pid"]

                # Múltiplas propostas consecutivas sobre o mesmo interpretador residente.
                for idx in range(25):
                    cpu = 92.0 if idx % 5 == 0 else 35.0
                    resp = sidecar.query_sidecar(
                        sock_path,
                        {
                            "op": "propose",
                            "telemetry": {
                                "cpu_usage": cpu,
                                "network_latency": 25.0,
                                "active_connections": 120.0,
                                "memory_usage": 40.0,
                            },
                            "external_goal": "VIABILITY",
                        },
                    )
                    self.assertEqual(resp["pid"], worker_pid)
                    self.assertEqual(resp["requests_served"], idx + 1)
                    self.assertNotIn("DATABASE_URL", resp["env_keys_seen"])
                    if cpu > 85.0:
                        self.assertEqual(resp["anchor"], "CRITICAL_STRESS")
                        self.assertEqual(resp["action"], "SHED_LIGHT_LOAD")
                    else:
                        self.assertEqual(resp["anchor"], "NOMINAL_ACTIVE")
                        self.assertEqual(resp["action"], "MAINTAIN_STEADY_STATE")
                    wer = resp["worker_execution_record"]
                    self.assertEqual(wer["module_id"], "arkhe-learning")
                    self.assertIsNone(wer["confidence_bps"])
                    self.assertEqual(len(wer["input_digest"]), 64)
                    self.assertEqual(len(wer["output_digest"]), 64)
                    self.assertEqual(len(wer["evidence_refs"]), 2)
            finally:
                supervisor.stop()
                os.environ.pop("DATABASE_URL", None)

    def test_supervisor_restarts_worker_after_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-restart-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=1024,
                startup_timeout_secs=10.0,
            )
            try:
                supervisor.start_worker()
                first_health = sidecar.query_sidecar(sock_path, {"op": "health"})
                first_pid = first_health["pid"]

                # Simula falha abrupta do processo worker.
                assert supervisor.process is not None
                supervisor.process.kill()
                supervisor.process.wait(timeout=3.0)

                restarted = supervisor.check_and_restart_if_needed()
                self.assertTrue(restarted)
                self.assertEqual(supervisor.restarts, 1)

                second_health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(second_health["status"], "ok")
                self.assertNotEqual(second_health["pid"], first_pid)
            finally:
                supervisor.stop()


if __name__ == "__main__":
    unittest.main()
