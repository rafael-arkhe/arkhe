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
            "XLA_FLAGS": "--xla_cpu_multi_thread_eigen=false intra_op_parallelism_threads=1",
            "OMP_NUM_THREADS": "2",
        }
        clean = sidecar.sanitize_environment(dirty)
        self.assertNotIn("DATABASE_URL", clean)
        self.assertNotIn("ARKHE_SIGNING_KEY", clean)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", clean)
        self.assertNotIn("HOME", clean)
        self.assertEqual(clean["PYTHONPATH"], "/app/arkhe/arkhe-rsi-jax")
        self.assertEqual(clean["ARKHE_SIDECAR_MAX_MEMORY_MB"], "512")
        self.assertEqual(
            clean["XLA_FLAGS"],
            "--xla_cpu_multi_thread_eigen=false intra_op_parallelism_threads=1",
        )
        self.assertEqual(clean["OMP_NUM_THREADS"], "2")

        minimal = sidecar.sanitize_environment({})
        self.assertEqual(minimal["OMP_NUM_THREADS"], sidecar.DEFAULT_OMP_NUM_THREADS)
        self.assertNotIn("XLA_FLAGS", minimal)

    def test_apply_resource_limits_enforces_jax_memory_floor(self) -> None:
        self.assertEqual(sidecar.DEFAULT_MAX_MEMORY_MB, 4096)

        fake_resource = mock.MagicMock()
        fake_resource.RLIMIT_AS = 9
        fake_resource.RLIM_INFINITY = -1
        fake_resource.getrlimit.return_value = (-1, -1)

        with (
            mock.patch.object(sidecar, "_JAX_AVAILABLE", True),
            mock.patch.object(sidecar, "resource", fake_resource),
        ):
            limit_bytes = sidecar.apply_resource_limits(max_memory_mb=1024)
            expected = 4096 * 1024 * 1024
            self.assertEqual(limit_bytes, expected)
            fake_resource.setrlimit.assert_called_once_with(
                fake_resource.RLIMIT_AS, (expected, expected)
            )

            fake_resource.setrlimit.reset_mock()
            higher_bytes = sidecar.apply_resource_limits(max_memory_mb=8192)
            expected_higher = 8192 * 1024 * 1024
            self.assertEqual(higher_bytes, expected_higher)
            fake_resource.setrlimit.assert_called_once_with(
                fake_resource.RLIMIT_AS, (expected_higher, expected_higher)
            )

        fake_resource.setrlimit.reset_mock()
        with (
            mock.patch.object(sidecar, "_JAX_AVAILABLE", False),
            mock.patch.object(sidecar, "resource", fake_resource),
        ):
            non_jax_bytes = sidecar.apply_resource_limits(max_memory_mb=512)
            expected_non_jax = 512 * 1024 * 1024
            self.assertEqual(non_jax_bytes, expected_non_jax)
            fake_resource.setrlimit.assert_called_once_with(
                fake_resource.RLIMIT_AS, (expected_non_jax, expected_non_jax)
            )

    def test_sidecar_serves_multiple_consecutive_proposals_without_reloading_python(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="arkhe-sidecar-test-") as tmpdir,
            mock.patch.dict(
                os.environ,
                {
                    "DATABASE_URL": "postgres://should-never-leak@localhost/db",
                    "XLA_FLAGS": "--xla_cpu_multi_thread_eigen=false intra_op_parallelism_threads=1",
                    "OMP_NUM_THREADS": "2",
                },
            ),
        ):
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
                startup_timeout_secs=10.0,
            )
            try:
                supervisor.start_worker()
                health = sidecar.query_sidecar(sock_path, {"op": "health"})
                self.assertEqual(health["status"], "ok")
                self.assertTrue(health["jax_warm"])
                self.assertNotIn("DATABASE_URL", health["env_keys_seen"])
                self.assertIn("XLA_FLAGS", health["env_keys_seen"])
                self.assertIn("OMP_NUM_THREADS", health["env_keys_seen"])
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

    def test_supervisor_restarts_worker_after_crash(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-sidecar-restart-") as tmpdir:
            sock_path = Path(tmpdir) / "sidecar.sock"
            supervisor = sidecar.SidecarSupervisor(
                sock_path,
                max_memory_mb=4096,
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
