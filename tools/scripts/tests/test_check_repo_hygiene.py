#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_repo_hygiene as hygiene  # noqa: E402


def _init_git_repo(root: Path) -> None:
    subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
    subprocess.run(
        ["git", "-C", str(root), "config", "user.email", "test@example.invalid"], check=True
    )
    subprocess.run(["git", "-C", str(root), "config", "user.name", "Test"], check=True)


def _git_add(root: Path, *rel_paths: str) -> None:
    subprocess.run(["git", "-C", str(root), "add", *rel_paths], check=True)


class TestCheckRepoHygiene(unittest.TestCase):
    def test_clean_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / "README.md").write_text("# Arkhe\n", encoding="utf-8")
            pkg = root / "pkg"
            pkg.mkdir()
            (pkg / "__init__.py").write_text("", encoding="utf-8")
            _git_add(root, "README.md", "pkg/__init__.py")

            rc = hygiene.main(["--root", str(root)])
            self.assertEqual(rc, 0)

    def test_zero_byte_file_fails_unless_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / "empty_placeholder.py").write_text("", encoding="utf-8")
            _git_add(root, "empty_placeholder.py")

            rc_fail = hygiene.main(["--root", str(root)])
            self.assertEqual(rc_fail, 1)

            allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
            allowlist.parent.mkdir(parents=True)
            allowlist.write_text("zero-byte:empty_placeholder.py\n", encoding="utf-8")

            rc_pass = hygiene.main(["--root", str(root)])
            self.assertEqual(rc_pass, 0)

    def test_forbidden_directories_fail_unless_allowlisted(self) -> None:
        for forbidden in ("output", "aegis-main", "vendor", "arkhe-agi-p2p"):
            with self.subTest(forbidden=forbidden):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _init_git_repo(root)
                    target = root / forbidden / "artifact.txt"
                    target.parent.mkdir(parents=True)
                    target.write_text("snapshot\n", encoding="utf-8")
                    _git_add(root, f"{forbidden}/artifact.txt")

                    rc_fail = hygiene.main(["--root", str(root)])
                    self.assertEqual(rc_fail, 1)

                    allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                    allowlist.parent.mkdir(parents=True)
                    allowlist.write_text(
                        f"forbidden-dir:{forbidden}/artifact.txt\n", encoding="utf-8"
                    )

                    rc_pass = hygiene.main(["--root", str(root)])
                    self.assertEqual(rc_pass, 0)

    def test_invalid_gitmodules_urls_fail(self) -> None:
        bad_urls = [
            "https://github.com/example/lib.git",
            "https://example.com/org/repo.git",
            "https://example/lib.git",
            "git@github.com:example/lib.git",
            "",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _init_git_repo(root)
                    (root / ".gitmodules").write_text(
                        f'[submodule "external/lib"]\n\tpath = external/lib\n\turl = {url}\n',
                        encoding="utf-8",
                    )
                    _git_add(root, ".gitmodules")

                    rc = hygiene.main(["--root", str(root)])
                    self.assertEqual(rc, 1)

    def test_valid_gitmodules_url_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            (root / ".gitmodules").write_text(
                '[submodule "quadratic-agi"]\n'
                "\tpath = quadratic-agi\n"
                "\turl = https://github.com/rafael-arkhe/quadratic-agi.git\n",
                encoding="utf-8",
            )
            _git_add(root, ".gitmodules")

            rc = hygiene.main(["--root", str(root)])
            self.assertEqual(rc, 0)

    def test_ast_guard_blocks_unsafe_pickle_calls(self) -> None:
        unsafe_cases = [
            ("pickle_load", "import pickle\npickle.load(open('x.pkl', 'rb'))\n", "pickle.load"),
            ("pickle_loads", "import pickle\npickle.loads(b'data')\n", "pickle.loads"),
            (
                "pickle_alias",
                "import pickle as pkl\npkl.load(open('x.pkl', 'rb'))\n",
                "pickle.load",
            ),
            (
                "from_pickle_import",
                "from pickle import loads as ploads\nploads(b'data')\n",
                "pickle.loads",
            ),
            ("joblib_load", "import joblib\njoblib.load('model.joblib')\n", "joblib.load"),
            (
                "allow_pickle_true",
                "import numpy as np\nnp.load('weights.npy', allow_pickle=True)\n",
                "allow_pickle=True",
            ),
            ("torch_load", "import torch\ntorch.load('model.pt')\n", "torch.load"),
            (
                "torch_load_weights_only",
                "import torch\ntorch.load('model.pt', map_location='cpu', weights_only=True)\n",
                "torch.load",
            ),
        ]
        for case_name, source, expected_rule in unsafe_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _init_git_repo(root)
                rel = f"src/{case_name}.py"
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")
                _git_add(root, rel)

                violations = hygiene.find_unsafe_pickle_calls(root, [rel])
                self.assertTrue(
                    any(v[0] == rel and v[2] == expected_rule for v in violations),
                    f"expected {expected_rule} violation for {case_name}, got {violations}",
                )
                self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"unsafe-pickle:{rel}\n", encoding="utf-8")
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            safe_rel = "src/safe_loader.py"
            safe_target = root / safe_rel
            safe_target.parent.mkdir(parents=True, exist_ok=True)
            safe_target.write_text(
                "import json\n"
                "import numpy as np\n"
                "DOC = 'pickle.load and torch.load are forbidden outside allowlist'\n"
                "def load_safe(path: str):\n"
                "    _ = json.loads('{}')\n"
                "    return np.load(path, allow_pickle=False)\n",
                encoding="utf-8",
            )
            _git_add(root, safe_rel)
            self.assertEqual(hygiene.find_unsafe_pickle_calls(root, [safe_rel]), [])
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_dockerfile_nonroot_guard_blocks_root_or_missing_user(self) -> None:
        bad_cases = [
            (
                "missing_user",
                "services/missing_user/Dockerfile",
                'FROM python:3.11-slim\nWORKDIR /app\nCMD ["python", "app.py"]\n',
            ),
            (
                "root_user",
                "services/root_user/Dockerfile.worker",
                'FROM python:3.11-slim\nUSER root\nCMD ["python", "app.py"]\n',
            ),
            (
                "uid_zero",
                "services/uid_zero/worker.Dockerfile",
                'FROM python:3.11-slim\nUSER 0:0\nCMD ["python", "app.py"]\n',
            ),
            (
                "multistage_lost_user",
                "services/multistage_lost_user/Dockerfile",
                "FROM python:3.11-slim AS builder\nUSER 10001:10001\n"
                "FROM python:3.11-slim\nCOPY --from=builder /app /app\n",
            ),
        ]
        for case_name, rel, content in bad_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _init_git_repo(root)
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                _git_add(root, rel)

                violations = hygiene.find_unhardened_dockerfiles(root, [rel])
                self.assertEqual(len(violations), 1, f"expected violation for {case_name}")
                self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"dockerfile-nonroot:{rel}\n", encoding="utf-8")
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

        good_cases = [
            (
                "numeric_uid_gid",
                "services/hardened/Dockerfile",
                'FROM python:3.11-slim\nWORKDIR /app\nUSER 10001:10001\nCMD ["python", "app.py"]\n',
            ),
            (
                "named_nonroot_user",
                "services/named/app.Dockerfile",
                'FROM python:3.12-slim\nUSER appuser\nCMD ["python", "app.py"]\n',
            ),
        ]
        for case_name, rel, content in good_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _init_git_repo(root)
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                _git_add(root, rel)
                self.assertEqual(hygiene.find_unhardened_dockerfiles(root, [rel]), [])
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_manifold8_simulators_consolidated_dockerfile_contract(self) -> None:
        sim_dir = hygiene.ROOT / "arkhe-monorepo" / "manifold-8" / "simulators"
        for legacy in ("Dockerfile.glass5d", "Dockerfile.roquo", "Dockerfile.sqc"):
            self.assertFalse(
                (sim_dir / legacy).exists(),
                f"Legacy simulator Dockerfile must be removed after consolidation: {legacy}",
            )

        consolidated = sim_dir / "Dockerfile"
        self.assertTrue(consolidated.is_file(), "Consolidated simulators/Dockerfile must exist")
        df_text = consolidated.read_text(encoding="utf-8")
        stages = hygiene._split_dockerfile_stages(df_text)
        self.assertTrue(stages, "simulators/Dockerfile must define a FROM stage")
        final_stage = stages[-1]
        self.assertTrue(
            any(line.upper().startswith("ARG SIMULATOR_SCRIPT") for line in final_stage),
            "simulators/Dockerfile must parameterize the simulator via ARG SIMULATOR_SCRIPT",
        )
        self.assertTrue(
            hygiene._is_nonroot_user(hygiene._final_stage_user(final_stage)),
            "simulators/Dockerfile must run as a non-root USER",
        )
        self.assertTrue(
            any(line.upper().startswith("HEALTHCHECK ") for line in final_stage),
            "simulators/Dockerfile must define a HEALTHCHECK instruction",
        )

        compose_path = (
            hygiene.ROOT / "arkhe-monorepo" / "manifold-8" / "docker-compose.integrated.yml"
        )
        compose_text = compose_path.read_text(encoding="utf-8")
        for legacy in ("Dockerfile.glass5d", "Dockerfile.roquo", "Dockerfile.sqc"):
            self.assertNotIn(
                legacy,
                compose_text,
                f"docker-compose.integrated.yml must not reference removed {legacy}",
            )
        for script_name in ("roquo_sim.py", "glass5d_sim.py", "sqc_sim.py"):
            self.assertIn(
                f"SIMULATOR_SCRIPT: {script_name}",
                compose_text,
                f"docker-compose.integrated.yml must pass SIMULATOR_SCRIPT: {script_name}",
            )

    def test_bi_dashboard_hygiene_rejects_synthetic_generators_and_empty_grafana(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            bad_random = root / "dashboards" / "operator_dashboard.py"
            bad_random.parent.mkdir(parents=True, exist_ok=True)
            bad_random.write_text(
                "import random\nvals = [random.random() for _ in range(10)]\n",
                encoding="utf-8",
            )
            _git_add(root, "dashboards/operator_dashboard.py")

            bad_hash = root / "bloco_470" / "dashboard" / "dashboard_bls.py"
            bad_hash.parent.mkdir(parents=True, exist_ok=True)
            bad_hash.write_text(
                "vals = [hash(str(i)) % 5 for i in range(10)]\n",
                encoding="utf-8",
            )
            _git_add(root, "bloco_470/dashboard/dashboard_bls.py")

            empty_grafana = root / "manifold-8" / "grafana" / "dashboards" / "empty.json"
            empty_grafana.parent.mkdir(parents=True, exist_ok=True)
            empty_grafana.write_text('{"panels": []}\n', encoding="utf-8")
            _git_add(root, "manifold-8/grafana/dashboards/empty.json")

            wrapped_grafana = root / "manifold-8" / "grafana" / "dashboards" / "wrapped.json"
            wrapped_grafana.write_text(
                '{"dashboard": {"panels": [{"id": 1, "targets": [{"expr": "up"}]}]}}\n',
                encoding="utf-8",
            )
            _git_add(root, "manifold-8/grafana/dashboards/wrapped.json")

            no_queries_grafana = root / "manifold-8" / "grafana" / "dashboards" / "no_queries.json"
            no_queries_grafana.write_text(
                '{"panels": [{"id": 1, "title": "Empty", "targets": []}]}\n',
                encoding="utf-8",
            )
            _git_add(root, "manifold-8/grafana/dashboards/no_queries.json")

            tracked = hygiene.list_tracked_files(root)
            violations = hygiene.find_bi_dashboard_hygiene_violations(root, tracked)
            violating_files = {rel for rel, _, _ in violations}
            self.assertEqual(
                violating_files,
                {
                    "dashboards/operator_dashboard.py",
                    "bloco_470/dashboard/dashboard_bls.py",
                    "manifold-8/grafana/dashboards/empty.json",
                    "manifold-8/grafana/dashboards/wrapped.json",
                    "manifold-8/grafana/dashboards/no_queries.json",
                },
            )
            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

    def test_bi_dashboard_hygiene_accepts_real_dashboard_and_valid_grafana(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)

            clean_dash = root / "lib" / "metrics_dashboard.py"
            clean_dash.parent.mkdir(parents=True, exist_ok=True)
            clean_dash.write_text(
                "def summarize(values: list[float]) -> float:\n    return sum(values)\n",
                encoding="utf-8",
            )
            _git_add(root, "lib/metrics_dashboard.py")

            valid_grafana = root / "ops" / "grafana" / "dashboards" / "service.json"
            valid_grafana.parent.mkdir(parents=True, exist_ok=True)
            valid_grafana.write_text(
                '{"title": "Service", "panels": [{"id": 1, "targets": [{"expr": "up"}]}]}\n',
                encoding="utf-8",
            )
            _git_add(root, "ops/grafana/dashboards/service.json")

            tracked = hygiene.list_tracked_files(root)
            self.assertEqual(hygiene.find_bi_dashboard_hygiene_violations(root, tracked), [])
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_removed_prototype_dashboards_and_empty_grafana_stay_absent(self) -> None:
        removed_paths = (
            "arkhe-monorepo/manifold-8/dashboard/app.py",
            "arkhe-monorepo/manifold-8/dashboard/Dockerfile.streamlit",
            "arkhe-monorepo/manifold-8/dashboard/requirements.txt",
            "arkhe-monorepo/manifold-8/grafana/dashboards/arkhe-manifold.json",
            "arkhe-monorepo/bloco_470/dashboard/operator_dashboard_v13.py",
            "arkhe-monorepo/bloco_470/dashboard/dashboard_bls_v15.py",
        )
        for rel in removed_paths:
            self.assertFalse(
                (hygiene.ROOT / rel).exists(),
                f"FAIL_CLOSED: prototype dashboard / empty Grafana artifact must remain deleted: {rel}",
            )

    def test_hygiene_blocks_unpinned_yfinance_backtests(self) -> None:
        bad_cases = [
            (
                "yf_download_alias",
                "arkhe-monorepo/exp_backtest.py",
                "import yfinance as yf\ndata = yf.download(['AAPL'], period='1y')\n",
                "unpinned yfinance.download",
            ),
            (
                "from_yfinance_download",
                "arkhe-monorepo/exp_from_yf.py",
                "from yfinance import download as dl\ndata = dl(['MSFT'])\n",
                "unpinned yfinance.download",
            ),
            (
                "cwd_relative_spec_positional",
                "arkhe-monorepo/exp_cwd_loader.py",
                "import importlib.util\n"
                'spec = importlib.util.spec_from_file_location("strat", "legacy_strategy.py")\n',
                "CWD-relative spec_from_file_location",
            ),
            (
                "cwd_relative_spec_keyword",
                "arkhe-monorepo/exp_cwd_kw.py",
                "from importlib.util import spec_from_file_location\n"
                'spec = spec_from_file_location("strat", location="legacy_strategy.py")\n',
                "CWD-relative spec_from_file_location",
            ),
        ]
        for case_name, rel, source, expected_substr in bad_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _init_git_repo(root)
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")
                _git_add(root, rel)

                violations = hygiene.find_unpinned_backtest_scripts(root, [rel])
                self.assertTrue(
                    any(v[0] == rel and expected_substr in v[2] for v in violations),
                    f"expected {expected_substr!r} violation for {case_name}, got {violations}",
                )
                self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"unpinned-backtest:{rel}\n", encoding="utf-8")
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            safe_root_rel = "arkhe-monorepo/safe_runner.py"
            safe_root = root / safe_root_rel
            safe_root.parent.mkdir(parents=True, exist_ok=True)
            safe_root.write_text(
                "import importlib.util\n"
                "from pathlib import Path\n"
                'SPEC = importlib.util.spec_from_file_location("m", Path(__file__).with_name("m.py"))\n',
                encoding="utf-8",
            )
            nested_rel = "arkhe-monorepo/packages/research/snapshot_fetch.py"
            nested = root / nested_rel
            nested.parent.mkdir(parents=True, exist_ok=True)
            nested.write_text(
                "import yfinance as yf\ndef fetch():\n    return yf.download(['AAPL'])\n",
                encoding="utf-8",
            )
            _git_add(root, safe_root_rel, nested_rel)
            self.assertEqual(
                hygiene.find_unpinned_backtest_scripts(root, [safe_root_rel, nested_rel]),
                [],
            )
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

        tracked = hygiene.list_tracked_files(hygiene.ROOT)
        _, _, _, _, unpinned_allow, _ = hygiene.load_allowlist(
            hygiene.ROOT / hygiene.DEFAULT_ALLOWLIST_FILE
        )
        self.assertEqual(unpinned_allow, frozenset())
        self.assertEqual(
            hygiene.find_unpinned_backtest_scripts(hygiene.ROOT, tracked, unpinned_allow),
            [],
        )

    def test_reproducibility_suites_wired_to_ci_workflows(self) -> None:
        root_py_workflow = (
            hygiene.ROOT / ".github" / "workflows" / "root-python-tests.yml"
        ).read_text(encoding="utf-8")
        job_match = re.search(
            r"(?ms)^  analytics-reproducibility-tests:\n(.*?)(?=^  [a-zA-Z0-9_-]+:|\Z)",
            root_py_workflow,
        )
        self.assertIsNotNone(
            job_match,
            "root-python-tests.yml must define the analytics-reproducibility-tests job",
        )
        assert job_match is not None
        job_body = job_match.group(1)
        for suite in (
            "tests/test_arkhe_core_reproducibility.py",
            "tests/test_arkhe_trader_reproducibility.py",
        ):
            self.assertIn(
                suite,
                job_body,
                f"analytics-reproducibility-tests job must execute {suite}",
            )

        monorepo_ci = (hygiene.ROOT / ".github" / "workflows" / "monorepo-ci.yml").read_text(
            encoding="utf-8"
        )
        root_python_case = re.search(
            r'(?ms)case "\$file" in\n((?:(?!\besac\b).)*?)\n\s+root_python=true\n\s+;;\n\s+esac',
            monorepo_ci,
        )
        self.assertIsNotNone(
            root_python_case,
            "monorepo-ci.yml must define the root_python path-filter case block",
        )
        assert root_python_case is not None
        case_patterns = root_python_case.group(1)
        for script_path in (
            "arkhe-monorepo/arkhe_core.py",
            "arkhe-monorepo/arkhe_v52.py",
        ):
            self.assertIn(
                script_path,
                case_patterns,
                f"monorepo-ci.yml root_python path filter must include {script_path}",
            )

    def test_go_mod_requires_sibling_go_sum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            mod_dir = root / "svc"
            mod_dir.mkdir()
            (mod_dir / "go.mod").write_text(
                "module example.invalid/svc\n\ngo 1.24\n", encoding="utf-8"
            )
            _git_add(root, "svc/go.mod")

            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

            (mod_dir / "go.sum").write_text("", encoding="utf-8")
            _git_add(root, "svc/go.sum")
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_go_mod_with_external_require_rejects_empty_go_sum(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            mod_dir = root / "svc"
            mod_dir.mkdir()
            (mod_dir / "go.mod").write_text(
                "module example.invalid/svc\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/sys v0.30.0\n)\n",
                encoding="utf-8",
            )
            (mod_dir / "go.sum").write_text("", encoding="utf-8")
            _git_add(root, "svc/go.mod", "svc/go.sum")

            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

            (mod_dir / "go.sum").write_text(
                "golang.org/x/sys v0.30.0 h1:abc=\n",
                encoding="utf-8",
            )
            _git_add(root, "svc/go.sum")
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_polyglot_lang_001_015_inventory_blocks_uninventoried_kt_and_stale_allowlist(
        self,
    ) -> None:
        self.assertEqual(len(hygiene.CANONICAL_LANGUAGE_INVENTORY), 15)
        self.assertTrue(
            hygiene.CANONICAL_LANGUAGE_EXTENSIONS.isdisjoint(
                hygiene.MONITORED_OUT_OF_INVENTORY_EXTENSIONS
            )
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            kt_file = root / "mobile" / "App.kt"
            kt_file.parent.mkdir(parents=True)
            kt_file.write_text("package mobile\n", encoding="utf-8")
            _git_add(root, "mobile/App.kt")

            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

            allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
            allowlist.parent.mkdir(parents=True)
            allowlist.write_text("lang-inventory:mobile/App.kt\n", encoding="utf-8")
            self.assertEqual(hygiene.main(["--root", str(root)]), 0)

            allowlist.write_text(
                "lang-inventory:mobile/App.kt\nlang-inventory:mobile/Deleted.kt\n",
                encoding="utf-8",
            )
            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

    def test_polyglot_inventory_rejects_kts_r_and_mli_extensions(self) -> None:
        self.assertNotIn(".kts", hygiene.CANONICAL_LANGUAGE_INVENTORY["LANG-015"][1])
        self.assertNotIn(".kts", hygiene.CANONICAL_LANGUAGE_EXTENSIONS)
        for ext in (".kts", ".r", ".R", ".mli"):
            self.assertIn(ext, hygiene.MONITORED_OUT_OF_INVENTORY_EXTENSIONS)

        rejected_cases = [
            ("kotlin_script", "gradle/build.gradle.kts", 'plugins { id("base") }\n'),
            ("r_lower", "analytics/model.r", "x <- c(1, 2, 3)\n"),
            ("r_upper", "analytics/model.R", "x <- c(1, 2, 3)\n"),
            ("ocaml_interface", "ocaml/types.mli", "val verify : string -> bool\n"),
        ]
        for case_name, rel, content in rejected_cases:
            with self.subTest(case=case_name), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _init_git_repo(root)
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")
                _git_add(root, rel)

                violations = hygiene.find_polyglot_inventory_drift([rel])
                self.assertEqual(len(violations), 1, f"expected drift violation for {rel}")
                self.assertEqual(violations[0][0], rel)
                self.assertEqual(hygiene.main(["--root", str(root)]), 1)

                allowlist = root / ".github" / "repo-hygiene-allowlist.txt"
                allowlist.parent.mkdir(parents=True, exist_ok=True)
                allowlist.write_text(f"lang-inventory:{rel}\n", encoding="utf-8")
                self.assertEqual(hygiene.main(["--root", str(root)]), 0)

    def test_polyglot_lang_001_015_ssot_parity_and_excluded_languages_fail_closed(
        self,
    ) -> None:
        expected_ssot: dict[str, str] = {
            "LANG-001": "Go",
            "LANG-002": "Rust",
            "LANG-003": "Python",
            "LANG-004": "Lean 4",
            "LANG-005": "C",
            "LANG-006": "C++",
            "LANG-007": "TypeScript",
            "LANG-008": "SQL",
            "LANG-009": "SystemVerilog",
            "LANG-010": "Solidity",
            "LANG-011": "Assembly",
            "LANG-012": "Nix",
            "LANG-013": "HCL",
            "LANG-014": "Bash",
            "LANG-015": "CUDA C++",
        }
        actual_ssot = {
            lang_id: lang_name
            for lang_id, (lang_name, _) in hygiene.CANONICAL_LANGUAGE_INVENTORY.items()
        }
        self.assertEqual(actual_ssot, expected_ssot)
        self.assertNotIn(".kts", hygiene.CANONICAL_LANGUAGE_EXTENSIONS)
        self.assertNotIn(".kts", hygiene.AUXILIARY_NON_BASELINE_EXTENSIONS)
        self.assertTrue(
            hygiene.CANONICAL_LANGUAGE_EXTENSIONS.isdisjoint(
                hygiene.AUXILIARY_NON_BASELINE_EXTENSIONS
            )
        )
        self.assertTrue(
            hygiene.AUXILIARY_NON_BASELINE_EXTENSIONS.isdisjoint(
                hygiene.MONITORED_OUT_OF_INVENTORY_EXTENSIONS
            )
        )

        excluded_extensions = (
            ".kts",
            ".kt",
            ".r",
            ".R",
            ".jl",
            ".java",
            ".hs",
            ".erl",
            ".ex",
            ".exs",
            ".ml",
            ".mli",
            ".scala",
        )
        for ext in excluded_extensions:
            with self.subTest(extension=ext):
                self.assertIn(ext, hygiene.MONITORED_OUT_OF_INVENTORY_EXTENSIONS)
                case_tag = "upper" if ext.isupper() else "lower"
                rel = f"drift/sample_{ext.lstrip('.').lower()}_{case_tag}{ext}"
                violations = hygiene.find_polyglot_inventory_drift([rel])
                self.assertEqual(len(violations), 1, f"expected fail-closed violation for {ext}")
                self.assertEqual(violations[0][0], rel)
                self.assertIn("FAIL_CLOSED", violations[0][1])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _init_git_repo(root)
            rel_paths: list[str] = []
            for idx, ext in enumerate(excluded_extensions):
                rel = f"drift/excluded_{idx}{ext}"
                target = root / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("// excluded language fixture\n", encoding="utf-8")
                rel_paths.append(rel)
            _git_add(root, *rel_paths)

            violations = hygiene.find_polyglot_inventory_drift(rel_paths)
            self.assertEqual({path for path, _ in violations}, set(rel_paths))
            self.assertEqual(hygiene.main(["--root", str(root)]), 1)

    def test_real_repository_passes(self) -> None:
        self.assertEqual(hygiene.main(["--root", str(hygiene.ROOT)]), 0)


if __name__ == "__main__":
    unittest.main()
