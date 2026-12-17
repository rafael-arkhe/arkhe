"""Unit and integration tests for `.github/actions/cargo-affected-changes/cargo_affected_changes.py`."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = (
    REPO_ROOT / ".github" / "actions" / "cargo-affected-changes" / "cargo_affected_changes.py"
)


def _load_module():
    spec = importlib.util.spec_from_file_location("cargo_affected_changes", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["cargo_affected_changes"] = module
    spec.loader.exec_module(module)
    return module


cac = _load_module()


class TestCargoAffectedChangesSynthetic(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tmpdir.name)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def _write(self, rel: str, content: str) -> None:
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def test_transitive_workspace_and_target_dependencies(self) -> None:
        self._write(
            "Cargo.toml",
            """
[workspace]
members = ["crates/app", "crates/mid", "crates/leaf", "crates/ws-dep", "crates/unused"]

[workspace.dependencies]
ws-dep = { path = "crates/ws-dep" }
""",
        )
        self._write(
            "crates/app/Cargo.toml",
            """
[package]
name = "app"
version = "0.1.0"

[dependencies]
mid = { path = "../mid" }

[target.'cfg(not(target_arch = "wasm32"))'.dependencies]
ws-dep = { workspace = true }
""",
        )
        self._write(
            "crates/mid/Cargo.toml",
            """
[package]
name = "mid"
version = "0.1.0"

[dev-dependencies]
leaf = { path = "../leaf" }
""",
        )
        self._write(
            "crates/leaf/Cargo.toml",
            """
[package]
name = "leaf"
version = "0.1.0"
""",
        )
        self._write(
            "crates/ws-dep/Cargo.toml",
            """
[package]
name = "ws-dep"
version = "0.1.0"
""",
        )
        self._write(
            "crates/unused/Cargo.toml",
            """
[package]
name = "unused"
version = "0.1.0"
""",
        )

        watched = cac.resolve_cargo_watched_paths(self.root, ["crates/app/Cargo.toml"])
        self.assertIn("Cargo.toml", watched)
        self.assertIn("Cargo.lock", watched)
        self.assertIn("crates/app/**", watched)
        self.assertIn("crates/mid/**", watched)
        self.assertIn("crates/leaf/**", watched)
        self.assertIn("crates/ws-dep/**", watched)
        self.assertNotIn("crates/unused/**", watched)

        hit = cac.detect_changes(
            self.root,
            ["crates/app/Cargo.toml"],
            ["golden/**"],
            changed_files=["crates/leaf/src/lib.rs"],
        )
        self.assertTrue(hit.affected)
        self.assertEqual(hit.matched_files, ["crates/leaf/src/lib.rs"])

        miss = cac.detect_changes(
            self.root,
            ["crates/app/Cargo.toml"],
            ["golden/**"],
            changed_files=["crates/unused/src/lib.rs", "docs/README.md"],
        )
        self.assertFalse(miss.affected)
        self.assertEqual(miss.reason, "no-matches")

    def test_workspace_dot_member_pattern(self) -> None:
        self._write(
            "verifier-workspace/Cargo.toml",
            """
[workspace]
members = [".", "./"]

[package]
name = "verifier"
version = "0.1.0"

[dependencies]
dep = { path = "../crates/dep" }
""",
        )
        self._write(
            "crates/dep/Cargo.toml",
            """
[package]
name = "dep"
version = "0.1.0"
""",
        )
        watched = cac.resolve_cargo_watched_paths(self.root, ["verifier-workspace/Cargo.toml"])
        self.assertIn("verifier-workspace/**", watched)
        self.assertIn("crates/dep/**", watched)

    def test_circular_dev_dependencies_terminate(self) -> None:
        self._write(
            "crates/a/Cargo.toml",
            """
[package]
name = "a"
version = "0.1.0"

[dependencies]
b = { path = "../b" }
""",
        )
        self._write(
            "crates/b/Cargo.toml",
            """
[package]
name = "b"
version = "0.1.0"

[dev-dependencies]
a = { path = "../a" }
""",
        )
        watched = cac.resolve_cargo_watched_paths(self.root, ["crates/a/Cargo.toml"])
        self.assertEqual(watched, ["crates/a/**", "crates/b/**"])

    def test_workspace_dot_member_and_transitive_patch_override(self) -> None:
        self._write(
            "standalone/Cargo.toml",
            """
[workspace]
members = ["."]

[package]
name = "standalone"
version = "0.1.0"

[dependencies]
remote-crate = { git = "https://example.com/repo.git", rev = "0123456789abcdef0123456789abcdef01234567" }

[patch."https://example.com/local"]
patched-local = { path = "../crates/patched-local" }
""",
        )
        self._write(
            "crates/patched-local/Cargo.toml",
            """
[package]
name = "patched-local"
version = "0.1.0"

[dev-dependencies]
leaf = { path = "../leaf" }
""",
        )
        self._write(
            "crates/leaf/Cargo.toml",
            """
[package]
name = "leaf"
version = "0.1.0"
""",
        )

        watched = cac.resolve_cargo_watched_paths(self.root, ["standalone/Cargo.toml"])
        self.assertIn("standalone/**", watched)
        self.assertIn("standalone/Cargo.toml", watched)
        self.assertIn("standalone/Cargo.lock", watched)
        self.assertIn("crates/patched-local/**", watched)
        self.assertIn("crates/leaf/**", watched)

    def test_workspace_self_member_dot_patterns(self) -> None:
        self._write(
            "isolated/Cargo.toml",
            """
[workspace]
members = [".", "./", "./.", ""]
exclude = ["./ignored"]
resolver = "2"

[package]
name = "isolated-app"
version = "0.1.0"

[dependencies]
dep = { path = "../crates/dep" }
""",
        )
        self._write(
            "crates/dep/Cargo.toml",
            """
[package]
name = "dep"
version = "0.1.0"
""",
        )
        watched = cac.resolve_cargo_watched_paths(self.root, ["isolated/Cargo.toml"])
        self.assertIn("isolated/**", watched)
        self.assertIn("crates/dep/**", watched)

    def test_patch_path_overrides_watched_for_remote_deps(self) -> None:
        self._write(
            "release/Cargo.toml",
            """
[package]
name = "release"
version = "0.1.0"

[workspace]
resolver = "2"

[dependencies]
remote-crate = { git = "https://example.com/repo.git", rev = "0123456789abcdef" }

[patch."https://example.com/other"]
patched-local = { path = "../crates/patched-local" }
""",
        )
        self._write(
            "crates/patched-local/Cargo.toml",
            """
[package]
name = "patched-local"
version = "0.1.0"

[dev-dependencies]
leaf = { path = "../leaf" }
""",
        )
        self._write(
            "crates/leaf/Cargo.toml",
            """
[package]
name = "leaf"
version = "0.1.0"
""",
        )
        res = cac.detect_changes(
            self.root,
            ["release/Cargo.toml"],
            [],
            changed_files=["crates/leaf/src/lib.rs"],
        )
        self.assertTrue(res.affected)
        self.assertEqual(res.matched_files, ["crates/leaf/src/lib.rs"])

    def test_fail_open_events_and_invalid_base_sha(self) -> None:
        self._write(
            "crates/a/Cargo.toml",
            """
[package]
name = "a"
version = "0.1.0"
""",
        )
        for event in ("workflow_dispatch", "schedule", "workflow_call"):
            res = cac.detect_changes(
                self.root,
                ["crates/a/Cargo.toml"],
                [],
                event_name=event,
            )
            self.assertTrue(res.affected)
            self.assertEqual(res.reason, f"event:{event}")

        tag_res = cac.detect_changes(
            self.root,
            ["crates/a/Cargo.toml"],
            [],
            event_name="push",
            github_ref="refs/tags/v1.0.0",
        )
        self.assertTrue(tag_res.affected)
        self.assertEqual(tag_res.reason, "event:tag-push")

        zero_sha_res = cac.detect_changes(
            self.root,
            ["crates/a/Cargo.toml"],
            [],
            event_name="push",
            base_ref="0" * 40,
        )
        self.assertTrue(zero_sha_res.affected)
        self.assertEqual(zero_sha_res.reason, "fallback:empty-or-zero-base-sha")

        bad_sha_res = cac.detect_changes(
            self.root,
            ["crates/a/Cargo.toml"],
            [],
            event_name="pull_request",
            base_ref="deadbeef" * 5,
            head_ref="HEAD",
        )
        self.assertTrue(bad_sha_res.affected)
        self.assertEqual(bad_sha_res.reason, "fallback:diff-base-unavailable")

    def test_glob_matching_variants(self) -> None:
        self.assertTrue(cac.glob_match("golden/vectors.json", "golden/**"))
        self.assertTrue(cac.glob_match("golden/sub/dir/v1.json", "golden/**"))
        self.assertFalse(cac.glob_match("golden_other/v1.json", "golden/**"))
        self.assertTrue(cac.glob_match("scripts/e02_verify.mjs", "scripts/e02_*.mjs"))
        self.assertFalse(cac.glob_match("scripts/sub/e02_verify.mjs", "scripts/e02_*.mjs"))
        self.assertTrue(cac.glob_match("uv.lock", "uv.lock"))
        self.assertFalse(cac.glob_match("sub/uv.lock", "uv.lock"))

    def test_git_diff_integration(self) -> None:
        self._write(
            "crates/a/Cargo.toml",
            '[package]\nname = "a"\nversion = "0.1.0"\n',
        )
        self._write("README.md", "hello\n")
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        subprocess.run(
            ["git", "config", "user.email", "test@example.com"], cwd=self.root, check=True
        )
        subprocess.run(["git", "config", "user.name", "Test"], cwd=self.root, check=True)
        subprocess.run(["git", "add", "."], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=self.root, check=True)
        base_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=self.root, text=True
        ).strip()

        self._write("README.md", "docs only\n")
        subprocess.run(["git", "add", "README.md"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "docs"], cwd=self.root, check=True)

        docs_res = cac.detect_changes(
            self.root,
            ["crates/a/Cargo.toml"],
            [],
            event_name="pull_request",
            base_ref=base_sha,
            head_ref="HEAD",
        )
        self.assertFalse(docs_res.affected)

        self._write("crates/a/src/lib.rs", "pub fn x() {}\n")
        subprocess.run(["git", "add", "crates/a/src/lib.rs"], cwd=self.root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "crate"], cwd=self.root, check=True)

        crate_res = cac.detect_changes(
            self.root,
            ["crates/a/Cargo.toml"],
            [],
            event_name="pull_request",
            base_ref=base_sha,
            head_ref="HEAD",
        )
        self.assertTrue(crate_res.affected)
        self.assertIn("crates/a/src/lib.rs", crate_res.matched_files)

    def test_workspace_dot_and_relative_member_patterns(self) -> None:
        self._write(
            "verifier-workspace/Cargo.toml",
            """
[workspace]
members = [".", "./sub/*"]

[package]
name = "verifier"
version = "0.1.0"

[dependencies]
dep = { path = "../crates/dep" }
""",
        )
        self._write(
            "verifier-workspace/sub/helper/Cargo.toml",
            """
[package]
name = "helper"
version = "0.1.0"
""",
        )
        self._write(
            "crates/dep/Cargo.toml",
            """
[package]
name = "dep"
version = "0.1.0"
""",
        )

        watched = cac.resolve_cargo_watched_paths(self.root, ["verifier-workspace/Cargo.toml"])
        self.assertIn("verifier-workspace/**", watched)
        self.assertIn("verifier-workspace/sub/helper/**", watched)
        self.assertIn("crates/dep/**", watched)

    def test_workspace_self_member_dot_pattern(self) -> None:
        self._write(
            "verifier/Cargo.toml",
            """
[workspace]
members = [".", "./"]

[package]
name = "verifier"
version = "0.1.0"

[dependencies]
dep = { path = "../crates/dep" }
""",
        )
        self._write(
            "crates/dep/Cargo.toml",
            """
[package]
name = "dep"
version = "0.1.0"
""",
        )

        watched = cac.resolve_cargo_watched_paths(self.root, ["verifier/Cargo.toml"])
        self.assertIn("verifier/**", watched)
        self.assertIn("crates/dep/**", watched)


class TestArkheRepoManifests(unittest.TestCase):
    def test_arkhe_ui_ci_includes_pqc_core(self) -> None:
        res = cac.detect_changes(
            REPO_ROOT,
            [
                "safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml",
                "arkhe-ui/src-tauri/Cargo.toml",
            ],
            [
                "arkhe-ui/**",
                "toolchain-manifest.json",
                ".github/workflows/arkhe-ui-ci.yml",
            ],
            changed_files=["safe-core-monorepo/crates/arkhe-pqc-core/src/lib.rs"],
        )
        self.assertTrue(res.affected)
        self.assertEqual(res.matched_files, ["safe-core-monorepo/crates/arkhe-pqc-core/src/lib.rs"])

    def test_workspace_dot_member_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ws_dir = root / "isolated-ws"
            ws_dir.mkdir(parents=True)
            (ws_dir / "Cargo.toml").write_text(
                """
[workspace]
members = ["."]

[package]
name = "isolated-pkg"
version = "0.1.0"

[dependencies]
dep = { path = "../dep" }
""",
                encoding="utf-8",
            )
            dep_dir = root / "dep"
            dep_dir.mkdir(parents=True)
            (dep_dir / "Cargo.toml").write_text(
                '[package]\nname = "dep"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )

            watched = cac.resolve_cargo_watched_paths(root, ["isolated-ws/Cargo.toml"])
            self.assertIn("isolated-ws/**", watched)
            self.assertIn("dep/**", watched)

    def test_build_verify_wasm_includes_transitive_pqc_core_and_mmr(self) -> None:
        for changed in (
            "safe-core-monorepo/crates/arkhe-pqc-core/src/lib.rs",
            "safe-core-monorepo/crates/arkhe-mmr/src/lib.rs",
        ):
            res = cac.detect_changes(
                REPO_ROOT,
                [
                    "verification/arkhe-proof-release/Cargo.toml",
                    "verification/arkhe-proof-release/loader/Cargo.toml",
                ],
                [
                    "verification/arkhe-proof-release/**",
                    ".github/workflows/build-verify-wasm.yml",
                ],
                changed_files=[changed],
            )
            self.assertTrue(res.affected, f"Expected {changed} to trigger build-verify-wasm")

    def test_docs_only_skips_both_arkhe_workflows(self) -> None:
        res = cac.detect_changes(
            REPO_ROOT,
            [
                "verification/arkhe-proof-release/Cargo.toml",
                "verification/arkhe-proof-release/loader/Cargo.toml",
            ],
            [
                "verification/arkhe-proof-release/**",
                ".github/workflows/build-verify-wasm.yml",
            ],
            changed_files=["docs/README.md"],
        )
        self.assertFalse(res.affected)

    def test_workspace_dot_member_and_verifier_workspace(self) -> None:
        res = cac.detect_changes(
            REPO_ROOT,
            [
                "safe-core-monorepo/crates/arkhe-verify-wasm/Cargo.toml",
                "arkhe-ui/src-tauri/Cargo.toml",
            ],
            [
                "arkhe-ui/**",
                "toolchain-manifest.json",
                ".github/workflows/arkhe-ui-ci.yml",
            ],
            changed_files=["i18n/README.md"],
        )
        self.assertFalse(res.affected)
        self.assertIn("Cargo.toml", res.watched_paths)
        self.assertIn("safe-core-monorepo/crates/arkhe-verify-wasm/**", res.watched_paths)
        self.assertIn("safe-core-monorepo/crates/arkhe-pqc-core/**", res.watched_paths)


if __name__ == "__main__":
    unittest.main()
