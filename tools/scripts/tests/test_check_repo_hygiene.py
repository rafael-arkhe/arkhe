#!/usr/bin/env python3
"""Unit tests for tools/scripts/check_repo_hygiene.py."""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
