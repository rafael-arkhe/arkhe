"""Testes unitários para `tools/scripts/package_formal_bundle.py`."""

from __future__ import annotations

import importlib.util
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "tools" / "scripts" / "package_formal_bundle.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("package_formal_bundle", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


packager = _load_module()


class PackageFormalBundleTests(unittest.TestCase):
    def test_build_is_deterministic_and_passes_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            out1 = packager.build_bundle(
                repo_root=REPO_ROOT,
                version="v2.0.0",
                out_dir=Path(tmp1),
                source_rev="0" * 40,
            )
            out2 = packager.build_bundle(
                repo_root=REPO_ROOT,
                version="v2.0.0",
                out_dir=Path(tmp2),
                source_rev="0" * 40,
            )
            self.assertEqual(out1["tarball_sha256"], out2["tarball_sha256"])
            self.assertEqual(out1["manifest_sha256"], out2["manifest_sha256"])
            self.assertEqual(len(out1["vector_counts"]), 10)
            self.assertIn("validate_neural_cert", out1["vector_counts"])
            self.assertIn("AcalTau.lean", out1["files"])

            verified = packager.verify_bundle(
                Path(out1["tarball_path"]),
                expected_sha256=out1["tarball_sha256"],
            )
            self.assertEqual(verified["bundle_sha256"], out1["tarball_sha256"])
            self.assertIn("AcalTau.lean", verified["files"])

    def test_verify_fails_closed_on_sha256_mismatch_or_tampered_member(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out = packager.build_bundle(
                repo_root=REPO_ROOT,
                version="v2.0.0",
                out_dir=Path(tmpdir),
                source_rev="0" * 40,
            )
            tarball = Path(out["tarball_path"])
            with self.assertRaises(ValueError):
                packager.verify_bundle(tarball, expected_sha256="f" * 64)

            tampered = Path(tmpdir) / "tampered.tar.gz"
            with tarfile.open(tarball, "r:gz") as src, tarfile.open(tampered, "w:gz") as dst:
                for member in src.getmembers():
                    data = src.extractfile(member).read()
                    if member.name == "agi_params.json":
                        data = data.replace(b"25.0", b"99.0")
                        member.size = len(data)
                    dst.addfile(member, packager.io.BytesIO(data))

            with self.assertRaises(ValueError):
                packager.verify_bundle(tampered)


if __name__ == "__main__":
    unittest.main()
