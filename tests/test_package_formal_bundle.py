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

    def test_verify_bundle_rejects_duplicate_keys_nfc_and_nan(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            out = packager.build_bundle(
                repo_root=REPO_ROOT,
                version="v2.0.0",
                out_dir=tmp,
                source_rev="0" * 40,
            )
            tarball = Path(out["tarball_path"])

            def _rewrite_tarball(
                dest: Path,
                *,
                manifest_mutator=None,
                vectors_mutator=None,
            ) -> None:
                members: dict[str, bytes] = {}
                with tarfile.open(tarball, "r:gz") as src:
                    for member in src.getmembers():
                        fobj = src.extractfile(member)
                        assert fobj is not None
                        members[member.name] = fobj.read()

                if vectors_mutator is not None:
                    orig_vectors = members["agi_kernel_vectors.json"]
                    new_vectors = vectors_mutator(orig_vectors)
                    self.assertNotEqual(new_vectors, orig_vectors)
                    members["agi_kernel_vectors.json"] = new_vectors
                    old_sha = packager._sha256_bytes(orig_vectors)
                    new_sha = packager._sha256_bytes(new_vectors)
                    members["manifest.json"] = members["manifest.json"].replace(
                        old_sha.encode("utf-8"), new_sha.encode("utf-8")
                    )

                if manifest_mutator is not None:
                    orig_manifest = members["manifest.json"]
                    new_manifest = manifest_mutator(orig_manifest)
                    self.assertNotEqual(new_manifest, orig_manifest)
                    members["manifest.json"] = new_manifest

                with tarfile.open(dest, "w:gz") as dst:
                    for name, payload in sorted(members.items()):
                        info = tarfile.TarInfo(name=name)
                        info.size = len(payload)
                        dst.addfile(info, packager.io.BytesIO(payload))

            # 1. Duplicate exact key in manifest.json
            dup_manifest = tmp / "dup_manifest.tar.gz"
            _rewrite_tarball(
                dup_manifest,
                manifest_mutator=lambda b: b.replace(
                    b'"abi_version": 2,',
                    b'"abi_version": 2,\n  "abi_version": 2,',
                    1,
                ),
            )
            with self.assertRaisesRegex(ValueError, "duplicada"):
                packager.verify_bundle(dup_manifest)

            # 2. Unicode NFC key collision in manifest.json
            nfc_manifest = tmp / "nfc_manifest.tar.gz"
            _rewrite_tarball(
                nfc_manifest,
                manifest_mutator=lambda b: b.replace(
                    b'"abi_version": 2,',
                    b'"abi_version": 2,\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
                    1,
                ),
            )
            with self.assertRaisesRegex(ValueError, "NFC"):
                packager.verify_bundle(nfc_manifest)

            # 3. Non-standard NaN constant in manifest.json
            nan_manifest = tmp / "nan_manifest.tar.gz"
            _rewrite_tarball(
                nan_manifest,
                manifest_mutator=lambda b: b.replace(
                    b'"abi_version": 2,',
                    b'"abi_version": 2,\n  "drift_score": NaN,',
                    1,
                ),
            )
            with self.assertRaisesRegex(ValueError, "constante JSON"):
                packager.verify_bundle(nan_manifest)

            # 4. Duplicate key, NFC collision, and NaN in agi_kernel_vectors.json (with valid SHA-256)
            for label, replacement, pattern in (
                (
                    "dup_vectors",
                    b'"schema_version": "arkhe-agi-kernel-vectors-v1",\n  "schema_version": "arkhe-agi-kernel-vectors-v1",',
                    "duplicada",
                ),
                (
                    "nfc_vectors",
                    b'"schema_version": "arkhe-agi-kernel-vectors-v1",\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
                    "NFC",
                ),
                (
                    "nan_vectors",
                    b'"schema_version": "arkhe-agi-kernel-vectors-v1",\n  "bad_float": NaN,',
                    "constante JSON",
                ),
            ):
                bad_vec_tarball = tmp / f"{label}.tar.gz"
                _rewrite_tarball(
                    bad_vec_tarball,
                    vectors_mutator=lambda b, repl=replacement: b.replace(
                        b'"schema_version": "arkhe-agi-kernel-vectors-v1",',
                        repl,
                        1,
                    ),
                )
                with self.assertRaisesRegex(ValueError, pattern):
                    packager.verify_bundle(bad_vec_tarball)


if __name__ == "__main__":
    unittest.main()
