"""Testes unitários para `tools/scripts/package_formal_bundle.py`."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from strict_json_f01 import StrictJsonError  # noqa: E402

SCRIPT_PATH = SCRIPTS_DIR / "package_formal_bundle.py"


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
        """Rejeita fail-closed chaves duplicadas, colisão NFC e NaN/Infinity no bundle (F0.1)."""

        def _inject_before_closing_brace(raw_json: str, fragment: str) -> str:
            idx = raw_json.rfind("}")
            self.assertNotEqual(idx, -1)
            return f"{raw_json[:idx]}, {fragment}{raw_json[idx:]}"

        def _rewrite_tarball(
            src_tarball: Path,
            dst_tarball: Path,
            replacements: dict[str, bytes],
        ) -> None:
            with (
                tarfile.open(src_tarball, "r:gz") as src,
                tarfile.open(dst_tarball, "w:gz") as dst,
            ):
                for member in src.getmembers():
                    extracted = src.extractfile(member)
                    assert extracted is not None
                    data = replacements.get(member.name, extracted.read())
                    member.size = len(data)
                    dst.addfile(member, packager.io.BytesIO(data))

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            out = packager.build_bundle(
                repo_root=REPO_ROOT,
                version="v2.0.0",
                out_dir=tmp,
                source_rev="0" * 40,
            )
            tarball = Path(out["tarball_path"])
            with tarfile.open(tarball, "r:gz") as tf:
                orig_manifest = tf.extractfile("manifest.json").read().decode("utf-8")
                orig_vectors = tf.extractfile("agi_kernel_vectors.json").read().decode("utf-8")

            manifest_cases = (
                ("duplicate_key", '"version": "v2.0.0"', "duplicada"),
                ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2', "NFC"),
                ("nan_constant", '"nan_probe": NaN', "constante JSON"),
                ("infinity_constant", '"inf_probe": Infinity', "constante JSON"),
                ("neg_infinity_constant", '"neg_inf_probe": -Infinity', "constante JSON"),
            )
            for case_name, fragment, pattern in manifest_cases:
                with self.subTest(target="manifest.json", case=case_name):
                    mutated_tar = tmp / f"manifest_{case_name}.tar.gz"
                    mutated_manifest = _inject_before_closing_brace(orig_manifest, fragment).encode(
                        "utf-8"
                    )
                    _rewrite_tarball(tarball, mutated_tar, {"manifest.json": mutated_manifest})
                    with self.assertRaisesRegex(StrictJsonError, pattern):
                        packager.verify_bundle(mutated_tar)

            vectors_cases = (
                ("duplicate_key", '"schema_version": "arkhe-agi-kernel-vectors-v1"', "duplicada"),
                ("nfc_collision", '"caf\\u00e9": 1, "cafe\\u0301": 2', "NFC"),
                ("nan_constant", '"nan_probe": NaN', "constante JSON"),
                ("infinity_constant", '"inf_probe": Infinity', "constante JSON"),
                ("neg_infinity_constant", '"neg_inf_probe": -Infinity', "constante JSON"),
            )
            for case_name, fragment, pattern in vectors_cases:
                with self.subTest(target="agi_kernel_vectors.json", case=case_name):
                    mutated_tar = tmp / f"vectors_{case_name}.tar.gz"
                    mutated_vectors = _inject_before_closing_brace(orig_vectors, fragment).encode(
                        "utf-8"
                    )
                    manifest_obj = json.loads(orig_manifest)
                    manifest_obj["files"]["agi_kernel_vectors.json"]["sha256"] = hashlib.sha256(
                        mutated_vectors
                    ).hexdigest()
                    manifest_obj["files"]["agi_kernel_vectors.json"]["bytes"] = len(mutated_vectors)
                    updated_manifest = (
                        json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n"
                    ).encode("utf-8")
                    _rewrite_tarball(
                        tarball,
                        mutated_tar,
                        {
                            "manifest.json": updated_manifest,
                            "agi_kernel_vectors.json": mutated_vectors,
                        },
                    )
                    with self.assertRaisesRegex(StrictJsonError, pattern):
                        packager.verify_bundle(mutated_tar)


if __name__ == "__main__":
    unittest.main()
