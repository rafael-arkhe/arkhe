"""Testes unitários do gerador assinado Ed25519 de conformidade AAE-1..AAE-6."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_aae_conformance_audit as aae_gen  # noqa: E402


class AaeConformanceAuditGeneratorTests(unittest.TestCase):
    def test_generates_and_verifies_signed_aae_envelope_and_detects_tampering(self) -> None:
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key()
        pem = priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            prev = os.environ.get("HUMANOID_CONFORMANCE_SIGNING_KEY_PEM")
            os.environ["HUMANOID_CONFORMANCE_SIGNING_KEY_PEM"] = pem
            try:
                rc = aae_gen.main(["--output-dir", str(out_dir)])
            finally:
                if prev is None:
                    os.environ.pop("HUMANOID_CONFORMANCE_SIGNING_KEY_PEM", None)
                else:
                    os.environ["HUMANOID_CONFORMANCE_SIGNING_KEY_PEM"] = prev

            self.assertEqual(rc, 0)
            att_path = out_dir / "aae_conformance_report.attestation.json"
            self.assertTrue(att_path.is_file())
            env = json.loads(att_path.read_text(encoding="utf-8"))

            self.assertEqual(env["schema_version"], "humanoid-conformance-attestation/v1")
            self.assertEqual(env["repository"], "rafael-arkhe/arkhe")
            self.assertEqual(env["repository_url"], "https://github.com/rafael-arkhe/arkhe")
            self.assertEqual(env["commit_sha"], aae_gen.resolve_git_head_sha(REPO_ROOT))
            self.assertEqual(len(env["payload"]["invariants"]), 6)

            sig = base64.b64decode(env["signature"])
            pub.verify(sig, aae_gen.canonical_signing_bytes(env))

            # Adulteração em qualquer campo invalida a assinatura Ed25519
            env["payload"]["invariants"][0]["status"] = "PASS"
            with self.assertRaises(InvalidSignature):
                pub.verify(sig, aae_gen.canonical_signing_bytes(env))


if __name__ == "__main__":
    unittest.main()
