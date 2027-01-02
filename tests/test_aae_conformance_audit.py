"""Testes unitários do gerador assinado Ed25519 de conformidade AAE-1..AAE-6."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import generate_aae_conformance_audit as aae_gen  # noqa: E402
import verify_spec_lock as arkhe_spec_lock  # noqa: E402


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


class VerifySpecLockF01Tests(unittest.TestCase):
    def test_verify_spec_lock_rejects_unknown_keys_duplicates_and_non_finite_constants(
        self,
    ) -> None:
        versioned_lock = arkhe_spec_lock.load_strict_json(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )

        # 1. Rejeição fail-closed de NaN / Infinity / -Infinity.
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.assertRaises(ValueError) as ctx:
                arkhe_spec_lock.load_strict_json(f'{{"x": {token}}}')
            self.assertIn("FAIL_CLOSED", str(ctx.exception))

        # 2. Rejeição fail-closed de chaves duplicadas e colisão pós-NFC.
        with self.assertRaises(ValueError) as dup_ctx:
            arkhe_spec_lock.load_strict_json('{"a": 1, "a": 2}')
        self.assertIn("FAIL_CLOSED", str(dup_ctx.exception))
        with self.assertRaises(ValueError) as nfc_ctx:
            arkhe_spec_lock.load_strict_json('{"caf\\u00e9": 1, "cafe\\u0301": 2}')
        self.assertIn("FAIL_CLOSED", str(nfc_ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            # 3. Chave desconhecida em spec.lock.json deve falhar fechado.
            unknown_lock = tmp_dir / "unknown-spec.lock.json"
            bad_lock_payload = dict(versioned_lock)
            bad_lock_payload["unexpected_key"] = "forbidden"
            unknown_lock.write_text(json.dumps(bad_lock_payload), encoding="utf-8")
            with self.assertRaises(RuntimeError) as lock_ctx:
                arkhe_spec_lock.verify_spec_lock(lock_path=unknown_lock)
            self.assertIn("FAIL_CLOSED", str(lock_ctx.exception))
            self.assertIn("unexpected_key", str(lock_ctx.exception))

            # 4. Chave desconhecida no manifesto canônico e em traceability_graph deve falhar fechado.
            bad_manifest = tmp_dir / "bad-manifest.json"
            bad_manifest.write_text(
                json.dumps(
                    {
                        "document_sha256": versioned_lock["document_sha256"],
                        "sections": {
                            "AAE-1..AAE-6": {"sha256": versioned_lock["aae_section_sha256"]}
                        },
                        "rogue_manifest_key": 1,
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as manifest_ctx:
                arkhe_spec_lock.verify_spec_lock(manifest_path=bad_manifest)
            self.assertIn("FAIL_CLOSED", str(manifest_ctx.exception))
            self.assertIn("rogue_manifest_key", str(manifest_ctx.exception))

    def test_verify_spec_lock_rejects_trailing_newline_in_digests(self) -> None:
        """Fail-closed F0.1/V-01: rejeita `\\n` final em digests mesmo quando lock e manifesto coincidem."""
        versioned_lock = arkhe_spec_lock.load_strict_json(
            (REPO_ROOT / "docs/humanoid/spec.lock.json").read_text(encoding="utf-8")
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # 1. `document_sha256` com `\n` final idêntico no lock e no manifesto deve falhar fechado.
            doc_nl_lock = tmp_dir / "doc-nl-spec.lock.json"
            doc_nl_manifest = tmp_dir / "doc-nl-manifest.json"
            doc_nl = f"{versioned_lock['document_sha256']}\n"
            doc_nl_lock_payload = dict(versioned_lock)
            doc_nl_lock_payload["document_sha256"] = doc_nl
            doc_nl_lock.write_text(json.dumps(doc_nl_lock_payload), encoding="utf-8")
            doc_nl_manifest.write_text(
                json.dumps(
                    {
                        "document_sha256": doc_nl,
                        "sections": {
                            "AAE-1..AAE-6": {"sha256": versioned_lock["aae_section_sha256"]}
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as doc_ctx:
                arkhe_spec_lock.verify_spec_lock(
                    lock_path=doc_nl_lock,
                    manifest_path=doc_nl_manifest,
                )
            self.assertIn("FAIL_CLOSED", str(doc_ctx.exception))
            self.assertIn("document_sha256", str(doc_ctx.exception))
            self.assertIn("malformado", str(doc_ctx.exception))

            # 2. `aae_section_sha256` com `\n` final idêntico no lock e no manifesto deve falhar fechado.
            aae_nl_lock = tmp_dir / "aae-nl-spec.lock.json"
            aae_nl_manifest = tmp_dir / "aae-nl-manifest.json"
            aae_nl = f"{versioned_lock['aae_section_sha256']}\n"
            aae_nl_lock_payload = dict(versioned_lock)
            aae_nl_lock_payload["aae_section_sha256"] = aae_nl
            aae_nl_lock.write_text(json.dumps(aae_nl_lock_payload), encoding="utf-8")
            aae_nl_manifest.write_text(
                json.dumps(
                    {
                        "document_sha256": versioned_lock["document_sha256"],
                        "sections": {"AAE-1..AAE-6": {"sha256": aae_nl}},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(RuntimeError) as aae_ctx:
                arkhe_spec_lock.verify_spec_lock(
                    lock_path=aae_nl_lock,
                    manifest_path=aae_nl_manifest,
                )
            self.assertIn("FAIL_CLOSED", str(aae_ctx.exception))
            self.assertIn("aae_section_sha256", str(aae_ctx.exception))
            self.assertIn("malformado", str(aae_ctx.exception))

            # 3. `_load_expected_digests` também deve rejeitar `\n` final vindo apenas do manifesto.
            with self.assertRaises(RuntimeError) as exp_doc_ctx:
                arkhe_spec_lock._load_expected_digests(manifest_path=doc_nl_manifest)
            self.assertIn("FAIL_CLOSED", str(exp_doc_ctx.exception))
            self.assertIn("document_sha256", str(exp_doc_ctx.exception))

            with self.assertRaises(RuntimeError) as exp_aae_ctx:
                arkhe_spec_lock._load_expected_digests(manifest_path=aae_nl_manifest)
            self.assertIn("FAIL_CLOSED", str(exp_aae_ctx.exception))
            self.assertIn("aae_section_sha256", str(exp_aae_ctx.exception))


if __name__ == "__main__":
    unittest.main()
