#!/usr/bin/env python3
"""Testes unitários dos módulos compartilhados em `catedral_shared` e delegações."""

from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import defaultdict
from pathlib import Path

MONOREPO_DIR = Path(__file__).resolve().parent.parent
if str(MONOREPO_DIR) not in sys.path:
    sys.path.insert(0, str(MONOREPO_DIR))

import catedral_shared
from catedral_shared.anubis_veto import AnubisVeto, _q, build_module, main, smoke_test
from catedral_shared.orchestrator_base import WormGraph, query_prolog_think
from catedral_shared.persistence import IPFSLedger, LocalLedger, sha256_hex
from catedral_shared.validation import (
    BaseLeanValidator,
    InvariantStatus,
    VerificationReport,
)


def _load_module_isolated(module_name: str, file_path: Path, sys_path_entry: Path):
    saved = {}
    for key in ("persistence", "persistence.local_ledger", "persistence.ipfs_ledger", "validation", "validation.lean_validator"):
        if key in sys.modules:
            saved[key] = sys.modules.pop(key)
    sys.path.insert(0, str(sys_path_entry))
    try:
        spec = importlib.util.spec_from_file_location(module_name, str(file_path))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if sys.path and sys.path[0] == str(sys_path_entry):
            sys.path.pop(0)
        for key in ("persistence", "persistence.local_ledger", "persistence.ipfs_ledger", "validation", "validation.lean_validator"):
            sys.modules.pop(key, None)
        sys.modules.update(saved)


class TestCatedralSharedPackage(unittest.TestCase):
    def test_optional_dependencies_are_not_imported_at_top_level(self):
        code = (
            f"import sys; sys.path.insert(0, {str(MONOREPO_DIR)!r}); "
            "import catedral_shared; "
            "bad = [m for m in ('amaranth', 'ipfshttpclient', 'pyswip', 'numpy') if m in sys.modules]; "
            "assert not bad, f'Unexpected top-level optional imports: {bad}'"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

    def test_top_level_exports(self):
        for symbol in (
            "_escape_prolog_atom",
            "AnubisVeto",
            "build_module",
            "smoke_test",
            "LocalLedger",
            "IPFSLedger",
            "sha256_hex",
            "InvariantStatus",
            "VerificationReport",
            "BaseLeanValidator",
            "run_lean_verification",
            "WormGraph",
            "query_prolog_think",
        ):
            self.assertTrue(hasattr(catedral_shared, symbol), msg=f"Missing export {symbol}")

    def test_anubis_veto_entrypoints_delegate_to_shared(self):
        self.assertEqual(_q(0.85), 218)
        self.assertEqual(_q(0.95), 243)

        v87 = _load_module_isolated(
            "test_v87_anubis_veto",
            MONOREPO_DIR / "catedral_os_v87" / "anubis_veto.py",
            MONOREPO_DIR / "catedral_os_v87",
        )
        v98 = _load_module_isolated(
            "test_v98_anubis_veto",
            MONOREPO_DIR / "catedral_os_v98" / "anubis_veto.py",
            MONOREPO_DIR / "catedral_os_v98",
        )
        for mod, expected_ver in ((v87, "8.7"), (v98, "9.8")):
            self.assertIs(mod.AnubisVeto, AnubisVeto)
            self.assertIs(mod.build_module, build_module)
            self.assertIs(mod.smoke_test, smoke_test)
            self.assertIs(mod.main, main)
            self.assertEqual(mod.__version__, expected_ver)

    def test_persistence_versioned_journal_headers(self):
        for version_dir, expected_id in (
            ("catedral_os_v280", "catedral-os-v280"),
            ("catedral_os_v294", "catedral-os-v294"),
        ):
            with self.subTest(version=version_dir):
                ver_path = MONOREPO_DIR / version_dir
                local_mod = _load_module_isolated(
                    f"test_{version_dir}_local_ledger",
                    ver_path / "persistence" / "local_ledger.py",
                    ver_path,
                )
                ipfs_mod = _load_module_isolated(
                    f"test_{version_dir}_ipfs_ledger",
                    ver_path / "persistence" / "ipfs_ledger.py",
                    ver_path,
                )
                self.assertTrue(issubclass(local_mod.LocalLedger, LocalLedger))
                self.assertTrue(issubclass(ipfs_mod.IPFSLedger, IPFSLedger))
                self.assertIs(local_mod.sha256_hex, sha256_hex)

                with tempfile.TemporaryDirectory() as tmpdir:
                    local_file = os.path.join(tmpdir, "local.jsonl")
                    ledger = local_mod.LocalLedger(path=local_file)
                    ledger.append({"event": "test"})
                    with open(local_file, "r", encoding="utf-8") as f:
                        header = json.loads(f.readline())
                    self.assertEqual(header["ledger"], expected_id)

                    ipfs_file = os.path.join(tmpdir, "ipfs.jsonl")
                    ipfs_ledger = ipfs_mod.IPFSLedger(use_ipfs=False, local_path=ipfs_file)
                    ipfs_ledger.append({"event": "test_ipfs"})
                    with open(ipfs_file, "r", encoding="utf-8") as f:
                        ipfs_header = json.loads(f.readline())
                    self.assertEqual(ipfs_header["ledger"], expected_id)

    def test_lean_validators_inherit_base_and_preserve_messages(self):
        v280 = _load_module_isolated(
            "test_v280_lean_validator",
            MONOREPO_DIR / "catedral_os_v280" / "validation" / "lean_validator.py",
            MONOREPO_DIR / "catedral_os_v280",
        )
        v294 = _load_module_isolated(
            "test_v294_lean_validator",
            MONOREPO_DIR / "catedral_os_v294" / "validation" / "lean_validator.py",
            MONOREPO_DIR / "catedral_os_v294",
        )

        self.assertIs(v280.InvariantStatus, InvariantStatus)
        self.assertIs(v280.VerificationReport, VerificationReport)
        self.assertIs(v294.InvariantStatus, InvariantStatus)
        self.assertIs(v294.VerificationReport, VerificationReport)
        self.assertTrue(issubclass(v280.MiniLeanValidator, BaseLeanValidator))
        self.assertTrue(issubclass(v294.MiniLeanValidator, BaseLeanValidator))

        with tempfile.NamedTemporaryFile(suffix=".lean", delete=False) as tf:
            tmp_lean = tf.name
        try:
            st_280, msg_280 = v280.MiniLeanValidator(theorem_file=tmp_lean).verify_with_lean(
                lean_bin="definitely-missing-lean-binary-xyz"
            )
            self.assertEqual(st_280, InvariantStatus.UNAVAILABLE)
            self.assertEqual(msg_280, "lean nao instalado no PATH")

            st_294, msg_294 = v294.MiniLeanValidator(theorem_file=tmp_lean).verify_with_lean(
                lean_bin="definitely-missing-lean-binary-xyz"
            )
            self.assertEqual(st_294, InvariantStatus.UNAVAILABLE)
            self.assertEqual(msg_294, "lean não instalado no PATH")
        finally:
            os.unlink(tmp_lean)

    def test_wormgraph_in_memory_and_jsonl_modes(self):
        mem_wg = WormGraph()
        self.assertTrue(mem_wg.commit({"event": "e1"}))
        ledger = mem_wg.get_ledger()
        self.assertEqual(len(ledger), 1)
        self.assertEqual(ledger[0]["index"], 0)
        self.assertNotIn("prev_hash", ledger[0])

        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "wg.jsonl")
            disk_wg = WormGraph(db_file=db_path, chain_prev_hash=True, default_serializer=str)
            disk_wg.commit({"event": "a"})
            disk_wg.commit({"event": "b"})
            entries = disk_wg.get_ledger()
            self.assertEqual(entries[0]["prev_hash"], "0")
            self.assertEqual(entries[1]["prev_hash"], entries[0]["hash"])

            reloaded = WormGraph(db_file=db_path, chain_prev_hash=True, default_serializer=str)
            self.assertEqual(len(reloaded.get_ledger()), 2)

    def test_query_prolog_think_validation_and_fallback(self):
        self.assertIsNone(query_prolog_think(None, "hello"))
        with self.assertRaises(ValueError):
            query_prolog_think(None, "bad\x00input")
        with self.assertRaises(TypeError):
            query_prolog_think(None, 123)  # type: ignore[arg-type]

    def test_zero_byte_or_ast_identical_modules_across_refactored_versions(self):
        dirs = [
            "catedral_os_v87",
            "catedral_os_v98",
            "catedral_os_v145",
            "catedral_os_v280",
            "catedral_os_v294",
        ]
        by_sha = defaultdict(list)
        by_ast = defaultdict(list)

        for d in dirs:
            for root, _, files in os.walk(MONOREPO_DIR / d):
                for fname in files:
                    if not fname.endswith(".py"):
                        continue
                    fpath = Path(root) / fname
                    rel = str(fpath.relative_to(MONOREPO_DIR))
                    raw = fpath.read_bytes()
                    by_sha[hashlib.sha256(raw).hexdigest()].append(rel)
                    tree = ast.parse(raw.decode("utf-8-sig", errors="replace"))
                    for node in ast.walk(tree):
                        if isinstance(
                            node,
                            (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef),
                        ):
                            if (
                                node.body
                                and isinstance(node.body[0], ast.Expr)
                                and isinstance(node.body[0].value, ast.Constant)
                                and isinstance(node.body[0].value.value, str)
                            ):
                                node.body = node.body[1:]
                    dump = ast.dump(tree, include_attributes=False)
                    by_ast[hashlib.sha256(dump.encode()).hexdigest()].append(rel)

        byte_dups = [v for v in by_sha.values() if len(v) > 1]
        ast_dups = [v for v in by_ast.values() if len(v) > 1]
        self.assertEqual(byte_dups, [], msg=f"Byte-identical modules found: {byte_dups}")
        self.assertEqual(ast_dups, [], msg=f"AST-identical modules found: {ast_dups}")


if __name__ == "__main__":
    unittest.main()
