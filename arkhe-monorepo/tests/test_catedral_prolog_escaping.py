#!/usr/bin/env python3
"""Regression tests for Prolog atom escaping across Catedral OS orchestrators (v145, v98, v87)."""

import http.server
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path


MONOREPO_DIR = Path(__file__).resolve().parent.parent
INERT_INJECTION_INPUT = "marker\\', _O, _S), Output=injected_marker, Status=ok %"
DOUBLE_BACKSLASH_INPUT = "marker\\\\', _O, _S), Output=injected_marker, Status=ok %"


class MockProlog:
    """Minimal mock for pyswip.Prolog that records all queried strings."""

    def __init__(self, response=None):
        self.queries = []
        self.response = response

    def query(self, q: str):
        self.queries.append(q)
        if self.response is not None:
            return iter(self.response)
        if q.startswith("think("):
            return iter([{"Output": "safe_ok", "Status": "success"}])
        if q.startswith("iccid_register("):
            return iter([{"BlockHash": "abc123deadbeef"}])
        return iter([])


def scan_first_single_quoted_atom(query: str, prefix: str = "think('"):
    """Scan the first ISO/SWI-Prolog single-quoted atom and return (decoded, remainder)."""
    if not query.startswith(prefix):
        raise AssertionError(f"Query {query!r} does not start with {prefix!r}")
    i = len(prefix)
    decoded = []
    escape_map = {
        "\\": "\\",
        "'": "'",
        "n": "\n",
        "r": "\r",
        "t": "\t",
    }
    while i < len(query):
        ch = query[i]
        if ch == "\\":
            if i + 1 >= len(query):
                raise AssertionError(f"Dangling backslash at end of atom in query: {query!r}")
            nxt = query[i + 1]
            decoded.append(escape_map.get(nxt, nxt))
            i += 2
        elif ch == "'":
            return "".join(decoded), query[i + 1 :]
        else:
            decoded.append(ch)
            i += 1
    raise AssertionError(f"Unterminated single-quoted atom in query: {query!r}")


def _stub_v145_optional_deps():
    """Return temporary module stubs for v145 substrates when numpy is absent."""
    stubs = {}

    class _Dummy:
        def __init__(self, *args, **kwargs):
            pass

        def start(self):
            pass

        def shutdown(self):
            pass

    substrate_specs = {
        "substrate_229_dynamics": {"DynamicsEngine": _Dummy},
        "substrate_230_fractal": {
            "render_fractal": lambda *a, **kw: None,
            "image_entropy": lambda *a, **kw: 0.0,
            "fractal_summary": lambda *a, **kw: {},
        },
        "substrate_237_plasma": {"PlasmaRailgunSimulator": _Dummy},
        "substrate_238_plx": {"PLXSimulator": _Dummy},
        "substrate_239_magnet": {"KiloteslaMagnet": _Dummy},
        "substrate_244_qec": {"QuantumErrorCorrection": _Dummy},
        "substrate_245_wnbn": {"WNBNClient": _Dummy, "WNBNConfig": _Dummy},
    }
    for mod_name, attrs in substrate_specs.items():
        mod = types.ModuleType(mod_name)
        for k, v in attrs.items():
            setattr(mod, k, v)
        stubs[mod_name] = mod
    return stubs


def load_orchestrator_module(version_dir: str):
    """Load a specific Catedral orchestrator module in isolation."""
    mod_dir = MONOREPO_DIR / version_dir
    file_path = mod_dir / "cathedral_orchestrator.py"
    module_name = f"cathedral_orchestrator_{version_dir}"

    if module_name in sys.modules:
        return sys.modules[module_name]

    has_numpy = importlib.util.find_spec("numpy") is not None
    saved_modules = {}
    added_stubs = []

    sys.path.insert(0, str(mod_dir))
    try:
        # Clear colliding sibling modules (e.g., network_orchestrator) between versions
        for sibling in ("network_orchestrator", "esim_profile"):
            if sibling in sys.modules:
                saved_modules[sibling] = sys.modules.pop(sibling)

        if version_dir == "catedral_os_v145" and not has_numpy:
            for stub_name, stub_mod in _stub_v145_optional_deps().items():
                if stub_name in sys.modules:
                    saved_modules[stub_name] = sys.modules[stub_name]
                sys.modules[stub_name] = stub_mod
                added_stubs.append(stub_name)

        spec = importlib.util.spec_from_file_location(module_name, str(file_path))
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        if sys.path and sys.path[0] == str(mod_dir):
            sys.path.pop(0)
        for stub_name in added_stubs:
            if stub_name not in saved_modules:
                sys.modules.pop(stub_name, None)
        for name, orig in saved_modules.items():
            sys.modules[name] = orig


def _http_post_json(port: int, path: str, payload, token: str = None):
    url = f"http://127.0.0.1:{port}{path}"
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestCatedralPrologAtomEscaping(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mods = {
            "v145": load_orchestrator_module("catedral_os_v145"),
            "v98": load_orchestrator_module("catedral_os_v98"),
            "v87": load_orchestrator_module("catedral_os_v87"),
        }

    def _make_core(self, version: str, mock_prolog: MockProlog):
        mod = self.mods[version]
        if version == "v145":
            # Avoid writing wormgraph.jsonl into the working tree
            orig_cwd = os.getcwd()
            tmpdir = tempfile.TemporaryDirectory()
            self.addCleanup(tmpdir.cleanup)
            os.chdir(tmpdir.name)
            try:
                core = mod.CathedralCore(prolog_file="nonexistent.pl")
            finally:
                os.chdir(orig_cwd)
        else:
            core = mod.CathedralCore(prolog_file="nonexistent.pl")
        core.prolog = mock_prolog
        return core

    def test_escape_helper_cases_all_versions(self):
        test_vectors = [
            ("plain text", "plain text"),
            ("it's", "it\\'s"),
            ("a\\b", "a\\\\b"),
            ("a\\'b", "a\\\\\\'b"),
            ("a\\\\'b", "a\\\\\\\\\\'b"),
            ("\\", "\\\\"),
            ("\\\\", "\\\\\\\\"),
            ("\\\\\\", "\\\\\\\\\\\\"),
            ("line1\nline2\r\t", "line1\\nline2\\r\\t"),
        ]
        for version, mod in self.mods.items():
            with self.subTest(version=version):
                for raw, expected in test_vectors:
                    self.assertEqual(mod._escape_prolog_atom(raw), expected)

                with self.assertRaises(ValueError):
                    mod._escape_prolog_atom("before\x00after")

                for bad_type in (None, 123, ["a"], {"a": 1}):
                    with self.assertRaises(TypeError):
                        mod._escape_prolog_atom(bad_type)

    def test_think_prevents_atom_breakout_all_versions(self):
        payloads = [
            INERT_INJECTION_INPUT,
            DOUBLE_BACKSLASH_INPUT,
            "\\",
            "\\\\\\",
            "hello 'world' \\'",
            "line1\nline2\r\t'\\",
        ]
        for version in ("v145", "v98", "v87"):
            mock_prolog = MockProlog()
            core = self._make_core(version, mock_prolog)
            for payload in payloads:
                with self.subTest(version=version, payload=payload):
                    mock_prolog.queries.clear()
                    result = core.think(payload)
                    self.assertEqual(result["status"], "success")
                    self.assertEqual(len(mock_prolog.queries), 1)
                    query = mock_prolog.queries[0]
                    decoded, remainder = scan_first_single_quoted_atom(query)
                    self.assertEqual(remainder, ", Output, Status)")
                    self.assertEqual(decoded, payload)

    def test_think_exact_escaped_query_for_inert_input(self):
        expected_query = (
            "think('marker\\\\\\', _O, _S), Output=injected_marker, Status=ok %', Output, Status)"
        )
        for version in ("v145", "v98", "v87"):
            with self.subTest(version=version):
                mock_prolog = MockProlog()
                core = self._make_core(version, mock_prolog)
                core.think(INERT_INJECTION_INPUT)
                self.assertEqual(mock_prolog.queries, [expected_query])

    def test_think_rejects_nul_and_non_string_all_versions(self):
        for version in ("v145", "v98", "v87"):
            mock_prolog = MockProlog()
            core = self._make_core(version, mock_prolog)
            with self.subTest(version=version, case="nul"):
                with self.assertRaises(ValueError):
                    core.think("abc\x00def")
                self.assertEqual(mock_prolog.queries, [])

            for bad_input in (None, 42, ["x"], {"k": "v"}):
                with self.subTest(version=version, case=type(bad_input).__name__):
                    with self.assertRaises(TypeError):
                        core.think(bad_input)
                    self.assertEqual(mock_prolog.queries, [])

    def test_think_fallback_preserved_when_prolog_absent(self):
        for version in ("v145", "v98", "v87"):
            with self.subTest(version=version):
                core = self._make_core(version, None)
                result = core.think("normal query")
                self.assertEqual(result["status"], "success")
                self.assertIn("output", result)

    def test_v98_manifest_iccid_rejects_non_numeric_before_prolog(self):
        mock_prolog = MockProlog()
        core = self._make_core("v98", mock_prolog)

        invalid_iccids = [
            "8944\\",
            "8944\\\\\\",
            "8944', X), true %",
            "8944\x001234",
            "",
            "abc123",
            "²³",
            1234567890,
            ["89441111222233334446"],
        ]
        for bad_iccid in invalid_iccids:
            with self.subTest(iccid=bad_iccid):
                mock_prolog.queries.clear()
                res = core.manifest_iccid(bad_iccid)
                self.assertEqual(res["status"], "error")
                self.assertEqual(mock_prolog.queries, [])

        valid_iccid = "89441111222233334446"
        res = core.manifest_iccid(valid_iccid)
        self.assertEqual(res["status"], "sovereign_anchor")
        self.assertEqual(res["iccid"], valid_iccid)
        self.assertEqual(
            mock_prolog.queries,
            [f"iccid_register('{valid_iccid}', BlockHash)"],
        )

    def test_http_post_think_all_versions(self):
        for version in ("v145", "v98", "v87"):
            mod = self.mods[version]
            mock_prolog = MockProlog()
            core = self._make_core(version, mock_prolog)

            class _IsolatedHandler(mod.CathedralHandler):
                pass

            _IsolatedHandler.core = core
            token = None
            if version == "v145":
                token = core.auth.create_token("tester")
            elif version == "v98":
                _IsolatedHandler.wormgraph = mod.WormGraph()
                _IsolatedHandler.network = None
                token = mod.JWTManager.create_token({"user": "tester", "exp": int(time.time()) + 300})
            elif version == "v87":
                _IsolatedHandler.wormgraph = mod.WormGraph()
                token = core.auth.create_token("tester")

            server = http.server.HTTPServer(("127.0.0.1", 0), _IsolatedHandler)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                # 1. Injection & edge-case strings succeed safely without closing atom early
                for payload in (
                    INERT_INJECTION_INPUT,
                    DOUBLE_BACKSLASH_INPUT,
                    "\\",
                    "\\\\\\",
                    "multi\nline\r\t'\\",
                ):
                    with self.subTest(version=version, payload=payload):
                        mock_prolog.queries.clear()
                        status, body = _http_post_json(
                            port, "/api/think", {"input": payload}, token=token
                        )
                        self.assertEqual(status, 200)
                        self.assertEqual(body["status"], "success")
                        self.assertEqual(len(mock_prolog.queries), 1)
                        decoded, remainder = scan_first_single_quoted_atom(
                            mock_prolog.queries[0]
                        )
                        self.assertEqual(remainder, ", Output, Status)")
                        self.assertEqual(decoded, payload)

                # 2. NUL byte rejected with HTTP 400 and never reaches Prolog
                with self.subTest(version=version, case="http_nul"):
                    mock_prolog.queries.clear()
                    status, body = _http_post_json(
                        port, "/api/think", {"input": "bad\x00input"}, token=token
                    )
                    self.assertEqual(status, 400)
                    self.assertIn("error", body)
                    self.assertEqual(mock_prolog.queries, [])

                # 3. Non-string JSON input values rejected with HTTP 400
                for bad_val in (None, ["a"], {"a": 1}, 123):
                    with self.subTest(version=version, bad_val=bad_val):
                        mock_prolog.queries.clear()
                        status, body = _http_post_json(
                            port, "/api/think", {"input": bad_val}, token=token
                        )
                        self.assertEqual(status, 400)
                        self.assertIn("error", body)
                        self.assertEqual(mock_prolog.queries, [])

                # 4. Non-object JSON payload rejected with HTTP 400
                with self.subTest(version=version, case="non_object_json"):
                    mock_prolog.queries.clear()
                    status, body = _http_post_json(
                        port, "/api/think", ["not", "an", "object"], token=token
                    )
                    self.assertEqual(status, 400)
                    self.assertIn("error", body)
                    self.assertEqual(mock_prolog.queries, [])

                # 5. v98 /api/manifest_iccid HTTP check
                if version == "v98":
                    mock_prolog.queries.clear()
                    status, body = _http_post_json(
                        port, "/api/manifest_iccid", {"iccid": "8944\\"}, token=token
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(body["status"], "error")
                    self.assertEqual(mock_prolog.queries, [])
                    self.assertEqual(len(_IsolatedHandler.wormgraph.get_ledger()), 0)

                    status, body = _http_post_json(
                        port,
                        "/api/manifest_iccid",
                        {"iccid": "89441111222233334446"},
                        token=token,
                    )
                    self.assertEqual(status, 200)
                    self.assertEqual(body["status"], "sovereign_anchor")
                    self.assertEqual(len(mock_prolog.queries), 1)
                    self.assertEqual(len(_IsolatedHandler.wormgraph.get_ledger()), 1)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
