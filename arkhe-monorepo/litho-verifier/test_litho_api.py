#!/usr/bin/env python3
"""Regression tests for Litho Verifier API safe DOM rendering and CSP."""

import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

import uvicorn

THIS_DIR = Path(__file__).resolve().parent
if str(THIS_DIR) not in sys.path:
    sys.path.insert(0, str(THIS_DIR))

import litho_api  # noqa: E402

XSS_MARKER = '<span data-xss-marker="1">marker</span>'
XSS_PAYLOAD = f"Quantum X Shape: feature_size_xy = 100 nm {XSS_MARKER}"

NODE_DOM_HARNESS = r"""
const vm = require('vm');

function escapeHtml(text) {
    return String(text)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

function escapeAttr(text) {
    return escapeHtml(text).replace(/"/g, '&quot;');
}

class ClassList {
    constructor() { this._set = new Set(); }
    add(...cls) { cls.forEach(c => this._set.add(c)); }
    remove(...cls) { cls.forEach(c => this._set.delete(c)); }
    toggle(c, force) {
        if (force === undefined) {
            if (this._set.has(c)) this._set.delete(c);
            else this._set.add(c);
        } else if (force) {
            this._set.add(c);
        } else {
            this._set.delete(c);
        }
    }
    contains(c) { return this._set.has(c); }
    toString() { return Array.from(this._set).join(' '); }
}

class MockElement {
    constructor(tagName) {
        this.tagName = tagName.toUpperCase();
        this.children = [];
        this.classList = new ClassList();
        this.style = {};
        this.dataset = {};
        this.value = '';
        this._text = null;
        this._rawInnerHtml = null;
        this._listeners = {};
    }
    set className(val) {
        this.classList = new ClassList();
        String(val || '').split(/\s+/).filter(Boolean).forEach(c => this.classList.add(c));
    }
    get className() { return this.classList.toString(); }
    addEventListener(type, fn) {
        this._listeners[type] = this._listeners[type] || [];
        this._listeners[type].push(fn);
    }
    appendChild(child) {
        this._rawInnerHtml = null;
        this.children.push(child);
        return child;
    }
    replaceChildren(...nodes) {
        this._text = null;
        this._rawInnerHtml = null;
        this.children = [...nodes];
    }
    set textContent(val) {
        this._rawInnerHtml = null;
        this.children = [];
        this._text = val === null || val === undefined ? '' : String(val);
    }
    get textContent() {
        if (this._rawInnerHtml !== null) {
            return this._rawInnerHtml.replace(/<[^>]*>/g, '');
        }
        if (this.children.length > 0) {
            return this.children.map(c => c.textContent).join('');
        }
        return this._text || '';
    }
    set innerHTML(val) {
        this.children = [];
        this._text = null;
        this._rawInnerHtml = String(val);
    }
    get innerHTML() {
        if (this._rawInnerHtml !== null) {
            return this._rawInnerHtml;
        }
        if (this.children.length > 0) {
            return this.children.map(c => c.outerHTML).join('');
        }
        return this._text ? escapeHtml(this._text) : '';
    }
    get outerHTML() {
        const tag = this.tagName.toLowerCase();
        const cls = this.className;
        const attr = cls ? ` class="${escapeAttr(cls)}"` : '';
        if (tag === 'br' || tag === 'hr') {
            return `<${tag}${attr}>`;
        }
        return `<${tag}${attr}>${this.innerHTML}</${tag}>`;
    }
}

const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const elements = {};
function getEl(id) {
    if (!elements[id]) elements[id] = new MockElement('div');
    return elements[id];
}

const sandbox = {
    document: {
        getElementById: getEl,
        querySelectorAll: () => [],
        createElement: (tag) => new MockElement(tag),
    },
    fetch: () => Promise.resolve({ json: () => Promise.resolve({ equipment_count: 0, status: 'ok', equipment: [] }) }),
    alert: () => {},
    FormData: class {},
};

vm.createContext(sandbox);
vm.runInContext(input.script, sandbox);
sandbox.renderOutput(input.report);

const out = getEl('output');
process.stdout.write(JSON.stringify({
    innerHTML: out.innerHTML,
    textContent: out.textContent,
    hasShowClass: out.classList.contains('show'),
    childCount: out.children.length,
}));
"""


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _extract_tag_body(html: str, tag: str) -> str:
    match = re.search(rf"<{tag}>(.*?)</{tag}>", html, re.DOTALL)
    if not match:
        raise AssertionError(f"Could not find <{tag}>...</{tag}> in served HTML")
    return match.group(1)


def _run_render_output(script_js: str, report: dict) -> dict:
    payload = json.dumps({"script": script_js, "report": report})
    proc = subprocess.run(
        ["node", "-e", NODE_DOM_HARNESS],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


class TestLithoApiDomXss(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        config = uvicorn.Config(
            litho_api.app,
            host="127.0.0.1",
            port=cls.port,
            log_level="error",
        )
        cls.server = uvicorn.Server(config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base_url}/health", timeout=1) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("Litho Verifier API server did not start in time")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=5)

    def _get_root(self):
        with urllib.request.urlopen(f"{self.base_url}/", timeout=5) as resp:
            return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict) -> dict:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            return json.loads(resp.read().decode("utf-8"))

    def _post_file(self, path: str, filename: str, content: bytes) -> dict:
        boundary = f"----LithoTestBoundary{uuid.uuid4().hex}"
        body = (
            (
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="output_format"\r\n\r\n'
                f"json\r\n"
                f"--{boundary}\r\n"
                f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
                f"Content-Type: text/plain\r\n\r\n"
            ).encode()
            + content
            + f"\r\n--{boundary}--\r\n".encode()
        )

        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            return json.loads(resp.read().decode("utf-8"))

    def test_root_serves_restrictive_csp_and_no_inline_handlers(self):
        status, headers, html = self._get_root()
        self.assertEqual(status, 200)

        csp = headers.get("Content-Security-Policy") or headers.get("content-security-policy")
        self.assertIsNotNone(csp, "GET / must return a Content-Security-Policy header")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertNotIn("'unsafe-inline'", csp)

        script_js = _extract_tag_body(html, "script")
        style_css = _extract_tag_body(html, "style")
        expected_script_hash = base64.b64encode(
            hashlib.sha256(script_js.encode("utf-8")).digest()
        ).decode("ascii")
        expected_style_hash = base64.b64encode(
            hashlib.sha256(style_css.encode("utf-8")).digest()
        ).decode("ascii")

        self.assertIn(f"'sha256-{expected_script_hash}'", csp)
        self.assertIn(f"'sha256-{expected_style_hash}'", csp)
        self.assertIsNone(
            re.search(r"\son(?:click|submit|change|error|load)\s*=", html, re.IGNORECASE)
        )
        self.assertNotIn(".innerHTML", script_js)

    def test_validate_renders_html_marker_as_literal_text(self):
        _, _, html = self._get_root()
        script_js = _extract_tag_body(html, "script")

        api_resp = self._post_json("/validate", {"text": XSS_PAYLOAD, "output_format": "json"})
        self.assertEqual(api_resp["status"], "ok")
        self.assertGreater(len(api_resp["report"]["validation_results"]), 0)

        rendered = _run_render_output(script_js, api_resp["report"])
        self.assertTrue(rendered["hasShowClass"])
        self.assertNotIn(XSS_MARKER, rendered["innerHTML"])
        self.assertNotIn('<span data-xss-marker="1">', rendered["innerHTML"])
        self.assertIn(XSS_MARKER, rendered["textContent"])
        self.assertIn('&lt;span data-xss-marker="1"&gt;marker&lt;/span&gt;', rendered["innerHTML"])

    def test_validate_file_renders_html_marker_as_literal_text(self):
        _, _, html = self._get_root()
        script_js = _extract_tag_body(html, "script")

        api_resp = self._post_file("/validate/file", "untrusted.spec", XSS_PAYLOAD.encode("utf-8"))
        self.assertEqual(api_resp["status"], "ok")
        self.assertGreater(len(api_resp["report"]["validation_results"]), 0)

        rendered = _run_render_output(script_js, api_resp["report"])
        self.assertTrue(rendered["hasShowClass"])
        self.assertNotIn(XSS_MARKER, rendered["innerHTML"])
        self.assertNotIn('<span data-xss-marker="1">', rendered["innerHTML"])
        self.assertIn(XSS_MARKER, rendered["textContent"])
        self.assertIn('&lt;span data-xss-marker="1"&gt;marker&lt;/span&gt;', rendered["innerHTML"])

    def test_render_output_edge_cases_and_all_fields_escaped(self):
        _, _, html = self._get_root()
        script_js = _extract_tag_body(html, "script")

        # Empty validation_results
        empty_report = {
            "status_counts": {"CONFIRMED": 0, "WARNING": 0, "ERROR": 0, "UNVERIFIABLE": 0},
            "n_claims": 0,
            "n_validations": 0,
            "generated_at_utc": "2026-08-15T00:00:00+00:00",
            "validation_results": [],
        }
        empty_rendered = _run_render_output(script_js, empty_report)
        self.assertTrue(empty_rendered["hasShowClass"])
        self.assertEqual(empty_rendered["childCount"], 3)  # badges, meta, divider

        # Missing equipment (fallback to 'N/I'), null/undefined detail & rationale, and markers across fields
        edge_report = {
            "status_counts": {"CONFIRMED": 0, "WARNING": 1, "ERROR": 0, "UNVERIFIABLE": 1},
            "n_claims": 2,
            "n_validations": 2,
            "generated_at_utc": "<img src=x onerror=alert(1)>",
            "validation_results": [
                {
                    "status": "UNVERIFIABLE",
                    "equipment": None,
                    "param_name": "feature_size_xy",
                    "claim": "raw claim",
                    "detail": None,
                },
                {
                    "status": "WARNING",
                    "equipment": "<b data-eq>Eq</b>",
                    "param_name": "<i data-p>param</i>",
                    "claim": XSS_MARKER,
                    "detail": "<u data-d>detail</u>",
                    "rationale": "<a data-r>rationale</a>",
                },
            ],
        }
        rendered = _run_render_output(script_js, edge_report)
        self.assertIn("N/I — feature_size_xy", rendered["textContent"])
        self.assertNotIn("null", rendered["textContent"])
        self.assertNotIn("undefined", rendered["textContent"])

        for raw_tag in (
            "<img src=x onerror=alert(1)>",
            "<b data-eq>Eq</b>",
            "<i data-p>param</i>",
            XSS_MARKER,
            "<u data-d>detail</u>",
            "<a data-r>rationale</a>",
        ):
            self.assertNotIn(raw_tag, rendered["innerHTML"])
            self.assertIn(raw_tag, rendered["textContent"])


class TestLithoApiLimitsAndCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        config = uvicorn.Config(
            litho_api.app,
            host="127.0.0.1",
            port=cls.port,
            log_level="error",
        )
        cls.server = uvicorn.Server(config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()

        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with urllib.request.urlopen(f"{cls.base_url}/health", timeout=1) as resp:
                    if resp.status == 200:
                        return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("Litho Verifier API server did not start in time")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=5)

    def _post_json_raw(
        self, path: str, payload: dict, extra_headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], str]:
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8")

    def _post_multipart(
        self,
        path: str,
        fields: list[tuple[str, str]],
        files: list[tuple[str, str, bytes, str]],
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], str]:
        boundary = f"----LithoTestBoundary{uuid.uuid4().hex}"
        chunks: list[bytes] = []
        for name, value in fields:
            chunks.append(
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{name}"\r\n\r\n'
                    f"{value}\r\n"
                ).encode()
            )
        for field_name, filename, content, content_type in files:
            chunks.append(
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
                    f"Content-Type: {content_type}\r\n\r\n"
                ).encode()
            )
            chunks.append(content)
            chunks.append(b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode())
        body = b"".join(chunks)

        headers = {"Content-Type": f"multipart/form-data; boundary={boundary}"}
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8")
        except urllib.error.HTTPError as err:
            return err.code, dict(err.headers.items()), err.read().decode("utf-8")

    def test_non_utf8_equipment_file_leaves_no_temp_files_or_raw_error(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with mock.patch.object(tempfile, "tempdir", tmp_dir):
                before_files = set(os.listdir(tmp_dir))
                status, _, body = self._post_multipart(
                    "/validate/file",
                    fields=[("output_format", "json")],
                    files=[
                        (
                            "file",
                            "spec.txt",
                            b"Quantum X Shape: feature_size_xy = 100 nm\n",
                            "text/plain",
                        ),
                        ("equipment_file", "bad.json", b"\xff\xfe", "application/json"),
                    ],
                )
                self.assertEqual(status, 200)
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())
                self.assertNotIn("utf-8", body.lower())
                self.assertNotIn("codec", body.lower())

    def test_oversized_file_upload_rejected_with_413_and_cleaned_up(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with mock.patch.object(tempfile, "tempdir", tmp_dir):
                before_files = set(os.listdir(tmp_dir))
                status, headers, body = self._post_multipart(
                    "/validate/file",
                    fields=[("output_format", "json")],
                    files=[("file", "large.txt", b"A" * (12 * 1024 * 1024), "text/plain")],
                )
                self.assertEqual(status, 413)
                self.assertEqual(headers.get("content-language") or headers.get("Content-Language"), "pt-BR")
                self.assertEqual(headers.get("vary") or headers.get("Vary"), "Accept-Language")
                self.assertEqual(
                    json.loads(body),
                    {
                        "code": "PAYLOAD_TOO_LARGE",
                        "detail": "Corpo da requisição excede o limite permitido.",
                        "message": "Corpo da requisição excede o limite permitido.",
                    },
                )
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())

    def test_oversized_equipment_file_cleans_up_both_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with mock.patch.object(tempfile, "tempdir", tmp_dir):
                before_files = set(os.listdir(tmp_dir))
                oversized_json = b"{" + b" " * (litho_api.MAX_JSON_BYTES + 1024) + b"}"
                status, headers, body = self._post_multipart(
                    "/validate/file",
                    fields=[("output_format", "json")],
                    files=[
                        (
                            "file",
                            "spec.txt",
                            b"Quantum X Shape: feature_size_xy = 100 nm\n",
                            "text/plain",
                        ),
                        ("equipment_file", "huge.json", oversized_json, "application/json"),
                    ],
                )
                self.assertEqual(status, 413)
                self.assertEqual(headers.get("content-language") or headers.get("Content-Language"), "pt-BR")
                self.assertEqual(json.loads(body)["code"], "PAYLOAD_TOO_LARGE")
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())

    def test_validate_json_payload_limits_rejected_with_413(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with mock.patch.object(tempfile, "tempdir", tmp_dir):
                before_files = set(os.listdir(tmp_dir))

                status_text, headers_text, body_text = self._post_json_raw(
                    "/validate",
                    {"text": "A" * (litho_api.MAX_SPEC_BYTES + 1)},
                )
                self.assertEqual(status_text, 413)
                self.assertEqual(headers_text.get("content-language") or headers_text.get("Content-Language"), "pt-BR")
                self.assertEqual(headers_text.get("vary") or headers_text.get("Vary"), "Accept-Language")
                self.assertEqual(json.loads(body_text)["code"], "PAYLOAD_TOO_LARGE")
                self.assertEqual(
                    json.loads(body_text)["detail"],
                    "Corpo da requisição excede o limite permitido.",
                )

                status_equip, headers_equip, body_equip = self._post_json_raw(
                    "/validate",
                    {
                        "text": "Quantum X Shape: feature_size_xy = 100 nm",
                        "equipment_db": {"blob": "B" * (litho_api.MAX_JSON_BYTES + 1)},
                    },
                    extra_headers={"Accept-Language": "en-US"},
                )
                self.assertEqual(status_equip, 413)
                self.assertEqual(headers_equip.get("content-language") or headers_equip.get("Content-Language"), "en-US")
                self.assertEqual(headers_equip.get("vary") or headers_equip.get("Vary"), "Accept-Language")
                self.assertEqual(
                    json.loads(body_equip),
                    {
                        "code": "PAYLOAD_TOO_LARGE",
                        "detail": "Request payload exceeds the allowed limit.",
                        "message": "Request payload exceeds the allowed limit.",
                    },
                )

                status_tol, headers_tol, body_tol = self._post_json_raw(
                    "/validate",
                    {
                        "text": "Quantum X Shape: feature_size_xy = 100 nm",
                        "tolerances": {"blob": "C" * (litho_api.MAX_JSON_BYTES + 1)},
                    },
                )
                self.assertEqual(status_tol, 413)
                self.assertEqual(headers_tol.get("content-language") or headers_tol.get("Content-Language"), "pt-BR")
                self.assertEqual(json.loads(body_tol)["code"], "PAYLOAD_TOO_LARGE")

                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())

    def test_forced_failure_sanitizes_500_and_cleans_up_temp_files(self):
        secret_msg = "secret internal stack detail 98765"
        with tempfile.TemporaryDirectory() as tmp_dir:
            with (
                mock.patch.object(tempfile, "tempdir", tmp_dir),
                mock.patch.object(litho_api, "run", side_effect=RuntimeError(secret_msg)),
            ):
                before_files = set(os.listdir(tmp_dir))

                status_json, headers_json, body_json = self._post_json_raw(
                    "/validate",
                    {
                        "text": "Quantum X Shape: feature_size_xy = 100 nm",
                        "equipment_db": {"custom": {}},
                        "tolerances": {"feature_size_xy": {"tolerance_pct": 10}},
                    },
                )
                self.assertEqual(status_json, 500)
                self.assertEqual(headers_json.get("content-language") or headers_json.get("Content-Language"), "pt-BR")
                self.assertEqual(headers_json.get("vary") or headers_json.get("Vary"), "Accept-Language")
                self.assertEqual(
                    json.loads(body_json),
                    {
                        "code": "INTERNAL_VALIDATION_ERROR",
                        "detail": "Erro interno de validação.",
                        "message": "Erro interno de validação.",
                    },
                )
                self.assertNotIn(secret_msg, body_json)
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())

                status_file, headers_file, body_file = self._post_multipart(
                    "/validate/file",
                    fields=[("output_format", "json")],
                    files=[
                        (
                            "file",
                            "spec.txt",
                            b"Quantum X Shape: feature_size_xy = 100 nm\n",
                            "text/plain",
                        ),
                        ("equipment_file", "equip.json", b"{}", "application/json"),
                    ],
                    extra_headers={"Accept-Language": "en-US"},
                )
                self.assertEqual(status_file, 500)
                self.assertEqual(headers_file.get("content-language") or headers_file.get("Content-Language"), "en-US")
                self.assertEqual(headers_file.get("vary") or headers_file.get("Vary"), "Accept-Language")
                self.assertEqual(
                    json.loads(body_file),
                    {
                        "code": "INTERNAL_VALIDATION_ERROR",
                        "detail": "Internal validation error.",
                        "message": "Internal validation error.",
                    },
                )
                self.assertNotIn(secret_msg, body_file)
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())

    def test_untrusted_filename_suffix_is_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            with mock.patch.object(tempfile, "tempdir", tmp_dir):
                before_files = set(os.listdir(tmp_dir))
                for filename in ("evil.exe", "../../bad.sh", "noext"):
                    status, _, body = self._post_multipart(
                        "/validate/file",
                        fields=[("output_format", "json")],
                        files=[
                            (
                                "file",
                                filename,
                                b"Quantum X Shape: feature_size_xy = 100 nm\n",
                                "text/plain",
                            ),
                        ],
                    )
                    self.assertEqual(status, 200)
                    parsed = json.loads(body)
                    self.assertTrue(parsed["report"]["source_file"].endswith(".txt"))
                self.assertEqual(set(os.listdir(tmp_dir)) - before_files, set())


if __name__ == "__main__":
    unittest.main()
