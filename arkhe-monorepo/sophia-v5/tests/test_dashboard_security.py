"""Testes do dashboard (Flask) e da segurança (integridade)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "agents" / "python"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "dashboard"))

from sophia_local.security.integrity import IntegrityMonitor


def test_integrity_baseline_detects_new_file(tmp_path) -> None:
    src = tmp_path / "watched"
    src.mkdir()
    (src / "a.bin").write_bytes(b"content-a")

    mon = IntegrityMonitor(
        watch_dir=src,
        baseline_path=tmp_path / "file_hashes.json",
    )
    mon.build_baseline()

    # adiciona um arquivo não-baseline
    (src / "new.bin").write_bytes(b"content-new")
    alerts = mon.check_integrity()
    assert any("Novo arquivo detectado" in a for a in alerts)


def test_integrity_detects_tamper(tmp_path) -> None:
    src = tmp_path / "watched"
    src.mkdir()
    target = src / "a.bin"
    target.write_bytes(b"content-a")

    mon = IntegrityMonitor(
        watch_dir=src,
        baseline_path=tmp_path / "file_hashes.json",
    )
    mon.build_baseline()

    target.write_bytes(b"TAMPERED")
    alerts = mon.check_integrity()
    assert any("Arquivo modificado" in a for a in alerts)


def test_dashboard_status_endpoint(tmp_path, monkeypatch) -> None:
    import json

    import app as dashboard_app

    monkeypatch.chdir(tmp_path)
    dashboard_app._run_dir = tmp_path
    dashboard_app.orchestrator = dashboard_app.LocalOrchestrator(
        state_path=tmp_path / "state.json",
        ledger_path=tmp_path / "ledger.jsonl",
    )
    dashboard_app.orchestrator.run_full_cycle()

    client = dashboard_app.app.test_client()
    resp = client.get("/api/status")
    assert resp.status_code == 200
    body = json.loads(resp.data)
    assert "orchestrator" in body
    assert body["orchestrator"]["psi_C"] > 0

    health = client.get("/api/health")
    assert health.status_code == 200
    assert json.loads(health.data)["ledger_entries"] >= 1


def test_hardening_dry_run_records_commands() -> None:
    from sophia_local.security.hardening import SystemHardening

    sys_harden = SystemHardening(dry_run=True)
    applied = sys_harden.apply_hardening()
    assert applied
    assert any("iptables" in c for c in applied)
    assert any("systemctl" in c for c in applied)


def _extract_inline_script(html: str) -> str:
    import re

    matches = re.findall(r"<script\b[^>]*>(.*?)</script>", html, flags=re.DOTALL)
    inline_scripts = [m for m in matches if m.strip()]
    assert inline_scripts, "Expected inline dashboard script in GET / response"
    return inline_scripts[-1]


def _run_dashboard_renderers(script_src: str, payloads: dict) -> dict:
    """Execute the dashboard's render functions in Node with a minimal DOM shim.

    Text nodes and textContent are HTML-escaped on serialization while innerHTML
    is emitted verbatim, so any unsafe innerHTML interpolation surfaces as raw
    HTML tags when parsed with HTMLParser.
    """
    import json
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    assert node_bin is not None, "node is required to execute dashboard renderer regression tests"

    harness = r"""
const vm = require("node:vm");

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

class TextNode {
  constructor(text) {
    this.nodeType = 3;
    this._text = String(text);
  }
  toHtml() {
    return escapeHtml(this._text);
  }
  get textContent() {
    return this._text;
  }
}

class Element {
  constructor(tag, id = "") {
    this.nodeType = 1;
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.className = "";
    this.children = [];
    this._rawInnerHtml = null;
  }
  appendChild(node) {
    this._rawInnerHtml = null;
    this.children.push(node);
    return node;
  }
  append(...nodes) {
    for (const n of nodes) {
      this.appendChild(typeof n === "string" ? new TextNode(n) : n);
    }
  }
  replaceChildren(...nodes) {
    this._rawInnerHtml = null;
    this.children = [];
    this.append(...nodes);
  }
  set textContent(val) {
    this._rawInnerHtml = null;
    this.children = [new TextNode(val === null || val === undefined ? "" : String(val))];
  }
  get textContent() {
    if (this._rawInnerHtml !== null) return this._rawInnerHtml;
    return this.children.map((c) => c.textContent).join("");
  }
  set innerHTML(val) {
    this.children = [];
    this._rawInnerHtml = String(val);
  }
  get innerHTML() {
    if (this._rawInnerHtml !== null) return this._rawInnerHtml;
    return this.children.map((c) => c.toHtml()).join("");
  }
  toHtml() {
    const cls = this.className ? ` class="${escapeHtml(this.className)}"` : "";
    const idAttr = this.id ? ` id="${escapeHtml(this.id)}"` : "";
    const tag = this.tagName.toLowerCase();
    return `<${tag}${idAttr}${cls}>${this.innerHTML}</${tag}>`;
  }
}

const elements = {};
for (const id of ["orch", "temporal", "vision", "security", "health", "ts", "security-alert-live"]) {
  elements[id] = new Element("div", id);
}

const sandbox = {
  document: {
    getElementById: (id) => elements[id] || null,
    createElement: (tag) => new Element(tag),
    createTextNode: (text) => new TextNode(text),
  },
  window: {},
  fetch: () => new Promise(() => {}),
  setInterval: () => 0,
  Date,
  Number,
  String,
  Array,
  Object,
  console,
};
sandbox.globalThis = sandbox;

const input = JSON.parse(process.argv[1]);
vm.runInNewContext(input.script, sandbox);

const results = {};
for (const [caseName, data] of Object.entries(input.cases)) {
  sandbox.renderOrch(data.orchestrator);
  sandbox.renderTemporal(data.temporal);
  sandbox.renderVision(data.vision);
  sandbox.renderSecurity(data.security);
  results[caseName] = {
    orch: { html: elements.orch.innerHTML, text: elements.orch.textContent },
    temporal: { html: elements.temporal.innerHTML, text: elements.temporal.textContent },
    vision: { html: elements.vision.innerHTML, text: elements.vision.textContent },
    security: { html: elements.security.innerHTML, text: elements.security.textContent },
  };
}
process.stdout.write(JSON.stringify(results));
"""
    proc = subprocess.run(
        [node_bin, "-e", harness, json.dumps({"script": script_src, "cases": payloads})],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def test_dashboard_security_headers_and_csp_nonce(tmp_path, monkeypatch) -> None:
    import re

    import app as dashboard_app
    from sophia_local.edge_vision import EdgeVisionClient

    monkeypatch.setattr(dashboard_app, "_run_dir", tmp_path)
    monkeypatch.setattr(
        dashboard_app,
        "orchestrator",
        dashboard_app.LocalOrchestrator(
            state_path=tmp_path / "state.json",
            ledger_path=tmp_path / "ledger.jsonl",
        ),
    )
    monkeypatch.setattr(
        dashboard_app,
        "vision",
        EdgeVisionClient(detections_path=tmp_path / "edge_detections.json", ttl_s=0.0),
    )
    monkeypatch.setattr(
        dashboard_app,
        "integrity",
        IntegrityMonitor(watch_dir=tmp_path, baseline_path=tmp_path / "file_hashes.json"),
    )

    client = dashboard_app.app.test_client()

    resp1 = client.get("/")
    resp2 = client.get("/")
    assert resp1.status_code == 200
    assert resp2.status_code == 200

    for resp in (resp1, resp2):
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        csp = resp.headers.get("Content-Security-Policy", "")
        assert "default-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "frame-ancestors 'none'" in csp

        script_src_match = re.search(r"script-src\s+([^;]+)", csp)
        assert script_src_match is not None, f"Missing script-src directive in CSP: {csp}"
        script_src = script_src_match.group(1)
        assert "'self'" in script_src
        assert "'unsafe-inline'" not in script_src
        assert "'unsafe-eval'" not in script_src

    nonce1 = re.search(r"'nonce-([^']+)'", resp1.headers["Content-Security-Policy"])
    nonce2 = re.search(r"'nonce-([^']+)'", resp2.headers["Content-Security-Policy"])
    assert nonce1 is not None and nonce2 is not None
    assert nonce1.group(1) != nonce2.group(1)
    assert f'<script nonce="{nonce1.group(1)}">' in resp1.get_data(as_text=True)
    assert f'<script nonce="{nonce2.group(1)}">' in resp2.get_data(as_text=True)

    status_resp = client.get("/api/status")
    assert status_resp.status_code == 200
    assert status_resp.headers.get("Content-Security-Policy")
    assert status_resp.headers.get("X-Content-Type-Options") == "nosniff"

    template_path = Path(__file__).resolve().parents[1] / "dashboard" / "templates" / "dashboard.html"
    assert ".innerHTML" not in template_path.read_text(encoding="utf-8")


def test_dashboard_xss_payloads_rendered_as_text(tmp_path, monkeypatch) -> None:
    import json
    from html.parser import HTMLParser

    import app as dashboard_app
    from sophia_local.edge_vision import EdgeVisionClient

    class XssMarkerParser(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.marker_tags: list[tuple[str, dict[str, str | None]]] = []

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            attr_map = dict(attrs)
            if "data-xss-marker" in attr_map or tag.lower() in {"script", "img"}:
                self.marker_tags.append((tag, attr_map))

    vision_marker = '<span data-xss-marker="sophia-vision">Aleph</span>'
    alert_filename = '<span data-xss-marker="sophia-alert">watch.txt'

    detections_path = tmp_path / "edge_detections.json"
    detections_path.write_text(
        json.dumps({"detections": [{"label": vision_marker, "confidence": 0.95}]}),
        encoding="utf-8",
    )

    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    mon = IntegrityMonitor(watch_dir=watch_dir, baseline_path=tmp_path / "file_hashes.json")
    mon.build_baseline()
    (watch_dir / alert_filename).write_text("ok", encoding="utf-8")
    alerts = mon.check_integrity()
    assert any(alert_filename in a for a in alerts)

    orch = dashboard_app.LocalOrchestrator(
        state_path=tmp_path / "state.json",
        ledger_path=tmp_path / "ledger.jsonl",
    )
    orch.run_full_cycle()

    monkeypatch.setattr(dashboard_app, "_run_dir", tmp_path)
    monkeypatch.setattr(dashboard_app, "orchestrator", orch)
    monkeypatch.setattr(
        dashboard_app,
        "vision",
        EdgeVisionClient(detections_path=detections_path, ttl_s=0.0),
    )
    monkeypatch.setattr(dashboard_app, "integrity", mon)

    client = dashboard_app.app.test_client()
    index_resp = client.get("/")
    status_resp = client.get("/api/status")
    assert index_resp.status_code == 200
    assert status_resp.status_code == 200
    assert index_resp.headers.get("Content-Security-Policy")
    assert status_resp.headers.get("Content-Security-Policy")

    data = json.loads(status_resp.data)
    assert data["vision"]["detections"][0]["label"] == vision_marker
    assert any(alert_filename in a for a in data["security"]["alerts"])

    script_src = _extract_inline_script(index_resp.get_data(as_text=True))
    rendered = _run_dashboard_renderers(
        script_src,
        {
            "live": data,
            "nulls": {
                "orchestrator": None,
                "temporal": None,
                "vision": None,
                "security": None,
            },
            "edge": {
                "orchestrator": {
                    "psi_C": None,
                    "q_coefficient": "not-a-num",
                    "global_coherence": 0.5,
                    "decoherence_time": 1.25,
                    "running": False,
                },
                "temporal": {
                    "ledger_entries": 0,
                    "ledger_verified": False,
                    "last_seal": None,
                },
                "vision": {
                    "camera_path": "",
                    "detections": [{"label": None, "confidence": None}],
                },
                "security": {
                    "alerts": ['<img src=x onerror=alert(1)> & "quote"'],
                    "baseline": None,
                },
            },
        },
    )

    for section in ("orch", "temporal", "vision", "security"):
        parser = XssMarkerParser()
        parser.feed(rendered["live"][section]["html"])
        assert parser.marker_tags == [], f"Unexpected injected tag in {section}: {parser.marker_tags}"

    assert vision_marker in rendered["live"]["vision"]["text"]
    assert alert_filename in rendered["live"]["security"]["text"]

    assert "sem dados" in rendered["nulls"]["orch"]["text"]
    assert "sem dados" in rendered["nulls"]["temporal"]["text"]
    assert "sem detecções" in rendered["nulls"]["vision"]["text"]
    assert "sem alertas" in rendered["nulls"]["security"]["text"]
    assert "-" in rendered["nulls"]["vision"]["text"]
    assert "-" in rendered["nulls"]["security"]["text"]

    edge_sec_parser = XssMarkerParser()
    edge_sec_parser.feed(rendered["edge"]["security"]["html"])
    assert edge_sec_parser.marker_tags == []
    assert '<img src=x onerror=alert(1)> & "quote"' in rendered["edge"]["security"]["text"]
    assert "0" in rendered["edge"]["temporal"]["text"]
    assert "-" in rendered["edge"]["temporal"]["text"]
    assert "-" in rendered["edge"]["security"]["text"]