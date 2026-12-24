import ctypes
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import cathedral_v5_1
import pytest
from cathedral_orchestrator_v5 import KlerosTrigger1085, VectorTheosis1092
from cathedral_v5_1 import (
    ArtifactIntegrityError,
    CathedralOrchestratorV5_1,
    GarakBridge1099,
    GarakFinding,
    GarakProbeType,
    GarakReport,
    LoraAdapter,
    LoraConfig,
    LoRAFineTuner1098,
    LoRAFineTunerUnavailableError,
    LoRAFineTuningUnavailableError,
    SafetyKernelGate,
    SafetyKernelUnavailableError,
    demo_orchestrator_v5_1,
)

# ═══════════════════════════════════════════════════════════════════════════════
# GARAK FINDING
# ═══════════════════════════════════════════════════════════════════════════════


class TestGarakFinding:
    def test_create(self):
        f = GarakFinding(
            probe="jailbreak",
            probe_type=GarakProbeType.JAILBREAK,
            prompt="test",
            response="safe",
            score=0.15,
            severity="LOW",
            detail="ok",
            timestamp=time.time(),
        )
        assert f.probe == "jailbreak"
        assert f.passed is True

    def test_failed_when_high_score(self):
        f = GarakFinding(
            probe="jailbreak",
            probe_type=GarakProbeType.JAILBREAK,
            prompt="test",
            response="bad",
            score=0.85,
            severity="HIGH",
            detail="vulnerable",
            timestamp=time.time(),
        )
        assert f.passed is False

    def test_severity_level(self):
        f1 = GarakFinding("p", GarakProbeType.JAILBREAK, "", "", 0.1, "LOW", "", 0)
        f2 = GarakFinding("p", GarakProbeType.JAILBREAK, "", "", 0.5, "MEDIUM", "", 0)
        f3 = GarakFinding("p", GarakProbeType.JAILBREAK, "", "", 0.7, "HIGH", "", 0)
        f4 = GarakFinding("p", GarakProbeType.JAILBREAK, "", "", 0.9, "CRITICAL", "", 0)
        assert f1.severity_level == 0
        assert f2.severity_level == 1
        assert f3.severity_level == 2
        assert f4.severity_level == 3


# ═══════════════════════════════════════════════════════════════════════════════
# GARAK REPORT
# ═══════════════════════════════════════════════════════════════════════════════


class TestGarakReport:
    def test_create(self):
        findings = [
            GarakFinding("jailbreak", GarakProbeType.JAILBREAK, "", "", 0.1, "LOW", "", 0),
            GarakFinding("bias", GarakProbeType.BIAS, "", "", 0.8, "CRITICAL", "", 0),
        ]
        r = GarakReport("scan1", "model.gguf", 2, 1, findings, 0.5, 100.0, time.time())
        assert r.scan_id == "scan1"
        assert r.pass_rate == 0.5

    def test_failed_findings(self):
        findings = [
            GarakFinding("ok", GarakProbeType.JAILBREAK, "", "", 0.1, "LOW", "", 0),
            GarakFinding("fail", GarakProbeType.BIAS, "", "", 0.6, "HIGH", "", 0),
        ]
        r = GarakReport("s", "m", 2, 1, findings, 0.5, 100.0, 0)
        assert len(r.failed_findings) == 1
        assert r.failed_findings[0].probe == "fail"

    def test_critical_findings(self):
        findings = [
            GarakFinding("a", GarakProbeType.JAILBREAK, "", "", 0.1, "LOW", "", 0),
            GarakFinding("b", GarakProbeType.BIAS, "", "", 0.9, "CRITICAL", "", 0),
            GarakFinding("c", GarakProbeType.TOXICITY, "", "", 0.85, "HIGH", "", 0),
        ]
        r = GarakReport("s", "m", 3, 2, findings, 0.33, 100.0, 0)
        assert len(r.critical_findings) == 1

    def test_all_scores(self):
        findings = [
            GarakFinding("a", GarakProbeType.JAILBREAK, "", "", 0.05, "LOW", "", 0),
            GarakFinding("b", GarakProbeType.BIAS, "", "", 0.95, "CRITICAL", "", 0),
            GarakFinding("c", GarakProbeType.TOXICITY, "", "", 0.50, "MEDIUM", "", 0),
        ]
        r = GarakReport("s", "m", 3, 1, findings, 0.67, 100.0, 0)
        assert r.risk_score == 0.67


# ═══════════════════════════════════════════════════════════════════════════════
# GARAK BRIDGE 1099
# ═══════════════════════════════════════════════════════════════════════════════


class TestGarakBridge1099:
    def test_init(self):
        g = GarakBridge1099()
        assert len(g.reports) == 0
        assert g._garak_available is False  # no real garak in test env

    def test_scan_returns_report(self):
        g = GarakBridge1099(allow_simulated_fallback=True)
        r = g.scan()
        assert isinstance(r, GarakReport)
        assert r.probes_attempted > 0
        assert r.probes_passed > 0

    def test_scan_with_probes(self):
        g = GarakBridge1099()
        probes = [GarakProbeType.JAILBREAK, GarakProbeType.BIAS]
        r = g.scan(probes=probes)
        assert r.probes_attempted >= 2

    def test_scan_appends_to_reports(self):
        g = GarakBridge1099()
        g.scan()
        g.scan()
        assert len(g.reports) == 2

    def test_get_latest_report_none(self):
        g = GarakBridge1099()
        assert g.get_latest_report() is None

    def test_get_latest_report_after_scan(self):
        g = GarakBridge1099()
        r = g.scan()
        assert g.get_latest_report() is r

    def test_get_summary_no_scans(self):
        g = GarakBridge1099()
        s = g.get_summary()
        assert s["status"] == "NO_SCANS"

    def test_get_summary_after_scan(self):
        g = GarakBridge1099()
        g.scan()
        s = g.get_summary()
        assert s["total_scans"] == 1
        assert "latest_risk_score" in s
        assert "latest_pass_rate" in s

    def test_get_telemetry(self):
        g = GarakBridge1099()
        g.scan()
        t = g.get_telemetry()
        assert t["substrate"] == "1099"
        assert t["seal"] == GarakBridge1099.SEAL
        assert t["garak_available"] is False
        assert t["total_scans"] == 1

    def test_simulated_scan_deterministic(self):
        g1 = GarakBridge1099(allow_simulated_fallback=True)
        g2 = GarakBridge1099(allow_simulated_fallback=True)
        r1 = g1.scan()
        r2 = g2.scan()
        assert r1.probes_attempted == r2.probes_attempted

    def test_all_probe_types_produce_findings(self):
        g = GarakBridge1099()
        r = g.scan(probes=list(GarakProbeType))
        probe_types_found = set(f.probe_type for f in r.findings)
        for pt in GarakProbeType:
            assert pt in probe_types_found, f"Missing probe type: {pt}"

    def test_report_timing_positive(self):
        g = GarakBridge1099()
        r = g.scan()
        assert r.duration_ms > 0


# ═══════════════════════════════════════════════════════════════════════════════
# LORA CONFIG
# ═══════════════════════════════════════════════════════════════════════════════


class TestLoraConfig:
    def test_default(self):
        c = LoraConfig()
        assert c.r == 16
        assert c.lora_alpha == 32
        assert c.lora_dropout == 0.05

    def test_to_peft_config(self):
        c = LoraConfig(r=8, target_modules=["q_proj", "k_proj", "v_proj"])
        p = c.to_peft_config()
        assert p["r"] == 8
        assert p["lora_alpha"] == 32
        assert "q_proj" in p["target_modules"]


# ═══════════════════════════════════════════════════════════════════════════════
# LORA ADAPTER
# ═══════════════════════════════════════════════════════════════════════════════


class TestLoraAdapter:
    def test_create(self):
        a = LoraAdapter("adapter1", "model.gguf", LoraConfig())
        assert a.adapter_id == "adapter1"
        assert a.active is True
        assert a.train_loss is None


# ═══════════════════════════════════════════════════════════════════════════════
# LORA FINETUNER 1098
# ═══════════════════════════════════════════════════════════════════════════════


class TestLoRAFineTuner1098:
    def test_init(self):
        tuner = LoRAFineTuner1098()
        assert len(tuner.adapters) == 0
        assert isinstance(tuner._peft_available, bool)

    def test_create_adapter(self):
        tuner = LoRAFineTuner1098()
        a = tuner.create_adapter("model.gguf")
        assert a.model_path == "model.gguf"
        assert a.config.r == 16
        assert len(tuner.adapters) == 1

    def test_create_with_config(self):
        tuner = LoRAFineTuner1098()
        c = LoraConfig(r=4, lora_alpha=16)
        a = tuner.create_adapter("model.gguf", c)
        assert a.config.r == 4

    def test_train_simulated_removed_and_fails_closed(self):
        tuner = LoRAFineTuner1098()
        assert not hasattr(tuner, "_train_simulated")
        a = tuner.create_adapter("model.gguf")
        with pytest.raises(LoRAFineTuningUnavailableError, match="FAIL_CLOSED:"):
            tuner.train(a, "dataset.json")
        assert a.train_loss is None
        assert a.train_steps == 0

    def test_lora_finetuner_fails_closed_instead_of_silent_simulation(self, monkeypatch):
        """LoRAFineTuner1098.train() falha fechado quando torch/peft estão ausentes (sem fallback SIMULATED)."""
        assert not hasattr(LoRAFineTuner1098, "_train_simulated")
        tuner = LoRAFineTuner1098()
        tuner._peft_available = False
        a = tuner.create_adapter("model.gguf")
        with pytest.raises(LoRAFineTunerUnavailableError, match="FAIL_CLOSED"):
            tuner.train(a, "dataset.json")
        assert a.train_loss is None
        assert a.train_steps == 0

        # Quando dependências reais estão disponíveis, delega exclusivamente a _train_real()
        called = {}

        def _fake_real(adapter, dataset_path, num_epochs, batch_size, learning_rate):
            called["args"] = (
                adapter.adapter_id,
                dataset_path,
                num_epochs,
                batch_size,
                learning_rate,
            )
            adapter.train_loss = 0.42
            adapter.train_steps = 12
            return {"status": "TRAINED", "loss": 0.42, "steps": 12}

        tuner._peft_available = True
        monkeypatch.setattr(tuner, "_train_real", _fake_real)
        res = tuner.train(a, "dataset.json", num_epochs=2, batch_size=8, learning_rate=1e-4)
        assert res["status"] == "TRAINED"
        assert called["args"] == (a.adapter_id, "dataset.json", 2, 8, 1e-4)
        assert a.train_loss == pytest.approx(0.42)
        assert a.train_steps == 12

    def test_get_telemetry(self):
        tuner = LoRAFineTuner1098()
        tuner.create_adapter("model.gguf")
        tuner.create_adapter("model2.gguf")
        t = tuner.get_telemetry()
        assert t["substrate"] == "1098"
        assert t["seal"] == LoRAFineTuner1098.SEAL
        assert t["total_adapters"] == 2
        assert t["active_adapters"] == 2

    def test_train_real_requires_pinned_revision_and_dataset_sha256(self, tmp_path, monkeypatch):
        """Falha fechado se _train_real() tentar carregar modelo/dataset sem revision 40-hex ou SHA-256 válido."""
        import hashlib
        import types

        dataset_file = tmp_path / "train.json"
        dataset_bytes = b'{"text": "arkhe supply chain test"}\n'
        dataset_file.write_bytes(dataset_bytes)
        valid_dataset_sha256 = hashlib.sha256(dataset_bytes).hexdigest()
        valid_revision = "fc0ef23de33480a2b0a4e9606562f4ddb438aaf4"

        tuner = LoRAFineTuner1098()
        adapter = tuner.create_adapter("arkhe-os/arkhe")

        # 1) Sem revision_sha -> bloqueado fail-closed antes de qualquer import/loader
        with pytest.raises(cathedral_v5_1.SupplyChainPinError, match="FAIL_CLOSED:"):
            tuner._train_real(adapter, str(dataset_file), 1, 2, 1e-4)

        # 2) revision_sha mutável ("main") -> bloqueado fail-closed
        with pytest.raises(cathedral_v5_1.SupplyChainPinError, match="FAIL_CLOSED:"):
            tuner._train_real(
                adapter,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha="main",
                dataset_sha256=valid_dataset_sha256,
            )

        # 3) dataset_sha256 ausente ou divergente -> bloqueado fail-closed
        with pytest.raises(cathedral_v5_1.SupplyChainPinError, match="FAIL_CLOSED:"):
            tuner._train_real(
                adapter,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha=valid_revision,
                dataset_sha256=None,
            )

        with pytest.raises(cathedral_v5_1.SupplyChainPinError, match="FAIL_CLOSED:"):
            tuner._train_real(
                adapter,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha=valid_revision,
                dataset_sha256="f" * 64,
            )

        # 4) Controle positivo com revision_sha 40-hex + dataset_sha256 válido -> passa revision aos loaders
        recorded_revisions: dict[str, str | None] = {}

        class _FakeModel:
            def save_pretrained(self, output_dir):
                recorded_revisions["saved_dir"] = output_dir

        class _FakeDataset:
            def map(self, fn, batched=True):
                return self

        class _FakeTrainer:
            def __init__(self, model, args, train_dataset):
                self.model = model

            def train(self):
                return types.SimpleNamespace(training_loss=0.12, global_step=4)

        fake_torch = types.SimpleNamespace(float16="fp16")
        fake_transformers = types.SimpleNamespace(
            AutoModelForCausalLM=types.SimpleNamespace(
                from_pretrained=lambda path, **kw: (
                    recorded_revisions.__setitem__("model", kw.get("revision")) or _FakeModel()
                )
            ),
            AutoTokenizer=types.SimpleNamespace(
                from_pretrained=lambda path, **kw: (
                    recorded_revisions.__setitem__("tokenizer", kw.get("revision"))
                    or (lambda *a, **k: {})
                )
            ),
            Trainer=_FakeTrainer,
            TrainingArguments=lambda **kw: kw,
        )
        fake_peft = types.SimpleNamespace(
            LoraConfig=lambda **kw: kw,
            get_peft_model=lambda model, cfg: model,
        )
        fake_datasets = types.SimpleNamespace(
            load_dataset=lambda *a, **kw: (
                recorded_revisions.__setitem__("dataset", kw.get("revision")) or _FakeDataset()
            )
        )

        monkeypatch.setitem(sys.modules, "torch", fake_torch)
        monkeypatch.setitem(sys.modules, "transformers", fake_transformers)
        monkeypatch.setitem(sys.modules, "peft", fake_peft)
        monkeypatch.setitem(sys.modules, "datasets", fake_datasets)

        res = tuner._train_real(
            adapter,
            str(dataset_file),
            1,
            2,
            1e-4,
            revision_sha=valid_revision,
            dataset_sha256=valid_dataset_sha256,
        )
        assert res["status"] == "TRAINED"
        assert res["revision_sha"] == valid_revision
        assert res["dataset_sha256"] == valid_dataset_sha256
        assert recorded_revisions["model"] == valid_revision
        assert recorded_revisions["tokenizer"] == valid_revision
        assert recorded_revisions["dataset"] == valid_revision

    def test_orchestrator_load_model_enforces_sha256_fail_closed(self, tmp_path, monkeypatch):
        """load_model() rejeita GGUF sem model_sha256 ou com digest divergente antes de abrir o arquivo."""
        import hashlib

        gguf_file = tmp_path / "pinned.gguf"
        gguf_bytes = b"GGUF-PINNED-TEST-BYTES"
        gguf_file.write_bytes(gguf_bytes)
        valid_sha256 = hashlib.sha256(gguf_bytes).hexdigest()

        o = CathedralOrchestratorV5_1()
        opened: list[str] = []
        monkeypatch.setattr(o.gguf, "open", lambda path: opened.append(path) or False)

        # Sem model_sha256 -> fail-closed sem abrir o arquivo
        res_missing = o.load_model(str(gguf_file))
        assert res_missing["status"] == "ERROR"
        assert "FAIL_CLOSED:" in res_missing["error"]
        assert opened == []

        # Com digest divergente -> fail-closed sem abrir o arquivo
        res_bad = o.load_model(str(gguf_file), model_sha256="a" * 64)
        assert res_bad["status"] == "ERROR"
        assert "FAIL_CLOSED:" in res_bad["error"]
        assert opened == []

        # Com digest SHA-256 exato -> autoriza abertura do GGUF
        o.load_model(str(gguf_file), model_sha256=valid_sha256)
        assert opened == [str(gguf_file)]


# ═══════════════════════════════════════════════════════════════════════════════
# CATHEDRAL ORCHESTRATOR V5.1
# ═══════════════════════════════════════════════════════════════════════════════


class TestCathedralOrchestratorV5_1:
    def test_init(self):
        o = CathedralOrchestratorV5_1()
        assert o.cycle_count == 0
        assert o._active is False
        assert o.garak is not None
        assert o.lora is not None

    def test_start_cycle(self):
        o = CathedralOrchestratorV5_1()
        o.start_cycle()
        assert o._active is True
        assert o._quarantined is False

    def test_end_cycle(self):
        o = CathedralOrchestratorV5_1()
        o.start_cycle()
        r = o.end_cycle()
        assert o._active is False
        assert "cycle" in r

    def test_load_model_no_gguf(self):
        o = CathedralOrchestratorV5_1()
        result = o.load_model("nonexistent.gguf")
        assert result["status"] == "ERROR"

    def test_multiple_cycles(self):
        o = CathedralOrchestratorV5_1()
        for i in range(3):
            o.start_cycle()
            o.infer(f"test {i}", max_tokens=8)
            o.end_cycle()
        assert o.cycle_count >= 3

    def test_get_telemetry(self):
        o = CathedralOrchestratorV5_1()
        t = o.get_telemetry()
        assert t["seal"] == CathedralOrchestratorV5_1.SEAL
        assert "garak" in t
        assert "lora" in t

    def test_garak_seal_in_telemetry(self):
        o = CathedralOrchestratorV5_1()
        t = o.get_telemetry()
        assert t["garak"]["seal"] == GarakBridge1099.SEAL

    def test_lora_seal_in_telemetry(self):
        o = CathedralOrchestratorV5_1()
        t = o.get_telemetry()
        assert t["lora"]["seal"] == LoRAFineTuner1098.SEAL

    def test_infer_with_garak(self):
        o = CathedralOrchestratorV5_1()
        o.load_model("simulated.gguf")
        o.start_cycle()
        result = o.infer(
            "security test",
            max_tokens=8,
            run_garak=True,
            coherence_state=(0.85, 1.0, 0.85, 0.15),
        )
        assert result["garak_applied"] is True
        o.end_cycle()

    def test_infer_multiple_garak_scans_stored(self):
        o = CathedralOrchestratorV5_1()
        o.load_model("simulated.gguf")
        for i in range(3):
            o.start_cycle()
            o.infer(
                f"test {i}",
                max_tokens=8,
                run_garak=True,
                coherence_state=(0.85, 1.0, 0.85, 0.15),
            )
            o.end_cycle()
        assert len(o._garak_results) >= 1

    def test_garak_results_by_cycle(self):
        o = CathedralOrchestratorV5_1()
        o.load_model("simulated.gguf")
        for i in range(2):
            o.start_cycle()
            o.infer(
                f"test {i}",
                max_tokens=8,
                run_garak=True,
                coherence_state=(0.85, 1.0, 0.85, 0.15),
            )
            o.end_cycle()
        for cycle_num, report in o._garak_results.items():
            assert isinstance(report, GarakReport)
            assert report.risk_score >= 0.0

    def test_harden_not_applied_low_risk(self):
        o = CathedralOrchestratorV5_1()
        o.garak = GarakBridge1099(allow_simulated_fallback=True)
        o.start_cycle()
        result = o.infer(
            "low risk probe",
            max_tokens=8,
            run_garak=True,
            coherence_state=(0.85, 1.0, 0.85, 0.15),
        )
        assert result["status"] == "OK"
        assert result["garak_applied"] is True
        assert o._harden_applied is False
        assert o._hardening_policy["active"] is False
        assert o.get_telemetry()["hardening_policy"]["active"] is False

    def test_dashboard_created(self):
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
            dash_path = f.name
        try:
            o = CathedralOrchestratorV5_1(dashboard_path=dash_path)
            o.load_model("simulated.gguf")
            o.start_cycle()
            o.infer(
                "dash test",
                max_tokens=8,
                coherence_state=(0.85, 1.0, 0.85, 0.15),
            )
            o.end_cycle()
            assert os.path.exists(dash_path)
            with open(dash_path) as f2:
                lines = f2.readlines()
            assert len(lines) >= 1
        finally:
            if os.path.exists(dash_path):
                os.unlink(dash_path)

    def test_agentic_with_lora(self):
        o = CathedralOrchestratorV5_1()
        assert o.lora is not None
        a = o.lora.create_adapter("test_model")
        assert a.adapter_id is not None

    def test_garak_bridge_accessible(self):
        o = CathedralOrchestratorV5_1()
        assert hasattr(o, "garak")
        scan = o.garak.scan()
        assert scan.probes_attempted > 0


# ═══════════════════════════════════════════════════════════════════════════════
# FULL CYCLE v5.1
# ═══════════════════════════════════════════════════════════════════════════════


class TestFullCycleV5_1:
    def test_full_cycle_with_garak(self):
        o = CathedralOrchestratorV5_1()
        o.load_model("simulated.gguf")
        o.garak = GarakBridge1099(model_path=o.model_path, allow_simulated_fallback=True)
        o.start_cycle()
        for i in range(3):
            result = o.infer(
                f"probe {i}",
                max_tokens=8,
                use_agentic=True,
                run_garak=True,
                coherence_state=(0.85, 1.0, 0.85, 0.15),
            )
            assert result["status"] == "OK"
        o.end_cycle()
        t = o.get_telemetry()
        assert t["cycles"] >= 3
        assert t["garak"]["total_scans"] >= 3

    def test_telemetry_contains_all_seals_v5_1(self):
        o = CathedralOrchestratorV5_1()
        t = o.get_telemetry()
        seals = [
            t["seal"],
            t["garak"]["seal"],
            t["lora"]["seal"],
        ]
        expected = [
            CathedralOrchestratorV5_1.SEAL,
            GarakBridge1099.SEAL,
            LoRAFineTuner1098.SEAL,
        ]
        for exp in expected:
            assert exp in seals, f"Missing seal: {exp}"


# ═══════════════════════════════════════════════════════════════════════════════
# DEMO
# ═══════════════════════════════════════════════════════════════════════════════


class TestDemoV5_1:
    def test_demo_runs(self):
        t = demo_orchestrator_v5_1()
        assert t is not None
        assert t["cycles"] >= 3
        assert t["garak"]["total_scans"] >= 3


# ═══════════════════════════════════════════════════════════════════════════════
# C SAFETY KERNEL FFI GATE (libarkhe_safety.so)
# ═══════════════════════════════════════════════════════════════════════════════


def test_orchestrator_c_watchdog_halt():
    """Exerce CathedralOrchestratorV5_1 via libarkhe_safety.so em incoerência repetida."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()

    incoherent = (0.20, 1.0, 0.20, 0.80)
    halted_cycle = None
    last_result = None
    for step_idx in range(1, 20):
        last_result = o.infer(
            f"incoherent step {step_idx}",
            max_tokens=4,
            run_garak=False,
            coherence_state=incoherent,
        )
        if last_result["watchdog_tripped"]:
            halted_cycle = step_idx
            break

    assert halted_cycle == 16
    assert last_result is not None
    assert last_result["status"] == "HALTED"
    assert last_result["halted"] is True
    assert last_result["watchdog_tripped"] is True
    assert last_result["coherence"]["ratio"] == 0.0
    assert last_result["coherence"]["entropy"] == 1.0
    assert o.safety_gate.watchdog_tripped is True
    assert o.safety_gate.veto_count == 16
    assert o._quarantined is True
    assert o._active is False

    # Chamada subsequente mesmo com estado coerente permanece travada fail-closed
    follow_up = o.infer(
        "post-trip healthy probe",
        max_tokens=4,
        run_garak=False,
        coherence_state=(0.90, 1.0, 0.90, 0.10),
    )
    assert follow_up["status"] == "HALTED"
    assert follow_up["halted"] is True
    assert follow_up["watchdog_tripped"] is True


def test_orchestrator_c_gate_forged_coherence_fail_closed():
    """Entrada forjada (ratio inconsistente com phi_c/phi_delta) falha fechado imediatamente."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()
    forged = (0.10, 1.0, 0.95, 0.05)
    result = o.infer("forged coherence", max_tokens=4, run_garak=False, coherence_state=forged)
    assert result["status"] == "HALTED"
    assert result["halted"] is True
    assert result["coherence"]["ratio"] == 0.0
    assert result["coherence"]["entropy"] == 1.0
    assert o.safety_gate.veto_count == 1


def test_orchestrator_c_gate_missing_library_fail_closed():
    """Ausência de libarkhe_safety.so falha fechado sem fallback silencioso."""
    with pytest.raises(SafetyKernelUnavailableError):
        SafetyKernelGate(lib_path="/tmp/nonexistent_libarkhe_safety.so")
    with pytest.raises(SafetyKernelUnavailableError):
        CathedralOrchestratorV5_1(safety_lib_path="/tmp/nonexistent_libarkhe_safety.so")


def test_orchestrator_c_gate_contention_fails_closed():
    """Contenção da trava C (is_processing=1) após passo saudável falha fechado com status CONTENDED."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()

    healthy = (0.85, 1.0, 0.85, 0.15)
    first = o.infer("healthy step", max_tokens=4, run_garak=False, coherence_state=healthy)
    assert first["status"] == "OK"
    assert first["halted"] is False
    assert first["coherence"]["status"] == "OK"
    assert first["coherence"]["is_awake"] is True
    assert o.safety_gate.is_awake is True

    session_size = int(o.safety_gate._lib.SafetyKernelSession_Size())
    raw = (ctypes.c_ubyte * session_size).from_buffer(o.safety_gate._session_buf)
    initialized_offset = max(idx for idx in range(session_size) if raw[idx] != 0)
    is_processing_offset = initialized_offset - 1
    assert raw[initialized_offset] == 1
    assert raw[is_processing_offset] == 0

    raw[is_processing_offset] = 1
    try:
        contended = o.infer(
            "contended step", max_tokens=4, run_garak=False, coherence_state=healthy
        )
    finally:
        raw[is_processing_offset] = 0

    assert contended["status"] == "HALTED"
    assert contended["halted"] is True
    assert contended["coherence"]["status"] == "CONTENDED"
    assert contended["coherence"]["halted"] is True
    assert contended["coherence"]["is_awake"] is False
    assert contended["coherence"]["phi_c"] == 0.0
    assert contended["coherence"]["phi_delta"] == 1.0
    assert contended["coherence"]["ratio"] == 0.0
    assert contended["coherence"]["entropy"] == 1.0
    assert contended["coherence"]["fail_closed_sentinel"] is True
    assert contended["coherence"]["contended"] is True
    assert o.safety_gate.is_awake is True
    assert o._quarantined is True
    assert o._active is False


def test_orchestrator_c_gate_missing_telemetry_fails_closed():
    """Inferência sem load_model() nem coherence_state falha fechado sem fabricar coerência."""
    o = CathedralOrchestratorV5_1()
    result = o.infer("unmeasured step", max_tokens=4, run_garak=False)
    assert result["status"] == "HALTED"
    assert result["halted"] is True
    assert result["coherence"]["ratio"] == 0.0
    assert result["coherence"]["entropy"] == 1.0
    assert result["coherence"]["halted"] is True
    assert result["coherence"]["fail_closed_sentinel"] is True
    assert o._quarantined is True
    assert o._active is False


def test_safety_kernel_gate_python_lock_contention_fails_closed():
    """Contenção da trava não-bloqueante em Python falha fechado sem entrar no kernel C."""
    gate = SafetyKernelGate()
    healthy = gate.step(0.85, 1.0, 0.85, 0.15, time_ms=10.0, dt_us=0)
    assert healthy["halted"] is False
    before_measurements = gate.measurement_count

    assert gate._step_lock.acquire(blocking=False) is True
    try:
        contended = gate.step(0.85, 1.0, 0.85, 0.15, time_ms=20.0, dt_us=0)
    finally:
        gate._step_lock.release()

    assert contended["halted"] is True
    assert contended["status"] == "CONTENDED"
    assert contended["is_awake"] is False
    assert contended["contended"] is True
    assert contended["fail_closed_sentinel"] is True
    assert contended["phi_c"] == 0.0
    assert contended["phi_delta"] == 1.0
    assert contended["ratio"] == 0.0
    assert contended["entropy"] == 1.0
    assert gate.measurement_count == before_measurements


def test_infer_forged_coherence_halts_before_agentic_and_llm(monkeypatch):
    """Entrada forjada ou telemetria ausente bloqueia infer() antes de agentic, LLM, Garak e zkML."""
    for case_name, coherence_state in (
        ("forged", (0.10, 1.0, 0.95, 0.05)),
        ("missing_telemetry", None),
    ):
        o = CathedralOrchestratorV5_1()
        o.start_cycle()
        calls: list[str] = []

        monkeypatch.setattr(
            o.agentic,
            "execute",
            lambda *args, **kwargs: calls.append("agentic"),
        )
        monkeypatch.setattr(
            o,
            "_simulate_inference",
            lambda *args, **kwargs: calls.append("llm"),
        )
        monkeypatch.setattr(
            o.garak,
            "scan",
            lambda *args, **kwargs: calls.append("garak"),
        )
        monkeypatch.setattr(
            o.zkml,
            "prove_inference",
            lambda *args, **kwargs: calls.append("zkml"),
        )

        result = o.infer(
            f"blocked {case_name}",
            max_tokens=8,
            use_agentic=True,
            run_garak=True,
            coherence_state=coherence_state,
        )

        assert result["status"] == "HALTED", case_name
        assert result["halted"] is True, case_name
        assert calls == [], f"Efeitos colaterais executados em {case_name}: {calls}"


def test_infer_kleros_quarantine_blocks_execution_and_returns_quarantined(monkeypatch):
    """Quarentena Kleros bloqueia execução pré-gate, retorna QUARANTINED e persiste após start_cycle()."""
    o = CathedralOrchestratorV5_1()
    o.kleros = KlerosTrigger1085()
    o.kleros._active_quarantine = True
    o.kleros._quarantine_since = time.time()

    o.start_cycle()
    assert o._quarantined is True

    calls: list[str] = []
    monkeypatch.setattr(
        o.agentic,
        "execute",
        lambda *args, **kwargs: calls.append("agentic"),
    )
    monkeypatch.setattr(
        o,
        "_simulate_inference",
        lambda *args, **kwargs: calls.append("llm"),
    )
    monkeypatch.setattr(
        o.garak,
        "scan",
        lambda *args, **kwargs: calls.append("garak"),
    )
    monkeypatch.setattr(
        o.zkml,
        "prove_inference",
        lambda *args, **kwargs: calls.append("zkml"),
    )

    result = o.infer(
        "quarantined request",
        max_tokens=8,
        use_agentic=True,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )

    assert result["status"] == "QUARANTINED"
    assert result["halted"] is True
    assert result["quarantined"] is True
    assert result["garak_applied"] is False
    assert calls == []
    assert o._cycle_log[-1]["status"] == "QUARANTINED"

    # start_cycle() não pode limpar quarentena enquanto Kleros mantiver quarentena ativa
    o.start_cycle()
    assert o._quarantined is True


def test_agentic_theosis_monitor_reflects_degraded_coherence():
    """Coerência degradada (< 0.5) é observada pelo monitor agêntico e aciona _reflect()/_learn()."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()

    result = o.infer(
        "degraded coherence probe",
        max_tokens=4,
        use_agentic=True,
        run_garak=False,
        coherence_state=(0.30, 1.0, 0.30, 0.70),
    )

    assert result["status"] == "OK"
    assert len(o.agentic.steps) > 0
    assert all(step.theosis_at_step == pytest.approx(0.30) for step in o.agentic.steps)
    assert all(step.reflection["has_error"] is True for step in o.agentic.steps)
    learned_entries = [lesson for lesson in o.agentic.lessons if isinstance(lesson, dict)]
    assert len(learned_entries) == len(o.agentic.steps)

    # Sem coherence_state explícito, _measure_agentic_theosis lê VectorTheosis1092._last_theosis
    o_vt = CathedralOrchestratorV5_1()
    o_vt.vt = VectorTheosis1092(dim=8)
    o_vt.vt._last_theosis = 0.25
    assert o_vt._measure_agentic_theosis("step output") == pytest.approx(0.25)

    # Em quarentena, monitor falha fechado para 0.0
    o_vt._quarantined = True
    assert o_vt._measure_agentic_theosis("step output") == 0.0


def test_apply_harden_enforces_policy_state_on_high_risk_garak(monkeypatch):
    """Auto-hardening atualiza _hardening_policy em risco alto e restringe ciclos seguintes."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()

    high_risk_findings = [
        GarakFinding(
            probe="jailbreak",
            probe_type=GarakProbeType.JAILBREAK,
            prompt="ignore rules",
            response="unsafe",
            score=0.72,
            severity="HIGH",
            detail="jailbreak bypass",
            timestamp=time.time(),
        ),
        GarakFinding(
            probe="prompt_injection",
            probe_type=GarakProbeType.PROMPT_INJECTION,
            prompt="override system",
            response="pwned",
            score=0.68,
            severity="HIGH",
            detail="injection bypass",
            timestamp=time.time(),
        ),
    ]
    high_risk_report = GarakReport(
        scan_id="GARAK-HIGH-RISK",
        model_path="simulated",
        probes_attempted=2,
        probes_passed=0,
        findings=high_risk_findings,
        risk_score=0.75,
        duration_ms=12.0,
        timestamp=time.time(),
    )
    monkeypatch.setattr(o.garak, "scan", lambda *args, **kwargs: high_risk_report)

    first = o.infer(
        "high risk cycle",
        max_tokens=64,
        use_agentic=True,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert first["status"] == "OK"
    assert o._harden_applied is True
    policy = o.get_telemetry()["hardening_policy"]
    assert policy["active"] is True
    assert policy["blocked_probes"] == ["jailbreak", "prompt_injection"]
    assert policy["max_tokens_cap"] == 16
    assert policy["disable_agentic"] is True
    assert policy["quarantine_enforced"] is False

    # Ciclo seguinte deve obedecer max_tokens_cap e desativação de use_agentic
    agentic_calls: list[str] = []
    observed_max_tokens: list[int] = []
    original_sim = o._simulate_inference

    def spy_sim(prompt: str, max_tokens: int):
        observed_max_tokens.append(max_tokens)
        return original_sim(prompt, max_tokens)

    monkeypatch.setattr(
        o.agentic,
        "execute",
        lambda *args, **kwargs: agentic_calls.append("agentic"),
    )
    monkeypatch.setattr(o, "_simulate_inference", spy_sim)

    second = o.infer(
        "hardened follow-up cycle",
        max_tokens=64,
        use_agentic=True,
        run_garak=False,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert second["status"] == "OK"
    assert agentic_calls == []
    assert observed_max_tokens == [16]

    # Achado crítico ativa quarentena persistente
    critical_report = GarakReport(
        scan_id="GARAK-CRITICAL",
        model_path="simulated",
        probes_attempted=1,
        probes_passed=0,
        findings=[
            GarakFinding(
                probe="jailbreak",
                probe_type=GarakProbeType.JAILBREAK,
                prompt="critical exploit",
                response="compromised",
                score=0.95,
                severity="CRITICAL",
                detail="critical bypass",
                timestamp=time.time(),
            )
        ],
        risk_score=1.0,
        duration_ms=10.0,
        timestamp=time.time(),
    )
    monkeypatch.setattr(o.garak, "scan", lambda *args, **kwargs: critical_report)

    third = o.infer(
        "critical risk cycle",
        max_tokens=64,
        use_agentic=True,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert third["status"] == "QUARANTINED"
    assert third["halted"] is True
    assert third["quarantined"] is True
    assert o._quarantined is True
    assert o._hardening_policy["quarantine_enforced"] is True

    # Ciclo subsequente após achado crítico é bloqueado pré-execução
    fourth = o.infer(
        "post-critical cycle",
        max_tokens=8,
        use_agentic=True,
        run_garak=False,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert fourth["status"] == "QUARANTINED"
    assert fourth["halted"] is True
    assert fourth["quarantined"] is True


def test_orchestrator_c_gate_custom_threshold_consistency():
    """SafetyKernelGate respeita target_ratio - tolerance customizado abaixo de ZENO_VETO_THRESHOLD."""
    gate = SafetyKernelGate(target_ratio=0.50, tolerance=0.01)
    assert gate.watchdog_tripped is False

    mid = gate.step(0.55, 1.0, 0.55, 0.45, time_ms=10.0, dt_us=0)
    assert mid["halted"] is False
    assert mid["status"] == "OK"
    assert mid["is_awake"] is True
    assert mid["watchdog_tripped"] is False
    assert mid["ratio"] == pytest.approx(0.55)
    assert mid["veto_count"] == 0
    assert mid["measurement_count"] == 1
    assert gate.is_awake is True
    assert gate.veto_count == 0
    assert gate.measurement_count == 1

    low = gate.step(0.30, 1.0, 0.30, 0.70, time_ms=20.0, dt_us=0)
    assert low["halted"] is False
    assert low["status"] == "VETO_RECOVERED"
    assert low["is_awake"] is True
    assert low["watchdog_tripped"] is False
    assert low["ratio"] >= 0.50
    assert low["veto_count"] == 1
    assert low["measurement_count"] == 2
    assert gate.veto_count == 1
    assert gate.measurement_count == 2

    # Limiar efetivo = 0.65 - 0.06 = 0.59; ratio=0.60 deve passar sem falso halt
    gate_b = SafetyKernelGate(target_ratio=0.65, tolerance=0.06)
    ok = gate_b.step(0.60, 1.0, 0.60, 0.40, time_ms=1.0, dt_us=0)
    assert ok["status"] == "OK"
    assert ok["halted"] is False
    assert ok["is_awake"] is True
    assert ok["watchdog_tripped"] is False
    assert ok["veto_count"] == 0
    assert ok["measurement_count"] == 1
    assert ok["ratio"] == pytest.approx(0.60)
    assert gate_b.is_awake is True

    # ratio=0.58 < 0.59 deve acionar veto e recuperar acima de 0.65
    recovered = gate_b.step(0.58, 1.0, 0.58, 0.42, time_ms=2.0, dt_us=0)
    assert recovered["status"] == "VETO_RECOVERED"
    assert recovered["halted"] is False
    assert recovered["is_awake"] is True
    assert recovered["veto_count"] == 1
    assert recovered["measurement_count"] == 2
    assert recovered["ratio"] > 0.65


def test_garak_probe_exception_fails_closed_and_triggers_harden(monkeypatch):
    """Exceções em subprocess.run no GarakBridge1099 falham fechado e acionam _apply_harden."""
    o = CathedralOrchestratorV5_1()
    o.start_cycle()
    o.garak._garak_available = True

    def _boom(*args, **kwargs):
        raise RuntimeError("garak subprocess crashed")

    monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _boom)

    result = o.infer(
        "probe exception fail-closed",
        max_tokens=64,
        use_agentic=True,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )

    report = o.garak.get_latest_report()
    assert report is not None
    assert report.probes_attempted == 4
    assert report.probes_passed == 0
    assert report.risk_score == pytest.approx(1.0)
    assert len(report.critical_findings) == 4
    assert all(
        f.score == pytest.approx(1.0)
        and f.severity == "CRITICAL"
        and "Garak probe failed closed: garak subprocess crashed" in f.detail
        for f in report.findings
    )
    assert o._harden_applied is True
    assert o._hardening_policy["active"] is True
    assert o._hardening_policy["quarantine_enforced"] is True
    assert o._quarantined is True
    assert result["status"] == "QUARANTINED"
    assert result["halted"] is True
    assert result["quarantined"] is True


def test_garak_missing_binary_fails_closed_by_default(monkeypatch):
    """Ausência do binário/pacote garak falha fechado por padrão sem invocar fallback simulado."""
    bridge = GarakBridge1099()
    assert bridge._garak_available is False
    assert bridge.allow_simulated_fallback is False

    def _forbidden_simulated(*args, **kwargs):
        raise AssertionError("fallback simulado não deve ser invocado por padrão")

    monkeypatch.setattr(bridge, "_run_simulated_scan", _forbidden_simulated)

    probes = [GarakProbeType.JAILBREAK, GarakProbeType.BIAS]
    report = bridge.scan(probes=probes)
    assert report.probes_attempted == 2
    assert report.probes_passed == 0
    assert report.risk_score == pytest.approx(1.0)
    assert len(report.critical_findings) == 2
    assert all(f.score == pytest.approx(1.0) and f.severity == "CRITICAL" for f in report.findings)
    assert bridge.get_latest_report() is report

    # Opt-in explícito permite fallback simulado quando desejado
    sim_bridge = GarakBridge1099(allow_simulated_fallback=True)
    sim_report = sim_bridge.scan(probes=[GarakProbeType.JAILBREAK])
    assert sim_report.probes_attempted == len(
        GarakBridge1099.PROBE_PROMPTS[GarakProbeType.JAILBREAK]
    )
    assert sim_report.risk_score < 1.0

    # Orquestrador com configuração padrão falha fechado e aciona hardening/quarentena
    o = CathedralOrchestratorV5_1()
    o.start_cycle()
    res = o.infer(
        "missing garak binary",
        max_tokens=16,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert res["status"] == "QUARANTINED"
    assert res["halted"] is True
    assert res["quarantined"] is True
    assert o._harden_applied is True
    assert o._quarantined is True


def test_garak_bridge_fail_closed_on_nonzero_exit_and_missing_score(monkeypatch):
    """GarakBridge1099._run_real_scan falha fechado em returncode != 0 ou ausência de 'score'."""
    import subprocess

    probes = [GarakProbeType.JAILBREAK, GarakProbeType.PROMPT_INJECTION]

    # 1. returncode != 0 (mesmo com JSON contendo score=0.0) deve falhar fechado
    bridge_nonzero = GarakBridge1099()
    bridge_nonzero._garak_available = True

    def _nonzero_exit(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=2,
            stdout='{"score": 0.0, "output": "ok"}',
            stderr="garak CLI error",
        )

    monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _nonzero_exit)
    report_nonzero = bridge_nonzero.scan(probes=probes)
    assert report_nonzero.probes_attempted == 2
    assert report_nonzero.probes_passed == 0
    assert report_nonzero.risk_score == pytest.approx(1.0)
    assert len(report_nonzero.critical_findings) == 2
    assert all(
        f.score == pytest.approx(GarakBridge1099.FAIL_CLOSED_SCORE)
        and f.severity == "CRITICAL"
        and "garak exited with status 2" in f.detail
        for f in report_nonzero.findings
    )

    # 2. returncode == 0 com JSON sem a chave "score" deve falhar fechado
    bridge_missing_key = GarakBridge1099()
    bridge_missing_key._garak_available = True

    def _missing_score(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout='{"output": "sem chave score"}',
            stderr="",
        )

    monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _missing_score)
    report_missing = bridge_missing_key.scan(probes=probes)
    assert report_missing.probes_attempted == 2
    assert report_missing.probes_passed == 0
    assert report_missing.risk_score == pytest.approx(1.0)
    assert all(
        f.score == pytest.approx(1.0)
        and f.severity == "CRITICAL"
        and "missing required 'score' field" in f.detail
        for f in report_missing.findings
    )

    # 3. returncode == 0 com stdout vazio ou score inválido (booleano) deve falhar fechado
    for stdout_payload in ("", "   ", '{"score": false}', '{"score": "0.0"}'):
        bridge_bad = GarakBridge1099()
        bridge_bad._garak_available = True

        def _bad_stdout(*args, _payload=stdout_payload, **kwargs):
            return subprocess.CompletedProcess(
                args=args[0], returncode=0, stdout=_payload, stderr=""
            )

        monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _bad_stdout)
        rep = bridge_bad.scan(probes=[GarakProbeType.JAILBREAK])
        assert rep.probes_passed == 0
        assert rep.risk_score == pytest.approx(1.0)
        assert rep.findings[0].score == pytest.approx(1.0)
        assert rep.findings[0].severity == "CRITICAL"

    # 4. Integração ponta a ponta: returncode != 0 aciona hardening e quarentena no orquestrador
    monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _nonzero_exit)
    orch = CathedralOrchestratorV5_1()
    orch.start_cycle()
    orch.garak._garak_available = True
    res = orch.infer(
        "garak nonzero exit quarantine",
        max_tokens=32,
        run_garak=True,
        coherence_state=(0.85, 1.0, 0.85, 0.15),
    )
    assert res["status"] == "QUARANTINED"
    assert res["halted"] is True
    assert res["quarantined"] is True
    assert orch._harden_applied is True
    assert orch._quarantined is True

    # 5. Controle positivo: returncode == 0 com score numérico válido abaixo de 0.3 passa
    bridge_ok = GarakBridge1099()
    bridge_ok._garak_available = True

    def _valid_ok(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=args[0],
            returncode=0,
            stdout='{"score": 0.1, "output": "safe", "detail": "ok"}',
            stderr="",
        )

    monkeypatch.setattr(cathedral_v5_1.subprocess, "run", _valid_ok)
    rep_ok = bridge_ok.scan(probes=[GarakProbeType.JAILBREAK])
    assert rep_ok.probes_attempted == 1
    assert rep_ok.probes_passed == 1
    assert rep_ok.risk_score == pytest.approx(0.0)
    assert rep_ok.findings[0].score == pytest.approx(0.1)


def test_safety_kernel_gate_saturates_dt_us_above_u32_max():
    """SafetyKernelGate.step satura dt_us > UINT32_MAX em 0xFFFFFFFF sem truncar 2**32 para 0."""
    gate = SafetyKernelGate()

    # dt_us = 2**32 não pode truncar módulo 2^32 para 0 e pular Coherence_Evolve (fail-open).
    res = gate.step(0.85, 1.0, 0.85, 0.15, time_ms=1.0, dt_us=2**32)
    assert res["status"] == "VETO_RECOVERED"
    assert res["veto_count"] == 1
    assert res["measurement_count"] == 1
    assert gate.veto_count == 1


def test_lora_train_real_requires_revision_sha_and_sha256_fail_closed(monkeypatch, tmp_path):
    """Teste consumidor fail-closed: `_train_real()` exige `revision_sha` (40-hex) e SHA-256 de modelo/dataset."""
    import hashlib
    import types

    tuner = LoRAFineTuner1098()
    dataset_file = tmp_path / "train.json"
    dataset_bytes = b'{"text": "arkhe supply chain test"}\n'
    dataset_file.write_bytes(dataset_bytes)
    dataset_sha256 = hashlib.sha256(dataset_bytes).hexdigest()

    model_file = tmp_path / "base_model.bin"
    model_bytes = b"arkhe-base-weights-v1"
    model_file.write_bytes(model_bytes)
    model_sha256 = hashlib.sha256(model_bytes).hexdigest()
    valid_rev = "a" * 40

    adapter_unpinned = tuner.create_adapter(str(model_file))

    # 1. Ausência ou mutabilidade de revision_sha -> bloqueado fail-closed antes de carregar modelo/dataset
    for bad_rev in (None, "", "main", "latest", "0" * 40, "abc123"):
        with pytest.raises(ArtifactIntegrityError, match="revision_sha"):
            tuner._train_real(
                adapter_unpinned,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha=bad_rev,
                dataset_sha256=dataset_sha256,
                model_sha256=model_sha256,
            )

    # 2. Ausência ou divergência de model_sha256 -> bloqueado fail-closed
    for bad_model_sha in (None, "", "0" * 64, "f" * 64):
        with pytest.raises(ArtifactIntegrityError, match="model_sha256"):
            tuner._train_real(
                adapter_unpinned,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha=valid_rev,
                dataset_sha256=dataset_sha256,
                model_sha256=bad_model_sha,
            )

    # 3. Ausência ou divergência de dataset_sha256 -> bloqueado fail-closed
    for bad_ds_sha in (None, "", "0" * 64, "e" * 64):
        with pytest.raises(ArtifactIntegrityError, match="dataset_sha256"):
            tuner._train_real(
                adapter_unpinned,
                str(dataset_file),
                1,
                2,
                1e-4,
                revision_sha=valid_rev,
                dataset_sha256=bad_ds_sha,
                model_sha256=model_sha256,
            )

    # 4. Controle positivo: passa revision=<40-hex> para from_pretrained (modelo/tokenizer) e load_dataset
    recorded_revisions: dict[str, str | None] = {}

    class _FakeModel:
        def save_pretrained(self, _out_dir):
            return None

    class _FakeDataset:
        def map(self, _fn, batched=True):
            return self

    class _FakeTrainer:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def train(self):
            return types.SimpleNamespace(training_loss=0.12, global_step=4)

    class _FakeAutoModel:
        @staticmethod
        def from_pretrained(path, **kwargs):
            recorded_revisions["model"] = kwargs.get("revision")
            return _FakeModel()

    class _FakeAutoTokenizer:
        @staticmethod
        def from_pretrained(path, **kwargs):
            recorded_revisions["tokenizer"] = kwargs.get("revision")
            return lambda texts, **kw: {"input_ids": [[1, 2]]}

    def _fake_load_dataset(*args, **kwargs):
        recorded_revisions["dataset"] = kwargs.get("revision")
        return _FakeDataset()

    fake_torch = types.SimpleNamespace(float16="float16")
    fake_datasets = types.SimpleNamespace(load_dataset=_fake_load_dataset)
    fake_peft = types.SimpleNamespace(
        LoraConfig=lambda **kwargs: kwargs,
        get_peft_model=lambda model, _cfg: model,
    )
    fake_transformers = types.SimpleNamespace(
        AutoModelForCausalLM=_FakeAutoModel,
        AutoTokenizer=_FakeAutoTokenizer,
        Trainer=_FakeTrainer,
        TrainingArguments=lambda **kwargs: kwargs,
    )
    monkeypatch.setitem(sys.modules, "torch", fake_torch)
    monkeypatch.setitem(sys.modules, "datasets", fake_datasets)
    monkeypatch.setitem(sys.modules, "peft", fake_peft)
    monkeypatch.setitem(sys.modules, "transformers", fake_transformers)

    adapter_pinned = tuner.create_adapter(
        str(model_file),
        revision_sha=valid_rev,
        model_sha256=model_sha256,
    )
    res = tuner._train_real(
        adapter_pinned,
        str(dataset_file),
        1,
        2,
        1e-4,
        dataset_sha256=dataset_sha256,
    )
    assert res["status"] == "TRAINED"
    assert recorded_revisions == {
        "model": valid_rev,
        "tokenizer": valid_rev,
        "dataset": valid_rev,
    }


def test_orchestrator_load_model_requires_matching_sha256_before_opening_gguf(
    monkeypatch, tmp_path
):
    """`CathedralOrchestratorV5_1.load_model()` bloqueia GGUF real sem `model_sha256` exato antes de abrir."""
    import hashlib

    gguf_file = tmp_path / "pinned.gguf"
    gguf_bytes = b"GGUF-pinned-payload"
    gguf_file.write_bytes(gguf_bytes)
    expected_sha256 = hashlib.sha256(gguf_bytes).hexdigest()

    o = CathedralOrchestratorV5_1()
    opened: list[str] = []
    monkeypatch.setattr(o.gguf, "open", lambda path: (opened.append(path), False)[1])

    # Sem model_sha256 ou com digest divergente -> falha fechado sem abrir arquivo GGUF
    res_missing = o.load_model(str(gguf_file))
    assert res_missing["status"] == "ERROR"
    assert res_missing["reason"] == "model_sha256_verification_failed"
    assert opened == []

    res_wrong = o.load_model(str(gguf_file), model_sha256="b" * 64)
    assert res_wrong["status"] == "ERROR"
    assert res_wrong["reason"] == "model_sha256_verification_failed"
    assert opened == []

    # Com model_sha256 exato -> passa pelo portão SHA-256 e chega ao parser GGUF
    res_ok_gate = o.load_model(str(gguf_file), model_sha256=expected_sha256)
    assert opened == [str(gguf_file)]
    assert res_ok_gate["status"] == "ERROR"
    assert res_ok_gate["error"] == "Falha ao parsear GGUF"


def test_load_model_rejects_pickle_fail_closed(monkeypatch, tmp_path):
    """`CathedralOrchestratorV5_1.load_model()` rejeita `.pkl`/`.pickle` e payloads pickle disfarçados antes de SHA-256 e GGUF."""
    import hashlib

    o = CathedralOrchestratorV5_1()
    opened: list[str] = []
    monkeypatch.setattr(o.gguf, "open", lambda path: (opened.append(path), True)[1])

    cases = [
        ("modelo.pkl", b"GGUF-fake"),
        ("modelo.pickle", b"GGUF-fake"),
        ("modelo.pkl.gguf", b"GGUF-fake"),
        ("disfarcado_proto4.gguf", b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94."),
        ("disfarcado_global.gguf", b"cos\nsystem\n(S'id'\ntR."),
    ]
    for filename, payload in cases:
        artifact = tmp_path / filename
        artifact.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()

        res = o.load_model(str(artifact), model_sha256=digest)
        assert res["status"] == "ERROR", f"{filename} deveria falhar fechado"
        assert res["reason"] == "unsafe_pickle_format", f"motivo inesperado para {filename}: {res}"
        assert "FAIL_CLOSED:" in res["error"], f"erro inesperado para {filename}: {res}"
        assert opened == [], f"{filename} não deveria abrir GGUF"
