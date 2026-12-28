"""Testes de regressão de consumidor para guarda fail-closed anti-pickle em `lib/verify_zkagi.py`."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import pickle
import struct
import sys
import types
import zipfile
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_LIB_DIR = _REPO_ROOT / "lib"
if str(_LIB_DIR) not in sys.path:
    sys.path.insert(0, str(_LIB_DIR))

from anti_pickle_guard import (  # noqa: E402
    UnsafePickleArtifactError,
    assert_not_pickle_artifact,
    assert_not_pickle_file,
)


class _DummyTensor:
    pass


class _ExploitPayload:
    def __reduce__(self) -> tuple[object, tuple[str]]:
        return (os.system, ("echo should-never-execute",))


def _load_verify_zkagi_module() -> types.ModuleType:
    """Carrega `lib/verify_zkagi.py` mesmo em hosts somente CPU sem `torch` instalado."""
    if "torch" not in sys.modules:
        try:
            import torch  # noqa: F401
        except ImportError:
            torch_stub = types.ModuleType("torch")
            torch_stub.Tensor = _DummyTensor  # type: ignore[attr-defined]
            torch_stub.load = lambda *_a, **_kw: {}  # type: ignore[attr-defined]
            sys.modules["torch"] = torch_stub

    if "arkhe_zkagi_model" not in sys.modules:
        model_stub = types.ModuleType("arkhe_zkagi_model")
        model_stub.ZkAGI = object  # type: ignore[attr-defined]
        model_stub.ZkAGIConfig = object  # type: ignore[attr-defined]
        model_stub.create_validation_model = lambda: None  # type: ignore[attr-defined]
        model_stub.create_zkagi = lambda _cfg=None: None  # type: ignore[attr-defined]
        sys.modules["arkhe_zkagi_model"] = model_stub

    if "verify_zkagi" in sys.modules:
        return sys.modules["verify_zkagi"]

    spec = importlib.util.spec_from_file_location("verify_zkagi", _LIB_DIR / "verify_zkagi.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_zkagi"] = module
    spec.loader.exec_module(module)
    return module


def test_assert_not_pickle_artifact_covers_extensions_and_protocols_0_to_5() -> None:
    for bad_path in (
        "checkpoint.pkl",
        "checkpoint.PKL",
        "weights.pickle",
        "weights.pickle.gz",
        "https://huggingface.co/org/model/resolve/abc/model.pkl?download=1#frag",
    ):
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            assert_not_pickle_artifact(bad_path, b"not-even-pickle-bytes")

    for proto in range(6):
        benign_payload = pickle.dumps({"w": [1, 2, 3]}, protocol=proto)
        exploit_payload = pickle.dumps(_ExploitPayload(), protocol=proto)
        for disguised in ("weights.pt", "weights.bin", "weights.safetensors"):
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                assert_not_pickle_artifact(disguised, benign_payload)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                assert_not_pickle_artifact(disguised, exploit_payload)

    # Cabeçalho safetensors válido (inclusive caso de borda len=640 -> 0x80 0x02 ... '{') deve passar.
    header_json = ("{" + '"k":"' + "a" * (640 - 8) + '"}').encode("utf-8")
    assert len(header_json) == 640
    st_bytes = struct.pack("<Q", len(header_json)) + header_json
    assert_not_pickle_artifact("model.safetensors", st_bytes)


def test_verify_zkagi_imports_with_minimal_torch_stub_without_nn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Contrato de importação: `lib/verify_zkagi.py` deve carregar sem `torch.nn` em hosts CPU."""
    torch_stub = types.ModuleType("torch")
    torch_stub.Tensor = _DummyTensor  # type: ignore[attr-defined]
    torch_stub.load = lambda *_a, **_kw: {}  # type: ignore[attr-defined]
    assert not hasattr(torch_stub, "nn")
    assert not hasattr(torch_stub, "device")

    model_stub = types.ModuleType("arkhe_zkagi_model")
    model_stub.ZkAGI = object  # type: ignore[attr-defined]
    model_stub.ZkAGIConfig = object  # type: ignore[attr-defined]
    model_stub.create_validation_model = lambda: None  # type: ignore[attr-defined]
    model_stub.create_zkagi = lambda _cfg=None: None  # type: ignore[attr-defined]

    module_name = "_verify_zkagi_stub_contract"
    monkeypatch.setitem(sys.modules, "torch", torch_stub)
    monkeypatch.setitem(sys.modules, "arkhe_zkagi_model", model_stub)

    spec = importlib.util.spec_from_file_location(module_name, _LIB_DIR / "verify_zkagi.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, module_name, module)
    spec.loader.exec_module(module)

    assert callable(module._load_checkpoint_state)
    assert callable(module._resolve_model_device)


def test_model_loaders_reject_pickle_extension_and_disguised_magic_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor que falha se a guarda anti-pickle for removida de `_load_checkpoint_state`."""
    verify_zkagi = _load_verify_zkagi_module()
    torch_load_calls: list[tuple[tuple[object, ...], dict[str, object]]] = []

    def _forbid_torch_load(*args: object, **kwargs: object) -> dict[str, object]:
        torch_load_calls.append((args, kwargs))
        return {"w": verify_zkagi.torch.Tensor()}

    monkeypatch.setattr(verify_zkagi.torch, "load", _forbid_torch_load)

    # 1. Extensões proibidas `.pkl` e `.pickle` devem falhar antes de tocar em `torch.load`.
    for ext in (".pkl", ".pickle"):
        bad_file = tmp_path / f"weights{ext}"
        bad_file.write_bytes(b"plain-non-pickle-content")
        with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
            verify_zkagi._load_checkpoint_state(str(bad_file))

    # 2. Payloads pickle (protocolos 0–5) renomeados como `.pt` e `.bin` devem ser rejeitados fail-closed.
    for proto in range(6):
        payload = pickle.dumps(_ExploitPayload(), protocol=proto)
        for disguised_name in (f"disguised_p{proto}.pt", f"disguised_p{proto}.bin"):
            disguised_file = tmp_path / disguised_name
            disguised_file.write_bytes(payload)
            with pytest.raises(UnsafePickleArtifactError, match="FAIL_CLOSED"):
                verify_zkagi._load_checkpoint_state(str(disguised_file))

    assert torch_load_calls == [], (
        "torch.load jamais deve ser invocado para artefatos .pkl/.pickle ou pickle disfarçado"
    )

    # 3. Controle positivo: arquivo `.pt` em formato ZIP válido passa pela guarda anti-pickle.
    valid_zip_pt = tmp_path / "valid_state.pt"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/version", "3\n")
    valid_zip_pt.write_bytes(buf.getvalue())
    assert_not_pickle_file(valid_zip_pt)
    loaded = verify_zkagi._load_checkpoint_state(str(valid_zip_pt))
    assert "w" in loaded
    assert len(torch_load_calls) == 1
    assert torch_load_calls[0][1].get("weights_only") is True

    # 4. Controle positivo: cabeçalho JSON/safetensors válido passa pela guarda.
    valid_st = tmp_path / "valid_model.safetensors"
    st_hdr = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    valid_st.write_bytes(struct.pack("<Q", len(st_hdr)) + st_hdr + b"\x00\x00\x00\x00")
    assert_not_pickle_file(valid_st)


def test_verify_zkagi_import_contract_without_torch_nn(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Congela o contrato de importação leve: `lib/verify_zkagi.py` deve carregar sem `torch.nn`."""
    torch_stub = types.ModuleType("torch")
    torch_stub.Tensor = _DummyTensor  # type: ignore[attr-defined]
    torch_stub.load = lambda *_a, **_kw: {}  # type: ignore[attr-defined]
    assert not hasattr(torch_stub, "nn")
    assert not hasattr(torch_stub, "device")

    model_stub = types.ModuleType("arkhe_zkagi_model")
    model_stub.ZkAGI = object  # type: ignore[attr-defined]
    model_stub.ZkAGIConfig = object  # type: ignore[attr-defined]
    model_stub.create_validation_model = lambda: None  # type: ignore[attr-defined]
    model_stub.create_zkagi = lambda _cfg=None: None  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "torch", torch_stub)
    monkeypatch.delitem(sys.modules, "torch.nn", raising=False)
    monkeypatch.setitem(sys.modules, "arkhe_zkagi_model", model_stub)
    monkeypatch.delitem(sys.modules, "verify_zkagi", raising=False)

    spec = importlib.util.spec_from_file_location("verify_zkagi", _LIB_DIR / "verify_zkagi.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "verify_zkagi", module)
    spec.loader.exec_module(module)

    assert hasattr(module, "_load_checkpoint_state")
    assert hasattr(module, "_resolve_model_device")
    assert isinstance(module._resolve_model_device.__annotations__.get("model"), str)
    assert isinstance(module._resolve_model_device.__annotations__.get("return"), str)
