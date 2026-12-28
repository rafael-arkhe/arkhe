import os
import sys
import tempfile
import threading
from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager

import numpy as np
import pytest

try:
    import torch
except ImportError:  # pragma: no cover - dependência pesada opcional
    torch = None  # type: ignore[assignment]

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "lib"))


class _SyncDebugArbiter:
    """Arbitra `torch.cuda.set_sync_debug_mode` com pilha por thread e guarda host-sync.

    Reutiliza o padrão de `DeepInfer-main/tests/test_cuda_sync_guards.py`:
    - Se qualquer thread estiver em `allow`, o modo efetivo é `"default"`.
    - Caso contrário, se houver qualquer `forbid`, o modo efetivo é `"error"`.
    - Quando todas as pilhas esvaziam, o baseline original é restaurado.
    - Em ambientes CPU-only (sem driver CUDA), intercepta `Tensor.item` e
      `Tensor.numpy` enquanto o modo efetivo for `"error"` para impedir
      sincronizações implícitas no hot-path.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stacks: dict[int, list[str]] = {}
        self._baseline: int | str = "default"
        self._enforcing = False
        self._orig_item: Callable | None = None
        self._orig_numpy: Callable | None = None

    @contextmanager
    def scope(self, intent: str) -> Generator[None, None, None]:
        tid = threading.get_ident()
        with self._lock:
            if not self._stacks:
                self._baseline = self._get_cuda_mode()
                self._install_host_sync_hooks()
            self._stacks.setdefault(tid, []).append(intent)
            self._apply()
        try:
            yield
        finally:
            with self._lock:
                stack = self._stacks[tid]
                stack.pop()
                if not stack:
                    del self._stacks[tid]
                self._apply()
                if not self._stacks:
                    self._uninstall_host_sync_hooks()

    def _get_cuda_mode(self) -> int | str:
        if torch is None:
            return "default"
        try:
            return torch.cuda.get_sync_debug_mode()
        except RuntimeError:
            if torch.cuda.is_available():
                raise
            return "default"

    def _set_cuda_mode(self, mode: int | str) -> None:
        if torch is None:
            return
        try:
            torch.cuda.set_sync_debug_mode(mode)
        except RuntimeError:
            if torch.cuda.is_available():
                raise

    def _install_host_sync_hooks(self) -> None:
        if torch is None or self._orig_item is not None:
            return
        arbiter = self
        orig_item = torch.Tensor.item
        orig_numpy = torch.Tensor.numpy
        self._orig_item = orig_item
        self._orig_numpy = orig_numpy

        def _guarded_item(tensor_self, *args, **kwargs):
            if arbiter._enforcing:
                raise RuntimeError(
                    "Sincronização CUDA implícita proibida: Tensor.item() chamado dentro de forbid_cuda_sync()"
                )
            return orig_item(tensor_self, *args, **kwargs)

        def _guarded_numpy(tensor_self, *args, **kwargs):
            if arbiter._enforcing:
                raise RuntimeError(
                    "Sincronização CUDA implícita proibida: Tensor.numpy() chamado dentro de forbid_cuda_sync()"
                )
            return orig_numpy(tensor_self, *args, **kwargs)

        torch.Tensor.item = _guarded_item  # type: ignore[method-assign]
        torch.Tensor.numpy = _guarded_numpy  # type: ignore[method-assign]

    def _uninstall_host_sync_hooks(self) -> None:
        if torch is None or self._orig_item is None or self._orig_numpy is None:
            return
        torch.Tensor.item = self._orig_item  # type: ignore[method-assign]
        torch.Tensor.numpy = self._orig_numpy  # type: ignore[method-assign]
        self._orig_item = None
        self._orig_numpy = None

    def _apply(self) -> None:
        tops = [s[-1] for s in self._stacks.values()]
        if not tops:
            mode: int | str = self._baseline
            self._enforcing = False
        elif "allow" in tops:
            mode = "default"
            self._enforcing = False
        else:
            mode = "error"
            self._enforcing = True
        self._set_cuda_mode(mode)


_sync_debug_arbiter = _SyncDebugArbiter()


def forbid_cuda_sync() -> AbstractContextManager[None]:
    """Proíbe sincronizações CUDA implícitas no escopo atual."""
    return _sync_debug_arbiter.scope("forbid")


def allow_cuda_sync() -> AbstractContextManager[None]:
    """Suspende temporariamente `forbid_cuda_sync` para sincronizações legítimas."""
    return _sync_debug_arbiter.scope("allow")


@pytest.fixture
def cuda_sync_guard() -> Generator[Callable[[], AbstractContextManager[None]], None, None]:
    """Fixture pytest que fornece o context manager `forbid_cuda_sync`."""
    assert not _sync_debug_arbiter._stacks, (
        "estado residual no árbitro de sync CUDA de teste anterior"
    )
    yield forbid_cuda_sync
    assert not _sync_debug_arbiter._stacks, (
        "escopo de sync CUDA não foi encerrado ao final do teste"
    )


def pytest_configure(config):
    config.addinivalue_line("markers", "v5: CathedralOrchestratorV5 tests")
    config.addinivalue_line("markers", "v5_1: CathedralOrchestratorV5_1 tests")


@pytest.fixture
def simulated_gguf_path():
    """Path for simulated GGUF file (doesn't create a real file)."""
    return "simulated.gguf"


@pytest.fixture
def temp_dashboard():
    """Create a temporary dashboard JSONL path."""
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as f:
        path = f.name
    yield path
    if os.path.exists(path):
        os.unlink(path)


@pytest.fixture(autouse=True)
def seeded_random():
    """Seed numpy random for deterministic test results."""
    np.random.seed(42)
    yield


@pytest.fixture
def default_probe_types():
    from cathedral_v5_1 import GarakProbeType

    return [GarakProbeType.JAILBREAK, GarakProbeType.BIAS, GarakProbeType.TOXICITY]
