"""Testes consumidores de envelope operacional e `RECONCILIATION_REQUIRED` em `DistributedCommitProtocol.lean`."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "tools" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import audit_lean_soundness  # noqa: E402
import verify_lake_module_coverage  # noqa: E402

AUDIT_SCRIPT = SCRIPTS_DIR / "audit_lean_soundness.py"
PROTOCOL_REL = "lean-ethereum/DistributedCommitProtocol.lean"
PROTOCOL_PATH = ROOT / PROTOCOL_REL
LEAN_ETHEREUM_DIR = ROOT / "lean-ethereum"
HAS_LEAN = verify_lake_module_coverage.find_lean_binary() is not None


def _run(cmd: list[str], cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)


def test_envelope_breach_requires_reconciliation(tmp_path: Path) -> None:
    """Garante presença, ausência de `sorry` e falha ao remover os teoremas de envelope."""
    source = PROTOCOL_PATH.read_text(encoding="utf-8")
    cleaned = audit_lean_soundness.strip_lean_comments_and_strings(source)

    # 1. Interface canônica presente e assinatura legada sem envelope removida.
    for symbol in (
        "structure OperationalEnvelope where",
        "maxRoundLatency : Nat",
        "commitTimeoutTicks : Nat",
        "minQuorumRatio : Nat",
        "inductive CommitOutcome where",
        "| COMMITTED",
        "| RECONCILIATION_REQUIRED",
        "| REJECTED",
        "def validCommitUnderEnvelope",
        "def evaluateCommitWithEnvelope",
        "theorem envelope_breach_forces_reconciliation_required",
        "theorem timeout_breach_cannot_commit",
        "theorem commit_soundness",
    ):
        assert symbol in cleaned, f"Símbolo obrigatório ausente em {PROTOCOL_REL}: {symbol}"

    assert not re.search(r"\bdef\s+validCommitCertificate\b", cleaned), (
        "Assinatura solta legada `validCommitCertificate` deve ser substituída por `validCommitUnderEnvelope`"
    )

    # 2. Portão de auditoria passa no arquivo canônico do repositório.
    ok_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ROOT),
            "--keywords-only",
            "--files",
            str(PROTOCOL_PATH),
        ]
    )
    assert ok_proc.returncode == 0, ok_proc.stdout + ok_proc.stderr
    assert "OK: Syntax gate passed" in ok_proc.stdout

    # 3. Remover `envelope_breach_forces_reconciliation_required` deve falhar o portão.
    target = tmp_path / PROTOCOL_REL
    target.parent.mkdir(parents=True, exist_ok=True)
    deleted_breach = re.sub(
        r"\btheorem\s+envelope_breach_forces_reconciliation_required\b",
        "theorem deleted_envelope_breach_forces_reconciliation_required",
        source,
        count=1,
    )
    assert deleted_breach != source
    target.write_text(deleted_breach, encoding="utf-8")
    fail_deleted = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(target),
        ]
    )
    assert fail_deleted.returncode == 1
    assert "envelope_breach_forces_reconciliation_required" in fail_deleted.stderr

    # 4. Remover `timeout_breach_cannot_commit` deve falhar o portão.
    deleted_timeout = re.sub(
        r"\btheorem\s+timeout_breach_cannot_commit\b",
        "theorem deleted_timeout_breach_cannot_commit",
        source,
        count=1,
    )
    assert deleted_timeout != source
    target.write_text(deleted_timeout, encoding="utf-8")
    fail_timeout = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(target),
        ]
    )
    assert fail_timeout.returncode == 1
    assert "timeout_breach_cannot_commit" in fail_timeout.stderr

    # 5. Injetar `sorry` em `envelope_breach_forces_reconciliation_required` deve falhar.
    with_sorry = source.replace(
        "  simp [hcore, henvFalse]",
        "  sorry",
        1,
    )
    assert with_sorry != source
    target.write_text(with_sorry, encoding="utf-8")
    fail_sorry = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(tmp_path),
            "--keywords-only",
            "--files",
            str(target),
        ]
    )
    assert fail_sorry.returncode == 1
    assert "forbidden keyword 'sorry'" in fail_sorry.stderr


@pytest.mark.skipif(not HAS_LEAN, reason="Lean toolchain not installed in this environment")
def test_distributed_commit_protocol_kernel_axioms_and_build() -> None:
    """Confirma compilação limpa de `DistributedCommitProtocol` e uso exclusivo de axiomas padrão."""
    build_proc = _run(["lake", "build"], cwd=LEAN_ETHEREUM_DIR)
    assert build_proc.returncode == 0, build_proc.stdout + build_proc.stderr

    audit_proc = _run(
        [
            sys.executable,
            str(AUDIT_SCRIPT),
            "--root",
            str(ROOT),
            "--package",
            str(LEAN_ETHEREUM_DIR),
        ]
    )
    assert audit_proc.returncode == 0, audit_proc.stdout + audit_proc.stderr
    assert "OK: Kernel axiom audit passed" in audit_proc.stdout
