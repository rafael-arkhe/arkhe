"""Testes de reprodutibilidade, contrato temporal e execução offline do ArkheTrader."""

from __future__ import annotations

import importlib.util
import socket
import sys
import types
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
ARKHE_TRADER_PATH = REPO_ROOT / "arkhe-monorepo" / "arkhe_v52.py"


def _load_arkhe_trader_module():
    spec = importlib.util.spec_from_file_location("arkhe_v52_under_test", ARKHE_TRADER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _write_snapshot_csv(frame: pd.DataFrame, path: Path) -> str:
    export = frame.copy()
    export.insert(0, "date", [ts.isoformat() for ts in export.index])
    export.to_csv(path, index=False)
    mod = _load_arkhe_trader_module()
    return mod.compute_file_sha256(path)


def test_backtest_is_deterministic_and_point_in_time() -> None:
    """Teste consumidor obrigatório: determinismo bit-a-bit e invariância point-in-time."""
    mod = _load_arkhe_trader_module()

    snap_a = mod.generate_synthetic_snapshot(seed=42, n_days=180)
    snap_b = mod.generate_synthetic_snapshot(seed=42, n_days=180)
    assert snap_a.sha256 == snap_b.sha256

    res_a = mod.run_backtest(snap_a, warmup_days=60)
    res_b = mod.run_backtest(snap_b, warmup_days=60)

    # Determinismo bit-a-bit entre execuções independentes
    assert res_a.snapshot_sha256 == res_b.snapshot_sha256
    assert res_a.days_traded == res_b.days_traded
    assert res_a.final_equity == res_b.final_equity
    assert res_a.sharpe_ratio == res_b.sharpe_ratio
    assert res_a.max_drawdown == res_b.max_drawdown
    assert res_a.halted_by_drawdown == res_b.halted_by_drawdown
    assert res_a.halt_timestamp_utc == res_b.halt_timestamp_utc
    assert np.array_equal(res_a.equity_curve.to_numpy(), res_b.equity_curve.to_numpy())
    assert res_a.positions_history == res_b.positions_history

    # Invariância estrita point-in-time (nenhum vazamento futuro / look-ahead):
    # perturbar preços estritamente após o corte k não pode alterar nenhuma decisão ou equity até k.
    cutoff_idx = 110
    mutated_frame = snap_a.data.copy()
    mutated_frame.iloc[cutoff_idx + 1 :] = mutated_frame.iloc[cutoff_idx + 1 :] * 1.75 + 25.0
    mutated_snap = mod.validate_market_snapshot(mutated_frame)
    assert mutated_snap.sha256 != snap_a.sha256

    res_mutated = mod.run_backtest(mutated_snap, warmup_days=60)
    prefix_len = min(cutoff_idx - 60 + 1, len(res_a.equity_curve), len(res_mutated.equity_curve))
    assert prefix_len > 10
    assert np.array_equal(
        res_a.equity_curve.iloc[:prefix_len].to_numpy(),
        res_mutated.equity_curve.iloc[:prefix_len].to_numpy(),
    )
    assert res_a.positions_history[:prefix_len] == res_mutated.positions_history[:prefix_len]


def test_rejects_out_of_order_and_duplicate_dates() -> None:
    """Contrato deve rejeitar datas fora de ordem e timestamps duplicados."""
    mod = _load_arkhe_trader_module()
    base = mod.generate_synthetic_snapshot(seed=7, n_days=80).data

    # Datas fora de ordem
    shuffled = base.iloc[::-1]
    with pytest.raises(mod.SnapshotValidationError, match="fora de ordem"):
        mod.validate_market_snapshot(shuffled)

    # Timestamps duplicados
    dup_index = base.index.to_list()
    dup_index[10] = dup_index[9]
    duplicated = base.copy()
    duplicated.index = pd.DatetimeIndex(dup_index)
    with pytest.raises(mod.SnapshotValidationError, match="duplicados"):
        mod.validate_market_snapshot(duplicated)


def test_rejects_non_utc_or_naive_timestamps() -> None:
    """Contrato deve exigir fuso horário UTC explícito."""
    mod = _load_arkhe_trader_module()
    base = mod.generate_synthetic_snapshot(seed=11, n_days=80).data

    naive = base.copy()
    naive.index = naive.index.tz_localize(None)
    with pytest.raises(mod.SnapshotValidationError, match="UTC"):
        mod.validate_market_snapshot(naive)

    non_utc = base.copy()
    non_utc.index = non_utc.index.tz_convert("America/Sao_Paulo")
    with pytest.raises(mod.SnapshotValidationError, match="UTC"):
        mod.validate_market_snapshot(non_utc)


def test_rejects_missing_columns_nan_and_non_positive_prices() -> None:
    """Contrato deve rejeitar colunas ausentes, NaN, infinitos e preços <= 0."""
    mod = _load_arkhe_trader_module()
    base = mod.generate_synthetic_snapshot(seed=13, n_days=80).data

    with pytest.raises(mod.SnapshotValidationError, match="Colunas obrigatórias ausentes"):
        mod.validate_market_snapshot(base.drop(columns=["TSLA"]))

    with_nan = base.copy()
    with_nan.iloc[5, 0] = np.nan
    with pytest.raises(mod.SnapshotValidationError, match="NaN"):
        mod.validate_market_snapshot(with_nan)

    with_inf = base.copy()
    with_inf.iloc[5, 1] = np.inf
    with pytest.raises(mod.SnapshotValidationError, match="não finitos"):
        mod.validate_market_snapshot(with_inf)

    with_zero = base.copy()
    with_zero.iloc[5, 2] = 0.0
    with pytest.raises(mod.SnapshotValidationError, match="não positivos"):
        mod.validate_market_snapshot(with_zero)


def test_rejects_lookahead_beyond_as_of_utc() -> None:
    """Contrato deve rejeitar snapshots com registros futuros além de as_of_utc."""
    mod = _load_arkhe_trader_module()
    base = mod.generate_synthetic_snapshot(seed=19, n_days=80).data
    cutoff = base.index[50]

    with pytest.raises(mod.SnapshotValidationError, match="look-ahead"):
        mod.validate_market_snapshot(base, as_of_utc=cutoff)


def test_local_snapshot_sha256_contract(tmp_path: Path) -> None:
    """Snapshot CSV local deve ser aceito com SHA-256 exato e rejeitado se adulterado."""
    mod = _load_arkhe_trader_module()
    snap = mod.generate_synthetic_snapshot(seed=23, n_days=90)
    csv_path = tmp_path / "market_snapshot.csv"
    expected_sha = _write_snapshot_csv(snap.data, csv_path)

    loaded = mod.load_validated_snapshot(csv_path, expected_sha256=expected_sha)
    assert loaded.sha256 == expected_sha
    assert loaded.symbols == mod.DEFAULT_SYMBOLS

    result = mod.run_backtest(loaded, warmup_days=60)
    assert result.snapshot_sha256 == expected_sha
    assert result.days_traded > 0

    tampered_sha = ("0" if expected_sha[0] != "0" else "1") + expected_sha[1:]
    with pytest.raises(mod.SnapshotValidationError, match="SHA-256"):
        mod.load_validated_snapshot(csv_path, expected_sha256=tampered_sha)


def test_forbids_implicit_network_and_yfinance_download(monkeypatch: pytest.MonkeyPatch) -> None:
    """Execução deve ser 100% offline: yf.download e sockets são proibidos por padrão."""
    fake_yf = types.ModuleType("yfinance")

    def _forbid_download(*args, **kwargs):
        raise AssertionError("yf.download não pode ser chamado por padrão")

    fake_yf.download = _forbid_download  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "yfinance", fake_yf)

    def _forbid_socket(*args, **kwargs):
        raise AssertionError("Acesso de rede implícito proibido em modo offline")

    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)

    mod = _load_arkhe_trader_module()
    snap = mod.generate_synthetic_snapshot(seed=42, n_days=100)
    res = mod.run_backtest(snap, warmup_days=60)
    assert res.days_traded > 0

    with pytest.raises(mod.NetworkAccessDisabledError):
        mod.run_backtest(snap, warmup_days=60, allow_network=True)


def test_synthetic_generator_uses_explicit_rng_without_mutating_global_state() -> None:
    """Gerador sintético usa default_rng(seed) sem depender do estado global np.random."""
    mod = _load_arkhe_trader_module()

    np.random.seed(12345)
    before = np.random.random()

    np.random.seed(12345)
    snap_1 = mod.generate_synthetic_snapshot(seed=99, n_days=80)
    after_1 = np.random.random()

    np.random.seed(99999)
    snap_2 = mod.generate_synthetic_snapshot(seed=99, n_days=80)

    assert before == after_1
    assert snap_1.sha256 == snap_2.sha256
    assert snap_1.data.index[0] == mod.DEFAULT_ANCHOR_UTC


def test_duplicate_scripts_removed_and_no_forbidden_patterns() -> None:
    """Garante consolidação em módulo único sem avisos suprimidos, datetime.now ou yfinance."""
    monorepo_dir = REPO_ROOT / "arkhe-monorepo"
    for removed in ("arkhe_trader_v3.1_final.py", "arkhe_v5_mono.py", "arkhe_v52_real.py"):
        assert not (monorepo_dir / removed).exists(), f"Cópia duplicada ainda existe: {removed}"

    source = ARKHE_TRADER_PATH.read_text(encoding="utf-8")
    assert "warnings.filterwarnings" not in source
    assert "datetime.now" not in source
    assert "np.random.seed" not in source
    assert "import yfinance" not in source
    assert "from yfinance" not in source


def test_cli_runs_deterministically_offline(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """CLI executa de forma determinística tanto no modo sintético quanto com snapshot local."""
    mod = _load_arkhe_trader_module()

    res_1 = mod.main(["--seed", "42", "--n-days", "120"])
    out_1 = capsys.readouterr().out
    res_2 = mod.main(["--seed", "42", "--n-days", "120"])
    out_2 = capsys.readouterr().out
    assert out_1 == out_2
    assert res_1.final_equity == res_2.final_equity

    snap = mod.generate_synthetic_snapshot(seed=42, n_days=120)
    csv_path = tmp_path / "cli_snapshot.csv"
    sha = _write_snapshot_csv(snap.data, csv_path)

    res_csv = mod.main(["--snapshot", str(csv_path), "--expected-sha256", sha])
    out_csv = capsys.readouterr().out
    assert sha in out_csv
    assert res_csv.final_equity == res_1.final_equity
