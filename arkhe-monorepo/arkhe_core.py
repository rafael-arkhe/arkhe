"""Núcleo funcional de pesquisa ArkheCore sob contrato offline e determinístico."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

try:
    import arkhe_snapshot_contract as _snapshot_contract
except ModuleNotFoundError:
    _monorepo_dir = str(Path(__file__).resolve().parent)
    if _monorepo_dir not in sys.path:
        sys.path.append(_monorepo_dir)
    import arkhe_snapshot_contract as _snapshot_contract

from arkhe_snapshot_contract import (
    DEFAULT_ANCHOR_UTC,
    DEFAULT_MIN_ROWS,
    DEFAULT_SEED,
    DEFAULT_SYMBOLS,
    NetworkAccessDisabledError,
    SnapshotValidationError,
    ValidatedMarketSnapshot,
    compute_file_sha256,
)

HASH_DOMAIN: str = "arkhe-core-snapshot-v1"

__all__ = [
    "ArkheCore",
    "BacktestResult",
    "DEFAULT_ANCHOR_UTC",
    "DEFAULT_MIN_ROWS",
    "DEFAULT_SEED",
    "DEFAULT_SYMBOLS",
    "HASH_DOMAIN",
    "NetworkAccessDisabledError",
    "SnapshotValidationError",
    "ValidatedMarketSnapshot",
    "compute_file_sha256",
    "compute_frame_sha256",
    "generate_synthetic_snapshot",
    "load_validated_snapshot",
    "main",
    "metrics",
    "run_backtest",
    "validate_market_snapshot",
]


@dataclass(frozen=True)
class BacktestResult:
    """Resultado determinístico e auditável de uma execução point-in-time do ArkheCore."""

    snapshot_sha256: str
    equity_curve: pd.Series
    buy_and_hold_curve: pd.Series
    positions_history: list[dict[str, float]]
    annual_return: float
    annual_volatility: float
    sharpe_ratio: float
    max_drawdown: float
    final_equity: float
    bh_annual_return: float
    bh_annual_volatility: float
    bh_sharpe_ratio: float
    bh_max_drawdown: float
    bh_final_equity: float
    halted_by_drawdown: bool
    halt_timestamp_utc: pd.Timestamp | None
    days_traded: int


def compute_frame_sha256(frame: pd.DataFrame, symbols: Sequence[str] | None = None) -> str:
    """Calcula o SHA-256 canônico (independente de arquitetura) de uma série temporal UTC."""
    return _snapshot_contract.compute_frame_sha256(frame, symbols, hash_domain=HASH_DOMAIN)


def validate_market_snapshot(
    frame: pd.DataFrame,
    required_symbols: Sequence[str] = DEFAULT_SYMBOLS,
    *,
    min_rows: int = DEFAULT_MIN_ROWS,
    as_of_utc: pd.Timestamp | datetime | str | None = None,
    expected_sha256: str | None = None,
    source: str = "memory",
) -> ValidatedMarketSnapshot:
    """Valida um DataFrame de preços sob contrato fail-closed (UTC, monotônico, finito > 0)."""
    return _snapshot_contract.validate_market_snapshot(
        frame,
        required_symbols=required_symbols,
        min_rows=min_rows,
        as_of_utc=as_of_utc,
        expected_sha256=expected_sha256,
        source=source,
        hash_domain=HASH_DOMAIN,
    )


def load_validated_snapshot(
    path: str | Path,
    *,
    expected_sha256: str,
    required_symbols: Sequence[str] = DEFAULT_SYMBOLS,
    date_column: str = "date",
    min_rows: int = DEFAULT_MIN_ROWS,
    as_of_utc: pd.Timestamp | datetime | str | None = None,
) -> ValidatedMarketSnapshot:
    """Carrega snapshot CSV local de forma 100% offline, exigindo SHA-256 e schema válidos."""
    return _snapshot_contract.load_validated_snapshot(
        path,
        expected_sha256=expected_sha256,
        required_symbols=required_symbols,
        date_column=date_column,
        min_rows=min_rows,
        as_of_utc=as_of_utc,
        hash_domain=HASH_DOMAIN,
    )


def generate_synthetic_snapshot(
    *,
    seed: int = DEFAULT_SEED,
    n_days: int = 756,
    anchor_utc: pd.Timestamp | datetime | str = DEFAULT_ANCHOR_UTC,
    symbols: Sequence[str] = DEFAULT_SYMBOLS,
) -> ValidatedMarketSnapshot:
    """Gera snapshot sintético 100% determinístico usando default_rng(seed) e âncora UTC fixa."""
    return _snapshot_contract.generate_synthetic_snapshot(
        seed=seed,
        n_days=n_days,
        anchor_utc=anchor_utc,
        symbols=symbols,
        hash_domain=HASH_DOMAIN,
    )


class ArkheCore:
    """Núcleo funcional do ARKHE TRADER (sem geometria)."""

    def __init__(self, symbols, lookback=20, risk_limit=0.8, max_drawdown=0.12):
        self.symbols = list(symbols)
        self.lookback = lookback
        self.risk_limit = risk_limit
        self.max_drawdown = max_drawdown
        self.positions = {s: 0.0 for s in self.symbols}
        self.old_positions = {s: 0.0 for s in self.symbols}
        self.equity = 1.0
        self.peak_equity = 1.0
        self.history: list[float] = []
        self.positions_history: list[dict[str, float]] = []

    def _validate_prices(self, symbol: str, prices: object) -> np.ndarray:
        arr = np.asarray(prices, dtype=np.float64)
        if arr.ndim != 1 or len(arr) < self.lookback + 1:
            raise SnapshotValidationError(
                f"Série de preços para {symbol!r} exige ao menos {self.lookback + 1} pontos."
            )
        if np.isnan(arr).any():
            raise SnapshotValidationError(f"Série de preços para {symbol!r} contém NaN.")
        if not np.isfinite(arr).all():
            raise SnapshotValidationError(
                f"Série de preços para {symbol!r} contém valores não finitos."
            )
        if (arr <= 0.0).any():
            raise SnapshotValidationError(
                f"Série de preços para {symbol!r} contém preços não positivos (<= 0)."
            )
        return arr

    def compute_signal(self, prices_dict):
        validated_prices = {
            s: self._validate_prices(s, prices) for s, prices in prices_dict.items()
        }
        all_vols = []
        for prices in validated_prices.values():
            rets = np.diff(np.log(prices))[-self.lookback :]
            all_vols.append(float(np.std(rets)))

        signals: dict[str, float] = {}
        for s, prices in validated_prices.items():
            rets = np.diff(np.log(prices))[-self.lookback :]
            vol = float(np.std(rets)) + 1e-12
            rank = float(np.searchsorted(np.sort(all_vols), vol) / len(all_vols))
            r = float(np.clip(0.1 + 0.8 * rank, 0.01, 0.98))
            slope, _ = np.polyfit(
                np.arange(self.lookback, dtype=np.float64), prices[-self.lookback :], 1
            )
            momentum = float(slope / np.mean(prices[-self.lookback :]))
            signals[s] = float(r * np.clip(momentum / vol, -1.0, 1.0))
        return signals

    def step(self, prices_dict):
        signals = self.compute_signal(prices_dict)
        total = sum(abs(w) for w in signals.values())
        if total > self.risk_limit:
            scale = self.risk_limit / total
            signals = {s: w * scale for s, w in signals.items()}
        self.old_positions = self.positions.copy()
        self.positions = signals
        self.positions_history.append(dict(self.positions))
        return signals

    def update_equity(self, returns, cost=0.0015):
        old_pos = self.old_positions
        turnover = sum(abs(self.positions[s] - old_pos.get(s, 0.0)) for s in self.symbols)
        gross_pnl = sum(old_pos.get(s, 0.0) * float(returns.get(s, 0.0)) for s in self.symbols)
        net_pnl = gross_pnl - turnover * cost
        self.equity *= 1.0 + net_pnl
        self.peak_equity = max(self.peak_equity, self.equity)
        self.history.append(float(self.equity))
        return (self.peak_equity - self.equity) / self.peak_equity > self.max_drawdown


def metrics(eq_series: pd.Series) -> tuple[float, float, float, float]:
    rets = eq_series.pct_change().dropna()
    if len(rets) == 0:
        return 0.0, 0.0, 0.0, 0.0
    std = float(rets.std()) if len(rets) > 1 else 0.0
    if not np.isfinite(std) or std == 0.0:
        ar = float(rets.mean() * 252.0)
        dd = float((eq_series / eq_series.expanding().max() - 1.0).min())
        return ar, 0.0, 0.0, dd
    ar = float(rets.mean() * 252.0)
    av = float(std * np.sqrt(252.0))
    sh = float(ar / av) if av > 0.0 else 0.0
    dd = float((eq_series / eq_series.expanding().max() - 1.0).min())
    return ar, av, sh, dd


def run_backtest(
    snapshot: ValidatedMarketSnapshot,
    *,
    warmup_days: int = 60,
    lookback: int = 20,
    risk_limit: float = 0.8,
    max_drawdown: float = 0.12,
    cost: float = 0.0015,
    allow_network: bool = False,
) -> BacktestResult:
    """Executa o backtest determinístico e point-in-time do ArkheCore sobre snapshot validado."""
    if allow_network:
        raise NetworkAccessDisabledError(
            "Acesso de rede implícito é proibido por padrão; "
            "forneça um snapshot local validado por SHA-256 ou use generate_synthetic_snapshot()."
        )
    if not isinstance(snapshot, ValidatedMarketSnapshot):
        raise SnapshotValidationError(
            "run_backtest exige um ValidatedMarketSnapshot produzido por "
            "validate_market_snapshot(), load_validated_snapshot() ou generate_synthetic_snapshot()."
        )
    if lookback < 2:
        raise SnapshotValidationError(f"lookback deve ser >= 2; recebido {lookback}.")
    if warmup_days < lookback:
        raise SnapshotValidationError(
            f"warmup_days deve ser >= lookback ({lookback}); recebido {warmup_days}."
        )
    if len(snapshot.data) <= warmup_days + 1:
        raise SnapshotValidationError(
            f"Snapshot possui {len(snapshot.data)} linhas; mínimo necessário é {warmup_days + 2}."
        )

    data = snapshot.data
    dates = data.index
    syms = list(snapshot.symbols)
    trader = ArkheCore(syms, lookback=lookback, risk_limit=risk_limit, max_drawdown=max_drawdown)

    halted = False
    halt_ts: pd.Timestamp | None = None
    for i in range(warmup_days, len(dates)):
        prices_until_i = {s: data[s].iloc[: i + 1].to_numpy(dtype=np.float64) for s in syms}
        realized_rets_i = {
            s: float((data[s].iloc[i] - data[s].iloc[i - 1]) / data[s].iloc[i - 1]) for s in syms
        }
        trader.step(prices_until_i)
        if trader.update_equity(realized_rets_i, cost=cost):
            halted = True
            halt_ts = pd.Timestamp(dates[i])
            break

    eq_idx = dates[warmup_days : warmup_days + len(trader.history)]
    eq = pd.Series(trader.history, index=eq_idx, dtype=np.float64, name="equity")

    bh = data.pct_change().mean(axis=1)
    bh_eq = (1.0 + bh).cumprod().loc[eq_idx[0] : eq_idx[-1]]
    bh_eq = (bh_eq / bh_eq.iloc[0]).astype(np.float64)

    ar, av, sh, dd = metrics(eq)
    bh_ar, bh_av, bh_sh, bh_dd = metrics(bh_eq)

    return BacktestResult(
        snapshot_sha256=snapshot.sha256,
        equity_curve=eq,
        buy_and_hold_curve=bh_eq,
        positions_history=trader.positions_history,
        annual_return=ar,
        annual_volatility=av,
        sharpe_ratio=sh,
        max_drawdown=dd,
        final_equity=float(eq.iloc[-1]),
        bh_annual_return=bh_ar,
        bh_annual_volatility=bh_av,
        bh_sharpe_ratio=bh_sh,
        bh_max_drawdown=bh_dd,
        bh_final_equity=float(bh_eq.iloc[-1]),
        halted_by_drawdown=halted,
        halt_timestamp_utc=halt_ts,
        days_traded=len(trader.history),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Executa o núcleo de pesquisa ArkheCore de forma 100% offline e determinística, "
            "consumindo snapshot local validado por SHA-256 ou gerador sintético determinístico."
        )
    )
    parser.add_argument(
        "--snapshot",
        type=Path,
        default=None,
        help="Caminho para arquivo CSV local com coluna 'date' em ISO-8601 UTC.",
    )
    parser.add_argument(
        "--expected-sha256",
        type=str,
        default=None,
        help="Hash SHA-256 (64 hex) obrigatório quando --snapshot for informado.",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Semente explícita para np.random.default_rng (padrão: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--n-days",
        type=int,
        default=756,
        help="Número de dias úteis sintéticos quando --snapshot não é fornecido (padrão: 756).",
    )
    parser.add_argument(
        "--anchor-utc",
        type=str,
        default=DEFAULT_ANCHOR_UTC.isoformat(),
        help=f"Data âncora fixa em UTC (padrão: {DEFAULT_ANCHOR_UTC.isoformat()}).",
    )
    parser.add_argument(
        "--warmup-days",
        type=int,
        default=60,
        help="Janela inicial de aquecimento antes da primeira decisão (padrão: 60).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> BacktestResult:
    """Ponto de entrada CLI 100% offline e determinístico para o ArkheCore."""
    args = _build_arg_parser().parse_args(argv)
    if args.snapshot is not None:
        if not args.expected_sha256:
            raise SnapshotValidationError(
                "--expected-sha256 é obrigatório ao carregar um --snapshot local."
            )
        snapshot = load_validated_snapshot(
            args.snapshot,
            expected_sha256=args.expected_sha256,
        )
    else:
        snapshot = generate_synthetic_snapshot(
            seed=args.seed,
            n_days=args.n_days,
            anchor_utc=args.anchor_utc,
        )

    result = run_backtest(snapshot, warmup_days=args.warmup_days)
    eq_idx = result.equity_curve.index

    if result.halted_by_drawdown and result.halt_timestamp_utc is not None:
        print(f"Stop loss acionado em {result.halt_timestamp_utc.date().isoformat()}")

    print("\n" + "=" * 54)
    print("ARKHE CORE - CONTRATO OFFLINE DETERMINÍSTICO")
    print("=" * 54)
    print(f"Snapshot SHA-256: {result.snapshot_sha256}")
    print(f"Período:          {eq_idx[0].date().isoformat()} a {eq_idx[-1].date().isoformat()}")
    print(f"Dias operados:    {result.days_traded} | stop: {result.halted_by_drawdown}")
    print("\nARKHE CORE:")
    print(f"  Retorno Anual:  {result.annual_return * 100:+.2f}%")
    print(f"  Volatilidade:   {result.annual_volatility * 100:.2f}%")
    print(f"  Sharpe Ratio:   {result.sharpe_ratio:.2f}")
    print(f"  Max Drawdown:   {result.max_drawdown * 100:.2f}%")
    print(f"  Equity Final:   {result.final_equity:.4f}")
    print("\nBUY & HOLD (pesos iguais):")
    print(f"  Retorno Anual:  {result.bh_annual_return * 100:+.2f}%")
    print(f"  Volatilidade:   {result.bh_annual_volatility * 100:.2f}%")
    print(f"  Sharpe Ratio:   {result.bh_sharpe_ratio:.2f}")
    print(f"  Max Drawdown:   {result.bh_max_drawdown * 100:.2f}%")
    print(f"  Equity Final:   {result.bh_final_equity:.4f}")
    print(
        f"\nAlpha vs B&H:     {(result.annual_return - result.bh_annual_return) * 100:+.2f}% anual"
    )
    print("=" * 54)
    return result


if __name__ == "__main__":
    main()
