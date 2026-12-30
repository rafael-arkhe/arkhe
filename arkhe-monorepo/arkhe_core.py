"""Núcleo funcional de pesquisa ArkheCore sob contrato offline e determinístico."""

from __future__ import annotations

import argparse
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

DEFAULT_SYMBOLS: tuple[str, ...] = ("AAPL", "MSFT", "GOOG", "AMZN", "TSLA")
DEFAULT_ANCHOR_UTC: pd.Timestamp = pd.Timestamp("2025-01-02T00:00:00Z")
DEFAULT_SEED: int = 42
DEFAULT_MIN_ROWS: int = 62
_HEX_SHA256_LEN: int = 64


class SnapshotValidationError(ValueError):
    """Erro fail-closed quando um snapshot de série temporal viola o contrato."""


class NetworkAccessDisabledError(RuntimeError):
    """Erro fail-closed quando há tentativa de acesso implícito à rede."""


@dataclass(frozen=True)
class ValidatedMarketSnapshot:
    """Snapshot de preços validado sob contrato determinístico e offline."""

    data: pd.DataFrame
    symbols: tuple[str, ...]
    sha256: str
    source: str
    as_of_utc: pd.Timestamp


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


def _is_utc_timezone(tz: object) -> bool:
    if tz is None:
        return False
    if tz is timezone.utc:
        return True
    name = str(tz).upper()
    return name in {"UTC", "UTC+00:00", "ETC/UTC"}


def _normalize_sha256(expected_sha256: str) -> str:
    digest = expected_sha256.strip().lower()
    if len(digest) != _HEX_SHA256_LEN or any(c not in "0123456789abcdef" for c in digest):
        raise SnapshotValidationError(
            f"SHA-256 esperado inválido (requer 64 caracteres hexadecimais): {expected_sha256!r}"
        )
    return digest


def compute_file_sha256(path: str | Path) -> str:
    """Calcula o SHA-256 exato dos bytes de um arquivo local de snapshot."""
    file_path = Path(path)
    if not file_path.is_file():
        raise SnapshotValidationError(f"Arquivo de snapshot não encontrado: {file_path}")
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_frame_sha256(frame: pd.DataFrame, symbols: Sequence[str] | None = None) -> str:
    """Calcula o SHA-256 canônico (independente de arquitetura) de uma série temporal UTC."""
    cols = tuple(symbols) if symbols is not None else tuple(frame.columns)
    hasher = hashlib.sha256()
    hasher.update(b"arkhe-core-snapshot-v1\n")
    hasher.update(",".join(cols).encode("utf-8") + b"\n")
    timestamps = "\n".join(ts.isoformat() for ts in frame.index)
    hasher.update(timestamps.encode("utf-8") + b"\n")
    values = np.ascontiguousarray(frame.loc[:, list(cols)].to_numpy(dtype="<f8"))
    hasher.update(values.tobytes())
    return hasher.hexdigest()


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
    if not isinstance(frame, pd.DataFrame):
        raise SnapshotValidationError("Snapshot deve ser um pandas.DataFrame.")
    if frame.empty:
        raise SnapshotValidationError("Snapshot de mercado vazio.")

    symbols = tuple(required_symbols)
    if not symbols:
        raise SnapshotValidationError("Lista de símbolos obrigatórios não pode ser vazia.")

    missing = [s for s in symbols if s not in frame.columns]
    if missing:
        raise SnapshotValidationError(f"Colunas obrigatórias ausentes no snapshot: {missing}")

    if not isinstance(frame.index, pd.DatetimeIndex):
        raise SnapshotValidationError("Índice do snapshot deve ser pandas.DatetimeIndex em UTC.")
    if frame.index.isna().any():
        raise SnapshotValidationError("Índice temporal contém valores NaT/NaN.")
    if not _is_utc_timezone(frame.index.tz):
        raise SnapshotValidationError(
            f"Índice temporal deve usar fuso UTC explícito; recebido tz={frame.index.tz!r}."
        )
    if not frame.index.is_monotonic_increasing:
        raise SnapshotValidationError(
            "Datas do snapshot estão fora de ordem (índice deve ser estritamente monotônico crescente)."
        )
    if not frame.index.is_unique:
        raise SnapshotValidationError("Snapshot contém timestamps duplicados.")

    if len(frame) < min_rows:
        raise SnapshotValidationError(
            f"Snapshot possui {len(frame)} linhas; mínimo exigido pelo contrato é {min_rows}."
        )

    cleaned = frame.loc[:, list(symbols)].copy()
    for sym in symbols:
        try:
            cleaned[sym] = pd.to_numeric(cleaned[sym], errors="raise").astype(np.float64)
        except (TypeError, ValueError) as exc:
            raise SnapshotValidationError(
                f"Coluna {sym!r} contém valores não numéricos no snapshot."
            ) from exc

    values = cleaned.to_numpy(dtype=np.float64)
    if np.isnan(values).any():
        raise SnapshotValidationError("Snapshot contém valores NaN em colunas obrigatórias.")
    if not np.isfinite(values).all():
        raise SnapshotValidationError("Snapshot contém valores não finitos (+/-inf).")
    if (values <= 0.0).any():
        raise SnapshotValidationError("Snapshot contém preços não positivos (<= 0).")

    cutoff_utc: pd.Timestamp
    if as_of_utc is not None:
        cutoff_utc = pd.Timestamp(as_of_utc)
        if not _is_utc_timezone(cutoff_utc.tz):
            raise SnapshotValidationError(
                f"Parâmetro as_of_utc deve estar em UTC explícito; recebido tz={cutoff_utc.tz!r}."
            )
        if frame.index[-1] > cutoff_utc:
            raise SnapshotValidationError(
                f"Vazamento futuro (look-ahead) detectado: timestamp {frame.index[-1].isoformat()} "
                f"excede o limite as_of_utc={cutoff_utc.isoformat()}."
            )
    else:
        cutoff_utc = pd.Timestamp(frame.index[-1])

    digest = compute_frame_sha256(cleaned, symbols)
    if expected_sha256 is not None:
        normalized = _normalize_sha256(expected_sha256)
        if digest != normalized:
            raise SnapshotValidationError(
                f"Hash SHA-256 do snapshot divergente: esperado={normalized}, calculado={digest}."
            )

    return ValidatedMarketSnapshot(
        data=cleaned,
        symbols=symbols,
        sha256=digest,
        source=source,
        as_of_utc=cutoff_utc,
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
    file_path = Path(path)
    normalized_expected = _normalize_sha256(expected_sha256)
    actual_file_sha = compute_file_sha256(file_path)
    if actual_file_sha != normalized_expected:
        raise SnapshotValidationError(
            f"SHA-256 do arquivo {file_path.name} divergente: "
            f"esperado={normalized_expected}, obtido={actual_file_sha}."
        )

    raw = pd.read_csv(file_path)
    if date_column not in raw.columns:
        raise SnapshotValidationError(
            f"Coluna de data obrigatória {date_column!r} ausente em {file_path.name}."
        )

    try:
        parsed_dates = pd.to_datetime(raw[date_column], format="ISO8601", utc=False)
    except (TypeError, ValueError) as exc:
        raise SnapshotValidationError(
            f"Datas inválidas na coluna {date_column!r} de {file_path.name}."
        ) from exc

    if not isinstance(parsed_dates.dtype, pd.DatetimeTZDtype):
        raise SnapshotValidationError(
            f"Coluna {date_column!r} deve conter timestamps ISO-8601 com fuso UTC explícito."
        )

    frame = raw.drop(columns=[date_column]).copy()
    frame.index = pd.DatetimeIndex(parsed_dates, name=date_column)
    validated = validate_market_snapshot(
        frame,
        required_symbols=required_symbols,
        min_rows=min_rows,
        as_of_utc=as_of_utc,
        source=f"file:{file_path}",
    )
    return ValidatedMarketSnapshot(
        data=validated.data,
        symbols=validated.symbols,
        sha256=actual_file_sha,
        source=validated.source,
        as_of_utc=validated.as_of_utc,
    )


def generate_synthetic_snapshot(
    *,
    seed: int = DEFAULT_SEED,
    n_days: int = 756,
    anchor_utc: pd.Timestamp | datetime | str = DEFAULT_ANCHOR_UTC,
    symbols: Sequence[str] = DEFAULT_SYMBOLS,
) -> ValidatedMarketSnapshot:
    """Gera snapshot sintético 100% determinístico usando default_rng(seed) e âncora UTC fixa."""
    if n_days < DEFAULT_MIN_ROWS:
        raise SnapshotValidationError(
            f"n_days deve ser >= {DEFAULT_MIN_ROWS} para executar o benchmark; recebido {n_days}."
        )
    anchor_ts = pd.Timestamp(anchor_utc)
    if not _is_utc_timezone(anchor_ts.tz):
        raise SnapshotValidationError(
            f"Data âncora deve estar em UTC explícito; recebido tz={anchor_ts.tz!r}."
        )

    sym_tuple = tuple(symbols)
    if len(sym_tuple) != 5:
        raise SnapshotValidationError(
            f"Gerador sintético requer exatamente 5 símbolos; recebidos {len(sym_tuple)}."
        )

    rng = np.random.default_rng(seed)
    mu = np.array([0.12, 0.10, 0.08, 0.09, 0.15], dtype=np.float64)
    sg = np.array([0.28, 0.25, 0.30, 0.32, 0.45], dtype=np.float64)
    corr = np.array(
        [
            [1.0, 0.75, 0.70, 0.65, 0.55],
            [0.75, 1.0, 0.72, 0.68, 0.50],
            [0.70, 0.72, 1.0, 0.60, 0.58],
            [0.65, 0.68, 0.60, 1.0, 0.52],
            [0.55, 0.50, 0.58, 0.52, 1.0],
        ],
        dtype=np.float64,
    )
    chol = np.linalg.cholesky(corr).T
    shocks = rng.standard_normal(size=(n_days, 5)) @ chol
    log_returns = (mu - 0.5 * sg**2) * (1.0 / 252.0) + sg * np.sqrt(1.0 / 252.0) * shocks
    prices = (
        np.vstack([np.ones(5, dtype=np.float64), np.exp(np.cumsum(log_returns, axis=0))]) * 100.0
    )
    dates = pd.date_range(start=anchor_ts, periods=n_days + 1, freq="B", tz="UTC")
    frame = pd.DataFrame(prices, index=dates, columns=list(sym_tuple))
    return validate_market_snapshot(
        frame,
        required_symbols=sym_tuple,
        source=f"synthetic:seed={seed}:anchor={anchor_ts.isoformat()}",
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
