"""Benchmark de pesquisa consolidado ArkheTrader (execução 100% offline e determinística)."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from scipy.stats import ttest_1samp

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

HASH_DOMAIN: str = "arkhe-trader-snapshot-v1"

__all__ = [
    "AdaptiveGeometry",
    "ArkheTrader",
    "BacktestResult",
    "DEFAULT_ANCHOR_UTC",
    "DEFAULT_MIN_ROWS",
    "DEFAULT_SEED",
    "DEFAULT_SYMBOLS",
    "HASH_DOMAIN",
    "MarketMapper",
    "NetworkAccessDisabledError",
    "PoincareDisk",
    "SnapshotValidationError",
    "ValidatedMarketSnapshot",
    "compute_file_sha256",
    "compute_frame_sha256",
    "generate_synthetic_snapshot",
    "hyp_grad",
    "load_validated_snapshot",
    "main",
    "poincare_c",
    "run_backtest",
    "validate_market_snapshot",
]


@dataclass(frozen=True)
class BacktestResult:
    """Resultado determinístico e auditável de uma execução point-in-time do ArkheTrader."""

    snapshot_sha256: str
    equity_curve: pd.Series
    positions_history: list[dict[str, float]]
    annual_return: float
    annual_volatility: float
    sharpe_ratio: float
    max_drawdown: float
    final_equity: float
    zeros_count: int
    poles_count: int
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
    """Valida um DataFrame de preços sob contrato fail-closed (UTC, monotônico, sem NaN)."""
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


# ==============================================================
# GEOMETRIA HIPERBÓLICA
# ==============================================================
class PoincareDisk:
    @staticmethod
    def mobius_add(x, y):
        x2, y2, xy = np.dot(x, x), np.dot(y, y), np.dot(x, y)
        return ((1 + 2 * xy + y2) * x + (1 - x2) * y) / (1 + 2 * xy + x2 * y2 + 1e-12)

    @staticmethod
    def exponential_map(x, v):
        v_norm = np.linalg.norm(v)
        if v_norm < 1e-8:
            return x
        x_norm_sq = min(float(np.dot(x, x)), 0.9998)
        lam = 2.0 / (1.0 - x_norm_sq)
        move = np.tanh((lam * v_norm) / 2.0) * (v / v_norm)
        moved = PoincareDisk.mobius_add(x, move)
        moved_norm = float(np.linalg.norm(moved))
        if moved_norm >= 0.99:
            moved = moved / moved_norm * 0.98
        return moved


def poincare_c(z1, z2):
    num = abs(z1 - z2) ** 2
    den = (1 - abs(z1) ** 2) * (1 - abs(z2) ** 2)
    return np.arccosh(np.clip(1 + 2 * num / (den + 1e-12), 1.0, 1e12))


def hyp_grad(pot, z, eps=1e-6):
    dx = (pot(z + eps) - pot(z - eps)) / (2 * eps)
    dy = (pot(z + eps * 1j) - pot(z - eps * 1j)) / (2 * eps)
    return complex(dx, dy) * ((1 - abs(z) ** 2) ** 2) / 4


# ==============================================================
# MAPEAMENTO
# ==============================================================
class MarketMapper:
    def map(self, prices, vols):
        r = np.diff(np.log(prices))[-20:]
        if len(r) < 5:
            return 0j
        v = float(np.std(r))
        rk = float(np.searchsorted(np.sort(vols), v) / len(vols)) if vols else 0.5
        rad = float(np.clip(0.1 + 0.8 * rk, 0.01, 0.98))
        window = prices[-20:]
        sl, _ = np.polyfit(np.arange(len(window), dtype=np.float64), window, 1)
        th = float(np.arctan(np.clip(((sl / np.mean(window)) / (v + 1e-8)), -5, 5)) % (2 * np.pi))
        return complex(rad * np.cos(th), rad * np.sin(th))


# ==============================================================
# GEOMETRIA ADAPTATIVA (inerte na prática, mantida para compatibilidade)
# ==============================================================
class AdaptiveGeometry:
    def __init__(self):
        self.zeros, self.poles, self.t = [], [], 0

    def update(self, z, pnl):
        self.t += 1
        self.zeros = [
            (p, w * np.exp(-0.023 * (self.t - ts)), ts)
            for p, w, ts in self.zeros
            if w * np.exp(-0.023 * (self.t - ts)) > 0.01
        ]
        self.poles = [
            (p, w * np.exp(-0.023 * (self.t - ts)), ts)
            for p, w, ts in self.poles
            if w * np.exp(-0.023 * (self.t - ts)) > 0.01
        ]
        if len(pnl) >= 15 and float(np.std(pnl, ddof=1)) > 1e-12:
            st, _pv = ttest_1samp(pnl, 0)
            if np.isfinite(st):
                if st > 1.0 and not any(poincare_c(z, p) < 0.15 for p, _, _ in self.zeros):
                    self.zeros.append((z, min(abs(float(np.mean(pnl))) * 10.0, 0.5), self.t))
                elif st < -1.0 and not any(poincare_c(z, p) < 0.15 for p, _, _ in self.poles):
                    self.poles.append((z, min(abs(float(np.mean(pnl))) * 10.0, 0.5), self.t))
        self.zeros = sorted(self.zeros, key=lambda x: x[1], reverse=True)[:15]
        self.poles = sorted(self.poles, key=lambda x: x[1], reverse=True)[:15]

    def potential(self, z):
        v = sum(-w * np.log(poincare_c(z, p) + 0.01) for p, w, _ in self.zeros)
        v += sum(w * np.log(poincare_c(z, p) + 0.01) for p, w, _ in self.poles)
        return v


# ==============================================================
# MOTOR (DEADLOCK CORRIGIDO — sinal base sempre ativo)
# ==============================================================
class ArkheTrader:
    def __init__(self, syms):
        self.syms = list(syms)
        self.mapper, self.geom = MarketMapper(), AdaptiveGeometry()
        self.pos = {s: 0.0 for s in self.syms}
        self.state = {s: 0j for s in self.syms}
        self.eq, self.hist, self.pnl_h = 1.0, [], {s: [] for s in self.syms}
        self.pos_hist: list[dict[str, float]] = []

    def run_day(self, prices_dict, rets_dict):
        """Executa um passo estritamente point-in-time usando apenas dados observáveis até t_i."""
        vols = [
            float(np.std(np.diff(np.log(p))[-20:])) for p in prices_dict.values() if len(p) > 20
        ]
        for s, p in prices_dict.items():
            if len(p) >= 20:
                self.state[s] = self.mapper.map(p, vols)

        gross = sum(self.pos[s] * float(rets_dict[s]) for s in self.syms)
        for s in self.syms:
            if s in rets_dict:
                self.pnl_h[s].append(self.pos[s] * float(rets_dict[s]))
                if len(self.pnl_h[s]) > 60:
                    self.pnl_h[s].pop(0)

        if len(self.hist) >= 30 and len(self.hist) % 5 == 0:
            for s in self.syms:
                if len(self.pnl_h[s]) >= 15:
                    self.geom.update(self.state[s], self.pnl_h[s])

        new_pos: dict[str, float] = {}
        for s, z in self.state.items():
            # SINAL BASE: momentum via ângulo θ (sempre ativo)
            theta = float(np.angle(z))
            base_signal = float(np.cos(theta) * abs(z))

            # MODULAÇÃO HIPERBÓLICA (quando houver zeros/polos)
            if self.geom.zeros or self.geom.poles:
                z_cur = z
                for _ in range(3):
                    g = hyp_grad(self.geom.potential, z_cur)
                    if abs(g) < 1e-12:
                        break
                    z_cur = complex(
                        *PoincareDisk.exponential_map(
                            np.array([z_cur.real, z_cur.imag]), np.array([g.real, g.imag]) * 0.02
                        )
                    )
                pot_diff = float(self.geom.potential(z_cur) - self.geom.potential(z))
                modulation = 1.0 + float(np.clip(pot_diff * 2.0, -0.5, 0.5))
                base_signal *= modulation

            new_pos[s] = float(np.clip(base_signal * 0.3, -0.3, 0.3))

        tot = sum(abs(new_pos[s]) for s in self.syms)
        if tot > 0.8:
            new_pos = {s: w * (0.8 / tot) for s, w in new_pos.items()}

        cost = sum(abs(new_pos[s] - self.pos[s]) for s in self.syms) * 0.0015
        self.eq *= 1.0 + gross - cost
        self.pos = new_pos
        self.pos_hist.append(dict(self.pos))
        self.hist.append(self.eq)
        return (max(self.hist) - self.eq) / max(self.hist) > 0.12


def run_backtest(
    snapshot: ValidatedMarketSnapshot,
    *,
    warmup_days: int = 60,
    allow_network: bool = False,
) -> BacktestResult:
    """Executa o backtest determinístico e point-in-time sobre um snapshot já validado."""
    if allow_network:
        raise NetworkAccessDisabledError(
            "Acesso de rede (ex.: yf.download) é proibido por padrão; "
            "forneça um snapshot local validado por SHA-256 ou use generate_synthetic_snapshot()."
        )
    if not isinstance(snapshot, ValidatedMarketSnapshot):
        raise SnapshotValidationError(
            "run_backtest exige um ValidatedMarketSnapshot produzido por "
            "validate_market_snapshot(), load_validated_snapshot() ou generate_synthetic_snapshot()."
        )
    if warmup_days < 20:
        raise SnapshotValidationError(
            f"warmup_days deve ser >= 20 para o mapeamento hiperbólico; recebido {warmup_days}."
        )
    if len(snapshot.data) <= warmup_days + 1:
        raise SnapshotValidationError(
            f"Snapshot possui {len(snapshot.data)} linhas; mínimo necessário é {warmup_days + 2}."
        )

    data = snapshot.data
    dates = data.index
    syms = list(snapshot.symbols)
    trader = ArkheTrader(syms)

    halted = False
    halt_ts: pd.Timestamp | None = None
    for i in range(warmup_days, len(dates)):
        prices_until_i = {s: data[s].iloc[: i + 1].to_numpy(dtype=np.float64) for s in syms}
        realized_rets_i = {
            s: float((data[s].iloc[i] - data[s].iloc[i - 1]) / data[s].iloc[i - 1]) for s in syms
        }
        if trader.run_day(prices_until_i, realized_rets_i):
            halted = True
            halt_ts = pd.Timestamp(dates[i])
            break

    eq_index = dates[warmup_days : warmup_days + len(trader.hist)]
    eq_series = pd.Series(trader.hist, index=eq_index, dtype=np.float64, name="equity")
    rets = eq_series.pct_change().dropna()
    ann_ret = float(rets.mean() * 252.0) if len(rets) > 0 else 0.0
    ann_vol = float(rets.std() * np.sqrt(252.0)) if len(rets) > 1 else 0.0
    sharpe = float(ann_ret / ann_vol) if ann_vol > 0.0 else 0.0
    max_dd = float((eq_series / eq_series.expanding().max() - 1.0).min())

    return BacktestResult(
        snapshot_sha256=snapshot.sha256,
        equity_curve=eq_series,
        positions_history=trader.pos_hist,
        annual_return=ann_ret,
        annual_volatility=ann_vol,
        sharpe_ratio=sharpe,
        max_drawdown=max_dd,
        final_equity=float(eq_series.iloc[-1]),
        zeros_count=len(trader.geom.zeros),
        poles_count=len(trader.geom.poles),
        halted_by_drawdown=halted,
        halt_timestamp_utc=halt_ts,
        days_traded=len(trader.hist),
    )


# ==============================================================
# EXECUÇÃO CLI (100% OFFLINE E DETERMINÍSTICA)
# ==============================================================
def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Executa o benchmark consolidado ArkheTrader de forma 100% offline, "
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
    """Ponto de entrada CLI determinístico e offline."""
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
    if result.halted_by_drawdown and result.halt_timestamp_utc is not None:
        print(f"KALI_YUGA em {result.halt_timestamp_utc.date().isoformat()}")
    print(
        f"Snapshot SHA-256: {result.snapshot_sha256} | "
        f"Ret: {result.annual_return * 100:+.2f}% | "
        f"Vol: {result.annual_volatility * 100:.2f}% | "
        f"Sharpe: {result.sharpe_ratio:.2f} | "
        f"DD: {result.max_drawdown * 100:.2f}% | "
        f"Eq: {result.final_equity:.4f} | "
        f"Zeros/Polos: {result.zeros_count}/{result.poles_count} | "
        f"dias: {result.days_traded}"
    )
    return result


if __name__ == "__main__":
    main()
