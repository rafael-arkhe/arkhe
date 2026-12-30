"""Contrato compartilhado de snapshot de mercado offline e determinístico."""

from __future__ import annotations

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
DEFAULT_HASH_DOMAIN: str = "arkhe-snapshot-v1"
_HEX_SHA256_LEN: int = 64

__all__ = [
    "DEFAULT_ANCHOR_UTC",
    "DEFAULT_HASH_DOMAIN",
    "DEFAULT_MIN_ROWS",
    "DEFAULT_SEED",
    "DEFAULT_SYMBOLS",
    "NetworkAccessDisabledError",
    "SnapshotValidationError",
    "ValidatedMarketSnapshot",
    "compute_file_sha256",
    "compute_frame_sha256",
    "generate_synthetic_snapshot",
    "load_validated_snapshot",
    "validate_market_snapshot",
]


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


def _validate_hash_domain(hash_domain: str) -> str:
    if not isinstance(hash_domain, str) or not hash_domain.strip() or "\n" in hash_domain:
        raise SnapshotValidationError(
            f"Domínio de hash inválido para snapshot canônico: {hash_domain!r}"
        )
    return hash_domain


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


def compute_frame_sha256(
    frame: pd.DataFrame,
    symbols: Sequence[str] | None = None,
    *,
    hash_domain: str = DEFAULT_HASH_DOMAIN,
) -> str:
    """Calcula o SHA-256 canônico (independente de arquitetura) de uma série temporal UTC."""
    domain = _validate_hash_domain(hash_domain)
    cols = tuple(symbols) if symbols is not None else tuple(frame.columns)
    hasher = hashlib.sha256()
    hasher.update(f"{domain}\n".encode())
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
    hash_domain: str = DEFAULT_HASH_DOMAIN,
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

    digest = compute_frame_sha256(cleaned, symbols, hash_domain=hash_domain)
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
    hash_domain: str = DEFAULT_HASH_DOMAIN,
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
        hash_domain=hash_domain,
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
    hash_domain: str = DEFAULT_HASH_DOMAIN,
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
        hash_domain=hash_domain,
    )
