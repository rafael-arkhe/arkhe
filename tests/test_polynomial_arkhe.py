"""Tests for Substrate 960 — Polynomial Arkhe."""

import sys
from decimal import Decimal
from pathlib import Path

import numpy as np
import pytest

_LIB_DIR = str(Path(__file__).resolve().parent.parent / "lib")
if _LIB_DIR not in sys.path:
    sys.path.insert(0, _LIB_DIR)

from polynomial_arkhe import PolynomialArkhe, build_canonical_polynomial  # noqa: E402


def test_arkhe_small():
    A = np.array([[1.0, 0.0], [0.0, 2.0]])
    pa = PolynomialArkhe(A, [1, 2])
    assert abs(pa.Arkhe(1) - 1.0) < 0.01
    assert abs(pa.Arkhe(2) - 2.0) < 0.01


def test_arkhe_raises():
    A = np.array([[1.0]])
    pa = PolynomialArkhe(A, [1])
    try:
        pa.Arkhe(999)
        assert False
    except ValueError:
        assert True


def test_canonical_build():
    pa = build_canonical_polynomial(max_substrate=10)
    assert pa.N == 10
    assert abs(pa.Arkhe(1) - 1.0) < 10.0


def test_spectral_gap():
    A = np.array([[1.0, 0.0], [0.0, 5.0]])
    pa = PolynomialArkhe(A, [1, 2])
    assert pa.spectral_gap() > 0.0


def test_t_duality():
    A = np.array([[1.0, 0.0], [0.0, 2.0]])
    pa = PolynomialArkhe(A, [1, 2])
    assert pa.t_duality_pair(1) == 2
    assert pa.t_duality_pair(2) == 1


def test_factored_form():
    A = np.array([[1.0, 0.0], [0.0, 2.0]])
    pa = PolynomialArkhe(A, [1, 2])
    form = pa.factored_form(limit=2)
    assert "(x - 1.0" in form or "(x - 2.0" in form


def test_polynomial_equation():
    A = np.array([[1.0, 0.0], [0.0, 2.0]])
    pa = PolynomialArkhe(A, [1, 2])
    eq = pa.polynomial_equation()
    assert "=" in eq


def test_substrate_mode():
    A = np.array([[1.0, 0.0], [0.0, 2.0]])
    pa = PolynomialArkhe(A, [1, 2])
    mode = pa.substrate_mode(1)
    assert mode["substrate_id"] == 1
    assert "eigenvalue" in mode


def test_axiarchy_stability():
    A = np.array([[2.0, 0.0], [0.0, 3.0]])
    pa = PolynomialArkhe(A, [1, 2])
    assert pa.verify_axiarchy_stability({1: 0.9, 2: 0.8})
    assert not pa.verify_axiarchy_stability({1: 0.9, 2: 0.3})


def test_canonical_build_large():
    pa = build_canonical_polynomial(max_substrate=960, cross_link_density=0.001)
    assert pa.N == 960
    assert len(pa.eigenvalues) == 960


def test_large_n_coefficients_decimal_no_inf_or_nan():
    """Garante cálculo sob demanda em Decimal sem ±inf/NaN mesmo em N=960."""
    pa = build_canonical_polynomial(
        max_substrate=960,
        cross_link_density=0.1,
        seed=42,
        decimal_precision=60,
    )
    # Representação canônica pelas raízes sem expansão ansiosa no __init__
    assert pa._coefficients is None

    coeffs = pa.coefficients
    assert len(coeffs) == 961
    assert coeffs[0] == Decimal(1)
    assert all(isinstance(c, Decimal) and c.is_finite() for c in coeffs)

    eq = pa.polynomial_equation()
    assert eq.endswith(" = 0")
    assert "inf" not in eq.lower()
    assert "nan" not in eq.lower()

    # Precisão configurável sob demanda via compute_coefficients
    custom = pa.compute_coefficients(precision=80)
    assert len(custom) == 961
    assert all(isinstance(c, Decimal) and c.is_finite() for c in custom)


def test_arkhe_permutation_invariance_unordered_substrate_ids():
    """Garante mapeamento correto de Arkhe(n) para substrate_ids fora de ordem e sob permutação."""
    pa_unordered = PolynomialArkhe(np.diag([10.0, 2.0, 5.0]), [10, 2, 5])
    assert pa_unordered.Arkhe(10) == pytest.approx(10.0)
    assert pa_unordered.Arkhe(2) == pytest.approx(2.0)
    assert pa_unordered.Arkhe(5) == pytest.approx(5.0)

    # Invariância sob permutação P A P^T com acoplamentos fora da diagonal
    base_ids = [2, 5, 10, 20]
    base_matrix = np.array(
        [
            [2.0, 0.15, 0.0, 0.05],
            [0.15, 5.0, 0.25, 0.0],
            [0.0, 0.25, 10.0, 0.1],
            [0.05, 0.0, 0.1, 20.0],
        ]
    )
    perm = [2, 0, 3, 1]
    perm_ids = [base_ids[i] for i in perm]
    perm_matrix = base_matrix[np.ix_(perm, perm)]

    pa_base = PolynomialArkhe(base_matrix, base_ids)
    pa_perm = PolynomialArkhe(perm_matrix, perm_ids)
    for substrate_id in base_ids:
        assert pa_perm.Arkhe(substrate_id) == pytest.approx(pa_base.Arkhe(substrate_id))


def test_build_canonical_polynomial_does_not_mutate_global_rng():
    """Garante isolamento de RNG via np.random.default_rng(seed) sem mutar np.random global."""
    np.random.seed(12345)
    expected = np.random.random()

    np.random.seed(12345)
    pa1 = build_canonical_polynomial(max_substrate=20, cross_link_density=0.2, seed=42)
    actual = np.random.random()

    assert actual == expected

    # Determinismo preservado para o mesmo seed
    pa2 = build_canonical_polynomial(max_substrate=20, cross_link_density=0.2, seed=42)
    assert np.array_equal(pa1.A, pa2.A)
    assert np.array_equal(pa1.eigenvalues, pa2.eigenvalues)


def test_factored_form_limit_truncation():
    """Garante suporte ao parâmetro limit (truncamento, completo e validação fail-closed)."""
    pa = PolynomialArkhe(np.diag([1.0, 2.0, 3.0, 4.0]), [1, 2, 3, 4])
    full_form = pa.factored_form()
    assert full_form.count("(x - ") == 4
    assert "..." not in full_form

    limited_form = pa.factored_form(limit=2)
    assert limited_form.count("(x - ") == 2
    assert limited_form.endswith("· ...")

    with pytest.raises(ValueError, match="limit"):
        pa.factored_form(limit=-1)
