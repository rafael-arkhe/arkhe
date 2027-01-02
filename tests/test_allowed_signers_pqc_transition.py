"""Testes consumidores fail-closed da política pós-2027 de `arkhe-t0..t4/allowed_signers` e mTLS PQC híbrido."""

from __future__ import annotations

import copy
import json
import pathlib
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import agi_validators  # noqa: E402

POLICY_PATH = REPO_ROOT / "governance" / "allowed-signers-pqc-transition.v1.json"


def _load_canonical_policy() -> dict[str, object]:
    return json.loads(POLICY_PATH.read_text(encoding="utf-8"))


def test_canonical_allowed_signers_pqc_policy_passes_validation() -> None:
    res = agi_validators.validate_allowed_signers_pqc_transition_file(POLICY_PATH)
    assert res.ok, f"Política canônica allowed_signers PQC deveria passar: {res.errors}"
    assert res.code == "ALLOWED_SIGNERS_POLICY_OK"


def test_policy_rejects_missing_t0_t4_repository() -> None:
    data = _load_canonical_policy()
    repos = copy.deepcopy(data["repositories"])
    assert isinstance(repos, list)
    repos.pop()  # remove arkhe-t4
    data["repositories"] = repos
    res = agi_validators.validate_allowed_signers_pqc_transition_policy(data)
    assert not res.ok
    assert any("arkhe-t4" in err for err in res.errors)


@pytest.mark.parametrize(
    "field_path,bad_value",
    [
        (("transition_window", "cutoff_at_utc"), "2030-01-01T00:00:00Z"),
        (("signature_policy", "pqc_cosign_algorithm"), "Ed25519"),
        (("signature_policy", "allow_legacy_only_in_pqc_strict"), True),
        (("signature_policy", "allow_legacy_only_after_cutoff"), True),
        (("signature_policy", "fips204_domain_context"), ""),
        (("mtls_pqc_profile", "min_tls_version"), "TLSv1.2"),
        (("mtls_pqc_profile", "hybrid_kem_group"), "X25519"),
        (("mtls_pqc_profile", "fail_closed_when_hybrid_disabled_in_strict"), False),
    ],
)
def test_policy_rejects_insecure_downgrades_fail_closed(
    field_path: tuple[str, str],
    bad_value: object,
) -> None:
    data = _load_canonical_policy()
    section, key = field_path
    sub = copy.deepcopy(data[section])
    assert isinstance(sub, dict)
    sub[key] = bad_value
    data[section] = sub
    res = agi_validators.validate_allowed_signers_pqc_transition_policy(data)
    assert not res.ok, f"Downgrade {field_path}={bad_value!r} deveria falhar fechado"


def test_policy_rejects_unknown_top_level_key_and_duplicate_json_keys(
    tmp_path: pathlib.Path,
) -> None:
    data = _load_canonical_policy()
    data["unexpected_key"] = True
    res = agi_validators.validate_allowed_signers_pqc_transition_policy(data)
    assert not res.ok
    assert any("desconhecida" in err for err in res.errors)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"schema_version": "a", "schema_version": "b"}', encoding="utf-8")
    dup_res = agi_validators.validate_allowed_signers_pqc_transition_file(dup_file)
    assert not dup_res.ok
    assert dup_res.code == "ALLOWED_SIGNERS_POLICY_PARSE_ERROR"
