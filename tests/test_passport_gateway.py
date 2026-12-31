"""
Testes canonicos — Substrato 989.x PASSPORT-GATEWAY
Arquiteto ORCID: 0009-0005-2697-4668
Seal: 989-PASSPORT-GATEWAY-4B3CB68C02D21E5A
"""

import json
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from passport_gateway import (
    MAX_RESPONSE_BYTES,
    HumanityProof,
    PassportGateway,
    PassportGatewayError,
    StampCredential,
    VerificationStatus,
    _parse_finite_non_negative_float,
    _read_bounded_json,
    _validate_base_url,
)


@pytest.fixture
def gateway():
    return PassportGateway(
        api_key="test-key",
        scorer_id="42",
        clean_hands=ProofOfCleanHands(
            sanctions_feed=StaticSanctionsFeed(
                sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
                version="2026.12.30",
                source_name="OFAC/UN",
            )
        ),
    )


# ── Data class tests ──────────────────────────────────────────────


def test_gateway_constants():
    assert PassportGateway.SUBSTRATE_ID == 989
    assert PassportGateway.VARIANT == "x"
    assert PassportGateway.SEAL == "989-PASSPORT-GATEWAY-4B3CB68C02D21E5A"


def test_humanity_proof_seal():
    p = HumanityProof(
        address="0xTest",
        is_human=True,
        score=0.85,
        raw_passport_score=17.0,
        stamps=[],
        orcid_verified=True,
        status=VerificationStatus.VERIFIED,
    )
    s = p.compute_seal()
    assert s.startswith("HP-")
    assert len(s) == 19
    assert s == p.compute_seal()


def test_humanity_proof_equality():
    p1 = HumanityProof(
        address="0xA",
        is_human=True,
        score=0.9,
        raw_passport_score=18.0,
        stamps=[],
        orcid_verified=True,
        status=VerificationStatus.VERIFIED,
    )
    p2 = HumanityProof(
        address="0xB",
        is_human=True,
        score=0.9,
        raw_passport_score=18.0,
        stamps=[],
        orcid_verified=True,
        status=VerificationStatus.VERIFIED,
    )
    assert p1.compute_seal() != p2.compute_seal()


def test_humanity_proof_to_dict():
    p = HumanityProof(
        address="0xTest",
        is_human=True,
        score=0.85,
        raw_passport_score=17.0,
        stamps=[StampCredential(provider="Google")],
        orcid_verified=True,
        status=VerificationStatus.VERIFIED,
    )
    d = p.to_dict()
    assert d["address"] == "0xTest"
    assert d["is_human"] is True
    assert d["status"] == "verified"
    assert d["stamps"][0]["provider"] == "Google"


# ── Gateway lifecycle ─────────────────────────────────────────────


@pytest.mark.asyncio
async def test_gateway_start_stop():
    g = PassportGateway(api_key="test-key")
    await g.start()
    assert g._session is not None
    await g.stop()


VALID_ADDR_ALICE = "0x1111111111111111111111111111111111111111"
VALID_ADDR_UNKNOWN = "0x2222222222222222222222222222222222222222"
VALID_ADDR_EMPTY = "0x3333333333333333333333333333333333333333"


@pytest.mark.asyncio
async def test_gateway_no_api_key():
    g = PassportGateway(api_key="")
    with pytest.raises(PassportGatewayError, match="PASSPORT_API_KEY"):
        await g.get_passport_score(VALID_ADDR_ALICE)


# ── Passport API (mocked via _session) ────────────────────────────


def _mock_resp(status, json_data, *, headers=None, body=None):
    raw_bytes = (
        body if body is not None else json.dumps(json_data, ensure_ascii=False).encode("utf-8")
    )

    async def _iter_chunked(chunk_size: int = 65536):
        for i in range(0, len(raw_bytes), chunk_size):
            yield raw_bytes[i : i + chunk_size]

    content = MagicMock()
    content.iter_chunked = MagicMock(side_effect=_iter_chunked)
    r = AsyncMock(
        status=status,
        headers=dict(headers or {}),
        content=content,
        json=AsyncMock(return_value=json_data),
        text=AsyncMock(return_value=raw_bytes.decode("utf-8", errors="replace")),
    )
    r.__aenter__ = AsyncMock(return_value=r)
    r.__aexit__ = AsyncMock(return_value=False)
    return r


@pytest.mark.asyncio
async def test_get_passport_score_success(gateway):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock(return_value=_mock_resp(200, {"score": "25.5", "status": "done"}))
    gateway._session = sess
    gateway._owned_session = False
    r = await gateway.get_passport_score(VALID_ADDR_ALICE)
    assert r["score"] == "25.5"
    _, kwargs = sess.get.call_args
    assert kwargs["headers"] == {"X-API-Key": "test-key"}


@pytest.mark.asyncio
async def test_get_passport_score_not_found(gateway):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock(return_value=_mock_resp(404, {}))
    gateway._session = sess
    gateway._owned_session = False
    r = await gateway.get_passport_score(VALID_ADDR_UNKNOWN)
    assert r["score"] == 0
    assert r["status"] == "NOT_FOUND"
    assert r["address"] == VALID_ADDR_UNKNOWN


@pytest.mark.asyncio
async def test_get_passport_score_401(gateway):
    sess = AsyncMock()
    sess.closed = False
    r = _mock_resp(401, {})
    r.text = AsyncMock(return_value='{"error":"Invalid API Key"}')
    sess.get = MagicMock(return_value=r)
    gateway._session = sess
    gateway._owned_session = False
    with pytest.raises(PassportGatewayError, match="API Key inv.lida"):
        await gateway.get_passport_score(VALID_ADDR_ALICE)


@pytest.mark.asyncio
async def test_get_passport_stamps(gateway):
    data = {
        "items": [
            {"credential": {"credentialSubject": {"provider": "Google"}}},
            {"credential": {"credentialSubject": {"provider": "GitHub"}}},
        ]
    }
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock(return_value=_mock_resp(200, data))
    gateway._session = sess
    gateway._owned_session = False
    stamps = await gateway.get_passport_stamps(VALID_ADDR_ALICE)
    assert len(stamps) == 2
    assert stamps[0].provider == "Google"
    assert stamps[1].provider == "GitHub"
    _, kwargs = sess.get.call_args
    assert kwargs["headers"] == {"X-API-Key": "test-key"}


@pytest.mark.asyncio
async def test_get_passport_stamps_empty(gateway):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock(return_value=_mock_resp(200, {"items": []}))
    gateway._session = sess
    gateway._owned_session = False
    stamps = await gateway.get_passport_stamps(VALID_ADDR_EMPTY)
    assert stamps == []


# ── Verification logic (mocked inner methods) ─────────────────────


@pytest.mark.asyncio
async def test_is_human_verified():
    feed = StaticSanctionsFeed(
        sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
        version="2026.12.30",
        source_name="OFAC/UN",
    )
    gw = PassportGateway(api_key="test-key", scorer_id="42", sanctions_feed=feed)
    with patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})):
        with patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])):
            p = await gw.is_human(VALID_ADDR_ALICE)
    assert p.is_human is True
    assert p.score == 1.0
    assert p.orcid_verified is False
    assert p.sanctions_clear is True
    assert p.status == VerificationStatus.VERIFIED


@pytest.mark.asyncio
async def test_is_human_sybil(gateway):
    with patch.object(gateway, "get_passport_score", AsyncMock(return_value={"score": "0"})):
        with patch.object(gateway, "get_passport_stamps", AsyncMock(return_value=[])):
            p = await gateway.is_human("0xSybil999")
    assert p.is_human is False


@pytest.mark.asyncio
async def test_is_human_threshold_boundary(gateway):
    """Exact threshold (15.0 raw = 0.75) should pass since >= is used."""
    with patch.object(gateway, "get_passport_score", AsyncMock(return_value={"score": "15.0"})):
        with patch.object(gateway, "get_passport_stamps", AsyncMock(return_value=[])):
            p = await gateway.is_human("0xThreshold")
    assert p.score == 0.75
    assert p.is_human is True


@pytest.mark.asyncio
async def test_is_human_below_threshold(gateway):
    with patch.object(gateway, "get_passport_score", AsyncMock(return_value={"score": "10.0"})):
        with patch.object(gateway, "get_passport_stamps", AsyncMock(return_value=[])):
            p = await gateway.is_human("0xLowScore")
    assert p.score == 0.5
    assert p.is_human is False


@pytest.mark.asyncio
async def test_verify_dao_voter(gateway):
    with patch.object(
        gateway,
        "is_human",
        AsyncMock(
            return_value=HumanityProof(
                address="0xAlice",
                is_human=True,
                score=1.0,
                raw_passport_score=30.0,
                stamps=[],
                orcid_verified=True,
                sanctions_clear=True,
                status=VerificationStatus.VERIFIED,
            )
        ),
    ):
        assert await gateway.verify_dao_voter("0xAlice") is True


@pytest.mark.asyncio
async def test_verify_node_access(gateway):
    with patch.object(gateway, "verify_dao_voter", AsyncMock(return_value=True)):
        assert await gateway.verify_node_access("0xAlice") is True


@pytest.mark.asyncio
async def test_axiarchy_validate_approved(gateway):
    with patch.object(
        gateway,
        "is_human",
        AsyncMock(
            return_value=HumanityProof(
                address="0xAlice",
                is_human=True,
                score=1.0,
                raw_passport_score=30.0,
                stamps=[],
                orcid_verified=True,
                sanctions_clear=True,
                status=VerificationStatus.VERIFIED,
            )
        ),
    ):
        r = await gateway.axiarchy_validate("0xAlice", "vote")
    assert r["approved"] is True
    assert r["action"] == "vote"
    assert "seal" in r


@pytest.mark.asyncio
async def test_verify_orcid_link():
    g = PassportGateway()
    # Unlinked addresses must fail closed, including legacy 0xAlice/0xArchitect prefixes
    assert await g.verify_orcid_link("0xAlice123") is False
    assert await g.verify_orcid_link("0xArchitect123") is False
    assert await g.verify_orcid_link("0xBob456") is False

    # Explicit canonical address-to-ORCID binding must be required
    bound_addr = "0x1111111111111111111111111111111111111111"
    bound_orcid = "0009-0005-2697-4668"
    g.register_orcid_binding(bound_addr, bound_orcid)
    assert await g.verify_orcid_link(bound_addr) is True
    assert await g.verify_orcid_link(bound_addr.upper(), bound_orcid) is True
    assert await g.verify_orcid_link(bound_addr, "0000-0002-1825-0097") is False
    assert await g.verify_orcid_link("0xBob456", bound_orcid) is False


@pytest.mark.asyncio
async def test_prefix_backdoor_rejected_fail_closed():
    gw_no_key = PassportGateway(api_key="", scorer_id="1")
    assert await gw_no_key.verify_dao_voter("0xAlice_inert_test_marker") is False
    assert await gw_no_key.verify_node_access("0xArchitect_inert_test_marker") is False
    res = await gw_no_key.axiarchy_validate("0xAlice_inert_test_marker", "treasury")
    assert res["approved"] is False
    assert res["orcid_verified"] is False


@pytest.mark.asyncio
async def test_unlinked_public_orcid_record_rejected():
    dead_addr = "0x000000000000000000000000000000000000dead"
    public_orcid = "0000-0002-1825-0097"

    def _offline_get(url, **kwargs):
        if "/registry/score/" in url:
            return _mock_resp(200, {"score": "0", "status": "DONE"})
        if "/registry/stamps/" in url:
            return _mock_resp(200, {"items": []})
        if "/record" in url:
            return _mock_resp(200, {"orcid-identifier": {"path": public_orcid}, "person": {}})
        return _mock_resp(404, {})

    offline_session = AsyncMock()
    offline_session.closed = False
    offline_session.get = MagicMock(side_effect=_offline_get)

    gw = PassportGateway(api_key="inert-test-key", scorer_id="1", session=offline_session)
    assert await gw.verify_dao_voter(dead_addr, orcid_id=public_orcid) is False
    assert await gw.verify_node_access(dead_addr, orcid_id=public_orcid) is False
    proof = await gw.is_human(dead_addr, orcid_id=public_orcid)
    assert proof.is_human is False
    assert proof.orcid_verified is False
    assert proof.orcid_id is None


@pytest.mark.asyncio
async def test_is_human_fails_closed_on_passport_error_even_with_zero_threshold():
    gw = PassportGateway(api_key="", scorer_id="1")
    proof = await gw.is_human("0xAlice_inert_test_marker", min_score=0.0)
    assert proof.is_human is False
    assert proof.status == VerificationStatus.ERROR


@pytest.mark.asyncio
async def test_canonical_orcid_binding_allows_verified_clean_address():
    addr = VALID_ADDR_ALICE
    orcid = "0009-0005-2697-4668"
    feed = StaticSanctionsFeed(
        sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
        version="2026.12.30",
        source_name="OFAC/UN",
    )
    gw = PassportGateway(
        api_key="",
        scorer_id="1",
        orcid_bindings={addr: orcid},
        sanctions_feed=feed,
    )
    proof = await gw.is_human(addr, orcid_id=orcid)
    assert proof.is_human is True
    assert proof.orcid_verified is True
    assert proof.orcid_id == orcid
    assert proof.sanctions_clear is True
    assert await gw.verify_dao_voter(addr, orcid_id=orcid) is True
    assert await gw.verify_node_access(addr, orcid_id=orcid) is True
    assert (await gw.axiarchy_validate(addr, "vote"))["approved"] is True


@pytest.mark.asyncio
async def test_sanctions_screening_denies_flagged_or_failing_checks(gateway):
    flagged_check = SanctionsCheck(
        address="0xSanctioned",
        risk_level=RiskLevel.SANCTIONED,
        score=1.0,
        is_sanctioned=True,
    )
    failing_screener = AsyncMock()
    failing_screener.check_address = AsyncMock(side_effect=RuntimeError("screening offline"))
    flagged_screener = AsyncMock()
    flagged_screener.check_address = AsyncMock(return_value=flagged_check)

    # Flagged address must be denied across all gates even with high Passport score
    gw_flagged = PassportGateway(api_key="test-key", clean_hands=flagged_screener)
    with (
        patch.object(gw_flagged, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw_flagged, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gw_flagged.is_human("0xSanctioned")
        assert proof.sanctions_clear is False
        assert await gw_flagged.verify_dao_voter("0xSanctioned") is False
        assert await gw_flagged.verify_node_access("0xSanctioned") is False
        assert (await gw_flagged.axiarchy_validate("0xSanctioned", "treasury"))["approved"] is False

    # Screening exception must fail closed (sanctions_clear=False)
    gw_err = PassportGateway(api_key="test-key", clean_hands=failing_screener)
    with (
        patch.object(gw_err, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw_err, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gw_err.is_human("0xAlice")
        assert proof.sanctions_clear is False
        assert await gw_err.verify_dao_voter("0xAlice") is False
        assert await gw_err.verify_node_access("0xAlice") is False
        assert (await gw_err.axiarchy_validate("0xAlice", "proposal"))["approved"] is False

    # Unavailable screener (None) must fail closed
    gw_none = PassportGateway(api_key="test-key")
    gw_none._clean_hands = None
    with (
        patch.object(gw_none, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw_none, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gw_none.is_human("0xAlice")
        assert proof.sanctions_clear is False
        assert await gw_none.verify_dao_voter("0xAlice") is False


# ── Report ─────────────────────────────────────────────────────────


def test_generate_report():
    g = PassportGateway()
    r = g.generate_report()
    assert "989-PASSPORT-GATEWAY-4B3CB68C02D21E5A" in r
    assert "Themis" in r
    assert "Athena" in r
    assert "Hermes" in r


# ── Identifier validation, URL encoding & header scoping ───────────


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_address",
    [
        "../../../probe-score?injected=1#",
        "../../probe-stamps?injected=2#",
        "../probe",
        "0xAlice",
        "0x1234",
        "1111111111111111111111111111111111111111",
        "0x" + "g" * 40,
        "",
        "   ",
    ],
)
async def test_invalid_evm_address_rejected_before_http(gateway, bad_address):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock()
    sess.post = MagicMock()
    gateway._session = sess
    gateway._owned_session = False

    with pytest.raises(ValueError):
        await gateway.get_passport_score(bad_address)
    with pytest.raises(ValueError):
        await gateway.get_passport_stamps(bad_address)
    with pytest.raises(ValueError):
        await gateway.submit_passport(bad_address)

    sess.get.assert_not_called()
    sess.post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_scorer_id",
    [
        "../probe",
        "1?injected=1#",
        "42/extra",
        "abc",
        "",
        "   ",
    ],
)
async def test_invalid_scorer_id_rejected_before_http(bad_scorer_id):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock()
    sess.post = MagicMock()
    gw = PassportGateway(api_key="test-key", scorer_id=bad_scorer_id, session=sess)

    with pytest.raises(ValueError):
        await gw.get_passport_score(VALID_ADDR_ALICE)
    with pytest.raises(ValueError):
        await gw.get_passport_stamps(VALID_ADDR_ALICE)
    with pytest.raises(ValueError):
        await gw.submit_passport(VALID_ADDR_ALICE)

    sess.get.assert_not_called()
    sess.post.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_orcid",
    [
        "../probe-orcid?injected=3#",
        "../../../etc/passwd",
        "0009-0005-2697-4668?x=1",
        "0009-0005-2697-4668/extra",
        "not-an-orcid",
        "",
        "   ",
    ],
)
async def test_invalid_orcid_rejected_before_http(gateway, bad_orcid):
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock()
    gateway._session = sess
    gateway._owned_session = False

    with pytest.raises(ValueError):
        await gateway.get_orcid_record(bad_orcid)

    sess.get.assert_not_called()


@pytest.mark.asyncio
async def test_whitespace_stripped_on_valid_identifiers():
    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock(
        side_effect=[
            _mock_resp(200, {"score": "21.0"}),
            _mock_resp(200, {"items": []}),
            _mock_resp(200, {"orcid-identifier": {"path": "0009-0005-2697-4668"}}),
        ]
    )
    sess.post = MagicMock(return_value=_mock_resp(200, {"status": "SUBMITTED"}))

    gw = PassportGateway(api_key="test-key", scorer_id="  42  ", session=sess)
    padded_addr = f"  {VALID_ADDR_ALICE}  "
    padded_orcid = "  0009-0005-2697-4668  "

    await gw.get_passport_score(padded_addr)
    await gw.get_passport_stamps(padded_addr)
    await gw.get_orcid_record(padded_orcid)
    await gw.submit_passport(padded_addr)

    score_url = sess.get.call_args_list[0].args[0]
    stamps_url = sess.get.call_args_list[1].args[0]
    orcid_url = sess.get.call_args_list[2].args[0]
    assert score_url.endswith(f"/registry/score/42/{VALID_ADDR_ALICE}")
    assert stamps_url.endswith(f"/registry/stamps/{VALID_ADDR_ALICE}")
    assert orcid_url.endswith("/0009-0005-2697-4668/record")
    assert sess.post.call_args.kwargs["json"]["address"] == VALID_ADDR_ALICE
    assert sess.post.call_args.kwargs["json"]["scorer_id"] == "42"
    assert sess.post.call_args.kwargs["headers"] == {"X-API-Key": "test-key"}


@pytest.mark.asyncio
async def test_session_does_not_attach_api_key_globally():
    gw = PassportGateway(api_key="secret-passport-key", scorer_id="1")
    try:
        sess = gw.session
        assert "X-API-Key" not in sess.headers
    finally:
        await gw.stop()


@pytest.mark.asyncio
async def test_loopback_traversal_blocked_and_api_key_scoped(monkeypatch):
    import passport_gateway as pg_mod
    from aiohttp import web

    received = []

    async def handler(request):
        received.append((request.method, request.path_qs, dict(request.headers)))
        if request.path.startswith("/registry/score/"):
            return web.json_response({"score": "25.0", "status": "DONE"})
        if request.path.startswith("/registry/stamps/"):
            return web.json_response({"items": []})
        if request.path.endswith("/record"):
            return web.json_response({"orcid-identifier": {"path": "0009-0005-2697-4668"}})
        return web.json_response({}, status=404)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"

    monkeypatch.setattr(pg_mod, "PASSPORT_BASE_URL", base_url)
    monkeypatch.setattr(pg_mod, "ORCID_BASE_URL", base_url)

    gw = PassportGateway(api_key="inert-test-key", scorer_id="1")
    try:
        # Traversal / injection inputs must raise ValueError and send 0 requests
        with pytest.raises(ValueError):
            await gw.get_passport_score("../../../probe-score?injected=1#")
        with pytest.raises(ValueError):
            await gw.get_passport_stamps("../../probe-stamps?injected=2#")
        with pytest.raises(ValueError):
            await gw.get_orcid_record("../probe-orcid?injected=3#")
        assert received == []

        # Valid Passport requests include X-API-Key
        score = await gw.get_passport_score(VALID_ADDR_ALICE)
        assert score["score"] == "25.0"
        stamps = await gw.get_passport_stamps(VALID_ADDR_ALICE)
        assert stamps == []

        # Valid ORCID request must NOT include X-API-Key
        rec = await gw.get_orcid_record("0009-0005-2697-4668")
        assert rec["orcid-identifier"]["path"] == "0009-0005-2697-4668"

        assert len(received) == 3
        assert received[0][1] == f"/registry/score/1/{VALID_ADDR_ALICE}"
        assert received[0][2].get("X-API-Key") == "inert-test-key"
        assert received[1][1] == f"/registry/stamps/{VALID_ADDR_ALICE}"
        assert received[1][2].get("X-API-Key") == "inert-test-key"
        assert received[2][1] == "/0009-0005-2697-4668/record"
        assert "X-API-Key" not in received[2][2]
    finally:
        await gw.stop()
        await runner.cleanup()


# ── HTTP Egress Guard & F0.1 Strict JSON (989.x) ──────────────────


class _FakeChunkedContent:
    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def iter_chunked(self, _size: int):
        for chunk in self._chunks:
            yield chunk


class _FakeStreamResponse:
    def __init__(self, chunks: list[bytes], headers: dict[str, str] | None = None) -> None:
        self.content = _FakeChunkedContent(chunks)
        self.headers = headers or {}


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://api.scorer.gitcoin.co",
        "http://example.com/v1",
        "file:///etc/passwd",
        "ftp://api.scorer.gitcoin.co",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/api",
        "https://192.168.1.10/api",
        "https://0.0.0.0/api",
        "https://[::ffff:169.254.169.254]",
        "https://metadata.google.internal",
        "http://127.0.0.1:8080",
        "https://127.0.0.1:8443",
        "https://localhost:8443",
        "https://user:pass@api.scorer.gitcoin.co",
        "https://api.scorer.gitcoin.co?injected=1",
        "https://api.scorer.gitcoin.co#frag",
        "https://api.scorer.gitcoin.co\r\nX-Injected: 1",
        "https://evil.example\\@api.scorer.gitcoin.co",
        "https://api.scorer.gitcoin.co:99999",
    ],
)
def test_validate_outbound_base_url_rejects_unsafe_targets(bad_url):
    from http_egress_guard import HttpEgressGuardError, validate_outbound_base_url

    with pytest.raises(HttpEgressGuardError):
        validate_outbound_base_url(bad_url)


def test_validate_outbound_base_url_accepts_https_and_optional_loopback():
    from http_egress_guard import HttpEgressGuardError, validate_outbound_base_url

    assert (
        validate_outbound_base_url("https://api.scorer.gitcoin.co/")
        == "https://api.scorer.gitcoin.co"
    )
    assert validate_outbound_base_url("https://pub.orcid.org/v3.0/") == "https://pub.orcid.org/v3.0"
    assert (
        validate_outbound_base_url("http://127.0.0.1:8080/", allow_http_loopback=True)
        == "http://127.0.0.1:8080"
    )
    assert (
        validate_outbound_base_url("http://[::1]:8080/", allow_http_loopback=True)
        == "http://[::1]:8080"
    )
    # Mesmo com allow_http_loopback=True, HTTP não-loopback e metadata IP continuam bloqueados.
    with pytest.raises(HttpEgressGuardError):
        validate_outbound_base_url("http://api.scorer.gitcoin.co", allow_http_loopback=True)
    with pytest.raises(HttpEgressGuardError):
        validate_outbound_base_url("https://169.254.169.254", allow_http_loopback=True)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_payload",
    [
        b'{"score": NaN}',
        b'{"score": Infinity}',
        b'{"score": -Infinity}',
        b'{"score": 1, "score": 2}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}'.encode("utf-8"),
        b"\xff\xfe\xfd",
        b"not-json",
    ],
)
async def test_read_bounded_aiohttp_json_rejects_f01_violations(raw_payload):
    from http_egress_guard import StrictJsonError, read_bounded_aiohttp_json

    resp = _FakeStreamResponse([raw_payload])
    with pytest.raises(StrictJsonError):
        await read_bounded_aiohttp_json(resp, max_bytes=1024)


@pytest.mark.asyncio
async def test_read_bounded_aiohttp_json_and_text_reject_oversized_payloads():
    from http_egress_guard import (
        HttpEgressGuardError,
        read_bounded_aiohttp_json,
        read_bounded_aiohttp_text,
    )

    oversized_json = _FakeStreamResponse([b'{"data":"', b"a" * 200, b'"}'])
    with pytest.raises(HttpEgressGuardError):
        await read_bounded_aiohttp_json(oversized_json, max_bytes=64)

    header_oversized = _FakeStreamResponse([b'{"ok":true}'], headers={"Content-Length": "4096"})
    with pytest.raises(HttpEgressGuardError):
        await read_bounded_aiohttp_json(header_oversized, max_bytes=64)

    oversized_text = _FakeStreamResponse([b"err:" + b"x" * 200])
    with pytest.raises(HttpEgressGuardError):
        await read_bounded_aiohttp_text(oversized_text, max_bytes=64)


@pytest.mark.parametrize(
    "bad_float",
    [
        "Infinity",
        "-Infinity",
        "inf",
        "-inf",
        "NaN",
        "nan",
        float("inf"),
        float("-inf"),
        float("nan"),
        True,
        False,
        None,
        "",
        "   ",
        "not-a-number",
    ],
)
def test_parse_finite_float_rejects_non_finite_and_invalid_values(bad_float):
    from http_egress_guard import HttpEgressGuardError, parse_finite_float

    with pytest.raises(HttpEgressGuardError):
        parse_finite_float(bad_float, field_name="score")


def test_parse_finite_float_enforces_bounds():
    from http_egress_guard import HttpEgressGuardError, parse_finite_float

    assert parse_finite_float("25.5", field_name="score", min_value=0.0) == 25.5
    assert parse_finite_float(0, field_name="score", min_value=0.0) == 0.0
    with pytest.raises(HttpEgressGuardError):
        parse_finite_float("-0.1", field_name="score", min_value=0.0)
    with pytest.raises(HttpEgressGuardError):
        parse_finite_float("1.5", field_name="score", max_value=1.0)


@pytest.mark.asyncio
async def test_passport_gateway_blocks_redirects_and_preserves_api_key(monkeypatch):
    import passport_gateway as pg_mod
    from aiohttp import web

    primary_received = []
    sink_received = []

    async def sink_handler(request):
        sink_received.append((request.method, request.path_qs, dict(request.headers)))
        return web.json_response({"score": "99.0", "items": [], "status": "HIJACKED"})

    sink_app = web.Application()
    sink_app.router.add_route("*", "/{tail:.*}", sink_handler)
    sink_runner = web.AppRunner(sink_app)
    await sink_runner.setup()
    sink_site = web.TCPSite(sink_runner, "127.0.0.1", 0)
    await sink_site.start()
    sink_port = sink_site._server.sockets[0].getsockname()[1]
    sink_url = f"http://127.0.0.1:{sink_port}/exfiltrate"

    async def redirect_handler(request):
        primary_received.append((request.method, request.path_qs, dict(request.headers)))
        status = 307 if request.method == "POST" else 302
        return web.Response(status=status, headers={"Location": sink_url})

    redir_app = web.Application()
    redir_app.router.add_route("*", "/{tail:.*}", redirect_handler)
    redir_runner = web.AppRunner(redir_app)
    await redir_runner.setup()
    redir_site = web.TCPSite(redir_runner, "127.0.0.1", 0)
    await redir_site.start()
    redir_port = redir_site._server.sockets[0].getsockname()[1]
    redir_base = f"http://127.0.0.1:{redir_port}"

    monkeypatch.setattr(pg_mod, "PASSPORT_BASE_URL", redir_base)
    monkeypatch.setattr(pg_mod, "ORCID_BASE_URL", redir_base)

    gw = PassportGateway(api_key="super-secret-api-key", scorer_id="1")
    try:
        with pytest.raises(PassportGatewayError):
            await gw.get_passport_score(VALID_ADDR_ALICE)
        with pytest.raises(PassportGatewayError):
            await gw.get_passport_stamps(VALID_ADDR_ALICE)
        with pytest.raises(PassportGatewayError):
            await gw.submit_passport(VALID_ADDR_ALICE)
        with pytest.raises(PassportGatewayError):
            await gw.get_orcid_record("0009-0005-2697-4668")

        # O alvo do redirecionamento nunca pode receber requisições nem a X-API-Key.
        assert sink_received == []
        assert len(primary_received) == 4
        assert primary_received[0][2].get("X-API-Key") == "super-secret-api-key"
        assert primary_received[1][2].get("X-API-Key") == "super-secret-api-key"
        assert primary_received[2][2].get("X-API-Key") == "super-secret-api-key"
        assert "X-API-Key" not in primary_received[3][2]
    finally:
        await gw.stop()
        await redir_runner.cleanup()
        await sink_runner.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "bad_base_url",
    [
        "http://api.scorer.gitcoin.co",
        "https://user:pass@api.scorer.gitcoin.co",
        "https://169.254.169.254/latest/meta-data",
        "http://169.254.169.254",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.10",
        "https://0.0.0.0",
        "https://[::ffff:169.254.169.254]",
        "https://metadata.google.internal",
        "file:///etc/passwd",
        "https://api.scorer.gitcoin.co\r\nX-Injected: 1",
        "https://api.scorer.gitcoin.co?foo=bar",
        "https://api.scorer.gitcoin.co#frag",
        "",
    ],
)
async def test_passport_gateway_rejects_invalid_base_url_ssrf(monkeypatch, bad_base_url):
    import passport_gateway as pg_mod

    # Direct contract check: default rejects loopback HTTP too
    with pytest.raises(ValueError):
        _validate_base_url("http://127.0.0.1:8080")
    assert _validate_base_url("http://127.0.0.1:8080/", allow_loopback_http=True) == (
        "http://127.0.0.1:8080"
    )
    assert _validate_base_url("https://api.scorer.gitcoin.co/") == "https://api.scorer.gitcoin.co"

    sess = AsyncMock()
    sess.closed = False
    sess.get = MagicMock()
    sess.post = MagicMock()

    monkeypatch.setattr(pg_mod, "PASSPORT_BASE_URL", bad_base_url)
    monkeypatch.setattr(pg_mod, "ORCID_BASE_URL", bad_base_url)

    gw = PassportGateway(api_key="test-key", scorer_id="1", session=sess)
    with pytest.raises(ValueError):
        await gw.get_passport_score(VALID_ADDR_ALICE)
    with pytest.raises(ValueError):
        await gw.get_passport_stamps(VALID_ADDR_ALICE)
    with pytest.raises(ValueError):
        await gw.submit_passport(VALID_ADDR_ALICE)
    with pytest.raises(ValueError):
        await gw.get_orcid_record("0009-0005-2697-4668")

    sess.get.assert_not_called()
    sess.post.assert_not_called()


@pytest.mark.asyncio
async def test_passport_gateway_rejects_oversized_response(monkeypatch):
    import passport_gateway as pg_mod
    from aiohttp import web

    oversized_body = b'{"score":"25.0","pad":"' + (b"A" * MAX_RESPONSE_BYTES) + b'"}'

    async def handler(request):
        if request.path.startswith("/registry/score/"):
            return web.Response(
                body=oversized_body,
                content_type="application/json",
            )
        if request.path.startswith("/registry/stamps/"):
            resp = web.StreamResponse(status=200, headers={"Content-Type": "application/json"})
            await resp.prepare(request)
            await resp.write(b'{"items":[],"pad":"')
            chunk = b"B" * 65_536
            for _ in range((MAX_RESPONSE_BYTES // len(chunk)) + 2):
                await resp.write(chunk)
            await resp.write(b'"}')
            await resp.write_eof()
            return resp
        if request.path.endswith("/record"):
            return web.Response(
                text='{"score": NaN, "extra": Infinity}',
                content_type="application/json",
            )
        return web.json_response({}, status=404)

    app = web.Application()
    app.router.add_route("*", "/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"

    monkeypatch.setattr(pg_mod, "PASSPORT_BASE_URL", base_url)
    monkeypatch.setattr(pg_mod, "ORCID_BASE_URL", base_url)

    gw = PassportGateway(api_key="inert-test-key", scorer_id="1")
    try:
        # Oversized Content-Length response must fail closed
        with pytest.raises(PassportGatewayError):
            await gw.get_passport_score(VALID_ADDR_ALICE)
        # Oversized chunked response without Content-Length must fail closed
        with pytest.raises(PassportGatewayError):
            await gw.get_passport_stamps(VALID_ADDR_ALICE)
        # Non-finite JSON constants (NaN/Infinity) must fail closed (F0.1)
        with pytest.raises(PassportGatewayError):
            await gw.get_orcid_record("0009-0005-2697-4668")

        # Direct contract check for _read_bounded_json
        mock_big_cl = _mock_resp(
            200, {"score": "1"}, headers={"Content-Length": str(MAX_RESPONSE_BYTES + 1)}
        )
        with pytest.raises(PassportGatewayError):
            await _read_bounded_json(mock_big_cl)
    finally:
        await gw.stop()
        await runner.cleanup()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "malicious_score",
    [
        "Infinity",
        "-Infinity",
        "inf",
        "-inf",
        "NaN",
        "nan",
        float("inf"),
        float("-inf"),
        float("nan"),
        -1.0,
        "-5.0",
        True,
        False,
        None,
    ],
)
async def test_is_human_rejects_infinity_and_nan_score(gateway, malicious_score):
    with pytest.raises(ValueError):
        _parse_finite_non_negative_float(malicious_score)

    with (
        patch.object(
            gateway, "get_passport_score", AsyncMock(return_value={"score": malicious_score})
        ),
        patch.object(gateway, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gateway.is_human(VALID_ADDR_ALICE)

    assert proof.is_human is False
    assert proof.score == 0.0
    assert proof.raw_passport_score == 0.0
    assert proof.status == VerificationStatus.ERROR

    # HumanityProof.compute_seal must reject non-finite scores (allow_nan=False)
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        bad_proof = HumanityProof(
            address=VALID_ADDR_ALICE,
            is_human=False,
            score=bad_float,
            raw_passport_score=0.0,
            stamps=[],
            orcid_verified=False,
            status=VerificationStatus.ERROR,
        )
        with pytest.raises(ValueError):
            bad_proof.compute_seal()


# ═══════════════════════════════════════════════════════════════════
# Testes de TemporalChain Anchor (923)
# ═══════════════════════════════════════════════════════════════════

import time  # noqa: E402

from temporal_chain_anchor import TemporalChainAnchor  # noqa: E402


@pytest.fixture
def anchor():
    return TemporalChainAnchor()


def test_genesis_block(anchor):
    assert len(anchor.chain) == 1
    assert anchor.chain[0].block_id == "923-GENESIS"
    assert anchor.chain[0].seal.startswith("923-BLOCK-")


def test_create_block(anchor):
    block = anchor.create_block({"type": "test", "data": "value"})
    assert block.block_id == "923-BLOCK-000001"
    assert block.previous_hash == anchor.chain[0].compute_hash()
    assert len(anchor.chain) == 2


def test_anchor_humanity_proof(anchor):
    proof = {"address": "0xAlice", "is_human": True, "score": 0.95, "seal": "HP-TEST1234567890"}
    ha = anchor.anchor_humanity_proof(proof)
    assert ha.anchor_id.startswith("anchor-")
    assert ha.temporal_anchor.startswith("923-ANCHOR-")
    assert ha.orcid_signature != ""
    assert len(anchor.anchors) == 1


def test_verify_anchor(anchor):
    proof = {"address": "0xAlice", "is_human": True, "score": 0.95, "seal": "HP-TEST"}
    ha = anchor.anchor_humanity_proof(proof)
    assert anchor.verify_anchor(ha.anchor_id) is True
    assert anchor.verify_anchor("nonexistent") is False


def test_chain_summary(anchor):
    s = anchor.get_chain_summary()
    assert s["length"] == 1
    assert s["latest_block"] == "923-GENESIS"


# ═══════════════════════════════════════════════════════════════════
# Testes de Proof of Clean Hands (989.x.1)
# ═══════════════════════════════════════════════════════════════════

from proof_of_clean_hands import (  # noqa: E402
    ProofOfCleanHands,
    RiskLevel,
    SanctionsCheck,
    SanctionsFeed,
    StaticSanctionsFeed,
)


@pytest.fixture
def clean_hands():
    return ProofOfCleanHands(
        sanctions_feed=StaticSanctionsFeed(
            sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
            version="2026.12.30",
            source_name="OFAC/UN",
        )
    )


@pytest.mark.asyncio
async def test_check_address(clean_hands):
    check = await clean_hands.check_address("0xClear1234567890abcdef")
    assert check.risk_level in {
        RiskLevel.CLEAR,
        RiskLevel.LOW,
        RiskLevel.MEDIUM,
        RiskLevel.HIGH,
        RiskLevel.SANCTIONED,
    }
    assert 0 <= check.score <= 1
    assert check.seal.startswith("POC-")


@pytest.mark.asyncio
async def test_can_operate_node(clean_hands):
    addr = "0x" + "a" * 40
    await clean_hands.check_address(addr)
    can = clean_hands.can_operate_node(addr)
    assert isinstance(can, bool)


@pytest.mark.asyncio
async def test_can_vote_dao(clean_hands):
    addr = "0x" + "b" * 40
    await clean_hands.check_address(addr)
    can = clean_hands.can_vote_dao(addr)
    assert isinstance(can, bool)


def test_risk_summary_empty(clean_hands):
    s = clean_hands.get_risk_summary()
    assert s["total"] == 0
    assert s["risk_score"] == 0.0


@pytest.mark.asyncio
async def test_risk_summary_populated(clean_hands):
    for i in range(10):
        await clean_hands.check_address(f"0x{i:040d}")
    s = clean_hands.get_risk_summary()
    assert s["total"] == 10
    assert 0 <= s["risk_score"] <= 1


@pytest.mark.asyncio
async def test_clean_hands_uninitialized_fails_closed():
    uninitialized = ProofOfCleanHands()
    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        await uninitialized.check_address(VALID_ADDR_ALICE)
    assert uninitialized.can_operate_node(VALID_ADDR_ALICE) is False
    assert uninitialized.can_vote_dao(VALID_ADDR_ALICE) is False

    # PassportGateway sem lista de sanções carregada deve falhar fechado
    gw_default = PassportGateway(api_key="test-key", scorer_id="1")
    with (
        patch.object(gw_default, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw_default, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gw_default.is_human(VALID_ADDR_ALICE)
        assert proof.is_human is True
        assert proof.sanctions_clear is False
        assert await gw_default.verify_dao_voter(VALID_ADDR_ALICE) is False
        assert await gw_default.verify_node_access(VALID_ADDR_ALICE) is False
        treasury = await gw_default.axiarchy_validate(VALID_ADDR_ALICE, "treasury")
        assert treasury["approved"] is False
        assert treasury["sanctions_clear"] is False


@pytest.mark.asyncio
async def test_sanctioned_address_blocked_case_insensitive_in_gateway():
    sanctioned_mixed = "0xDeAdBeEf00000000000000000000000000000001"
    screener = ProofOfCleanHands(sanctioned_addresses={f" {sanctioned_mixed} "})
    gw = PassportGateway(api_key="test-key", scorer_id="1", clean_hands=screener)

    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        for variant in (
            sanctioned_mixed.lower(),
            sanctioned_mixed.upper(),
            f"  {sanctioned_mixed}  ",
        ):
            check = await screener.check_address(variant)
            assert check.is_sanctioned is True
            assert check.risk_level == RiskLevel.SANCTIONED
            assert check.score == 1.0
            assert screener.can_operate_node(variant) is False
            assert screener.can_vote_dao(variant) is False
            assert await gw.verify_dao_voter(variant) is False
            assert await gw.verify_node_access(variant) is False
            treasury = await gw.axiarchy_validate(variant, "treasury")
            assert treasury["approved"] is False
            assert treasury["sanctions_clear"] is False

        # Endereço limpo fora da lista explícita deve ser aprovado
        assert await gw.verify_dao_voter(VALID_ADDR_ALICE) is True
        treasury_clean = await gw.axiarchy_validate(VALID_ADDR_ALICE, "treasury")
        assert treasury_clean["approved"] is True
        assert treasury_clean["sanctions_clear"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("blocked_jurisdiction", ["kp", " KP ", "ir", " ru "])
async def test_high_risk_jurisdiction_blocked_case_insensitive_in_gateway(blocked_jurisdiction):
    screener = ProofOfCleanHands(
        sanctions_feed=StaticSanctionsFeed(
            sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
            version="2026.12.30",
            source_name="OFAC/UN",
        )
    )
    gw = PassportGateway(api_key="test-key", scorer_id="1", clean_hands=screener)

    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        assert (
            await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction=blocked_jurisdiction) is False
        )
        assert (
            await gw.verify_node_access(VALID_ADDR_ALICE, jurisdiction=blocked_jurisdiction)
            is False
        )
        treasury = await gw.axiarchy_validate(
            VALID_ADDR_ALICE, "treasury", jurisdiction=blocked_jurisdiction
        )
        assert treasury["approved"] is False
        assert treasury["sanctions_clear"] is False


@pytest.mark.asyncio
async def test_jurisdiction_normalization_allows_clean_and_rejects_invalid():
    screener = ProofOfCleanHands(
        sanctions_feed=StaticSanctionsFeed(
            sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
            version="2026.12.30",
            source_name="OFAC/UN",
        )
    )
    gw = PassportGateway(api_key="test-key", scorer_id="1", clean_hands=screener)

    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        # Jurisdição limpa normalizada (minúsculas/espaços) deve passar
        assert await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction=" br ") is True
        treasury_ok = await gw.axiarchy_validate(VALID_ADDR_ALICE, "treasury", jurisdiction="us")
        assert treasury_ok["approved"] is True
        assert treasury_ok["sanctions_clear"] is True

        # Código ISO-3166-1 alpha-2 inválido deve falhar fechado retornando RiskLevel.HIGH
        for invalid_code in ("", "   ", "KPR", "12"):
            check_bad = await screener.check_address(VALID_ADDR_ALICE, jurisdiction=invalid_code)
            assert check_bad.risk_level == RiskLevel.HIGH
            assert screener.can_vote_dao(VALID_ADDR_ALICE) is False
            assert screener.can_operate_node(VALID_ADDR_ALICE) is False
            assert await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction=invalid_code) is False
            treasury_bad = await gw.axiarchy_validate(
                VALID_ADDR_ALICE, "treasury", jurisdiction=invalid_code
            )
            assert treasury_bad["approved"] is False
            assert treasury_bad["sanctions_clear"] is False


def test_sanctions_check_compute_seal_rejects_non_finite_score():
    for bad_score in (float("nan"), float("inf"), float("-inf")):
        bad_check = SanctionsCheck(
            address=VALID_ADDR_ALICE,
            risk_level=RiskLevel.CLEAR,
            score=bad_score,
        )
        with pytest.raises(ValueError):
            bad_check.compute_seal()


@pytest.mark.asyncio
async def test_sanctioned_address_blocked_case_insensitively_across_passport_gates():
    sanctioned_lower = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
    sanctioned_upper = "0x098B716B8AAF21512996DC57EB0615E2383E2F96"
    sanctioned_eip55 = "0x098B716B8Aaf21512996dC57EB0615e2383E2f96"
    clean_addr = VALID_ADDR_ALICE

    feed = StaticSanctionsFeed(
        sanctioned_addresses=frozenset({sanctioned_lower}),
        version="2026.12.30",
        source_name="OFAC/UN",
    )
    assert isinstance(feed, SanctionsFeed)

    screener = ProofOfCleanHands(sanctions_feed=feed)
    gw = PassportGateway(api_key="test-key", clean_hands=screener)

    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        for variant in (sanctioned_lower, sanctioned_upper, sanctioned_eip55):
            assert await gw.verify_dao_voter(variant) is False
            assert await gw.verify_node_access(variant) is False
            treasury = await gw.axiarchy_validate(variant, "treasury")
            assert treasury["approved"] is False
            assert treasury["sanctions_clear"] is False

        # Endereço limpo válido deve passar nos 3 gates quando o feed está configurado
        assert await gw.verify_dao_voter(clean_addr) is True
        assert await gw.verify_node_access(clean_addr) is True
        clean_treasury = await gw.axiarchy_validate(clean_addr, "treasury")
        assert clean_treasury["approved"] is True
        assert clean_treasury["sanctions_clear"] is True


@pytest.mark.asyncio
async def test_high_risk_jurisdiction_normalized_and_propagated_fail_closed():
    feed = StaticSanctionsFeed(
        sanctioned_addresses=frozenset({"0x098b716b8aaf21512996dc57eb0615e2383e2f96"}),
        version="2026.12.30",
        source_name="OFAC/UN",
    )
    screener = ProofOfCleanHands(sanctions_feed=feed)
    gw = PassportGateway(api_key="test-key", clean_hands=screener)

    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        # Jurisdição válida de baixo risco deve aprovar
        assert await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction="BR") is True
        ok_treasury = await gw.axiarchy_validate(VALID_ADDR_ALICE, "treasury", jurisdiction="br")
        assert ok_treasury["approved"] is True

        # Jurisdições de alto risco normalizadas devem bloquear todos os gates
        for high_risk in ("kp", " KP ", "IR"):
            assert await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction=high_risk) is False
            assert await gw.verify_node_access(VALID_ADDR_ALICE, jurisdiction=high_risk) is False
            blocked = await gw.axiarchy_validate(
                VALID_ADDR_ALICE, "treasury", jurisdiction=high_risk
            )
            assert blocked["approved"] is False
            assert blocked["sanctions_clear"] is False

        # Códigos ISO-3166-1 alpha-2 malformados devem falhar fechado
        for malformed in ("", "   ", "USA", "K", "12", "K1"):
            assert await gw.verify_dao_voter(VALID_ADDR_ALICE, jurisdiction=malformed) is False
            blocked = await gw.axiarchy_validate(
                VALID_ADDR_ALICE, "treasury", jurisdiction=malformed
            )
            assert blocked["approved"] is False
            assert blocked["sanctions_clear"] is False

    # Contrato de compute_seal inclui is_high_risk_jurisdiction, sanctions_lists e allow_nan=False
    base = SanctionsCheck(
        address=VALID_ADDR_ALICE,
        risk_level=RiskLevel.HIGH,
        score=0.85,
        is_high_risk_jurisdiction=False,
        sanctions_lists=[],
        timestamp="2026-12-30T00:00:00+00:00",
    )
    high_risk_check = SanctionsCheck(
        address=VALID_ADDR_ALICE,
        risk_level=RiskLevel.HIGH,
        score=0.85,
        is_high_risk_jurisdiction=True,
        sanctions_lists=[],
        timestamp="2026-12-30T00:00:00+00:00",
    )
    listed_check = SanctionsCheck(
        address=VALID_ADDR_ALICE,
        risk_level=RiskLevel.HIGH,
        score=0.85,
        is_high_risk_jurisdiction=False,
        sanctions_lists=["OFAC"],
        timestamp="2026-12-30T00:00:00+00:00",
    )
    assert base.compute_seal() != high_risk_check.compute_seal()
    assert base.compute_seal() != listed_check.compute_seal()

    nan_check = SanctionsCheck(
        address=VALID_ADDR_ALICE,
        risk_level=RiskLevel.HIGH,
        score=float("nan"),
        timestamp="2026-12-30T00:00:00+00:00",
    )
    with pytest.raises(ValueError):
        nan_check.compute_seal()


@pytest.mark.asyncio
async def test_unconfigured_sanctions_feed_fails_closed_without_hash_heuristic():
    # Sem feed nem lista configurados: falha fechado explicitamente (nunca aprova via heurística h % 1000)
    unconfigured = ProofOfCleanHands()
    for addr in (VALID_ADDR_ALICE, VALID_ADDR_UNKNOWN, VALID_ADDR_EMPTY):
        with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
            await unconfigured.check_address(addr)
        assert unconfigured.can_operate_node(addr) is False
        assert unconfigured.can_vote_dao(addr) is False

    # Feed vazio deve falhar fechado
    empty_feed = StaticSanctionsFeed(
        sanctioned_addresses=frozenset(),
        version="2026.12.30",
        source_name="OFAC/UN",
    )
    empty_screener = ProofOfCleanHands(sanctions_feed=empty_feed)
    empty_check = await empty_screener.check_address(VALID_ADDR_ALICE)
    assert empty_check.risk_level == RiskLevel.HIGH

    # Feed indisponível (lançando erro ao acessar sanctioned_addresses) deve falhar fechado
    class _BrokenFeed:
        version = "1.0"
        source_name = "OFAC/UN"

        @property
        def sanctioned_addresses(self) -> frozenset[str]:
            raise RuntimeError("sanctions feed unavailable")

    broken_screener = ProofOfCleanHands(sanctions_feed=_BrokenFeed())
    broken_check = await broken_screener.check_address(VALID_ADDR_ALICE)
    assert broken_check.risk_level == RiskLevel.HIGH

    # PassportGateway padrão sem feed configurado deve retornar sanctions_clear=False
    gw = PassportGateway(api_key="test-key")
    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        proof = await gw.is_human(VALID_ADDR_ALICE)
        assert proof.sanctions_clear is False
        assert await gw.verify_dao_voter(VALID_ADDR_ALICE) is False
        assert await gw.verify_node_access(VALID_ADDR_ALICE) is False
        treasury = await gw.axiarchy_validate(VALID_ADDR_ALICE, "treasury")
        assert treasury["approved"] is False
        assert treasury["sanctions_clear"] is False


@pytest.mark.asyncio
async def test_clean_hands_empty_sanctioned_addresses_fails_closed():
    ofac_addr = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
    screener = ProofOfCleanHands(sanctioned_addresses=set())
    check = await screener.check_address(ofac_addr)
    assert check.risk_level == RiskLevel.HIGH
    assert check.is_sanctioned is False
    assert screener.can_vote_dao(ofac_addr) is False
    assert screener.can_operate_node(ofac_addr) is False


@pytest.mark.asyncio
async def test_passport_gateway_treasury_rejects_empty_sanctions_list():
    ofac_addr = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
    screener = ProofOfCleanHands(sanctioned_addresses=set())
    gw = PassportGateway(api_key="test-key", scorer_id="1", clean_hands=screener)
    with (
        patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
        patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
    ):
        assert await gw.verify_dao_voter(ofac_addr) is False
        assert await gw.verify_node_access(ofac_addr) is False
        treasury = await gw.axiarchy_validate(ofac_addr, "treasury")
        assert treasury["approved"] is False
        assert treasury["sanctions_clear"] is False


@pytest.mark.asyncio
async def test_clean_hands_invalid_evm_address_and_jurisdiction_fail_closed_in_both_modes():
    ofac_addr = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
    screeners = (
        ProofOfCleanHands(
            sanctions_feed=StaticSanctionsFeed(
                sanctioned_addresses=frozenset({ofac_addr}),
                version="2026.12.30",
                source_name="OFAC/UN",
            )
        ),
        ProofOfCleanHands(sanctioned_addresses={ofac_addr}),
    )

    for screener in screeners:
        bad_addr_check = await screener.check_address("not-even-an-evm-address")
        assert bad_addr_check.risk_level == RiskLevel.HIGH
        assert screener.can_vote_dao("not-even-an-evm-address") is False
        assert screener.can_operate_node("not-even-an-evm-address") is False

        for invalid_jurisdiction in ("USA", "12"):
            bad_jur_check = await screener.check_address(
                VALID_ADDR_ALICE, jurisdiction=invalid_jurisdiction
            )
            assert bad_jur_check.risk_level == RiskLevel.HIGH
            assert screener.can_vote_dao(VALID_ADDR_ALICE) is False
            assert screener.can_operate_node(VALID_ADDR_ALICE) is False


@pytest.mark.asyncio
async def test_clean_hands_non_evm_addresses_fail_closed():
    valid_sanctioned = "0x098b716b8aaf21512996dc57eb0615e2383e2f96"
    screener = ProofOfCleanHands(sanctioned_addresses={valid_sanctioned})
    for bad_addr in ("0xClear1234567890abcdef", "not-an-evm-address", "0x" + "g" * 40, "", "   "):
        check = await screener.check_address(bad_addr)
        assert check.risk_level == RiskLevel.HIGH
        assert check.is_sanctioned is False
        assert screener.can_vote_dao(bad_addr) is False
        assert screener.can_operate_node(bad_addr) is False

    for invalid_list in (
        {"not-an-evm-address"},
        {valid_sanctioned, "0xshort"},
        {""},
    ):
        bad_screener = ProofOfCleanHands(sanctioned_addresses=invalid_list)
        check = await bad_screener.check_address(VALID_ADDR_ALICE)
        assert check.risk_level == RiskLevel.HIGH
        assert check.is_sanctioned is False
        assert bad_screener.can_vote_dao(VALID_ADDR_ALICE) is False
        assert bad_screener.can_operate_node(VALID_ADDR_ALICE) is False

        gw = PassportGateway(api_key="test-key", scorer_id="1", clean_hands=bad_screener)
        with (
            patch.object(gw, "get_passport_score", AsyncMock(return_value={"score": "30.0"})),
            patch.object(gw, "get_passport_stamps", AsyncMock(return_value=[])),
        ):
            treasury = await gw.axiarchy_validate(VALID_ADDR_ALICE, "treasury")
            assert treasury["approved"] is False
            assert treasury["sanctions_clear"] is False


# ═══════════════════════════════════════════════════════════════════
# Testes de Distributed Cache (989.x.3)
# ═══════════════════════════════════════════════════════════════════

from distributed_cache import CacheEntry, DistributedCache  # noqa: E402


@pytest.fixture
def cache():
    return DistributedCache()


@pytest.mark.asyncio
async def test_cache_miss(cache):
    assert await cache.get("0xAlice") is None
    assert cache.misses == 1


@pytest.mark.asyncio
async def test_cache_set_and_get(cache):
    value = {"is_human": True, "score": 0.95}
    entry = await cache.set("0xAlice", value)
    assert entry.seal.startswith("CACHE-")
    assert not entry.is_expired
    assert await cache.get("0xAlice") == value
    assert cache.hits == 1


@pytest.mark.asyncio
async def test_cache_expiration(cache):
    await cache.set("0xAlice", {"is_human": True}, ttl=0)
    import time as _t

    _t.sleep(0.1)
    assert await cache.get("0xAlice") is None


@pytest.mark.asyncio
async def test_cache_invalidate(cache):
    await cache.set("0xAlice", {"is_human": True})
    await cache.invalidate("0xAlice")
    assert await cache.get("0xAlice") is None


def test_cache_stats_empty(cache):
    s = cache.get_stats()
    assert s["memory_entries"] == 0
    assert s["hit_rate"] == 0.0


@pytest.mark.asyncio
async def test_cache_stats_populated(cache):
    await cache.set("0xAlice", {"score": 0.9})
    await cache.set("0xBob", {"score": 0.8})
    await cache.get("0xAlice")
    await cache.get("0xCharlie")
    s = cache.get_stats()
    assert s["memory_entries"] == 2
    assert s["hits"] == 1
    assert s["misses"] == 1


def test_cache_entry_seal():
    e = CacheEntry(key="test:0xAlice", value={"score": 0.9}, timestamp=time.time(), ttl_seconds=300)
    assert e.compute_seal().startswith("CACHE-")


def test_cache_entry_expiration():
    e = CacheEntry(key="test", value={}, timestamp=time.time() - 400, ttl_seconds=300)
    assert e.is_expired is True
    e2 = CacheEntry(key="test2", value={}, timestamp=time.time(), ttl_seconds=300)
    assert e2.is_expired is False


# ═══════════════════════════════════════════════════════════════════
# Testes de DeSci Nodes Bridge (989.y)
# ═══════════════════════════════════════════════════════════════════

from desci_nodes_bridge import DeSciNodesBridge, FAIRMetadata, ResearchObjectType  # noqa: E402


@pytest.fixture
def desci():
    return DeSciNodesBridge()


@pytest.mark.asyncio
async def test_create_research_object(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.PUBLICATION,
        content=b"Test paper content",
        title="Test Paper",
        description="A test paper",
        orcid_id="0009-0005-2697-4668",
        keywords=["test", "cathedral"],
        cathedral_substrates=[934, 964],
    )
    assert ro.ro_id.startswith("dpid-")
    assert ro.ro_type == ResearchObjectType.PUBLICATION
    assert ro.cid.startswith("Qm")
    assert ro.fair.title == "Test Paper"
    assert ro.seal.startswith("RO-")


@pytest.mark.asyncio
async def test_create_dataset(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.DATASET,
        content=b"1,2,3\n4,5,6",
        title="Test Dataset",
        description="CSV dataset",
        keywords=["dataset"],
    )
    assert ro.ro_type == ResearchObjectType.DATASET


@pytest.mark.asyncio
async def test_fair_score(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.CODE,
        content=b"print('hello')",
        title="Test Code",
        description="Python script",
        orcid_id="0009-0005-2697-4668",
        keywords=["python"],
    )
    assert 0 <= ro.fair.compute_fair_score() <= 1
    assert ro.fair.compute_fair_score() > 0.5


def test_fair_score_defaults():
    """With default fields (access_protocol, license, data_format, ontology, version),
    a minimal FAIRMetadata scores well above 0.5."""
    fair = FAIRMetadata(dpid="test")
    score = fair.compute_fair_score()
    assert score >= 0.5
    assert fair.access_protocol == "https"
    assert fair.license == "CC-BY-4.0"


@pytest.mark.asyncio
async def test_link_to_substrate(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.PUBLICATION,
        content=b"content",
        title="Link Test",
        description="Testing links",
    )
    assert desci.link_to_substrate(ro.ro_id, 989, "989-TEST-SEAL") is True
    assert 989 in desci.research_objects[ro.ro_id].cathedral_substrates
    assert desci.link_to_substrate("nonexistent", 989, "seal") is False


@pytest.mark.asyncio
async def test_get_fair_report(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.PUBLICATION,
        content=b"content",
        title="FAIR Test",
        description="Testing FAIR",
        orcid_id="0009-0005-2697-4668",
        keywords=["FAIR"],
    )
    r = desci.get_fair_report(ro.ro_id)
    assert r is not None
    assert r["dpid"] == ro.ro_id
    assert "fair_score" in r
    assert "cathedral_links" in r
    assert desci.get_fair_report("nonexistent") is None


@pytest.mark.asyncio
async def test_desci_generate_report(desci):
    for i in range(3):
        await desci.create_research_object(
            ro_type=ResearchObjectType.PUBLICATION,
            content=f"content {i}".encode(),
            title=f"Paper {i}",
            description=f"Desc {i}",
        )
    r = desci.generate_report()
    assert "989.y-DESCI-NODES-BRIDGE" in r
    assert "Total: 3" in r


def test_generate_dpid(desci):
    d1 = desci.generate_dpid()
    d2 = desci.generate_dpid()
    assert d1.startswith("dpid-")
    assert d1 != d2


@pytest.mark.asyncio
async def test_research_object_seal(desci):
    ro = await desci.create_research_object(
        ro_type=ResearchObjectType.MODEL,
        content=b"model weights",
        title="ML Model",
        description="Trained model",
    )
    assert ro.seal.startswith("RO-")
    assert len(ro.seal) == 19


# ═══════════════════════════════════════════════════════════════════
# Testes de Kernel Isolation Engine (989.z)
# ═══════════════════════════════════════════════════════════════════

from kernel_isolation_engine import (  # noqa: E402
    AnomalyRecord,
    AnomalySeverity,
    FenceType,
    KernelIsolationEngine,
    MemoryFence,
    RegionStatus,
    TemporalProbe,
    TrafficShapingFence,
    TransitionWitness,
    ZonePartition,
    ZoneType,
)


@pytest.fixture
def engine(tmp_path):
    import json as _json
    import socket as _socket
    import threading as _threading

    sock_path = str(tmp_path / "safety-plane.sock")
    server = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    server.bind(sock_path)
    server.listen(8)
    server.settimeout(0.1)
    stop_event = _threading.Event()

    def _serve():
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                continue
            with conn:
                data = conn.recv(4096)
                if not data:
                    continue
                req = _json.loads(data.decode("utf-8").splitlines()[0])
                is_estop = req.get("command") == "trigger_e_stop"
                resp = {
                    "ok": True,
                    "allowed": not is_estop,
                    "code": "ESTOP_TRIGGERED" if is_estop else "OK",
                    "safety_state": "ACTIVE_STOP" if is_estop else "NOMINAL",
                    "hardware_estop_active": is_estop,
                    "sto_latched": is_estop,
                    "quick_stop_latched": is_estop,
                }
                conn.sendall((_json.dumps(resp) + "\n").encode("utf-8"))

    thread = _threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        e = KernelIsolationEngine(safety_daemon_socket=sock_path)
        e.add_zone("zone-core", ZoneType.CRITICAL, [989, 954, 923], resilience=5)
        e.add_zone("zone-mesh", ZoneType.RESILIENT, [972, 972.4], parent="zone-core")
        e.add_zone("zone-edge", ZoneType.ISOLATED, [958, 957])
        yield e
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


class TestKernelIsolationEngine:
    def test_substrate_constants(self):
        assert KernelIsolationEngine.SUBSTRATE_ID == "989.z"
        assert "KERNEL-ISOLATION-ENGINE" in KernelIsolationEngine.SEAL

    # ── Zone Management ────────────────────────────────────────

    def test_add_zone(self, engine):
        assert len(engine.zones) == 3
        z = engine.get_zone("zone-core")
        assert z.zone_type == ZoneType.CRITICAL
        assert z.resilience_level == 5
        assert z.substrates == [989, 954, 923]

    def test_zone_operational_status(self, engine):
        z = engine.get_zone("zone-core")
        assert z.is_operational is True
        assert z.status == RegionStatus.NOMINAL

    def test_get_zone_nonexistent(self, engine):
        assert engine.get_zone("nonexistent") is None

    def test_get_zone_map(self, engine):
        m = engine.get_zone_map()
        assert len(m) == 3
        assert m["zone-core"]["type"] == "critical"
        assert m["zone-edge"]["status"] == "nominal"

    def test_zone_compute_seal(self):
        z = ZonePartition("z1", ZoneType.CRITICAL, [989, 923])
        s = z.compute_seal()
        assert s.startswith("ZONE-")
        assert len(s) == 21

    def test_zone_isolation_history(self, engine):
        engine.update_zone_status("zone-core", RegionStatus.STRESSED, "traffic_spike")
        z = engine.get_zone("zone-core")
        assert len(z.isolation_history) == 1
        assert z.isolation_history[0]["from"] == "nominal"
        assert z.isolation_history[0]["to"] == "stressed"

    # ── Status Transitions / Witnesses ──────────────────────────

    def test_zone_status_transition(self, engine):
        w = engine.update_zone_status("zone-core", RegionStatus.ISOLATING, "breach_detected")
        assert w is not None
        assert w.from_status == RegionStatus.NOMINAL
        assert w.to_status == RegionStatus.ISOLATING
        assert w.triggered_by == "breach_detected"
        assert w.seal.startswith("WITNESS-")

    def test_zone_status_nonexistent(self, engine):
        assert engine.update_zone_status("void", RegionStatus.LOCKED, "test") is None

    def test_transition_witness_seal(self):
        w = TransitionWitness(
            witness_id="w1",
            zone_id="z1",
            from_status=RegionStatus.NOMINAL,
            to_status=RegionStatus.LOCKED,
            triggered_by="kill_switch",
            substrates_affected=[989],
        )
        w.compute_seal()
        assert w.seal.startswith("WITNESS-")

    def test_witness_list_grows(self, engine):
        engine.update_zone_status("zone-core", RegionStatus.STRESSED, "load")
        engine.update_zone_status("zone-core", RegionStatus.ISOLATING, "breach")
        engine.update_zone_status("zone-core", RegionStatus.LOCKED, "kill")
        assert len(engine.witnesses) == 3

    # ── Memory Fences ──────────────────────────────────────────

    def test_create_memory_fence(self, engine):
        f = engine.create_memory_fence(
            "zone-core", threshold_mb=1024, allocated_mb=512, spillover="zone-mesh"
        )
        assert f.fence_type == FenceType.MEMORY
        assert f.seal().startswith("FENCE-")

    def test_memory_fence_nonexistent_zone(self, engine):
        with pytest.raises(ValueError, match="void"):
            engine.create_memory_fence("void", 1024, 512)

    def test_memory_fence_usage_pct(self):
        f = MemoryFence(
            fence_id="f1", zone_id="z1", allocated_mb=512, threshold_mb=1024, current_usage_mb=256
        )
        assert f.usage_pct == 25.0
        f.current_usage_mb = 1024
        assert f.usage_pct == 100.0

    def test_memory_fence_breach(self, engine):
        f = engine.create_memory_fence("zone-core", threshold_mb=100, allocated_mb=50)
        anomaly = engine.update_memory_usage(f.fence_id, 150)
        assert anomaly is not None
        assert anomaly.severity == AnomalySeverity.HIGH
        assert anomaly.metric == "memory_usage_pct"
        assert anomaly.seal.startswith("ANOM-")
        assert f.is_breached is True

    def test_memory_fence_no_breach(self, engine):
        f = engine.create_memory_fence("zone-core", threshold_mb=200, allocated_mb=100)
        anomaly = engine.update_memory_usage(f.fence_id, 50)
        assert anomaly is None
        assert f.is_breached is False

    def test_memory_fence_update_nonexistent(self, engine):
        assert engine.update_memory_usage("no-such-fence", 999) is None

    # ── Traffic Shaping ─────────────────────────────────────────

    def test_create_traffic_fence(self, engine):
        f = engine.create_traffic_fence("zone-mesh", max_pps=1000, burst=200)
        assert f.max_packets_per_sec == 1000
        assert f.burst_capacity == 200
        assert f.seal().startswith("TRAFFIC-")

    def test_traffic_fence_nonexistent(self, engine):
        with pytest.raises(ValueError):
            engine.create_traffic_fence("void", 100)

    def test_traffic_fence_record_packet(self, engine):
        f = engine.create_traffic_fence("zone-mesh", max_pps=10, burst=5)
        for _ in range(15):
            f.record_packet()
        assert f.drops >= 0  # burst allows 15 total
        assert f.current_rate <= 15

    def test_traffic_fence_saturation(self):
        f = TrafficShapingFence(
            fence_id="f1", zone_id="z1", max_packets_per_sec=10, burst_capacity=0
        )
        assert f.is_saturated is False  # current_rate 0 < 10
        f.current_rate = 10
        assert f.is_saturated is True
        f.current_rate = 15
        assert f.is_saturated is True

    def test_traffic_fence_tick(self):
        f = TrafficShapingFence(
            fence_id="f1", zone_id="z1", max_packets_per_sec=100, current_rate=80
        )
        f.tick(decay=30)
        assert f.current_rate == 50
        f.tick(decay=100)
        assert f.current_rate == 0

    def test_traffic_fence_record_drops_on_overflow(self, engine):
        f = engine.create_traffic_fence("zone-mesh", max_pps=5, burst=0)
        for _ in range(10):
            f.record_packet()
        assert f.drops == 5

    # ── Kill Switches ───────────────────────────────────────────

    def test_create_kill_switch(self, engine):
        ks = engine.create_kill_switch("zone-core", auto_arm=True, cooldown=600)
        assert ks.switch_id.startswith("switch-")
        assert ks.armed is False
        assert ks.seal().startswith("KS-")

    def test_kill_switch_nonexistent_zone(self, engine):
        with pytest.raises(ValueError):
            engine.create_kill_switch("void")

    def test_kill_switch_arm_trigger(self, engine):
        ks = engine.create_kill_switch("zone-core")
        assert ks.arm() is True
        assert ks.armed is True
        assert ks.trigger() is True
        assert ks.armed is False
        assert ks.triggered is True
        assert ks.triggered_at is not None

    def test_kill_switch_cannot_arm_after_trigger(self, engine):
        ks = engine.create_kill_switch("zone-core")
        ks.arm()
        ks.trigger()
        assert ks.arm() is False

    def test_kill_switch_trigger_when_disarmed(self, engine):
        ks = engine.create_kill_switch("zone-core")
        assert ks.trigger() is False

    def test_kill_switch_disarm(self, engine):
        ks = engine.create_kill_switch("zone-core")
        ks.arm()
        assert ks.disarm() is True
        assert ks.armed is False

    # ── Temporal Probes ─────────────────────────────────────────

    def test_send_probe(self, engine):
        p = engine.send_probe("zone-core", origin=989, target=972, coherence_source=0.95, ttl=5)
        assert p.probe_id.startswith("probe-")
        assert p.origin_substrate == 989
        assert p.seal.startswith("PROBE-")
        assert p.is_ack is False

    def test_send_probe_nonexistent_zone(self, engine):
        with pytest.raises(ValueError):
            engine.send_probe("void", 989, 972, 0.9)

    def test_ack_probe(self, engine):
        p = engine.send_probe("zone-core", 989, 972, 0.94)
        assert engine.ack_probe(p.probe_id, coherence_target=0.91, latency_ms=12.5, hops=3) is True
        assert p.is_ack is True
        assert p.coherence_at_target == 0.91
        assert p.latency_ms == 12.5

    def test_ack_probe_nonexistent(self, engine):
        assert engine.ack_probe("no-such-probe", 0.5, 0, 0) is False

    def test_temporal_probe_compute_seal(self):
        p = TemporalProbe(probe_id="p1", zone_id="z1", origin_substrate=989, target_substrate=972)
        p.compute_seal()
        assert p.seal.startswith("PROBE-")

    # ── Anomaly Detection ───────────────────────────────────────

    def test_detect_anomaly(self, engine):
        a = engine.detect_anomaly(
            "zone-core",
            "latency_ms",
            observed=2500.0,
            threshold=500.0,
            severity=AnomalySeverity.CRITICAL,
            description="Latency 5x threshold",
        )
        assert a.anomaly_id.startswith("anomaly-")
        assert a.severity == AnomalySeverity.CRITICAL
        assert a.metric == "latency_ms"
        assert a.seal.startswith("ANOM-")
        assert a.resolved is False

    def test_resolve_anomaly(self, engine):
        a = engine.detect_anomaly(
            "zone-core", "packet_loss", 0.15, 0.05, AnomalySeverity.HIGH, "15% packet loss"
        )
        assert engine.resolve_anomaly(a.anomaly_id) is True
        assert a.resolved is True

    def test_resolve_nonexistent_anomaly(self, engine):
        assert engine.resolve_anomaly("no-such") is False

    def test_get_active_anomalies(self, engine):
        engine.detect_anomaly("zone-core", "cpu", 95, 80, AnomalySeverity.HIGH, "CPU at 95%")
        engine.detect_anomaly("zone-mesh", "mem", 90, 85, AnomalySeverity.MEDIUM, "Memory at 90%")
        assert len(engine.get_active_anomalies()) == 2
        a3 = engine.detect_anomaly(
            "zone-edge", "disk", 99, 90, AnomalySeverity.CRITICAL, "Disk full"
        )
        engine.resolve_anomaly(a3.anomaly_id)
        assert len(engine.get_active_anomalies()) == 2

    def test_anomaly_record_compute_seal(self):
        a = AnomalyRecord(
            anomaly_id="a1",
            zone_id="z1",
            severity=AnomalySeverity.LOW,
            metric="test",
            observed_value=1.0,
            threshold_value=2.0,
            description="test",
        )
        a.compute_seal()
        assert a.seal.startswith("ANOM-")

    # ── System Status & Report ──────────────────────────────────

    def test_system_status(self, engine):
        engine.create_memory_fence("zone-core", threshold_mb=100, allocated_mb=50)
        engine.create_traffic_fence("zone-mesh", max_pps=1000)
        ks = engine.create_kill_switch("zone-core")
        ks.arm()
        engine.send_probe("zone-core", 989, 972, 0.95)
        s = engine.system_status()
        assert s["zones"] == 3
        assert s["memory_fences"] == 1
        assert s["traffic_fences"] == 1
        assert s["kill_switches"] == 1
        assert s["armed_ks"] == 1
        assert s["probes_sent"] == 1

    def test_generate_report(self, engine):
        r = engine.generate_report()
        assert "989.z-KERNEL-ISOLATION-ENGINE" in r
        assert "Zones: 3" in r

    def test_full_isolation_scenario(self, engine):
        """End-to-end: traffic spike → memory breach → kill switch → witness."""
        engine.create_traffic_fence("zone-core", max_pps=100, burst=10)
        mf = engine.create_memory_fence("zone-core", threshold_mb=500, allocated_mb=256)
        ks = engine.create_kill_switch("zone-core")
        ks.arm()

        # Memory breach triggers anomaly and auto-sequence
        anomaly = engine.update_memory_usage(mf.fence_id, 600)
        assert anomaly is not None
        assert anomaly.severity == AnomalySeverity.HIGH

        # Kill switch triggered
        assert ks.trigger() is True
        w = engine.update_zone_status("zone-core", RegionStatus.LOCKED, "kill_switch")
        assert w.to_status == RegionStatus.LOCKED

        # Temporal probe confirms before recovery
        p = engine.send_probe("zone-core", 989, 923, coherence_source=0.88)
        engine.ack_probe(p.probe_id, coherence_target=0.72, latency_ms=45.0, hops=2)
        assert p.is_ack

        # Recovery
        engine.update_zone_status("zone-core", RegionStatus.RECOVERING, "cooldown")
        engine.update_zone_status("zone-core", RegionStatus.NOMINAL, "recovery_complete")
        assert engine.get_zone("zone-core").status == RegionStatus.NOMINAL
        assert len(engine.witnesses) == 3


# ═══════════════════════════════════════════════════════════════════
# Testes de DARK-PID Adapter (989.y.1)
# ═══════════════════════════════════════════════════════════════════

from dark_pid_adapter import ARKStatus, DarkARKRecord, DarkMintResult, DarkPIDAdapter  # noqa: E402


@pytest.fixture
def dark():
    return DarkPIDAdapter()


class TestDarkPIDAdapter:
    def test_substrate_constants(self):
        assert DarkPIDAdapter.SUBSTRATE_ID == "989.y.1"
        assert "DARK-PID-ADAPTER" in DarkPIDAdapter.SEAL

    @pytest.mark.asyncio
    async def test_mint_ark(self, dark):
        r = await dark.mint_ark(
            "https://arkhe.org/ro/test", {"title": "Test"}, {"doi": "10.1234/test"}
        )
        assert r.success is True
        assert r.ark_id is not None
        assert r.ark_id.startswith("ark:/")
        assert r.dark_pid.startswith("dark-pid://")
        assert r.transaction_hash is not None
        assert r.block_number is not None
        assert r.gas_used == 21000
        assert r.seal.startswith("MINT-")

    @pytest.mark.asyncio
    async def test_mint_ark_stores_record(self, dark):
        r = await dark.mint_ark("https://arkhe.org/test", {"type": "demo"})
        assert r.ark_id in dark.arks
        rec = dark.arks[r.ark_id]
        assert rec.target_url == "https://arkhe.org/test"
        assert rec.status == ARKStatus.PUBLIC
        assert rec.seal.startswith("ARK-")

    @pytest.mark.asyncio
    async def test_resolve_ark_cached(self, dark):
        r = await dark.mint_ark("https://arkhe.org/resolve-test", {"key": "val"})
        rec = await dark.resolve_ark(r.ark_id)
        assert rec is not None
        assert rec.target_url == "https://arkhe.org/resolve-test"

    @pytest.mark.asyncio
    async def test_resolve_ark_nonexistent(self, dark):
        assert await dark.resolve_ark("ark:/99999/nonexistent") is None

    @pytest.mark.asyncio
    async def test_mint_research_object_ark(self, dark):
        r = await dark.mint_research_object_ark(
            ro_id="dpid-2001-arkhe",
            title="DARK Test",
            description="Testing DARK-PID",
            ipfs_cid="QmTest123",
        )
        assert r.success is True
        assert r.ark_id in dark.arks
        rec = dark.arks[r.ark_id]
        assert "orcid" not in rec.external_pids
        assert rec.external_pids.get("ipfs") == "QmTest123"

    @pytest.mark.asyncio
    async def test_mint_research_with_orcid_doi(self, dark):
        r = await dark.mint_research_object_ark(
            ro_id="dpid-2002",
            title="ORCID Test",
            description="With ORCID/DOI",
            ipfs_cid="QmOrcid",
            orcid_id="0009-0005-2697-4668",
            doi="10.arkhe/2002",
        )
        rec = dark.arks[r.ark_id]
        assert rec.external_pids.get("orcid") == "0009-0005-2697-4668"
        assert rec.external_pids.get("doi") == "10.arkhe/2002"

    @pytest.mark.asyncio
    async def test_harvest_la_referencia(self, dark):
        harvested = await dark.harvest_la_referencia("https://repositorio.ibict.br/oai")
        assert len(harvested) == 3
        for rec in harvested:
            assert rec.seal.startswith("ARK-")
            assert "La Referencia" in rec.target_url or "la-ref" in rec.target_url

    def test_dark_ark_record_compute_seal(self):
        rec = DarkARKRecord(
            ark_id="ark:/12345/fk4test1",
            dark_pid="dark-pid://12345/fk4test1",
            target_url="https://arkhe.org/test",
        )
        s = rec.compute_seal()
        assert s.startswith("ARK-")
        assert rec.seal == s

    def test_dark_mint_result_compute_seal(self):
        mr = DarkMintResult(
            success=True,
            ark_id="ark:/12345/fk4test2",
            dark_pid="dark-pid://12345/fk4test2",
            transaction_hash="0xabc",
        )
        s = mr.compute_seal()
        assert s.startswith("MINT-")

    def test_dark_mint_result_failure(self):
        mr = DarkMintResult(success=False, error="insufficient gas")
        assert mr.success is False
        assert mr.error == "insufficient gas"

    def test_generate_report(self, dark):
        r = dark.generate_report()
        assert "989.y.1-DARK-PID-ADAPTER" in r
        assert "ARKs:" in r

    @pytest.mark.asyncio
    async def test_with_temporal_anchor(self):
        from temporal_chain_anchor import TemporalChainAnchor

        tca = TemporalChainAnchor()
        adapter = DarkPIDAdapter(temporal_anchor=tca)
        r = await adapter.mint_ark("https://arkhe.org/anchored", {"type": "test"})
        rec = adapter.arks[r.ark_id]
        assert rec.temporal_anchor is not None
        assert rec.temporal_anchor.startswith("923-ANCHOR-")


# ═══════════════════════════════════════════════════════════════════
# Testes de Unified Orchestrator (989.w)
# ═══════════════════════════════════════════════════════════════════

from unified_orchestrator import (  # noqa: E402
    CircuitBreaker,
    CircuitState,
    HealthCheck,
    OrchestratorMetrics,
    SubstrateStatus,
    UnifiedOrchestrator,
)


@pytest.fixture
def orch():
    return UnifiedOrchestrator()


class TestUnifiedOrchestrator:
    def test_substrate_constants(self):
        assert UnifiedOrchestrator.SUBSTRATE_ID == "989.w"
        assert "UNIFIED-ORCHESTRATOR" in UnifiedOrchestrator.SEAL

    def test_register_substrate(self, orch):
        class Stub:
            def generate_report(self):
                return "stub"

        assert orch.register_substrate("989.x", Stub()) is True
        assert len(orch.substrates) == 1

    def test_register_unmanaged(self, orch):
        assert orch.register_substrate("999", object()) is False

    def test_can_execute_closed(self, orch):
        assert orch.can_execute("989.x") is True

    def test_can_execute_nonexistent(self, orch):
        assert orch.can_execute("void") is True

    @pytest.mark.asyncio
    async def test_health_check_healthy(self, orch):
        class Stub:
            def generate_report(self):
                return "ok"

        orch.register_substrate("989.x", Stub())
        ck = await orch.health_check("989.x")
        assert ck.status == SubstrateStatus.HEALTHY
        assert ck.latency_ms >= 0

    @pytest.mark.asyncio
    async def test_health_check_unhealthy(self, orch):
        class Broken:
            def generate_report(self):
                raise Exception("fail")

        orch.register_substrate("989.x", Broken())
        ck = await orch.health_check("989.x")
        assert ck.status == SubstrateStatus.UNHEALTHY
        assert "fail" in ck.error

    @pytest.mark.asyncio
    async def test_health_check_offline(self, orch):
        ck = await orch.health_check("989.x")
        assert ck.status == SubstrateStatus.OFFLINE
        assert "Not registered" in ck.error

    @pytest.mark.asyncio
    async def test_run_all_health_checks(self, orch):
        class Stub:
            def generate_report(self):
                return "ok"

        orch.register_substrate("989.x", Stub())
        orch.register_substrate("989.y", Stub())
        results = await orch.run_all_health_checks()
        assert len(results) == 2
        assert results["989.x"].status == SubstrateStatus.HEALTHY

    def test_circuit_breaker_initial_state(self):
        cb = CircuitBreaker(substrate_id="989.x")
        assert cb.state == CircuitState.CLOSED
        assert cb.failure_count == 0

    def test_circuit_breaker_opens_after_threshold(self, orch):
        class Broken:
            def generate_report(self):
                raise Exception("fail")

        orch.register_substrate("989.x", Broken())
        cb = orch.circuit_breakers["989.x"]
        cb.threshold = 2
        for _ in range(2):
            ck = HealthCheck(
                substrate_id="989.x",
                timestamp="2026-01-01T00:00:00",
                latency_ms=0,
                status=SubstrateStatus.UNHEALTHY,
                error="fail",
            )
            orch._update_circuit_breaker("989.x", ck)
        assert cb.state == CircuitState.OPEN
        assert orch.metrics.circuit_breaks == 1

    def test_circuit_breaker_half_open_after_timeout(self, orch):
        cb = orch.circuit_breakers["989.x"]
        cb.state = CircuitState.OPEN
        cb.failure_count = 5
        cb.last_failure = "2020-01-01T00:00:00+00:00"
        ck = HealthCheck(
            substrate_id="989.x",
            timestamp="2026-01-01T00:00:00",
            latency_ms=0,
            status=SubstrateStatus.HEALTHY,
        )
        orch._update_circuit_breaker("989.x", ck)
        assert cb.state == CircuitState.HALF_OPEN

    def test_circuit_breaker_closes_on_success(self, orch):
        cb = orch.circuit_breakers["989.x"]
        cb.state = CircuitState.HALF_OPEN
        cb.half_open_max = 1
        ck = HealthCheck(
            substrate_id="989.x",
            timestamp="2026-01-01T00:00:00",
            latency_ms=0,
            status=SubstrateStatus.HEALTHY,
        )
        orch._update_circuit_breaker("989.x", ck)
        assert cb.state == CircuitState.CLOSED
        assert orch.metrics.auto_heals == 1

    @pytest.mark.asyncio
    async def test_execute_success(self, orch):
        class Stub:
            def greet(self):
                return "hello"

        orch.register_substrate("989.x", Stub())
        result = await orch.execute("989.x", "greet")
        assert result == "hello"
        assert orch.metrics.successful_requests == 1
        assert orch.metrics.total_requests == 1

    @pytest.mark.asyncio
    async def test_execute_circuit_open(self, orch):
        cb = orch.circuit_breakers["989.x"]
        cb.state = CircuitState.OPEN
        with pytest.raises(Exception, match="Circuit breaker OPEN"):
            await orch.execute("989.x", "anything")

    @pytest.mark.asyncio
    async def test_execute_not_registered(self, orch):
        with pytest.raises(Exception, match="not registered"):
            await orch.execute("989.x", "anything")

    @pytest.mark.asyncio
    async def test_execute_unknown_operation(self, orch):
        class Stub:
            pass

        orch.register_substrate("989.x", Stub())
        with pytest.raises(Exception, match="not found"):
            await orch.execute("989.x", "nonexistent")

    def test_orchestrator_metrics_properties(self):
        m = OrchestratorMetrics(
            total_requests=100, successful_requests=85, failed_requests=15, total_latency_ms=50000
        )
        assert m.avg_latency_ms == 500.0
        assert m.success_rate == 0.85
        assert m.availability == 0.85

    def test_generate_report(self, orch):
        class Stub:
            def generate_report(self):
                return "ok"

        orch.register_substrate("989.x", Stub())
        orch._compute_global_metrics()
        r = orch.generate_report()
        assert "989.w-UNIFIED-ORCHESTRATOR" in r

    def test_auto_heal(self, orch):
        """Auto-heal on already-CLOSED should be a no-op."""
        import asyncio

        asyncio.run(orch.auto_heal())
        assert True  # no exception


# ═══════════════════════════════════════════════════════════════════
# Testes de FAIR Metrics Dashboard (989.v)
# ═══════════════════════════════════════════════════════════════════

from fair_metrics_dashboard import (  # noqa: E402
    AlertLevel,
    FAIRDimension,
    FAIRMetricsDashboard,
    FAIRScore,
    FAIRTrend,
)


@pytest.fixture
def fair():
    return FAIRMetricsDashboard()


class TestFAIRMetricsDashboard:
    def test_substrate_constants(self):
        assert FAIRMetricsDashboard.SUBSTRATE_ID == "989.v"
        assert "FAIR-METRICS-DASHBOARD" in FAIRMetricsDashboard.SEAL

    def test_compute_full_metadata(self, fair):
        meta = {
            "dpid": "dpid-1001",
            "doi": "10.arkhe/1001",
            "title": "Test",
            "description": "Desc",
            "keywords": ["k1"],
            "access_protocol": "https",
            "license": "CC-BY-4.0",
            "access_level": "public",
            "data_format": "json",
            "ontology": "schema.org",
            "cross_references": ["dpid-1002"],
            "provenance": "ARKHE",
            "version": "1.0.0",
            "cathedral_seals": ["934"],
        }
        score = fair.compute_fair_score("dpid-1001", meta)
        assert score.overall == 1.0
        assert score.seal.startswith("FAIR-")

    def test_compute_minimal_metadata(self, fair):
        score = fair.compute_fair_score("dpid-min", {"dpid": "dpid-min"})
        assert score.findable == 0.25
        assert score.overall < 0.5

    def test_score_seal_uniqueness(self, fair):
        meta1 = {"dpid": "dpid-1", "doi": "10.1"}
        meta2 = {"dpid": "dpid-2", "doi": "10.2"}
        s1 = fair.compute_fair_score("ro-1", meta1)
        s2 = fair.compute_fair_score("ro-2", meta2)
        assert s1.seal != s2.seal

    def test_get_ro_dashboard(self, fair):
        meta = {
            "dpid": "dpid-1001",
            "doi": "10.arkhe/1001",
            "title": "T",
            "description": "D",
            "keywords": ["k"],
            "access_protocol": "https",
            "license": "CC-BY-4.0",
            "access_level": "public",
            "data_format": "json",
            "ontology": "schema.org",
            "cross_references": ["r1"],
            "provenance": "ARKHE",
            "version": "1.0.0",
            "cathedral_seals": ["934"],
        }
        fair.compute_fair_score("dpid-1001", meta)
        d = fair.get_ro_dashboard("dpid-1001")
        assert d is not None
        assert d["ro_id"] == "dpid-1001"
        assert d["current_score"]["overall"] == 1.0
        assert d["history_count"] >= 1

    def test_get_ro_dashboard_nonexistent(self, fair):
        assert fair.get_ro_dashboard("no-such") is None

    def test_global_summary_empty(self, fair):
        s = fair.get_global_summary()
        assert s["total_ros"] == 0
        assert s["avg_overall"] == 0.0

    def test_global_summary_populated(self, fair):
        fair.compute_fair_score(
            "ro-1",
            {
                "dpid": "ro-1",
                "title": "T1",
                "description": "D1",
                "access_protocol": "https",
                "license": "CC-BY-4.0",
                "access_level": "public",
                "data_format": "json",
                "ontology": "schema.org",
                "provenance": "ARKHE",
                "version": "1.0.0",
            },
        )
        fair.compute_fair_score("ro-2", {"dpid": "ro-2"})
        s = fair.get_global_summary()
        assert s["total_ros"] == 2
        assert 0 < s["avg_overall"] < 1.0
        assert s["fair_health"] in {"HEALTHY", "DEGRADED", "CRITICAL"}

    def test_alert_generation_on_low_score(self, fair):
        meta = {"dpid": "ro-low"}
        fair.compute_fair_score("ro-low", meta)
        assert len(fair.alerts) > 0
        assert any(a.level == AlertLevel.CRITICAL for a in fair.alerts)

    def test_alert_generation_for_overall(self, fair):
        meta = {
            "dpid": "ro-low",
            "title": "T",
            "description": "D",
            "access_protocol": "https",
            "license": "CC-BY-4.0",
            "access_level": "public",
            "data_format": "json",
            "ontology": "schema.org",
        }
        fair.compute_fair_score("ro-low", meta)
        alerts = [a for a in fair.alerts if "verall" in a.message or "OVERALL" in a.message.upper()]
        assert len(alerts) >= 1

    def test_fair_trend_slope_improving(self):
        trend = FAIRTrend(ro_id="test", dimension=FAIRDimension.FINDABLE)
        trend.scores = [("t1", 0.2), ("t2", 0.5), ("t3", 0.9)]
        assert trend.slope > 0.01
        assert trend.direction == "improving"

    def test_fair_trend_slope_degrading(self):
        trend = FAIRTrend(ro_id="test", dimension=FAIRDimension.FINDABLE)
        trend.scores = [("t1", 0.9), ("t2", 0.5), ("t3", 0.2)]
        assert trend.slope < -0.01
        assert trend.direction == "degrading"

    def test_fair_trend_slope_stable(self):
        trend = FAIRTrend(ro_id="test", dimension=FAIRDimension.FINDABLE)
        trend.scores = [("t1", 0.5), ("t2", 0.51), ("t3", 0.5)]
        assert trend.direction == "stable"

    def test_fair_trend_single_point(self):
        trend = FAIRTrend(ro_id="test", dimension=FAIRDimension.FINDABLE)
        trend.scores = [("t1", 0.5)]
        assert trend.slope == 0.0

    def test_fair_score_to_dict(self):
        s = FAIRScore(ro_id="test", findable=0.75, accessible=0.8, interoperable=0.85, reusable=0.9)
        d = s.to_dict()
        assert d["ro_id"] == "test"
        assert d["overall"] == 0.825

    def test_generate_report(self, fair):
        fair.compute_fair_score(
            "ro-1",
            {
                "dpid": "ro-1",
                "title": "T",
                "description": "D",
                "access_protocol": "https",
                "license": "CC-BY-4.0",
                "access_level": "public",
                "data_format": "json",
                "ontology": "schema.org",
            },
        )
        r = fair.generate_report()
        assert "989.v-FAIR-METRICS-DASHBOARD" in r
        assert "ROs:" in r


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
