import json
import sys
from pathlib import Path

import pytest

DID_DIR = Path(__file__).resolve().parents[1] / "did"
if str(DID_DIR) not in sys.path:
    sys.path.insert(0, str(DID_DIR))

import did_web_server_v13 as server  # noqa: E402

TEST_ADMIN_TOKEN = "test-super-secret-did-admin-token"


@pytest.fixture
def client(tmp_path, monkeypatch):
    docs_dir = tmp_path / "documents"
    docs_dir.mkdir()
    monkeypatch.setattr(server, "DID_DOCUMENTS_DIR", str(docs_dir))
    monkeypatch.setenv("DID_ADMIN_TOKEN", TEST_ADMIN_TOKEN)
    monkeypatch.delenv("DID_CORS_ORIGINS", raising=False)
    server.app.config["TESTING"] = True
    with server.app.test_client() as test_client:
        yield test_client, docs_dir


def _auth_headers(token: str = TEST_ADMIN_TOKEN) -> dict:
    return {"Authorization": f"Bearer {token}"}


class TestCreateDidAuthentication:
    def test_fails_closed_with_503_when_token_not_configured(self, client, monkeypatch):
        test_client, _ = client
        monkeypatch.delenv("DID_ADMIN_TOKEN", raising=False)

        resp = test_client.post(
            "/api/did/web/create",
            json={"public_key": "z6MkTestKey", "path": "users/alice"},
        )
        assert resp.status_code == 503

    def test_rejects_unauthenticated_request_with_401(self, client):
        test_client, docs_dir = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"public_key": "z6MkTestKey", "path": "users/alice"},
        )
        assert resp.status_code == 401
        assert not (docs_dir / "users" / "alice" / "did.json").exists()

    def test_rejects_invalid_bearer_token_with_401(self, client):
        test_client, _ = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"public_key": "z6MkTestKey", "path": "users/alice"},
            headers=_auth_headers("wrong-token"),
        )
        assert resp.status_code == 401

    def test_accepts_x_api_key_header(self, client):
        test_client, docs_dir = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkApiKey", "path": "users/carol"},
            headers={"X-API-Key": TEST_ADMIN_TOKEN},
        )
        assert resp.status_code == 200
        assert (docs_dir / "users" / "carol" / "did.json").is_file()


class TestValidDidHostingAndResolution:
    def test_create_and_serve_root_well_known_did(self, client):
        test_client, docs_dir = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkRootKey"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["did"] == "did:web:example.com"
        assert payload["url"] == "https://example.com/.well-known/did.json"
        assert (docs_dir / ".well-known" / "did.json").is_file()

        get_resp = test_client.get("/.well-known/did.json")
        assert get_resp.status_code == 200
        assert get_resp.get_json()["id"] == "did:web:example.com"

    def test_create_and_serve_nested_slash_path(self, client):
        test_client, docs_dir = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkAlice", "path": "users/alice"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["did"] == "did:web:example.com:users:alice"
        assert payload["url"] == "https://example.com/users/alice/did.json"
        assert (docs_dir / "users" / "alice" / "did.json").is_file()

        get_resp = test_client.get("/users/alice/did.json")
        assert get_resp.status_code == 200
        assert get_resp.get_json()["id"] == "did:web:example.com:users:alice"

    def test_create_and_serve_colon_delimited_did_web_path(self, client):
        test_client, docs_dir = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkBob", "path": "users:bob"},
            headers=_auth_headers(),
        )
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["did"] == "did:web:example.com:users:bob"
        assert payload["url"] == "https://example.com/users/bob/did.json"
        assert (docs_dir / "users" / "bob" / "did.json").is_file()

        get_resp = test_client.get("/users/bob/did.json")
        assert get_resp.status_code == 200
        assert get_resp.get_json()["id"] == "did:web:example.com:users:bob"


class TestPathConfinement:
    @pytest.mark.parametrize(
        "malicious_path",
        [
            "/tmp/canary",
            "../canary",
            "users/../../canary",
            "users/../canary",
            "..\\canary",
            "users\\alice",
            "users//alice",
            "users/alice/",
            "",
            ".",
            "..",
            ".well-known",
            "users/.hidden",
            "users\x00alice",
            "users/%2e%2e/canary",
            "users/alice;rm",
            ":users:alice",
            "users::alice",
            "users:..:canary",
        ],
    )
    def test_create_rejects_traversal_and_malformed_paths(self, client, tmp_path, malicious_path):
        test_client, _ = client
        canary_dir = tmp_path / "canary"

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkBad", "path": malicious_path},
            headers=_auth_headers(),
        )
        assert resp.status_code == 400
        assert not (canary_dir / "did.json").exists()

    @pytest.mark.parametrize(
        "raw_url",
        [
            "/%2e%2e/canary/did.json",
            "/users/%2e%2e/%2e%2e/canary/did.json",
            "/users//alice/did.json",
            "/.well-known/../canary/did.json",
            "/users%5calice/did.json",
            "/users:alice/did.json",
        ],
    )
    def test_serve_did_path_rejects_traversal_and_encoded_segments(self, client, tmp_path, raw_url):
        test_client, _ = client
        outside_canary = tmp_path / "canary"
        outside_canary.mkdir(exist_ok=True)
        (outside_canary / "did.json").write_text(
            json.dumps({"secret": "outside"}), encoding="utf-8"
        )

        resp = test_client.get(raw_url)
        assert resp.status_code == 400
        assert b"outside" not in resp.data

    def test_serve_did_path_rejects_absolute_path_argument(self, client, tmp_path):
        _, _ = client
        outside_canary = tmp_path / "canary"
        outside_canary.mkdir(exist_ok=True)
        (outside_canary / "did.json").write_text(
            json.dumps({"secret": "outside"}), encoding="utf-8"
        )

        with server.app.test_request_context():
            resp, status = server.serve_did_path(str(outside_canary))
            assert status == 400
            assert b"outside" not in resp.data

    def test_symlink_directory_escape_blocked_on_read_and_write(self, client, tmp_path):
        test_client, docs_dir = client
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "did.json"
        outside_file.write_text(json.dumps({"secret": "leaked"}), encoding="utf-8")

        escape_link = docs_dir / "escape"
        escape_link.symlink_to(outside_dir)

        read_resp = test_client.get("/escape/did.json")
        assert read_resp.status_code == 400
        assert b"leaked" not in read_resp.data

        write_resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkEvil", "path": "escape"},
            headers=_auth_headers(),
        )
        assert write_resp.status_code == 400
        assert json.loads(outside_file.read_text(encoding="utf-8")) == {"secret": "leaked"}

    def test_symlink_file_escape_blocked_on_read_and_write(self, client, tmp_path):
        test_client, docs_dir = client
        outside_file = tmp_path / "outside_secret.json"
        outside_file.write_text(json.dumps({"secret": "file-leaked"}), encoding="utf-8")

        user_dir = docs_dir / "users" / "mallory"
        user_dir.mkdir(parents=True)
        (user_dir / "did.json").symlink_to(outside_file)

        read_resp = test_client.get("/users/mallory/did.json")
        assert read_resp.status_code == 400
        assert b"file-leaked" not in read_resp.data

        write_resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkEvil", "path": "users/mallory"},
            headers=_auth_headers(),
        )
        assert write_resp.status_code == 400
        assert json.loads(outside_file.read_text(encoding="utf-8")) == {"secret": "file-leaked"}

    def test_host_did_direct_call_raises_value_error_on_traversal(self, client):
        _, _ = client
        doc = server.DIDWebManager.create_did_document("did:web:example.com", "z6MkTest")

        for bad_path in ["/tmp/canary", "../canary", "a/../../canary", "a\\b", ".well-known"]:
            with pytest.raises(ValueError):
                server.DIDWebManager.host_did("example.com", doc, bad_path)


class TestCorsAllowlist:
    def test_parse_cors_origins_rejects_wildcards_and_malformed_entries(self):
        assert server._parse_cors_origins(None) == ()
        assert server._parse_cors_origins("") == ()
        assert server._parse_cors_origins(
            "*, https://*.example.com, example.com, ftp://example.com, "
            "https://example.com/, https://example.com/path, https://example.com?q=1, "
            "https://example.com#h, https://user:pass@example.com, "
            "https://example.com:bad, https://trusted.example, http://localhost:3000"
        ) == ("https://trusted.example", "http://localhost:3000")

    def test_api_routes_deny_cors_by_default_when_allowlist_unset(self, client):
        test_client, _ = client

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkCorsDefault"},
            headers={**_auth_headers(), "Origin": "https://untrusted.example"},
        )
        assert resp.status_code == 200
        assert resp.headers.get("Access-Control-Allow-Origin") is None

        preflight = test_client.options(
            "/api/did/web/create",
            headers={
                "Origin": "https://untrusted.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.headers.get("Access-Control-Allow-Origin") is None

    def test_api_routes_reject_wildcard_and_untrusted_origins(self, client, monkeypatch):
        test_client, _ = client
        monkeypatch.setenv("DID_CORS_ORIGINS", "*, https://*.example, untrusted.example")

        resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkCorsWildcard"},
            headers={**_auth_headers(), "Origin": "https://untrusted.example"},
        )
        assert resp.status_code == 200
        assert resp.headers.get("Access-Control-Allow-Origin") is None

    def test_api_routes_allow_explicit_allowlisted_origin_only(self, client, monkeypatch):
        test_client, _ = client
        monkeypatch.setenv("DID_CORS_ORIGINS", "*, https://trusted.example, http://localhost:3000")

        allowed_resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkCorsAllowed"},
            headers={**_auth_headers(), "Origin": "https://trusted.example"},
        )
        assert allowed_resp.status_code == 200
        assert allowed_resp.headers.get("Access-Control-Allow-Origin") == "https://trusted.example"
        assert "Origin" in (allowed_resp.headers.get("Vary") or "")

        preflight = test_client.options(
            "/api/did/web/create",
            headers={
                "Origin": "https://trusted.example",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert preflight.headers.get("Access-Control-Allow-Origin") == "https://trusted.example"
        assert "Origin" in (preflight.headers.get("Vary") or "")

        untrusted_resp = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkCorsBlocked"},
            headers={**_auth_headers(), "Origin": "https://evil.example"},
        )
        assert untrusted_resp.status_code == 200
        assert untrusted_resp.headers.get("Access-Control-Allow-Origin") is None

    def test_public_did_documents_allow_readonly_cross_origin_get(self, client):
        test_client, _ = client

        create_root = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkPublicRoot"},
            headers=_auth_headers(),
        )
        assert create_root.status_code == 200

        create_nested = test_client.post(
            "/api/did/web/create",
            json={"domain": "example.com", "public_key": "z6MkPublicNested", "path": "users/alice"},
            headers=_auth_headers(),
        )
        assert create_nested.status_code == 200

        for path in ("/.well-known/did.json", "/users/alice/did.json"):
            resp = test_client.get(path, headers={"Origin": "https://resolver.example"})
            assert resp.status_code == 200
            assert resp.headers.get("Access-Control-Allow-Origin") == "*"

        # Ensure /api/.../did.json does not match the public DID wildcard CORS rule
        api_did_resp = test_client.get(
            "/api/did/web/resolve/example.com/did.json",
            headers={"Origin": "https://evil.example"},
        )
        assert api_did_resp.headers.get("Access-Control-Allow-Origin") is None
