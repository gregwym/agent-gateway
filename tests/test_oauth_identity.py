"""Identity diagnostics use synthetic grants and intercepted HTTP only."""
import copy
import hashlib
import json
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx2
import pytest

from agent_gateway import oauth_identity
from agent_gateway.catalog_sync import bundled_manifest, sync_catalog
from agent_gateway.config import load_config
from agent_gateway.lock import Lock
from agent_gateway.oauth import GOOGLE_ISSUER, OAuthVault
from agent_gateway.policy import Policy
from helpers import TOKEN_A, write_config
from passkey_helpers import approval_config
from test_admin import change, rpc, setup, web_gateway
from test_admin_remote import Remote, apply, consent_complete
from test_gateway_diagnostics import INSPECT, call, grant, payload

pytestmark = pytest.mark.anyio
URL = "https://docsmcp.googleapis.com/mcp/v1"
SCOPE = "https://www.googleapis.com/auth/drive.file"
USER = "synthetic-permission-id"
CLIENT = "synthetic-client-id"
ACCESS, REFRESH, SECRET = "synthetic-access-token", "synthetic-refresh-token", "synthetic-client-secret"


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def identity_http(monkeypatch, handler):
    requests, options = [], []

    async def handle(request):
        requests.append(request)
        return await handler(request)

    def client(**kwargs):
        options.append(kwargs)
        return httpx2.AsyncClient(transport=httpx2.MockTransport(handle), **kwargs)

    monkeypatch.setattr(oauth_identity, "httpx2", SimpleNamespace(AsyncClient=client, TimeoutException=httpx2.TimeoutException))
    return requests, options


class Body(httpx2.AsyncByteStream):
    def __init__(self, *chunks, delay=0):
        self.chunks, self.delay, self.closed = chunks, delay, False

    async def __aiter__(self):
        for chunk in self.chunks:
            if self.delay:
                await anyio.sleep(self.delay)
            yield chunk

    async def aclose(self):
        self.closed = True


@pytest.fixture
def saved_grant(tmp_path):
    raw = approval_config()
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    vault = OAuthVault(load_config(write_config(tmp_path, raw)), clients=lambda: {
        "system-google": {"issuer": GOOGLE_ISSUER, "client_id": CLIENT, "client_secret": SECRET,
                          "auth_method": "client_secret_post"}})
    ref = vault.create(URL, "https://gateway.example.test/callback", {"oauth_client": "system-google", "scope": SCOPE})
    record = vault.records[ref]
    record.update(tokens={"access_token": ACCESS, "refresh_token": REFRESH, "token_type": "Bearer", "scope": SCOPE},
                  expires=time.time() + 3600)
    vault.activate({ref})
    conn = SimpleNamespace(id="kurisu-docs", transport="http", url=URL, oauth_ref=ref)
    return vault, conn, record


@pytest.mark.parametrize("product", ["docs", "sheets", "drive"])
async def test_exact_request_fingerprints_and_no_state_change(saved_grant, monkeypatch, caplog, product):
    vault, conn, record = saved_grant
    conn.id, conn.url = f"kurisu-{product}", f"https://{product}mcp.googleapis.com/mcp/v1"
    record["url"] = conn.url
    before, disk = copy.deepcopy(record), vault.file._path.read_bytes()

    async def reply(request):
        assert request.method == "GET"
        assert str(request.url) == "https://www.googleapis.com/drive/v3/about?fields=user(permissionId)"
        assert request.headers["Authorization"] == "Bearer " + ACCESS
        assert request.headers["Accept-Encoding"] == "identity"
        assert not request.content
        return httpx2.Response(200, stream=Body(json.dumps({"user": {"permissionId": USER, "emailAddress": "private@example.test"},
                                                          "ignored": ACCESS}).encode()))

    requests, options = identity_http(monkeypatch, reply)
    data = await oauth_identity.probe(vault, conn)
    assert data == {"connection": conn.id, "issuer": GOOGLE_ISSUER, "requested_scope": SCOPE,
                    "granted_scope": SCOPE, "system_client": "system-google", "client_id_sha256": digest(CLIENT),
                    "user_permission_id_sha256": digest(USER), "status": "ok"}
    assert len(requests) == 1 and options == [{"trust_env": False, "follow_redirects": False, "timeout": 10}]
    assert record == before and vault.file._path.read_bytes() == disk
    assert not any(v in json.dumps(data) + caplog.text for v in (USER, CLIENT, ACCESS, REFRESH, SECRET, "private@example.test"))


@pytest.mark.parametrize("change,status", [
    ({"expires": 0}, "token_expired"), ({"expires": None}, "token_expiry_unknown"),
    ({"error": ACCESS}, "oauth_error"), ({"tokens": {}}, "token_unavailable"),
    ({"tokens": {"access_token": ACCESS, "token_type": "Other"}}, "token_unavailable"),
])
async def test_unusable_grants_never_refresh_or_request(saved_grant, monkeypatch, change, status):
    vault, conn, record = saved_grant
    record.update(change)
    before, disk = copy.deepcopy(record), vault.file._path.read_bytes()

    async def unexpected(_):
        pytest.fail("An unusable grant must not request or refresh anything")

    requests, _ = identity_http(monkeypatch, unexpected)
    data = await oauth_identity.probe(vault, conn)
    assert data["status"] == status and data["user_permission_id_sha256"] == "unknown"
    assert not requests and record == before and vault.file._path.read_bytes() == disk


@pytest.mark.parametrize("target,changed", [
    ("connection", {"id": "other-google"}), ("connection", {"url": "https://docsmcp.googleapis.com.evil.test/mcp/v1"}),
    ("connection", {"url": "https://sheetsmcp.googleapis.com/mcp/v1"}), ("connection", {"transport": "stdio"}),
    ("record", {"url": "https://example.test/mcp"}), ("record", {"issuer": "https://example.test"}),
])
async def test_nonapproved_bindings_are_rejected_without_network(saved_grant, monkeypatch, target, changed):
    vault, conn, record = saved_grant
    if target == "connection":
        conn.__dict__.update(changed)
    else:
        record.update(changed)

    async def unexpected(_):
        pytest.fail("A nonapproved binding must never make a request")

    requests, _ = identity_http(monkeypatch, unexpected)
    with pytest.raises(ValueError):
        await oauth_identity.probe(vault, conn)
    assert not requests


async def test_missing_evidence_is_unknown(saved_grant, monkeypatch):
    vault, conn, record = saved_grant
    record.pop("system_client")
    record.pop("requested_scope")
    record["tokens"].pop("scope")

    async def reply(_):
        return httpx2.Response(200, stream=Body(b'{"user":{"permissionId":"synthetic-permission-id"}}'))

    identity_http(monkeypatch, reply)
    data = await oauth_identity.probe(vault, conn)
    assert all(data[k] == "unknown" for k in ("system_client", "requested_scope", "granted_scope", "client_id_sha256"))
    assert data["user_permission_id_sha256"] == digest(USER)
    vault.records.clear()
    assert (await oauth_identity.probe(vault, conn))["status"] == "oauth_unavailable"


async def test_client_evidence_uses_effective_binding_without_other_client_fields(saved_grant, monkeypatch):
    vault, conn, record = saved_grant
    record.pop("metadata")
    vault.clients = lambda: {"system-google": {"issuer": GOOGLE_ISSUER}}

    async def reply(_):
        return httpx2.Response(200, stream=Body(b'{"user":{"permissionId":"synthetic-permission-id"}}'))

    requests, _ = identity_http(monkeypatch, reply)
    data = await oauth_identity.probe(vault, conn)
    assert data["status"] == "ok" and data["client_id_sha256"] == "unknown"
    vault.clients = lambda: {"system-google": {"issuer": GOOGLE_ISSUER, "client_id": "current-client"}}
    assert (await oauth_identity.probe(vault, conn))["client_id_sha256"] == digest("current-client")
    for clients in ({}, {"system-google": {"issuer": "https://example.test", "client_id": CLIENT}}):
        vault.clients = lambda: clients
        assert (await oauth_identity.probe(vault, conn))["status"] == "client_unavailable"
    assert len(requests) == 2
    record.pop("system_client")
    record["client"] = {"client_id": "registered-client"}
    assert (await oauth_identity.probe(vault, conn))["client_id_sha256"] == digest("registered-client")


@pytest.mark.parametrize("mode,status", [
    ("rejected", "rejected"), ("unauthorized", "rejected"), ("redirect", "redirect"), ("server", "http_error"),
    ("large", "response_too_large"), ("encoded", "invalid_response"), ("json", "invalid_response"),
    ("missing", "invalid_response"), ("list", "invalid_response"), ("user-list", "invalid_response"),
    ("read-timeout", "timeout"), ("deadline", "timeout"), ("network", "network_error"),
])
async def test_failure_is_bounded_redacted_and_read_only(saved_grant, monkeypatch, caplog, mode, status):
    vault, conn, record = saved_grant
    before, disk = copy.deepcopy(record), vault.file._path.read_bytes()
    body = Body(ACCESS.encode())

    async def reply(request):
        nonlocal body
        if mode == "read-timeout":
            raise httpx2.ReadTimeout(ACCESS + USER, request=request)
        if mode == "network":
            raise httpx2.ConnectError(SECRET + USER, request=request)
        if mode == "deadline":
            body = Body(b"{}", delay=30)
        elif mode == "large":
            body = Body(b"x" * 65536, ACCESS.encode())
        elif mode in ("missing", "list", "user-list"):
            body = Body({"missing": b"{}", "list": b"[]", "user-list": b'{"user":[]}'}[mode])
        code = {"rejected": 403, "unauthorized": 401, "redirect": 302, "server": 500}.get(mode, 200)
        headers = {"Location": "https://example.test/" + USER} if mode == "redirect" else {}
        if mode == "encoded":
            headers["Content-Encoding"] = "gzip"
        return httpx2.Response(code, headers=headers, stream=body)

    requests, _ = identity_http(monkeypatch, reply)
    started = time.monotonic()
    data = await oauth_identity.probe(vault, conn)
    assert time.monotonic() - started < 12
    assert data["status"] == status and data["user_permission_id_sha256"] == "unknown"
    assert len(requests) == 1 and record == before and vault.file._path.read_bytes() == disk
    if mode not in ("read-timeout", "network"):
        assert body.closed
    assert not any(v in json.dumps(data) + caplog.text for v in (USER, ACCESS, REFRESH, SECRET))


async def test_real_inspect_entry_preserves_permissions_default_and_catalog(tmp_path, monkeypatch):
    remote = Remote(monkeypatch, url=URL)
    remote.issuer, remote.grant_scope = GOOGLE_ISSUER, SCOPE
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        start = await change(http, "oauth/mcp/start", kind="remote", id="kurisu-docs", owner="person_a",
                             settings={"url": URL, "auth": "oauth", "service": "remote-mcp", "scope": SCOPE})
        assert start.status_code == 200, start.text
        remote.query = parse_qs(urlsplit(start.json()["url"]).query)
        assert (await apply(http, await consent_complete(http, remote))).status_code == 200
        token = await grant(http)
        current = gw.app.state.runtime.gateway
        await current.upstreams["kurisu-docs"]._settled.wait()
        vault = current.oauth
        before, disk = copy.deepcopy(vault.records), vault.file._path.read_bytes()
        upstream_before = len(remote.requests)

        async def reply(_):
            return httpx2.Response(200, stream=Body(b'{"user":{"permissionId":"synthetic-permission-id"}}'))

        requests, _ = identity_http(monkeypatch, reply)
        assert (await call(origin, TOKEN_A, connection="kurisu-docs", probe_oauth_identity=True))["error"]["message"] == "Unknown tool"
        for args in ({}, {"connection": "kurisu-docs"}, {"connection": "kurisu-docs", "probe_oauth_identity": False}):
            assert "connections" in payload(await call(origin, token, **args))
        for args in ({"probe_oauth_identity": True}, {"connection": "notes-a", "probe_oauth_identity": True},
                     {"connection": "missing", "probe_oauth_identity": True},
                     {"connection": "kurisu-docs", "probe_oauth_identity": True, "url": URL},
                     {"connection": "kurisu-docs", "probe_oauth_identity": True, "file_id": "synthetic-file"}):
            assert (await call(origin, token, **args))["result"]["isError"]
        assert not requests
        data = payload(await call(origin, token, connection="kurisu-docs", probe_oauth_identity=True))
        assert set(data) == {"oauth_identity"} and data["oauth_identity"]["user_permission_id_sha256"] == digest(USER)
        assert len(requests) == 1 and len(remote.requests) == upstream_before
        assert vault.records == before and vault.file._path.read_bytes() == disk
        assert not any(v in json.dumps(data) + gw.audit_text() for v in (USER, remote.access, remote.refresh, "private-client-secret"))

        # Simulate the installed old inspect definition at the same persisted grants.
        conn = current.cfg.connection("gateway_diagnostics")
        manifest = bundled_manifest(conn)
        old = copy.deepcopy(manifest["inspect"]["definition"])
        old["inputSchema"]["properties"].pop("probe_oauth_identity")
        old["inputSchema"].pop("allOf")
        lock = Lock(copy.deepcopy(current.lock.entries))
        lock.put(conn.id, old)
        cfg, updated, _, reports = sync_catalog(current.cfg, lock)
        assert INSPECT in reports[conn.id]["updated"]
        assert cfg.policy == current.cfg.policy and cfg.clients == current.cfg.clients
        assert cfg.connections == current.cfg.connections
        assert updated.get(conn.id, "inspect")["definition"] == manifest["inspect"]["definition"]
        for client in cfg.clients:
            for tool in conn.tools:
                assert Policy(cfg).effect(client.subject, tool.name, client.id) == current.policy.effect(client.subject, tool.name, client.id)
        assert (await rpc(origin, TOKEN_A)).json()["result"]["tools"]
