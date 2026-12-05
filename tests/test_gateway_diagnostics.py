"""Diagnostics through the real MCP, administration and approval HTTP entrances."""
import json
import secrets
import sys
import threading
import time
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

import anyio
import httpx2
import pytest

from agent_gateway.approval import ApprovalRequest
from helpers import SECRETS, TOKEN_A, prepare
from passkey_helpers import Authenticator, approval_config
from service_helpers import free_port
from test_admin import change, rpc, setup, web_gateway
from test_admin_remote import ISSUER, URL, Remote, apply, consent_complete
from test_smtp_probe import greeting_server

pytestmark = pytest.mark.anyio
CONNECTION = "gateway_diagnostics"
INSPECT, AUDIT = "gateway_diagnostics_inspect", "gateway_diagnostics_audit"


async def call(origin, token, name=INSPECT, **args):
    return (await rpc(origin, token, "tools/call", {"name": name, "arguments": args})).json()


def payload(reply):
    assert not reply["result"].get("isError"), reply
    return json.loads(reply["result"]["content"][0]["text"])


async def grant(http):
    reply = await change(http, "clients/create", id="last-order-diagnostics", household="household")
    assert reply.status_code == 200, reply.text
    token = reply.json()["token"]
    assert (await change(http, "permissions/connection", client="last-order-diagnostics",
                         connection=CONNECTION, access="read")).status_code == 200
    return token


async def test_opt_in_smtp_probe_uses_saved_target_existing_grant_and_native_environment(tmp_path, monkeypatch):
    from agent_gateway.connectors import _smtp_probe
    with greeting_server() as (smtp_port, received):
        gateway_port = free_port()
        raw = approval_config(origin=f"http://localhost:{gateway_port}")
        raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
        raw["connections"].append({"id": "smtp-sample", "service": "imap-mail", "account": "synthetic",
            "owner": "person_a", "transport": "stdio", "command": [sys.executable, "-m", "agent_gateway.connectors.imap_mail"],
            "env": {"IMAP_HOST": "127.0.0.1", "IMAP_PORT": "1", "IMAP_USERNAME": "fake@example.test",
                    "SMTP_HOST": "127.0.0.1", "SMTP_PORT": str(smtp_port), "SMTP_SECURITY": "starttls"},
            "secret_env": {"IMAP_PASSWORD": "mail_password"}, "tools": []})
        path = await prepare(tmp_path, raw, secrets={**SECRETS, "mail_password": "synthetic-mail-password"})
        async with web_gateway(tmp_path, path=path, port=gateway_port) as (gw, http, origin, _):
            await setup(http, origin, path)
            args = {"connection": "smtp-sample", "smtp_network": True}
            assert (await call(origin, TOKEN_A, **args))["error"]["message"] == "Unknown tool"
            token = await grant(http)
            disk = (tmp_path / "admin.enc").read_bytes()
            normal = payload(await call(origin, token, connection="smtp-sample"))
            assert "smtp_network" not in normal and received == []
            for invalid in ({"smtp_network": True}, {**args, "host": "arbitrary.test"},
                            {**args, "command": ["anything"]}):
                assert (await call(origin, token, **invalid))["result"]["isError"]
            data = payload(await call(origin, token, **args))["smtp_network"]
            assert data["complete"] and data["execution"] == "gateway"
            row = next(r for r in data["events"] if r["event"] == "candidate")
            assert row["greeting"] == "ok" and row["reply_code"] == 220 and received == [b""]
            assert "INJECTED-BANNER" not in json.dumps(data) and "synthetic-mail-password" not in json.dumps(data)

            def forbidden(*args):
                raise AssertionError("A rejected target must not launch a network worker")
            monkeypatch.setattr(_smtp_probe, "run", forbidden)
            current = gw.app.state.runtime.gateway
            saved = current.cfg
            conn = saved.connection("smtp-sample")
            changed = conn.model_copy(update={"socket": "/tmp/synthetic-sidecar.sock"})
            current.cfg = saved.model_copy(update={"connections": [changed if c.id == conn.id else c for c in saved.connections]})
            assert payload(await call(origin, token, **args))["smtp_network"]["status"] == "unsupported_execution"
            changed = conn.model_copy(update={"secret_env": {**conn.secret_env, "SMTP_HOST": "mail_password"}})
            current.cfg = saved.model_copy(update={"connections": [changed if c.id == conn.id else c for c in saved.connections]})
            assert payload(await call(origin, token, **args))["smtp_network"]["status"] == "target_requires_secret"
            current.cfg = saved
            assert payload(await call(origin, token, connection="notes-a", smtp_network=True))["smtp_network"]["status"] == "unsupported_execution"

            started, release, calls, first = threading.Event(), threading.Event(), [], []
            def held(target):
                calls.append(target)
                started.set()
                assert release.wait(5)
                return {"status": "finished", "complete": True}
            monkeypatch.setattr(_smtp_probe, "run", held)
            async def first_probe():
                first.append(await call(origin, token, **args))
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(first_probe)
                try:
                    assert await anyio.to_thread.run_sync(started.wait, 3)
                    assert payload(await call(origin, token, **args))["smtp_network"]["status"] == "busy"
                finally:
                    release.set()
            assert len(calls) == 1 and payload(first[0])["smtp_network"]["complete"]
            assert (tmp_path / "admin.enc").read_bytes() == disk
            assert any(r["event"] == "tool_call" and r.get("client") == "last-order-diagnostics" for r in gw.audit())


async def test_diagnostic_identity_only_reads_and_never_becomes_group_approver(tmp_path):
    port = free_port()
    raw = approval_config(origin=f"http://localhost:{port}")
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    for conn in raw["connections"]:
        conn["approver"] = "household"
    path = await prepare(tmp_path, raw)
    async with web_gateway(tmp_path, port=port, path=path) as (gw, http, origin, _):
        await setup(http, origin, path)
        assert (await call(origin, TOKEN_A))["error"]["message"] == "Unknown tool"
        token = await grant(http)
        visible = (await rpc(origin, token)).json()["result"]["tools"]
        assert {t["name"] for t in visible} == {INSPECT, AUDIT, "gateway_call_tool"}
        assert all(t["annotations"]["readOnlyHint"] for t in visible if t["name"] != "gateway_call_tool")
        reply = await call(origin, token)
        data = payload(reply)
        people = {m["id"]: m["passkey_count"] for m in data["members"]}
        assert people == {"person_a": 1, "person_b": 0}
        samples = [c for c in data["connections"] if c["id"].startswith("notes-")]
        assert len(samples) == 3
        for conn in samples:
            assert conn["approver"] == "household"
            assert conn["effective_approvers"] == ["person_a", "person_b"]
            assert conn["approvers_enrolled"] == ["person_a"]
            assert conn["access"]["last-order-diagnostics"] == "none"
        diag = next(c for c in data["connections"] if c["id"] == CONNECTION)
        assert diag["access"]["last-order-diagnostics"] == "read"
        permissions = diag["tools"][0]["permissions"]
        assert permissions["last-order-diagnostics"] == {
            "effect": "allow", "sources": [{"identity": "client", "effect": "allow"}], "default_deny": False}
        assert permissions["agent-a"] == {"effect": "deny", "sources": [], "default_deny": True}
        assert all("input_schema" not in t for c in data["connections"] for t in c["tools"])
        narrow = payload(await call(origin, token, connection="notes-a", client="agent-a", tool="a_family_notes"))
        tool = narrow["connections"][0]["tools"][0]
        assert tool["fixed_parameters"] == {"folder": True}
        assert "folder" not in tool["input_schema"]["properties"]
        assert "family" not in json.dumps(tool["input_schema"])
        assert list(tool["permissions"]) == ["agent-a"]
        assert tool["permissions"]["agent-a"]["effect"] == "deny"
        limited = payload(await call(origin, token, connection="notes-house", tool="house_list_notes"))
        assert "enum" not in limited["connections"][0]["tools"][0]["input_schema"]["properties"]["folder"]
        for args in ({"client": "missing"}, {"connection": "missing"}, {"tool": "a_list_notes"},
                     {"connection": "notes-a", "tool": "missing"}, {"path": "/etc/passwd"}):
            assert (await call(origin, token, **args))["result"]["isError"]
        before = (tmp_path / "admin.enc").read_bytes()
        for tool in ("gateway_config_read", "gateway_config_provision", "a_list_notes", "a_add_note"):
            assert (await call(origin, token, tool))["error"]["message"] == "Unknown tool"
        async with httpx2.AsyncClient(base_url=origin, headers={"Origin": origin, "Authorization": "Bearer " + token},
                                     trust_env=False) as agent:
            assert (await agent.get("/admin/api/state")).status_code == 401
            assert (await agent.post("/admin/api/members/add", json={"id": "forged"})).status_code == 401
            denied = await agent.post("/approvals/api/finish", json={"ceremony_id": "forged", "response": token})
            assert denied.status_code == 403
        assert (tmp_path / "admin.enc").read_bytes() == before
        for mode in ("read_write", "read_write_direct"):
            assert (await change(http, "permissions/connection", client="last-order-diagnostics",
                                 connection=CONNECTION, access=mode)).status_code == 400
        for operation in ("connections/test", "connections/remove", "connections/rename", "connections/save"):
            assert (await change(http, operation, id=CONNECTION, name="changed")).status_code == 400
        encoded = json.dumps(reply)
        current = gw.app.state.runtime.gateway
        forbidden = [token, *(c.token_sha256 for c in current.cfg.clients), *SECRETS.values()]
        assert all(value not in encoded for value in forbidden)
        assert all(key not in encoded for key in ('"fingerprint"', '"token_sha256"', '"approval_url"', '"cookie"'))
        assert any(r["event"] == "tool_call" and r.get("client") == "last-order-diagnostics" for r in gw.audit())
        assert (await change(http, "permissions/connection", client="last-order-diagnostics",
                             connection=CONNECTION, access="none")).status_code == 200
        assert (await call(origin, token))["error"]["message"] == "Unknown tool"


async def test_pending_metadata_counts_without_sweeping_or_returning_request_material(tmp_path):
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        token = await grant(http)
        approver = gw.app.state.runtime.gateway.approver
        now = int(time.time())
        with approver._db() as db:
            for i in range(6):
                request = ApprovalRequest(principal="person_a", client_id="agent-a", tool="a_add_note",
                    connection="notes-a", service="notes", account="person_a", upstream_tool="add_note",
                    arguments_sha256="synthetic-private-digest", arguments={"text": "synthetic-private-body"},
                    owner="person_a", approvers=("person_a",), client_token_sha256="synthetic-private-token")
                approver._insert_request(db, f"synthetic-private-id-{i}", request, now - 20,
                                         now + 300 if i < 5 else now - 1)
        with approver._db(write=False) as db:
            before = [tuple(row) for row in db.execute("SELECT * FROM requests")]
        data = payload(await call(origin, token, client="agent-a", connection="notes-a"))
        client = data["clients"][0]
        assert client["pending_count"] == client["pending_limit"] == 5
        assert len(client["pending"]) == 5
        assert all(row == {"client": "agent-a", "connection": "notes-a", "tool": "a_add_note",
                           "status": "pending", "created": now - 20, "expires": now + 300} for row in client["pending"])
        with approver._db(write=False) as db:
            assert [tuple(row) for row in db.execute("SELECT * FROM requests")] == before
        assert "synthetic-private" not in json.dumps(data)
        async with httpx2.AsyncClient(base_url=origin, headers={"Origin": origin, "Authorization": "Bearer " + token},
                                     trust_env=False) as agent:
            ceremony = await agent.post("/approvals/api/begin", json={"action": "approve", "target": "synthetic-private-id-0"})
            assert ceremony.status_code == 200, ceremony.text
            challenge = ceremony.json()
            response = Authenticator().response(challenge, origin=origin)
            denied = await agent.post("/approvals/api/finish", json={"ceremony_id": challenge["ceremony_id"], "response": response})
            assert denied.status_code == 403
        with approver._db(write=False) as db:
            assert db.execute("SELECT status FROM requests WHERE id='synthetic-private-id-0'").fetchone()[0] == "pending"


async def test_oauth_status_and_bounded_audit_are_read_only(tmp_path, monkeypatch):
    upstream = Remote(monkeypatch)
    async with web_gateway(tmp_path) as (gw, http, origin, path):
        await setup(http, origin, path)
        start = await change(http, "oauth/mcp/start", kind="remote", id="authorized", owner="person_a",
                             settings={"url": URL, "auth": "oauth", "service": "remote-mcp"})
        assert start.status_code == 200, start.text
        upstream.query = parse_qs(urlsplit(start.json()["url"]).query)
        assert (await apply(http, await consent_complete(http, upstream))).status_code == 200
        token = await grant(http)
        remote = gw.app.state.runtime.gateway.upstreams["authorized"]
        with anyio.fail_after(10):
            await remote._settled.wait()
        assert remote._client is not None
        calls_before, requests_before = len(upstream.calls), len(upstream.requests)
        vault = gw.app.state.admin.oauth
        encrypted_before = vault.file._path.read_bytes()
        data = payload(await call(origin, token, connection="authorized"))
        oauth = data["connections"][0]["oauth"]
        assert oauth["issuer"] == ISSUER and oauth["refreshable"] is True
        assert oauth["scope"] == upstream.grant_scope and oauth["expires"] > time.time()
        assert oauth["last_refresh_attempt"] is None and oauth["last_refresh_result"] is None
        assert all(secret not in json.dumps(data) for secret in (upstream.access, upstream.refresh, "private-client-secret"))
        assert vault.file._path.read_bytes() == encrypted_before
        assert len(upstream.calls) == calls_before and len(upstream.requests) == requests_before
        ref = gw.app.state.runtime.gateway.cfg.connection("authorized").oauth_ref
        saved = vault.records.pop(ref)
        missing = payload(await call(origin, token, connection="authorized"))["connections"][0]["oauth"]
        assert missing["reference"] == ref and missing["error"] == "oauth_reauthorization_required"
        vault.records[ref] = saved
        audit = gw.cfg.audit.path
        common = {"event": "tool_call", "connection": "notes-a", "tool": "a_list_notes", "client": "agent-a"}
        audit.write_text("".join(json.dumps(common | {"ts": f"2026-12-01T12:{i:02d}:00+00:00",
                         "decision": "deny", "reason": "policy_deny", "arguments": "synthetic-private-body"}) + "\n"
                         for i in range(2)), encoding="utf-8")
        before = audit.read_bytes()
        data = payload(await call(origin, token, AUDIT, client="agent-a", connection="notes-a", result="deny"))
        assert len(data["items"]) == 2 and data["truncated"] is False
        assert data["returned_start"] == "2026-12-01T12:00:00.000+00:00"
        assert data["returned_end"] == "2026-12-01T12:01:00.000+00:00"
        assert "synthetic-private" not in json.dumps(data)
        assert audit.read_bytes().startswith(before)
        assert payload(await call(origin, token, AUDIT, client="no-match")) == {
            "items": [], "truncated": False, "returned_start": None, "returned_end": None}
        for args in ({"path": "/etc/passwd"}, {"result": "secret"}, {"limit": 1000}):
            assert (await call(origin, token, AUDIT, **args))["result"]["isError"]
        audit.write_text("".join(json.dumps(common | {"ts": "2026-12-01T12:00:00+00:00", "decision": "deny"}) + "\n"
                                 for _ in range(201)), encoding="utf-8")
        data = payload(await call(origin, token, AUDIT, client="agent-a"))
        assert len(data["items"]) == 200 and data["truncated"] is True


async def test_diagnostics_discovery_and_broker_use_current_configuration(tmp_path):
    port = free_port()
    raw = approval_config(origin=f"http://localhost:{port}")
    raw["admin"] = {"owner": "person_a", "state": "admin.enc"}
    raw["server"]["tool_discovery"] = "search"
    path = await prepare(tmp_path, raw)
    async with web_gateway(tmp_path, port=port, path=path) as (gw, http, origin, _):
        await setup(http, origin, path)
        token = await grant(http)
        assert {t["name"] for t in (await rpc(origin, token)).json()["result"]["tools"]} == {
            "gateway_search_connections", "gateway_search_tools", "gateway_call_tool"}
        connections = payload(await call(origin, token, "gateway_search_connections"))
        assert [c["connection"] for c in connections["connections"]] == [CONNECTION]
        tools = payload(await call(origin, token, "gateway_search_tools", connection=CONNECTION))
        assert {t["name"] for t in tools["tools"]} == {INSPECT, AUDIT}
        store = gw.app.state.runtime.gateway.approver
        now = int(time.time())
        with store._db() as db:
            for client in ("agent-a", "last-order-diagnostics"):
                request = ApprovalRequest(principal="person_a", client_id=client, tool="a_add_note",
                    connection="notes-a", service="notes", account="person_a", upstream_tool="add_note",
                    arguments_sha256="synthetic-private-digest", arguments={"text": "synthetic-private-body"},
                    owner="person_a", approvers=("person_a",), client_token_sha256="synthetic-private-token")
                for status in ("pending", "approved", "used"):
                    store._insert_request(db, f"readonly-{client}-{status}", request, now - 40 * 86400,
                                          now - 10, status=status)
            for status in ("queued", "used"):
                store._insert_request(db, f"background-{status}", replace(request, approvers=()),
                                      now - 40 * 86400, now - 10, status=status)
            db.execute("INSERT INTO ceremonies VALUES ('readonly', 'approve', 'target', 'binding', '{}', ?)", (now - 10,))
            db.execute("INSERT INTO enrollments VALUES ('readonly', 'person_a', ?)", (now - 10,))
        with store._db(write=False) as db:
            before = [tuple(row) for row in db.execute("SELECT * FROM requests WHERE id LIKE 'readonly-%' ORDER BY id")]
        for name in (INSPECT, AUDIT):
            reply = await call(origin, token, "gateway_call_tool", connection=CONNECTION, tool=name,
                               arguments={}, idempotency_key=secrets.token_hex(12))
            data = payload(reply)
            assert ("connections" if name == INSPECT else "items") in data
            with store._db(write=False) as db:
                assert [tuple(row) for row in db.execute(
                    "SELECT * FROM requests WHERE id LIKE 'readonly-%' ORDER BY id")] == before
                assert tuple(db.execute("SELECT status, arguments FROM requests WHERE id='background-queued'").fetchone()) == ("expired", None)
                assert db.execute("SELECT 1 FROM requests WHERE id='background-used'").fetchone() is None
                assert db.execute("SELECT expires FROM ceremonies WHERE id='readonly'").fetchone()[0] == now - 10
                assert db.execute("SELECT expires FROM enrollments WHERE code_sha256='readonly'").fetchone()[0] == now - 10
        reply = await call(origin, TOKEN_A, "gateway_call_tool", connection="notes-a", tool="service_notes_list_notes",
                           arguments={"folder": "inbox"}, idempotency_key=secrets.token_hex(12))
        assert not reply["result"].get("isError"), reply
        with store._db(write=False) as db:
            assert [tuple(row) for row in db.execute(
                "SELECT * FROM requests WHERE id LIKE 'readonly-%' ORDER BY id")] == before
        assert (await change(http, "members/add", id="new-member")).status_code == 200
        data = payload(await call(origin, token))
        assert any(m["id"] == "new-member" for m in data["members"])
        assert (await change(http, "clients/revoke", id="last-order-diagnostics")).status_code == 200
        assert (await rpc(origin, token)).status_code == 401
