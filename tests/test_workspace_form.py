"""Drive form confirmation through the Gateway's MCP and WebAuthn endpoints."""
import json
import sqlite3
import time

import anyio
import httpx2
import pytest
from mcp import Client, MCPError
from mcp.client.streamable_http import streamable_http_client

from agent_gateway import audit_history, passkey, upstream
from helpers import TOKEN_A, TOKEN_B, agent, prepare, running_gateway, text_of
from passkey_helpers import Page, approval_config

URL = "https://drivemcp.googleapis.com/mcp/v1"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
STATE = ' { "requestBinding": "synthetic-private-state" } '
PREVIEW = "Private upstream message with unpublished filenames"
BROKER = "gateway_call_tool"
pytestmark = pytest.mark.anyio


class Drive:
    def __init__(self, monkeypatch):
        self.calls = []
        self.trashed = set()
        self.created = set()
        self.fail_after_write = False
        self.redirect_continuation = False
        monkeypatch.setattr(upstream, "http_client", lambda **kwargs: httpx2.AsyncClient(
            transport=httpx2.MockTransport(self.handle), **kwargs))

    def handle(self, request):
        assert str(request.url) == URL
        assert request.method == "POST"
        body = json.loads(request.content)
        reply = {"jsonrpc": "2.0", "id": body["id"]}
        method = body["method"]
        if method == "server/discover":
            result = {"resultType": "complete", "supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}},
                      "cacheScope": "private", "ttlMs": 0}
        elif method == "tools/list":
            result = {"resultType": "complete", "cacheScope": "private", "ttlMs": 0, "tools": [
                {"name": name, "inputSchema": {"type": "object", "properties": {"fileId": {"type": "string"}},
                                              "required": ["fileId"]}}
                for name in ("trash_file", "get_file", "create_file")
            ]}
        else:
            assert method == "tools/call"
            params = body["params"]
            file_id = params["arguments"]["fileId"]
            self.calls.append(params)
            if params["name"] == "create_file":
                self.created.add(file_id)
                result = self.result("created")
            elif params["name"] != "trash_file":
                result = self.result("trashed" if file_id in self.trashed else "available")
            elif params["_meta"].get(CAPABILITIES) != {"elicitation": {"form": {}}}:
                reply["error"] = {"code": -32021, "message": "MissingRequiredClientCapability"}
                return httpx2.Response(200, json=reply)
            elif "inputResponses" not in params:
                result = {"resultType": "input_required", "requestState": STATE, "inputRequests": {
                    "approval_choice": {"method": "elicitation/create", "params": {
                        "mode": "form", "message": PREVIEW,
                        "requestedSchema": {"type": "object", "required": ["approval_choice"], "properties": {
                            "approval_choice": {"type": "string",
                                                "enum": ["ALLOW_ONCE", "ALLOW_TOOL_ALWAYS", "DENY_ONCE"],
                                                "enumNames": ["Allow once", "Always allow", "Don't allow"]},
                        }},
                    }},
                }}
            else:
                if self.redirect_continuation:
                    return httpx2.Response(307, headers={"Location": "/not-the-mcp-endpoint"})
                assert params["requestState"] == STATE
                answer = params["inputResponses"]["approval_choice"]
                assert answer["action"] == "accept"
                choice = answer["content"]["approval_choice"]
                if choice == "ALLOW_ONCE":
                    assert file_id not in self.trashed, "the change was sent twice"
                    self.trashed.add(file_id)
                    if self.fail_after_write:
                        raise httpx2.ReadError("Lost the response after changing the file")
                    result = self.result("drive completed the request")
                else:
                    assert choice == "DENY_ONCE"
                    result = self.result("drive declined the request", error=True)
        return httpx2.Response(200, json={**reply, "result": result})

    @staticmethod
    def result(text, *, error=False):
        return {"resultType": "complete", "isError": error, "content": [{"type": "text", "text": text}]}


def drive_config(*, effect="allow", **approvals):
    config = approval_config(**approvals)
    config["connections"].append({
        "id": "drive", "service": "drive", "account": "test", "owner": "person_a",
        "transport": "http", "url": URL,
        "tools": [
            {"upstream": "trash_file", "name": "drive_trash", "access": "write"},
            {"upstream": "get_file", "name": "drive_get", "access": "read"},
            {"upstream": "create_file", "name": "drive_create", "access": "write"},
        ],
    })
    for tools, permission in ((["drive_trash"], effect), (["drive_get", "drive_create"], "allow")):
        config["policy"].append({"principals": ["person_a"], "connection": "drive", "tools": tools, "effect": permission})
    return config


def submit(file_id, key):
    return {"tool": "service_drive_trash_file", "connection": "drive", "arguments": {"fileId": file_id}, "idempotency_key": key}


async def query(client, key, seconds=0):
    return await client.call_tool(BROKER, {"idempotency_key": key, "wait_seconds": seconds})


async def test_workspace_form_preserves_exact_operation_and_only_one_allow(tmp_path, monkeypatch):
    drive = Drive(monkeypatch)
    async with upstream.http_client() as http:
        async with Client(streamable_http_client(URL, http_client=http)) as sdk:
            with pytest.raises(MCPError, match="MissingRequiredClientCapability"):
                await sdk.call_tool("trash_file", {"fileId": "synthetic-baseline"})
    drive.calls.clear()
    path = await prepare(tmp_path, drive_config())
    args = submit("dedicated-sample", "same-key")
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        authenticator = await page.enroll(gw.gateway, "person_a")
        wrong = await page.enroll(gw.gateway, "person_b")
        pending = await client.call_tool(BROKER, args)
        assert pending.is_error and pending.structured_content["status"] == "pending"
        assert "person_a" in text_of(pending)
        link = pending.structured_content["approval_url"]
        request_id = link.rsplit("/", 1)[1]
        assert (await client.call_tool(BROKER, args)).structured_content == pending.structured_content
        assert len(drive.calls) == 1
        assert text_of(await client.call_tool("drive_get", args["arguments"])) == "available"
        status, shown = await page.view(request_id)
        assert status == 200 and shown["arguments"] == args["arguments"]
        assert shown["approvers"] == ["person_a"] and shown["upstream_tool"] == "trash_file"
        assert STATE not in json.dumps(shown) and PREVIEW not in json.dumps(shown)
        assert await page.begin("approve", request_id) == (403, {"error": "stale_request"})
        assert (await page.decide("google_approve", request_id, wrong))[0] == 403
        with sqlite3.connect(gw.cfg.approvals.store) as db:
            ciphertext = db.execute("SELECT sealed FROM google_confirmations WHERE id=?", (request_id,)).fetchone()[0]
            assert STATE.encode() not in ciphertext
        _, allow = await page.begin("google_approve", request_id)
        _, refuse = await page.begin("google_deny", request_id)
        assert (await page.finish(allow, authenticator.response(refuse))) == (403, {"error": "verification_failed"})

    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client, agent(gw.url, TOKEN_B) as other:
        page = Page(gw.base)
        assert (await query(client, "same-key")).structured_content["approval_url"] == link
        with pytest.raises(MCPError, match="Unknown idempotency_key"):
            await query(other, "same-key")
        with pytest.raises(MCPError, match="Unknown tool"):
            await other.call_tool(BROKER, submit("dedicated-unauthorized", "forbidden"))
        with pytest.raises(MCPError, match="already bound"):
            await client.call_tool(BROKER, submit("other-file", "same-key"))
        # Competing signatures cannot authorize a second upstream submission.
        _, first = await page.begin("google_approve", request_id)
        _, second = await page.begin("google_approve", request_id)
        status_codes = []

        async def finish(ceremony):
            status_codes.append((await page.finish(ceremony, authenticator.response(ceremony)))[0])

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(finish, first)
            tasks.start_soon(finish, second)
        assert sorted(status_codes) == [200, 403]
        result = await query(client, "same-key", 5)
        assert result.structured_content["status"] == "succeeded"
        assert text_of(result).endswith("drive completed the request")
        assert text_of(await client.call_tool("drive_get", args["arguments"])) == "trashed"
        assert (await client.call_tool(BROKER, args)).structured_content["status"] == "succeeded"
        assert STATE not in gw.audit_text() and PREVIEW not in gw.audit_text()

    initial, continuation = [call for call in drive.calls if call["name"] == "trash_file"]
    assert initial["arguments"] == continuation["arguments"] == args["arguments"]
    assert continuation["inputResponses"] == {"approval_choice": {
        "action": "accept", "content": {"approval_choice": "ALLOW_ONCE"}}}


async def test_workspace_denial_timeout_and_existing_gateway_policy(tmp_path, monkeypatch):
    drive = Drive(monkeypatch)
    args = submit("dedicated-decline", "decline-key")
    async with running_gateway(await prepare(tmp_path, drive_config(effect="approval_required"))) as gw:
        page = Page(gw.base)
        authenticator = await page.enroll(gw.gateway, "person_a")
        async with agent(gw.url, TOKEN_A) as client:
            first = await client.call_tool(BROKER, args)
            local_link = first.structured_content["approval_url"]
            request_id = local_link.rsplit("/", 1)[1]
            assert drive.calls == []
            assert (await page.begin("google_approve", request_id))[0] == 403
            assert (await page.decide("approve", request_id, authenticator))[0] == 200
            with anyio.fail_after(5):
                while (await page.view(request_id))[1]["preview"] != {"google_confirmation": True}:
                    await anyio.sleep(0.03)
            assert (await query(client, "decline-key")).structured_content["approval_url"] == local_link
            assert (await page.decide("google_deny", request_id, authenticator))[0] == 200
            denied = await query(client, "decline-key", 5)
            assert denied.structured_content["status"] == "denied" and "drive declined" in text_of(denied)
            assert text_of(await client.call_tool("drive_get", args["arguments"])) == "available"
            assert text_of(await client.call_tool("drive_create", {"fileId": "private-create"})) == "created"

            timed = await client.call_tool(BROKER, submit("dedicated-timeout", "timeout-key"))
            timed_id = timed.structured_content["approval_url"].rsplit("/", 1)[1]
            assert (await page.decide("approve", timed_id, authenticator))[0] == 200
            with anyio.fail_after(5):
                while (await page.view(timed_id))[1]["preview"] != {"google_confirmation": True}:
                    await anyio.sleep(0.03)
            monkeypatch.setattr(passkey, "_now", lambda: int(time.time()) + 7200)
            assert (await query(client, "timeout-key")).structured_content["status"] == "expired"
            assert (await page.begin("google_approve", timed_id))[0] == 403
            assert text_of(await client.call_tool("drive_get", {"fileId": "dedicated-timeout"})) == "available"
            with sqlite3.connect(gw.cfg.approvals.store) as db, anyio.fail_after(3):
                while db.execute("SELECT id FROM google_confirmations").fetchall():
                    await anyio.sleep(0.03)
    calls = [call for call in drive.calls if call["name"] == "trash_file"]
    assert len(calls) == 3 and "inputResponses" not in calls[2]
    assert calls[1]["inputResponses"]["approval_choice"]["content"] == {"approval_choice": "DENY_ONCE"}
    assert not drive.trashed and drive.created == {"private-create"}


async def test_workspace_confirmation_that_cannot_wait_records_why(tmp_path, monkeypatch):
    drive = Drive(monkeypatch)
    async with running_gateway(await prepare(tmp_path, drive_config())) as gw, agent(gw.url, TOKEN_A) as client:
        # Nobody who approves for the Drive connection has a passkey.
        direct = await client.call_tool("drive_trash", {"fileId": "dedicated-direct"})
        assert direct.is_error and text_of(direct) == passkey.NOT_EXECUTED
        await client.call_tool(BROKER, submit("dedicated-queued", "nobody-key"))
        nobody = await query(client, "nobody-key", 5)
        assert nobody.structured_content["outcome"] == "approval:no_approver_enrolled"

        await Page(gw.base).enroll(gw.gateway, "person_a")
        for i in range(5):
            assert (await client.call_tool("drive_trash", {"fileId": f"dedicated-{i}"})).structured_content["status"] == "pending"
        await client.call_tool(BROKER, submit("dedicated-flood", "flood-key"))
        flood = await query(client, "flood-key", 5)
        assert flood.structured_content["outcome"] == "approval:too_many_pending"
        assert "Too many" in text_of(flood)
        assert [r["status"] for r in gw.gateway.approver.requests()].count("pending") == 5
        calls = [(e["decision"], e["reason"]) for e in gw.audit() if e["event"] == "tool_call"]
    assert {("deny", "approval:no_approver_enrolled"), ("error", "approval:no_approver_enrolled"),
            ("error", "approval:too_many_pending")} <= set(calls)
    # The administrator's audit page shows every reason this path writes.
    assert {reason for _, reason in calls} <= audit_history.REASONS
    assert not drive.trashed


@pytest.mark.parametrize("redirect", [False, True])
async def test_workspace_continuation_is_not_replayed_after_indeterminate_result(tmp_path, monkeypatch, redirect):
    drive = Drive(monkeypatch)
    drive.fail_after_write = not redirect
    drive.redirect_continuation = redirect
    path = await prepare(tmp_path, drive_config())
    args = submit("dedicated-uncertain", "uncertain-key")
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        auth = await page.enroll(gw.gateway, "person_a")
        pending = await client.call_tool(BROKER, args)
        request_id = pending.structured_content["approval_url"].rsplit("/", 1)[1]
        assert (await page.decide("google_approve", request_id, auth))[0] == 200
        assert (await query(client, "uncertain-key", 5)).structured_content["status"] == "execution_unknown"
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        assert (await client.call_tool(BROKER, args)).structured_content["status"] == "execution_unknown"
    assert len(drive.calls) == 2
    assert drive.trashed == (set() if redirect else {args["arguments"]["fileId"]})


async def test_workspace_recomputes_pins_and_rejects_swapped_state(tmp_path, monkeypatch):
    drive = Drive(monkeypatch)
    config = drive_config()
    config["connections"][-1]["tools"][0]["pin"] = {"fileId": "administrator-pinned-file"}
    path = await prepare(tmp_path, config)
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        auth = await page.enroll(gw.gateway, "person_a")

        async def direct():
            result = await client.call_tool("drive_trash", {})
            assert result.structured_content["status"] == "pending"
            return result.structured_content["idempotency_key"]

        first, second = await direct(), await direct()
        assert (await page.view(first))[1]["arguments"] == {}
        with sqlite3.connect(gw.cfg.approvals.store) as db:
            wrong_state = db.execute("SELECT sealed FROM google_confirmations WHERE id=?", (second,)).fetchone()[0]
            db.execute("UPDATE google_confirmations SET sealed=? WHERE id=?", (wrong_state, first))
        assert (await page.decide("google_approve", first, auth))[0] != 200
        assert (await page.decide("google_approve", second, auth))[0] == 200
        assert (await query(client, second, 5)).structured_content["status"] == "succeeded"
    assert len(drive.calls) == 3 and "inputResponses" not in drive.calls[0]
    assert drive.trashed == {"administrator-pinned-file"}
