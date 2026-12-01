"""Drive the installed CLI against real gateway HTTP requests and synthetic accounts."""
from __future__ import annotations

import json
import os
import socket
import sys

import anyio
import pytest
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse, RedirectResponse
from starlette.routing import Route

from agent_gateway import passkey
from agent_gateway.approval_dispatch import ApprovalDispatcher
from helpers import TOKEN_A, TOKEN_B, agent, prepare, running_gateway, text_of
from passkey_helpers import TOKEN_A2, Page, approval_config
from test_passkey import defer_dispatch
from test_upstream import serving

pytestmark = pytest.mark.anyio


def token_file(tmp_path, token=TOKEN_A):
    path = tmp_path / "caller-token"
    path.write_text(token, encoding="utf-8")
    path.chmod(0o600)
    return path


async def cli(path, url, key, *flags, env=None):
    with anyio.fail_after(15):
        return await anyio.run_process([
            sys.executable, "-m", "agent_gateway", "status",
            "--url", url, "--token-file", str(path), *flags, "--", key,
        ], check=False, env=env)


async def submit(client, text):
    result = await client.call_tool("a_add_note", {"folder": "family", "text": text})
    return result.structured_content["idempotency_key"]


@pytest.mark.parametrize("key", ["-RCpb5h7wqLQVU5toPsh0_NFsK4leT9P", "--original-key", "-h"])
async def test_cli_reads_keys_that_look_like_options(tmp_path, key):
    async with running_gateway(await prepare(tmp_path, approval_config())) as gateway:
        page = Page(gateway.base)
        await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            await client.call_tool("gateway_call_tool", {
                "idempotency_key": key, "connection": "notes-a", "tool": "service_notes_add_note",
                "arguments": {"folder": "family", "text": "still pending"}, "background": True,
            })
        result = await cli(token_file(tmp_path), gateway.url, key)
        assert result.returncode == 0 and result.stderr == b""
        assert json.loads(result.stdout)["structuredContent"]["idempotency_key"] == key
        assert json.loads(result.stdout)["structuredContent"]["status"] == "pending"
        assert len(gateway.gateway.approver.requests()) == 1


async def test_background_cli_waits_through_pending_and_returns_original_output_once(tmp_path, monkeypatch):
    observed = anyio.Event()
    queries = []
    original = ApprovalDispatcher.watch

    async def record(self, request, args, **kwargs):
        queries.append(args)
        if len(queries) == 1:
            snapshot = await original(self, request, {**args, "wait_seconds": 0}, **kwargs)
            assert snapshot.structured_content["status"] == "pending" and snapshot.is_error
            return snapshot
        observed.set()
        return await original(self, request, args, **kwargs)

    monkeypatch.setattr(ApprovalDispatcher, "watch", record)
    async with running_gateway(await prepare(tmp_path, approval_config())) as gateway:
        page = Page(gateway.base)
        authenticator = await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            key = await submit(client, "one CLI-watched write")
        completed = []

        async def wait():
            completed.append(await cli(token_file(tmp_path), gateway.url, key, "--wait"))

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(wait)
            with anyio.fail_after(10):
                await observed.wait()
            assert not completed
            assert (await page.view(key))[1]["status"] == "pending"
            assert (await page.decide("approve", key, authenticator))[0] == 200
        result = completed[0]
        assert result.returncode == 0 and result.stderr == b""
        output = json.loads(result.stdout)
        assert output["structuredContent"] == {"idempotency_key": key, "status": "succeeded", "outcome": "ok"}
        assert output["content"][1] == {"type": "text", "text": "added"}
        assert queries == [{"idempotency_key": key, "wait_seconds": 20}] * 2
        async with agent(gateway.url, TOKEN_A) as client:
            notes = text_of(await client.call_tool("a_list_notes", {"folder": "family"}))
            assert notes.count("one CLI-watched write") == 1
        assert TOKEN_A not in result.stdout.decode()


async def test_snapshot_and_other_or_invalid_caller_do_not_execute(tmp_path):
    async with running_gateway(await prepare(tmp_path, approval_config())) as gateway:
        page = Page(gateway.base)
        await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            key = await submit(client, "still waiting")
        result = await cli(token_file(tmp_path), gateway.url, key)
        output = json.loads(result.stdout)
        assert result.returncode == 0
        assert output["structuredContent"]["status"] == "pending" and output["isError"]
        for token in (TOKEN_A2, TOKEN_B, "agw_invalid-synthetic-secret"):
            result = await cli(token_file(tmp_path, token), gateway.url, key, "--wait")
            assert result.returncode == 2
            assert json.loads(result.stdout)["status"] == "query_error"
            assert token not in (result.stdout + result.stderr).decode()
            assert "do not resubmit" in result.stdout.decode()
        unknown = await cli(token_file(tmp_path), gateway.url, "unknown-key", "--wait")
        assert unknown.returncode == 2
        assert (await page.view(key))[1]["status"] == "pending"
        assert len(gateway.gateway.approver.requests()) == 1


@pytest.mark.parametrize("ending", ["denied", "expired", "cancelled"])
async def test_cli_returns_nonzero_for_approval_terminal_states(tmp_path, monkeypatch, ending):
    start = defer_dispatch(monkeypatch)
    async with running_gateway(await prepare(tmp_path, approval_config())) as gateway:
        page = Page(gateway.base)
        authenticator = await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            key = await submit(client, ending)
        if ending == "denied":
            assert (await page.decide("deny", key, authenticator))[0] == 200
        elif ending == "cancelled":
            assert (await page.decide("approve", key, authenticator))[0] == 200
            assert (await page.decide("cancel", key, authenticator))[0] == 200
        else:
            expires = (await page.view(key))[1]["expires"]
            monkeypatch.setattr(passkey, "_now", lambda: expires + 1)
        result = await cli(token_file(tmp_path), gateway.url, key, "--wait")
        assert result.returncode == 1
        assert json.loads(result.stdout)["structuredContent"]["status"] == ending
        start.set()


async def test_cli_reports_business_failure_unknown_outcome_and_missing_original_output(tmp_path):
    raw = approval_config()
    raw["server"] = {"tool_discovery": "search", "max_result_bytes": 2000}
    raw["connections"][0]["env"]["DEMO_PADDING"] = "x" * 5000
    async with running_gateway(await prepare(tmp_path, raw)) as gateway:
        page = Page(gateway.base)
        authenticator = await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            await client.call_tool("gateway_call_tool", {
                "idempotency_key": "read-failed", "connection": "notes-a",
                "tool": "service_notes_list_notes", "arguments": {"folder": "missing"}, "background": True,
            })
            await client.call_tool("gateway_call_tool", {
                "idempotency_key": "write-unknown", "connection": "notes-a",
                "tool": "service_notes_debug_dump", "arguments": {}, "background": True,
            })
        for key, expected, detail in (("read-failed", "failed", "no such folder"),
                                      ("write-unknown", "execution_unknown", "may already have run")):
            result = await cli(token_file(tmp_path), gateway.url, key, "--wait")
            assert result.returncode == 1
            assert json.loads(result.stdout)["structuredContent"]["status"] == expected
            assert detail in result.stdout.decode()
        async with agent(gateway.url, TOKEN_A) as client:
            key = (await client.call_tool("gateway_call_tool", {
                "idempotency_key": "cached-output", "connection": "notes-a",
                "tool": "service_notes_add_note", "arguments": {"folder": "family", "text": "cached"},
            })).structured_content["idempotency_key"]
            request_id = (await client.call_tool("gateway_call_tool", {
                "idempotency_key": key, "wait_seconds": 0,
            })).structured_content["approval_url"].rsplit("/", 1)[1]
            assert (await page.decide("approve", request_id, authenticator))[0] == 200
        assert (await cli(token_file(tmp_path), gateway.url, key, "--wait")).returncode == 0
        # A process restart drops the in-memory output while retaining the durable outcome.
        path = gateway.cfg.approvals.store
    config = tmp_path / "gateway.yaml"
    assert path.exists()
    async with running_gateway(config) as gateway:
        result = await cli(token_file(tmp_path), gateway.url, key, "--wait")
        assert result.returncode == 0
        assert json.loads(result.stdout)["structuredContent"]["status"] == "succeeded"
        assert "original output is no longer available" in result.stdout.decode()


async def test_cli_rejects_redirects_and_does_not_log_a_malformed_response_secret(tmp_path):
    reached = []

    async def redirect(request):
        return RedirectResponse("/target", status_code=307)

    async def target(request):
        reached.append(request.url.path)
        return PlainTextResponse("unexpected target")

    async def malformed(request):
        return PlainTextResponse(TOKEN_A, media_type="application/json")

    app = Starlette(routes=[Route("/mcp", redirect, methods=["GET", "POST"]),
                            Route("/target", target, methods=["GET", "POST"]),
                            Route("/bad", malformed, methods=["GET", "POST"])])
    async with serving(app) as port:
        for path in ("mcp", "bad"):
            result = await cli(token_file(tmp_path), f"http://127.0.0.1:{port}/{path}", "key", "--wait")
            assert result.returncode == 2
            assert json.loads(result.stdout)["status"] == "query_error"
            assert TOKEN_A not in (result.stdout + result.stderr).decode()
        assert reached == []


async def test_cli_ignores_environment_proxies_and_refuses_unknown_status(tmp_path):
    async with running_gateway(await prepare(tmp_path, approval_config())) as gateway:
        page = Page(gateway.base)
        await page.enroll(gateway.gateway, "person_a")
        async with agent(gateway.url, TOKEN_A) as client:
            key = await submit(client, "proxy-independent snapshot")
        env = {**os.environ, "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
               "ALL_PROXY": "http://127.0.0.1:1", "NO_PROXY": ""}
        result = await cli(token_file(tmp_path), gateway.url, key, env=env)
        assert result.returncode == 0 and json.loads(result.stdout)["structuredContent"]["status"] == "pending"
        with gateway.gateway.approver._db() as db:
            db.execute("UPDATE requests SET status='unexpected' WHERE id=?", (key,))
        result = await cli(token_file(tmp_path), gateway.url, key, "--wait")
        assert result.returncode == 2 and json.loads(result.stdout)["status"] == "query_error"


@pytest.mark.parametrize("url", ["http://remote.example/mcp", "https://secret@remote.example/mcp",
                                 "https://remote.example/mcp?secret", "https://remote.example/mcp#secret"])
async def test_cli_rejects_unsafe_urls_without_echoing_them(tmp_path, url):
    result = await cli(token_file(tmp_path), url, "key")
    assert result.returncode == 2 and "secret" not in (result.stdout + result.stderr).decode()


async def test_cli_reports_unreadable_token_and_network_failure_without_tracebacks(tmp_path):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    url = f"http://127.0.0.1:{port}/mcp"
    for path in (tmp_path / "missing-token", token_file(tmp_path)):
        result = await cli(path, url, "key", "--wait")
        assert result.returncode == 2
        assert json.loads(result.stdout)["status"] == "query_error"
        assert "operation may still be running" in result.stdout.decode()
        assert result.stderr == b""
