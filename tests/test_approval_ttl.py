"""The MCP caller chooses the wait for one new Passkey approval."""
import pytest

from agent_gateway import passkey
from helpers import SECRETS, TOKEN_A, agent, prepare, running_gateway, text_of
from passkey_helpers import Page, approval_config
from service_helpers import FakeGoogle, mail_account
from test_approval_mail_preview import READS, inbox, mail_config
from test_connector_gmail import CLIENT_ID, CLIENT_SECRET, REFRESH_A, gmail_connection
from test_connector_mail import fill, message
from test_imap_operations import direct
from test_passkey import defer_dispatch

pytestmark = pytest.mark.anyio
BROKER = "gateway_call_tool"
MAX_ENV = "AGW_APPROVAL_TTL_MAX_SECONDS"
WRITE = {"tool": "service_notes_add_note", "connection": "notes-a",
         "arguments": {"folder": "family", "text": "one intended note"}}


async def broker_schema(client):
    tools = await client.list_tools()
    return next(tool.input_schema for tool in tools.tools if tool.name == BROKER)


async def expiry(page, reply):
    assert reply.structured_content, text_of(reply)
    request_id = reply.structured_content["approval_url"].rsplit("/", 1)[1]
    status, request = await page.view(request_id)
    assert status == 200
    return request_id, request["expires"]


async def test_each_new_request_keeps_its_own_deadline(tmp_path, monkeypatch):
    monkeypatch.delenv(MAX_ENV, raising=False)
    defer_dispatch(monkeypatch)
    clock = [1_800_000_000]
    monkeypatch.setattr(passkey, "_now", lambda: clock[0])
    path = await prepare(tmp_path, approval_config(grant_ttl_seconds=120))
    long_call = {**WRITE, "idempotency_key": "long", "approval_ttl_seconds": 86_400}
    original_time = clock[0]
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        authenticator = await page.enroll(gw.gateway, "person_a")
        long = await client.call_tool(BROKER, long_call)
        long_id, deadline = await expiry(page, long)
        assert deadline == original_time + 86_400
        default = await client.call_tool(BROKER, {**WRITE, "idempotency_key": "default"})
        default_id, deadline = await expiry(page, default)
        assert deadline == original_time + 3_600
        short = await client.call_tool(BROKER, {**WRITE, "idempotency_key": "short", "approval_ttl_seconds": 7_200})
        short_id, deadline = await expiry(page, short)
        assert deadline == original_time + 7_200

    monkeypatch.setenv(MAX_ENV, "3600")
    clock[0] += 3_601
    async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        retry = await client.call_tool(BROKER, {**long_call, "approval_ttl_seconds": 7_200})
        query = await client.call_tool(BROKER, {"idempotency_key": "long", "wait_seconds": 0})
        assert retry.structured_content == query.structured_content == long.structured_content
        assert await expiry(page, retry) == (long_id, original_time + 86_400)
        assert await page.decide("approve", default_id, authenticator) == (403, {"error": "stale_request"})
        status, result = await page.decide("approve", long_id, authenticator)
        assert status == 200 and result["request"]["status"] == "approved"
        assert result["request"]["expires"] == clock[0] + 120
        clock[0] = original_time + 7_201
        assert await page.decide("approve", short_id, authenticator) == (403, {"error": "stale_request"})


@pytest.mark.parametrize("mode, configured, maximum", [("all", None, 86_400), ("search", "172800", 172_800)])
async def test_the_published_limit_matches_new_submissions(tmp_path, monkeypatch, mode, configured, maximum):
    if configured is None:
        monkeypatch.delenv(MAX_ENV, raising=False)
    else:
        monkeypatch.setenv(MAX_ENV, configured)
    raw = approval_config()
    raw["server"]["tool_discovery"] = mode
    async with running_gateway(await prepare(tmp_path, raw)) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        await page.enroll(gw.gateway, "person_a")
        schema = await broker_schema(client)
        assert schema["properties"]["approval_ttl_seconds"]["maximum"] == maximum
        assert "approval_ttl_seconds" not in schema["required"]
        submit = {**WRITE, "idempotency_key": "at-the-limit"}
        for bad in (maximum + 1, 59, True, "3600"):
            refused = await client.call_tool(BROKER, {**submit, "approval_ttl_seconds": bad})
            assert refused.is_error and "approval_url" not in (refused.structured_content or {})
        pending = await client.call_tool(BROKER, {**submit, "approval_ttl_seconds": maximum})
        identifier, deadline = await expiry(page, pending)
        assert deadline - (await page.view(identifier))[1]["created"] == maximum
        assert "minutes" in text_of(pending)


async def test_long_wait_preserves_completed_approval_and_original_key(tmp_path, monkeypatch):
    monkeypatch.setenv(MAX_ENV, "172800")
    clock = [1_800_000_000]
    monkeypatch.setattr(passkey, "_now", lambda: clock[0])
    raw = approval_config()
    raw["audit"]["retention_days"] = 1
    submit = {**WRITE, "idempotency_key": "long-wait", "approval_ttl_seconds": 172_800}
    async with running_gateway(await prepare(tmp_path, raw)) as gw, agent(gw.url, TOKEN_A) as client:
        page = Page(gw.base)
        authenticator = await page.enroll(gw.gateway, "person_a")
        request_id, _ = await expiry(page, await client.call_tool(BROKER, submit))
        clock[0] += 86_401
        assert (await page.decide("approve", request_id, authenticator))[0] == 200
        query = {"idempotency_key": "long-wait", "wait_seconds": 15}
        completed = await client.call_tool(BROKER, query)
        assert completed.structured_content["status"] == "succeeded"

        assert (await page.view(request_id))[0] == 200
        assert (await client.call_tool(BROKER, query)).structured_content == completed.structured_content
        assert (await client.call_tool(BROKER, submit)).structured_content == completed.structured_content

        clock[0] += 86_401
        assert (await page.view(request_id))[0] == 404


async def test_mail_archive_requests_can_wait_a_day_before_passkey_approval(tmp_path, monkeypatch):
    monkeypatch.delenv(MAX_ENV, raising=False)
    clock = [1_800_000_000]
    monkeypatch.setattr(passkey, "_now", lambda: clock[0])
    google = FakeGoogle()
    gmail = google.add_account(REFRESH_A, CLIENT_ID, CLIENT_SECRET, scope=FakeGoogle.MODIFY)
    google.add_message(REFRESH_A, "a1", message("Gmail archive", "sender@example.test", "mail@example.test", "test").as_bytes())
    try:
        with mail_account(tmp_path / "mail", "mail@example.test", "fake-mail-password") as account:
            fill(account, message("IMAP archive", "sender@example.test", account.user, "test"))
            arguments = inbox(account, "IMAP archive")
            with direct(account) as imap:
                imap.create_folder("Archive")
            raw, imap_conn = mail_config(account, READS)
            gmail_conn = gmail_connection("gmail-a", "person_a", google, "gmail_token", "a")
            gmail_conn["env"]["GMAIL_ACCESS"] = "read_organize"
            gmail_conn["tools"].append({"upstream": "archive_messages", "name": "gmail_archive_messages"})
            raw["connections"].append(gmail_conn)
            raw["policy"].append({"principals": ["person_a"], "connection": "gmail-a",
                                  "tools": ["gmail_archive_messages"], "effect": "approval_required"})
            secret_values = {**SECRETS, "gmail_client_secret": CLIENT_SECRET, "gmail_token": REFRESH_A,
                             "mail_password": account.password}
            path = await prepare(tmp_path / "gateway", raw, secrets=secret_values)
            async with running_gateway(path) as gw, agent(gw.url, TOKEN_A) as client:
                page = Page(gw.base)
                authenticator = await page.enroll(gw.gateway, "person_a")
                requests = {}
                for tool, connection, args in (
                    ("gmail_archive_messages", gmail_conn["id"], {"ids": ["a1"]}),
                    ("mail_archive_messages", imap_conn["id"], {**arguments, "destination": "Archive"}),
                ):
                    pending = await client.call_tool(BROKER, {"tool": tool, "connection": connection,
                                                              "arguments": args, "idempotency_key": tool,
                                                              "approval_ttl_seconds": 86_400})
                    request, deadline = await expiry(page, pending)
                    assert deadline == clock[0] + 86_400
                    requests[tool] = request
                gmail_archive = {"tool": "gmail_archive_messages", "connection": gmail_conn["id"],
                                 "arguments": {"ids": ["a1"]}}
                two_hours = await client.call_tool(BROKER, {**gmail_archive, "idempotency_key": "two-hours",
                                                             "approval_ttl_seconds": 7_200})
                one_hour = await client.call_tool(BROKER, {**gmail_archive, "idempotency_key": "one-hour"})
                _, two_hour_deadline = await expiry(page, two_hours)
                one_hour_request, one_hour_deadline = await expiry(page, one_hour)
                assert two_hour_deadline == clock[0] + 7_200
                assert one_hour_deadline == clock[0] + 3_600
                assert "INBOX" in gmail["messages"]["a1"]["labels"]
                with direct(account) as imap:
                    imap.select_folder("Archive", readonly=True)
                    assert imap.search(["SUBJECT", "IMAP archive"]) == []
                clock[0] += 3_601
                assert await page.decide("approve", one_hour_request, authenticator) == (403, {"error": "stale_request"})
                for key, request in requests.items():
                    assert (await page.decide("approve", request, authenticator))[0] == 200
                    result = await client.call_tool(BROKER, {"idempotency_key": key, "wait_seconds": 15})
                    assert result.structured_content["status"] == "succeeded"
                assert "INBOX" not in gmail["messages"]["a1"]["labels"]
                with direct(account) as imap:
                    imap.select_folder("Archive", readonly=True)
                    assert len(imap.search(["SUBJECT", "IMAP archive"])) == 1
    finally:
        google.close()
