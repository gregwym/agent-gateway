"""Both mail adapters behind real local MCP/Passkey and fake mail providers."""
import json
from contextlib import asynccontextmanager
from email import policy
from email.parser import BytesParser
from types import SimpleNamespace

import pytest

from agent_gateway.connectors import _mail_send
from agent_gateway.connectors._base import ConnectorError
from helpers import TOKEN_A, prepare, running_gateway
from passkey_helpers import Authenticator, Page, approval_config, request_id_in
from service_helpers import FakeGoogle, free_port, mail_account
from test_admin import rpc
from test_connector_gmail import CLIENT_ID, CLIENT_SECRET, REFRESH_A, gmail_connection
from test_connector_mail import fill, message
from test_imap_operations import direct, extended_connection
from test_smtp import smtp_server


@asynccontextmanager
async def local_mail(tmp_path, monkeypatch, *, provider="smtp", restriction=None, disconnect=False, direct_send=False,
                     original_subject="Order  #123", reply_to="relay-route@privaterelay.appleid.com", smtp_sender=None,
                     mailbox_login="account@example.test", original_sender="service@example.test",
                     original_to="account@example.test"):
    google = FakeGoogle()
    account = google.add_account(REFRESH_A, CLIENT_ID, CLIENT_SECRET, scope=f"{FakeGoogle.READONLY} {FakeGoogle.SEND}")
    original = message("Order  #123", original_sender, original_to, "Original body",
                       **({"Reply_To": reply_to} if reply_to is not None else {}), References="<root@example.test>")
    original = BytesParser(policy=policy.default).parsebytes(original.as_bytes().replace(
        b"Subject: Order  #123\n", b"Subject: " + original_subject.encode("utf-8") + b"\n", 1))
    google.add_message(REFRESH_A, "a1", original.as_bytes())
    try:
        with mail_account(tmp_path / "imap", mailbox_login, "fake-app-password") as imap:
            fill(imap, original)
            with direct(imap) as inspect:
                info = inspect.select_folder("INBOX", readonly=True)
                uid, = inspect.search(["HEADER", "Message-ID", str(original["Message-ID"])])
            source = {"mailbox": "INBOX", "uidvalidity": int(info[b"UIDVALIDITY"]), "uid": uid,
                      "message_id": str(original["Message-ID"])}
            with smtp_server(tmp_path / "smtp", cert_pair=(imap.cert, imap.cert.parent / "key.pem"),
                             disconnect_data=disconnect) as (smtp_port, cert, events, messages, envelopes):
                monkeypatch.setenv("SSL_CERT_FILE", str(cert))
                origin = f"http://localhost:{free_port()}"
                raw = approval_config(origin=origin)
                smtp = extended_connection(imap)
                smtp["env"].update(SMTP_HOST="localhost", SMTP_PORT=str(smtp_port), SMTP_SECURITY="starttls")
                if smtp_sender:
                    smtp["env"].update(SMTP_SENDER=smtp_sender, SMTP_USERNAME="account@example.test")
                gmail = gmail_connection("gmail-fixture", "person_a", google, "gmail_token_a", "fixture")
                gmail["env"]["GMAIL_ACCESS"] = "read_send"
                gmail["tools"].append({"upstream": "send_message", "name": "gmail_send_message"})
                selected = smtp if provider == "smtp" else gmail
                if restriction == "scope":
                    selected["mailbox_access"] = {"agent-a": ["Other" if provider == "smtp" else "Label_2"]}
                if restriction == "recipient":
                    next(t for t in selected["tools"] if t["upstream"] == "send_message")["allow_values"] = {"to": ["recipient@example.test"]}
                raw["connections"] = [smtp, gmail]
                raw["policy"] = [
                    {"principals": ["person_a"], "connection": c["id"],
                     "tools": [t["name"] for t in c["tools"] if t["upstream"] != "send_message" and
                               not (restriction == "no_read" and c is selected and t["upstream"] == "get_message")], "effect": "allow"}
                    for c in (smtp, gmail)
                ] + [{"principals": ["person_a"], "connection": c["id"],
                      "tools": [t["name"] for t in c["tools"] if t["upstream"] == "send_message"],
                      "effect": "allow" if direct_send else "approval_required", "mail_send_direct": direct_send}
                     for c in (smtp, gmail)]
                path = await prepare(tmp_path / "gateway", raw, secrets={"mail_password": imap.password,
                                     "gmail_client_secret": CLIENT_SECRET, "gmail_token_a": REFRESH_A})
                async with running_gateway(path, port=int(origin.rsplit(":", 1)[1])) as gw:
                    page = Page(origin, origin)
                    key = Authenticator()
                    enrollment = gw.gateway.approver.new_enrollment("person_a")
                    status, detail = await page.decide("enroll", enrollment.split("#", 1)[1], key, origin=origin)
                    assert status == 200, detail

                    async def call(arguments):
                        name = "mail_send_message" if provider == "smtp" else "gmail_send_message"
                        return (await rpc(origin, TOKEN_A, "tools/call", {"name": name, "arguments": arguments})).json()["result"]

                    async def finish(result):
                        request_id = request_id_in(result["content"][0]["text"])
                        status, decision = await page.decide("approve", request_id, key, origin=origin)
                        assert status == 200, decision
                        args = {"name": "gateway_call_tool", "arguments": {"idempotency_key": request_id}}
                        completed = (await rpc(origin, TOKEN_A, "tools/call", args)).json()["result"]
                        count = len(messages) + len(google.sent)
                        repeated = (await rpc(origin, TOKEN_A, "tools/call", args)).json()["result"]
                        assert repeated["structuredContent"]["status"] == completed["structuredContent"]["status"]
                        assert len(messages) + len(google.sent) == count
                        return completed, (await page.view(request_id))[1]

                    yield SimpleNamespace(call=call, finish=finish, page=page, key=key, origin=origin, gateway=gw.app.state.runtime.gateway,
                                          source=source if provider == "smtp" else {"id": "a1", "message_id": str(original["Message-ID"])},
                                          original=original, messages=messages, google=google, account=account,
                                          imap=imap, events=events, envelopes=envelopes)
    finally:
        google.close()


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
@pytest.mark.parametrize("original_subject,expected_subject", [
    ("Order  #123", "Order  #123"),
    ("订单  #123", "订单  #123"),
    ("Project update for the December release and delivery timeline\r\n\tincluding the planned handoff",
     "Project update for the December release and delivery timeline including the planned handoff"),
])
async def test_shared_new_reply_preview_binding_and_receipt(tmp_path, monkeypatch, provider, original_subject, expected_subject):
    async with local_mail(tmp_path, monkeypatch, provider=provider, original_subject=original_subject) as env:
        from agent_gateway.catalog_sync import bundled_manifest
        for conn in env.gateway.cfg.connections:
            assert _mail_send.PREPARE not in bundled_manifest(conn)
        tools = (await rpc(env.origin, TOKEN_A)).json()["result"]["tools"]
        assert not any(_mail_send.PREPARE in tool["name"] for tool in tools)
        args = {"to": ["recipient@example.test"], "cc": ["copy@example.test"], "bcc": ["blind@example.test"],
                "subject": "New message", "text": "第一行\n第二行", "html": "<img src=x onerror=alert(1)>"}
        pending = await env.call(args)
        request_id = request_id_in(pending["content"][0]["text"])
        view = (await env.page.view(request_id))[1]
        assert view["mail_send"] and view["preview"]["mail_send"]["to"] == args["to"]
        expected_from = "account@example.test" if provider == "smtp" else "mailbox@example.test"
        assert view["preview"]["mail_send"]["from"] == expected_from
        assert not env.messages and not env.google.sent
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        assert used["arguments"] is None and used["preview"] is None
        assert used["mail_receipt"]["from"] == expected_from
        read_args = {"mailbox": env.source["mailbox"], "uid": env.source["uid"]} if provider == "smtp" else {"id": env.source["id"]}
        read = (await rpc(env.origin, TOKEN_A, "tools/call", {
            "name": "mail_get_message" if provider == "smtp" else "fixture_gmail_get_message", "arguments": read_args,
        })).json()["result"]
        assert json.loads(read["content"][0]["text"])["message_id"] == env.source["message_id"]
        pending = await env.call({"reply_source": env.source, "text": "Reply body", "reply_all": False, "quote": False})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["relay-route@privaterelay.appleid.com"]
        assert draft["reply"]["recipient_source"] == "Reply-To" and draft["subject"] == expected_subject
        assert draft["reply"]["subject"] == expected_subject
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        wire = env.messages[-1][1] if provider == "smtp" else env.google.sent[-1]
        parsed = BytesParser(policy=policy.default).parsebytes(wire)
        assert str(parsed["Subject"]) == expected_subject
        assert parsed["In-Reply-To"] == env.source["message_id"]
        assert parsed["References"] == "<root@example.test> " + env.source["message_id"]
        if provider == "gmail":
            assert env.google.sent_requests[-1]["threadId"] == "a1"
        else:
            assert parsed["Bcc"] is None
        # The same approval must not authorize a changed original or a different Gmail identity.
        for change in ["source", "identity"] if provider == "gmail" else ["source"]:
            pending = await env.call({"reply_source": env.source, "text": "Bound to " + change})
            if change == "identity":
                env.account["email"] = "different@example.test"
            elif provider == "gmail":
                altered = env.original.as_bytes().replace(b"relay-route@", b"changed-route@")
                env.account["messages"]["a1"]["raw"] = altered
            else:
                with direct(env.imap) as inspect:
                    inspect.select_folder("INBOX")
                    inspect.add_flags([env.source["uid"]], [b"\\Deleted"])
                    inspect.uid_expunge([env.source["uid"]])
            count = len(env.messages) + len(env.google.sent)
            result, used = await env.finish(pending)
            assert result["structuredContent"]["outcome"] == "reply_source_changed"
            assert len(env.messages) + len(env.google.sent) == count
            if provider == "gmail":
                env.account["messages"]["a1"]["raw"] = env.original.as_bytes()


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
@pytest.mark.parametrize("restriction", ["no_read", "scope", "recipient"])
async def test_reply_cannot_bypass_existing_read_or_recipient_limits(tmp_path, monkeypatch, provider, restriction):
    async with local_mail(tmp_path, monkeypatch, provider=provider, restriction=restriction) as env:
        result = await env.call({"reply_source": env.source, "text": "Must not submit"})
        assert result["isError"] and not result.get("structuredContent", {}).get("approval_url")
        assert not env.messages and not env.google.sent


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_explicit_direct_send_still_prepares_reply_from_original(tmp_path, monkeypatch, provider):
    async with local_mail(tmp_path, monkeypatch, provider=provider, direct_send=True) as env:
        result = await env.call({"reply_source": env.source, "text": "Explicit direct grant", "reply_all": False, "quote": False})
        assert not result.get("isError")
        wire = env.messages[-1][1] if provider == "smtp" else env.google.sent[-1]
        parsed = BytesParser(policy=policy.default).parsebytes(wire)
        assert parsed["To"] == "relay-route@privaterelay.appleid.com"
        assert parsed["In-Reply-To"] == env.source["message_id"]
        assert len(env.messages) + len(env.google.sent) == 1
        unprepared = await env.gateway.upstreams["mail-a" if provider == "smtp" else "gmail-fixture"].call(
            "send_message", {"reply_source": env.source, "text": "Must not send"})
        assert unprepared.is_error and len(env.messages) + len(env.google.sent) == 1


@pytest.mark.anyio
@pytest.mark.parametrize("provider,fault,expected", [("smtp", "rejected", "mail_rejected"),
    ("smtp", "partial", "mail_partial"), ("smtp", "unknown", "execution_unknown"),
    ("gmail", "unknown", "execution_unknown"), ("gmail", "rejected", "mail_rejected")])
async def test_mail_result_is_not_a_false_success_or_safe_retry(tmp_path, monkeypatch, provider, fault, expected):
    async with local_mail(tmp_path, monkeypatch, provider=provider, disconnect=fault == "unknown" and provider == "smtp") as env:
        if provider == "gmail":
            env.google.send_status = 503 if fault == "unknown" else 400
        to = ["bad@example.test"] if fault == "rejected" else ["ok@example.test", "bad@example.test"] if fault == "partial" else ["ok@example.test"]
        result, used = await env.finish(await env.call({"to": to, "subject": fault, "text": "Only local fake servers"}))
        assert result["structuredContent"]["outcome"] == expected and used["outcome"] == expected
        assert result["structuredContent"]["status"] == ("execution_unknown" if fault == "unknown" else "failed")
        if fault == "partial":
            from test_client_status import cli, token_file
            count = len(env.messages)
            watched = await cli(token_file(tmp_path), env.origin + "/mcp",
                                result["structuredContent"]["idempotency_key"], "--wait")
            assert watched.returncode == 1
            output = json.loads(watched.stdout)["structuredContent"]
            assert output["status"] == "failed" and output["outcome"] == "mail_partial"
            assert len(env.messages) == count


@pytest.mark.anyio
@pytest.mark.parametrize("reply_to,hide_my_email,expected_from", [
    (None, True, "mailbox-login@example.test"),
    (None, False, "alias@example.test"),
    ("relay-route@icloud.com", True, "mailbox-login@example.test"),
    ("relay-route@icloud.com", False, "alias@example.test"),
])
async def test_hme_reply_uses_mailbox_login_without_changing_ordinary_sender(tmp_path, monkeypatch, reply_to, hide_my_email, expected_from):
    recipient = "relay-route@icloud.com"
    async with local_mail(tmp_path, monkeypatch, reply_to=reply_to, smtp_sender="alias@example.test",
                          mailbox_login="mailbox-login@example.test", original_sender=recipient,
                          original_to="Hide My Email <hidden-alias@icloud.com>") as env:
        for arguments, sender in [
            ({"to": [recipient], "subject": "New mail", "text": "Ordinary configured sender"}, "alias@example.test"),
            ({"reply_source": {**env.source, **({"hide_my_email": True} if hide_my_email else {})},
              "text": "Original message reply", "reply_all": False, "quote": False}, expected_from),
        ]:
            pending = await env.call(arguments)
            request_id = request_id_in(pending["content"][0]["text"])
            draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
            assert draft["from"] == sender
            assert draft["to"] == [recipient]
            result, used = await env.finish(pending)
            assert result["structuredContent"]["status"] == "succeeded"
            assert used["mail_receipt"]["from"] == sender
            parsed = BytesParser(policy=policy.default).parsebytes(env.messages[-1][1])
            assert parsed["From"] == sender and parsed["To"] == recipient
            if "reply_source" in arguments:
                assert draft["reply"].get("hide_my_email", False) is hide_my_email
                assert parsed["In-Reply-To"] == env.source["message_id"]
                assert parsed["References"] == "<root@example.test> " + env.source["message_id"]
                assert parsed["Subject"] == "Order  #123"
        assert env.envelopes == ["FROM:<alias@example.test>", f"FROM:<{expected_from}>"]
        assert len(env.messages) == env.events.count("DATA") == 2


@pytest.mark.anyio
async def test_gmail_hme_reply_keeps_its_profile_identity(tmp_path, monkeypatch):
    async with local_mail(tmp_path, monkeypatch, provider="gmail", reply_to=None,
                          original_sender="relay-route@icloud.com",
                          original_to="Hide My Email <hidden-alias@icloud.com>") as env:
        pending = await env.call({"reply_source": {**env.source, "hide_my_email": True}, "text": "HME reply"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["from"] == "mailbox@example.test" and draft["reply"]["hide_my_email"] is True
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        assert used["mail_receipt"]["from"] == "mailbox@example.test"
        parsed = BytesParser(policy=policy.default).parsebytes(env.google.sent[-1])
        assert parsed["From"] == "mailbox@example.test" and parsed["To"] == "relay-route@icloud.com"
        assert parsed["In-Reply-To"] == env.source["message_id"]
        assert env.google.sent_requests[-1]["threadId"] == "a1" and len(env.google.sent) == 1


@pytest.mark.parametrize("reply_to", ["", "one@example.test, two@example.test", "broken@@example.test"])
def test_bad_reply_to_never_falls_back_to_from(reply_to):
    with pytest.raises(ConnectorError):
        _mail_send.reply("me@example.test", {"message_id": "<original@example.test>"},
                         {"message_id": "<original@example.test>", "from": "fallback@example.test", "reply_to": reply_to}, original_subject="")


@pytest.mark.parametrize("subject", ["Subject\r\nBcc: injected@example.test", "Subject\x00suffix"])
def test_original_subject_still_rejects_line_breaks_and_other_controls(subject):
    with pytest.raises(ConnectorError):
        _mail_send.reply("me@example.test", {"message_id": "<original@example.test>"},
                         {"message_id": "<original@example.test>", "from": "reply@example.test"}, original_subject=subject)
