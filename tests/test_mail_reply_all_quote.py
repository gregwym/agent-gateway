"""Reply-all and original-text quoting through both bundled senders."""
from __future__ import annotations

import json
import time
from contextlib import asynccontextmanager
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses
from types import SimpleNamespace

import pytest

from agent_gateway.connectors import _mail_send
from agent_gateway.connectors._base import ConnectorError
from agent_gateway.connectors.imap_mail import _pick_text_part, _text_part_spec
from helpers import TOKEN_A, prepare, running_gateway
from passkey_helpers import Authenticator, Page, approval_config, request_id_in
from service_helpers import FakeGoogle, free_port, mail_account
from test_admin import rpc
from test_connector_gmail import CLIENT_ID, CLIENT_SECRET, REFRESH_A, gmail_connection
from test_connector_mail import fill, flags_of
from test_imap_operations import direct, extended_connection
from test_smtp import smtp_server

SELF = {"smtp": "account@example.test", "gmail": "mailbox@example.test"}
ORIGINAL_ID = "<original@example.test>"


def make_original(self_addr: str, *, sender="Alice <alice@example.test>",
                  to: str | None = None, cc: str | None = None, body: str = "Original line 1\nOriginal line 2",
                  subject="Order #123", **headers: str) -> EmailMessage:
    out = EmailMessage()
    out["Subject"], out["From"], out["To"] = subject, sender, to if to is not None else f"Me <{self_addr}>, Bob <bob@example.test>"
    if cc is not None:
        out["Cc"] = cc
    else:
        out["Cc"] = "Carol <carol@example.test>, Dave <dave@example.test>"
    out["Date"] = "Tue, 03 Nov 2026 09:30:00 +0000"
    out["Message-ID"] = ORIGINAL_ID
    for name, value in headers.items():
        out[name.replace("_", "-")] = value
    out.set_content(body)
    return out


@asynccontextmanager
async def reply_mail(tmp_path, monkeypatch, provider="smtp", *, original_factory=None, direct_send=False,
                     mailbox_email=None, mailbox_aliases=None, send_restriction=None, max_message_bytes=None,
                     imap_login="account@example.test", smtp_sender=None):
    google = FakeGoogle()
    account = google.add_account(REFRESH_A, CLIENT_ID, CLIENT_SECRET, scope=f"{FakeGoogle.READONLY} {FakeGoogle.SEND}")
    self_addr = SELF[provider]
    factory = original_factory or (lambda addr: make_original(addr))
    original = factory(self_addr)
    google.add_message(REFRESH_A, "a1", original.as_bytes())
    try:
        with mail_account(tmp_path / "imap", imap_login, "fake-app-password") as imap:
            fill(imap, original)
            with direct(imap) as inspect:
                info = inspect.select_folder("INBOX", readonly=True)
                uid, = inspect.search(["HEADER", "Message-ID", ORIGINAL_ID])
            source = ({"mailbox": "INBOX", "uidvalidity": int(info[b"UIDVALIDITY"]), "uid": uid, "message_id": ORIGINAL_ID}
                      if provider == "smtp" else {"id": "a1", "message_id": ORIGINAL_ID})
            with smtp_server(tmp_path / "smtp", cert_pair=(imap.cert, imap.cert.parent / "key.pem")) as (smtp_port, cert, events, messages, envelopes):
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
                for conn in (smtp, gmail):
                    if mailbox_email:
                        conn["mailbox_email"] = mailbox_email
                    if mailbox_aliases:
                        conn["mailbox_aliases"] = list(mailbox_aliases)
                selected = smtp if provider == "smtp" else gmail
                send_tool = next(t for t in selected["tools"] if t["upstream"] == "send_message")
                if send_restriction:
                    send_tool.update(send_restriction)
                if max_message_bytes:
                    selected["env"]["IMAP_MAX_MESSAGE_BYTES" if provider == "smtp" else "GMAIL_MAX_MESSAGE_BYTES"] = str(max_message_bytes)
                raw["connections"] = [smtp, gmail]
                raw["policy"] = [
                    {"principals": ["person_a"], "connection": c["id"],
                     "tools": [t["name"] for t in c["tools"] if t["upstream"] != "send_message"], "effect": "allow"}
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

                    yield SimpleNamespace(call=call, finish=finish, page=page, key=key, origin=origin,
                                          gateway=gw.app.state.runtime.gateway, source=source, original=original,
                                          messages=messages, google=google, account=account, imap=imap, events=events,
                                          envelopes=envelopes, provider=provider, self_addr=self_addr,
                                          audit_text=gw.audit_text)
    finally:
        google.close()


def parsed_wire(env):
    wire = env.messages[-1][1] if env.provider == "smtp" else env.google.sent[-1]
    return wire, BytesParser(policy=policy.default).parsebytes(wire)


def addresses(value: str | None) -> list[str]:
    return [addr for _name, addr in getaddresses([value or ""]) if addr]


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_defaults_to_all_recipients_and_quotes_original(tmp_path, monkeypatch, provider):
    env_factory = reply_mail(tmp_path, monkeypatch, provider)
    async with env_factory as env:
        pending = await env.call({"reply_source": env.source, "text": "My reply"})
        request_id = request_id_in(pending["content"][0]["text"])
        view = (await env.page.view(request_id))[1]
        draft = view["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test", "bob@example.test"]
        assert draft["cc"] == ["carol@example.test", "dave@example.test"]
        assert draft["bcc"] == []
        assert draft["reply_all"] is True and draft["quote"] is True and draft["notes"] == []
        assert draft["quote_text"] == (
            "On Tue, 03 Nov 2026 09:30:00 +0000, Alice <alice@example.test> wrote:\n"
            "> Original line 1\n> Original line 2"
        )
        assert env.self_addr not in [v.lower() for v in draft["to"] + draft["cc"] + draft["bcc"]]
        assert not env.messages and not env.google.sent
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        assert used["arguments"] is None and used["preview"] is None
        wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test", "bob@example.test"]
        assert addresses(parsed["Cc"]) == ["carol@example.test", "dave@example.test"]
        assert parsed["Bcc"] is None
        assert parsed["In-Reply-To"] == ORIGINAL_ID
        assert parsed["References"] == ORIGINAL_ID
        assert parsed["Subject"] == "Order #123"
        plain = parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").rstrip("\n")
        assert plain == "My reply\n\n" + draft["quote_text"]
        if provider == "gmail":
            assert env.google.sent_requests[-1]["threadId"] == "a1"
        else:
            assert parsed["Bcc"] is None

        # Hide My Email replies keep only the relay/sender address, never the other original recipients.
        pending = await env.call({"reply_source": {**env.source, "hide_my_email": True}, "text": "HME"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test"] and draft["cc"] == [] and draft["bcc"] == []
        assert "hide_my_email" in draft["notes"] and draft["reply_all"] is False
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test"] and parsed["Cc"] is None


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_options_off_restore_single_reply_and_plain_body(tmp_path, monkeypatch, provider):
    async with reply_mail(tmp_path, monkeypatch, provider) as env:
        result = await env.call({"reply_source": env.source, "text": "Only me", "reply_all": False})
        request_id = request_id_in(result["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test"] and draft["cc"] == [] and draft["reply_all"] is False and draft["quote"] is True
        await env.finish(result)
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test"] and parsed["Cc"] is None
        assert "> Original line 1" in parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").replace("\r\n", "\n")

        result = await env.call({"reply_source": env.source, "text": "No quote", "quote": False})
        request_id = request_id_in(result["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test", "bob@example.test"]
        assert draft["cc"] == ["carol@example.test", "dave@example.test"]
        assert draft["quote"] is False and draft["quote_text"] == ""
        await env.finish(result)
        wire, parsed = parsed_wire(env)
        assert parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").rstrip("\n") == "No quote"

        result = await env.call({"reply_source": env.source, "text": "Legacy shape", "reply_all": False, "quote": False})
        request_id = request_id_in(result["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test"] and draft["cc"] == [] and draft["bcc"] == []
        assert draft["quote_text"] == "" and draft["notes"] == []
        await env.finish(result)
        wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test"] and parsed["Cc"] is None
        assert parsed["In-Reply-To"] == ORIGINAL_ID and parsed["References"] == ORIGINAL_ID
        assert parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").rstrip("\n") == "Legacy shape"
        expected_headers = {"from", "to", "subject", "in-reply-to", "references", "mime-version", "content-type", "content-transfer-encoding"}
        if provider == "smtp":
            expected_headers |= {"date", "message-id"}
        assert {key.lower() for key in parsed.keys()} == expected_headers


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_all_removes_own_aliases_case_insensitively_and_dedupes(tmp_path, monkeypatch, provider):
    def original(addr):
        return make_original(addr,
                             to=f"Me <{addr}>, ALIAS@EXAMPLE.TEST, Bob <bob@example.test>, Bob <BOB@example.test>, alias@example.test",
                             cc=f"Bob <bob@example.test>, Carol <carol@example.test>, Self <{addr.upper()}>")
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original,
                          mailbox_email="account@example.test", mailbox_aliases=["alias@example.test"]) as env:
        pending = await env.call({"reply_source": env.source, "text": "Dedupe",
                                  "cc": [env.self_addr.upper(), "carol@example.test", "extra@example.test"],
                                  "bcc": [env.self_addr.upper(), "blind@example.test"]})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test", "bob@example.test"]
        assert draft["cc"] == ["carol@example.test", env.self_addr.upper(), "extra@example.test"]
        assert draft["bcc"] == ["blind@example.test"]
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test", "bob@example.test"]
        assert [a.lower() for a in addresses(parsed["Cc"])] == ["carol@example.test", env.self_addr, "extra@example.test"]
        if provider == "gmail":
            assert [a.lower() for a in addresses(parsed.get("Bcc"))] == ["blind@example.test"]
        else:
            assert parsed["Bcc"] is None


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_restricted_cc_keeps_single_reply_and_notes_it(tmp_path, monkeypatch, provider):
    async with reply_mail(tmp_path, monkeypatch, provider, send_restriction={"pin": {"cc": ["extra@example.test"]}}) as env:
        pending = await env.call({"reply_source": env.source, "text": "One person"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test"] and draft["cc"] == ["extra@example.test"] and draft["bcc"] == []
        assert draft["reply_all"] is False and "cc_restricted" in draft["notes"]
        await env.finish(pending)
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test"] and addresses(parsed["Cc"]) == ["extra@example.test"]


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_html_reply_contains_escaped_quote_in_blockquote(tmp_path, monkeypatch, provider):
    def original(addr):
        return make_original(addr, body="<script>alert(1)</script>\n<img src=x onerror=alert(2)>")
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        args = {"reply_source": env.source, "text": "Plain answer",
                "html": "<p>Hello <b>there</b></p>"}
        pending = await env.call(args)
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert "<script>" in draft["quote_text"] and "<img src=x" in draft["quote_text"]
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        assert parsed.get_content_type() == "multipart/alternative"
        plain = parsed.get_body(("plain",)).get_content().replace("\r\n", "\n")
        html = parsed.get_body(("html",)).get_content().replace("\r\n", "\n")
        assert plain.rstrip("\n") == "Plain answer\n\n" + draft["quote_text"]
        assert "<p>Hello <b>there</b></p>" in html
        assert "<blockquote>" in html and "</blockquote>" in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "&lt;img src=x onerror=alert(2)&gt;" in html
        quote_html = html.split("<blockquote>", 1)[1].split("</blockquote>", 1)[0]
        assert "<script" not in quote_html and "<img" not in quote_html


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_original_html_charset_missing_body_truncation_and_large_attachment(tmp_path, monkeypatch, provider):
    # HTML-only original in a Chinese non-UTF-8 charset.
    def html_original(addr):
        out = EmailMessage()
        out["Subject"], out["From"], out["To"], out["Date"], out["Message-ID"] = (
            "中文", "Alice <alice@example.test>", f"{addr}, Bob <bob@example.test>",
            "Tue, 03 Nov 2026 09:30:00 +0000", ORIGINAL_ID)
        out.set_content("<html><body><p>您好，这是中文正文。</p><script>bad()</script></body></html>",
                        subtype="html", charset="gb18030")
        return out
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=html_original) as env:
        pending = await env.call({"reply_source": env.source, "text": "收到"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert "您好，这是中文正文。" in draft["quote_text"] and "bad()" not in draft["quote_text"]
        await env.finish(pending)
        _wire, parsed = parsed_wire(env)
        assert "> 您好，这是中文正文。" in parsed.get_body(("plain",)).get_content().replace("\r\n", "\n")

    # No readable body at all, only a text attachment: still send, without a quote, and note it for the approver.
    def attachment_only(addr):
        out = EmailMessage()
        out["Subject"], out["From"], out["To"], out["Date"], out["Message-ID"] = (
            "Attachment only", "Alice <alice@example.test>", f"{addr}, Bob <bob@example.test>",
            "Tue, 03 Nov 2026 09:30:00 +0000", ORIGINAL_ID)
        out.add_attachment(b"ATTACHMENT-ONLY-SECRET", maintype="text", subtype="plain", filename="only.txt")
        return out
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=attachment_only) as env:
        pending = await env.call({"reply_source": env.source, "text": "No text"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["quote_text"] == "" and "no_quote_text" in draft["notes"]
        await env.finish(pending)
        _wire, parsed = parsed_wire(env)
        assert parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").rstrip("\n") == "No text"

    # Overlong original text: truncate the quote with the marker, not the caller's text budget.
    def long_original(addr):
        return make_original(addr, body="x" * 250_000)
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=long_original) as env:
        pending = await env.call({"reply_source": env.source, "text": "Short"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert len(draft["quote_text"]) <= 200_000
        assert draft["quote_text"].endswith("\n[Quoted message truncated]")
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"

    # A 25 MB attachment must not be downloaded during IMAP preparation or break the 8 second budget.
    def large_original(addr):
        out = make_original(addr, body="Small text next to a big file")
        out.add_attachment(b"a" * 25_000_000, maintype="application", subtype="octet-stream", filename="large.bin")
        return out
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=large_original) as env:
        before = flags_of(env.imap, "Order #123") if provider == "smtp" else ()
        started = time.monotonic()
        pending = await env.call({"reply_source": env.source, "text": "Fast"})
        elapsed = time.monotonic() - started
        assert "approvals/r/" in pending["content"][0]["text"], pending
        assert elapsed < 8, elapsed
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert "> Small text next to a big file" in draft["quote_text"]
        if provider == "smtp":
            assert b"\\Seen" not in before
            assert flags_of(env.imap, "Order #123") == before
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_html_body_with_text_attachment_quotes_the_body_not_the_attachment(tmp_path, monkeypatch, provider):
    secret = "TEXT-ATTACHMENT-MUST-NOT-BE-QUOTED"

    def original(addr):
        out = EmailMessage()
        out["Subject"], out["From"], out["To"], out["Cc"], out["Date"], out["Message-ID"] = (
            "HTML with text file", "Alice <alice@example.test>", f"Me <{addr}>, Bob <bob@example.test>",
            "Carol <carol@example.test>", "Tue, 03 Nov 2026 09:30:00 +0000", ORIGINAL_ID)
        out.set_content("<html><body><p>HTML body, not the attachment.</p></body></html>", subtype="html")
        out.add_attachment(secret.encode(), maintype="text", subtype="plain", filename="note.txt")
        return out

    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        pending = await env.call({"reply_source": env.source, "text": "Reply"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert "> HTML body, not the attachment." in draft["quote_text"]
        assert secret not in draft["quote_text"]
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        plain = parsed.get_body(("plain",)).get_content().replace("\r\n", "\n")
        assert "> HTML body, not the attachment." in plain and secret not in plain


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_all_uses_untruncated_original_recipient_headers(tmp_path, monkeypatch, provider):
    to_addrs = [f"to{n:02d}@example.test" for n in range(16)]
    cc_addrs = [f"cc{n:02d}@example.test" for n in range(16)]
    to_header = ", ".join(f"Recipient To {n:02d} " + "x" * 120 + f" <{addr}>" for n, addr in enumerate(to_addrs))
    cc_header = ", ".join(f"Recipient Cc {n:02d} " + "y" * 120 + f" <{addr}>" for n, addr in enumerate(cc_addrs))
    assert len(to_header) > 2000 and len(cc_header) > 2000

    def original(addr):
        return make_original(addr, to=f"Me <{addr}>, {to_header}", cc=cc_header)

    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        pending = await env.call({"reply_source": env.source, "text": "All recipients"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test", *to_addrs]
        assert draft["cc"] == cc_addrs
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == draft["to"]
        assert addresses(parsed["Cc"]) == draft["cc"]


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_reply_over_fifty_recipients_reaches_agent_with_reply_all_hint(tmp_path, monkeypatch, provider):
    to_addrs = [f"many-to{n:02d}@example.test" for n in range(20)]
    cc_addrs = [f"many-cc{n:02d}@example.test" for n in range(35)]
    to_header = ", ".join(f"Many To {n:02d} " + "x" * 180 + f" <{addr}>" for n, addr in enumerate(to_addrs))
    cc_header = ", ".join(f"Many Cc {n:02d} " + "y" * 180 + f" <{addr}>" for n, addr in enumerate(cc_addrs))
    assert len(to_header) > 2000 and len(cc_header) > 2000

    def original(addr):
        return make_original(addr, to=f"Me <{addr}>, {to_header}", cc=cc_header)

    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        result = await env.call({"reply_source": env.source, "text": "Too many"})
        assert result.get("isError") is True, result
        text = result["content"][0]["text"]
        assert "50" in text and "reply_all=false" in text
        assert not env.messages and not env.google.sent
        assert "approvals/r/" not in text

        pending = await env.call({"reply_source": env.source, "text": "Only the sender",
                                  "reply_all": False, "quote": False})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test"] and draft["cc"] == [] and draft["bcc"] == []
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"


@pytest.mark.anyio
async def test_imap_non_email_login_is_skipped_when_removing_own_addresses(tmp_path, monkeypatch):
    def original(_addr):
        return make_original("alias@example.test", to="Me <alias@example.test>, Bob <bob@example.test>",
                             cc="Carol <carol@example.test>, Dave <dave@example.test>")

    async with reply_mail(tmp_path, monkeypatch, "smtp", original_factory=original,
                          imap_login="loginname", smtp_sender="alias@example.test") as env:
        pending = await env.call({"reply_source": env.source, "text": "Reply from alias"})
        request_id = request_id_in(pending["content"][0]["text"])
        draft = (await env.page.view(request_id))[1]["preview"]["mail_send"]
        assert draft["to"] == ["alice@example.test", "bob@example.test"]
        assert draft["cc"] == ["carol@example.test", "dave@example.test"]
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        _wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test", "bob@example.test"]
        assert addresses(parsed["Cc"]) == ["carol@example.test", "dave@example.test"]


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_changed_body_or_cc_after_prepare_stops_with_reply_source_changed(tmp_path, monkeypatch, provider):
    async with reply_mail(tmp_path, monkeypatch, provider) as env:
        if provider == "gmail":
            for old, new in [(b"Original line 1", b"Changed body"), (b"Carol <carol@example.test>", b"Eve <eve@example.test>")]:
                pending = await env.call({"reply_source": env.source, "text": "Must not send " + old.decode()})
                stored = env.account["messages"]["a1"]["raw"]
                assert old in stored
                env.account["messages"]["a1"]["raw"] = stored.replace(old, new)
                try:
                    result, _ = await env.finish(pending)
                finally:
                    env.account["messages"]["a1"]["raw"] = stored
                assert result["structuredContent"]["outcome"] == "reply_source_changed"
                assert not env.google.sent
        else:
            pending = await env.call({"reply_source": env.source, "text": "Must not send"})
            changed = make_original(env.self_addr, body="Changed body")
            with direct(env.imap) as inspect:
                inspect.select_folder("INBOX")
                inspect.add_flags([env.source["uid"]], [b"\\Deleted"])
                inspect.uid_expunge([env.source["uid"]])
            fill(env.imap, changed)
            result, _ = await env.finish(pending)
            assert result["structuredContent"]["outcome"] == "reply_source_changed"
            assert not env.messages


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_quote_text_stays_out_of_audit_errors_and_receipt(tmp_path, monkeypatch, provider):
    marker = "CONFIDENTIAL-ORIGINAL-BODY-7f3a"
    def original(addr):
        return make_original(addr, body=f"Please keep {marker} private")
    async with reply_mail(tmp_path, monkeypatch, provider, original_factory=original) as env:
        pending = await env.call({"reply_source": env.source, "text": "Reply"})
        request_id = request_id_in(pending["content"][0]["text"])
        assert marker in (await env.page.view(request_id))[1]["preview"]["mail_send"]["quote_text"]
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        assert marker not in json.dumps(result)
        assert marker not in json.dumps(used)
        assert marker not in env.audit_text()
        assert used["preview"] is None and marker not in json.dumps(used["mail_receipt"])


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["smtp", "gmail"])
async def test_direct_send_reply_all_quote_and_attachment_together(tmp_path, monkeypatch, provider):
    import base64
    async with reply_mail(tmp_path, monkeypatch, provider, direct_send=True) as env:
        content = base64.b64encode(b"file-bytes").decode()
        result = await env.call({"reply_source": env.source, "text": "Direct", "reply_all": True, "quote": True,
                                 "attachments": [{"filename": "note.txt", "content_base64": content}]})
        assert not result.get("isError"), result
        wire, parsed = parsed_wire(env)
        assert addresses(parsed["To"]) == ["alice@example.test", "bob@example.test"]
        assert addresses(parsed["Cc"]) == ["carol@example.test", "dave@example.test"]
        assert "> Original line 1" in parsed.get_body(("plain",)).get_content().replace("\r\n", "\n").replace("\r\n", "\n")
        assert len(parsed.get_payload()) >= 2
        assert len(env.messages) + len(env.google.sent) == 1


# ---- Unit coverage for recipient rules and quoting primitives ----

def _prepared(sender="me@example.test", *, headers=None, **kwargs):
    base_headers = {"message_id": ORIGINAL_ID, "from": "Alice <alice@example.test>",
                    "to": "me@example.test, Bob <bob@example.test>", "cc": "Carol <carol@example.test>",
                    "date": "Tue, 03 Nov 2026 09:30:00 +0000"}
    if headers is not None:
        base_headers = {**base_headers, **headers}
    kwargs.setdefault("body_text", "Original body")
    return _mail_send.reply(sender, {"message_id": ORIGINAL_ID}, base_headers, original_subject="Sub", **kwargs)


def test_reply_recipient_rules_have_written_precedence_and_fallbacks():
    # Reply-To wins over From for the reply address; the original From is not also added.
    p = _prepared(headers={"reply_to": "Reply <reply@example.test>"}, body_text="", own_addresses=("me@example.test",))
    assert p["to"] == ["reply@example.test", "bob@example.test"] and p["cc"] == ["carol@example.test"]

    # Replying to a message sent by me: the original To/Cc remain; Cc moves to To when To becomes empty.
    p = _prepared("me@example.test", headers={"from": "Me <me@example.test>", "to": "Bob <bob@example.test>",
                                              "cc": "Carol <carol@example.test>"})
    assert p["to"] == ["bob@example.test"] and p["cc"] == ["carol@example.test"]
    p = _prepared("me@example.test", headers={"from": "Me <me@example.test>", "to": "ME@EXAMPLE.TEST",
                                              "cc": "Carol <carol@example.test>"})
    assert p["to"] == ["carol@example.test"] and p["cc"] == [] and p["bcc"] == []
    p = _prepared("me@example.test", headers={"from": "Me <me@example.test>", "to": "me@example.test", "cc": ""})
    assert p["to"] == ["me@example.test"] and p["cc"] == []
    # Original To/Cc unparseable entries are skipped without failing; the count is recorded for the page.
    p = _prepared(headers={"to": "undisclosed-recipients:;, Bob <bob@example.test>", "cc": "undisclosed-recipients:;"})
    assert p["to"] == ["alice@example.test", "bob@example.test"] and p["cc"] == []
    assert "skipped_recipients:2" in p["notes"]
    # Caller cc/bcc are added after the original Cc, and the caller's own address there is kept.
    p = _prepared(own_addresses=("me@example.test",), caller_cc=("me@example.test", "carol@example.test", "extra@example.test"),
                  caller_bcc=("me@example.test", "blind@example.test"))
    assert p["cc"] == ["carol@example.test", "me@example.test", "extra@example.test"]
    assert p["bcc"] == ["blind@example.test"]  # Cc wins over Bcc for a repeated explicit address
    p = _prepared(own_addresses=("me@example.test",), caller_cc=("carol@example.test",),
                  caller_bcc=("me@example.test", "blind@example.test"))
    assert p["cc"] == ["carol@example.test"]
    assert p["bcc"] == ["me@example.test", "blind@example.test"]
    # Hide My Email and restricted Cc suppress automatic original recipients.
    p = _prepared(headers={}, body_text="x")
    assert p["notes"] == [] and p["reply_all"] is True
    p = _mail_send.reply("me@example.test", {"message_id": ORIGINAL_ID, "hide_my_email": True},
                         {"message_id": ORIGINAL_ID, "from": "Alice <alice@example.test>",
                          "to": "me@example.test, Bob <bob@example.test>", "cc": "Carol <carol@example.test>"},
                         original_subject="Sub", body_text="Original body")
    assert p["to"] == ["alice@example.test"] and p["cc"] == [] and p["reply_all"] is False and "hide_my_email" in p["notes"]
    p = _prepared(auto_recipients=False)
    assert p["to"] == ["alice@example.test"] and p["cc"] == [] and p["reply_all"] is False and "cc_restricted" in p["notes"]


def test_reply_all_over_fifty_recipients_rejects_with_reply_all_hint():
    many = ", ".join(f"user{n}@example.test" for n in range(30))
    with pytest.raises(ConnectorError) as failure:
        _prepared(headers={"to": many, "cc": many.replace("user", "copy")})
    assert failure.value.code == "smtp_recipient_limit" and "reply_all=false" in str(failure.value)


def test_imap_bodystructure_skips_text_attachments_with_tuple_or_string_disposition():
    html_body = (b"text", b"html", (b"charset", b"utf-8"), None, None, b"7bit", 42, 1, None, None, None, None)
    attachments = [
        (b"text", b"plain", (b"charset", b"utf-8"), None, None, b"base64", 20, 1, None,
         (b"attachment", (b"filename", b"note.txt")), None, None),
        (b"text", b"plain", (b"charset", b"utf-8"), None, None, b"base64", 20, 1, None,
         b'attachment; filename="note.txt"', None, None),
    ]
    for attachment in attachments:
        structure = ([attachment, html_body], b"mixed", (b"boundary", b"x"), None, None, None)
        parts = _text_part_spec(structure)
        assert parts == [("html", "2", "utf-8", "7bit", "html")]
        assert _pick_text_part(structure) == ("html", "2", "utf-8", "7bit")


def test_quote_format_truncation_and_html_escaping():
    headers = {"message_id": ORIGINAL_ID, "from": "Alice <alice@example.test>", "to": "me@example.test",
               "date": "Tue, 03 Nov 2026 09:30:00 +0000"}
    p = _mail_send.reply("me@example.test", {"message_id": ORIGINAL_ID}, headers, original_subject="Sub",
                         body_text="a\n\nb", quote=True)
    assert p["quote_text"] == "On Tue, 03 Nov 2026 09:30:00 +0000, Alice <alice@example.test> wrote:\n> a\n> \n> b"
    p = _mail_send.reply("me@example.test", {"message_id": ORIGINAL_ID}, headers, original_subject="Sub",
                         body_text="y" * 250_000, quote=True)
    assert len(p["quote_text"]) <= 200_000 and p["quote_text"].endswith("\n[Quoted message truncated]")
    p = _mail_send.reply("me@example.test", {"message_id": ORIGINAL_ID}, headers, original_subject="Sub",
                         body_text="body", quote=False)
    assert p["quote"] is False and p["quote_text"] == "" and "no_quote_text" not in p["notes"]
    p = _mail_send.reply("me@example.test", {"message_id": ORIGINAL_ID}, headers, original_subject="Sub",
                         body_text="", quote=True)
    assert p["quote"] is True and p["quote_text"] == "" and "no_quote_text" in p["notes"]
