"""Ordinary attachments through the original MCP, approval and mail transports."""
import base64
import hashlib
import json
import time
from email import policy
from email.parser import BytesParser
from types import SimpleNamespace

import anyio
import pytest

from agent_gateway.connectors import _mail_send
from agent_gateway.connectors._base import ConnectorError
from agent_gateway.connectors._sent import DELAY, SentCopies
from agent_gateway.connectors.imap_mail import Mailbox
from helpers import TOKEN_A
from passkey_helpers import request_id_in
from test_admin import rpc
from test_mail_send import local_mail
from test_sent_copies import copies_of


def file(name, raw, content_type=None):
    return {"filename": name, "content_base64": base64.b64encode(raw).decode(),
            **({"content_type": content_type} if content_type else {})}


def samples():
    return [file("example.pdf", b"%PDF-1.4\nsynthetic\n%%EOF", "application/pdf"),
            file("文字" * 153 + ".txt", "合成文本\n".encode(), 'text/plain; charset=utf-8; name="spoof.txt"'),
            file("folder/image.png", b"\x89PNG\r\n\x1a\nsynthetic", "image/png"),
            file("archive.zip", b"PK\x03\x04synthetic", "application/zip"),
            file("random.bin", bytes(range(256))), file("empty", b""),
            file("original.eml", b"From: synthetic@example.test\r\n\r\nopaque", "message/rfc822"),
            file("mixed.bin", b"--declared\r\nopaque", "multipart/mixed; boundary=declared")]


def check_mime(wire, files):
    parsed = BytesParser(policy=policy.default).parsebytes(wire)
    assert not parsed.defects
    attached = list(parsed.iter_attachments())
    assert len(attached) == len(files)
    for part, expected in zip(attached, files):
        raw, meta = _mail_send.attachment(expected)
        assert not part.defects
        assert part.get_payload(decode=True) == raw
        assert part.get_filename() == expected["filename"]
        assert part.get_param("name") == expected["filename"]
        assert part.get_content_disposition() == "attachment"
        assert str(part["Content-Type"]) == meta["content_type"]
        if expected.get("content_type", "").startswith(("message/", "multipart/")):
            assert part.get_content_type() == "application/octet-stream"
    if len(files) > 1:
        assert attached[1].get_content_charset() == "utf-8"
    return parsed


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["gmail", "smtp"])
async def test_attachments_new_and_reply_bound_preview_mime_and_sent(tmp_path, monkeypatch, provider):
    files = samples()
    async with local_mail(tmp_path, monkeypatch, provider=provider) as env:
        for mode in ("new", "reply"):
            args = {"text": "Body", "html": "<p>Body</p>", "attachments": files}
            args.update({"reply_source": env.source} if mode == "reply" else
                        {"to": ["ok@example.test"], "subject": "Files"})
            pending = await env.call(args)
            request_id = request_id_in(pending["content"][0]["text"])
            view = (await env.page.view(request_id))[1]
            assert "content_base64" not in json.dumps(view)
            meta = view["preview"]["mail_send"]["attachments"]
            assert view["arguments"]["attachments"] == meta
            assert [m["size"] for m in meta] == [len(base64.b64decode(f["content_base64"])) for f in files]
            assert [m["sha256"] for m in meta] == [hashlib.sha256(base64.b64decode(f["content_base64"])).hexdigest() for f in files]
            assert "spoof.txt" not in json.dumps(meta)
            count = len(env.messages) + len(env.google.sent)
            result, used = await env.finish(pending)
            assert result["structuredContent"]["status"] == "succeeded"
            assert used["arguments"] is None and used["preview"] is None
            assert len(env.messages) + len(env.google.sent) == count + 1
            wire = env.google.sent[-1] if provider == "gmail" else env.messages[-1][1]
            parsed = check_mime(wire, files)
            if mode == "reply":
                assert parsed["In-Reply-To"] == env.source["message_id"]
                assert parsed["References"] == "<root@example.test> " + env.source["message_id"]
                assert str(parsed["Subject"]) == str(env.original["Subject"])
            if provider == "gmail":
                assert env.google.uploads[-1]["type"] == "multipart/related"
                assert env.google.sent_requests[-1] == ({"threadId": "a1"} if mode == "reply" else {})
            else:
                copies = SentCopies(env.gateway.upstreams["mail-a"].state_dir,
                                    f"{env.imap.user}@localhost:{env.imap.front.port}",
                                    Mailbox("localhost", env.imap.front.port, env.imap.user, env.imap.password)._connect,
                                    clock=lambda: time.time() + DELAY)
                copies.run_once()
                saved, = copies_of(env.imap, used["mail_receipt"]["message_id"])["Sent"]
                assert saved[1] == wire and not copies.pending()
                check_mime(saved[1], files)


@pytest.mark.anyio
@pytest.mark.parametrize("provider,size", [("gmail", 25_000_000), ("smtp", 5_000_000)])
async def test_large_file_original_mcp_passkey_and_mail_transport(tmp_path, monkeypatch, provider, size):
    raw = b"synthetic" * (size // 9) + b"x" * (size % 9)
    files = [file("large.bin", raw)]
    async with local_mail(tmp_path, monkeypatch, provider=provider) as env:
        pending = await env.call({"to": ["ok@example.test"], "subject": "Large", "text": "Synthetic", "attachments": files})
        assert not env.google.sent and not env.messages
        result, used = await env.finish(pending)
        assert result["structuredContent"]["status"] == "succeeded"
        wire = env.google.sent[0] if provider == "gmail" else env.messages[0][1]
        check_mime(wire, files)
        if provider == "gmail":
            assert env.google.uploads[0]["size"] < 36_700_160
        else:
            copies = SentCopies(env.gateway.upstreams["mail-a"].state_dir,
                                f"{env.imap.user}@localhost:{env.imap.front.port}",
                                Mailbox("localhost", env.imap.front.port, env.imap.user, env.imap.password)._connect,
                                clock=lambda: time.time() + DELAY)
            copies.run_once()
            saved, = copies_of(env.imap, used["mail_receipt"]["message_id"])["Sent"]
            assert saved[1] == wire and not copies.pending()


@pytest.mark.parametrize("changes", [
    {"filename": "bad\r\nBcc: injected@example.test"}, {"filename": ""},
    {"content_base64": "!!!!"}, {"content_base64": "YQ==="},
    {"content_type": "text/plain\r\nBcc: injected@example.test"},
    {"content_type": "not-a-type"}, {"content_type": "text/plain; broken"},
])
def test_invalid_attachment_fails_before_preparation(changes):
    with pytest.raises(ConnectorError, match="invalid"):
        _mail_send.attachment({**file("valid", b"a"), **changes})


@pytest.mark.anyio
async def test_invalid_bytes_never_create_approval_or_send_and_terminal_cleanup(tmp_path, monkeypatch):
    import agent_gateway.passkey as passkey
    from test_passkey import defer_dispatch
    defer_dispatch(monkeypatch)
    async with local_mail(tmp_path, monkeypatch) as env:
        bad = await env.call({"to": ["ok@example.test"], "subject": "Bad", "text": "Body",
                              "attachments": [file("bad", b"a") | {"content_base64": "broken!"}]})
        assert bad["isError"] and "approval_url" not in json.dumps(bad)
        for decision in ("deny", "cancel", "expire"):
            pending = await env.call({"to": ["ok@example.test"], "subject": decision, "text": "Body", "attachments": samples()})
            request_id = request_id_in(pending["content"][0]["text"])
            view = (await env.page.view(request_id))[1]
            if decision == "expire":
                monkeypatch.setattr(passkey, "_now", lambda: view["expires"] + 1)
            else:
                if decision == "cancel":
                    assert (await env.page.decide("approve", request_id, env.key, origin=env.origin))[0] == 200
                status, detail = await env.page.decide(decision, request_id, env.key, origin=env.origin)
                assert status == 200, detail
            closed = (await env.page.view(request_id))[1]
            assert closed["status"] == {"deny": "denied", "cancel": "cancelled", "expire": "expired"}[decision]
            assert closed["arguments"] is None and closed["preview"] is None
        assert not env.messages and not env.google.sent


@pytest.mark.parametrize("encoded", ["YQ==", "YR==", " YQ==\r\n\t"])
def test_equivalent_base64_spellings_preserve_original_bytes(encoded):
    raw, meta = _mail_send.attachment({"filename": "a", "content_base64": encoded})
    assert raw == b"a" and meta["sha256"] == hashlib.sha256(b"a").hexdigest()


def test_changed_attachment_cannot_use_prepared_approval():
    original = {"to": ["ok@example.test"], "subject": "Bound", "text": "Body", "attachments": [file("a", b"original")]}
    prepared = {**_mail_send.new("sender@example.test", original), "attachments": _mail_send.attachment_metadata(original)}
    changed = {**original, "attachments": [file("a", b"changed")], _mail_send.ARGUMENT: prepared}
    with pytest.raises(ConnectorError):
        _mail_send.message("sender@example.test", changed)


@pytest.mark.anyio
async def test_original_operation_key_rejects_changed_bytes(tmp_path, monkeypatch):
    async with local_mail(tmp_path, monkeypatch, provider="gmail") as env:
        args = {"tool": "gmail_send_message", "connection": "gmail-fixture", "idempotency_key": "attach-bytes-bound",
                "arguments": {"to": ["ok@example.test"], "subject": "Bound", "text": "Body", "attachments": [file("a", b"first")]}}
        first = (await rpc(env.origin, TOKEN_A, "tools/call", {"name": "gateway_call_tool", "arguments": args})).json()
        assert "approval" in json.dumps(first)
        args["arguments"]["attachments"] = [file("a", b"changed")]
        conflict = (await rpc(env.origin, TOKEN_A, "tools/call", {"name": "gateway_call_tool", "arguments": args})).json()
        assert "already bound" in json.dumps(conflict)
        assert not env.google.sent


@pytest.mark.anyio
async def test_sdk_rejects_over_64mib_before_parsing(tmp_path, monkeypatch):
    async with local_mail(tmp_path, monkeypatch, provider="gmail") as env:
        # The SDK refuses Content-Length before reading the body, without allocating a 64 MiB fixture.
        reader = await anyio.connect_tcp("localhost", int(env.origin.rsplit(":", 1)[1]))
        async with reader:
            await reader.send(("POST /mcp HTTP/1.1\r\nHost: " + env.origin.removeprefix("http://")
                               + "\r\nAuthorization: Bearer " + TOKEN_A
                               + "\r\nContent-Type: application/json\r\nContent-Length: 67108865\r\nConnection: close\r\n\r\n").encode())
            response = await reader.receive(4096)
        assert b"413" in response
        assert not env.google.sent


@pytest.mark.anyio
@pytest.mark.parametrize("configured,attachments,mail,expected", [(1, True, True, 900), (1200, True, True, 1200),
                                                                (1, False, True, 1), (1, True, False, 1)])
async def test_attachment_outer_budget_preserves_other_calls(configured, attachments, mail, expected):
    import mcp_types as types
    from agent_gateway.upstream import Upstream
    calls = []
    async def call_tool(name, args, *, read_timeout_seconds):
        # The real AnyIO deadline surrounds the real client call. No 900-second sleep is needed.
        remaining = anyio.current_effective_deadline() - anyio.current_time()
        assert expected + 4 < remaining <= expected + 5
        assert read_timeout_seconds == expected
        await anyio.sleep(0)
        calls.append(name)
        return types.CallToolResult(content=[])
    upstream = Upstream.__new__(Upstream)
    upstream.conn = SimpleNamespace(timeout_seconds=configured, transport="stdio", tools=[SimpleNamespace(upstream="send_message")],
                                    command=["agent_gateway.connectors.gmail" if mail else "other.connector"])
    upstream._client = SimpleNamespace(call_tool=call_tool)
    upstream.blocked = {}
    upstream._limiter = anyio.CapacityLimiter(1)
    result = await upstream.call("send_message", {"attachments": [file("a", b"a")]} if attachments else {})
    assert result.content == [] and calls == ["send_message"]


@pytest.mark.parametrize("attachments", [False, True])
def test_gmail_data_timeout_does_not_change_connection_or_auth(attachments):
    import httpx2
    from agent_gateway.connectors.gmail import Gmail
    calls = []
    def transport(request):
        timeout = request.extensions["timeout"]
        is_upload = request.url.path.startswith("/upload/")
        assert timeout["connect"] == timeout["pool"] == 30
        assert timeout["read"] == timeout["write"] == (600 if is_upload else 30)
        calls.append(request.url.path)
        if request.url.path == "/token":
            from agent_gateway.gmail_scopes import SCOPES
            return httpx2.Response(200, json={"access_token": "fake", "expires_in": 3600, "scope": " ".join(SCOPES["read_send"])})
        if request.url.path.endswith("profile"):
            return httpx2.Response(200, json={"emailAddress": "sender@example.test"})
        return httpx2.Response(200, json={"id": "a1"})
    gmail = Gmail("fake", "fake", "fake", "https://fake.example.test", "https://fake.example.test/token", access="read_send")
    gmail._http.close()
    with httpx2.Client(transport=httpx2.MockTransport(transport), timeout=30) as client:
        gmail._http = client
        gmail.send({"to": ["ok@example.test"], "subject": "Data", "text": "Body", **({"attachments": samples()} if attachments else {})})
    assert calls == ["/token", "/gmail/v1/users/me/profile",
                     "/upload/gmail/v1/users/me/messages/send" if attachments else "/gmail/v1/users/me/messages/send"]


@pytest.mark.parametrize("attachments", [False, True])
def test_smtp_and_sent_data_timeouts_leave_other_stages_at_30(tmp_path, monkeypatch, attachments):
    from test_sent_copies import mail
    with mail(tmp_path, monkeypatch) as env:
        open_smtp = env.submission.open
        stages = []
        def open_and_observe():
            smtp = open_smtp()
            assert smtp.sock.gettimeout() == 30
            for name in ("mail", "rcpt", "data"):
                original = getattr(smtp, name)
                def observed(*args, _name=name, _original=original):
                    stages.append(_name)
                    assert smtp.sock.gettimeout() == (600 if attachments and _name == "data" else 30)
                    return _original(*args)
                setattr(smtp, name, observed)
            return smtp
        env.submission.open = open_and_observe
        result = env.send(**({"attachments": samples()} if attachments else {}))
        assert result["results"][0]["status"] == "accepted" and stages == ["mail", "rcpt", "data"]
        connect = env.copies.connect
        def connect_and_observe():
            imap = connect()
            for name in ("list_folders", "search", "append", "logout"):
                original = getattr(imap, name)
                def observed(*args, _name=name, _original=original, **kwargs):
                    assert imap.socket().gettimeout() == (600 if attachments and _name == "append" else 30)
                    return _original(*args, **kwargs)
                setattr(imap, name, observed)
            return imap
        env.copies.connect = connect_and_observe
        env.later()
        assert not env.copies.pending()


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["gmail", "smtp"])
async def test_attachment_unknown_does_not_resend_on_key_readback(tmp_path, monkeypatch, provider):
    async with local_mail(tmp_path, monkeypatch, provider=provider, disconnect=provider == "smtp") as env:
        env.google.send_status = 503
        pending = await env.call({"to": ["ok@example.test"], "subject": "Unknown", "text": "Body", "attachments": samples()})
        result, _ = await env.finish(pending)
        assert result["structuredContent"]["status"] == "execution_unknown"
        assert len(env.google.sent) + len(env.messages) == 1


def test_gmail_rejects_final_mime_over_official_limit_before_upload(monkeypatch):
    import httpx2
    from agent_gateway.connectors.gmail import Gmail
    from email.message import EmailMessage
    gmail = Gmail("fake", "fake", "fake", "https://fake.example.test", "https://fake.example.test/token", access="read_send")
    gmail._http.close()
    monkeypatch.setattr(gmail, "get", lambda _: {"emailAddress": "sender@example.test"})
    monkeypatch.setattr(gmail, "_token", lambda: "fake")
    message = EmailMessage()
    monkeypatch.setattr(message, "as_bytes", lambda **_: bytes(36_700_161))
    monkeypatch.setattr(_mail_send, "message", lambda *_: (message, {}, {}))
    def never_upload(request):
        pytest.fail("An oversized MIME message reached the API")
    with httpx2.Client(transport=httpx2.MockTransport(never_upload)) as client:
        gmail._http = client
        with pytest.raises(ConnectorError, match="35 MiB"):
            gmail.send({"attachments": [file("a", b"a")]})


@pytest.mark.anyio
@pytest.mark.parametrize("provider", ["gmail", "smtp"])
async def test_invalid_attachment_shapes_report_fields_without_file_bytes(tmp_path, monkeypatch, provider):
    encoded = base64.b64encode(b"synthetic-private-file-marker" * 200).decode()
    attachment = {"filename": "sample.bin", "content_base64": encoded}
    malformed = [
        (attachment, "attachments", "array"),
        (encoded, "attachments", "array"),
        ([{**attachment, "content_base64": {"nested": encoded}}], "attachments.0.content_base64", "string"),
        ([{**attachment, "filename": {"nested": encoded}}], "attachments.0.filename", "string"),
        ([{**attachment, "content_type": [encoded]}], "attachments.0.content_type", "string"),
        ([{"content_base64": encoded}], "attachments.0", "object"),
        ([{**attachment, "unexpected": encoded}], "attachments.0", "object"),
    ]
    async with local_mail(tmp_path, monkeypatch, provider=provider) as env:
        for i, (files, path, expected) in enumerate(malformed):
            args = {"tool": "gmail_send_message" if provider == "gmail" else "mail_send_message",
                    "connection": "gmail-fixture" if provider == "gmail" else "mail-a",
                    "idempotency_key": f"invalid-attachment-shape-{i}",
                    "arguments": {"to": ["ok@example.test"], "subject": "Invalid", "text": "Body", "attachments": files}}
            result = (await rpc(env.origin, TOKEN_A, "tools/call", {"name": "gateway_call_tool", "arguments": args})).json()["result"]
            text = result["content"][0]["text"]
            assert result["isError"] and encoded[:32] not in text
            assert path in text and expected in text
        args["arguments"] = [attachment]
        result = (await rpc(env.origin, TOKEN_A, "tools/call", {"name": "gateway_call_tool", "arguments": args})).json()["result"]
        text = result["content"][0]["text"]
        assert result["isError"] and encoded[:32] not in text
        assert "arguments" in text and "object" in text
        assert not env.messages and not env.google.sent
        with env.gateway.approver._db() as db:
            assert db.execute("SELECT count(*) FROM requests").fetchone()[0] == 0
        assert encoded[:32] not in env.gateway.cfg.audit.path.read_text()
