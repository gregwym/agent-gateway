"""Saved webhook tests use synthetic data and the real administrator confirmation."""
import hashlib
import hmac
import json
import logging
import ssl
import threading
from types import SimpleNamespace

import anyio
import httpx2
import pytest

from agent_gateway import cli
from agent_gateway.config import load_config
from agent_gateway.connectors import _mail_events
from agent_gateway.connectors._mail_events import DeliveryTarget
from service_helpers import TLSFront, WebhookReceiver, localhost_certificate
from test_admin import change, setup, state, web_gateway

pytestmark = pytest.mark.anyio
KEY = "synthetic-webhook-test-key"


def capture_serve_logs(monkeypatch, caplog):
    class StopAfterLogging(Exception):
        pass

    def stop(_):
        raise StopAfterLogging

    def capture(*, level, format):
        caplog.set_level(level)
        monkeypatch.setattr(caplog.handler, "formatter", logging.Formatter(format))

    with monkeypatch.context() as patch:
        patch.setattr(logging, "basicConfig", capture)
        patch.setattr(cli, "load_config", stop)
        with pytest.raises(StopAfterLogging):
            cli.cmd_serve(SimpleNamespace(config=None))
    assert logging.getLogger("httpx2").getEffectiveLevel() == logging.INFO
    return caplog


@pytest.mark.parametrize("query", ["", "?mode=review", "?mode=review&route=a%2Fb%20c&literal=%252F&plus=a+b&empty=&dup=1&dup=2&token=synthetic-query-credential%2Fprivate"],
                         ids=["plain", "query", "encoded-query"])
async def test_saved_webhook_requires_confirmation_and_sends_once_over_verified_https(tmp_path, monkeypatch, query, caplog):
    serve_logs = capture_serve_logs(monkeypatch, caplog)
    class ExactReceiver(WebhookReceiver):
        def __init__(self):
            self.request_targets = []
            super().__init__(KEY)

        async def _receive(self, request):
            self.request_targets.append(request.scope["raw_path"] +
                                        (b"?" + request.scope["query_string"] if request.scope["query_string"] else b""))
            return await super()._receive(request)

    receiver = ExactReceiver()
    cert, key = localhost_certificate(tmp_path / "tls")
    front = TLSFront(cert, key, receiver.port)
    url = f"https://localhost:{front.port}{receiver.PATH}{query}"
    client = httpx2.Client
    try:
        # A certificate outside the trust store must still be rejected.
        assert _mail_events.test_event(DeliveryTarget(url, "configured.event", KEY)) == {"ok": False, "status": None}
        assert not receiver.attempts
        context = ssl.create_default_context(cafile=str(cert))
        monkeypatch.setattr(_mail_events.httpx2, "Client", lambda **kw: client(verify=context, **kw))
        async with web_gateway(tmp_path / "gateway") as (gw, http, origin, path):
            operation = "settings/mail-webhooks/test"
            assert (await http.post("/admin/api/" + operation, json={"id": "generic"})).status_code == 401
            await setup(http, origin, path)
            reply = await change(http, "settings/mail-webhooks", id="", new_id="generic", url=url,
                                 event_type="configured.event", secret=KEY, connections=[])
            assert reply.status_code == 200, reply.text
            before = await state(http)
            assert before["mail_webhooks"]["targets"][0]["url"] == url
            body = {"id": "generic", "revision": before["revision"]}
            pending = await http.post("/admin/api/" + operation, json=body)
            assert pending.status_code == 403 and pending.json()["error"] == "admin_confirmation_required"
            csrf = http.headers.pop("X-CSRF-Token")
            assert (await http.post("/admin/api/" + operation, json=body)).status_code == 403
            http.headers["X-CSRF-Token"] = csrf
            assert not receiver.attempts

            queue = load_config(path).audit.path.parent / "connectors" / "synthetic" / _mail_events.WEB_STATE
            queue.parent.mkdir(parents=True)
            queued = b'{"cursor":{"history_id":"123"},"queues":{"target":[{"id":"pending"}]}}'
            queue.write_bytes(queued)
            reply = await change(http, operation, id="generic")
            assert reply.status_code == 200 and reply.json() == {"ok": True, "status": 202}
            assert receiver.events == [{"type": "configured.event", "occurredAt": receiver.events[0]["occurredAt"],
                                        "data": {"test": True}}]
            headers, = receiver.headers
            for suffix in ("timestamp", "delivery-id", "signature"):
                assert headers["x-webhook-" + suffix] == headers["x-openbot-" + suffix]

            for status in (401, 500, 307):
                receiver.statuses = [status]
                reply = await change(http, operation, id="generic")
                assert reply.json() == {"ok": False, "status": status}
            await anyio.sleep(0.1)
            assert [status for _, status in receiver.attempts] == [202, 401, 500, 307]
            assert len({delivery for delivery, _ in receiver.attempts}) == 4
            assert receiver.request_targets == [(receiver.PATH + query).encode()] * 4
            assert (await state(http))["revision"] == before["revision"]
            assert list(path.parent.rglob(_mail_events.WEB_STATE)) == [queue]
            assert queue.read_bytes() == queued
            assert (await change(http, operation, id="missing")).status_code == 404
            assert (await change(http, operation, id="generic", url=url)).status_code == 400
            assert len(receiver.attempts) == 4
            assert KEY not in gw.audit_text() and "admin_mail_webhook_test" in gw.audit_text()
            assert KEY.encode() not in (path.parent / "admin.enc").read_bytes()

        class Source:
            key = "message_ids"

            def account(self):
                return "synthetic-account"

            def check(self, cursor, checked_at):
                return ([] if cursor is None else ["a1"]), {}, {"position": 1}

        watcher = _mail_events.MailEvents(tmp_path / "background", "synthetic-mailbox", Source(),
                                          {"generic": DeliveryTarget(url, "configured.event", KEY)})
        try:
            watcher.run_once()
            watcher.run_once()
        finally:
            watcher._http.close()
        assert receiver.request_targets == [(receiver.PATH + query).encode()] * 5
        assert receiver.events[-1]["data"] == {"mailbox": "synthetic-mailbox", "message_ids": ["a1"]}
        for headers in receiver.headers:
            for suffix in ("timestamp", "delivery-id", "signature"):
                assert headers["x-webhook-" + suffix] == headers["x-openbot-" + suffix]
        logs = serve_logs.text
        assert "mode=review" not in logs and "synthetic-query-credential" not in logs
        assert KEY not in logs
        assert f'POST https://localhost:{front.port}{receiver.PATH} "HTTP/1.1 202' in logs
        # Requests outside webhook delivery retain their ordinary client logging.
        with httpx2.Client(transport=httpx2.MockTransport(lambda request: httpx2.Response(204))) as unrelated:
            unrelated.get("https://ordinary.example.test/?visible=ordinary")
        assert "visible=ordinary" in serve_logs.text
    finally:
        front.close()
        receiver.close()


@pytest.mark.parametrize("status", [202, 307, 401, 500, None])
def test_shared_sender_does_not_follow_redirects_read_response_bodies_or_retry(monkeypatch, status):
    requests = []

    class UnreadableBody(httpx2.SyncByteStream):
        def __iter__(self):
            raise AssertionError("The receiver's response body must not be read")

    def receive(request):
        requests.append(request)
        assert request.url == "https://generic.example.test/events"
        body = json.loads(request.content)
        assert body["type"] == "configured.event" and body["data"] == {"test": True}
        for prefix in ("x-webhook", "x-openbot"):
            signed = (request.headers[prefix + "-timestamp"] + "." + request.headers[prefix + "-delivery-id"] + ".").encode()
            expected = "sha256=" + hmac.new(KEY.encode(), signed + request.content, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(request.headers[prefix + "-signature"], expected)
        if status is None:
            raise httpx2.ConnectTimeout("synthetic network failure", request=request)
        return httpx2.Response(status, headers={"Location": "https://canary.example.test/"}, stream=UnreadableBody())

    client = httpx2.Client
    monkeypatch.setattr(_mail_events.httpx2, "Client", lambda **kw: client(transport=httpx2.MockTransport(receive), **kw))
    result = _mail_events.test_event(DeliveryTarget("https://generic.example.test/events", "configured.event", KEY))
    assert result == {"ok": status is not None and 200 <= status < 300, "status": status}
    assert len(requests) == 1


async def test_a_slow_test_receiver_does_not_block_the_management_page(tmp_path, monkeypatch):
    started, release = threading.Event(), threading.Event()

    def delayed(target):
        started.set()
        assert release.wait(5)
        return {"ok": True, "status": 202}

    monkeypatch.setattr(_mail_events, "test_event", delayed)
    async with web_gateway(tmp_path) as (_, http, origin, path):
        await setup(http, origin, path)
        assert (await change(http, "settings/mail-webhooks", id="", new_id="slow",
                             url="https://slow.example.test/events", event_type="mail.new", secret=KEY,
                             connections=[])).status_code == 200

        async def send():
            assert (await change(http, "settings/mail-webhooks/test", id="slow")).json()["ok"]

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(send)
            try:
                with anyio.fail_after(2):
                    while not started.is_set():
                        await anyio.sleep(0.01)
                    assert (await state(http))["mail_webhooks"]["targets"][0]["id"] == "slow"
            finally:
                release.set()
