"""New-mail events: what reaches the webhook, when, and what happens when something fails.

Gmail is `FakeGoogle` (documented response shapes, not Google); IMAP is pymap, a real
IMAP server. The receiver checks signatures the way an OpenBot webhook URL does. These
tests do not show how Google, iCloud or OpenBot behave in production.
"""

from __future__ import annotations

import copy
import fcntl
import json
import shutil
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from types import SimpleNamespace

import anyio
import pytest
import yaml
from helpers import SECRETS as BASE_SECRETS
from helpers import base_config, prepare, running_gateway
from imapclient import IMAPClient
from passkey_helpers import approval_config
from service_helpers import FakeGoogle, WebhookReceiver, free_port, mail_account
from starlette.responses import Response
from test_admin import change, login, setup, state, web_gateway
from test_connector_mail import mail_connection

from agent_gateway import cli
from agent_gateway.config import ConfigError, load_config
from agent_gateway.connectors import _mail_events
from agent_gateway.connectors._mail_events import INTERVAL, DeliveryTarget, GmailSource, ImapSource, MailEvents
from agent_gateway.connectors.gmail import Gmail
from agent_gateway.connectors.imap_mail import Mailbox
from agent_gateway.credentials import EncryptedFileStore
from agent_gateway.upstream import Upstream

pytestmark = pytest.mark.anyio

CLIENT_ID = "1234567890-testclient.apps.googleusercontent.com"
CLIENT_SECRET = "GOCSPX-test-client-secret-000000"
SIGNING_SECRET = "whsec-test-signing-secret-0000"
USER, PASSWORD = "account@example.test", "fake-app-password"


def raw(subject: str) -> bytes:
    out = EmailMessage()
    out["Subject"], out["From"], out["To"] = subject, "sender@example.test", "person.a@gmail.example"
    out.set_content("Private body text.")
    return out.as_bytes()


class Clock:
    def __init__(self) -> None:
        self.now = time.time()

    def __call__(self) -> float:
        return self.now

    def later(self, seconds: float = INTERVAL) -> None:
        self.now += seconds


@pytest.fixture
def google():
    fake = FakeGoogle()
    yield fake
    fake.close()


@pytest.fixture
def receiver():
    fake = WebhookReceiver(SIGNING_SECRET)
    yield fake
    fake.close()


def gmail_events(tmp_path, google, receiver, refresh="1//refresh-token-a", *, secret=SIGNING_SECRET, clock=None):
    if refresh not in google.accounts:
        google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
    gmail = Gmail(CLIENT_ID, CLIENT_SECRET, refresh, google.base, f"{google.base}/token")
    target = DeliveryTarget(receiver.url, "person.mail.new", secret)
    return MailEvents(tmp_path / "state", "gmail-a", GmailSource(gmail), {"primary": target},
                      clock=clock or Clock())


def saved(tmp_path) -> dict:
    return json.loads((tmp_path / "state" / "mail-events-web.json").read_text())


def test_gmail_reports_mail_that_reaches_the_inbox_with_identifiers_only(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
    google.add_message(refresh, "18c0a0", raw("before the first check"))
    google.add_message(refresh, "18c0a3", raw("archived earlier"), ("CATEGORY_UPDATES",))
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)

    events.run_once()  # the first check only marks where "new" starts
    assert receiver.attempts == [] and saved(tmp_path)["cursor"]["history_id"] == "1002"

    google.add_message(refresh, "18c0a1", raw("Your order has shipped"))
    google.add_message(refresh, "18c0a2", raw("sent by the owner"), ("SENT",))
    google.add_label(refresh, "18c0a3", "INBOX")  # moved back into the inbox
    google.requests.clear()
    clock.later()
    events.run_once()

    assert len(receiver.events) == 1
    event = receiver.events[0]
    assert event["type"] == "person.mail.new"
    assert event["data"] == {"mailbox": "gmail-a", "message_ids": ["18c0a1", "18c0a3"]}
    assert datetime.fromisoformat(event["occurredAt"].replace("Z", "+00:00")).tzinfo == timezone.utc
    assert receiver.headers[0]["content-type"] == "application/json"
    text = json.dumps(event)
    assert "shipped" not in text and "Private body" not in text and "sender@example" not in text
    # Only the history was asked for: no message was opened.
    assert {path for _, path in google.requests} <= {"/token", "/gmail/v1/users/me/history"}
    assert saved(tmp_path)["queues"]["primary"] == []
    # As from Google, the history names messages by id and threadId only: no labels to filter on.
    page = events.source.gmail.get("history", [("startHistoryId", "1000"), ("labelId", "INBOX")])
    assert all(set(item["message"]) == {"id", "threadId"}
               for record in page["history"] for field in ("messagesAdded", "labelsAdded") for item in record.get(field, []))

    google.add_label(refresh, "18c0a1", "STARRED")  # a label added to inbox mail, but not INBOX
    clock.later()
    events.run_once()
    assert len(receiver.attempts) == 1  # nothing new, nothing sent


def test_an_undelivered_event_keeps_its_delivery_id_across_retries_and_restarts(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    events.run_once()
    google.add_message(refresh, "18c0b1", raw("while the receiver is offline"))
    receiver.statuses = [503, 503]

    clock.later()
    events.run_once()  # 503
    clock.later()
    events.run_once()  # 503 again: the next attempt waits longer
    clock.later()
    events.run_once()
    assert [status for _, status in receiver.attempts] == [503, 503]

    # The connector restarts; the event is still in the outbox on disk.
    restarted = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    restarted.run_once()
    assert [status for _, status in receiver.attempts] == [503, 503, 202]
    assert len({delivery for delivery, _ in receiver.attempts}) == 1
    assert receiver.events[0]["data"]["message_ids"] == ["18c0b1"]
    assert saved(tmp_path)["queues"]["primary"] == []


def test_multitarget_checks_once_and_retries_only_undelivered_destinations(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
    source = GmailSource(Gmail(CLIENT_ID, CLIENT_SECRET, refresh, google.base, f"{google.base}/token"))
    other = WebhookReceiver("another-signing-key")
    try:
        clock = Clock()
        targets = {
            "primary": DeliveryTarget(receiver.url, "mail.new", SIGNING_SECRET),
            "secondary": DeliveryTarget(other.url, "mail.new", "another-signing-key"),
        }
        events = MailEvents(tmp_path, "gmail-a", source, targets, clock=clock)
        events.run_once()
        receiver.statuses = [503, 503]
        google.add_message(refresh, "18c0b1", raw("first"))
        google.requests.clear()
        clock.later()
        events.run_once()
        assert sum(path == "/gmail/v1/users/me/history" for _, path in google.requests) == 1
        assert [code for _, code in receiver.attempts] == [503]
        assert [event["data"]["message_ids"] for event in other.events] == [["18c0b1"]]

        clock.later()
        google.add_message(refresh, "18c0b2", raw("second"))
        events.run_once()
        assert [event["data"]["message_ids"] for event in other.events] == [["18c0b1"], ["18c0b2"]]

        restarted = MailEvents(tmp_path, "gmail-a", source, targets, clock=clock)
        restarted.run_once()
        assert [event["data"]["message_ids"] for event in receiver.events] == [["18c0b1"], ["18c0b2"]]
        assert receiver.attempts[0][0] == receiver.attempts[2][0]
        assert len(other.attempts) == 2

        receiver.statuses = [503]
        google.add_message(refresh, "18c0b3", raw("while removing a destination"))
        clock.later()
        restarted.run_once()
        replacement = MailEvents(tmp_path, "gmail-a", source, {"replacement": targets["primary"],
                                                               "secondary": targets["secondary"]}, clock=clock)
        replacement.run_once()
        assert len(receiver.attempts) == 5
        assert [event["data"]["message_ids"] for event in other.events][-1] == ["18c0b3"]
    finally:
        other.close()


def test_waits_grow_after_failures_and_stop_at_five_minutes(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    events.run_once()
    google.add_message(refresh, "18c0b2", raw("receiver offline for an hour"))
    receiver.statuses = [503] * 100
    for _ in range(120):  # one hour of rounds
        clock.later()
        events.run_once()
    times = len(receiver.attempts)
    assert 12 <= times <= 20  # 30 s, 1, 2, 4 min, then every 5 min; not 120
    receiver.statuses = []
    for _ in range(10):
        clock.later()
        events.run_once()
    assert receiver.events[0]["data"]["message_ids"] == ["18c0b2"]


def test_a_refused_signature_keeps_the_event_and_a_refused_body_does_not_block_later_ones(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    clock = Clock()
    wrong = gmail_events(tmp_path, google, receiver, refresh, secret="not-the-secret", clock=clock)
    wrong.run_once()
    google.add_message(refresh, "18c0c1", raw("one"))
    clock.later()
    wrong.run_once()
    assert receiver.attempts[0][1] == 401 and len(saved(tmp_path)["queues"]["primary"]) == 1

    # The secret is corrected (a new process); the receiver refuses this body for good.
    fixed = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    receiver.statuses = [400]
    google.add_message(refresh, "18c0c2", raw("two"))
    clock.later(300)
    fixed.run_once()
    assert [status for _, status in receiver.attempts] == [401, 400, 202]
    assert receiver.events[0]["data"]["message_ids"] == ["18c0c2"] and saved(tmp_path)["queues"]["primary"] == []


def test_an_expired_gmail_history_reports_what_arrived_since_the_last_good_check(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
    google.add_message(refresh, "18c0d2", raw("archived a month ago"), ("INBOX",), at=time.time() - 30 * 86_400)
    google.remove_label(refresh, "18c0d2", "INBOX")
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    events.run_once()
    last_good = saved(tmp_path)["checked_at"]
    google.add_message(refresh, "18c0d0", raw("long before"), at=last_good - 3600)
    google.add_message(refresh, "18c0d1", raw("after the last check"), at=last_good + 5)
    google.add_label(refresh, "18c0d2", "INBOX")  # moved back while the history expires
    google.forget_history(refresh)

    clock.later()
    events.run_once()
    # By arrival time only: the message moved back during the gap is not reported (docs/design.md 7.8).
    assert [event["data"]["message_ids"] for event in receiver.events] == [["18c0d1"]]
    assert saved(tmp_path)["cursor"]["history_id"] == str(google.accounts[refresh]["history_id"])

    google.remove_label(refresh, "18c0d2", "INBOX")
    google.add_label(refresh, "18c0d2", "INBOX")  # with a valid cursor, a move back is reported
    clock.later()
    events.run_once()
    assert receiver.events[-1]["data"]["message_ids"] == ["18c0d2"]


def test_large_batches_are_split_and_an_unreachable_receiver_keeps_a_bounded_outbox(tmp_path, google, receiver, monkeypatch):
    monkeypatch.setattr(_mail_events, "CHUNK", 2)
    monkeypatch.setattr(_mail_events, "OUTBOX_LIMIT", 3)
    refresh = "1//refresh-token-a"
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    events.run_once()
    for n in range(5):
        google.add_message(refresh, f"18c0e{n}", raw(f"message {n}"))
    clock.later()
    events.run_once()
    assert [e["data"]["message_ids"] for e in receiver.events] == [["18c0e0", "18c0e1"], ["18c0e2", "18c0e3"], ["18c0e4"]]

    receiver.statuses = [503] * 100
    for n in range(4):
        google.add_message(refresh, f"18c0f{n}", raw(f"later {n}"))
        clock.later(300)
        events.run_once()
    outbox = saved(tmp_path)["queues"]["primary"]
    assert [entry["data"]["message_ids"] for entry in outbox] == [["18c0f1"], ["18c0f2"], ["18c0f3"]]


def test_nothing_is_sent_that_was_not_saved_first(tmp_path, google, receiver, monkeypatch):
    refresh = "1//refresh-token-a"
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, refresh, clock=clock)
    events.run_once()
    google.add_message(refresh, "18c0aa", raw("arrives while the disk is full"))
    save, failures = MailEvents._save, [OSError("disk full")]

    def flaky(self, state):
        if failures:
            raise failures.pop()
        save(self, state)

    monkeypatch.setattr(MailEvents, "_save", flaky)
    clock.later()
    events.run_once()
    assert receiver.attempts == []  # found, but not on disk: not sent
    clock.later()
    events.run_once()
    assert [event["data"]["message_ids"] for event in receiver.events] == [["18c0aa"]]


def test_a_second_process_of_the_same_connection_stays_out(tmp_path, google, receiver):
    events = gmail_events(tmp_path, google, receiver)
    (tmp_path / "state").mkdir()
    with open(tmp_path / "state" / "mail-events.lock", "a") as held:
        fcntl.flock(held, fcntl.LOCK_EX)
        events.run_once()
        assert not (tmp_path / "state" / "mail-events-web.json").exists() and google.requests == []
    events.run_once()
    assert (tmp_path / "state" / "mail-events-web.json").exists()


def append(account, subject: str, when: datetime | None = None) -> int:
    with IMAPClient("127.0.0.1", account.plain_port, ssl=False) as client:
        client.login(account.user, account.password)
        out = EmailMessage()
        out["Subject"], out["From"], out["To"] = subject, "sender@example.test", USER
        out.set_content("Private body text.")
        result = client.append("INBOX", out.as_bytes(), flags=(), msg_time=when or datetime.now(timezone.utc))
        return int(result.split(b"]")[0].split()[-1])  # [APPENDUID <validity> <uid>]


def flags(account, uid: int):
    with IMAPClient("127.0.0.1", account.plain_port, ssl=False) as client:
        client.login(account.user, account.password)
        client.select_folder("INBOX", readonly=True)
        return client.fetch([uid], ["FLAGS"])[uid][b"FLAGS"]


def imap_events(tmp_path, account, receiver, clock):
    mailbox = Mailbox("localhost", account.front.port, USER, PASSWORD)
    target = DeliveryTarget(receiver.url, "person.mail.new", SIGNING_SECRET)
    return MailEvents(tmp_path / "state", "icloud-a", ImapSource(mailbox), {"primary": target}, clock=clock)


def test_imap_reports_new_uids_without_marking_anything_read(tmp_path, monkeypatch, receiver):
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        monkeypatch.setenv("SSL_CERT_FILE", str(account.cert))
        clock = Clock()
        events = imap_events(tmp_path, account, receiver, clock)
        events.run_once()
        cursor = saved(tmp_path)["cursor"]
        assert receiver.attempts == [] and cursor["last_uid"] == 104

        first, second = append(account, "Invoice"), append(account, "Receipt")
        clock.later()
        events.run_once()
        assert receiver.events[0]["data"] == {"mailbox": "icloud-a", "uidvalidity": cursor["uidvalidity"], "uids": [first, second]}
        assert b"\\Seen" not in flags(account, first) and b"\\Seen" not in flags(account, second)
        assert "Invoice" not in json.dumps(receiver.events)

        clock.later()
        events.run_once()
        assert len(receiver.attempts) == 1


def test_a_renumbered_imap_inbox_reports_what_arrived_since_the_last_good_check(tmp_path, monkeypatch, receiver):
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        monkeypatch.setenv("SSL_CERT_FILE", str(account.cert))
        clock = Clock()
        events = imap_events(tmp_path, account, receiver, clock)
        events.run_once()
        state = saved(tmp_path)
        validity = state["cursor"]["uidvalidity"]
        # As if the server had given INBOX a new UIDVALIDITY since the last check.
        state["cursor"] = {"uidvalidity": validity + 1, "last_uid": 9}
        (tmp_path / "state" / "mail-events-web.json").write_text(json.dumps(state))
        fresh = append(account, "after the last check")
        moved = move_to_inbox(account, "archived a month ago", datetime.now(timezone.utc) - timedelta(days=30))

        clock.later()
        events.run_once()
        # By arrival time only (docs/design.md 7.8): the demo messages from decades ago and the old
        # message moved back during the gap are not reported; the new one is.
        assert [event["data"] for event in receiver.events] == [{"mailbox": "icloud-a", "uidvalidity": validity, "uids": [fresh]}]
        assert saved(tmp_path)["cursor"] == {"uidvalidity": validity, "last_uid": moved}

        again = move_to_inbox(account, "archived again", datetime.now(timezone.utc) - timedelta(days=30))
        clock.later()
        events.run_once()  # with a valid cursor, a message moved in gets a new UID and is reported
        assert receiver.events[-1]["data"]["uids"] == [again]


def move_to_inbox(account, subject: str, when: datetime) -> int:
    """File an old message in another folder, then MOVE it to INBOX: it keeps its INTERNALDATE."""
    with IMAPClient("127.0.0.1", account.plain_port, ssl=False) as client:
        client.login(account.user, account.password)
        if not client.folder_exists("Archive"):
            client.create_folder("Archive")
        out = EmailMessage()
        out["Subject"], out["From"], out["To"] = subject, "sender@example.test", USER
        out.set_content("Private body text.")
        client.append("Archive", out.as_bytes(), flags=(), msg_time=when)
        client.select_folder("Archive")
        client.move(client.search(["ALL"]), "INBOX")
        client.select_folder("INBOX", readonly=True)
        return max(client.search(["ALL"]))


def events_config(google: FakeGoogle, url: str, **entry) -> dict:
    out = approval_config()
    out["admin"] = {"owner": "person_a", "state": "admin.enc"}
    out["connections"] = [{
        "id": "gmail-a", "service": "gmail", "account": "person_a", "owner": "person_a", "transport": "stdio",
        "command": [sys.executable, "-m", "agent_gateway.connectors.gmail"],
        "env": {"GMAIL_CLIENT_ID": CLIENT_ID, "GMAIL_API_BASE": google.base, "GMAIL_TOKEN_URL": f"{google.base}/token"},
        "secret_env": {"GMAIL_CLIENT_SECRET": "gmail_client_secret", "GMAIL_REFRESH_TOKEN": "gmail_token_a"},
        "timeout_seconds": 20,
        "tools": [{"upstream": "search_messages", "name": "a_gmail_search_messages"}],
    }]
    out["policy"] = [{"principals": ["person_a"], "connection": "gmail-a", "tools": ["a_gmail_search_messages"], "effect": "allow"}]
    return out


def managed_store(path):
    from agent_gateway.admin_config import ManagedStore
    from agent_gateway.audit import Audit
    from agent_gateway.cli import resolve_secrets
    from agent_gateway.lock import Lock
    from agent_gateway.server import Gateway
    cfg = load_config(path)
    return ManagedStore(Gateway(cfg, Lock.load(cfg.lock_file), resolve_secrets(cfg), Audit(None)))


def seed_webhook(path, url, connections):
    store = managed_store(path)
    state = store.candidate()
    state["mail_webhooks"] = {"test": {"url": url, "event_type": "person.mail.new", "secret": SIGNING_SECRET,
                                        "bindings": {connection: "primary" for connection in connections}}}
    store.save(state)


SECRETS = {"gmail_client_secret": CLIENT_SECRET, "gmail_token_a": "1//refresh-token-a", "mail_events_signing": SIGNING_SECRET}


async def test_the_gateway_starts_the_watcher_for_a_configured_connection(tmp_path, google, receiver):
    google.add_account("1//refresh-token-a", CLIENT_ID, CLIENT_SECRET)
    google.add_message("1//refresh-token-a", "18c0a7", raw("before"))
    path = await prepare(tmp_path / "gw", events_config(google, receiver.url), secrets=SECRETS)
    seed_webhook(path, receiver.url, ["gmail-a"])
    state = load_config(path).audit.path.parent / "connectors" / "gmail.person_a"
    state.mkdir(parents=True)
    # A cursor saved before a restart; mail arrived while the gateway was down.
    (state / "mail-events-web.json").write_text(json.dumps({"cursor": {"history_id": "1001"}, "checked_at": time.time() - 60, "queues": {"primary": []}}))
    google.add_message("1//refresh-token-a", "18c0a8", raw("while the gateway was down"))
    async with running_gateway(path) as gw:
        with anyio.fail_after(20):
            while not receiver.events:
                await anyio.sleep(0.1)
        assert gw.app.state.runtime.gateway.upstreams["gmail-a"].extra_env["AGW_MAIL_EVENTS_MAILBOX"] == "gmail-a"
    assert receiver.events[0]["type"] == "person.mail.new"
    assert receiver.events[0]["data"] == {"mailbox": "gmail-a", "message_ids": ["18c0a8"]}
    assert SIGNING_SECRET not in json.dumps(json.loads((state / "mail-events-web.json").read_text()))


async def test_admin_commands_never_watch(tmp_path, google, receiver):
    google.add_account("1//refresh-token-a", CLIENT_ID, CLIENT_SECRET)
    # `agw lock` (run by prepare: a new FakeGoogle port is a new set of connections) starts the
    # connector to read its tools; it gets no state directory.
    path = await prepare(tmp_path, events_config(google, receiver.url), secrets=SECRETS)
    assert not (load_config(path).audit.path.parent / "connectors" / "gmail.person_a" / "mail-events-web.json").exists()
    assert ("GET", "/gmail/v1/users/me/profile") not in google.requests


STUB = SimpleNamespace(base="http://127.0.0.1:9")


def test_host_mail_events_are_rejected(tmp_path):
    config = base_config()
    config["mail_events"] = []
    path = tmp_path / "gateway.yaml"
    path.write_text(yaml.safe_dump(config))
    with pytest.raises(ConfigError, match="mail_events"):
        load_config(path)


async def test_the_gateway_starts_the_watcher_for_an_imap_connection(tmp_path, receiver):
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        raw_config = approval_config()
        raw_config["admin"] = {"owner": "person_a", "state": "admin.enc"}
        raw_config["connections"] = [{
            "id": "icloud-a", "service": "icloud-mail", "account": "person_a", "owner": "person_a", "transport": "stdio",
            "command": [sys.executable, "-m", "agent_gateway.connectors.imap_mail"],
            "env": {"IMAP_HOST": "localhost", "IMAP_PORT": str(account.front.port), "IMAP_USERNAME": USER,
                    "SSL_CERT_FILE": str(account.cert), "SMTP_HOST": ""},
            "secret_env": {"IMAP_PASSWORD": "mail_a"}, "timeout_seconds": 20,
            "tools": [{"upstream": "list_mailboxes", "name": "a_mail_list_mailboxes"}],
        }]
        raw_config["policy"] = [{"principals": ["person_a"], "connection": "icloud-a", "tools": ["a_mail_list_mailboxes"], "effect": "allow"}]
        path = await prepare(tmp_path / "gw", raw_config, secrets={"mail_a": PASSWORD, "signing": SIGNING_SECRET})
        with IMAPClient("127.0.0.1", account.plain_port, ssl=False) as client:
            client.login(USER, PASSWORD)
            validity = int(client.select_folder("INBOX", readonly=True)[b"UIDVALIDITY"])
        seed_webhook(path, receiver.url, ["icloud-a"])
        state = load_config(path).audit.path.parent / "connectors" / "icloud-mail.person_a"
        state.mkdir(parents=True)
        (state / "mail-events-web.json").write_text(json.dumps({"cursor": {"uidvalidity": validity, "last_uid": 104},
                                                            "checked_at": time.time() - 60, "queues": {"primary": []}}))
        uid = append(account, "while the gateway was down")
        async with running_gateway(path):
            with anyio.fail_after(20):
                while not receiver.events:
                    await anyio.sleep(0.1)
        assert receiver.events[0]["data"] == {"mailbox": "icloud-a", "uidvalidity": validity, "uids": [uid]}
        assert b"\\Seen" not in flags(account, uid)


async def test_a_connection_managed_in_the_web_administration_keeps_its_events(tmp_path, monkeypatch):
    async def idle(self):  # look at what each connector would be started with; start none (no network)
        await anyio.sleep_forever()

    monkeypatch.setattr(Upstream, "run", idle)
    port = free_port()
    path = await prepare(tmp_path / "gateway", web_config(port, STUB, "https://hooks.example.test/v1/webhooks/x"),
                         secrets={**BASE_SECRETS, **SECRETS})
    seed_webhook(path, "https://hooks.example.test/v1/webhooks/x", ["gmail-a"])
    async with web_gateway(tmp_path / "gateway", path=path, port=port) as (gw, http, origin, path):
        await setup(http, origin, path)
        before = gw.app.state.runtime.gateway
        # An edit in the web form: the connection then lives in the web-managed state, whose form has
        # The connection edit must retain the independently stored web destination.
        saved = await change(http, "connections/save", kind="gmail", id="gmail-a", owner="person_a",
                             settings={"client_id": CLIENT_ID},
                             credentials={"client_secret": CLIENT_SECRET, "refresh_token": "1//refresh-token-new"})
        assert saved.status_code == 200 and saved.json()["saved"], saved.text
        assert "gmail-a" in [c["id"] for c in gw.app.state.admin.store.state["config"]["connections"]]
        upstream = gw.app.state.runtime.gateway.upstreams["gmail-a"]
        assert gw.app.state.runtime.gateway is not before and upstream.state_dir is not None
        assert upstream.extra_env["AGW_MAIL_EVENTS_MAILBOX"] == "gmail-a"
        assert json.loads(upstream.extra_env["AGW_MAIL_EVENTS_TARGETS"])["primary"]["secret"] == SIGNING_SECRET



def web_config(port: int, google, url: str, **entry) -> dict:
    """A mail connection with web administration."""
    out = approval_config(origin=f"http://localhost:{port}")
    out["admin"] = {"owner": "person_a", "state": "admin.enc"}
    mail = events_config(google, url, **entry)
    out["connections"] += mail["connections"]
    out["policy"] += mail["policy"]
    return out


async def test_gateway_restart_does_not_retry_a_target_that_confirmed_while_another_was_waiting(
    tmp_path, google, receiver,
):
    release = threading.Event()

    class SlowReceiver(WebhookReceiver):
        waiting_id = None

        async def _receive(self, request):
            if self.waiting_id is None:
                self.waiting_id = request.headers["x-openbot-delivery-id"]
                while not release.is_set():
                    await anyio.sleep(0.02)
                return Response(status_code=503)
            return await super()._receive(request)

    slow = SlowReceiver(SIGNING_SECRET)
    try:
        refresh = SECRETS["gmail_token_a"]
        google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
        config = web_config(free_port(), google, receiver.url)
        path = await prepare(tmp_path, config, secrets={**BASE_SECRETS, **SECRETS})
        cfg = load_config(path)
        store = EncryptedFileStore(cfg.admin.state, cfg.secrets.key_file)
        initial = managed_store(path).candidate()
        initial["mail_webhooks"] = {
                name: {"label": name, "url": destination.url, "event_type": "mail.new",
                       "secret": SIGNING_SECRET, "bindings": {"gmail-a": name}}
                for name, destination in (("slow", slow), ("fast", receiver))
            }
        store.set("state", json.dumps(initial))
        outbox_path = cfg.audit.path.parent / "connectors" / "gmail.person_a" / "mail-events-web.json"
        outbox_path.parent.mkdir(parents=True)
        outbox_path.write_text(json.dumps({"cursor": {"history_id": "1000"}, "checked_at": time.time() - 60}))
        google.add_message(refresh, "18c0a8", raw("new mail for both receivers"))

        def queues():
            return json.loads(outbox_path.read_text())["queues"]

        async with running_gateway(path):
            with anyio.fail_after(10):
                while not receiver.events or slow.waiting_id is None:
                    await anyio.sleep(0.02)
            with anyio.move_on_after(2):
                while queues()["fast"]:
                    await anyio.sleep(0.02)
            confirmed_before_restart = not queues()["fast"]
            assert [item["id"] for item in queues()["slow"]] == [slow.waiting_id]

        # Keep the first request blocked until the replacement gateway retries it.
        async with running_gateway(path):
            with anyio.fail_after(10):
                while not slow.events or any(queues().values()):
                    await anyio.sleep(0.02)

        assert slow.attempts == [(slow.waiting_id, 202)]
        assert [status for _, status in receiver.attempts] == [202]
        assert confirmed_before_restart
        assert slow.events == receiver.events
    finally:
        release.set()
        slow.close()


async def test_webhook_configuration_requires_confirmation_and_reloads_both_mailboxes(tmp_path):
    port = free_port()
    first_url = "https://signal.openbot.run/v1/webhooks/first-target"
    second_url = "https://signal.openbot.run/v1/webhooks/second-target"
    signing_key = "fake-webhook-key-never-export"
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        config = web_config(port, STUB, "https://hooks.example.test/v1/webhooks/old")
        config["connections"].append(mail_connection("imap-a", "person_a", account, "imap-password", "i"))
        path = await prepare(tmp_path / "gateway", config, secrets={**BASE_SECRETS, **SECRETS, "imap-password": PASSWORD})
        operation = "settings/mail-webhooks"
        first = {"id": "", "new_id": "primary", "url": first_url, "event_type": "mail.new", "secret": signing_key,
                 "connections": ["gmail-a", "imap-a"]}
        async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, path):
            assert (await http.post("/admin/api/" + operation, json=first)).status_code == 401
            key, _ = await setup(http, origin, path)
            current = await state(http)
            assert "host_managed" not in current["mail_webhooks"]
            pending = await http.post("/admin/api/" + operation, json={**first, "revision": current["revision"]})
            assert pending.json()["error"] == "admin_confirmation_required"
            invalid = await change(http, operation, **{**first, "url": first_url + "#fragment"})
            assert invalid.json()["error"] == "mail_webhook_invalid"
            reply = await change(http, operation, **first)
            assert reply.status_code == 200, reply.text
            first["id"] = reply.json()["id"]
            store = gw.app.state.admin.store
            legacy = store.candidate()
            legacy["mail_webhooks"][first["id"]]["label"] = "Legacy webhook label"
            store.save(legacy)
            target, = (await state(http))["mail_webhooks"]["targets"]
            assert target["id"] == first["id"] and "label" not in target
            runtime = gw.app.state.runtime
            first_targets = runtime.gateway.upstreams["gmail-a"].extra_env["AGW_MAIL_EVENTS_TARGETS"]
            assert runtime.gateway.upstreams["gmail-a"].extra_env.keys() == {"AGW_MAIL_EVENTS_TARGETS", "AGW_MAIL_EVENTS_MAILBOX"}
            reply = await change(http, operation, **{**first, "id": "", "new_id": "backup", "url": second_url,
                                                       "connections": ["gmail-a"]})
            assert reply.status_code == 200, reply.text
            assert len(json.loads(runtime.gateway.upstreams["gmail-a"].extra_env["AGW_MAIL_EVENTS_TARGETS"])) == 2
            assert len(json.loads(runtime.gateway.upstreams["imap-a"].extra_env["AGW_MAIL_EVENTS_TARGETS"])) == 1
            assert signing_key not in json.dumps(await state(http)) and signing_key not in gw.audit_text()
            assert signing_key.encode() not in (path.parent / "admin.enc").read_bytes()
            assert (await change(http, operation, **{**first, "url": first_url + "-changed", "secret": ""})).json()[
                "error"] == "mail_webhook_secret_required"
            before = json.loads(runtime.gateway.upstreams["gmail-a"].extra_env["AGW_MAIL_EVENTS_TARGETS"])
            first.update(url=first_url + "-changed", secret="replacement-key")
            reply = await change(http, operation, **first)
            assert reply.status_code == 200, reply.text
            assert store.state["mail_webhooks"][first["id"]]["label"] == "Legacy webhook label"
            after = json.loads(runtime.gateway.upstreams["gmail-a"].extra_env["AGW_MAIL_EVENTS_TARGETS"])
            assert {key: target for key, target in before.items() if target["url"] == second_url} == {
                key: target for key, target in after.items() if target["url"] == second_url}
            assert len(before.keys() & after.keys()) == 1
            assert next(after[key]["url"] for key in after.keys() - before.keys()) == first["url"]

            from agent_gateway.server import connector_state_dir
            bindings = store.state["mail_webhooks"]["backup"]["bindings"]
            state_path = connector_state_dir(runtime.gateway.cfg, runtime.gateway.cfg.connection("gmail-a")) / _mail_events.WEB_STATE
            state_path.parent.mkdir(parents=True, exist_ok=True)
            remaining = next(key for key, target in after.items() if target["url"] == first["url"])
            state_path.write_text(json.dumps({"cursor": {"history_id": "123"}, "checked_at": 50,
                "queues": {bindings["gmail-a"]: [{"id": "discard-me"}], remaining: [{"id": "keep-me"}]}}))
            pending = await http.post("/admin/api/settings/mail-webhooks/remove", json={"revision": store.state["revision"], "id": "backup"})
            assert pending.status_code == 403 and pending.json()["error"] == "admin_confirmation_required"
            deleted = await change(http, "settings/mail-webhooks/remove", id="backup")
            assert deleted.status_code == 200, deleted.text
            assert "backup" not in store.state["mail_webhooks"]
            for mailbox in ("gmail-a", "imap-a"):
                assert second_url not in runtime.gateway.upstreams[mailbox].extra_env["AGW_MAIL_EVENTS_TARGETS"]
            queues = json.loads(state_path.read_text())
            assert queues["queues"] == {remaining: [{"id": "keep-me"}]} and queues["cursor"] == {"history_id": "123"}

        async with web_gateway(tmp_path, path=path, port=port) as (gw, http, origin, path):
            await login(http, key, origin)
            assert len((await state(http))["mail_webhooks"]["targets"]) == 1
            turned_off = await change(http, operation, **{**first, "connections": [], "secret": ""})
            assert turned_off.status_code == 200, turned_off.text
            runtime = gw.app.state.runtime
            assert runtime.gateway.upstreams["imap-a"].extra_env is None
            assert runtime.gateway.upstreams["gmail-a"].extra_env is None
            assert (await change(http, "settings/mail-webhooks/remove", id=first["id"])).status_code == 200
            assert not gw.app.state.admin.store.state["mail_webhooks"]
            assert signing_key not in gw.app.state.admin.store.file.get("state")
            state_path = connector_state_dir(runtime.gateway.cfg, runtime.gateway.cfg.connection("gmail-a")) / _mail_events.WEB_STATE
            cleared = json.loads(state_path.read_text())
            assert cleared["queues"] == {} and cleared["cursor"] is None and cleared["checked_at"] is None


@pytest.mark.browser
async def test_browser_saves_one_webhook_for_two_mailboxes(tmp_path, monkeypatch):
    import httpx2

    playwright = pytest.importorskip("playwright.async_api")
    url = "https://receiver.example.test/events/inbox"
    responses = iter([202, 302, None])
    requests = []

    def receive(request):
        requests.append(request)
        assert str(request.url) == url
        assert json.loads(request.content)["data"] == {"test": True}
        status = next(responses)
        if status is None:
            raise httpx2.ConnectError("offline", request=request)
        return httpx2.Response(status, headers={"Location": "/redirected"} if status == 302 else {})

    client = httpx2.Client
    monkeypatch.setattr(_mail_events.httpx2, "Client", lambda **kwargs: client(transport=httpx2.MockTransport(receive), **kwargs))
    port = free_port()
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        config = web_config(port, STUB, "https://hooks.example.test/v1/webhooks/old")
        config["connections"].append(mail_connection("imap-a", "person_a", account, "imap-password", "i"))
        path = await prepare(tmp_path / "gateway", config, secrets={**BASE_SECRETS, **SECRETS, "imap-password": PASSWORD})
        async with web_gateway(tmp_path, path=path, port=port):
            async with playwright.async_playwright() as driver:
                browser = await driver.chromium.launch()
                try:
                    context = await browser.new_context(locale="en-US", viewport={"width": 390, "height": 844})
                    page = await context.new_page()
                    cdp = await context.new_cdp_session(page)
                    await cdp.send("WebAuthn.enable")
                    await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                        "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
                        "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
                    await page.goto((path.parent / "admin-setup-link").read_text().strip())
                    await page.get_by_role("button", name="Create administrator passkey").click()
                    await page.get_by_role("link", name="Settings", exact=True).click()
                    await page.get_by_role("button", name="Add webhook").click()
                    dialog = page.get_by_role("dialog", name="Add webhook")
                    await playwright.expect(dialog.get_by_text("Replace the host notification", exact=False)).to_have_count(0)
                    await dialog.get_by_label("Name", exact=True).fill("inbox-workflow")
                    await dialog.get_by_label("Webhook URL").fill(url)
                    await dialog.get_by_label("Signing key").fill("browser-test-signing-key")
                    await dialog.get_by_role("button", name="Save webhook").click()
                    await playwright.expect(page.get_by_text("inbox-workflow · No mailboxes", exact=True)).to_be_visible()
                    await page.get_by_role("button", name="Test", exact=True).click()
                    await playwright.expect(page.get_by_role("status").filter(has_text="Test passed (HTTP 202).")).to_be_visible()
                    fits = "document.documentElement.scrollWidth <= window.innerWidth"
                    assert await page.evaluate(fits)

                    await page.get_by_label("Interface language").select_option("zh-CN")
                    await page.get_by_role("button", name="Save language").click()
                    test = page.get_by_role("button", name="测试", exact=True)
                    await test.click()
                    await playwright.expect(page.get_by_role("status").filter(has_text="测试失败（HTTP 302）。未跟随重定向。")).to_be_visible()
                    assert await page.evaluate(fits)
                    await test.click()
                    await playwright.expect(page.get_by_role("status").filter(has_text="连接失败。")).to_be_visible()
                    assert len(requests) == 3
                    await page.get_by_label("界面语言").select_option("en")
                    await page.get_by_role("button", name="保存语言").click()
                    await page.get_by_role("button", name="Edit", exact=True).click()
                    edit = page.get_by_role("dialog", name="Edit webhook")
                    await edit.get_by_label("Name", exact=True).fill("mail-workflow")
                    await edit.get_by_role("checkbox", name="gmail-a").check()
                    await edit.get_by_role("checkbox", name="imap-a").check()
                    await edit.get_by_role("button", name="Save webhook").click()
                    saved_summary = "mail-workflow · gmail-a, imap-a"
                    await playwright.expect(page.get_by_text(saved_summary, exact=True)).to_be_visible()
                    await page.reload()
                    await playwright.expect(page.get_by_text(saved_summary, exact=True)).to_be_visible()
                    await page.get_by_role("button", name="Edit", exact=True).click()
                    dialog = page.get_by_role("dialog", name="Edit webhook")
                    await playwright.expect(dialog.get_by_label("Webhook URL")).to_have_value(url)
                    await playwright.expect(dialog.get_by_label("Signing key")).to_have_value("")
                    await playwright.expect(dialog.get_by_role("checkbox", name="gmail-a")).to_be_checked()
                    await playwright.expect(dialog.get_by_role("checkbox", name="imap-a")).to_be_checked()
                    await dialog.get_by_role("button", name="Close", exact=True).click()
                    await page.get_by_role("button", name="Delete", exact=True).click()
                    confirm = page.get_by_role("dialog", name="Delete mail notification?")
                    await confirm.get_by_role("button", name="Confirm", exact=True).click()
                    await playwright.expect(page.get_by_text(saved_summary, exact=True)).to_have_count(0)
                    await page.reload()
                    await playwright.expect(page.get_by_text(saved_summary, exact=True)).to_have_count(0)
                    await page.get_by_role("button", name="Add OAuth client", exact=True).click()
                    oauth = page.get_by_role("dialog", name="Add system OAuth client")
                    await oauth.get_by_label("Connector name", exact=True).fill("temporary-client")
                    await oauth.get_by_label("Issuer", exact=True).fill("https://auth.example.test")
                    await oauth.get_by_label("OAuth client ID", exact=True).fill("synthetic-client")
                    await oauth.get_by_label("OAuth client secret", exact=True).fill("synthetic-client-secret")
                    await oauth.get_by_role("button", name="Save OAuth client", exact=True).click()
                    client = page.locator(".oauth-client-row").filter(has_text="temporary-client")
                    await client.get_by_role("button", name="Delete", exact=True).click()
                    await page.get_by_role("dialog", name="Delete OAuth client?").get_by_role("button", name="Confirm", exact=True).click()
                    await playwright.expect(client).to_have_count(0)
                    await page.reload()
                    await playwright.expect(page.locator(".oauth-client-row").filter(has_text="temporary-client")).to_have_count(0)
                finally:
                    await browser.close()


async def test_live_gmail_rename_keeps_pending_notifications_cursor_and_sent_copies(tmp_path, google, receiver):
    refresh = "1//refresh-token-a"
    google.add_account(refresh, CLIENT_ID, CLIENT_SECRET)
    port = free_port()
    path = await prepare(tmp_path / "gateway", web_config(port, google, receiver.url), secrets={**BASE_SECRETS, **SECRETS})
    seed_webhook(path, receiver.url, ["gmail-a"])
    connectors = load_config(path).audit.path.parent / "connectors"
    state_dir = connectors / "gmail.person_a"
    state_dir.mkdir(parents=True)
    sent = state_dir / "sent-test" / "pending.eml"
    sent.parent.mkdir()
    sent.write_bytes(b"pending sent copy")
    pending = {"id": "pending0delivery", "at": "2026-11-23T20:00:00Z", "data": {"mailbox": "gmail-a", "message_ids": ["18c0e9"]}}
    old = {"account": "mailbox@example.test", "cursor": {"history_id": "1000"}, "checked_at": time.time() - 60, "queues": {"primary": [pending]}}
    (state_dir / "mail-events-web.json").write_text(json.dumps(old))
    saved_path = state_dir / "mail-events-web.json"
    receiver.statuses = [503] * 100
    google.add_message(refresh, "18c0ea", raw("arrives before restarting"))
    async with web_gateway(tmp_path / "gateway", path=path, port=port) as (gw, http, origin, _):
        await setup(http, origin, path)
        with anyio.fail_after(20):
            while not receiver.attempts:
                await anyio.sleep(0.05)
        assert (state_dir / "sent-test" / "pending.eml").read_bytes() == b"pending sent copy"
        assert json.loads(saved_path.read_text())["cursor"] == {"history_id": "1001"}
        receiver.statuses = []
        renamed = await change(http, "connections/rename", id="gmail-a", name="gmail-b")
        assert renamed.status_code == 200, renamed.text
        assert gw.app.state.runtime.gateway.upstreams["gmail-b"].state_dir == state_dir
        with anyio.fail_after(20):
            while len(receiver.events) < 2:
                await anyio.sleep(0.05)
        assert receiver.attempts[-2][0] == pending["id"]
    assert [event["data"] for event in receiver.events] == [
        {"mailbox": "gmail-b", "message_ids": ["18c0e9"]},
        {"mailbox": "gmail-b", "message_ids": ["18c0ea"]},
    ]
    assert json.loads(saved_path.read_text())["queues"]["primary"] == []
    assert (state_dir / "sent-test" / "pending.eml").read_bytes() == b"pending sent copy"


def test_another_mailbox_under_the_same_connection_starts_from_now(tmp_path, google, receiver):
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, "1//refresh-token-a", clock=clock)
    events.run_once()
    google.add_message("1//refresh-token-a", "18c0f1", raw("for mailbox A"))
    receiver.statuses = [503]
    clock.later()
    events.run_once()
    assert saved(tmp_path)["queues"]["primary"][0]["data"]["message_ids"] == ["18c0f1"]

    # The connection is saved with another account's credential (web administration): a new connector process.
    google.add_account("1//refresh-token-b", CLIENT_ID, CLIENT_SECRET)
    google.add_message("1//refresh-token-b", "18c0f2", raw("already in mailbox B"))
    google.add_message("1//refresh-token-b", "18c0f3", raw("also already in mailbox B"))
    switched = gmail_events(tmp_path, google, receiver, "1//refresh-token-b", clock=clock)
    switched.run_once()
    # A's pending event is not sent for B, and B is not asked from A's cursor (1001): B starts from now.
    assert len(receiver.attempts) == 1
    assert saved(tmp_path) | {"checked_at": None} == {"account": "mailbox1@example.test", "cursor": {"history_id": "1002"},
                                                      "checked_at": None, "queues": {"primary": []}}
    google.add_message("1//refresh-token-b", "18c0f4", raw("new in mailbox B"))
    clock.later()
    switched.run_once()
    assert [event["data"] for event in receiver.events] == [{"mailbox": "gmail-a", "message_ids": ["18c0f4"]}]


def test_renamed_pending_notification_uses_current_mailbox_when_check_fails(tmp_path, google, receiver, monkeypatch):
    clock = Clock()
    events = gmail_events(tmp_path, google, receiver, clock=clock)
    events.run_once()
    google.add_message("1//refresh-token-a", "18c0fc", raw("pending before rename"))
    receiver.statuses = [503]
    clock.later()
    events.run_once()
    delivery_id = saved(tmp_path)["queues"]["primary"][0]["id"]
    events.mailbox = "gmail-b"

    def unavailable(*args):
        raise RuntimeError("mail provider unavailable")

    monkeypatch.setattr(events.source, "check", unavailable)
    clock.later()
    events.run_once()
    assert receiver.events[0]["data"] == {"mailbox": "gmail-b", "message_ids": ["18c0fc"]}
    assert receiver.attempts[-1] == (delivery_id, 202)
    assert saved(tmp_path)["queues"]["primary"] == []


async def test_live_imap_rename_keeps_the_cursor(tmp_path, receiver):
    with mail_account(tmp_path / "imap", USER, PASSWORD) as account:
        port = free_port()
        raw_config = approval_config(origin=f"http://localhost:{port}")
        raw_config["admin"] = {"owner": "person_a", "state": "admin.enc"}
        raw_config["connections"].append({
            "id": "icloud-a", "service": "icloud-mail", "account": "person_a", "owner": "person_a", "transport": "stdio",
            "command": [sys.executable, "-m", "agent_gateway.connectors.imap_mail"],
            "env": {"IMAP_HOST": "localhost", "IMAP_PORT": str(account.front.port), "IMAP_USERNAME": USER,
                    "SSL_CERT_FILE": str(account.cert), "SMTP_HOST": ""},
            "secret_env": {"IMAP_PASSWORD": "mail_a"}, "timeout_seconds": 20,
            "tools": [{"upstream": "list_mailboxes", "name": "a_mail_list_mailboxes"}],
        })
        path = await prepare(tmp_path / "gw", raw_config, secrets={**BASE_SECRETS, "mail_a": PASSWORD, "signing": SIGNING_SECRET})
        baseline = append(account, "before rename")
        with IMAPClient("127.0.0.1", account.plain_port, ssl=False) as client:
            client.login(USER, PASSWORD)
            validity = int(client.select_folder("INBOX", readonly=True)[b"UIDVALIDITY"])
        seed_webhook(path, receiver.url, ["icloud-a"])
        connectors = load_config(path).audit.path.parent / "connectors"
        from agent_gateway.connectors._sent import SentCopies
        state_dir = connectors / "icloud-mail.person_a"
        copies = SentCopies(state_dir, USER, lambda: None, delay=0)
        message = EmailMessage()
        message["Message-ID"], message["Subject"] = "<pending-rename@example.test>", "pending Sent copy"
        message.set_content("Pending until the mailbox returns.")
        copies.add(message["Message-ID"], message.as_bytes())
        old = {"account": f"{USER}@localhost:{account.front.port}", "cursor": {"uidvalidity": validity, "last_uid": baseline},
               "checked_at": time.time() - 60, "queues": {"primary": []}}
        new = state_dir / "mail-events-web.json"
        new.write_text(json.dumps(old))
        assert cli.cmd_check(SimpleNamespace(config=str(path))) == 0
        async with web_gateway(tmp_path / "gw", path=path, port=port) as (_, http, origin, _):
            await setup(http, origin, path)
            with anyio.fail_after(15):
                while json.loads(new.read_text())["checked_at"] == old["checked_at"]:
                    await anyio.sleep(0.02)
            uid = append(account, "arrives just before renaming")
            renamed = await change(http, "connections/rename", id="icloud-a", name="icloud-b")
            assert renamed.status_code == 200, renamed.text
            with anyio.fail_after(20):
                while not receiver.events:
                    await anyio.sleep(0.1)
        assert json.loads(new.read_text())["cursor"] == {"uidvalidity": validity, "last_uid": uid}
        assert json.loads(new.read_text())["queues"]["primary"] == []
        assert receiver.events[0]["data"]["mailbox"] == "icloud-b"

        def connect():
            client = IMAPClient("127.0.0.1", account.plain_port, ssl=False)
            client.login(USER, PASSWORD)
            return client

        resumed = SentCopies(new.parent, USER, connect, delay=0)
        assert len(resumed.pending()) == 1
        resumed.run_once()
        assert not resumed.pending()
        with connect() as client:
            client.select_folder("Sent", readonly=True)
            assert len(client.search(["HEADER", "Message-ID", message["Message-ID"]])) == 1


def test_another_imap_mailbox_under_the_same_connection_starts_from_now(tmp_path, monkeypatch, receiver):
    # Same host, same user name, another port: a separate mailbox all the same.
    with mail_account(tmp_path / "a", USER, PASSWORD) as a, mail_account(tmp_path / "b", USER, PASSWORD) as b:
        monkeypatch.setenv("SSL_CERT_FILE", str(a.cert))
        clock = Clock()
        events = imap_events(tmp_path, a, receiver, clock)
        events.run_once()
        append(a, "for mailbox A")
        receiver.statuses = [503]
        clock.later()
        events.run_once()
        assert len(saved(tmp_path)["queues"]["primary"]) == 1

        # The connection is saved with the other mailbox's port (web administration): a new connector process.
        monkeypatch.setenv("SSL_CERT_FILE", str(b.cert))  # each fake server has its own self-signed certificate
        switched = imap_events(tmp_path, b, receiver, clock)
        switched.run_once()
        assert len(receiver.attempts) == 1  # A's pending event is not sent for B
        assert saved(tmp_path)["account"] == f"{USER}@localhost:{b.front.port}" and saved(tmp_path)["queues"]["primary"] == []
        uid = append(b, "new in mailbox B")  # A's cursor is already past this UID number: it would skip it
        clock.later()
        switched.run_once()
        assert [event["data"]["uids"] for event in receiver.events] == [[uid]]
