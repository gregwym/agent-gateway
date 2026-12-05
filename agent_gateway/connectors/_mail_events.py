"""Tell a webhook about new mail in INBOX: the connection id and message identifiers, nothing else.

New identifiers and the advanced cursor are saved before anything is sent, and an event
keeps its delivery id until the receiver accepts it. See docs/design.md 7.8.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import httpx2

from ._base import ConnectorError, setting

INTERVAL = 30  # seconds between checks
MAX_DELAY = 300  # the longest pause after repeated failures (Gmail's own credential pause)
CHUNK = 200  # identifiers per event, far below webhook body limits (OpenBot: 64 KB)
OUTBOX_LIMIT = 1000  # events kept for a receiver that stays unreachable; the oldest go first
MARGIN = 60  # a resync also covers this much before the last good check (clock differences)
WEB_STATE = "mail-events-web.json"
_webhook_request = ContextVar("webhook_request", default=False)


class _WebhookURLLog(logging.Filter):
    def filter(self, record):
        if _webhook_request.get() and isinstance(record.args, tuple):
            record.args = tuple(value.copy_with(query=None) if isinstance(value, httpx2.URL) else value
                                for value in record.args)
        return True


logging.getLogger("httpx2").addFilter(_WebhookURLLog())


@dataclass(frozen=True)
class DeliveryTarget:
    url: str
    event_type: str
    secret: str = field(repr=False)


def post_event(http, target: DeliveryTarget, entry: dict[str, Any]) -> int | None:
    body = json.dumps({"type": target.event_type, "occurredAt": entry["at"], "data": entry["data"]},
                      ensure_ascii=False, separators=(",", ":")).encode()
    stamp = str(int(time.time()))
    signature = hmac.new(target.secret.encode(), f"{stamp}.{entry['id']}.".encode() + body, hashlib.sha256).hexdigest()
    headers = {"content-type": "application/json"}
    for prefix in ("x-webhook", "x-openbot"):
        headers.update({prefix + "-timestamp": stamp, prefix + "-delivery-id": entry["id"],
                        prefix + "-signature": "sha256=" + signature})
    token = _webhook_request.set(True)
    try:
        with http.stream("POST", target.url, content=body, headers=headers) as reply:
            return reply.status_code
    except httpx2.HTTPError:
        return None
    finally:
        _webhook_request.reset(token)


def test_event(target: DeliveryTarget):
    entry = {"id": uuid.uuid4().hex, "at": datetime.now(timezone.utc).isoformat(), "data": {"test": True}}
    with httpx2.Client(timeout=15, trust_env=False, follow_redirects=False) as http:
        status = post_event(http, target, entry)
    return {"ok": status is not None and 200 <= status < 300, "status": status}


def from_environment(source: Callable[[], Any]) -> MailEvents | None:
    """The watcher the gateway asked for, or None.

    Admin commands that start a connector only to list its tools get no state directory,
    so they never watch.
    """
    directory = os.environ.get("AGW_STATE_DIR")
    if not directory:
        return None
    targets = os.environ.get("AGW_MAIL_EVENTS_TARGETS")
    if not targets:
        return None
    destinations = {key: DeliveryTarget(**value) for key, value in json.loads(targets).items()}
    return MailEvents(directory, setting("AGW_MAIL_EVENTS_MAILBOX"), source(), destinations)


def retain_targets(directory, bindings):
    """Drop queues with no remaining destination under the watcher's existing file lock."""
    directory = Path(directory)
    path = directory / WEB_STATE
    if not path.exists():
        return
    with open(directory / "mail-events.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = json.loads(path.read_text(encoding="utf-8"))
        queues = state.get("queues", {})
        state["queues"] = queues = {key: value for key, value in queues.items() if key in bindings}
        if not queues:
            state.update(cursor=None, checked_at=None)
        _save_state(path, state)


def _save_state(path, state):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-mail-events-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


class MailEvents:
    def __init__(self, directory, mailbox: str, source, targets: dict[str, DeliveryTarget], *,
                 clock: Callable[[], float] = time.time) -> None:
        self.dir = Path(directory)
        self.mailbox, self.source, self.clock = mailbox, source, clock
        self._targets = targets
        self._state_file = self.dir / WEB_STATE
        # No proxy from the environment, no redirects: requests go to the configured address only.
        self._http = httpx2.Client(timeout=15, trust_env=False, follow_redirects=False)
        self._next = self._delay = 0.0
        self._delivery_wait: dict[str, tuple[float, float]] = {}
        self._account: str | None = None  # the mailbox this process reads, once known

    def start(self) -> None:
        threading.Thread(target=self._loop, name="mail-events", daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                self.run_once()
            except Exception:
                pass  # nothing was saved half-way; the next round starts from the state on disk
            time.sleep(INTERVAL)

    def run_once(self) -> None:
        now = self.clock()
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o700)
        with open(self.dir / "mail-events.lock", "a") as lock:
            try:
                # A configuration change starts the new connector process before the old one stops.
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return
            state, ok = self._load(), True
            checked = now >= self._next
            if checked:
                try:
                    self._check(state, now)
                except Exception:  # server down, credential refused: the cursor keeps its place
                    state, ok = self._load(), False  # send only what is on disk
            # Events go out only from the mailbox they were found in (see _check).
            if state["account"] == self._account:
                self._deliver(state, now)
            if checked:
                self._delay = 0.0 if ok else min(max(self._delay * 2, INTERVAL), MAX_DELAY)
                self._next = now + self._delay

    def _check(self, state: dict[str, Any], now: float) -> None:
        self._account = self._account or self.source.account()
        if state["account"] not in (None, self._account):
            # The connection now reads another mailbox: the old cursor and pending events mean nothing
            # there. Start from now, as when events are first turned on (docs/design.md 7.8).
            state.update(cursor=None, checked_at=None, queues={})
        queues = state["queues"]
        if queues and not (queues.keys() & self._targets.keys()):
            state.update(cursor=None, checked_at=None)
        state["account"] = self._account
        ids, fields, cursor = self.source.check(state["cursor"], state["checked_at"])
        state["queues"] = {key: queues.get(key, []) for key in self._targets}
        for outbox in state["queues"].values():
            for start in range(0, len(ids), CHUNK):
                outbox.append({"id": uuid.uuid4().hex, "at": _iso(now),
                               "data": {"mailbox": self.mailbox, **fields, self.source.key: ids[start:start + CHUNK]}})
            del outbox[:-OUTBOX_LIMIT]
        state["cursor"], state["checked_at"] = cursor, now
        self._save(state)

    def _deliver(self, state: dict[str, Any], now: float) -> None:
        queues = state["queues"]
        renamed = False
        for key in self._targets:
            for entry in queues.get(key, ()):
                if entry["data"]["mailbox"] != self.mailbox:
                    entry["data"]["mailbox"] = self.mailbox
                    renamed = True
        if renamed:
            self._save(state)
        pending = [key for key in self._targets if queues.get(key) and now >= self._delivery_wait.get(key, (0, 0))[0]]
        if not pending:
            return
        if len(pending) == 1:
            key = pending[0]
            self._finish_delivery(state, key, self._send(self._targets[key], queues[key]), now)
            return
        with ThreadPoolExecutor(max_workers=min(len(pending), 8)) as pool:
            deliveries = {pool.submit(self._send, self._targets[key], queues[key]): key for key in pending}
            for delivery in as_completed(deliveries):
                self._finish_delivery(state, deliveries[delivery], delivery.result(), now)

    def _finish_delivery(self, state: dict[str, Any], key: str, count: int, now: float) -> None:
        outbox = state["queues"][key]
        if count:
            del outbox[:count]
            self._save(state)
        if outbox:
            delay = min(max(self._delivery_wait.get(key, (0, 0))[1] * 2, INTERVAL), MAX_DELAY)
            self._delivery_wait[key] = (now + delay, delay)
        else:
            self._delivery_wait.pop(key, None)

    def _send(self, target: DeliveryTarget, outbox: list[dict[str, Any]]) -> int:
        done = 0
        for entry in outbox:
            status = self._post(target, entry)
            # 2xx: accepted, or a repeat of an accepted delivery. 400 and 413 refuse the body
            # itself, which a retry cannot change; keeping it would hold back every later event.
            if status is None or not (200 <= status < 300 or status in (400, 413)):
                break
            done += 1
        return done

    def _post(self, target: DeliveryTarget, entry: dict[str, Any]) -> int | None:
        return post_event(self._http, target, entry)

    def _load(self) -> dict[str, Any]:
        try:
            saved = json.loads(self._state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            saved = {}
        queues = saved.get("queues", {})
        return {"account": saved.get("account"), "cursor": saved.get("cursor"), "checked_at": saved.get("checked_at"),
                "queues": queues}

    def _save(self, state: dict[str, Any]) -> None:
        _save_state(self._state_file, state)


class GmailSource:
    """New INBOX mail of a Gmail mailbox, from its history. Needs only gmail.readonly."""

    key = "message_ids"

    def __init__(self, gmail) -> None:
        self.gmail = gmail

    def account(self) -> str:
        return self.gmail.get("profile")["emailAddress"]

    def check(self, cursor: dict[str, Any] | None, since: float | None) -> tuple[list[str], dict[str, Any], dict[str, Any]]:
        if cursor is None:  # the first check starts from now: older mail is not new
            return [], {}, {"history_id": self._latest()}
        try:
            ids, latest = self._history(cursor["history_id"])
        except ConnectorError as exc:
            if exc.code != "gmail_message_missing":  # how Gmail.get reports any 404
                raise
            # The cursor is older than the history Gmail keeps: list what arrived since the last good check.
            latest = self._latest()
            ids = self._arrived_after((since or 0) - MARGIN)
        return ids, {}, {"history_id": latest}

    def _latest(self) -> str:
        return str(self.gmail.get("profile")["historyId"])

    def _history(self, start: str) -> tuple[list[str], str]:
        ids: list[str] = []
        latest, token = start, None
        while True:
            params = [("startHistoryId", start), ("labelId", "INBOX"), ("historyTypes", "messageAdded"),
                      ("historyTypes", "labelAdded"), ("maxResults", "500")] + ([("pageToken", token)] if token else [])
            page = self.gmail.get("history", params)
            latest = str(page.get("historyId", latest))
            for record in page.get("history", []):
                # A record's message has only id and threadId; labelId=INBOX already chose the messages.
                ids += [item.get("message", {}).get("id") for item in record.get("messagesAdded", [])]
                # labelsAdded[].labelIds are the labels added in this change: INBOX, not e.g. a star.
                ids += [item.get("message", {}).get("id") for item in record.get("labelsAdded", [])
                        if "INBOX" in item.get("labelIds", [])]
            token = page.get("nextPageToken")
            if not token:
                return _gmail_ids(ids), latest

    def _arrived_after(self, after: float) -> list[str]:
        ids: list[str] = []
        token = None
        while True:
            params = [("labelIds", "INBOX"), ("q", f"after:{int(after)}"), ("maxResults", "500")]
            page = self.gmail.get("messages", params + ([("pageToken", token)] if token else []))
            ids += [item.get("id") for item in page.get("messages", [])]
            token = page.get("nextPageToken")
            if not token:
                return _gmail_ids(reversed(ids))  # the list is newest first


class ImapSource:
    """New INBOX mail of an IMAP mailbox, by UID. INBOX is opened read-only (EXAMINE)."""

    key = "uids"

    def __init__(self, mailbox) -> None:
        self.mailbox = mailbox  # its own session, so a check never interleaves with a tool call

    def account(self) -> str:
        return self.mailbox.address

    def check(self, cursor: dict[str, Any] | None, since: float | None) -> tuple[list[int], dict[str, Any], dict[str, Any]]:
        def run(client) -> tuple[list[int], dict[str, Any], dict[str, Any]]:
            info = client.select_folder("INBOX", readonly=True)
            validity = int(info[b"UIDVALIDITY"])
            top = int(info[b"UIDNEXT"]) - 1 if info.get(b"UIDNEXT") else max(client.search(["ALL"]), default=0)
            if cursor is None:  # the first check starts from now: older mail is not new
                return [], {"uidvalidity": validity}, {"uidvalidity": validity, "last_uid": top}
            if cursor["uidvalidity"] == validity:
                last = cursor["last_uid"]
                uids = sorted(uid for uid in client.search(["UID", f"{last + 1}:*"]) if uid > last)  # n:* also matches the top UID
            else:
                # The mailbox was renumbered: report what arrived since the last good check.
                after = (since or 0) - MARGIN
                found = client.search(["SINCE", date.fromtimestamp(after - 86_400)])  # whole days on the server; exact below
                arrived = client.fetch(found, ["INTERNALDATE"]) if found else {}
                uids = sorted(uid for uid, data in arrived.items() if data[b"INTERNALDATE"].timestamp() >= after)
                last = 0
            return uids, {"uidvalidity": validity}, {"uidvalidity": validity, "last_uid": max([last, top, *uids])}

        return self.mailbox.run(run)


def _gmail_ids(values) -> list[str]:
    # Gmail message ids are hexadecimal; anything else is not passed on.
    return list(dict.fromkeys(v for v in values if isinstance(v, str) and re.fullmatch(r"[0-9a-fA-F]{1,32}", v)))


def _iso(stamp: float) -> str:
    return datetime.fromtimestamp(stamp, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
