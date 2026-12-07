"""Passkey approval: where `approval_required` calls wait for a person.

How one call goes:

  1. An agent calls a tool whose effect is `approval_required`. The gateway has
     already checked policy and arguments. `authorize` finds no decision for this
     exact call, stores it as *pending*, and the agent is told where it waits.
  2. The account's owner opens that page, reads what would be done, and approves
     or declines with a passkey. Each decision is its own WebAuthn assertion
     (user verification required) over a challenge derived from that request
     and that decision, so the signature is about this request and nothing
     else. There is no login session to reuse.
  3. The dispatcher atomically claims the approved request and executes it.
     The Agent tracks the saved request without resubmitting the operation.

What a decision is bound to: the client and principal that asked, the
connection, account and upstream tool, and the SHA-256 of the exact arguments
(`ApprovalRequest.binding`). A changed argument is a different call.

An approval is spent before the upstream is contacted. If the upstream then
fails, the approval is still gone: the gateway cannot know whether a write
happened, so it never retries one on its own.

WebAuthn itself (challenges, signature and origin checks) is the `fido2`
library. State is one SQLite file. Arguments are kept only while a request can
still be decided or used, and are erased afterwards.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from fido2.server import Fido2Server
from fido2.utils import websafe_encode
from fido2.webauthn import (
    AttestedCredentialData,
    AuthenticationResponse,
    RegistrationResponse,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import BaseRoute, Route

from .approval import NOT_EXECUTED, ApprovalDecision, ApprovalRequest, canonical
from .audit import Audit
from .config import ApprovalsCfg, approval_ttl_max_from_env
from .google_confirmation import DECISIONS as GOOGLE_DECISIONS
from .request_store import RequestStore

_SCHEMA = """
CREATE TABLE IF NOT EXISTS credentials (
    id BLOB PRIMARY KEY, principal TEXT NOT NULL, data BLOB NOT NULL, counter INTEGER NOT NULL, created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS enrollments (
    code_sha256 TEXT PRIMARY KEY, principal TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS ceremonies (
    id TEXT PRIMARY KEY, action TEXT NOT NULL, target TEXT NOT NULL, binding TEXT NOT NULL,
    state TEXT NOT NULL, expires INTEGER NOT NULL);
"""

# action -> the status a request must have for that decision to be possible
_DECISIONS = dict.fromkeys(("approve", "deny", *GOOGLE_DECISIONS), "pending") | {"cancel": "approved"}
_OPEN = ("pending", "approved")
_ENROLL_TTL = 900
_CEREMONY_TTL = 120
_MAX_CEREMONIES = 100
_MAX_CEREMONIES_PER_TARGET = 3
_MAX_PENDING_PER_CLIENT = 5
_MAX_PASSKEYS_PER_PERSON = 8
_MAX_BODY = 64_000

_STATIC = Path(__file__).parent / "static"
_PAGE_HEADERS = {
    # The page shows text chosen by an agent. Nothing inline, nothing from elsewhere, no framing.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


class Refused(Exception):
    """A request to the approval service was refused. `code` is safe to show."""

    def __init__(self, code: str, status: int = 403, *, incident: str | None = None, details: dict | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.status = status
        self.incident = incident
        self.details = details or {}


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _now() -> int:
    return int(time.time())


class PasskeyApprover(RequestStore):
    def __init__(self, cfg: ApprovalsCfg, audit: Audit, retention_days: int = 90, *, protected_key_file=None) -> None:
        self.cfg = cfg
        self.approval_ttl_max_seconds = approval_ttl_max_from_env()
        super().__init__(cfg.store, audit, retention_days, cfg.request_ttl_seconds, extra_schema=_SCHEMA,
                         protected_key_file=protected_key_file)
        self._server = Fido2Server(
            {"id": cfg.rp_id, "name": "Agent Gateway"}, verify_origin=lambda origin: origin == cfg.origin
        )
        self._server.timeout = _CEREMONY_TTL * 1000

    # -- storage ----------------------------------------------------------------

    @staticmethod
    def _clock():
        return _now()

    def _sweep(self, db, now, *, include_approvals=True):
        super()._sweep(db, now, include_approvals=include_approvals)
        if include_approvals:
            db.execute("DELETE FROM ceremonies WHERE expires<=?", (now,))
            db.execute("DELETE FROM enrollments WHERE expires<=?", (now,))

    def _url(self, request_id: str) -> str:
        return f"{self.cfg.origin}/approvals/r/{request_id}"

    def name_of(self, principal: str) -> str:
        return principal

    def identity_label(self, principal: str) -> str:
        return self.name_of(principal)

    def user_handle(self, credential) -> bytes:
        return credential["principal"].encode("utf-8")

    # -- the Approver interface ---------------------------------------------------

    async def authorize(self, request: ApprovalRequest, key=None, *, preview=None,
                        approval_ttl_seconds: int | None = None, expires_by: int | None = None) -> ApprovalDecision:
        """Reuse the matching request, or create one. `preview`, an async function, is awaited only
        when a new request is about to be created, never while the database is locked."""
        if preview is not None:
            decision = self._authorize(request, key, create=False, approval_ttl_seconds=approval_ttl_seconds,
                                       expires_by=expires_by)
            if decision is not None:
                return decision
            request = dataclasses.replace(request, preview=await preview())
        decision = self._authorize(request, key, create=True, approval_ttl_seconds=approval_ttl_seconds,
                                   expires_by=expires_by)
        assert decision is not None
        return decision

    def _authorize(self, request: ApprovalRequest, key, *, create: bool, approval_ttl_seconds: int | None,
                   expires_by: int | None) -> ApprovalDecision | None:
        now = _now()
        with self._db() as db:
            self._sweep(db, now)
            if key and (existing := self._matching_key(db, request.client_id, request.client_token_sha256, key)):
                return ApprovalDecision(False, "submitted", approval_id=existing)
            row = None if key else db.execute(
                "SELECT r.* FROM requests r JOIN request_keys k ON r.id=k.request_id"
                " WHERE r.binding=? AND k.input_hash='' ORDER BY r.created DESC, r.rowid DESC LIMIT 1",
                (request.binding,)).fetchone()
            # Host-file edits do not have a web revision. Re-check the current
            # approval authority before reusing either a pending request or grant.
            if row is not None and set(json.loads(row["approvers"])) != set(request.approvers):
                db.execute("UPDATE requests SET status='cancelled', arguments=NULL, preview=NULL WHERE id=? AND status IN ('pending','approved')", (row["id"],))
                row = None
            if row is not None:
                status = row["status"]
                if status in _OPEN:
                    message = self._waiting(row["id"], row["approvers"], row["expires"], now) if status == "pending" else None
                    return ApprovalDecision(False, status, message, row["id"])
                if status == "denied" and now - row["decided"] < self.cfg.request_ttl_seconds:
                    return ApprovalDecision(False, "denied", "This action was declined and was not executed.", row["id"])
                if status == "used" and now - row["used"] < self.cfg.request_ttl_seconds:
                    return ApprovalDecision(False, "submitted", approval_id=row["id"])

            if refused := self._cannot_wait(db, request.client_id, request.approvers):
                return refused
            if not create:
                return None
            expires = now + (self.cfg.request_ttl_seconds if approval_ttl_seconds is None else approval_ttl_seconds)
            if expires_by is not None:
                expires = min(expires, expires_by)
                if expires <= now:
                    return ApprovalDecision(False, "proposal_credentials_changed", "The staged credentials have expired.")
            request_id = secrets.token_urlsafe(24)
            approvers = json.dumps(sorted(request.approvers))
            self._insert_request(db, request_id, request, now, expires, key=key)
        self.audit.write(
            "approval_requested", approval=request_id, client=request.client_id, principal=request.principal,
            tool=request.tool, connection=request.connection, service=request.service, account=request.account,
            upstream_tool=request.upstream_tool,
        )  # fmt: skip
        return ApprovalDecision(False, "requested", self._waiting(request_id, approvers, expires, now), request_id)

    def _cannot_wait(self, db, client_id, approvers) -> ApprovalDecision | None:
        """Why a new request from this client cannot wait for these approvers, if it cannot."""
        if not self._credentials(db, list(approvers)):
            return ApprovalDecision(False, "no_approver_enrolled")
        waiting = db.execute("SELECT count(*) FROM requests WHERE client=? AND status='pending'", (client_id,)).fetchone()[0]
        if waiting >= _MAX_PENDING_PER_CLIENT:
            return ApprovalDecision(
                False, "too_many_pending", "Too many actions from this client are already waiting for approval. Try again later."
            )
        return None

    def park_google_confirmation(self, request, form, arguments_sha256, approvers, *, request_id=None) -> ApprovalDecision:
        """Turn Google's form into a pending request. The decision carries its id, or why it could not wait."""
        now = _now()
        expires = now + self.cfg.request_ttl_seconds
        with self._db() as db:
            self._sweep(db, now)
            if self._cipher is None:
                return ApprovalDecision(False, "unavailable")
            if refused := self._cannot_wait(db, request.client_id, approvers):
                return refused
            if request_id is None:
                request_id = secrets.token_urlsafe(24)
                self._insert_request(db, request_id, request, now, expires, status="used")
            binding = form.continuation_binding(request.binding, arguments_sha256)
            changed = db.execute(
                "UPDATE requests SET status='pending', binding=?, approvers=?, expires=?, arguments=?, preview=?,"
                " decided=NULL, decided_by=NULL, credential=NULL, used=NULL"
                " WHERE id=? AND status='used' AND outcome IS NULL",
                (binding, json.dumps(sorted(approvers)), expires, canonical(request.arguments).decode("utf-8"),
                 '{"google_confirmation":true}', request_id),
            ).rowcount
            if not changed:
                return ApprovalDecision(False, "unavailable")
            self._save_google_confirmation(db, {
                "id": request_id, "binding": binding, "arguments_sha256": arguments_sha256,
                "request_state": form.request_state, "local_approval": not request.background,
            })
            db.execute("DELETE FROM task_state WHERE id=?", (request_id,))
        self.audit.write("approval_requested", approval=request_id, client=request.client_id, principal=request.principal,
                         connection=request.connection, tool=request.tool, reason="google_confirmation")
        return ApprovalDecision(False, "requested", approval_id=request_id)

    def _approved_key_is_active(self, db, row):
        return any(bytes(key["id"]).hex() == row["credential"] for key in self._credentials(db, [row["decided_by"]]))

    def _waiting(self, request_id: str, approvers: str, expires: int, now: int) -> str:
        people = " or ".join(self.identity_label(p) for p in json.loads(approvers))
        minutes = max(1, (expires - now + 59) // 60)
        return (
            f"{NOT_EXECUTED} It is waiting at {self._url(request_id)} . Ask {people} to open that page and approve it "
            f"with their passkey within {minutes} minutes. The gateway executes the approved action automatically. "
            "Do not resubmit the action with a new key."
        )

    # -- administration (the `agw approval` commands) -------------------------------

    def new_enrollment(self, principal: str) -> str:
        """A one-time link with which `principal` can register a passkey."""
        code = secrets.token_urlsafe(24)
        now = _now()
        with self._db() as db:
            self._sweep(db, now)
            db.execute("INSERT INTO enrollments VALUES (?,?,?)", (_sha256(code), principal, now + _ENROLL_TTL))
        return f"{self.cfg.origin}/approvals/enroll#{code}"

    def passkeys(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute("SELECT id, principal, created FROM credentials ORDER BY principal, created").fetchall()
        return [{"id": bytes(r["id"]).hex(), "principal": r["principal"], "created": r["created"]} for r in rows]

    def forget_passkey(self, id_prefix: str) -> str:
        with self._db() as db:
            matches = [r for r in db.execute("SELECT id, principal FROM credentials") if bytes(r["id"]).hex().startswith(id_prefix)]
            if len(matches) != 1:
                raise Refused("no_such_passkey" if not matches else "ambiguous_passkey")
            db.execute("DELETE FROM credentials WHERE id=?", (matches[0]["id"],))
        self.audit.write("passkey_removed", approver=matches[0]["principal"])
        return matches[0]["principal"]

    def requests(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._db() as db:
            self._sweep(db, _now())
            rows = db.execute("SELECT * FROM requests ORDER BY created DESC, rowid DESC LIMIT ?", (limit,)).fetchall()
        return [{key: row[key] for key in row.keys() if key not in ("arguments", "preview", "binding")} for row in rows]

    def cancel(self, request_id: str) -> None:
        """Withdraw a request that is waiting, or an approval that has not been used yet."""
        with self._db() as db:
            self._sweep(db, _now())
            done = db.execute(
                "UPDATE requests SET status='cancelled', arguments=NULL, preview=NULL WHERE id=? AND status IN ('pending','approved')",
                (request_id,),
            ).rowcount
        if not done:
            raise Refused("stale_request")
        self.audit.write("approval_decided", approval=request_id, decision="cancel", approver="administrator")

    # -- WebAuthn ceremonies ------------------------------------------------------

    def view(self, request_id: str) -> dict[str, Any]:
        with self._db() as db:
            self._sweep(db, _now())
            row = self._dispatch_row(db, request_id)
        if row is None or row["approvers"] == "[]":
            # Background calls without an approval are private to the Agent.
            raise Refused("not_found", 404)
        private = {"binding", "credential", "arguments", "preview", "approvers", "revision", "client_token_sha256"}
        shown = {key: row[key] for key in row.keys() if key not in private}
        shown["approvers"] = json.loads(row["approvers"])
        is_open = shown["status"] in _OPEN
        shown["arguments"] = json.loads(self._decode_arguments(row)) if is_open and row["arguments"] is not None else None
        shown["preview"] = json.loads(row["preview"]) if is_open and row["preview"] is not None else None
        # Project for review only: stored arguments and WebAuthn binding retain the bytes.
        mail = (shown["preview"] or {}).get("mail_send", {})
        if shown["arguments"] is not None and mail.get("attachments"):
            shown["arguments"]["attachments"] = mail["attachments"]
        people = {row["principal"], row["owner"], *shown["approvers"]}
        if row["decided_by"]:
            people.add(row["decided_by"])
        shown["names"] = {p: self.name_of(p) for p in people}
        return shown

    def _credentials(self, db: sqlite3.Connection, principals: list[str]) -> list[sqlite3.Row]:
        marks = ",".join("?" * len(principals))
        return db.execute(f"SELECT * FROM credentials WHERE principal IN ({marks})", principals).fetchall()

    @staticmethod
    def _open_request(db: sqlite3.Connection, action: str, request_id: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if row is None or row["status"] != _DECISIONS[action] or not db.execute("SELECT 1 FROM dispatch WHERE id=?", (request_id,)).fetchone():
            raise Refused("stale_request")
        if row["status"] == "pending":
            google = db.execute("SELECT 1 FROM google_confirmations WHERE id=?", (request_id,)).fetchone() is not None
            if google != (action in GOOGLE_DECISIONS):
                raise Refused("stale_request")
        return row

    @staticmethod
    def _challenge(nonce: bytes, action: str, row: sqlite3.Row) -> bytes:
        """What the passkey signs: a fresh nonce, the decision, and every stored field of the request
        (arguments, account, tool, who asked, status, expiry). Recomputed from the stored request when
        the answer arrives, so an answer is only good for the request as it was shown."""
        request = canonical({key: row[key] for key in row.keys() if key != "outcome"})
        return hashlib.sha256(nonce + action.encode("ascii") + b"\0" + request).digest()

    def begin(self, action: str, target: str) -> dict[str, Any]:
        if action not in ("enroll", *_DECISIONS) or not isinstance(target, str) or not 0 < len(target) <= 128:
            raise Refused("invalid_argument", 400)
        now = _now()
        with self._db() as db:
            self._sweep(db, now)
            if db.execute("SELECT count(*) FROM ceremonies").fetchone()[0] >= _MAX_CEREMONIES:
                raise Refused("rate_limited", 429)
            if action == "enroll":
                code = _sha256(target)
                enrollment = db.execute("SELECT * FROM enrollments WHERE code_sha256=?", (code,)).fetchone()
                if enrollment is None:
                    raise Refused("invalid_enrollment_code")
                principal = enrollment["principal"]
                existing = self._credentials(db, [principal])
                if len(existing) >= _MAX_PASSKEYS_PER_PERSON:
                    raise Refused("too_many_passkeys")
                options, state = self._server.register_begin(
                    {"id": principal.encode("utf-8"), "name": self.name_of(principal), "displayName": self.name_of(principal)},
                    [AttestedCredentialData(bytes(r["data"])) for r in existing],
                    resident_key_requirement=ResidentKeyRequirement.REQUIRED,
                    user_verification=UserVerificationRequirement.REQUIRED,
                )
                target, binding = code, principal
            else:
                row = self._open_request(db, action, target)
                allowed = self._credentials(db, json.loads(row["approvers"]))
                if not allowed:
                    raise Refused("not_enrolled")
                nonce = secrets.token_bytes(32)
                options, state = self._server.authenticate_begin(
                    [AttestedCredentialData(bytes(r["data"])) for r in allowed],
                    user_verification=UserVerificationRequirement.REQUIRED,
                    challenge=self._challenge(nonce, action, row),
                )
                binding = nonce.hex()
            # A few prompts per request or link at most; opening more closes the oldest. One request
            # cannot use up the room that other requests need.
            db.execute(
                "DELETE FROM ceremonies WHERE id IN (SELECT id FROM ceremonies WHERE target=?"
                " ORDER BY expires DESC, rowid DESC LIMIT -1 OFFSET ?)",
                (target, _MAX_CEREMONIES_PER_TARGET - 1),
            )
            ceremony_id = secrets.token_urlsafe(24)
            db.execute(
                "INSERT INTO ceremonies VALUES (?,?,?,?,?,?)",
                (ceremony_id, action, target, binding, json.dumps(state), now + _CEREMONY_TTL),
            )
        return {"ceremony_id": ceremony_id, "options": dict(options)}

    def finish(self, ceremony_id: str, response: Any) -> dict[str, Any]:
        now = _now()
        with self._db() as db:
            self._sweep(db, now)
            ceremony = db.execute("SELECT * FROM ceremonies WHERE id=?", (ceremony_id,)).fetchone()
            if ceremony is None:
                raise Refused("expired_ceremony")
            db.execute("DELETE FROM ceremonies WHERE id=?", (ceremony_id,))  # single use, even if what follows fails
        action, target, state = ceremony["action"], ceremony["target"], json.loads(ceremony["state"])
        try:
            parsed = (RegistrationResponse if action == "enroll" else AuthenticationResponse).from_dict(response)
            client_data = json.loads(bytes(parsed.response.client_data))
        except Exception:
            raise Refused("invalid_response", 400) from None
        if client_data.get("crossOrigin") or client_data.get("topOrigin"):
            raise Refused("invalid_response", 400)

        with self._db() as db:
            if action == "enroll":
                enrollment = db.execute("SELECT * FROM enrollments WHERE code_sha256=?", (target,)).fetchone()
                if enrollment is None or enrollment["principal"] != ceremony["binding"]:
                    raise Refused("invalid_enrollment_code")
                try:
                    registered = self._server.register_complete(state, parsed)
                except Exception:
                    raise Refused("verification_failed") from None
                credential = registered.credential_data
                if credential is None:
                    raise Refused("verification_failed")
                principal = enrollment["principal"]
                if len(self._credentials(db, [principal])) >= _MAX_PASSKEYS_PER_PERSON:
                    raise Refused("too_many_passkeys")
                if db.execute("SELECT 1 FROM credentials WHERE id=?", (credential.credential_id,)).fetchone():
                    raise Refused("passkey_already_registered", 409)
                db.execute("INSERT INTO credentials VALUES (?,?,?,?,?)", (credential.credential_id, principal, bytes(credential), registered.counter, now))
                db.execute("DELETE FROM enrollments WHERE code_sha256=?", (target,))
                decided_by, request_row = enrollment["principal"], None
            else:
                row = self._open_request(db, action, target)
                expected = websafe_encode(self._challenge(bytes.fromhex(ceremony["binding"]), action, row))
                if not hmac.compare_digest(expected, str(state.get("challenge"))):
                    raise Refused("stale_request")
                allowed = self._credentials(db, json.loads(row["approvers"]))
                try:
                    used = self._server.authenticate_complete(
                        state, [AttestedCredentialData(bytes(r["data"])) for r in allowed], parsed
                    )
                except Exception:
                    raise Refused("verification_failed") from None
                owner = next(r for r in allowed if bytes(r["id"]) == used.credential_id)
                decided_by = owner["principal"]
                handle = parsed.response.user_handle
                if handle is not None and bytes(handle) != self.user_handle(owner):
                    raise Refused("verification_failed")
                # A signature counter that goes backwards means a cloned authenticator. Synced
                # passkeys always report 0, which is why 0 -> 0 is accepted.
                counter = parsed.response.authenticator_data.counter
                if (owner["counter"] or counter) and counter <= owner["counter"]:
                    raise Refused("verification_failed")
                db.execute("UPDATE credentials SET counter=? WHERE id=?", (counter, owner["id"]))
                credential_hex = bytes(owner["id"]).hex()
                if action == "approve" or action in GOOGLE_DECISIONS:
                    expires = now + self.cfg.grant_ttl_seconds
                    if action in GOOGLE_DECISIONS:
                        confirmation = self._google_confirmation(db, row)
                        assert confirmation is not None
                        confirmation["action"] = action
                        self._save_google_confirmation(db, confirmation)
                        expires = min(expires, row["expires"])
                    db.execute(
                        "UPDATE requests SET status='approved', decided=?, decided_by=?, credential=?, expires=? WHERE id=?",
                        (now, decided_by, credential_hex, expires, target),
                    )
                else:
                    status = "denied" if action == "deny" else "cancelled"
                    db.execute(
                        "UPDATE requests SET status=?, decided=?, decided_by=?, credential=?, arguments=NULL, preview=NULL WHERE id=?",
                        (status, now, decided_by, credential_hex, target),
                    )
                request_row = row

        if request_row is None:
            self.audit.write("passkey_enrolled", approver=decided_by)
            return {"action": action}
        self.audit.write(
            "approval_decided", approval=target, decision=action, approver=decided_by, client=request_row["client"],
            principal=request_row["principal"], tool=request_row["tool"], connection=request_row["connection"],
            service=request_row["service"], account=request_row["account"], upstream_tool=request_row["upstream_tool"],
        )  # fmt: skip
        return {"action": action, "request": self.view(target)}

    # -- HTTP ---------------------------------------------------------------------

    def http_routes(self, notify=lambda: None, mail_view=lambda _: {}) -> list[BaseRoute]:
        async def page(request: Request) -> Response:
            return _static("approve.html", "text/html; charset=utf-8")

        async def script(request: Request) -> Response:
            return _static("approve.js", "text/javascript; charset=utf-8")

        async def style(request: Request) -> Response:
            return _static("approve.css", "text/css; charset=utf-8")

        async def view(request: Request) -> Response:
            def details():
                shown = self.view(request.path_params["request_id"])
                shown.update(mail_view(shown))
                return shown
            return self._answer(details)

        async def begin(request: Request) -> Response:
            body = await self._body(request)
            if isinstance(body, Response):
                return body
            return self._answer(lambda: self.begin(body.get("action"), body.get("target")))

        async def finish(request: Request) -> Response:
            body = await self._body(request)
            if isinstance(body, Response):
                return body
            result = self._answer(lambda: self.finish(str(body.get("ceremony_id")), body.get("response")))
            if result.status_code == 200:
                notify()
            return result

        return [
            Route("/approvals/r/{request_id}", page, methods=["GET"]),
            Route("/approvals/enroll", page, methods=["GET"]),
            Route("/approvals/approve.js", script, methods=["GET"]),
            Route("/approvals/approve.css", style, methods=["GET"]),
            Route("/approvals/api/request/{request_id}", view, methods=["GET"]),
            Route("/approvals/api/begin", begin, methods=["POST"]),
            Route("/approvals/api/finish", finish, methods=["POST"]),
        ]

    async def _body(self, request: Request) -> dict[str, Any] | Response:
        # Only the approval page itself may post here: a browser sends its origin, and it must be ours.
        if request.headers.get("origin") != self.cfg.origin:
            return _json({"error": "wrong_origin"}, 403)
        if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
            return _json({"error": "invalid_argument"}, 400)
        raw = await request.body()
        if len(raw) > _MAX_BODY:
            return _json({"error": "invalid_argument"}, 400)
        try:
            body = json.loads(raw)
        except ValueError:
            body = None
        return body if isinstance(body, dict) else _json({"error": "invalid_argument"}, 400)

    def _answer(self, action: Any) -> Response:
        try:
            return _json(action(), 200)
        except Refused as refused:
            return _json({"error": refused.code, **({"incident": refused.incident} if refused.incident else {})}, refused.status)
        except Exception as exc:
            from .web_errors import failure_response
            return failure_response(exc, self.audit, _PAGE_HEADERS)


def _json(data: Any, status: int) -> Response:
    return JSONResponse(data, status_code=status, headers=_PAGE_HEADERS)


def _static(name: str, media_type: str) -> Response:
    return Response((_STATIC / name).read_bytes(), media_type=media_type, headers=_PAGE_HEADERS)
