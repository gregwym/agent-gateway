"""Dispatch saved calls once; let the requesting Agent watch their results."""
from collections import OrderedDict
from contextlib import AsyncExitStack
import json
import time
from dataclasses import dataclass

import anyio
import mcp_types as types
from jsonschema import Draft202012Validator
from mcp import MCPError

from .auth import caller_of
from .google_confirmation import supported as google_confirmation_supported

KEY_PROPERTY = {"type": "string", "pattern": r"^[A-Za-z0-9._~-]{1,128}$",
                "description": "Use a new UUID for each operation. Reuse it on retries and when checking the result."}
WAIT_PROPERTY = {"type": "integer", "minimum": 0, "maximum": 25, "default": 20,
                 "description": "Seconds for this one short wait (maximum 25). Use 0 for a snapshot. "
                                "For background waiting, use the configured local agw status command."}
BACKGROUND_PROPERTY = {"type": "boolean", "default": False,
                       "description": "Return immediately. Approval requirements still apply."}
WATCH_VALIDATOR = Draft202012Validator({
    "type": "object", "properties": {"idempotency_key": KEY_PROPERTY, "wait_seconds": WAIT_PROPERTY,
                                     "background": BACKGROUND_PROPERTY},
    "required": ["idempotency_key"], "additionalProperties": False,
})
SUBMIT_FIELDS = {"tool", "connection", "arguments", "variant", "approval_ttl_seconds"}
ACTIVE = {"queued", "pending", "approved", "running"}
RESULT_TTL = 600
RESULT_LIMIT = 16 * 1024 * 1024


def response(data, message, result=None, *, error=False):
    content = [types.TextContent(type="text", text=message)]
    if result:
        content += result.content
        if result.structured_content is not None:
            data = {**data, "result": result.structured_content}
    return types.CallToolResult(content=content, structured_content=data, is_error=error)


@dataclass(frozen=True)
class WaitForResult:
    key: str


class ApprovalDispatcher:
    def __init__(self, runtime, store, *, admin=None):
        self.runtime = runtime
        self.store = store
        self.admin = admin
        self.results = OrderedDict()
        self.result_bytes = 0
        self.wakeup = anyio.Event()
        self.inflight = set()

    def notify(self):
        self.wakeup.set()

    def _remember(self, request_id, result):
        self._trim()
        size = len(result.model_dump_json().encode())
        if size > RESULT_LIMIT:
            return
        while self.results and self.result_bytes + size > RESULT_LIMIT:
            self.result_bytes -= self.results.popitem(last=False)[1][1]
        self.results[request_id] = time.monotonic() + RESULT_TTL, size, result
        self.result_bytes += size

    def _trim(self):
        while self.results and next(iter(self.results.values()))[0] <= time.monotonic():
            self.result_bytes -= self.results.popitem(last=False)[1][1]

    async def run(self):
        self.store.recover_dispatch()
        async with anyio.create_task_group() as tasks:
            while True:
                wakeup = self.wakeup
                try:
                    self._trim()
                    for request_id in self.store.dispatch_queue(16):
                        if len(self.inflight) >= 8:
                            break
                        if request_id not in self.inflight:
                            self.inflight.add(request_id)
                            tasks.start_soon(self._execute, request_id)
                except Exception:
                    self.runtime.gateway.audit.write("approval_queue_error", reason="storage_unavailable")
                with anyio.move_on_after(1):
                    await wakeup.wait()
                if self.wakeup is wakeup:
                    self.wakeup = anyio.Event()

    async def _execute(self, request_id):
        row = None
        try:
            async with AsyncExitStack() as stack:
                if self.admin:
                    from .connectors.gateway_config import ConfigConnection, PROPOSE
                    target = self.store.dispatch_status(request_id)
                    if (target and target["upstream_tool"] == PROPOSE
                            and isinstance(self.runtime.gateway.upstreams.get(target["connection"]), ConfigConnection)):
                        # Admin writes take this lock before changing or leasing the runtime.
                        await stack.enter_async_context(self.admin.editing())
                gw = await stack.enter_async_context(self.runtime.lease())
                row = self.store.claim_dispatch(request_id)
                if row is None:
                    return
                result, outcome = await gw.run_dispatched(row)
                if result is not None:
                    self._remember(request_id, result)
                if outcome is not None:
                    await self.store.finished(request_id, outcome)
        except BaseException as exc:
            if isinstance(exc, Exception):
                self.runtime.gateway.audit.write("approval_dispatch_error", approval=request_id, reason=type(exc).__name__)
            if row is not None:
                with anyio.CancelScope(shield=True):
                    try:
                        await self.store.finished(request_id, "execution_unknown")
                    except Exception:
                        self.runtime.gateway.audit.write("approval_dispatch_error", approval=request_id, reason="storage_unavailable")
            if not isinstance(exc, Exception):
                raise
        finally:
            self.inflight.discard(request_id)
            self.notify()

    def _caller(self, request):
        gw = self.runtime.gateway
        caller = caller_of(request, gw.cfg.clients)
        if not caller:
            raise MCPError(types.INVALID_REQUEST, "Not authenticated")
        return gw, next(c for c in gw.cfg.clients if c.id == caller.client_id)

    def lookup(self, request, request_id):
        gw, client = self._caller(request)
        row = self.store.dispatch_status(request_id)
        if not row or row["client"] != client.id or row["client_token_sha256"] != client.token_sha256:
            raise MCPError(types.INVALID_PARAMS, "Unknown task")
        return gw, row

    def existing_key(self, request, key):
        from .request_store import IdempotencyConflict

        _, client = self._caller(request)
        try:
            return self.store.existing_key(client.id, client.token_sha256, key)
        except IdempotencyConflict:
            raise MCPError(types.INVALID_PARAMS, "This idempotency_key is already bound to another operation.") from None

    def submission(self, ctx, request_id, key, *, background=False, message=None):
        from . import mcp_tasks

        gw, row = self.lookup(ctx.request, request_id)
        needs_approval = row["approvers"] != "[]"
        if not needs_approval and not background:
            return WaitForResult(key)
        upstream = gw.upstreams.get(row["connection"])
        may_need_google_confirmation = upstream is not None and google_confirmation_supported(upstream.conn)
        if mcp_tasks.enabled(ctx) and (mcp_tasks.url_enabled(ctx) or not (needs_approval or may_need_google_confirmation)):
            return mcp_tasks.created(self.store, request_id)
        return self._status(gw, request_id, row, key, message=message)

    def result_for(self, gw, request_id, row):
        self._trim()
        result = self.results.get(request_id) if row["revision"] == gw.configuration_revision else None
        return result[2] if result else None

    def mail_view(self, shown):
        from .config import is_mail_send
        from .mail_send import receipt
        request_id = shown["id"]
        row = self.store.dispatch_status(request_id)
        gw = self.runtime.gateway
        route = gw.routes.get(shown["tool"]) if row else None
        if route is None or not is_mail_send(route.conn, route.tool):
            return {}
        result = self.result_for(gw, request_id, row)
        return {"mail_send": True, "mail_receipt": receipt(result) if result else None}

    @staticmethod
    def _phase(row):
        status, outcome = row["status"], row["outcome"]
        if status == "used":
            return ("running" if outcome is None else "succeeded" if outcome == "ok" else
                    "partial" if outcome == "mail_partial" else
                    "execution_unknown" if outcome == "execution_unknown" else
                    "denied" if outcome == "google_denied" else
                    "cancelled" if outcome == "configuration_changed" else "failed")
        return status

    def _status(self, gw, request_id, row, key, *, message=None, raw=False):
        status, outcome = self._phase(row), row["outcome"]
        result = self.result_for(gw, request_id, row)
        if raw and result is not None and status in ("succeeded", "partial", "failed", "denied"):
            return result
        data = {"idempotency_key": key, "status": status, **({"outcome": outcome} if outcome else {})}
        message = message or f"Operation: {status}."
        if status == "pending":
            data["approval_url"] = self.store._url(request_id)
            if data["approval_url"] not in message:
                people = " or ".join(self.store.identity_label(person) for person in json.loads(row["approvers"]))
                message += f" Ask {people} to use their Passkey at {data['approval_url']}."
        if status in ACTIVE:
            message += (" With a configured local CLI and the original token file, run "
                        "agw status --wait --url URL --token-file PATH -- KEY in a background process "
                        "(KEY is this idempotency_key). Use the host's completion "
                        "callback to wake the assistant. Otherwise, check once with gateway_call_tool and "
                        "only the same idempotency_key (wait_seconds=0); do not resubmit the operation.")
        if status == "execution_unknown":
            message += " The operation may already have run. Verify the upstream state before taking any further action."
        if result is None and (status in ("succeeded", "partial", "failed") or outcome == "google_denied"):
            message += " The original output is no longer available."
        return response(data, message, result, error=status in ("denied", "partial", "failed", "execution_unknown")
                        or (status in ACTIVE and row["approvers"] != "[]" and (not raw or status == "pending")))

    async def watch(self, request, args, *, raw=False):
        if not WATCH_VALIDATOR.is_valid(args):
            raise MCPError(types.INVALID_PARAMS,
                           "To check an operation, pass idempotency_key and optional wait_seconds or background")
        deadline = time.monotonic() + (0 if args.get("background") else args.get("wait_seconds", 20))
        key = args["idempotency_key"]
        while True:
            gw, client = self._caller(request)
            request_id = self.store.request_for_key(client.id, client.token_sha256, key)
            row = self.store.dispatch_status(request_id) if request_id else None
            if not row:
                raise MCPError(types.INVALID_PARAMS, "Unknown idempotency_key")
            if self._phase(row) not in ACTIVE or (raw and row["status"] == "pending") or time.monotonic() >= deadline:
                return self._status(gw, request_id, row, key, raw=raw)
            await anyio.sleep(min(.1, max(0, deadline - time.monotonic())))
