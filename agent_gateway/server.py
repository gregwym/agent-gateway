"""The gateway: an MCP server whose two handlers enforce the whole policy.

`tools/list` and `tools/call` are the only MCP methods implemented. Resources,
prompts, sampling and elicitation are not proxied, so an upstream has exactly
one way to reach an agent: the result of a tool that agent was allowed to call.

Order of checks in a call, each one failing closed:
  1. identity      from the HTTP request's bearer token, never from arguments
  2. routing       the exposed name must exist
  3. policy        (principal, tool) must not be `deny`; default is deny
  4. definition    the tool must be locked and unchanged upstream
  5. arguments     validated against the schema the agent was shown; pins applied
  6. approval      `approval_required` asks the approver; without a human decision
                   bound to this exact call, nothing runs
  7. upstream call with that account's credentials, a timeout, a size limit
  8. scrub         known secret values are removed from whatever comes back
"""

from __future__ import annotations

import copy
import json
import logging
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

import anyio
import mcp_types as types
from jsonschema import exceptions as jsonschema_exceptions
from jsonschema.validators import Draft202012Validator, validator_for
from mcp import MCPError
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from referencing import Registry
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from . import __version__, google_confirmation, mail_send
from .connectors._base import ConnectorError
from .connectors._mail_send import ARGUMENT as MAIL_SEND, check_mode
from .approval import NOT_EXECUTED, ApprovalDecision, ApprovalRequest, Approver, DenyAllApprover, arguments_digest
from .audit import Audit
from .auth import StaticTokenVerifier, caller_of
from .config import DEFAULT_APPROVAL_TTL_MAX_SECONDS, Config, ConnectionCfg, ToolCfg, is_mail_send
from .credentials import Scrubber
from .google_confirmation import GoogleForm
from .lock import Lock
from .policy import Policy
from .upstream import Upstream, UpstreamError

logger = logging.getLogger("agent_gateway")

# uvicorn settings, shared by `agw serve` and the test rig so both run the same server.
SERVE_OPTIONS: dict[str, Any] = {
    "access_log": False,  # the audit log is the record of who called what
    "proxy_headers": False,  # the audit log records the real peer, not a header's claim
    "server_header": False,
}

# Identical for "no such tool" and "not yours", so a caller cannot probe for names.
_UNKNOWN_TOOL = "Unknown tool"


class ToolUnusable(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class ToolRoute:
    conn: ConnectionCfg
    tool: ToolCfg
    exposed: types.Tool | None = None
    validator: Any = None
    problem: str | None = None  # why the tool can never be served with the current lock/config


def _reject_remote_refs(node: Any) -> None:
    """A schema may only reference itself. Anything else would be a fetch the upstream chose."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("$ref", "$dynamicRef", "$recursiveRef") and not (isinstance(value, str) and value.startswith("#")):
                raise ToolUnusable("schema_remote_ref")
            _reject_remote_refs(value)
    elif isinstance(node, list):
        for item in node:
            _reject_remote_refs(item)


def exposed_schema(tool: ToolCfg, locked_schema: Any) -> dict[str, Any]:
    """The input schema an agent sees: the reviewed one, minus pins, plus restrictions."""
    schema = copy.deepcopy(locked_schema)
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ToolUnusable("schema_not_object")
    _reject_remote_refs(schema)
    properties = schema.setdefault("properties", {})
    if not isinstance(properties, dict):
        raise ToolUnusable("schema_not_object")
    required = [name for name in schema.get("required", []) if isinstance(name, str)]
    for key in tool.pin:
        if key not in properties:
            raise ToolUnusable("pin_unknown_argument")
        del properties[key]
        required = [name for name in required if name != key]
    for key, values in tool.allow_values.items():
        if key not in properties:
            raise ToolUnusable("allow_values_unknown_argument")
        spec = dict(properties[key]) if isinstance(properties[key], dict) else {}
        spec["enum"] = list(values)
        properties[key] = spec
        if key not in required:
            required.append(key)
    schema["required"] = required
    # Only arguments that were reviewed in the lock file are accepted.
    schema["additionalProperties"] = False
    return schema


def build_route(conn: ConnectionCfg, tool: ToolCfg, locked: dict[str, Any] | None) -> ToolRoute:
    route = ToolRoute(conn=conn, tool=tool)
    if locked is None:
        route.problem = "not_locked"
        return route
    definition = locked["definition"]
    try:
        schema = exposed_schema(tool, definition.get("inputSchema"))
        validator_cls = validator_for(schema, default=Draft202012Validator)
        validator_cls.check_schema(schema)
        # An empty registry: `$ref`s resolve inside the schema or not at all (no network).
        route.validator = validator_cls(schema, registry=Registry())
        route.exposed = types.Tool(
            name=tool.name,
            title=definition.get("title"),
            description=tool.description or definition.get("description"),
            input_schema=schema,
            output_schema=definition.get("outputSchema"),
            annotations=definition.get("annotations"),
        )
    except ToolUnusable as exc:
        route.problem = exc.reason
    except (jsonschema_exceptions.SchemaError, ValueError):
        route.problem = "schema_invalid"
    return route


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def _argument_error(failure) -> types.CallToolResult:
    # Schema diagnostics describe the contract, never the submitted file bytes.
    path = ".".join(map(str, failure.absolute_path)) or "<root>"
    expected = failure.schema.get("type", "value matching the tool schema")
    return _error(f"Invalid arguments at {path}: expected {expected} ({failure.validator}).")


def make_approver(cfg: Config, audit: Audit) -> Approver:
    """The config decides only whether a place to ask people exists; never who says yes."""
    if cfg.approvals is None:
        return DenyAllApprover()
    from .passkey import PasskeyApprover  # imported only when used, so the core does not need WebAuthn

    protects_requests = cfg.admin or any(google_confirmation.supported(conn) for conn in cfg.connections)
    return PasskeyApprover(cfg.approvals, audit, retention_days=cfg.audit.retention_days,
                           protected_key_file=cfg.secrets.key_file if protects_requests else None)


MAIL_EVENT_KINDS = ("gmail", "imap")  # bundled connectors that can report new mail (docs/design.md 7.8)


def connector_state_dir(cfg: Config, conn: ConnectionCfg) -> Path:
    """A connection's private directory; removed together with the connection."""
    return cfg.audit.path.parent / "connectors" / f"{conn.service}.{conn.account}"


class Gateway:
    def __init__(
        self,
        cfg: Config,
        lock: Lock,
        secrets: dict[str, str],
        audit: Audit,
        approver: Approver | None = None,
        oauth=None,
        web_sessions=None,
        config_provisioning=None,
        *,
        web_mail_targets: dict[str, dict[str, dict[str, str]]] | None = None,
    ) -> None:
        self.cfg = cfg
        self.lock = lock
        self.secrets = dict(secrets)
        self.configuration_revision = ""
        self.audit = audit
        self.policy = Policy(cfg)
        self.approver: Approver = approver or make_approver(cfg, audit)
        from .passkey import PasskeyApprover

        self.approval_ttl_max_seconds = (self.approver.approval_ttl_max_seconds
                                         if isinstance(self.approver, PasskeyApprover)
                                         else DEFAULT_APPROVAL_TTL_MAX_SECONDS)
        self.oauth = oauth
        self.website_catalogs = None
        web_mail_targets = web_mail_targets or {}
        signing_keys = [target["secret"] for targets in web_mail_targets.values() for target in targets.values()]
        self.scrubber = Scrubber([*secrets.values(), *signing_keys], (lambda: oauth.sensitive) if oauth else None)
        from .catalog_sync import bundled_kind
        from .connectors.gateway_config import ConfigConnection
        from .connectors.gateway_diagnostics import DiagnosticsConnection

        self.upstreams: dict[str, Upstream | ConfigConnection | DiagnosticsConnection] = {}
        self.routes: dict[str, ToolRoute] = {}

        for conn in cfg.connections:
            own = {name: secrets[name] for name in conn.secret_names()}
            # Bundled mail connectors keep their state here: sent-mail copies, the new-mail cursor and outbox.
            state_dir = connector_state_dir(cfg, conn) if bundled_kind(conn) in ("imap", "gmail") else None
            extra = None
            if conn.id in web_mail_targets and bundled_kind(conn) in MAIL_EVENT_KINDS:
                targets = web_mail_targets[conn.id]
                extra = {"AGW_MAIL_EVENTS_TARGETS": json.dumps(targets, sort_keys=True),
                         "AGW_MAIL_EVENTS_MAILBOX": conn.id} if targets else None
            if bundled_kind(conn) == "gateway_config":
                self.upstreams[conn.id] = ConfigConnection(conn, config_provisioning)
            elif bundled_kind(conn) == "gateway_diagnostics":
                self.upstreams[conn.id] = DiagnosticsConnection(conn, config_provisioning)
            else:
                self.upstreams[conn.id] = Upstream(conn, own, lock, audit, oauth, web_sessions, state_dir, extra)
            for tool in conn.tools:
                self.routes[tool.name] = build_route(conn, tool, lock.get(conn.id, tool.upstream))

    def problem(self, route: ToolRoute) -> str | None:
        return route.problem or self.upstreams[route.conn.id].blocked.get(route.tool.upstream)

    # -- MCP handlers ---------------------------------------------------------

    async def list_tools(self, ctx: Any, params: Any) -> types.ListToolsResult:
        who = caller_of(ctx.request, self.cfg.clients)
        if who is None:
            raise MCPError(types.INVALID_REQUEST, "Not authenticated")
        if self.cfg.server.tool_discovery == "search":
            from .discovery import CALL_TOOL, TOOLS, broker_tool
            tools = [broker_tool(self.approval_ttl_max_seconds) if tool.name == CALL_TOOL else tool for tool in TOOLS]
            return types.ListToolsResult(tools=tools)
        tools = [
            route.exposed
            for name, route in self.routes.items()
            if route.exposed is not None
            and self.policy.effect(who.principal, name, who.client_id) != "deny"
            and self.problem(route) is None
        ]
        return types.ListToolsResult(tools=tools)

    async def call_tool(self, ctx: Any, params: types.CallToolRequestParams, dispatcher):
        started = time.monotonic()
        who = caller_of(ctx.request, self.cfg.clients)
        if who is None:
            raise MCPError(types.INVALID_REQUEST, "Not authenticated")
        name = params.name
        route = self.routes.get(name)
        arguments = params.arguments or {}
        background = False
        from . import discovery
        from .request_store import IdempotencyConflict, SubmissionKey

        key = None
        key_value = None
        approval_ttl_seconds = None
        if name in discovery.BY_NAME and (self.cfg.server.tool_discovery == "search" or name == discovery.CALL_TOOL):
            def discovery_audit(decision, reason):
                self.audit.write("tool_call", client=who.client_id, principal=who.principal, tool=name,
                                 remote=ctx.request.client.host if ctx.request.client else None,
                                 decision=decision, reason=reason, arg_keys=sorted(arguments),
                                 duration_ms=int((time.monotonic() - started) * 1000))

            validator = Draft202012Validator(discovery.BY_NAME[name].input_schema)
            failure = jsonschema_exceptions.best_match(validator.iter_errors(arguments))
            if failure is not None:
                discovery_audit("deny", "invalid_arguments")
                if name == discovery.CALL_TOOL:
                    return _argument_error(failure)
                return _error("Invalid discovery arguments: " + failure.message[:300])
            if name != discovery.CALL_TOOL:
                data = (discovery.search_tools if name == discovery.SEARCH_TOOLS else discovery.search_connections)(self, who, arguments)
                payload = json.dumps(self.scrubber.data(data), ensure_ascii=False)
                if len(payload.encode()) > self.cfg.server.max_result_bytes // 2:
                    discovery_audit("deny", "result_too_large")
                    return _error("Discovery result is too large. Narrow the query or use a smaller limit.")
                discovery_audit("allow", "discovery")
                return types.CallToolResult(content=[types.TextContent(type="text", text=payload)])
            key_value = arguments["idempotency_key"]
            key = SubmissionKey.from_call(arguments)
            background = arguments.get("background", False)
            if existing := dispatcher.existing_key(ctx.request, key):
                return dispatcher.submission(ctx, existing, key_value, background=background)
            if "approval_ttl_seconds" in arguments:
                approval_ttl_seconds = int(arguments["approval_ttl_seconds"])
                if approval_ttl_seconds > self.approval_ttl_max_seconds:
                    discovery_audit("deny", "invalid_approval_ttl")
                    return _error(f"approval_ttl_seconds cannot exceed {self.approval_ttl_max_seconds}.")
            from .web_catalog import DESCRIPTIONS
            if self.website_catalogs and arguments["tool"] in DESCRIPTIONS:
                if approval_ttl_seconds is not None:
                    discovery_audit("deny", "approval_not_required")
                    return _error("approval_ttl_seconds requires a tool that needs Passkey approval.")
                return await self._submit_website_description(ctx, dispatcher, who, arguments, key, discovery_audit)
            choices = discovery.candidates(self, who, arguments)
            if not choices:
                discovery_audit("deny", "unknown_tool")
                raise MCPError(types.INVALID_PARAMS, _UNKNOWN_TOOL)
            if len(choices) > 1:
                valid = []
                for candidate in choices:
                    try:
                        if not set(arguments["arguments"]) & candidate.tool.pin.keys() and candidate.validator.is_valid(arguments["arguments"]):
                            valid.append(candidate)
                    except Exception:  # an unresolved local schema reference cannot select a route
                        continue
                if len(valid) != 1:
                    discovery_audit("deny", "ambiguous_variant")
                    return _error("This connection has multiple permitted parameter variants. Select a variant from gateway_search_connections.")
                choices = valid
            route, arguments = choices[0], arguments["arguments"]
            name = route.tool.name
        peer = ctx.request.client
        record: dict[str, Any] = {
            "client": who.client_id,
            "principal": who.principal,
            # Where the call came from: shows a token being used from an unexpected machine.
            "remote": peer.host if peer else None,
            # A name that matched nothing is caller-chosen text; keep the log line bounded.
            "tool": name if route else str(name)[:64],
            "arg_keys": sorted(str(key)[:64] for key in arguments)[:32],
        }
        if route is not None:
            record.update(
                connection=route.conn.id,
                service=route.conn.service,
                account=route.conn.account,
                upstream_tool=route.tool.upstream,
            )

        def done(decision: str, reason: str, **extra: Any) -> None:
            duration = int((time.monotonic() - started) * 1000)
            self.audit.write("tool_call", decision=decision, reason=reason, duration_ms=duration, **record, **extra)

        effect = self.policy.effect(who.principal, name, who.client_id) if route is not None else "deny"
        if route is None or effect == "deny":
            done("deny", "unknown_tool" if route is None else "policy_deny")
            raise MCPError(types.INVALID_PARAMS, _UNKNOWN_TOOL)

        try:
            return await self._call(ctx, dispatcher, who, route, arguments, done,
                                    background=background, key=key, key_value=key_value,
                                    approval_ttl_seconds=approval_ttl_seconds)
        except IdempotencyConflict:
            raise MCPError(types.INVALID_PARAMS, "This idempotency_key is already bound to another operation.") from None
        except MCPError:
            raise
        except Exception as exc:  # never let an internal error message reach an agent
            logger.exception("internal error in tool call")
            done("error", "internal_error", detail=type(exc).__name__)
            return _error("The gateway failed to process this call.")

    async def _submit_website_description(self, ctx, dispatcher, who, args, key, audit):
        from .passkey import Refused
        from .request_store import QueueFull
        from .web_catalog import DESCRIPTIONS, PROPOSE_OPERATION_RULES, PUBLISH_DESCRIPTION

        client = next(c for c in self.cfg.clients if c.id == who.client_id)
        name, fields = args["tool"], args["arguments"]
        conn = self.website_catalogs.connection(self, client, args["connection"], name)
        if conn is None:
            audit("deny", "unknown_tool")
            raise MCPError(types.INVALID_PARAMS, _UNKNOWN_TOOL)
        if "variant" in args or not Draft202012Validator(DESCRIPTIONS[name][1]).is_valid(fields):
            audit("deny", "invalid_arguments")
            return _error("Invalid website management arguments; check the schema from gateway_search_tools.")
        try:
            if name == PUBLISH_DESCRIPTION:
                self.website_catalogs.check_publication(fields)
            elif name == PROPOSE_OPERATION_RULES:
                self.website_catalogs.check_operation_rules(conn, fields)
            call = self._website_description_request(client, conn, name, fields)
            job = dispatcher.store.enqueue(call, key)
        except Refused as exc:
            audit("deny", exc.code)
            return self._catalog_result({"error": exc.code})
        except QueueFull:
            audit("deny", "too_many_queued")
            return _error("Too many queued operations. Check existing keys before starting more.")
        dispatcher.notify()
        self.audit.write("tool_call", client=client.id, tool=name, connection=conn.id, decision="queued", request_id=job)
        return dispatcher.submission(ctx, job, args["idempotency_key"], background=args.get("background", False))

    def _website_description_request(self, client, conn, name, fields):
        return ApprovalRequest(principal=client.subject, client_id=client.id, tool=name,
                               connection=conn.id, service=conn.service, account=conn.account,
                               upstream_tool=name, arguments_sha256=arguments_digest(fields), arguments=fields,
                               owner=conn.owner, configuration_revision=self.configuration_revision,
                               client_token_sha256=client.token_sha256, background=True)

    def _catalog_result(self, data):
        data = self.scrubber.data(data)
        payload = json.dumps(data, ensure_ascii=False)
        if len(payload.encode()) > self.cfg.server.max_result_bytes // 2:
            return _error("The API description is larger than the configured MCP result limit.")
        return types.CallToolResult(content=[types.TextContent(type="text", text=payload)],
                                    structured_content=data, is_error="error" in data)

    def _run_website_description(self, row, client, done):
        from .passkey import Refused
        from .web_catalog import GET_DESCRIPTION, PUBLISH_DESCRIPTION

        name = row["tool"]
        conn = self.website_catalogs.connection(self, client, row["connection"], name)
        fields = json.loads(row["arguments"])
        if (not conn or row["approvers"] != "[]"
                or self._website_description_request(client, conn, name, fields).binding != row["binding"]):
            done("deny", "configuration_changed")
            return None
        try:
            if name == GET_DESCRIPTION:
                data = self.website_catalogs.get_description(conn, fields.get("revision"))
            elif name == PUBLISH_DESCRIPTION:
                data = self.website_catalogs.publish(conn, self.website_catalogs.binding(conn.id), client.id, fields)
            else:
                data = self.website_catalogs.propose_operation_rules(conn, client.id, fields)
        except Refused as exc:
            data = {"error": exc.code}
        result = self._catalog_result(data)
        done("allow", data.get("error", "catalog_operation"), is_error=bool(result.is_error))
        return result

    def _prepare_call(self, client_id, route, arguments, done):
        problem = self.problem(route)
        if problem is not None or route.exposed is None:
            done("deny", problem or "not_locked")
            return _error("This tool is disabled until an administrator reviews its definition.")

        pinned = sorted(key for key in arguments if key in route.tool.pin)
        if pinned:
            done("deny", "pinned_argument_supplied")
            return _error(f"Invalid arguments: {', '.join(pinned)} cannot be set for this tool.")
        try:
            failure = jsonschema_exceptions.best_match(route.validator.iter_errors(arguments))
        except Exception:  # e.g. a `$ref` that does not resolve inside the schema
            done("deny", "schema_unusable")
            return _error("This tool is disabled until an administrator reviews its definition.")
        if failure is not None:
            done("deny", "invalid_arguments")
            if is_mail_send(route.conn, route.tool):
                return _argument_error(failure)
            # Non-mail tools retain their existing parameter diagnostics.
            return _error(f"Invalid arguments: {failure.message[:300]}")

        final_arguments = {**arguments, **route.tool.pin}
        if is_mail_send(route.conn, route.tool):
            try:
                check_mode(final_arguments)
            except ConnectorError as exc:
                done("deny", exc.code)
                return _error(str(exc))
        scope = route.conn.mailbox_access.get(client_id)
        upstream_arguments = final_arguments
        if route.tool.pin or route.tool.allow_values:
            from .web_profiles import is_website
            if (is_website(route.conn) and route.tool.upstream == "http_request"
                    and "follow_redirects" not in final_arguments):
                upstream_arguments = {**final_arguments, "follow_redirects": False}
        if scope is not None and not is_mail_send(route.conn, route.tool):
            from .catalog_sync import bundled_kind
            from .connectors._mail_scope import ARGUMENT, TOOLS, in_folder
            kind = bundled_kind(route.conn)
            if (route.tool.upstream not in TOOLS.get(kind, ()) or
                    (kind == "imap" and route.tool.upstream != "list_mailboxes" and
                     (not in_folder(final_arguments.get("mailbox", "INBOX"), scope) or
                      ("destination" in final_arguments and not in_folder(final_arguments["destination"], scope))))):
                done("deny", "mail_scope_denied")
                return _error("This action is outside the Agent's allowed mailbox folders or labels.")
            upstream_arguments = {**final_arguments, ARGUMENT: scope}

        from .connectors.gateway_config import ConfigConnection
        from .passkey import Refused
        connector = self.upstreams[route.conn.id]
        if isinstance(connector, ConfigConnection):
            try:
                upstream_arguments = connector.prepare(self, client_id, route.tool.upstream, upstream_arguments)
            except Refused as exc:
                done("deny", exc.code)
                return _error("The gateway rejected the configuration request: " + exc.code)
        return final_arguments, upstream_arguments

    def _request_effect(self, principal, client_id, route, arguments, done):
        from .web_profiles import connection_origins, is_website
        operation = None
        if is_website(route.conn):
            from .connectors.web import ConnectorError, plan_request
            try:
                origins = connection_origins(route.conn)
                plan = plan_request(route.tool.upstream, arguments, operation_rules=route.conn.web_operation_rules,
                                    default_origin=origins[0])
                if plan.origin is not None and plan.origin not in origins:
                    done("deny", "web_origin_not_approved")
                    return _error("This API origin is not approved for the connection.")
                if plan.follow_redirects is True and (route.tool.pin or route.tool.allow_values):
                    done("deny", "web_redirect_restricted")
                    return _error("This tool has argument restrictions. Submit each redirect target as a separate request.")
                operation = plan.access
            except ConnectorError as exc:
                done("deny", exc.code)
                return _error(str(exc))
        effect = self.policy.effect(principal, route.tool.name, client_id, operation=operation)
        from .connectors.gateway_config import ConfigConnection, PROPOSE, oauth_draft
        if (effect == "approval_required" and route.tool.upstream == PROPOSE
                and isinstance(self.upstreams[route.conn.id], ConfigConnection) and oauth_draft(arguments)):
            return "allow"
        return effect

    async def _mail_preview(self, who, route, final_arguments, upstream_arguments):
        """Subject, sender and date of the messages a mail change names, for the approval page.

        The page is not access-controlled, and its address is in the Agent's conversation, so headers
        are looked up only if the Agent could read them itself, without approval (see mail_preview).
        """
        from . import mail_preview
        from .catalog_sync import bundled_kind
        from .connectors._mail_scope import PREVIEW

        kind = bundled_kind(route.conn)
        started = time.monotonic()
        preview, reason = None, "no_read_access"
        if self._can_read(who, route.conn, mail_preview.reads(kind, final_arguments)):
            reason = "fetch_failed"
            with anyio.move_on_after(mail_preview.SECONDS):
                try:
                    result = await self.upstreams[route.conn.id].call(PREVIEW, mail_preview.arguments(kind, upstream_arguments))
                    preview = mail_preview.parse(kind, result)
                except UpstreamError:
                    pass
        self.audit.write("approval_preview", client=who.client_id, principal=who.principal, tool=route.tool.name,
                         connection=route.conn.id, upstream_tool=PREVIEW, reason="shown" if preview else reason,
                         duration_ms=int((time.monotonic() - started) * 1000))
        return preview or {"unavailable": reason}

    def _can_read(self, who, conn, ways):
        """Whether one of `ways` (read tool, calls) is open to this Agent on `conn` without approval."""
        from .mail_preview import same_reach

        def ignore(*_args, **_fields):
            pass

        for upstream, calls in ways:
            for route in self.routes.values():
                if (route.conn.id != conn.id or route.tool.upstream != upstream
                        or self.policy.effect(who.principal, route.tool.name, who.client_id) != "allow"):
                    continue
                for wanted in calls:
                    # Pinned arguments cannot be supplied; the pin must then agree with what is wanted.
                    prepared = self._prepare_call(who.client_id, route, {k: v for k, v in wanted.items() if k not in route.tool.pin}, ignore)
                    if isinstance(prepared, types.CallToolResult) or not same_reach(wanted, prepared[0]):
                        break
                else:
                    return True
        return False

    def _approval_request(self, client, route, final_arguments, *, requires_approval=True, review=None):
        from .connectors.gateway_config import ConfigConnection, PROPOSE

        return ApprovalRequest(
            principal=client.subject, client_id=client.id, tool=route.tool.name, connection=route.conn.id,
            service=route.conn.service, account=route.conn.account, upstream_tool=route.tool.upstream,
            arguments_sha256=arguments_digest(final_arguments), arguments=final_arguments, owner=route.conn.owner,
            approvers=self.cfg.approvers_of(route.conn) if requires_approval else (), configuration_revision=self.configuration_revision,
            client_token_sha256=client.token_sha256, background=not requires_approval,
            protect_arguments=(route.tool.upstream == PROPOSE and isinstance(self.upstreams[route.conn.id], ConfigConnection)),
            preview=review,
            target_sha256=arguments_digest({
                "connection": route.conn.model_dump(mode="json", exclude={"tools", "mailbox_email", "mailbox_aliases"}),
                "tool": route.tool.model_dump(mode="json"),
                "definition": self.lock.get(route.conn.id, route.tool.upstream),
                **({"mail_send": review["mail_send"]} if review and "mail_send" in review else {}),
            }),
        )

    def _park_google_confirmation(self, route, request, form, upstream_arguments, *, request_id=None):
        from .passkey import PasskeyApprover

        if not isinstance(self.approver, PasskeyApprover):
            return ApprovalDecision(False, "unavailable")
        # The approval link can be opened by the Agent. It may only see arguments
        # it supplied. The exact upstream values (including pins) are still bound.
        visible = {name: value for name, value in request.arguments.items() if name not in route.tool.pin}
        return self.approver.park_google_confirmation(
            replace(request, arguments=visible), form, arguments_digest(upstream_arguments),
            self.cfg.approvers_of(route.conn), request_id=request_id)

    async def _call(self, ctx, dispatcher, who, route, arguments, done, *, background=False, key=None, key_value=None,
                    approval_ttl_seconds: int | None = None):
        prepared = self._prepare_call(who.client_id, route, arguments, done)
        if isinstance(prepared, types.CallToolResult):
            return prepared
        final_arguments, upstream_arguments = prepared
        effect = self._request_effect(who.principal, who.client_id, route, final_arguments, done)
        if isinstance(effect, types.CallToolResult):
            return effect
        if effect == "deny":
            done("deny", "policy_deny")
            return _error("The Agent does not have permission for this operation on the connection.")
        if effect != "approval_required" and approval_ttl_seconds is not None:
            done("deny", "approval_not_required")
            return _error("approval_ttl_seconds requires a tool that needs Passkey approval.")
        from .connectors.gateway_config import ConfigConnection, PROPOSE
        config = self.upstreams[route.conn.id]
        review = (upstream_arguments.get("_oauth_review")
                  if route.tool.upstream == PROPOSE and isinstance(config, ConfigConnection) else None)
        if is_mail_send(route.conn, route.tool):
            try:
                review = await mail_send.prepare(self, who.client_id, who.principal, route, final_arguments)
            except ConnectorError as exc:
                done("deny", exc.code)
                return _error(str(exc))
            upstream_arguments = {**upstream_arguments, MAIL_SEND: review["mail_send"]}
        from .passkey import PasskeyApprover
        if effect != "approval_required" and key is None and (review is None or "mail_send" in review):
            result = await self._run(route, upstream_arguments, done, "ok",
                                     allow_google_confirmation=isinstance(self.approver, PasskeyApprover))
            if not isinstance(result, GoogleForm):
                return result
            client = next(c for c in self.cfg.clients if c.id == who.client_id)
            request = self._approval_request(client, route, final_arguments, requires_approval=False, review=review)
            parked = self._park_google_confirmation(route, request, result, upstream_arguments)
            if not parked.approval_id:
                done("deny", f"approval:{parked.reason}")
                return _error(parked.message or NOT_EXECUTED)
            return dispatcher.submission(ctx, parked.approval_id, parked.approval_id)

        from . import mail_preview
        from .catalog_sync import bundled_kind
        from .request_store import QueueFull

        client = next(c for c in self.cfg.clients if c.id == who.client_id)
        if effect != "approval_required":
            request = self._approval_request(client, route, final_arguments, requires_approval=False, review=review)
            try:
                job = dispatcher.store.enqueue(request, key)
            except QueueFull:
                done("deny", "too_many_queued")
                return _error("Too many queued operations. Check existing keys before starting more.")
            dispatcher.notify()
            done("queued", "submission", request_id=job)
            return dispatcher.submission(ctx, job, key_value or job, background=background)

        request = self._approval_request(client, route, final_arguments, review=review)
        if isinstance(self.approver, PasskeyApprover):
            previewed = route.tool.upstream in mail_preview.TOOLS.get(bundled_kind(route.conn) or "", ())
            preview = (lambda: self._mail_preview(who, route, final_arguments, upstream_arguments)) if previewed else None
            expires_by = upstream_arguments.get("_oauth_expires_at") if review and approval_ttl_seconds is not None else None
            decision = await self.approver.authorize(request, key=key, preview=preview,
                                                     approval_ttl_seconds=approval_ttl_seconds, expires_by=expires_by)
        elif key is not None:
            done("deny", "approval:unavailable")
            return _error(NOT_EXECUTED)
        else:
            decision = await self.approver.authorize(request)
        approval = decision.approval_id
        if review is not None and "mail_send" not in review and approval:
            config.provisioning.link_submission(upstream_arguments, approval)
        if not decision.approved:
            done("deny", f"approval:{decision.reason}", approval=approval)
            if approval and isinstance(self.approver, PasskeyApprover):
                return dispatcher.submission(ctx, approval, key_value or approval, message=decision.message)
            return _error(decision.message or NOT_EXECUTED)
        # From here the approval is spent, whatever happens. Tell the approver how it ended.
        outcome = "internal_error"

        def approved_done(decision_: str, reason: str, **extra: Any) -> None:
            nonlocal outcome
            outcome = reason if decision_ == "error" else (extra.get("mail_outcome") or ("tool_error" if extra.get("is_error") else "ok"))
            done(decision_, reason, approval=approval, **extra)

        try:
            return await self._run(route, upstream_arguments, approved_done, "approved")
        finally:
            if approval is not None:
                with anyio.CancelScope(shield=True):
                    await self.approver.finished(approval, outcome)

    async def run_dispatched(self, row):
        """Recheck the saved call against the leased, current policy before sending it."""
        client = next((c for c in self.cfg.clients if c.id == row["client"] and c.token_sha256 == row["client_token_sha256"]), None)
        route = self.routes.get(row["tool"])
        started = time.monotonic()
        outcome = "configuration_changed"
        approval_required = row["status"] == "approved"
        google = row.get("google_confirmation")
        locally_required = google["local_approval"] if google else approval_required

        def done(decision, reason, **extra):
            nonlocal outcome
            if decision == "allow":
                outcome = extra.get("mail_outcome") or ("tool_error" if extra.get("is_error") else "ok")
            elif decision == "error":
                # Only a call that may change something can end with an unknown outcome; a failed read just failed.
                uncertain = extra.get("execution_uncertain") or reason in ("upstream_timeout", "upstream_invalid_reply", "result_too_large")
                outcome = "execution_unknown" if uncertain and tool_access(route.conn, route.tool) != "read" else reason
            self.audit.write("tool_call", client=row["client"], principal=row["principal"], tool=row["tool"],
                             connection=row["connection"], service=row["service"], account=row["account"],
                             upstream_tool=row["upstream_tool"], **({"approval": row["id"]} if approval_required else {"request_id": row["id"]}), decision=decision,
                             reason=reason, duration_ms=int((time.monotonic() - started) * 1000), **extra)

        from .admin_config import tool_access
        from .web_catalog import DESCRIPTIONS
        if (self.website_catalogs and row["tool"] in DESCRIPTIONS and route is None
                and client and client.subject == row["principal"] and row["revision"] == self.configuration_revision):
            result = self._run_website_description(row, client, done)
            return result, outcome
        if (not client or client.subject != row["principal"] or not route
                or row["revision"] != self.configuration_revision
                or (approval_required and set(self.cfg.approvers_of(route.conn)) != set(json.loads(row["approvers"])))):
            done("deny", "configuration_changed")
            return None, outcome
        arguments = json.loads(row["arguments"])
        prepared = self._prepare_call(client.id, route, {key: v for key, v in arguments.items() if key not in route.tool.pin}, done)
        if isinstance(prepared, types.CallToolResult):
            return None, outcome
        final_arguments, upstream_arguments = prepared
        if self._request_effect(client.subject, client.id, route, final_arguments, done) != ("approval_required" if locally_required else "allow"):
            done("deny", "configuration_changed")
            return None, outcome
        review = None
        if is_mail_send(route.conn, route.tool):
            try:
                review = await mail_send.prepare(self, client.id, client.subject, route, final_arguments)
            except ConnectorError as exc:
                code = "mail_auth_failed" if exc.code in {"smtp_credentials_rejected", "gmail_authorization_rejected", "gmail_scope_mismatch"} else "reply_source_changed"
                done("deny", code)
                return _error(str(exc)), code
            upstream_arguments = {**upstream_arguments, MAIL_SEND: review["mail_send"]}
        request = self._approval_request(client, route, final_arguments, requires_approval=locally_required, review=review)
        binding = request.binding
        if google:
            digest = arguments_digest(upstream_arguments)
            if (not approval_required or not google_confirmation.supported(route.conn)
                    or google.get("action") not in google_confirmation.DECISIONS or google["arguments_sha256"] != digest):
                done("deny", "configuration_changed")
                return None, outcome
            binding = GoogleForm(google["request_state"]).continuation_binding(binding, digest)
        if binding != row["binding"]:
            if review is not None and "mail_send" in review:
                done("deny", "reply_source_changed")
                return _error("The mail sender or original changed after approval. Nothing was sent."), "reply_source_changed"
            done("deny", "configuration_changed")
            return None, outcome
        result = await self._run(route, upstream_arguments, done, "approved" if approval_required else "background_completed",
                                 allow_google_confirmation=True, continuation=google)
        if isinstance(result, GoogleForm):
            parked = self._park_google_confirmation(route, request, result, upstream_arguments, request_id=row["id"])
            if parked.approval_id:
                return None, None
            done("error", f"approval:{parked.reason}")
            return _error(parked.message or NOT_EXECUTED), outcome
        if google and google["action"] == google_confirmation.DENY and outcome == "tool_error":
            outcome = "google_denied"
        return result, outcome

    async def _run(self, route: ToolRoute, final_arguments: dict[str, Any], done: Any, ok_reason: str, *,
                   allow_google_confirmation=False, continuation=None) -> types.CallToolResult | GoogleForm:
        try:
            upstream = self.upstreams[route.conn.id]
            fields = {"continuation": continuation} if continuation is not None else {}
            result = await upstream.call(route.tool.upstream, final_arguments, **fields)
        except UpstreamError as exc:
            done("error", exc.reason, **({"execution_uncertain": True} if exc.execution_uncertain else {}))
            return _error(exc.public)

        if isinstance(result, GoogleForm):
            if allow_google_confirmation:
                return result
            done("deny", "google_confirmation_unavailable")
            return _error(NOT_EXECUTED)

        mail_outcome = mail_send.outcome(result) if is_mail_send(route.conn, route.tool) else None
        payload = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        payload.pop("_meta", None)
        payload = self.scrubber.data(payload)
        if continuation:
            payload = Scrubber([continuation["request_state"]]).data(payload)
        size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        limit = self.cfg.server.max_result_bytes
        if size > limit:
            done("error", "result_too_large", result_bytes=size)
            return _error(f"The result is too large to return: {size} bytes, over this gateway's limit of {limit} bytes. "
                          "Narrow the request if the tool allows it; otherwise ask the gateway administrator "
                          "to raise server.max_result_bytes.")
        clean = types.CallToolResult.model_validate(payload)
        done("allow", ok_reason, result_bytes=size, is_error=bool(clean.is_error),
             **({"mail_outcome": mail_outcome} if mail_outcome else {}))
        return clean


class _AuditAuthFailures:
    """Records every 401 so probing with missing or wrong tokens is visible."""

    def __init__(self, app: ASGIApp, audit: Audit) -> None:
        self.app = app
        self.audit = audit

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def watch(message: Message) -> None:
            if message["type"] == "http.response.start" and message["status"] == 401:
                peer = scope.get("client")
                presented = any(key == b"authorization" for key, _ in scope["headers"])
                self.audit.write(
                    "auth_failed",
                    remote=peer[0] if peer else None,
                    reason="invalid_token" if presented else "no_token",
                )
            await send(message)

        await self.app(scope, receive, watch)


def build_app(gateway: Gateway) -> Starlette:
    from .runtime import Runtime

    runtime = Runtime(gateway)
    admin = None
    if gateway.cfg.admin:
        from .admin import AdminController
        admin = AdminController(runtime)
    else:
        from .catalog_sync import catalog_revision, sync_catalog
        synced, lock, _, _ = sync_catalog(gateway.cfg, gateway.lock)
        if synced != gateway.cfg or lock.entries != gateway.lock.entries:
            runtime.gateway = Gateway(synced, lock, gateway.secrets, gateway.audit, gateway.approver)
        runtime.gateway.configuration_revision = catalog_revision(synced, lock)
    gateway = runtime.gateway
    cfg = gateway.cfg
    from . import discovery, mcp_tasks
    from .approval_dispatch import ApprovalDispatcher, SUBMIT_FIELDS, WaitForResult
    from .passkey import PasskeyApprover
    from .request_store import RequestStore

    passkeys = isinstance(gateway.approver, PasskeyApprover)
    store = gateway.approver if passkeys else RequestStore(
        cfg.audit.path.with_suffix(".requests.sqlite"), gateway.audit, cfg.audit.retention_days)
    dispatcher = ApprovalDispatcher(runtime, store, admin=admin)

    async def list_tools(ctx, params):
        async with runtime.lease() as current:
            result = await current.list_tools(ctx, params)
            if passkeys and current.cfg.server.tool_discovery == "all":
                return types.ListToolsResult(tools=[*result.tools,
                                                    discovery.broker_tool(current.approval_ttl_max_seconds)])
            return result

    async def call_tool(ctx, params):
        args = params.arguments or {}
        if params.name == discovery.CALL_TOOL and not SUBMIT_FIELDS.intersection(args):
            return await dispatcher.watch(ctx.request, args)
        async with runtime.lease() as current:
            result = await current.call_tool(ctx, params, dispatcher)
        if isinstance(result, WaitForResult):
            wait = {"wait_seconds": args["wait_seconds"]} if "wait_seconds" in args else {}
            return await dispatcher.watch(ctx.request, {"idempotency_key": result.key, **wait}, raw=True)
        return result
    server: Server[Any] = Server(
        "agent-gateway",
        version=__version__,
        instructions=discovery.DISCOVERY_INSTRUCTIONS if cfg.server.tool_discovery == "search" else None,
        on_list_tools=list_tools,
        on_call_tool=call_tool,
        # Called before the caller is known, so it must not reveal anything: no schema, no validation.
        get_tool_input_schema=lambda name: None,
    )
    mcp_tasks.register(server, dispatcher)
    server.middleware.clear()  # the SDK's default is a telemetry hook; the gateway emits none

    hosts = list(cfg.server.allowed_hosts)
    if admin and not hosts:
        from urllib.parse import urlsplit
        hosts = [urlsplit(cfg.approvals.origin).netloc]
    manager = StreamableHTTPSessionManager(
        app=server,
        # Stateless: every request is authenticated and authorised on its own, and
        # no session exists that could outlive or be shared between credentials.
        stateless=True,
        json_response=True,
        max_request_body_size=64 * 1024 * 1024,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=bool(hosts), allowed_hosts=hosts, allowed_origins=[]
        ),
    )
    # The SDK's bearer backend + guard: no valid token, no MCP.
    class Verifier:
        async def verify_token(self, token):
            return await StaticTokenVerifier(list(runtime.gateway.cfg.clients)).verify_token(token)

    authenticated = AuthenticationMiddleware(
        RequireAuthMiddleware(StreamableHTTPASGIApp(manager), required_scopes=[]),
        backend=BearerAuthBackend(Verifier()),
    )

    class MCPEndpoint:
        async def __call__(self, scope, receive, send):
            await authenticated(scope, receive, send)

    mcp_endpoint = MCPEndpoint()

    @asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        async with manager.run(), runtime.run():
            runtime.tasks.start_soon(dispatcher.run)
            if admin:
                runtime.tasks.start_soon(admin.sweep)
            try:
                yield
            finally:
                if admin:
                    await admin.website_login.close()

    async def healthz(request: Request) -> PlainTextResponse:
        return PlainTextResponse("ok")

    # The approval page, if there is one. It is reached by people, not by agents: it takes no
    # bearer token, and nothing on it changes anything without a passkey.
    approval_routes = gateway.approver.http_routes(dispatcher.notify, dispatcher.mail_view) if passkeys else []

    app = Starlette(
        routes=[
            Route("/mcp", endpoint=mcp_endpoint),
            Route("/healthz", endpoint=healthz, methods=["GET"]),
            *approval_routes,
            *(admin.http_routes() if admin else []),
        ],
        middleware=[
            Middleware(_AuditAuthFailures, audit=gateway.audit),
        ],
        lifespan=lifespan,
    )
    app.state.runtime = runtime
    app.state.admin = admin
    return app
