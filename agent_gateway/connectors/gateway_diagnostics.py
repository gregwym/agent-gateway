"""Operational metadata and an opt-in temporary SMTP network check."""
import time

import anyio
from mcp_types import Tool, ToolAnnotations

from ._base import result, string, text
from .. import __version__, audit_history, google_confirmation
from ..admin_config import connection_access, kind_of, tool_access
from ..config import NAME, TOOL_NAME
from ..discovery import shared_name
from ..passkey import PasskeyApprover, _MAX_PENDING_PER_CLIENT


def definitions():
    selectors = {key: string(f"Exact {key} ID.", 48, NAME) for key in ("connection", "client")}
    return [
        Tool(name="inspect", description="Inspect this gateway's approval, permission and OAuth metadata. Select a connection for redacted parameter schemas. smtp_network explicitly probes that saved mail connection's DNS, TCP and greeting without credentials or SMTP commands; omitted means no network probe. Never executes business tools or refreshes tokens.",
             input_schema={"type": "object", "additionalProperties": False, "properties": {
                 **selectors, "tool": string("Exact exposed tool name; requires connection.", 64, TOOL_NAME),
                 "smtp_network": {"type": "boolean", "const": True}},
                 "dependentRequired": {"tool": ["connection"], "smtp_network": ["connection"]}},
             annotations=ToolAnnotations(read_only_hint=True)),
        Tool(name="audit", description="Read the existing safe audit projection, up to 200 records, 2 MiB and 8 files. Returned timestamps describe these records, not complete history coverage.",
             input_schema={"type": "object", "additionalProperties": False, "properties": {
                 **selectors, "result": {"enum": sorted(audit_history.RESULTS)}}},
             annotations=ToolAnnotations(read_only_hint=True)),
    ]


def schema_shape(node):
    """Omit literal values and free text from the already pin-free exposed schema."""
    if isinstance(node, list):
        return [schema_shape(value) for value in node]
    if not isinstance(node, dict):
        return node
    return {key: ({name: schema_shape(spec) for name, spec in value.items()}
                  if key in ("properties", "$defs", "definitions", "patternProperties") and isinstance(value, dict)
                  else schema_shape(value))
            for key, value in node.items()
            if key not in {"description", "title", "$comment", "default", "examples", "enum", "const"}}


def permission(gateway, client, tool, operation=None):
    sources = [{"identity": "client" if rule.clients else "principal", "effect": rule.effect}
               for rule in gateway.cfg.policy if tool.name in rule.tools and rule.operation == operation
               and (client.id in rule.clients or client.subject in rule.principals)]
    return {"effect": gateway.policy.effect(client.subject, tool.name, client.id, operation=operation),
            "sources": sources, "default_deny": not sources}


class DiagnosticsConnection:
    def __init__(self, conn, provisioning):
        self.conn, self.provisioning = conn, provisioning
        self._client = self if provisioning is not None else None
        self.blocked = {} if provisioning is not None else {tool.upstream: "admin_required" for tool in conn.tools}
        self._smtp_probe_lock = anyio.Lock()

    @property
    def gateway(self):
        return self.provisioning.controller.runtime.gateway

    async def run(self):
        await anyio.sleep_forever()

    def inspect(self, args):
        gw = self.gateway
        clients = [c for c in gw.cfg.clients if not args.get("client") or c.id == args["client"]]
        connections = [c for c in gw.cfg.connections if not args.get("connection") or c.id == args["connection"]]
        if (not clients or not connections or args.get("tool") and (
                not args.get("connection") or not any(t.name == args["tool"] for c in connections for t in c.tools))):
            raise ValueError
        now = int(time.time())
        counts, pending = {}, []
        available = isinstance(gw.approver, PasskeyApprover)
        if available:
            with gw.approver._db(write=False) as db:
                counts = dict(db.execute("SELECT principal, count(*) FROM credentials GROUP BY principal"))
                pending = [dict(row) for row in db.execute(
                    "SELECT client, connection, tool, status, created, expires FROM requests"
                    " WHERE status='pending' AND expires>? ORDER BY created", (now,))]
        rows = []
        for conn in connections:
            tools = []
            for tool in conn.tools:
                if args.get("tool") and tool.name != args["tool"]:
                    continue
                route = gw.routes[tool.name]
                access = tool_access(conn, tool)
                view = {"name": tool.name, "shared_name": shared_name(route), "upstream": tool.upstream,
                        "access": access, "problem": gw.problem(route),
                        "fixed_parameters": {key: True for key in tool.pin},
                        "permissions": {c.id: ({op: permission(gw, c, tool, op) for op in ("read", "write")}
                                               if access == "dynamic" else permission(gw, c, tool)) for c in clients}}
                if args.get("connection"):
                    view["input_schema"] = schema_shape(route.exposed.input_schema) if route.exposed else None
                    view["schema_values_redacted"] = True
                tools.append(view)
            oauth = None
            if conn.oauth_ref:
                status = gw.oauth.status(conn.oauth_ref) if gw.oauth else {"error": "oauth_reauthorization_required"}
                oauth = {key: status.get(key) for key in ("error", "issuer", "scope", "expires", "refreshable")}
                oauth.update(reference=conn.oauth_ref, last_refresh_attempt=None, last_refresh_result=None)
            elif kind_of(conn) == "gmail":
                oauth = {"has_refresh_token": bool(gw.secrets.get(conn.secret_env.get("GMAIL_REFRESH_TOKEN"))),
                         "last_refresh_attempt": None, "last_refresh_result": None}
            approvers = gw.cfg.approvers_of(conn)
            rows.append({"id": conn.id, "kind": kind_of(conn), "owner": conn.owner,
                         "household": gw.cfg.household_of(conn.owner), "approver": conn.approver or conn.owner,
                         "effective_approvers": list(approvers),
                         "approvers_enrolled": [p for p in approvers if counts.get(p, 0)],
                         "google_confirmation": google_confirmation.supported(conn),
                         "connected": gw.upstreams[conn.id]._client is not None,
                         "access": {c.id: connection_access(gw.policy, c, conn) for c in clients},
                         "tools": tools, "oauth": oauth})
        return {"version": __version__, "revision": gw.configuration_revision,
                "members": [{"id": m.id, "household": m.household,
                             "passkey_count": counts.get(m.id, 0) if available else None} for m in gw.cfg.members],
                "clients": [{"id": c.id, "household": c.household,
                             "pending_count": sum(r["client"] == c.id for r in pending) if available else None,
                             "pending_limit": _MAX_PENDING_PER_CLIENT if available else None,
                             "pending": [r for r in pending if r["client"] == c.id]} for c in clients],
                "approvals_available": available, "connections": rows}

    async def call(self, name, arguments):
        try:
            if name == "inspect":
                value = await anyio.to_thread.run_sync(self.inspect, arguments)
                if arguments.get("smtp_network"):
                    from ..catalog_sync import bundled_kind
                    from . import _smtp_probe
                    from .imap_mail import smtp_endpoint
                    conn = self.gateway.cfg.connection(arguments["connection"])
                    if bundled_kind(conn) != "imap" or conn.socket is not None:
                        value["smtp_network"] = {"status": "unsupported_execution", "complete": False}
                    elif {"IMAP_HOST", "SMTP_HOST", "SMTP_PORT", "SMTP_SECURITY"}.intersection(conn.secret_env):
                        value["smtp_network"] = {"status": "target_requires_secret", "complete": False}
                    else:
                        try:
                            self._smtp_probe_lock.acquire_nowait()
                        except anyio.WouldBlock:
                            value["smtp_network"] = {"status": "busy", "complete": False}
                        else:
                            try:
                                value["smtp_network"] = await anyio.to_thread.run_sync(_smtp_probe.run, smtp_endpoint(conn.env))
                            finally:
                                self._smtp_probe_lock.release()
            elif name == "audit":
                gw = self.gateway
                query = audit_history.filters(arguments)
                value = await anyio.to_thread.run_sync(audit_history.recent, gw.cfg.audit.path,
                                                     gw.cfg.audit.retention_days, query, set(gw.routes))
                stamps = [row["ts"] for row in value["items"]]
                value.update(returned_start=min(stamps) if stamps else None, returned_end=max(stamps) if stamps else None)
            else:
                return text("Unknown tool.", is_error=True)
        except ValueError:
            return text("Unknown diagnostic target or invalid filter.", is_error=True)
        return result(value)
