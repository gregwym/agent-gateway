"""Gateway configuration tools and prepared client submissions."""
import hmac
import json
import re
import secrets
import time

import anyio
from mcp_types import Tool, ToolAnnotations

from ._base import result, string, text
from ..auth import hash_token
from ..config import NAME
from ..credentials import EncryptedFileStore
from ..oauth import https_url, requested_scope, system_client_details
from ..passkey import Refused

READ, PROPOSE = "read", "provision"
ALIAS = string("Configuration name.", 32, NAME)
KINDS = {"oauth_client", "http_mcp"}
GRANT_EFFECT = {"read": "allow", "write": "approval_required", "write_direct": "allow"}
SETTING_KEYS = ("url", "auth", "service", "scope", "oauth_client", "header")
INTAKE_TTL = 900
OAUTH_INTAKE_PREFIX = "oauth-intake-"


def oauth_draft(args):
    return args.get("kind") == "oauth_client" and args.get("prepared") is True and "proposal" not in args


def definitions():
    fields = {
        "kind": {"enum": sorted(KINDS), "description": "Type of configuration to provision."},
        "id": ALIAS,
        "issuer": string("Authorization server issuer, for an OAuth client.", 500),
        "proposal": string("Prepared OAuth proposal to submit after delivering credentials.", 32, "^[0-9a-f]{32}$"),
        "staged_version": string("Exact delivered OAuth credential version to submit.", 32, "^[0-9a-f]{32}$"),
        "url": string("HTTPS Streamable HTTP MCP endpoint.", 1000),
        "service": ALIAS,
        "auth": {"enum": ["none", "oauth", "bearer", "header"]},
        "oauth_client": ALIAS,
        "scope": string("Space-separated OAuth scopes for this connection.", 500),
        "prepared": {"type": "boolean", "description": "Use the no-entry approval flow."},
        "intake_sha256": {
            "type": "string",
            "description": "Lowercase SHA-256 hex digest of a private upload token. Only for prepared requests that need credentials. Send the digest only.",
        },
        "owner": string("Member or group ID.", 48, NAME),
        "header": string("Credential header name for header authentication.", 64),
        "grants": {"type": "array", "maxItems": 20, "items": {
            "type": "object", "additionalProperties": False, "required": ["client", "tool", "access"],
            "properties": {"client": ALIAS, "tool": string("Exact upstream tool name.", 200),
                           "access": {"enum": list(GRANT_EFFECT)}},
        }},
    }
    return [
        Tool(name=READ,
             description="Read gateway configuration, including available OAuth client references, permitted remote MCP connections and your provisioning requests.",
             input_schema={"type": "object", "additionalProperties": False},
             annotations=ToolAnnotations(read_only_hint=True)),
        Tool(name=PROPOSE,
             description="Propose gateway configuration for an OAuth client or remote MCP connector. For prepared OAuth, deliver credentials first, then submit the same client with its proposal and staged_version. Do not include credentials in this tool.",
             input_schema={"type": "object", "properties": fields, "required": ["kind", "id"], "additionalProperties": False},
             annotations=ToolAnnotations(read_only_hint=False)),
    ]


class Provisioning:
    def __init__(self, controller):
        self.controller = controller
        cfg = controller.store.base
        path = cfg.admin.state
        self.file = EncryptedFileStore(path.with_name(path.name + ".proposals"), cfg.secrets.key_file)
        self.prepared = EncryptedFileStore(path.with_name(path.name + ".prepared"), cfg.secrets.key_file)
        self.intake = EncryptedFileStore(path.with_name(path.name + ".staged"), cfg.secrets.key_file)

    @staticmethod
    def stored_rows(store, key="proposals"):
        if key not in store.names():
            return []
        now = time.time()
        return [row for row in json.loads(store.get(key)) if row["expires_at"] > now]

    def rows(self):
        return (self.stored_rows(self.file) + self.stored_rows(self.prepared)
                + self.stored_rows(self.prepared, "oauth_drafts"))

    def save_row(self, row):
        store = self.prepared if row["config"].get("prepared") else self.file
        key = "oauth_drafts" if row.get("oauth_draft") else "proposals"
        rows = [saved for saved in self.stored_rows(store, key) if saved["id"] != row["id"]]
        store.set(key, json.dumps([*rows, row]))

    def status(self, row):
        state = self.controller.store.state
        if row.get("rejected") or row["id"] in state.get("provisioning_rejections", {}):
            return "rejected"
        args = row["config"]
        receipt = state.get("provisioning_receipts", {}).get(row["id"])
        prepared = args.get("prepared")
        if args["kind"] == "oauth_client":
            saved = self.controller.oauth.clients().get(args["id"])
            if saved is not None:
                return "applied" if saved["issuer"] == args["issuer"] and (not prepared or receipt) else "conflict"
        for conn in self.controller.runtime.gateway.cfg.connections:
            if args["kind"] == "http_mcp" and conn.id == args["id"]:
                settings = self.controller.connection_settings(conn)
                scope = requested_scope(args["url"], args.get("scope")) if args["auth"] == "oauth" else None
                expected = args | {"scope": scope or ""}
                matches = all(settings.get(key, "") == expected.get(key, "")
                              for key in SETTING_KEYS if key != "header" or "header" in args)
                if prepared:
                    matches = matches and receipt and conn.owner == args["owner"] and self.grants_applied(conn, args)
                return "applied" if matches else "conflict"
        if receipt:
            return "conflict"
        gateway = self.controller.runtime.gateway
        client = next((c for c in gateway.cfg.clients if c.id == row["client"] and c.token_sha256 == row["token"]), None)
        if not client or not any(
            route.tool.upstream == PROPOSE and isinstance(gateway.upstreams[route.conn.id], ConfigConnection)
            and gateway.policy.effect(client.subject, route.tool.name, client.id) != "deny"
            for route in gateway.routes.values()
        ):
            return "stale"
        return "pending"

    def view(self, row, *, admin=False):
        status = self.status(row)
        oauth = row["config"]["kind"] == "oauth_client"
        page = "/admin/settings" if oauth else "/admin/connections"
        view = {key: row[key] for key in ("id", "client", "config", "expires_at")} | {
            "status": status, "review_url": self.controller.store.base.approvals.origin + page
        }
        if oauth or row["config"].get("prepared"):
            view["review_url"] += "?proposal=" + row["id"]
        if row["config"].get("prepared"):
            if status == "pending" and row.get("last_error"):
                view["last_error"] = row["last_error"]
            required = self.needs_credentials(row["config"])
            view["credentials_required"] = required
            if required and status == "pending":
                record = self.intake_record(row)
                if record and "version" in record:
                    view["staged_version"] = record["version"]
                    view["staged_expires_at"] = record["expires_at"]
                    submission = row.get("submission")
                    if oauth and submission and submission["version"] == record["version"]:
                        approver = self.controller.auth.approver
                        decision = approver.dispatch_status(submission["id"])
                        if decision and decision["status"] in ("pending", "approved"):
                            view["approval_url"] = approver._url(submission["id"])
                    if admin and oauth:
                        view["staged_client_id"] = record["value"]["client_id"]
                        view["staged_auth_method"] = record["value"]["auth_method"]
                view["intake_url"] = self.controller.store.base.approvals.origin + "/admin/intake/" + row["id"]
        return view

    def visible(self, client):
        return [self.view(row) for row in self.rows()
                if row["client"] == client.id and row["token"] == client.token_sha256]

    def read(self, gateway, client):
        connections = [{"id": conn.id} | {key: value for key, value in self.controller.connection_settings(conn).items()
                                         if key in ("service", "auth", "oauth_client")}
                       for conn in gateway.cfg.connections if conn.transport == "http" and any(
                           gateway.policy.effect(client.subject, tool.name, client.id) != "deny" for tool in conn.tools)]
        return {"oauth_clients": self.controller.oauth.list_clients(), "http_mcp_connections": connections,
                "proposals": self.visible(client)}

    def validate(self, gateway, client_id, arguments):
        args = dict(arguments)
        prepared = args.pop("prepared", False)
        intake_sha256 = args.pop("intake_sha256", None)
        submission = {key: args.pop(key) for key in ("proposal", "staged_version") if key in args}
        if submission and (set(submission) != {"proposal", "staged_version"} or not prepared
                           or args["kind"] != "oauth_client" or intake_sha256 is not None):
            raise Refused("invalid_proposal", 400)
        if intake_sha256 is not None and not (
                prepared and self.needs_credentials(args) and re.fullmatch(r"[0-9a-f]{64}", intake_sha256)):
            raise Refused("invalid_proposal", 400)
        if args["kind"] == "oauth_client":
            if set(args) != {"kind", "id", "issuer"}:
                raise Refused("invalid_proposal", 400)
            https_url(args["issuer"])
        else:
            if not {"url", "auth"} <= args.keys() or "issuer" in args or (
                    args["auth"] != "oauth" and {"oauth_client", "scope"} & args.keys()):
                raise Refused("invalid_proposal", 400)
            if not prepared and {"owner", "header", "grants"} & args.keys():
                raise Refused("invalid_proposal", 400)
            https_url(args["url"])
            args.setdefault("service", "remote-mcp")
            if args.get("oauth_client") and args["oauth_client"] not in self.controller.oauth.clients():
                raise Refused("oauth_client_unavailable", 409)
            if prepared:
                args.setdefault("owner", self.controller.auth.owner)
                args.setdefault("grants", [])
                self.validate_permissions(gateway.cfg, client_id, args)
                if ("header" in args) != (args["auth"] == "header"):
                    raise Refused("invalid_credential_header", 400)
                if args["auth"] == "header":
                    from ..admin_remote import validate_credential_header
                    validate_credential_header(args["header"])
        if (not re.fullmatch(NAME, args["id"]) or gateway.scrubber.data(args) != args
                or re.search(r"\bagw_(?:intake_)?[a-zA-Z0-9_-]{43}\b", json.dumps(args))):
            raise Refused("invalid_proposal", 400)
        if prepared:
            args["prepared"] = True
        if intake_sha256 is not None:
            args["intake_sha256"] = intake_sha256
        return args | submission

    def checked_oauth(self, client, args):
        row = self.require(args["proposal"])
        if row["client"] != client.id or not hmac.compare_digest(row["token"], client.token_sha256):
            raise Refused("not_found", 404)
        if row["config"] != {key: args[key] for key in ("kind", "id", "issuer", "prepared")}:
            raise Refused("proposal_changed", 409)
        return row, self.staged_record(row, args["staged_version"])

    def link_submission(self, args, request_id):
        row = self.require(args["proposal"])
        request = {"id": request_id, "version": args["staged_version"]}
        if row.get("submission") != request:
            row["submission"] = request
            self.save_row(row)

    def install_oauth(self, client, args):
        row, staged = self.checked_oauth(client, args)
        identifier = row["config"]["id"]
        details = staged["value"] | {"issuer": row["config"]["issuer"]}
        controller = self.controller
        state = controller.store.candidate()
        clients = state.setdefault("oauth_clients", {})
        if len(clients) >= 50:
            raise Refused("oauth_client_limit", 409)
        clients[identifier] = details
        self.mark_applied(row, state)
        controller.store.save(state)
        controller.oauth.remember({"client": details})
        self.finish_intake(row)
        controller.runtime.gateway.audit.write("configuration_client_installed", client=client.id, detail=row["id"])
        return self.view(row)

    @staticmethod
    def validate_permissions(cfg, client_id, args):
        clients = {client.id: client for client in cfg.clients}
        owner = args["owner"]
        if owner not in cfg.principals or client_id not in clients:
            raise Refused("unknown_member", 400)
        household = cfg.household_of(owner)
        if clients[client_id].household != household:
            raise Refused("outside_household", 400)
        seen = set()
        for grant in args["grants"]:
            target = clients.get(grant["client"])
            if target is None:
                raise Refused("unknown_agent", 400)
            if target.household != household:
                raise Refused("outside_household", 400)
            key = target.id, grant["tool"]
            if key in seen:
                raise Refused("invalid_proposal", 400)
            seen.add(key)

    def grants_applied(self, conn, args):
        gateway = self.controller.runtime.gateway
        clients = {client.id: client for client in gateway.cfg.clients}
        tools = {tool.upstream: tool for tool in conn.tools}
        return all(
            (client := clients.get(grant["client"])) and (tool := tools.get(grant["tool"]))
            and tool.access == ("read" if grant["access"] == "read" else "write")
            and gateway.policy.effect(client.subject, tool.name, client.id) == GRANT_EFFECT[grant["access"]]
            for grant in args["grants"]
        )

    def mark_applied(self, row, state):
        now = time.time()
        state["provisioning_receipts"] = {
            key: expires for key, expires in state.get("provisioning_receipts", {}).items() if expires > now
        } | {row["id"]: row["expires_at"]}

    def record_error(self, identifier, reason):
        row = next((row for row in self.stored_rows(self.prepared) if row["id"] == identifier), None)
        if row is None or row.get("last_error") == reason or self.status(row) != "pending":
            return
        if reason is None:
            row.pop("last_error")
        else:
            row["last_error"] = reason
        self.save_row(row)

    def apply_grants(self, row, draft):
        args = row["config"]
        cfg, _, _ = self.controller.store.effective(draft["state"])
        self.validate_permissions(cfg, row["client"], args)
        conn = next(c for c in cfg.connections if c.id == draft["connection"])
        tools = {tool.upstream: tool for tool in conn.tools}
        for grant in args["grants"]:
            mode = grant["access"]
            tool = tools.get(grant["tool"])
            if not tool or tool.access != ("read" if mode == "read" else "write"):
                raise Refused("proposal_tool_grant_changed", 409)
            draft["state"]["config"]["policy"].append({
                "connection": conn.id, "clients": [grant["client"]], "tools": [tool.name],
                "effect": GRANT_EFFECT[mode],
            })

    @staticmethod
    def needs_credentials(args):
        return args["kind"] == "oauth_client" or args.get("auth") in ("bearer", "header")

    def intake_location(self, row):
        identifier = row["id"]
        # Older gateways sweep every entry in the legacy intake file. They only
        # read their own proposal key in the prepared file.
        if row.get("oauth_draft"):
            return self.prepared, OAUTH_INTAKE_PREFIX + identifier
        return self.intake, identifier

    @staticmethod
    def active_intake(store, key):
        if key not in store.names():
            return None
        record = json.loads(store.get(key))
        return record if record["expires_at"] > time.time() else None

    def intake_record(self, row):
        return self.active_intake(*self.intake_location(row))

    def issue_intake(self, row, caller):
        if row["client"] != caller.client_id or not hmac.compare_digest(row["token"], caller.token_sha256):
            raise Refused("not_found", 404)
        if not row["config"].get("prepared") or not self.needs_credentials(row["config"]):
            raise Refused("proposal_without_credentials", 409)
        token = "agw_intake_" + secrets.token_urlsafe(32)
        expires = self.reserve_intake(row, hash_token(token))
        if expires is None:
            raise Refused("proposal_credentials_already_staged", 409)
        return {"token": token, "expires_at": expires}

    def reserve_intake(self, row, digest):
        store, key = self.intake_location(row)
        record = self.active_intake(store, key)
        if record:
            if "version" in record:
                return None
            if record["hash"] == digest:
                return record["expires_at"]
        expires = min(int(time.time()) + INTAKE_TTL, row["expires_at"])
        store.set(key, json.dumps({"hash": digest, "expires_at": expires}))
        return expires

    def stage(self, row, token, body):
        args = row["config"]
        store, key = self.intake_location(row)
        record = self.active_intake(store, key)
        if not record or not hmac.compare_digest(record.get("hash", ""), hash_token(token)):
            raise Refused("invalid_intake_token", 401)
        if args["kind"] == "oauth_client":
            if set(body) - {"client_id", "client_secret", "auth_method"}:
                raise Refused("oauth_client_settings_invalid", 400)
            _, details = system_client_details(body | {"id": args["id"], "issuer": args["issuer"]})
            value = {key: details[key] for key in ("client_id", "client_secret", "auth_method")}
        else:
            if set(body) != {"token"} or not isinstance(body["token"], str) or not 1 <= len(body["token"]) <= 4096:
                raise Refused("invalid_remote_token", 400)
            from ..admin_remote import validate_remote_token
            validate_remote_token(body["token"])
            value = body
        if any(v.startswith("agw_") for v in value.values()):
            raise Refused("invalid_argument", 400)
        version = secrets.token_hex(16)
        store.set(key, json.dumps({"expires_at": record["expires_at"], "version": version, "value": value}))
        self.controller.runtime.gateway.audit.write("configuration_credentials_staged", detail=row["id"])
        return {"version": version, "expires_at": record["expires_at"]}

    def staged_record(self, row, version):
        record = self.intake_record(row)
        if not record or "version" not in record or record["version"] != version:
            raise Refused("proposal_credentials_changed", 409)
        return record

    def staged(self, row, version):
        return self.staged_record(row, version)["value"]

    def finish_intake(self, row):
        try:
            store, key = self.intake_location(row)
            if key in store.names():
                store.delete(key)
        except Exception:
            self.controller.runtime.gateway.audit.write("provisioning_cleanup_failed", reason="storage_unavailable")

    def prune_intake(self):
        entries = [(self.intake, key) for key in self.intake.names()]
        entries += [(self.prepared, key) for key in self.prepared.names() if key.startswith(OAUTH_INTAKE_PREFIX)]
        if not entries:
            return
        pending = {self.intake_location(row) for row in self.rows() if self.status(row) == "pending"}
        for store, key in entries:
            if (store, key) not in pending or not self.active_intake(store, key):
                store.delete(key)

    def prepared_body(self, row, operation, body):
        args = row["config"]
        if set(body) - {"revision", "staged_version"}:
            raise Refused("proposal_changed", 409)
        credentials = self.staged(row, body.pop("staged_version", None)) if self.needs_credentials(args) else {}
        expected = "oauth/mcp/start" if args.get("auth") == "oauth" else "connections/preview"
        if args["kind"] != "http_mcp" or expected != operation:
            raise Refused("proposal_changed", 409)
        self.validate_permissions(self.controller.runtime.gateway.cfg, row["client"], args)
        return body | {"kind": "remote", "id": args["id"], "owner": args["owner"], "credentials": credentials,
                       "settings": {key: args[key] for key in SETTING_KEYS if key in args}}

    def submit(self, gateway, client, args):
        digest = args.pop("intake_sha256", None)
        rows = self.rows()
        own = [row for row in rows if row["client"] == client.id and row["token"] == client.token_sha256]
        for row in own:
            if row["config"] == args:
                if digest is not None and self.status(row) == "pending":
                    self.reserve_intake(row, digest)
                return self.view(row)
        if len(rows) >= 50 or len(own) >= 10:
            raise Refused("proposal_limit", 409)
        row = {"id": secrets.token_hex(16), "client": client.id, "token": client.token_sha256,
               "config": args, "expires_at": int(time.time()) + 86400}
        if oauth_draft(args):
            row["oauth_draft"] = True
        if self.status(row) != "pending":
            raise Refused("configuration_already_exists", 409)
        self.save_row(row)
        if digest is not None:
            self.reserve_intake(row, digest)
        gateway.audit.write("configuration_proposed", client=client.id, detail=row["id"])
        return self.view(row)

    def require(self, identifier):
        row = next((row for row in self.rows() if row["id"] == identifier), None)
        if row is None or self.status(row) != "pending":
            raise Refused("proposal_not_pending", 409)
        return row

    def match(self, identifier, operation, body):
        args = self.require(identifier)["config"]
        if operation == "oauth-clients/save":
            if args["kind"] == "oauth_client" and all(body.get(key) == args[key] for key in ("id", "issuer")):
                return
        elif operation in ("connections/preview", "oauth/mcp/start") and args["kind"] == "http_mcp":
            settings = body.get("settings", {})
            keys = ("url", "auth", "service", "scope", "oauth_client")
            if (isinstance(settings, dict) and body.get("kind") == "remote" and body.get("id") == args["id"]
                    and all(settings.get(key, "") == args.get(key, "") for key in keys)):
                return
        raise Refused("proposal_changed", 409)

    def reject(self, identifier):
        row = self.require(identifier)
        row["rejected"] = True
        self.save_row(row)
        self.finish_intake(row)
        self.controller.runtime.gateway.audit.write("configuration_proposal_rejected",
                                                    principal=self.controller.auth.owner, detail=identifier)

    def invalidate_rename(self, state, section, old):
        # Publish the rejections with the new configuration. Intake cleanup can
        # then be retried without making a rejected proposal usable again.
        invalidated = []
        for row in self.rows():
            args = row["config"]
            affected = (
                section in ("members", "households") and args.get("owner") == old
                or section == "oauth_clients" and (
                    args.get("oauth_client") == old or args["kind"] == "oauth_client" and args["id"] == old)
                or section == "connections" and args["kind"] == "http_mcp" and args["id"] == old
            )
            if affected and self.status(row) == "pending":
                invalidated.append(row)
        if invalidated or "provisioning_rejections" in state:
            now = time.time()
            state["provisioning_rejections"] = {
                key: expires for key, expires in state.get("provisioning_rejections", {}).items() if expires > now
            } | {row["id"]: row["expires_at"] for row in invalidated}
        return invalidated


class ConfigConnection:
    def __init__(self, conn, provisioning):
        self.conn, self.provisioning = conn, provisioning
        self._client = self if provisioning is not None else None
        self.blocked = {} if provisioning is not None else {tool.upstream: "admin_required" for tool in conn.tools}

    async def run(self):
        await anyio.sleep_forever()

    def prepare(self, gateway, client_id, name, args):
        if name == PROPOSE:
            args = self.provisioning.validate(gateway, client_id, args)
            if "proposal" in args:
                client = next(c for c in gateway.cfg.clients if c.id == client_id)
                _, record = self.provisioning.checked_oauth(client, args)
                staged = record["value"]
                args["_oauth_expires_at"] = record["expires_at"]
                args["_oauth_review"] = {"oauth_client": {
                    "id": args["id"], "issuer": args["issuer"], "client_id": staged["client_id"],
                    "auth_method": staged["auth_method"], "staged_version": args["staged_version"],
                }}
        return {**args, "_calling_agent": client_id}

    async def call(self, name, arguments):
        gateway = self.provisioning.controller.runtime.gateway
        client = next(c for c in gateway.cfg.clients if c.id == arguments["_calling_agent"])
        try:
            if name == READ:
                value = self.provisioning.read(gateway, client)
            elif name == PROPOSE:
                args = {k: v for k, v in arguments.items()
                        if k not in ("_calling_agent", "_oauth_review", "_oauth_expires_at")}
                if "proposal" in args:
                    value = self.provisioning.install_oauth(client, args)
                else:
                    value = self.provisioning.submit(gateway, client, args)
            else:
                return text("Unknown tool.", is_error=True)
        except Refused as exc:
            return text("The gateway rejected the configuration request.", is_error=True, code=exc.code)
        return result(value)
