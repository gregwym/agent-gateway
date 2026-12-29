"""Prepare and classify both bundled mail senders at the gateway boundary."""
import json

import anyio
import mcp_types as types

from .connectors._base import ConnectorError
from .connectors._mail_scope import ARGUMENT as SCOPE
from .connectors._mail_send import PREPARE, attachment_metadata, check_mode, new
from .upstream import UpstreamError


def data(result):
    if len(result.content) == 1 and isinstance(result.content[0], types.TextContent):
        try:
            value = json.loads(result.content[0].text)
            return value if isinstance(value, dict) else {}
        except ValueError:
            pass
    return {}


async def prepare(gateway, client_id, principal, route, arguments):
    replying = check_mode(arguments)
    attachments = attachment_metadata(arguments)
    kind = "imap" if "agent_gateway.connectors.imap_mail" in route.conn.command else "gmail"
    wanted = {}
    if replying:
        if "to" in route.tool.pin or "to" in route.tool.allow_values:
            raise ConnectorError("Replies are unavailable on a tool with fixed or restricted recipients.", "mail_reply_restricted")
        source = arguments["reply_source"]
        read = {"mailbox": source.get("mailbox", "INBOX"), "uid": source["uid"]} if kind == "imap" else {"id": source["id"]}
        # _can_read uses only identity fields; it still enforces the actual read route and its pins/scope.
        from .auth import Caller
        who = Caller(principal=principal, client_id=client_id)
        if not gateway._can_read(who, route.conn, [("get_message", [read])]):
            raise ConnectorError("The Agent must be allowed to read the original before replying.", "mail_reply_read_denied")
        wanted["reply_source"] = source
        wanted["reply_all"] = arguments.get("reply_all", True) is not False
        wanted["quote"] = arguments.get("quote", True) is not False
        wanted["cc"] = arguments.get("cc", [])
        wanted["bcc"] = arguments.get("bcc", [])
        wanted["own_addresses"] = [value for value in [route.conn.mailbox_email, *route.conn.mailbox_aliases] if value]
        wanted["auto_recipients"] = not ("cc" in route.tool.pin or "cc" in route.tool.allow_values)
        scope = route.conn.mailbox_access.get(client_id)
        if scope is not None:
            wanted[SCOPE] = scope
    try:
        with anyio.fail_after(8):
            result = await gateway.upstreams[route.conn.id].call(PREPARE, wanted)
    except (TimeoutError, UpstreamError):
        raise ConnectorError("The mail sender or original could not be checked. Nothing was sent.", "mail_prepare_failed") from None
    if result.is_error:
        code = (result.meta or {}).get("agw_error") or "mail_prepare_failed"
        if code not in {"reply_source_changed", "mail_reply_address_invalid", "mail_reply_headers_invalid",
                        "mail_scope_denied", "smtp_invalid_address", "gmail_message_missing",
                        "imap_uidvalidity_changed", "imap_uidvalidity_missing",
                        "gmail_authorization_rejected", "gmail_scope_mismatch", "imap_credentials_rejected"}:
            code = "mail_prepare_failed"
        raise ConnectorError("The mail sender or original could not be checked. Nothing was sent.", code)
    value = data(result)
    if not isinstance(value.get("from"), str):
        raise ConnectorError("The mail connector did not provide its sender.", "mail_prepare_failed")
    if not replying:
        value = new(value["from"], arguments)
    elif value.get("mode") != "reply" or not isinstance(value.get("reply"), dict):
        raise ConnectorError("The original could not be prepared for a reply.", "mail_prepare_failed")
    if attachments:
        value["attachments"] = attachments
    return {"mail_send": value}


def outcome(result):
    code = (result.meta or {}).get("agw_error")
    if code == "gmail_send_outcome_unknown":
        return "execution_unknown"
    if code in {"smtp_credentials_rejected", "gmail_authorization_rejected", "gmail_scope_mismatch"}:
        return "mail_auth_failed"
    if code == "reply_source_changed":
        return code
    if code == "gmail_send_rejected":
        return "mail_rejected"
    if code == "sent_copy_unavailable":
        return "mail_not_sent"
    if result.is_error:
        return "mail_not_sent" if code and code.startswith("smtp_") else "tool_error"
    statuses = {item.get("status") for item in data(result).get("results", [])}
    if "unknown" in statuses:
        return "execution_unknown"
    if "accepted" in statuses:
        return "ok" if statuses == {"accepted"} else "mail_partial"
    if statuses == {"rejected"}:
        return "mail_rejected"
    if statuses == {"failed"}:
        return "mail_not_sent"
    return "ok"


def receipt(result):
    """Only supported receipt fields, never upstream error text or message content."""
    value = data(result)
    fields = {key: value[key] for key in ("from", "message_id", "id", "thread_id") if isinstance(value.get(key), str)}
    results = value.get("results")
    if isinstance(results, list):
        fields["results"] = [{key: item[key] for key in ("recipient", "status", "smtp_code", "enhanced_status") if key in item}
                             for item in results if isinstance(item, dict) and item.get("status") in {"accepted", "rejected", "unknown", "failed"}]
    sent = value.get("sent_copy", {})
    if isinstance(sent, dict) and sent.get("status") in {"pending", "confirmed", "unconfirmed", "skipped"}:
        fields["sent_copy"] = {"status": sent["status"]}
    return fields or None
