"""Shared mail content and reply headers; transport identity stays with the connector."""
import base64
import binascii
import hashlib
import re
from email.errors import HeaderParseError
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import Parser
from email import policy
from email.utils import getaddresses
from html import escape

from ._base import ConnectorError, integer, plain, string

PREPARE = "prepare_mail_send"
ARGUMENT = "_gateway_mail_send"
DATA_TIMEOUT = 600
SEND_TIMEOUT = 900
QUOTE_LIMIT = 200_000
QUOTE_TRUNCATED = "[Quoted message truncated]"


def address(value):
    try:
        plain(value)
        parsed = Address(addr_spec=value)
        if not value.isascii() or not parsed.username or not parsed.domain or parsed.addr_spec != value:
            raise ValueError
    except (ValueError, IndexError, HeaderParseError):
        raise ConnectorError("Use a bare email address such as name@example.com, without a display name.", "smtp_invalid_address") from None
    return value


def source_schema(kind):
    fields = {"message_id": string("Original RFC Message-ID from get_message.", 998),
              "hide_my_email": {"type": "boolean", "default": False,
                                "description": "Set true for a Hide My Email original. IMAP replies use the mailbox login as From; Gmail keeps its account identity. Default false."}}
    if kind == "imap":
        fields.update(mailbox=string("Original mailbox. Default: INBOX."),
                      uid=integer("Original message UID.", 1, 4_294_967_295),
                      uidvalidity=integer("Original mailbox UIDVALIDITY.", 1, 4_294_967_295))
        required = ["uid", "uidvalidity", "message_id"]
    else:
        fields["id"] = string("Original Gmail message id.", 32, r"^[0-9a-fA-F]{1,32}$")
        required = ["id", "message_id"]
    return {"type": "object", "properties": fields, "required": required, "additionalProperties": False}


def properties(kind):
    addresses = {"type": "array", "items": string("Bare recipient email address.", 254),
                 "maxItems": 50, "uniqueItems": True}
    return {"to": {**addresses, "minItems": 1}, "cc": addresses, "bcc": addresses,
            "subject": string("Subject for a new message; omitted for a reply.", 998),
            "text": {"type": "string", "maxLength": 200000},
            "html": {"type": "string", "maxLength": 200000}, "reply_source": source_schema(kind),
            "reply_all": {"type": "boolean", "default": True,
                          "description": "For replies, default true: To is the reply address plus the original To, and Cc is the original Cc plus your cc, leaving out your own addresses. Set false to reply only to the one reply address. Has no effect on new messages."},
            "quote": {"type": "boolean", "default": True,
                      "description": "For replies, default true: append the original message's text below yours as a quoted block. Set false for only your own text. Has no effect on new messages."},
            "attachments": {"type": "array", "default": [], "description": "Ordinary file attachments, bound to this message approval.",
                            "items": {"type": "object", "additionalProperties": False,
                                      "required": ["filename", "content_base64"], "properties": {
                                          "filename": {"type": "string", "minLength": 1},
                                          "content_base64": {"type": "string", "description": "Base64 file bytes; empty for an empty file."},
                                          "content_type": {"type": "string", "default": "application/octet-stream"}}}}}


def prepare_schema(kind):
    """For the gateway-only prepare tool; none of these extra fields are exposed to Agents."""
    addresses = {"type": "array", "items": string("Bare email address.", 254)}
    return {"reply_source": source_schema(kind), "reply_all": {"type": "boolean", "default": True},
            "quote": {"type": "boolean", "default": True}, "cc": addresses, "bcc": addresses,
            "own_addresses": addresses, "auto_recipients": {"type": "boolean", "default": True}}


def attachment(entry):
    """Decode once at each boundary; metadata describes exactly the MIME we build."""
    try:
        filename = plain(entry["filename"])
        if not filename:
            raise ValueError
        encoded = re.sub(r"[ \t\r\n\f\v]", "", entry["content_base64"])
        raw = base64.b64decode(encoded, validate=True)
        declared = entry.get("content_type", "application/octet-stream")
        if re.search(r"[\x00-\x08\x0a-\x1f\x7f]", declared):
            raise ValueError
        header = EmailMessage()
        header["Content-Type"] = declared
        if header["Content-Type"].defects:
            raise ValueError
        header.set_param("name", filename, header="Content-Type")
        declared = str(header["Content-Type"])
        if header.get_content_maintype() in ("multipart", "message"):
            header.replace_header("Content-Type", "application/octet-stream")
            header.set_param("name", filename, header="Content-Type")
        return raw, {"filename": filename, "declared_content_type": declared,
                     "content_type": str(header["Content-Type"]), "size": len(raw),
                     "sha256": hashlib.sha256(raw).hexdigest()}
    except (ValueError, TypeError, KeyError, binascii.Error, HeaderParseError, ConnectorError):
        raise ConnectorError("An attachment has an invalid filename, type header or Base64 encoding. Nothing was sent.", "mail_attachment_invalid") from None


def attachment_metadata(args):
    return [attachment(item)[1] for item in args.get("attachments", [])]


def check_mode(args):
    reply = "reply_source" in args
    if reply and ("to" in args or "subject" in args) or not reply and ("to" not in args or "subject" not in args):
        raise ConnectorError("Use to, subject and text for a new message, or reply_source and text for a reply. Reply recipients and subject come from the original.", "mail_invalid_mode")
    return reply


def new(sender, args):
    return {"mode": "new", "from": address(sender), "to": [address(v) for v in args["to"]],
            "subject": plain(args["subject"])}


def _header_addresses(value, own, skipped):
    if not isinstance(value, str) or not value.strip():
        return []
    try:
        pairs = getaddresses([value])
    except (ValueError, TypeError):
        skipped[0] += 1
        return []
    out = []
    for _name, raw in pairs:
        if not raw:
            skipped[0] += 1
            continue
        try:
            parsed = address(raw)
        except ConnectorError:
            skipped[0] += 1
            continue
        if parsed.casefold() in own:
            continue
        out.append(parsed)
    return out


def _dedupe(groups):
    seen, result = set(), {}
    for name in ("to", "cc", "bcc"):
        values = []
        for item in groups.get(name, []):
            key = item.casefold()
            if key in seen:
                continue
            seen.add(key)
            values.append(item)
        result[name] = values
    return result


def quote_block(headers, body, *, quote_date=None, quote_from=None):
    """The original text as a conventional reply quote, bounded to QUOTE_LIMIT characters."""
    if not isinstance(body, str):
        return ""
    text = body.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    if not text.strip():
        return ""
    date = " ".join(str(quote_date if quote_date is not None else headers.get("date", "")).split())
    sender = " ".join(str(quote_from if quote_from is not None else headers.get("from", "")).split())
    quoted = "\n".join("> " + line for line in text.split("\n"))
    result = f"On {date}, {sender} wrote:\n{quoted}"
    if len(result) > QUOTE_LIMIT:
        tail = "\n" + QUOTE_TRUNCATED
        result = result[:max(0, QUOTE_LIMIT - len(tail))] + tail
    return result


def reply(sender, source, headers, *, original_subject, thread_id=None, reply_all=True, quote=True,
          body_text=None, own_addresses=(), caller_cc=(), caller_bcc=(), auto_recipients=True,
          quote_date=None, quote_from=None):
    message_id = headers.get("message_id", "")
    if message_id != source["message_id"] or not re.fullmatch(r"<[^<>\s]+@[^<>\s]+>", message_id):
        raise ConnectorError("The original Message-ID changed or cannot be used for a reply.", "reply_source_changed")
    field = "reply_to" if "reply_to" in headers else "from"
    value = plain(headers.get(field, ""))
    parsed = Parser(policy=policy.default).parsestr("To: " + value + "\n\n")["To"]
    if not parsed or parsed.defects or len(parsed.addresses) != 1:
        raise ConnectorError("The original Reply-To or From must contain one valid address.", "mail_reply_address_invalid")
    recipient = address(parsed.addresses[0].addr_spec)
    references = headers.get("references", "").split()
    if any(not re.fullmatch(r"<[^<>\s]+@[^<>\s]+>", item) for item in references):
        raise ConnectorError("The original References header cannot be used for a reply.", "mail_reply_headers_invalid")
    if not references or references[-1] != message_id:
        references.append(message_id)
    reference = " ".join(references)
    # Standard header unfolding can retain HTAB; preserve each whitespace position.
    subject = plain(original_subject.replace("\t", " "))
    if len(subject) > 998 or len(reference) > 998:
        raise ConnectorError("The original reply headers exceed the supported length.", "mail_reply_headers_invalid")

    own = {address(sender).casefold()}
    for value in own_addresses:
        if not isinstance(value, str) or not value:
            continue
        try:
            own.add(address(value).casefold())
        except ConnectorError:
            continue
    explicit_cc = [address(v) for v in caller_cc]
    explicit_bcc = [address(v) for v in caller_bcc]
    hide_my_email = source.get("hide_my_email", False) is True
    quote_enabled = bool(quote)
    effective_reply_all = bool(reply_all) and bool(auto_recipients) and not hide_my_email
    notes = []
    skipped = [0]
    if hide_my_email:
        notes.append("hide_my_email")
    if not auto_recipients:
        notes.append("cc_restricted")
    if effective_reply_all:
        original_to = _header_addresses(headers.get("to", ""), own, skipped)
        original_cc = _header_addresses(headers.get("cc", ""), own, skipped)
        to = [recipient] if recipient.casefold() not in own else []
        to.extend(original_to)
        cc = list(original_cc) + explicit_cc
        bcc = list(explicit_bcc)
        if not to:
            if cc:
                to, cc = cc, []
            else:
                to = [recipient]
        if skipped[0]:
            notes.append(f"skipped_recipients:{skipped[0]}")
    else:
        to, cc, bcc = [recipient], explicit_cc, explicit_bcc
    groups = _dedupe({"to": to, "cc": cc, "bcc": bcc})
    if sum(len(v) for v in groups.values()) > 50:
        raise ConnectorError("Use between 1 and 50 recipients in total. Set reply_all=false to reply only to the sender.", "smtp_recipient_limit")

    quote_text = quote_block(headers, body_text, quote_date=quote_date, quote_from=quote_from) if quote_enabled else ""
    if quote_enabled and not quote_text:
        notes.append("no_quote_text")

    original = {**source, "message_id": message_id, "in_reply_to": message_id, "references": reference,
                "from": headers.get("from", ""), "subject": subject, "date": headers.get("date", ""),
                "recipient_source": "Reply-To" if field == "reply_to" else "From"}
    if thread_id is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{1,32}", thread_id):
            raise ConnectorError("Gmail did not provide the original thread id.", "mail_reply_headers_invalid")
        original["thread_id"] = thread_id
    return {"mode": "reply", "from": address(sender), "to": groups["to"], "cc": groups["cc"], "bcc": groups["bcc"],
            "subject": subject, "reply": original, "reply_all": effective_reply_all, "quote": quote_enabled,
            "quote_text": quote_text, "notes": notes, "own_addresses": sorted(own)}


def message(sender, args):
    replying = check_mode(args)
    attachments = [attachment(item) for item in args.get("attachments", [])]
    metadata = [item[1] for item in attachments]
    prepared = args.get(ARGUMENT)
    if replying:
        if (not isinstance(prepared, dict) or prepared.get("mode") != "reply"
                or not isinstance(prepared.get("to"), list)):
            raise ConnectorError("Replies must be prepared and bound by the gateway.", "mail_reply_not_prepared")
        if not isinstance(prepared.get("quote_text", ""), str):
            raise ConnectorError("Replies must be prepared and bound by the gateway.", "mail_reply_not_prepared")
    else:
        current = new(sender, args)
        if metadata:
            current["attachments"] = metadata
        if prepared is not None and prepared != current:
            raise ConnectorError("The sender changed after the request was prepared.", "reply_source_changed")
        prepared = current
    if prepared.get("attachments", []) != metadata:
        raise ConnectorError("The attachments changed after approval. Nothing was sent.", "reply_source_changed")
    if prepared["from"] != address(sender):
        raise ConnectorError("The sender changed after the request was prepared.", "reply_source_changed")
    if replying:
        groups = {key: [address(v) for v in prepared.get(key, [])] for key in ("to", "cc", "bcc")}
        quote_text = prepared.get("quote_text", "")
    else:
        groups = {key: [address(v) for v in (prepared["to"] if key == "to" else args.get(key, []))]
                  for key in ("to", "cc", "bcc")}
        quote_text = ""
    if not 1 <= len({v for values in groups.values() for v in values}) <= 50:
        hint = " Set reply_all=false to reply only to the sender." if replying else ""
        raise ConnectorError("Use between 1 and 50 recipients in total." + hint, "smtp_recipient_limit")
    msg = EmailMessage()
    msg["From"], msg["Subject"] = sender, plain(prepared["subject"])
    for key, values in groups.items():
        if values:
            msg[key] = ", ".join(values)
    if replying:
        original = prepared["reply"]
        msg["In-Reply-To"], msg["References"] = plain(original["in_reply_to"]), plain(original["references"])
    body = args["text"] + ("\n\n" + quote_text if quote_text else "")
    msg.set_content(body)
    if args.get("html"):
        html = args["html"]
        if quote_text:
            html += "\n<blockquote>" + escape(quote_text).replace("\n", "<br>\n") + "</blockquote>"
        msg.add_alternative(html, subtype="html")
    for raw, meta in attachments:
        # Treat every input as opaque file bytes, including declared composite types.
        msg.add_attachment(raw, maintype="application", subtype="octet-stream", filename=meta["filename"])
        msg.get_payload()[-1].replace_header("Content-Type", meta["content_type"])
    return msg, groups, prepared
