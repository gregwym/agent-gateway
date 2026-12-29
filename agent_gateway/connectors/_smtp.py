"""SMTP submission for the same mailbox connection and app-specific password."""
from __future__ import annotations

import smtplib
import socket
import ssl
import re
from ipaddress import ip_address
from email.headerregistry import Address
from email.utils import formatdate, make_msgid

from ._base import ConnectorError, CredentialGate, Tool
from . import _mail_send
from ._mail_send import address


_STAGES = {'tls_setup': 'TLS context setup', 'connect': 'connection setup or server greeting',
           'tcp_connect': 'TCP connection', 'greeting': 'server greeting',
           'ehlo': 'initial EHLO', 'starttls': 'STARTTLS', 'tls_ehlo': 'EHLO after TLS', 'login': 'login'}
_FAILURES = {'timeout': 'timed out', 'disconnected': 'disconnected', 'refused': 'connection refused',
             'io': 'I/O failure'}
CONNECTION_ERRORS = {f'smtp_{stage}_{kind}': f'SMTP failed during {label}: {reason}. The message was not submitted.'
                     for stage, label in _STAGES.items() for kind, reason in _FAILURES.items()}


def address_literal(value):
    ip = ip_address(value.split("%", 1)[0])
    return f"[IPv6:{ip}]" if ip.version == 6 else f"[{ip}]"


def reply_status(code, reply):
    enhanced = re.match(rb"^([245]\.\d{1,3}\.\d{1,3})(?:\s|$)", reply)
    return {"smtp_code": code, **({"enhanced_status": enhanced[1].decode("ascii")} if enhanced else {})}


class Submission:
    def __init__(self, host, port, security, username, password, sender, sent=None, *, mailbox_login=None):
        self.host, self.port, self.security = host, port, security
        self.username, self.password, self.sender = username, password, sender
        self.mailbox_login = mailbox_login
        self.sent = sent  # a _sent.SentCopies that files the copy in Sent
        self.gate = CredentialGate("SMTP rejected the account credentials. Check the SMTP username and app-specific password in this mail connection.", code="smtp_credentials_rejected")

    def open(self):
        if not self.host:
            raise ConnectorError("SMTP is not configured. Edit this mail connection and set the SMTP server.", "smtp_not_configured")
        if self.security not in ("starttls", "tls"):
            raise ConnectorError("SMTP security must be STARTTLS or TLS; plaintext submission is not supported.", "smtp_invalid_security")
        address(self.sender)
        self.gate.check()
        smtp, ready = None, False
        stage = 'tls_setup'
        try:
            context = ssl.create_default_context()
            # Avoid smtplib's unbounded getfqdn() lookup of the gateway host.
            # Before EHLO, replace this constructor placeholder with the local
            # socket address (RFC 5321 sections 4.1.1.1 and 4.1.3).
            stage = 'connect'
            if self.security == "tls":
                smtp = smtplib.SMTP_SSL(self.host, self.port, timeout=30, context=context, local_hostname="localhost")
            else:
                smtp = smtplib.SMTP(self.host, self.port, timeout=30, local_hostname="localhost")
            smtp.local_hostname = address_literal(smtp.sock.getsockname()[0])
            if self.security == "starttls":
                stage = 'ehlo'
                smtp.ehlo()
                stage = 'starttls'
                smtp.starttls(context=context)
                stage = 'tls_ehlo'
                smtp.ehlo()
            stage = 'login'
            smtp.login(self.username, self.password)
            ready = True
            return smtp
        except smtplib.SMTPAuthenticationError:
            raise self.gate.refused() from None
        except ssl.SSLError:
            raise ConnectorError("SMTP TLS certificate verification or handshake failed. Check the SMTP server, security mode and gateway clock.", "smtp_tls_failed") from None
        except socket.gaierror:
            raise ConnectorError("The SMTP server hostname could not be resolved.", "smtp_dns_failed") from None
        except smtplib.SMTPNotSupportedError:
            raise ConnectorError("The SMTP server does not support the required TLS or authentication method. Check its port and security mode.", "smtp_not_supported") from None
        except smtplib.SMTPResponseException as exc:
            raise ConnectorError(f"The SMTP server refused connection or authentication (SMTP {exc.smtp_code}). Check SMTP settings and account access.", "smtp_request_rejected") from None
        except OSError as exc:
            if stage == 'connect':
                if isinstance(exc, smtplib.SMTPServerDisconnected):
                    stage = 'greeting'
                elif isinstance(exc, TimeoutError) and self.security == 'starttls':
                    stage = 'tcp_connect'
            # smtplib wraps a reply-read timeout in SMTPServerDisconnected.
            if isinstance(exc, TimeoutError) or isinstance(exc.__context__, TimeoutError):
                kind = 'timeout'
            elif isinstance(exc, smtplib.SMTPServerDisconnected):
                kind = 'disconnected'
            elif isinstance(exc, ConnectionRefusedError):
                kind = 'refused'
            else:
                kind = 'io'
            code = f'smtp_{stage}_{kind}'
            raise ConnectorError(CONNECTION_ERRORS[code], code) from None
        finally:
            # On failure, never leave a partially authenticated connection open.
            if not ready and smtp is not None:
                smtp.close()

    def check(self, args):
        smtp = self.open()
        smtp.close()
        return {"smtp": "authenticated", "sent": False, "from": self.sender, "smtp_username": self.username}

    def sender_for(self, prepared):
        if (self.mailbox_login and prepared and prepared.get("mode") == "reply"
                and prepared["reply"].get("hide_my_email") is True):
            return address(self.mailbox_login)
        return address(self.sender)

    def send(self, args):
        sender = self.sender_for(args.get(_mail_send.ARGUMENT))
        msg, groups, prepared = _mail_send.message(sender, args)
        recipients = list(dict.fromkeys(v for values in groups.values() for v in values))
        if msg["Bcc"] is not None:
            del msg["Bcc"]
        message_id = make_msgid(domain=Address(addr_spec=sender).domain)
        msg["Date"], msg["Message-ID"] = formatdate(localtime=False), message_id
        identity = {"from": sender, **({"in_reply_to": prepared["reply"]["message_id"]} if "reply" in prepared else {})}
        # Flatten once: these bytes are submitted, and kept in Sent with the Bcc line a mail client would keep.
        raw = msg.as_bytes(policy=msg.policy.clone(linesep="\r\n"))
        copy = (b"Bcc: " + ", ".join(groups["bcc"]).encode() + b"\r\n" if groups["bcc"] else b"") + raw

        def everyone(status, **extra):
            return {**identity, "message_id": message_id, "results": [{"recipient": r, "status": status, **extra} for r in recipients],
                    "sent_copy": {"status": "skipped", "reason": "The message was not sent."}}

        smtp = self.open()
        recorded = False
        try:
            # Step by step, so a lost connection before DATA is known not to have sent anything.
            try:
                smtp.ehlo_or_helo_if_needed()
                code, reply = smtp.mail(sender)
                if code != 250:
                    return everyone("rejected", **reply_status(code, reply), error="SMTP rejected the sender. Check sender permissions and server policy.")
                refused = {}
                for recipient in recipients:
                    code, reply = smtp.rcpt(recipient)
                    if code not in (250, 251):
                        refused[recipient] = reply_status(code, reply)
            except (OSError, smtplib.SMTPException):
                return everyone("failed", error="SMTP disconnected before the message was sent, so it was not sent. It is safe to retry.")
            if len(refused) == len(recipients):
                return {**identity, "message_id": message_id, "results": [
                    {"recipient": r, "status": "rejected", **refused[r], "error": _REFUSED} for r in recipients],
                    "sent_copy": {"status": "skipped", "reason": "SMTP accepted no recipient."}}
            if self.sent:
                try:
                    self.sent.add(message_id, copy)
                except OSError:
                    raise ConnectorError("The gateway could not store the Sent copy (for example: its disk is full), so the message was not sent.", "sent_copy_unavailable") from None
                recorded = True
            try:
                if args.get("attachments"):
                    smtp.sock.settimeout(_mail_send.DATA_TIMEOUT)
                code, reply = smtp.data(raw)
                outcome = "accepted" if code == 250 else code
            except smtplib.SMTPDataError as exc:
                outcome, reply = exc.smtp_code, exc.smtp_error
            except (OSError, smtplib.SMTPException):
                outcome = "unknown"  # the server may have the whole message: treat it as sent
            if outcome not in ("accepted", "unknown"):
                if recorded:
                    self.sent.discard(message_id)
                return everyone("rejected", **reply_status(outcome, reply), error="SMTP rejected the message data. Check message limits and server policy.")
        finally:
            # A failed QUIT must not turn acknowledged submission into a failure.
            smtp.close()
        results = [{"recipient": r, "status": "rejected", **refused[r], "error": _REFUSED} if r in refused else
                   {"recipient": r, "status": outcome} if outcome == "accepted" else
                   {"recipient": r, "status": "unknown", "error": "SMTP disconnected during submission. Delivery may have been accepted; do not resend automatically. Check the mailbox or recipient first."}
                   for r in recipients]
        return {**identity, "message_id": message_id, "results": results,
                "sent_copy": {"status": "pending", "reason": "It is filed in the Sent folder within a few minutes, and retried until it is there."} if recorded else
                             {"status": "skipped", "reason": "This connector runs without a gateway state directory, so it keeps no Sent copy."},
                "note": "Accepted means the SMTP server accepted submission, not confirmed delivery. Never resend because of sent_copy."}


_REFUSED = "SMTP refused this recipient. Check the address and recipient mailbox policy; retry only rejected recipients."


def tools(submission):
    return [
        Tool("check_smtp", "Check TLS and authentication for this mail account's SMTP server without sending a message.", submission.check),
        Tool("send_message", "Send a new email with to, subject and text, or reply with reply_source and text. Set reply_source.hide_my_email=true for Hide My Email replies to use the mailbox login as From. Replies default to reply_all=true (Reply-To or From, plus the original To; Cc adds the original Cc plus your cc; your own addresses are left out) and quote=true (the original text below yours). Set reply_all=false to reply to one address, quote=false for no quote. Hide My Email replies go only to the relay address. The gateway derives and binds recipients, thread headers and quote from the original. Accepted means server submission, not delivery. Never resend because a Sent copy is pending or the outcome is unknown. Optional attachments carry Base64 file bytes and are included in the same approval.", submission.send,
             _mail_send.properties("imap"), ("text",), read_only=False),
    ]
