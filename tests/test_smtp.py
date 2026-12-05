"""SMTP acceptance against a local TLS server, never a real mailbox."""
import base64
import email
import smtplib
import socket
import socketserver
import ssl
import threading
from contextlib import contextmanager

import pytest

from agent_gateway.connectors._base import ConnectorError
from agent_gateway.connectors._smtp import Submission, address_literal
from service_helpers import localhost_certificate


@contextmanager
def smtp_server(path, *, implicit=False, reject_auth=False, disconnect_data=False, cert_pair=None, deliver=None,
                fail_at=None, stall=False):
    cert, key = cert_pair or localhost_certificate(path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    events, messages, envelopes = [], [], []

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            conn = context.wrap_socket(self.request, server_side=True) if implicit else self.request
            encrypted = implicit
            # Match the connector's socket budget; hosted runners may spend
            # several seconds resolving their local EHLO hostname after connect.
            conn.settimeout(30)
            reader = conn.makefile("rb")
            recipients = []
            def fail(stage):
                if fail_at is None or stage != fail_at:
                    return False
                if stall:
                    reader.read(1)
                return True
            try:
                if fail('connect'):
                    return
                conn.sendall(b"220 localhost test SMTP\r\n")
                while line := reader.readline():
                    command, _, arg = line.rstrip(b"\r\n").partition(b" ")
                    command = command.upper()
                    events.append(command.decode())
                    stage = ('tls_ehlo' if encrypted else 'ehlo') if command == b'EHLO' else {
                        b'STARTTLS': 'starttls', b'AUTH': 'login'}.get(command)
                    if fail(stage):
                        return
                    if command in (b"EHLO", b"HELO"):
                        events.append("EHLO_ARG:" + arg.decode())
                        conn.sendall(b"250-localhost\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n")
                    elif command == b"STARTTLS":
                        conn.sendall(b"220 Start TLS\r\n")
                        reader.close()
                        conn = context.wrap_socket(conn, server_side=True)
                        reader = conn.makefile("rb")
                        encrypted = True
                    elif command == b"AUTH":
                        assert encrypted  # credentials must never be sent before TLS
                        assert base64.b64decode(arg.split()[1]) == b"\x00account@example.test\x00fake-app-password"
                        conn.sendall(b"535 Auth refused\r\n" if reject_auth else b"235 Auth accepted\r\n")
                    elif command == b"MAIL":
                        assert encrypted
                        envelopes.append(arg.decode())
                        conn.sendall(b"250 Sender accepted\r\n")
                    elif command == b"RCPT":
                        recipients.append(arg.decode())
                        conn.sendall(b"550 5.1.1 Recipient refused\r\n" if b"bad@" in arg else b"250 Recipient accepted\r\n")
                    elif command == b"DATA":
                        conn.sendall(b"354 Send data\r\n")
                        chunks = []
                        while (part := reader.readline()) != b".\r\n":
                            if not part:
                                return
                            chunks.append(part[1:] if part.startswith(b"..") else part)
                        messages.append((recipients[:], b"".join(chunks)))
                        if deliver:
                            deliver([r.split("<", 1)[1].rstrip(">") for r in recipients], b"".join(chunks))
                        if disconnect_data:
                            return
                        conn.sendall(b"250 Queued\r\n")
                    elif command == b"QUIT":
                        conn.sendall(b"221 Bye\r\n")
                        return
                    elif command == b"RSET":
                        conn.sendall(b"250 Reset\r\n")
                    else:
                        conn.sendall(b"502 Unsupported\r\n")
            except (OSError, ssl.SSLError):
                pass
            finally:
                reader.close()
                conn.close()

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    with Server(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_address[1], cert, events, messages, envelopes
        finally:
            server.shutdown()
            thread.join(5)


@pytest.mark.parametrize("implicit", [False, True])
def test_unified_smtp_tls_auth_partial_recipients_and_bcc_privacy(tmp_path, monkeypatch, implicit):
    with smtp_server(tmp_path, implicit=implicit) as (port, cert, events, messages, envelopes):
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        def no_local_dns(*args, **kwargs):
            raise AssertionError("SMTP must not resolve its local hostname")
        monkeypatch.setattr(socket, "getfqdn", no_local_dns)
        sender = Submission("localhost", port, "tls" if implicit else "starttls", "account@example.test", "fake-app-password", "account@example.test")
        assert sender.check({}) == {"smtp": "authenticated", "sent": False,
                                     "from": "account@example.test", "smtp_username": "account@example.test"}
        assert not messages and "MAIL" not in events
        result = sender.send({"to": ["ok@example.test", "bad@example.test"], "cc": ["cc@example.test"],
                              "bcc": ["private@example.test"], "subject": "中文 subject", "text": "hello\nworld", "html": "<p>hello</p>"})
        assert [r["status"] for r in result["results"]] == ["accepted", "rejected", "accepted", "accepted"]
        assert result["results"][1]["smtp_code"] == 550
        assert result["results"][1]["enhanced_status"] == "5.1.1"
        assert len(messages) == 1
        recipients, raw = messages[0]
        parsed = email.message_from_bytes(raw)
        assert parsed["From"] == "account@example.test" and parsed["Bcc"] is None
        assert parsed["Message-ID"].endswith('@example.test>')
        assert {e for e in events if e.startswith('EHLO_ARG:')} == {'EHLO_ARG:[127.0.0.1]'}
        assert b"private@example.test" not in raw and any("private@example.test" in r for r in recipients)
        assert parsed.is_multipart()
        assert envelopes == ["FROM:<account@example.test>"]
        assert events.count("AUTH") == 2 and events.count("STARTTLS") == (0 if implicit else 2)


def test_smtp_ambiguous_delivery_does_not_retry(tmp_path, monkeypatch):
    with smtp_server(tmp_path, disconnect_data=True) as (port, cert, events, messages, _):
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        sender = Submission("localhost", port, "starttls", "account@example.test", "fake-app-password", "account@example.test")
        value = sender.send({"to": ["ok@example.test"], "subject": "disconnect", "text": "one submission"})
        assert value["results"][0]["status"] == "unknown"
        assert len(messages) == events.count("DATA") == 1


def test_smtp_credential_gate_and_certificate_validation(tmp_path, monkeypatch):
    with smtp_server(tmp_path, reject_auth=True) as (port, cert, events, messages, _):
        sender = Submission("localhost", port, "starttls", "account@example.test", "fake-app-password", "account@example.test")
        with pytest.raises(ConnectorError) as failure:
            sender.check({})
        assert failure.value.code == "smtp_tls_failed" and "AUTH" not in events
        monkeypatch.setenv("SSL_CERT_FILE", str(cert))
        for _ in range(2):
            with pytest.raises(ConnectorError) as failure:
                sender.check({})
            assert failure.value.code == "smtp_credentials_rejected"
        assert events.count("AUTH") == 1 and not messages


@pytest.mark.parametrize('stage,implicit', [('connect', False), ('connect', True), ('ehlo', False),
                                          ('starttls', False), ('tls_ehlo', False), ('login', False)])
@pytest.mark.parametrize('stall', [False, True])
def test_smtp_failure_identifies_stage_and_kind_without_submitting(tmp_path, monkeypatch, stage, implicit, stall):
    class BoundedSMTP(smtplib.SMTP_SSL if implicit else smtplib.SMTP):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **{**kwargs, 'timeout': 2})

    monkeypatch.setattr(smtplib, 'SMTP_SSL' if implicit else 'SMTP', BoundedSMTP)
    with smtp_server(tmp_path, implicit=implicit, fail_at=stage, stall=stall) as (port, cert, events, messages, _):
        monkeypatch.setenv('SSL_CERT_FILE', str(cert))
        sender = Submission('localhost', port, 'tls' if implicit else 'starttls', 'account@example.test',
                            'fake-app-password', 'account@example.test')
        with pytest.raises(ConnectorError) as failure:
            sender.check({})
        kind = 'timeout' if stall else 'disconnected'
        expected_stage = 'greeting' if stage == 'connect' else stage
        assert failure.value.code == f'smtp_{expected_stage}_{kind}'
        label = {'connect': 'server greeting', 'ehlo': 'initial EHLO', 'starttls': 'STARTTLS',
                 'tls_ehlo': 'EHLO after TLS', 'login': 'login'}[stage]
        assert label in str(failure.value)
        assert 'not submitted' in str(failure.value)
        assert 'fake-app-password' not in str(failure.value) and 'account@example.test' not in str(failure.value)
        assert not messages and not {'MAIL', 'RCPT', 'DATA'}.intersection(events)
        expected = {'connect': [], 'ehlo': ['EHLO'], 'starttls': ['EHLO', 'STARTTLS'],
                    'tls_ehlo': ['EHLO', 'STARTTLS', 'EHLO'], 'login': ['EHLO', 'STARTTLS', 'EHLO', 'AUTH']}
        assert [e for e in events if not e.startswith('EHLO_ARG:')] == expected[stage]


@pytest.mark.parametrize('error,kind', [(TimeoutError('private-network-data'), 'timeout'),
                                      (ConnectionRefusedError('private-network-data'), 'refused'),
                                      (OSError('private-network-data'), 'io')])
@pytest.mark.parametrize('security', ['starttls', 'tls'])
def test_smtp_socket_failure_does_not_disclose_exception_text(monkeypatch, error, kind, security):
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(socket, 'create_connection', fail)
    sender = Submission('unused', 587, security, 'unused', 'unused', 'account@example.test')
    with pytest.raises(ConnectorError) as failure:
        sender.check({})
    stage = 'tcp_connect' if kind == 'timeout' and security == 'starttls' else 'connect'
    assert failure.value.code == f'smtp_{stage}_{kind}'
    assert 'private-network-data' not in str(failure.value)


@pytest.mark.parametrize("recipient", ["somebody\r\nBcc: secret@example.test", "Name <x@example.test>", "a@b@example.test"])
def test_smtp_rejects_address_and_header_injection_without_connecting(recipient):
    sender = Submission("unused", 587, "starttls", "unused", "unused", "account@example.test")
    with pytest.raises(ConnectorError):
        sender.send({"to": [recipient], "subject": "hi", "text": "body"})


@pytest.mark.parametrize('ip,literal', [('192.0.2.3', '[192.0.2.3]'), ('2001:db8::1', '[IPv6:2001:db8::1]'), ('fe80::1%en0', '[IPv6:fe80::1]')])
def test_ehlo_address_literals(ip, literal):
    assert address_literal(ip) == literal
