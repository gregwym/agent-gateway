"""Receive-only SMTP diagnostics against local sockets and a stuck resolver."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import threading

import pytest

from agent_gateway.connectors import _smtp_probe as probe
from agent_gateway.connectors.imap_mail import smtp_endpoint


@contextmanager
def greeting_server(reply=b"220 local INJECTED-BANNER\r\n"):
    received = []
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(6)
            if reply is not None:
                self.request.sendall(reply)
                self.request.shutdown(socket.SHUT_WR)
            try:
                received.append(self.request.recv(1))
            except ConnectionResetError:
                received.append(b"")  # closing with unread banner bytes may reset TCP
    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
    with Server(("127.0.0.1", 0), Handler) as server:
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        try:
            yield server.server_address[1], received
        finally:
            server.shutdown()
            worker.join(2)


@pytest.mark.parametrize("reply,expected", [(b"220-first INJECTED-BANNER\r\n220 done\r\n", "ok"),
    (b"421 INJECTED-BANNER\r\n", "other_reply"), (b"", "eof"), (None, "timeout"),
    (b"INJECTED-BANNER\r\n", "non_smtp_reply"), (b"220 " + b"x" * 512 + b"\r\n", "reply_limit")])
def test_saved_target_worker_receives_only_and_returns_fixed_fields(reply, expected):
    with greeting_server(reply) as (port, received):
        result = probe.run(("127.0.0.1", port, "starttls"))
    assert result["complete"] and result["status"] == "finished"
    row = next(r for r in result["events"] if r["event"] == "candidate")
    assert row["greeting"] == expected and row["tcp"] == "ok"
    assert row["peer"] == "127.0.0.1" and row["family"] == "ipv4"
    assert received == [b""]
    assert "INJECTED-BANNER" not in json.dumps(result)
    assert result["events"][-1] == {"event": "complete", "smtp_bytes_sent": 0}


def test_worker_connect_refused_and_implicit_tls_skips_plain_greeting():
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    result = probe.run(("127.0.0.1", port, "starttls"))
    row = next(r for r in result["events"] if r["event"] == "candidate")
    assert row["tcp"] == "refused" and row["greeting"] == "not_run"
    with greeting_server(b"") as (port, received):
        result = probe.run(("127.0.0.1", port, "tls"))
    row = next(r for r in result["events"] if r["event"] == "candidate")
    assert row["greeting"] == "skipped_implicit_tls" and received == [b""]


def test_dns_order_dedup_limit_and_error_are_explicit(monkeypatch, capsys):
    rows = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (f"192.0.2.{i}", 587)) for i in range(1, 10)]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a: [rows[0], *rows])
    monkeypatch.setattr(probe, "candidate", lambda i, row, security: {"event": "candidate", "index": i})
    probe.worker("configured.test", 587, "starttls")
    output = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    dns = output[1]
    assert dns["candidate_count"] == 9 and dns["truncated"]
    assert [r["address"] for r in dns["candidates"]] == [f"192.0.2.{i}" for i in range(1, 9)]
    assert sorted(r["index"] for r in output if r["event"] == "candidate") == list(range(8))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0,
        stdout=b"\n".join(json.dumps(row).encode() for row in output)))
    assert not probe.run(("configured.test", 587, "starttls"))["complete"]
    def fail(*args):
        raise socket.gaierror("private resolver data")
    monkeypatch.setattr(socket, "getaddrinfo", fail)
    probe.worker("configured.test", 587, "starttls")
    output = capsys.readouterr().out
    assert '"event": "dns_failed"' in output and "private resolver" not in output


def test_total_deadline_kills_and_reaps_a_stuck_dns_worker(tmp_path, monkeypatch):
    source = Path(probe.__file__)
    fixture, pidfile = tmp_path / "stuck_dns.py", tmp_path / "pid"
    fixture.write_text("import os,socket,time\nfrom pathlib import Path\n"
                       f"Path({str(pidfile)!r}).write_text(str(os.getpid()))\n"
                       "socket.getaddrinfo=lambda *a,**kw: time.sleep(60)\n"
                       f"exec(compile(Path({str(source)!r}).read_text(), 'fixed-worker', 'exec'))\n")
    monkeypatch.setattr(probe, "__file__", str(fixture))
    monkeypatch.setattr(probe, "TOTAL_SECONDS", 1)
    result = probe.run(("configured.test", 587, "starttls"))
    assert result["status"] == "total_timeout" and not result["complete"]
    assert result["events"] == [{"event": "dns_started"}]
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)


def test_worker_never_inherits_credentials_and_partial_output_is_incomplete(monkeypatch):
    calls = []
    def stop(argv, **kwargs):
        calls.append((argv, kwargs))
        raise subprocess.TimeoutExpired(argv, 20, output=b'{"event":"dns_started"}\n{"event":')
    monkeypatch.setattr(subprocess, "run", stop)
    result = probe.run(("configured.test", 587, "starttls"))
    argv, kwargs = calls[0]
    assert kwargs["env"] == {} and kwargs["timeout"] == 20 and argv[1:3] == ["-I", "-B"]
    assert json.loads(kwargs["input"]) == ["configured.test", 587, "starttls"]
    assert result["status"] == "total_timeout" and not result["complete"]
    assert result["events"] == [{"event": "dns_started"}]
    for target in [("https://arbitrary.test/", 587, "starttls"), ("", 587, "starttls")]:
        assert probe.run(target)["status"] == "invalid_target"
    assert len(calls) == 1


@pytest.mark.parametrize("env,expected", [({}, ("smtp.mail.me.com", 587, "starttls")),
    ({"IMAP_HOST": "other.test"}, ("", 587, "starttls")),
    ({"SMTP_HOST": "", "SMTP_PORT": "", "SMTP_SECURITY": ""}, ("", 587, "starttls")),
    ({"SMTP_HOST": "configured.test", "SMTP_PORT": "465", "SMTP_SECURITY": "tls"}, ("configured.test", 465, "tls"))])
def test_diagnostic_and_submission_share_existing_endpoint_defaults(env, expected):
    assert smtp_endpoint(env) == expected
