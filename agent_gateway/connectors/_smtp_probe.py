"""Temporary receive-only probe for a saved SMTP endpoint, in a bounded worker."""
import concurrent.futures
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

MAX_ADDRESSES, PHASE_SECONDS, TOTAL_SECONDS = 8, 4, 20


def emit(data):
    print(json.dumps(data), flush=True)


def candidate(index, address, security):
    family, kind, protocol, _, remote = address
    row = {"event": "candidate", "index": index, "family": "ipv4" if family == socket.AF_INET else "ipv6",
           "address": remote[0], "tcp": "not_run", "greeting": "not_run"}
    stage, started = "tcp", time.monotonic()
    try:
        with socket.socket(family, kind, protocol) as conn:
            conn.settimeout(PHASE_SECONDS)
            conn.connect(remote)
            row.update(tcp="ok", tcp_ms=round((time.monotonic() - started) * 1000), peer=conn.getpeername()[0])
            if security == "tls":
                row["greeting"] = "skipped_implicit_tls"
                return row
            stage, started = "greeting", time.monotonic()
            deadline, total, line = started + PHASE_SECONDS, 0, b""
            while total < 2048:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                conn.settimeout(remaining)
                part = conn.recv(1)
                if not part:
                    row[stage] = "eof"
                    break
                total += 1
                line += part
                if len(line) > 512:
                    row[stage] = "reply_limit"
                    break
                if part == b"\n":
                    if len(line) < 4 or not line[:3].isdigit():
                        row[stage] = "non_smtp_reply"
                        break
                    if line[3:4] != b"-":
                        code = int(line[:3])
                        row.update(greeting="ok" if code == 220 else "other_reply", reply_code=code)
                        break
                    line = b""
            else:
                row[stage] = "reply_limit"
            row["received_bytes"] = total
    except OSError as error:
        row[stage] = ("timeout" if isinstance(error, TimeoutError) else "refused" if
                      isinstance(error, ConnectionRefusedError) else "io_error")
    row[stage + "_ms"] = round((time.monotonic() - started) * 1000)
    return row


def worker(host, port, security):
    emit({"event": "dns_started"})
    started = time.monotonic()
    try:
        rows = list(dict.fromkeys(socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)))
    except socket.gaierror:
        emit({"event": "dns_failed", "dns_ms": round((time.monotonic() - started) * 1000)})
        return
    emit({"event": "dns_complete", "dns_ms": round((time.monotonic() - started) * 1000),
          "candidate_count": len(rows), "truncated": len(rows) > MAX_ADDRESSES,
          "candidates": [{"family": "ipv4" if r[0] == socket.AF_INET else "ipv6", "address": r[4][0]}
                         for r in rows[:MAX_ADDRESSES]]})
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_ADDRESSES) as pool:
        futures = [pool.submit(candidate, index, row, security) for index, row in enumerate(rows[:MAX_ADDRESSES])]
        for future in concurrent.futures.as_completed(futures):
            emit(future.result())
    emit({"event": "complete", "smtp_bytes_sent": 0})


def run(target):
    host, port, security = target
    if (not host or len(host) > 253 or any(c in host for c in "/@?# \t\r\n\0")
            or not 1 <= port <= 65535 or security not in {"starttls", "tls"}):
        return {"status": "invalid_target", "complete": False}
    status, complete = "finished", True
    started = time.monotonic()
    try:
        reply = subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).resolve())],
                               input=json.dumps(target).encode(), stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env={}, timeout=TOTAL_SECONDS)
        output = reply.stdout
        if reply.returncode:
            status, complete = "worker_failed", False
    except subprocess.TimeoutExpired as error:
        # subprocess.run kills and waits for the fixed worker, including a stuck resolver.
        output, status, complete = error.stdout or b"", "total_timeout", False
    except OSError:
        output, status, complete = b"", "worker_unavailable", False
    events = []
    for line in output.splitlines():
        try:
            events.append(json.loads(line))
        except ValueError:
            complete = False  # a deadline may cut the final output line
    if any(row["event"] == "dns_failed" for row in events):
        status = "dns_failed"
    complete = complete and any(row["event"] == "complete" for row in events)
    if any(row.get("truncated") for row in events):
        complete = False
    return {"status": status, "complete": complete, "execution": "gateway", "host": host, "port": port,
            "security": security, "total_limit_seconds": TOTAL_SECONDS, "phase_limit_seconds": PHASE_SECONDS,
            "address_limit": MAX_ADDRESSES, "duration_ms": round((time.monotonic() - started) * 1000),
            "events": events}


if __name__ == "__main__":
    worker(*json.loads(sys.stdin.read(4096)))
