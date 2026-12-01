#!/usr/bin/env python3
"""The Shower Server hangs up on anything outside the house network.

Run directly:  python3 ctrlable_moen_server/tests/test_outside_dropped.py [server.py]

Pinecrest, 2026-11-30: the router forwarded the internet's port 443 to the
Ctrlable Pro box, and scanners (Shodan, AWS hosts) reached this server and
got its TLS certificate. The server now closes a connection from outside the
allowed networks before the TLS handshake.

This starts the real server.py on spare ports. The address of this machine
on its LAN stands in for "the internet" by allowing only a documentation
network (203.0.113.0/24); loopback stays allowed. Then, with the default
list, the LAN address must get in. Needs openssl to make a throwaway
certificate, and a LAN address (not only loopback).
"""

from __future__ import annotations

import importlib.util
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVER = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "server.py"
failures: list[str] = []


def check(cond, msg):
    if not cond:
        failures.append(msg)


def lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))          # no packet is sent
        return s.getsockname()[0]
    finally:
        s.close()


def free_port() -> int:
    s = socket.socket()
    s.bind(("0.0.0.0", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def handshake(host: str, port: int) -> str:
    """'ok' when TLS completes, else why not."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=5) as raw:
            with ctx.wrap_socket(raw, server_hostname="ws-us2.pusher.com"):
                return "ok"
    except (ssl.SSLError, OSError) as e:
        return type(e).__name__


def start(tmp: Path, extra: list[str]) -> tuple[subprocess.Popen, int]:
    port = free_port()
    log = open(tmp / f"log-{port}.txt", "w")
    p = subprocess.Popen([sys.executable, str(SERVER), "--tls-port", str(port),
                          "--cert", str(tmp / "c.pem"), "--key", str(tmp / "k.pem"),
                          "--port", str(free_port()), "--plain-bind", "127.0.0.1", *extra],
                         stdout=log, stderr=subprocess.STDOUT)
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return p, port
        except OSError:
            if p.poll() is not None:
                return p, port
            time.sleep(0.05)
    return p, port


def main() -> int:
    ip = lan_ip()
    if ip.startswith("127."):
        print("SKIP: no LAN address")
        return 0
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=ws-us2.pusher.com", "-keyout", str(tmp / "k.pem"),
                        "-out", str(tmp / "c.pem")], check=True, capture_output=True)

        # 1. only 203.0.113.0/24 allowed: this machine's LAN address is "outside"
        p, port = start(tmp, ["--allow", "203.0.113.0/24"])
        try:
            check(p.poll() is None, "server started with --allow")
            outside = handshake(ip, port)
            inside = handshake("127.0.0.1", port)
            time.sleep(0.3)
        finally:
            p.terminate()
            p.wait(5)
        log = (tmp / f"log-{port}.txt").read_text()
        check(outside != "ok", f"a connection from outside got a TLS handshake ({ip})")
        check(f"dropped {ip}: not on the house network" in log, f"the drop is logged:\n{log[-600:]}")
        check(f"tls REFUSED from {ip}" not in log, "no handshake was even attempted with the outsider")
        check(inside == "ok", f"this box (loopback) still gets in: {inside}")

        # 2. the default list: the LAN gets in
        p, port = start(tmp, [])
        try:
            lan = handshake(ip, port)
        finally:
            p.terminate()
            p.wait(5)
        check(lan == "ok", f"a LAN address gets in with the default list: {lan}")

    # 3. the rule itself, on addresses seen at Pinecrest
    spec = importlib.util.spec_from_file_location("server", SERVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    allowed = getattr(mod, "allowed", None)
    check(allowed is not None, "server.allowed exists")
    if allowed:
        got = {a: allowed(a) for a in ("66.240.205.34", "54.239.98.76", "10.1.8.77", "127.0.0.1",
                                         "::ffff:10.1.8.79", "::ffff:8.8.8.8", "::1", "fe80::1%en0", "?")}
        want = {"66.240.205.34": False, "54.239.98.76": False, "10.1.8.77": True, "127.0.0.1": True,
                "::ffff:10.1.8.79": True, "::ffff:8.8.8.8": False, "::1": True, "fe80::1%en0": True, "?": False}
        check(got == want, f"allowed(): {got}")

    if failures:
        for m in failures:
            print("FAIL:", m)
        return 1
    print("ok: only the house network reaches the shower server")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
