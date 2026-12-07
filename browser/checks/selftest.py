#!/usr/bin/env python3
"""NightJar browser self-test. Runs inside the image with --network none.

A fake SOCKS5 server on 127.0.0.1 stands in for the gateway and records every
request; a fake DNS server on 127.0.0.1:53 records any local lookup. The real
entrypoint then starts the display and Tor Browser exactly as in live use,
pointed at the fake gateway, and opens two test sites. Nothing here can reach
a network: the container has none. Prints one JSON line for build.ps1.
"""
import json
import os
import secrets
import signal
import socket
import string
import struct
import subprocess
import threading
import time

ENTRY = "/usr/local/bin/nightjar-browser"
PROXY_PORT = 19050                       # what the browser is told to use
DECOY_PORTS = (9050, 9150)               # Tor defaults: must never be used
SITES = ("www.alpha-selftest.example", "www.beta-selftest.example")
WAIT_SITES = 120                         # seconds to wait for both sites
IDLE = 25                                # extra seconds to catch phone-home

lock = threading.Lock()
socks_events, decoy_hits, dns_queries, errors = [], [], [], []


def recv_exact(c, n):
    b = b""
    while len(b) < n:
        chunk = c.recv(n - len(b))
        if not chunk:
            raise ConnectionError("closed")
        b += chunk
    return b


def handle_socks(c, port):
    ev = {"port": port}
    try:
        c.settimeout(10)
        ver, n = recv_exact(c, 2)
        methods = list(recv_exact(c, n))
        ev["version"], ev["methods"] = ver, methods
        if ver != 5:
            return
        if 2 in methods:
            c.sendall(b"\x05\x02")
            _, ulen = recv_exact(c, 2)
            ev["user"] = recv_exact(c, ulen).decode("utf-8", "replace")
            (plen,) = recv_exact(c, 1)
            ev["pass_len"] = len(recv_exact(c, plen))
            c.sendall(b"\x01\x00")
        elif 0 in methods:
            c.sendall(b"\x05\x00")
        else:
            c.sendall(b"\x05\xff")
            return
        _, cmd, _, atyp = recv_exact(c, 4)
        ev["cmd"], ev["atyp"] = cmd, atyp
        if atyp == 1:
            ev["host"] = socket.inet_ntoa(recv_exact(c, 4))
        elif atyp == 3:
            (ln,) = recv_exact(c, 1)
            ev["host"] = recv_exact(c, ln).decode("ascii", "replace")
        elif atyp == 4:
            ev["host"] = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
        (ev["dport"],) = struct.unpack("!H", recv_exact(c, 2))
        # "Connection refused": the browser shows an error page, nothing more.
        c.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)
    except Exception as e:  # recorded, never fatal
        ev["error"] = str(e)
    finally:
        with lock:
            (socks_events if port == PROXY_PORT else decoy_hits).append(ev)
        c.close()


def serve_tcp(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle_socks, args=(c, port), daemon=True).start()


def serve_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 53))
    while True:
        data, addr = s.recvfrom(4096)
        labels, i = [], 12
        while i < len(data) and data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode("ascii", "replace"))
            i += 1 + data[i]
        with lock:
            dns_queries.append(".".join(labels))
        # NXDOMAIN reply.
        s.sendto(data[:2] + b"\x81\x83" + data[4:6] + b"\x00\x00\x00\x00\x00\x00" + data[12:i + 5], addr)


def listeners():
    """Every listening TCP socket in the container, as 'addr:port'."""
    out = []
    for f, v6 in (("/proc/net/tcp", False), ("/proc/net/tcp6", True)):
        try:
            rows = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            p = r.split()
            if p[3] != "0A":
                continue
            ip_hex, port_hex = p[1].split(":")
            raw = bytes.fromhex(ip_hex)
            if v6:
                ip = socket.inet_ntop(socket.AF_INET6, b"".join(raw[k:k + 4][::-1] for k in range(0, 16, 4)))
            else:
                ip = socket.inet_ntoa(raw[::-1])
            out.append(f"{ip}:{int(port_hex, 16)}")
    return sorted(set(out))


def start(target, *args):
    t = threading.Thread(target=target, args=args, daemon=True)
    t.start()


def main():
    result = {}
    for port in (PROXY_PORT, *DECOY_PORTS):
        start(serve_tcp, port)
    try:
        start(serve_dns)
        time.sleep(0.3)
        result["dns_listener"] = True
    except Exception as e:
        result["dns_listener"] = False
        errors.append(f"dns: {e}")

    env = dict(os.environ, TOR_SOCKS_HOST="127.0.0.1", TOR_SOCKS_PORT=str(PROXY_PORT))
    pw = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))
    sp = subprocess.run([ENTRY, "setpass"], input=pw + "\n", text=True, capture_output=True, env=env)
    result["setpass_rc"] = sp.returncode

    # Output goes through a pipe: a log file in $HOME would be zeroed by the wipe.
    p = subprocess.Popen([ENTRY, "live", *[f"http://{h}/" for h in SITES]],
                         env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    start(lambda: lines.extend(iter(p.stdout.readline, "")))

    deadline = time.time() + WAIT_SITES
    while time.time() < deadline and p.poll() is None:
        with lock:
            seen = {e.get("host") for e in socks_events}
        if all(s in seen for s in SITES):
            break
        time.sleep(1)
    result["sites_seen_after_s"] = round(WAIT_SITES - (deadline - time.time()))
    time.sleep(IDLE)

    result["listeners"] = listeners()
    result["browser_running"] = subprocess.run(["pgrep", "-f", "/opt/tor-browser/Browser/firefox"],
                                               capture_output=True).returncode == 0
    profile = os.path.join(os.environ["HOME"], ".tor-browser")
    result["profile_in_home"] = os.path.isdir(profile)

    # Stop exactly as `wslc stop` does, then check the wipe.
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
    time.sleep(0.5)
    out = "".join(lines)
    result["entry_rc"] = p.returncode
    result["wiped"] = "wiped" in out
    result["profile_gone"] = not os.path.exists(profile)
    result["entry_log_tail"] = out.splitlines()[-8:]

    with lock:
        result["socks"] = socks_events
        result["decoy_hits"] = decoy_hits
        result["dns_queries"] = dns_queries
    result["errors"] = errors
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
