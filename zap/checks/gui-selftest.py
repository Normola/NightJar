#!/usr/bin/env python3
"""ZAP desktop UI self-test. Runs inside the image with --network none.

A fake SOCKS5 server on 127.0.0.1 stands in for the gateway and records every
request. The real entrypoint starts the VNC display and ZAP's desktop UI
exactly as `zap/run.ps1 gui` does, pointed at the fake gateway. ZAP then sits
idle (anything it requests on its own is phone-home: news feed, update or
marketplace checks), and one request is made through it via the API to prove
it goes out over SOCKS with remote DNS. Prints one JSON line for build.ps1.
"""
import json
import os
import secrets
import signal
import socket
import struct
import subprocess
import threading
import time
import urllib.parse
import urllib.request

ENTRY = "/usr/local/bin/zaptor-entrypoint.sh"
PROXY_PORT = 19050
SITE = "www.gamma-selftest.example"
WAIT_API = 300
IDLE = 60

lock = threading.Lock()
events = []


def recv_exact(c, n):
    b = b""
    while len(b) < n:
        chunk = c.recv(n - len(b))
        if not chunk:
            raise ConnectionError("closed")
        b += chunk
    return b


def handle(c):
    ev = {}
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
            recv_exact(c, plen)
            c.sendall(b"\x01\x00")
        elif 0 in methods:
            c.sendall(b"\x05\x00")
        else:
            c.sendall(b"\x05\xff")
            return
        _, cmd, _, atyp = recv_exact(c, 4)
        ev["atyp"] = atyp
        if atyp == 1:
            ev["host"] = socket.inet_ntoa(recv_exact(c, 4))
        elif atyp == 3:
            (ln,) = recv_exact(c, 1)
            ev["host"] = recv_exact(c, ln).decode("ascii", "replace")
        elif atyp == 4:
            ev["host"] = socket.inet_ntop(socket.AF_INET6, recv_exact(c, 16))
        (ev["dport"],) = struct.unpack("!H", recv_exact(c, 2))
        c.sendall(b"\x05\x05\x00\x01" + b"\x00" * 6)   # connection refused
    except Exception as e:
        ev["error"] = str(e)
    finally:
        with lock:
            events.append(ev)
        c.close()


def serve():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", PROXY_PORT))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def listeners():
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


def main():
    threading.Thread(target=serve, daemon=True).start()
    key = secrets.token_hex(16)
    env = dict(os.environ, TOR_SOCKS_HOST="127.0.0.1", TOR_SOCKS_PORT=str(PROXY_PORT),
               ZAP_API_KEY=key, ZAPTOR_GEOMETRY="1600x900")
    port = env.get("ZAP_PORT", "58431")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never a proxy for the API

    def api(path, **params):
        params["apikey"] = key
        url = f"http://127.0.0.1:{port}/JSON/{path}?{urllib.parse.urlencode(params)}"
        with opener.open(url, timeout=15) as r:
            return json.loads(r.read().decode())

    result = {}
    sp = subprocess.run([ENTRY, "setpass"], input=secrets.token_urlsafe(9) + "\n", text=True,
                        capture_output=True, env=env)
    result["setpass_rc"] = sp.returncode

    p = subprocess.Popen([ENTRY, "gui"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    lines = []
    threading.Thread(target=lambda: lines.extend(iter(p.stdout.readline, "")), daemon=True).start()

    up = False
    deadline = time.time() + WAIT_API
    while time.time() < deadline and p.poll() is None and not up:
        try:
            up = "version" in api("core/view/version/")
        except Exception:
            time.sleep(3)
    result["api_up"] = up
    if up:
        time.sleep(IDLE)                                   # idle: catch anything ZAP does on its own
        with lock:
            result["idle_hosts"] = sorted({e.get("host") for e in events if e.get("host")})
        try:
            result["addons"] = sorted(a["id"] for a in api("autoupdate/view/installedAddons/")["installedAddons"])
            result["socks"] = api("network/view/getSocksProxy/")
            result["socks_enabled"] = api("network/view/isSocksProxyEnabled/")
            result["user_agent"] = api("network/view/getDefaultUserAgent/")
        except Exception as e:
            result["api_error"] = str(e)
        try:
            # The fake gateway refuses the connection, so ZAP answers 500 here.
            api("core/action/accessUrl/", url=f"http://{SITE}/", followRedirects="false")
        except Exception:
            pass
        time.sleep(5)
    result["listeners"] = listeners()
    result["xvnc_args"] = []
    for pid in os.listdir("/proc"):
        try:
            argv = open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if argv and argv[0].endswith(b"Xvnc"):
            result["xvnc_args"] = [a.decode("ascii", "replace") for a in argv if a]

    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=60)
    except subprocess.TimeoutExpired:
        p.kill()
    time.sleep(0.5)
    out = "".join(lines)
    result["wiped"] = "wiping RAM-backed files" in out
    result["display_ready"] = "display ready on 127.0.0.1" in out
    result["entry_log_tail"] = out.splitlines()[-6:]
    with lock:
        result["events"] = events
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
