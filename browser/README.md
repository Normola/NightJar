# browser (sandboxed Tor Browser behind tor-gateway)

Tor Browser in a container on the internal network. Its only way out is the gateway's SOCKS port. You see it in a tab of your Windows browser (noVNC) or in a VNC viewer app, on `127.0.0.1` only.

## Use

Start the gateway first (`..\run.ps1`), ideally the IDS sensor too (`..\ids\run.ps1`), then:

```powershell
.\run.ps1                         # opens http://127.0.0.1:6081/vnc.html; enter the printed password
.\run.ps1 -Viewer native          # for a VNC viewer app (e.g. TigerVNC): connect it to 127.0.0.1:6081
.\run.ps1 -Geometry 1600x900      # desktop size: 1280x800, 1400x900 (default), 1600x900, 1920x1080
.\run.ps1 -Port 6090              # another loopback port
```

- **Stop:** Ctrl+C in the `run.ps1` window. The container is stopped and its RAM wiped.
- **New identity:** close the Tor Browser window. It reopens at once with a brand-new, empty profile.
- **Password:** random for each run, printed by `run.ps1`. It is never put in the URL, in an environment variable or in the container's config.

## How the screen reaches you

```
 Windows browser / VNC viewer
        │  127.0.0.1:6081 (only while run.ps1 runs)
   run.ps1 relay ── wslc exec -i nightjar-browser socat - TCP:127.0.0.1:6080|5901
                                     │  (the container's stdin/stdout, not a network)
 ┌───────────── nightjar-browser 172.30.99.20 (zaptor-int only, no route out) ─────┐
 │  websockify+noVNC 127.0.0.1:6080 ──► Xvnc 127.0.0.1:5901 ──► Tor Browser          │
 └───────────────────────────────────────────────────────────────────────┬─────────┘
                                                                         │ SOCKS5, hostnames only
                                              tor-gw 172.30.99.2:9050 ───┘──► Tor
```

Why not a published port? `wslc` can't forward a published port to a container that is only on an `--internal` network (tested with `wslc` 3.0.5). A container that could publish ports would also have a route to the internet. So the container publishes nothing and listens on nothing outside its own loopback. `run.ps1` carries each viewer connection over `wslc exec`, and its listener on Windows is bound to `127.0.0.1` only. That loopback listener is the one approved exception to "no port reachable from the host" (see CLAUDE.md).

## What protects you

| Layer | Mechanism |
|---|---|
| Network | `--network zaptor-int` only (`--internal`, no default route), `--dns 127.0.0.1` (no resolver), no inherited search domain |
| Proxy | Enterprise policy, **locked**: SOCKS5 `172.30.99.2:9050`, remote DNS, no pass-through hosts, no direct failover. The entrypoint refuses gateway addresses that are names or public. |
| No second Tor | Tor Browser's own `tor`, pluggable transports and updater are deleted from the image. It runs in proxy-only mode (`TOR_PROVIDER=none`) and has no ControlPort access. |
| Isolation | Tor Browser's per-site SOCKS credentials and the gateway's `IsolateSOCKSAuth` give every site its own circuit. The browser's own IP (`.20`) also separates it from ZAP (`IsolateClientAddr`). |
| No phone-home | Locked off: browser and add-on updates, telemetry, studies, Safe Browsing, captive-portal and connectivity checks, DoH, prefetch, search-engine updates, and the SecureDrop "onion names" ruleset (which Tor Browser otherwise fetches from securedrop.org at every start) |
| Fingerprinting | Tor Browser's own protections (resistFingerprinting, letterboxing, bundled fonts), UTC, `C.UTF-8`, generic hostname. The desktop has a fixed size; viewer-side scaling is forced, and Xvnc refuses resize requests, so your monitor size never reaches the browser. |
| Display | Xvnc and noVNC listen on `127.0.0.1` inside the container; VNC password required; clipboard off in both directions |
| Container | non-root (uid 10200), every capability dropped, install read-only, profile and `/tmp` on RAM tmpfs, `--rm` |
| Wipe | On stop the entrypoint overwrites every file in its RAM folders with zeros, then deletes them. Closing the browser window also wipes that profile. |
| Supply chain | Downloaded at build time over HTTPS only. The build fails unless the signature's primary key is `EF6E286DDA85EA2A4BA7DE684E2C6E8793298290` (Tor Browser Developers). |

## Build and checks

`..\build.ps1` (or `..\build.ps1 -Only browser`) builds the current Tor Browser release, then checks the image with `--network none`:
- non-root, read-only install, no own tor/transports/updater, all libraries present;
- the noVNC page loads nothing external and is forced to viewer-side scaling;
- the entrypoint refuses public or named gateway addresses and refuses to run without RAM tmpfs.

**Self-test:** the build starts the real display and Tor Browser, pointed at a fake SOCKS server and a fake DNS server on `127.0.0.1`, and opens two test sites. It fails unless:
- every request went to the configured proxy as SOCKS5 with a hostname and credentials;
- nothing was sent to Tor's default ports or to DNS;
- the two sites got different credentials (separate circuits);
- nothing else was requested while the browser sat idle (no phone-home);
- nothing listens outside `127.0.0.1`;
- the RAM wipe ran on stop.

Tor Browser doesn't update itself here. **Rebuild to update it**, at least whenever a Tor Browser release is announced: `..\build.ps1 -Only browser`.

## Live check (after every change)

With the gateway healthy and `.\run.ps1` running:
1. Open `https://check.torproject.org/` in the sandboxed browser. It must say "Congratulations. This browser is configured to use Tor."
2. `wslc logs zaptor-ids` must show no alerts from `172.30.99.20`.

**Last live run (2026-12-07, `wslc` 3.0.5, Tor Browser 16.0.3):**
- check.torproject.org: "Congratulations", with a Tor exit address.
- Windows listener on `127.0.0.1:6081` only. Inside the container: listeners on `127.0.0.1` only (plus the engine's DNS stub on `127.0.0.11`), and the only route is `172.30.99.0/24`.
- VNC through the relay offered password auth only.
- No IDS alerts.
- Stopping the container removed the Windows listener, and `run.ps1` reported the wipe.

## Limits and trade-offs

- **The noVNC page runs in your Windows browser.** That browser's extensions can see the page, which means the sandbox's screen. Use a clean browser profile for it, or `-Viewer native`.
- **Any local Windows program can connect to the loopback port while `run.ps1` runs.** The VNC password stops it. VNC passwords are 8 characters, which is why the port is loopback-only and the password changes every run.
- **No clipboard.** You can't paste into the sandbox or copy out of it. Type URLs.
- **Downloads stay in RAM** and are lost when the container stops. There is deliberately no way to move files out.
- **Window size:** Tor Browser sizes and centres its own window (rounded sizes are part of its anti-fingerprinting). The black margins are expected.
- **No circuit display** and no "New Tor circuit for this site", because the browser has no ControlPort. Sites are still isolated. For a fresh identity, close the window.
- **URLs with a raw IP address fail.** The gateway's `SafeSocks 1` refuses them. Use hostnames.
- **No `*.securedrop.tor.onion` names.** That ruleset is disabled so nothing is fetched at start. Normal `.onion` addresses work.
- **Security level** starts at Standard. Set Safer or Safest in the shield menu; the setting lasts until the window is closed.
- **Memory:** RAM-only state counts against `-Memory` (3G by default). The WSL VM's swap can still hold container memory under pressure (see [../zap/README.md](../zap/README.md)).
- **x86_64 only:** Tor Browser has no official Linux build for ARM.
