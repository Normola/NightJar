# zap (behind tor-gateway)

This is headless OWASP ZAP (2.17.x). It can reach the outside world only through the Tor gateway.

| Layer | Mechanism | Covers |
|---|---|---|
| ZAP config | `network.connection.socksProxy.*` points at the gateway, with `dns=true` | all HTTP/1.1 traffic sent through HttpSender |
| JVM | `-DsocksProxyHost/Port` in `JAVA_TOOL_OPTIONS` | raw `java.net.Socket` users such as the Heartbleed rule and spec importers |
| DNS | `--dns 127.0.0.1` (no resolver listens there) | local lookups fail instead of leaking |
| Network | attached only to an `--internal` network | **the only layer that catches NIO and HTTP/2 traffic** |

The network and DNS layers are not optional. ZAP's HTTP/2 client and its pass-through handler ignore SOCKS entirely. See the audit findings below.

## Hardening applied (from a source audit of ZAP 2.17.1 + zap-extensions)

**Add-ons removed:**
- `ascanrulesBeta`. Rule 10107 sends local interface IPs to the target. Rule 90028 sends CONNECT requests, which resolve DNS locally.
- `invoke` (runs external programs without the proxy).
- `hud` (injects ZAP's scripts into target pages; not audited).
- `onlineMenu` (links to zaproxy.org that open in a browser outside ZAP's proxy).
- Webswing (the browser-based UI, which would need its own network listener).

**Add-ons kept but neutralised:**
- `callhome` is mandatory: ZAP 2.17 won't start without it (confirmed by a test run).
  - Its telemetry is off through `-silent` and `callhome.tel.enabled=false`.
  - Its update checks are off through `-silent` and `start.*=false`.
  - Its news feed is fetched by `quickstart`, which is installed (it is the desktop UI's start page). `-silent` stops the fetch; the desktop UI self-test in `build.ps1` checks that ZAP makes no request while idle.
  - Anything that still got through would go via Tor, carrying a random ID that's new for each container.
- `oast` has to stay, because `ascanrules` depends on it and active scanning stops working without it.
- `activeScanService=None`.
- Its callback address is `127.0.0.1`, so the XXE (90023) and blind SSTI (90036) payloads don't carry the container IP.

**ZAP config** (in [entrypoint.sh](entrypoint.sh)):
- `-silent`, with every update and add-on check off.
- The API key is always required, because target pages in the scan browser can reach `http://zap/`.
- ALPN is off on the main proxy, which keeps browsers on HTTP/1.1. That's needed because the HTTP/2 client bypasses SOCKS.
- Browser background requests are blocked with `browserRequestAction=BLOCK`.
- Accept-Encoding is kept in browser requests.
- The proxy port is 58431, not 8080. ZAP resolves target names locally when the target port matches its own proxy port.
- The User-Agent is the one the image's hardened Firefox reports under `resistFingerprinting`, so ZAP's own requests and browser requests look like the same client.
- UTC, `en-US`, IPv4 only.

**Firefox** ([firefox-zaptor.js](firefox-zaptor.js), applied to every Selenium profile):
- `resistFingerprinting`, with the User-Agent override set to the same value as `ZAP_USER_AGENT`. RFP ignores the override and reports its own UA, so the build checks that the two match.
- No HTTP/2 or HTTP/3.
- No WebRTC.
- No DoH or prefetch.
- No telemetry, Safe Browsing, captive-portal checks or OCSP.

**Environment:** `SE_OFFLINE`, `SE_AVOID_STATS`, `TZ=UTC`, `LANG=C.UTF-8`.

## Network layout

```
 internet <── Tor ── [tor-gw] 172.30.99.2 ──┐
                        (default net +       │ zaptor-int (172.30.99.0/24, --internal)
                         zaptor-int)         │
                                  [zap] 172.30.99.10   (no other network)
                                  recon/plan .11, gui .12, browser .20

 [zaptor-ids] shares tor-gw's network namespace and watches both sides (see ../ids/README.md)
```

`zaptor-int` must not overlap `VirtualAddrNetworkIPv4 10.192.0.0/10` in the torrc. It must also fall inside the torrc's `SocksPolicy` ranges, and 172.16.0.0/12 covers it.

## Build

From the repo root, run `.\build.ps1`, which builds both images and checks them offline. To build this image alone, run `.\build.ps1 -Only zap`.

Pin the base image by digest with `--build-arg ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:stable@sha256:...`.

## Recon: find a site's API calls (no attacks)

[plans/recon-api-discovery.yaml](plans/recon-api-discovery.yaml) crawls a site and records every request it makes. It has no active scan job, and every job in it was cleared in the source audit:
- The spider doesn't submit forms.
- The browser crawl uses the hardened Firefox. It only follows links, types nothing, and fetches in-scope URLs only, so trackers and CDNs aren't contacted.
- It only runs when passive scanning detects a JavaScript-driven app.

```powershell
.\run.ps1 recon -TargetUrl https://www.example.com/ -TargetScope 'https?://([a-z0-9-]+\.)*example\.com(/.*)?'

# Summarise the API endpoints (offline, on the host)
python -I tools\har_api_endpoints.py out\traffic.har          # API-like calls
python -I tools\har_api_endpoints.py out\traffic.har --all    # everything
python -I tools\har_api_endpoints.py out\traffic.har --json > out\endpoints.json

# Endpoints referenced in the captured JavaScript, marked SEEN (called during
# the crawl) or NEW (only in code, never exercised)
python -I tools\har_api_endpoints.py out\traffic.har --from-js
python -I tools\har_api_endpoints.py out\traffic.har --from-js --json > out\js-endpoints.json
```

`--from-js` reads the JavaScript files and inline `<script>` blocks already saved in the HAR. It finds `fetch()`, axios, XHR `.open()`, jQuery `$.ajax/get/post/getJSON`, `baseURL` settings, strings that look like API paths, and GraphQL operation names. It is plain text matching on the host: nothing is fetched or run. If you decide to request NEW endpoints, do it through ZAP, and only within your authorised scope.

Outputs in `out\`:
- `traffic.har`: every request and response.
- `urls.txt`: every in-scope URL requested (from the history; ZAP 2.17 can export the site tree only as YAML).
- `passive-alerts.json`: passive findings.

`TARGET_SCOPE` must cover the API's subdomains, for example `api.example.com`. Otherwise the browser crawl won't fetch them.

If links alone miss API calls, add `button` to the `spiderAjax` job's `elements` list. That finds more, but buttons can POST, delete or submit, so only add it when the target is authorised for that.

## Run

**Always start ZAP with [run.ps1](run.ps1). Don't use `wslc run` directly.** The script holds every safety flag in one place, and the tests check it. It also refuses to start if:
- the gateway isn't running and healthy;
- `zaptor-int` isn't an internal network.

It attaches the gateway at `172.30.99.2` if needed.

```powershell
.\run.ps1 daemon                                   # headless API; prints the API key
.\run.ps1 plan -PlanPath .\plans\my-plan.yaml       # any Automation Framework plan
.\run.ps1 recon -TargetUrl ... -TargetScope ...     # the recon plan above
```

What the flags do:

| Flag | Why |
|---|---|
| `--network zaptor-int` only | no route out except through the gateway |
| `--dns 127.0.0.1`, `--dns-search .` | lookups fail closed, and your home network's DNS search domain (e.g. `lan`) isn't passed into the container |
| `--hostname WORKSTATION` | HTTP/NTLM auth sends the hostname to targets |
| `--tmpfs` on `/home/zap` and `/tmp` (with `exec`, owned by uid 1000) | ZAP's session database, Firefox profiles and logs live in RAM only |
| `--memory 4G` | the tmpfs mounts count against this. The entrypoint gives Java 40% of it. |
| `--stop-timeout 60` | time for ZAP to stop and for the wipe to run |
| `--rm` | one fresh container per target. Several rules (20019, 20018, 40048, 40003) reuse a per-process token, which would link scans of different targets. |
| no `-p` | nothing reachable from the host. Drive daemon-mode ZAP from another container on `zaptor-int`. |

## Desktop UI (gui mode)

```powershell
.\run.ps1 gui                    # opens http://127.0.0.1:6082/vnc.html in your Windows browser
.\run.ps1 gui -Viewer native     # for a VNC viewer app: connect it to 127.0.0.1:6082
.\run.ps1 gui -Geometry 1920x1080
.\run.ps1 gui -Clipboard          # copy/paste between Windows and ZAP (see below)
```

How it is shown:
- ZAP's desktop runs on a VNC display (Xvnc + noVNC) that listens on `127.0.0.1` **inside** the container. Nothing is published.
- `run.ps1` listens on Windows `127.0.0.1:<Port>` (loopback only, only while it runs) and carries each connection into the container through `wslc exec` ([../lib/vnc-relay.ps1](../lib/vnc-relay.ps1)).
- The VNC password is random for each run and goes to the container on stdin, not in its environment. No clipboard unless you ask for it (below), and the viewer can't resize the desktop (that would pass your window size in). Screen sizes are limited to a few common ones.
- ZAP's proxy and API listen on `127.0.0.1` inside the container only.
- The session is not persisted (`database.newsession=3`, no prompt). It lives in the RAM home and is wiped on exit like every other mode.
- Save reports to `/zap/wrk`, which is `zap\out\` on Windows.

What to watch:
- **The UI can change what other modes lock.** Options > Network (SOCKS proxy, remote DNS, HTTP proxy, pass-through hosts), the User-Agent, the `X-ZAP-Scan-ID` header, add-ons. The network still fails closed (the container has no route out except the gateway), but a wrong setting can still identify you: a custom User-Agent, the scan header, or a SOCKS setting with local DNS (which fails, but tries). `run.ps1` refuses to start if ZAP comes up with different values, then checks them through ZAP's API every 15 seconds and prints a warning while any differ.
- **Don't install add-ons from the Marketplace.** Updates and the marketplace are off, and add-ons installed during a session are reported as drift, since they haven't been audited.
- **Browsers you launch from ZAP** (Manual Explore) use the hardened Firefox profile, the same as the recon plan.
- **Clipboard (`-Clipboard`, off by default).** Copy and paste work in both directions, for the clipboard only; text that is merely highlighted never crosses. With noVNC (version 1.3 here), nothing is read from your Windows clipboard by itself: open the side panel's clipboard box and paste text there to send it in, and text you copy in ZAP appears in that box. A native VNC viewer is different: it sends whatever you copy on Windows while it's connected, so prefer `-Viewer web` with `-Clipboard`. Anything you paste into a request goes to the target through Tor.
- Stop with Ctrl+C in the `run.ps1` window, File > Exit in ZAP, or `..\teardown.ps1`.

### What happens to scan data in memory

| Stage | What happens |
|---|---|
| While running | everything ZAP writes (session DB, Firefox profile and cache, logs) is in tmpfs, not on disk |
| ZAP's console output | kept in a RAM file. The container engine writes logs to disk and they would contain target URLs. Set `-Env ZAPTOR_VERBOSE=1` to see it, knowing it will be logged. |
| On exit or `wslc stop` | the entrypoint overwrites every file in the RAM folders with zeros, deletes them, and passes on ZAP's exit code |
| After exit | `--rm` removes the container, and the tmpfs memory goes back to the VM |

What container settings can't do (`wslc` 3.0.5 has no `--read-only`, `--log-driver` or `--memory-swap`):
- **Java's own heap memory** is released by the kernel when ZAP exits but **not zeroed**. Freed memory is zeroed only when it's next handed to another process.
- **The WSL VM's swap file** can hold container memory, including tmpfs pages, if the VM comes under memory pressure. `wslc` reports "Memory limited without swap", so this can't be blocked per container. Keep enough free RAM, or accept that swap is outside container control.
- **`out\`** (plan output, including `traffic.har`) is written to your Windows disk because you asked for it. Store it on an encrypted volume and delete it when done.
- **The `tor-data` volume** stays on disk on purpose. It holds the entry guards.

### Rules to keep out of your scan policy / plan
- **20015** Heartbleed: opens a raw socket and does a local DNS lookup.
- **10104** User Agent Fuzzer: deliberately sends many User-Agents other than the one ZAPTOR uses, which makes the scan stand out.
- **40026** DOM XSS: runs a real browser against the target. It's hardened, but it gives the target a much bigger surface for fingerprinting.
- Don't use the `env.proxy` automation option. It replaces the SOCKS setup with an HTTP proxy, which turns remote DNS off.
- Don't import HAR or HTTP/2 messages and replay them. They go out through the HTTP/2 client, which ignores SOCKS.
- Import only self-contained OpenAPI and WSDL specs. Remote `$ref`s and `xsd:import`s are fetched by the parser libraries outside HttpSender.
- Keep `network.localServers.passThroughs` empty. Pass-through connections go direct.
- Don't set `scanner.pluginHeader=true`, which adds an `X-ZAP-Scan-ID` header.
- Don't set `spider.userAgent`, which overrides the User-Agent.

## Wordlists

The image includes a curated subset of [SecLists](https://github.com/danielmiessler/SecLists) (MIT licence, about 3.4 MB) and any lists you add yourself. All of them are read-only at `/opt/wordlists/`.

- **Fuzzer:** Payloads > Add > File Fuzzers > `seclists` (or `custom`).
- **Forced Browse:** the discovery lists appear as `seclists-<name>.txt` (your top-level `*.txt` files as `custom-<name>.txt`).

What's included: web content discovery (`common`, `quickhits`, raft small and medium directories/files/words, `web-extensions`), API endpoints and objects, GraphQL paths, common parameter names, and fuzzing payloads (XSS, SQLi and NoSQLi, LFI, command injection, template injection, XXE, special characters, JSON, Unicode).

How it's kept safe:
- The build fetches them over HTTPS at the commit pinned in [wordlists/seclists.lock](wordlists/seclists.lock), and refuses to build unless that commit and every file's SHA-256 match. Nothing is downloaded at runtime.
- They're linked into ZAP's RAM home, not copied, so they use no memory.
- **Your own lists** go in [wordlists/custom/](wordlists/custom/README.md). That folder is git-ignored, so your lists never reach the repo or CI-built images (they can name your targets). Rebuild with `.\build.ps1 -Only zap` after changing them.
- To change the SecLists set or update it: edit the lock's paths and commit, then regenerate the hashes from that commit.

Brute-forcing through Tor is slow and loads volunteer-run exits. Start with the small lists and a low thread count.
## Leak tests (run after every change)

With the gateway healthy and ZAP started by `.\run.ps1 daemon` (`$key` = the printed API key):

```powershell
# 1. Through Tor -> "IsTor":true
wslc exec zap curl -s --socks5-hostname 172.30.99.2:9050 https://check.torproject.org/api/ip
# 2. Direct -> must FAIL (name lookup fails; raw IP is "Network is unreachable")
wslc exec zap curl -s -m 10 https://check.torproject.org/api/ip
wslc exec zap bash -c 'timeout 5 bash -c "echo > /dev/tcp/192.0.2.1/80"'
# 3. Local DNS -> must FAIL, and resolv.conf must have no "search" line
wslc exec zap getent hosts example.com
wslc exec zap cat /etc/resolv.conf
# 4. A request ZAP builds itself (as the spider/scanner do) -> "IsTor":true AND the ZAP_USER_AGENT user-agent
$u = [uri]::EscapeDataString('https://check.torproject.org/api/ip')
wslc exec zap curl -s "http://127.0.0.1:58431/JSON/core/action/accessUrl/?apikey=$key&url=$u"
wslc exec zap curl -s "http://127.0.0.1:58431/JSON/core/view/messages/?apikey=$key&baseurl=$u"
```

Don't use `core/action/sendRequest` for test 4. It sends your raw request exactly as written, so it never shows the User-Agent ZAP would add.

`build.ps1` already checks these offline on every build, by starting ZAP with no network and asking its API:
- the `network` add-on is loaded;
- the active scan rules are present;
- SOCKS settings and the User-Agent are what ZAP actually uses.

**Last live run (2026-12-05, `wslc` 3.0.5, ZAP 2.17.1, Tor gateway bootstrapped in about 30 s):**
- Test 1 → `IsTor: true`.
- Test 2 → curl couldn't resolve the name (rc 6), and the raw IP gave "Network is unreachable".
- Test 3 → getent failed (rc 2), and `resolv.conf` had no `search` line.
- Test 4 → `IsTor: true` from a different exit, with the configured User-Agent in the request (the run took place before the UA was changed to the Linux Firefox 153 value).
- `wslc stop zap` → the wipe ran, the container log held only the two `zaptor:` status lines, and the container was removed.

After a browser crawl, look in ZAP's history and confirm:
- the browser's User-Agent equals `ZAP_USER_AGENT`, not `HeadlessChrome`;
- the requests are HTTP/1.1.

If test 2 or test 3 succeeds, stop. The container has a path around Tor.

## Browser fingerprint self-test

`build.ps1` runs [checks/fp-check.sh](checks/fp-check.sh) in the built image with `--network none`. It opens [checks/fingerprint.html](checks/fingerprint.html) in headless Firefox with the image's hardened prefs and fails the build unless:
- the browser's User-Agent equals `ZAP_USER_AGENT`, and `platform`/`oscpu` match that UA's OS;
- the timezone offset is 0 and the zone is a UTC-equivalent;
- the language is `en-US`;
- WebRTC is absent or gives no host ICE candidates (no local IPs);
- `mediaDevices`, geolocation and the battery API are unavailable;
- canvas reads are randomised (not stable across reads);
- `buildID` is the RFP constant.

Screen size, pixel ratio, core count, touch points, WebGL and detected fonts are printed for information only. The test is local: the page is a `file://` URL and the container has no network.

## Notes

- **Tested on `wslc` 3.0.5** (2026-12-05):
  - `--internal`, `--subnet`, `--ip` and `network connect --ip` work.
  - A container on `zaptor-int` has no default route.
  - Name lookups fail, with or without `--dns`.
  - `--dns-search .` removes the inherited `search lan`.
  - `--tmpfs` defaults to `noexec`, so the script adds `exec`.
  - `-p 127.0.0.1:PORT` listens on loopback only: tested against the Wi-Fi, VPN and WSL adapter addresses.
  - `-o com.docker.network.bridge.enable_ip_masquerade=false` is accepted, but the container still has a default route. Whether traffic actually gets out wasn't tested.
- Not audited:
  - the HUD (`zap-hud` repo);
  - help content;
  - the driver binaries fetched by `webdriverlinux`;
  - the third-party parser libraries (swagger-parser, soa-model).
- After the base image's Firefox ESR is updated, its `resistFingerprinting` UA changes version. The build's fingerprint self-test then fails and prints the new value. Put it into `ZAP_USER_AGENT` in the Dockerfile and into the override in `firefox-zaptor.js`; the unit tests check that the two are equal.
- Scanner traffic is easy to recognise from its patterns whatever the headers say. Tor hides where it comes from, not what it is.
- Scan only targets you're authorised to test, and keep the load low. Tor exits are run by volunteers.
