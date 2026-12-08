# NightJar

```text
........................................................................            ..........::::::::::::::::::::::
.........................................................................         ..............::::::::::::::::::::
................... ....................................:::::.............    ..................::::::::::::::::::::
...................    ...................................:::::..................................:::::::::::::::::::
....................    ..................................:::::...................................::::::::::::::::::
....................    ..................................::::::.....://**##......++*..\\...........::::::::::::::::
....................       ...............................::::....:--:-==../../....\..++\\\........:::::::::::::::::
.....................        ..............................:::...::.:.-=-==.........::-++*=--.....::::::::::::::::::
.....................           .............................../=:-./#=+#==#*+*++++*#+++//.........:::::::::::::::::
.....................   ...... ...............................-+=.-===/......=:-==..--+//.........::::::::::::::::::
...............................................................-+*+=-.......:++==-:-=+-:..........::::::::::::::::::
..............................................................*+=..//..:......=++*+**+=\\\........::::::::::::::::::
....................................................//..+***#*//:-:.- :://....#*++=...++\\........::::::::::::::::::
..................................................//==*++****//.:----././/%##*//-./....../........::::::::::::::::::
..................................... . ........///====+*##**\\==-:://...###///-=:::.  ..........:::::::::::::::::::
...............::::::.............       ....../=-=+++***-###\\`./../####*///----::::::.  :.....::::::::::::::::::::
.............:::::::............         ....:+-====+==+*****#*\./.####**///:-:-.......\\/-......:::::::::::::::::::
............::::::::...........         ....:.:.==-:=++++=++**=******...//----=//.+*\..\\--......:::::::::::::::::::
............::::::..........          ....../.: :-==/**==++++=++*=+../--=..==++=*+/.././/........:::::::::::::::::::
.............::::.........      .........:-......===*++***=**####*=-==+++#*+===+=...././.........:::::::::::::::::::
..........................   ...........:///+++++===-+#*++**#*****=+++-+=...*+==-.:::::..........:::::::::::::::::::
    .................................././/+*+=====--/*++**+*****//=+#+*=---...../:::.............:::::::::::::::::::
       ................................=++===+----:`**+++++***../.\\.....--.......:..........:::::::::::::::::::::::
         ............................**=-=+=--==::-+=+........../::...  . .   ..::..........::::::::::::::::::::::::
         .....................=+=-=+=++++====--.=:\\............. .. :::----::::.........:::::::::::::::::::::::::::
         .........../====+*+++--++===-......./...  ..:\  .         .---...-:...........:::::::::::::::::::::::::::::
          ..........=........++=---:--::   . .../....=`...     ..../:--/..\\............::::::::::::::::::::::::::::
         ....................\=-=--=::::...:....----=//...   .::--/..:-/*++\\.............::::::::::::::::::::::::::
      .....................:::=-.:--:.:-=-----/*-=::./...       ..``*\=*****``..............::::::::::::::::::::::::
     ...................::----:=+====..-:::::-=:==--.....  ....::.`\*+--=+**``     ..........:::::::::::::::::::::::
    ...................:...:::=+-::-=++===-===---=/......    ::::-/==*..++**``       ..........:::::::::::::::::::::
.  .................-=-=..--++=+=++=+--::::--:=-+/......   ..::::.`++%#*+-=+``        ..........::::::::::::::::::::
...................::::-==--=----==:--=---=-::=/.........  ::--:---+..+**..\``         ........:::::::::::::::::::::
...............===========+*++++===-::::-:::-::............:..:-----:+***#%\``         ........:::::::::::::::::::::
............/.=---::-+=+*+====+++------=---.::............:..:::+++=-\+*####``        .........:::::::::::::::::::::
.........../===-=+=.++**++++++===-------::--..............::-.=--=--:``###**``.................:::::::::::::::::::::
..   .....-\...-:=+..........-=--==-:.---=................:-====-*==:`*#****```...............::::::::::::::::::::::
         .......:............-.....::--:................../===++====-===**%#+``...............::::::::::::::::::::::
            .............................................``+++=+--==+**++++=+``................:::::::::::::::::::::
               ...........................................--=-==--:=++++#*#**+................::::::::::::::::::::::
            N I G H T J A R    .    ZAP  +  Tor  +  IDS    .    unseen at dusk
```

Hidden in plain sight: OWASP ZAP behind a hardened Tor client gateway, with a Suricata sensor watching for anything that tries to slip around Tor.

## Usage

Everything runs from PowerShell in this folder, using `wslc` (the WSL container CLI). Each component is started by its own `run.ps1`, which holds that component's safety flags. Don't start the containers by hand.

### 1. Prerequisites

- Windows with `wslc`.
- Python 3: the build runs the leak-prevention tests first and generates the IDS self-test traffic.
- Git Bash, for the entrypoint tests. Without it they are skipped, not passed.

### 2. Build

```powershell
.\build.ps1        # every image, then every offline check; stops on the first failure
```

This happens over your normal connection, not Tor: it pulls base images, installs and upgrades packages, and downloads Tor Browser. See [Build](#build) for options.

### 3. Start the Tor gateway

```powershell
.\run.ps1                                        # direct to Tor, seccomp sandbox on
.\run.ps1 -BridgesFile D:\private\bridges.txt    # via obfs4 bridges (see below)
```

It creates the `tor-data` volume and the `--internal` network `zaptor-int` if they're missing. It checks the configuration offline, starts `tor-gw`, attaches it at `172.30.99.2`, and waits until Tor has bootstrapped. Nothing is published to Windows.

### 4. Start the IDS sensor

```powershell
.\ids\run.ps1 -Follow     # Ctrl+C stops following, not the sensor
.\ids\run.ps1 -FlowLog    # optional: inward-side connection log in RAM (see ids/README.md)
```

It reports anything that tries to get around Tor. Restart it whenever you restart the gateway, because it lives in the gateway's network namespace. See [ids/README.md](ids/README.md).

### 5. Check the path before scanning

From a throwaway client on the internal network:

```powershell
# Through Tor -> "IsTor":true
wslc run --rm --network zaptor-int --dns 127.0.0.1 --dns-search . curlimages/curl -s --socks5-hostname 172.30.99.2:9050 https://check.torproject.org/api/ip
# Direct -> must fail (no route out, no DNS)
wslc run --rm --network zaptor-int --dns 127.0.0.1 --dns-search . curlimages/curl -s -m 10 https://check.torproject.org/api/ip
```

The direct request must fail with a name or network error. If it succeeds, stop: something has a path around Tor. The full leak tests are in [zap/README.md](zap/README.md#leak-tests-run-after-every-change).

### 6. Run ZAP

```powershell
cd zap
# Passive recon: crawl a site and record its API calls (no attacks)
.\run.ps1 recon -TargetUrl https://www.example.com/ -TargetScope 'https?://([a-z0-9-]+\.)*example\.com(/.*)?'
python -I tools\har_api_endpoints.py out\traffic.har              # API endpoints seen
python -I tools\har_api_endpoints.py out\traffic.har --from-js    # plus endpoints found in the site's JavaScript

# Your own automation plan
.\run.ps1 plan -PlanPath .\plans\my-plan.yaml -Env TARGET_URL=https://www.example.com/

# ZAP as a daemon you drive through its API (prints the API key)
.\run.ps1 daemon

# ZAP's desktop UI in a tab of your Windows browser (noVNC)
.\run.ps1 gui
```

- ZAP's working state stays in RAM and is wiped when it exits.
- Results go to `zap\out\`, which git ignores.
- `gui` mode shows ZAP's desktop over VNC the same way as the browser below: a one-time password, `127.0.0.1` only, and nothing published. The desktop UI lets you change settings the other modes lock, so `run.ps1` checks ZAP's live settings every 15 seconds and warns if any differ. See [zap/README.md](zap/README.md#desktop-ui-gui-mode).
- Only scan targets you're authorised to test, and keep the load low: Tor exits are run by volunteers.

### 7. Browse with the sandboxed Tor Browser (optional)

```powershell
.\browser\run.ps1                  # opens the browser in a tab of your Windows browser (noVNC)
.\browser\run.ps1 -Viewer native   # or connect a VNC viewer app to 127.0.0.1:6081
```

Tor Browser runs in a container on the internal network, so the gateway is its only way out. Profile, downloads and screen stay in RAM. The script prints a one-time password and listens on `127.0.0.1` only while it runs. Ctrl+C stops the browser and wipes it. See [browser/README.md](browser/README.md).

### 8. Stop

```powershell
.\teardown.ps1                 # browser and ZAP, then the IDS sensor, then the gateway
.\teardown.ps1 -RemoveNetwork  # also remove the zaptor-int network
```

Each container is stopped gracefully, so its RAM wipe runs. Clients go first, so the IDS keeps watching until they are gone. The `tor-data` volume (entry guards) is never removed; delete it yourself only if you mean to (`wslc volume rm tor-data`).

The browser and ZAP's desktop UI also stop with Ctrl+C in their `run.ps1` window.

### Bridges (obfs4)

Use bridges if you don't want your network, ISP or VPN provider to see that you connect to Tor, or if Tor is blocked.

1. Get obfs4 bridges from https://bridges.torproject.org/ (choose obfs4). Avoid the well-known built-in bridges, which are often blocked.
2. Save the lines in a text file **outside this repo**. Git ignores `*bridges*.txt` anyway, but bridge lines identify the bridges you use. One bridge per line, with or without the leading `Bridge`:
   ```
   obfs4 203.0.113.5:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=... iat-mode=0
   ```
3. Start the gateway with `.\run.ps1 -BridgesFile <path>`. Then restart the IDS sensor.

What changes in bridge mode:

- **Fails closed.** Only obfs4 lines with public IPv4 addresses are accepted. Anything else (other transports, extra options, private addresses, an empty file) stops the gateway. It never falls back to connecting to Tor directly.
- **No sandbox.** Tor's seccomp sandbox is off, because Tor can't run pluggable transports inside it.
- **The bridge sees your IP.** The bridge replaces your entry guard, so its operator sees your IP, as a guard would.
- **Bridge IPs can be logged.** When a bridge is unreachable, Tor's warnings name its address. Those warnings go to the container log, which `wslc` keeps on disk.

## Tor gateway

A minimal Tor client image based on Alpine. It runs as a non-root user and provides SOCKS5 on 9050 and DNS on 5353. The healthcheck only passes once Tor has fully bootstrapped.

- **Sandbox:** in direct mode Tor runs inside its own seccomp syscall sandbox (`Sandbox 1`). The build checks that the kernel really applied it.
- **Disk writes:** `AvoidDiskWrites 1` makes Tor write its state less often.
- **Bridges:** obfs4 bridges are optional, as above.

## Build

From this folder:

```powershell
.\build.ps1              # builds tor-gateway:1, zaptor-zap:1, zaptor-ids:1 and nightjar-browser:1, then checks them offline
.\build.ps1 -Only tor    # gateway only (also: -Only zap, -Only ids, -Only browser)
.\build.ps1 -NoCache     # full rebuild from freshly pulled base images
```

**Updates:**
- Every image upgrades its OS packages (`apk upgrade` / `apt-get upgrade`) before installing anything. `build.ps1` passes the UTC date as `UPDATE_STAMP`, so that layer is rebuilt at least once a day even without `-NoCache`. Rebuild regularly.
- The browser image always gets the current Tor Browser release (looked up on torproject.org at build time) and refuses to build unless the download is signed by the Tor Browser Developers key.
- When the ZAP image's Firefox ESR is upgraded, its User-Agent changes. The fingerprint self-test then fails the build and prints the value to put in `ZAP_USER_AGENT` (see [zap/README.md](zap/README.md#notes)).
- The browser image is built on x86_64 only: Tor Browser has no official Linux build for ARM.

The checks run inside the images with `--network none`, so they can't send any traffic. They confirm:
- the torrc parses;
- every image runs as non-root;
- the leaky add-ons are gone and `oast` is still present;
- the hardened Firefox prefs are installed;
- the entrypoints refuse unsafe settings;
- ZAP really starts with the SOCKS, User-Agent and RAM settings (asked through its API);
- the browser fingerprint self-test passes;
- every IDS rule fires on synthetic leak traffic and stays silent on normal Tor traffic;
- ZAP's desktop UI, started for real against a fake gateway, comes up without a blocking dialog, makes no requests while idle, sends requests over SOCKS5 with remote DNS, listens on `127.0.0.1` only, and wipes its RAM on stop;
- the sandboxed Tor Browser, started for real against a fake gateway, uses only the configured proxy, resolves nothing locally, isolates sites, makes no background requests, listens on nothing but `127.0.0.1`, and wipes its RAM on stop.

## CI and prebuilt images

[.github/workflows/build.yml](.github/workflows/build.yml) runs `build.ps1` on native amd64 and arm64 runners for every push and pull request. That's the unit tests, the image builds and every offline check.

**When images are published:** only for a version tag (`git tag v1.0.0 && git push --tags`) or a manual run (Actions → build → Run workflow), and only after that architecture's checks pass. They go to GitHub's container registry as multi-arch images:

```
ghcr.io/<owner>/nightjar-tor    ghcr.io/<owner>/nightjar-zap    ghcr.io/<owner>/nightjar-ids    ghcr.io/<owner>/nightjar-browser
```

`nightjar-browser` is amd64 only.

**Using them:**
- Each run's summary lists the digests. Pull by digest, not `latest`, so you get exactly what was checked.
- Pass the image to the run scripts: `.\run.ps1 -Image ghcr.io/<owner>/nightjar-tor@sha256:...`. The same `-Image` option works for `zap\run.ps1` and `ids\run.ps1`.
- New packages start private. Make them public under the package's settings on GitHub if you want to pull without logging in.
- Pulling goes over your normal connection, not Tor. That's fine under CLAUDE.md, since it isn't runtime traffic.

## Components

- **Gateway** (this folder): Tor client, direct or through obfs4 bridges. Start it with `run.ps1`.
- **ZAP** ([zap/](zap/README.md)): runs on the internal network behind the gateway, headless or with its desktop UI over VNC, with curated SecLists wordlists built in. Start it with `zap\run.ps1`.
- **Teardown** (`teardown.ps1`): stops everything in a safe order and keeps the entry guards.
- **IDS sensor** ([ids/](ids/README.md)): Suricata inside the gateway's network namespace. It reports traffic that tries to get around Tor. Start it with `ids\run.ps1` after the gateway.
- **Sandboxed browser** ([browser/](browser/README.md)): Tor Browser on the internal network behind the gateway, shown over VNC on `127.0.0.1`. Start it with `browser\run.ps1`.

## Leak-prevention tests

```powershell
python -I -m unittest discover -s tests -v
```

These are offline unit tests that use only the Python standard library. `build.ps1` runs them first and refuses to build if any fail. They cover:
- **torrc:** client-only mode, SafeSocks, stream isolation, a private-only SocksPolicy, the ControlPort bound to localhost, quiet logging, `AvoidDiskWrites`, `Sandbox 1`, bridge settings only from the generated include, and no overlap with the internal network.
- **Gateway entrypoint and `run.ps1`:** the real script runs against a stub Tor. Direct mode keeps the sandbox. Bridge mode generates only obfs4 settings. Empty files, other transports, injected options, and private or malformed addresses are all refused, with no direct fallback. The bridges file is mounted read-only and checked offline first.
- **ZAP image:** the leaky add-ons removed, `oast` kept, UTC and a neutral locale, Selenium Manager offline, the gateway given by IP, the proxy port not 8080, and no baked-in secrets.
- **Firefox prefs:** HTTP/2, HTTP/3, WebRTC, DoH, prefetch and telemetry all off, and the same User-Agent as ZAP.
- **entrypoint:** the real script runs against a stub ZAP. The tests check every anonymity `-config` and JVM flag, that these come last, that attempts to override them are refused, and that unsafe plans are refused.
- **Plans and docs:** the recon plan sends no attacks, and every documented `run` command is isolated and publishes no ports.
- **HAR tool:** endpoint listing and `--from-js` extraction from captured JavaScript.
- **Sandboxed browser:**
  - the download is HTTPS-only and must be signed by the pinned Tor Browser key; Tor Browser's own tor, transports and updater are removed;
  - the real entrypoint prints the locked policies (proxy pinned to the gateway with remote DNS, no updates, no onion-names fetch, no WebRTC/QUIC/DoH) and refuses gateway addresses that are names or public;
  - Xvnc and noVNC listen on `127.0.0.1` only, with a password, no clipboard and no remote resize;
  - `run.ps1`: internal network only, no capabilities, RAM-only state, no published ports or mounts, a loopback-only relay through `wslc exec`, and a password that never enters the container's config.
- **ZAP desktop UI:** Xvnc and noVNC on `127.0.0.1` with a password, no clipboard and no remote resize; the HUD, online-menu add-on and Webswing removed; the session not persisted and no blocking start-up prompt; ZAP's proxy and API on `127.0.0.1`; `run.ps1` refuses to start, and warns while running, if ZAP's live settings differ from the locked ones (SOCKS, remote DNS, HTTP proxy, pass-throughs, User-Agent, scan header, new add-ons), and treats a missing value as a difference.
- **Loopback relay** (`lib/vnc-relay.ps1`, shared by the browser and ZAP's UI): listens on loopback only, carries each connection through `wslc exec`, opens no network connections itself, and hands the CSPRNG password over stdin only.
- **Teardown:** clients, then the IDS, then the gateway; graceful stops first; never removes the `tor-data` volume; removes the network only when asked.
- **Updates:** every image upgrades its OS packages before installing, and `build.ps1` passes a daily stamp to every build.
- **IDS sensor:**
  - every rule has a test case;
  - rules are listen-only (`alert`/`pass`) and rate-limited, and `pass` rules are limited to link-local ICMPv6 housekeeping;
  - alert-only logging with no payloads;
  - the optional connection log runs without rules, on the internal interface only, logs connections and DNS only (no payloads, TLS or HTTP), has its own capture group, is off by default, and is wiped with the alerts;
  - only `NET_RAW`/`NET_ADMIN`, the gateway's namespace, and a RAM tmpfs;
  - the real entrypoint, run against stub commands, relays only rule IDs and messages and wipes its logs.
- **Repo hygiene:**
  - No identity from this machine appears in any file. The values (username, hostname, git identity) are read at test time and never stored or printed.
  - No user-profile paths, real email addresses or public DNS resolvers.
  - Container files use LF line endings.

The suite was mutation-checked: each of 95 deliberate regressions made it fail (21 for the gateway and ZAP, 10 for the IDS sensor, 8 for the sandbox, AvoidDiskWrites and bridges, 14 for the sandboxed browser, 28 for ZAP's desktop UI and the shared relay, 14 for the IDS connection log). When you add a safeguard, add a test that fails without it.

The entrypoint tests need bash. On Windows they use Git Bash, or you can set `ZAPTOR_BASH`. Without bash, those tests are reported as skipped, not passed.

## Notes

- Never publish the gateway's ports (`-p 9050:9050` and the like). That would expose the proxy on Windows and to anything that can reach it.

- Keep the `tor-data` volume. It holds the entry guards, and persistent guards are part of Tor's anonymity model.
- `SafeSocks 1` rejects clients that send a raw IP. That happens when a client has already resolved DNS outside Tor, so a rejection points to a DNS leak. Use `socks5h://` or `--socks5-hostname`.
- The image pull and `wslc build` both go out over your normal Windows connection, not Tor.
- `VirtualAddrNetworkIPv4 10.192.0.0/10` must not overlap your wslc network subnets. Change it if `wslc network inspect` shows a clash.