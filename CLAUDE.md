# CLAUDE.md

## Project

ZAPTOR is a containerised Tor client gateway (Alpine, non-root, SOCKS5 on 9050, DNS on 5353). It is meant to sit in front of tooling such as OWASP ZAP so that all of that tooling's traffic leaves through Tor. Containers are run with `wslc` on Windows.

Files:
- `Dockerfile`: Tor + tini image, runs as user `tor`, has a healthcheck.
- `torrc`: Tor client config. The Dockerfile copies `torrc`, so the file on disk must use that name.
- `healthcheck.sh`: checks bootstrap through the localhost ControlPort and makes no outbound requests.
- `zap/`: ZAP behind the gateway. Start it only with `zap/run.ps1`.
- `ids/`: Suricata leak-detection sensor in the gateway's network namespace. Start it only with `ids/run.ps1`.
- `browser/`: sandboxed Tor Browser behind the gateway, shown over VNC. Start it only with `browser/run.ps1`.
- `lib/vnc-relay.ps1`: the loopback relay shared by `browser/run.ps1` and `zap/run.ps1 gui`.
- `teardown.ps1`: stops clients, then the IDS, then the gateway. Never removes the `tor-data` volume.

## Prime directive: anonymity first

**Every change is judged first by one question: could it leak identifying information around Tor, or through it?** If the answer is "maybe", don't make the change. Explain the risk and ask instead. Anonymity wins over convenience, performance and features. Don't weaken a safeguard to make something work. Find another way or stop and ask.

**Scope: runtime.** These rules cover the system while it's in use, meaning Tor is running and tools are sending traffic through it. Build-time work over the normal connection is fine and needs no warning. That includes pulling images, `apk`/`apt` installs, cloning source and looking things up for development. What must never happen is something that runs during operation and sends anything around Tor or reveals the operator through it. That applies equally to things baked in at build time that act later (telemetry, update checks, callbacks, host identity in the image).

"Identifying information" means the real IP, DNS queries, hostname, username, Windows paths, timezone, locale, MAC addresses, hardware or OS fingerprints, account names and emails, and any stable identifier that could link sessions together.

## Hard rules

### Network path
- All application traffic goes through Tor. No container other than the gateway may have a route to the internet. Clients belong on an `--internal` network whose only exit is the gateway.
- Never publish ports to the host (`-p` / `--publish`) for 9050, 5353, 9051 or any future TransPort. Never bind ControlPort anywhere except `127.0.0.1`.
  - The one approved exception to "no port reachable from the host": `browser/run.ps1` and `zap/run.ps1 gui` (through `lib/vnc-relay.ps1`) listen on Windows `127.0.0.1` (loopback only, only while they run) and relay each connection into their container through `wslc exec`. In gui mode ZAP's proxy and API also listen only on the container's `127.0.0.1`, and `zap/run.ps1` must keep checking ZAP's live settings and warning on drift. The container itself publishes nothing and listens only on its own `127.0.0.1`; the display needs a per-run random password. Any other host-reachable port, or binding this one beyond loopback, needs the user's approval.
- No direct or clearnet fallbacks. If Tor is down, traffic must fail closed, not route around it.
- No IPv6 paths that bypass Tor. Disable IPv6 on client networks unless Tor handles it explicitly.
- Don't add UDP traffic that Tor can't carry (QUIC/HTTP3, NTP, STUN/WebRTC, mDNS, SSDP, LLMNR).

### DNS
- Resolve names only through Tor. Clients use `socks5h://` or `--socks5-hostname`, never `socks5://`.
- Keep `SafeSocks 1`. Don't comment it out to work around an error. A rejection means a DNS leak that needs fixing.
- Don't add public resolvers (8.8.8.8, 1.1.1.1, DoH endpoints and so on) to any container.

### Tor config
- Keep `ClientOnly 1` and `ExitRelay 0`. Never turn this into a relay, bridge or exit.
- Keep stream isolation flags (`IsolateClientAddr`, `IsolateDestAddr`, `IsolateDestPort`, `IsolateSOCKSAuth`). Use separate SOCKS credentials per tool or identity.
- Persist `/var/lib/tor` (entry guards). Don't add anything that wipes or rotates guards on restart.
- Keep `SocksPolicy` restricted to private ranges.
- Log at `notice` or lower. Never enable `SafeLogging 0`, debug logging of addresses, or logging of destinations.

### Containers and images
- Run as non-root. Don't add capabilities, `--privileged` or `--network host`, and don't mount host paths beyond what's needed (never the Windows user profile).
  - The one approved exception: the IDS sensor (`ids/`) gets `NET_RAW` and `NET_ADMIN`, and nothing else, as file capabilities on `suricata`, inside the gateway's namespace, started through `ids/run.ps1`. It must stay listen-only: no `drop`/`reject` rules, no inline/IPS mode, no rule downloads at runtime, and alerts kept in RAM. The optional connection log (`ids/run.ps1 -FlowLog`) must capture only the gateway's internal interface, record metadata only (connections and DNS), stay in RAM and stay opt-in; logging the outside interface would record guard addresses and connection times. Any other capability, or these on any other container, needs the user's approval.
- Don't let host identity leak in. Set a generic hostname (not the Windows machine name), use `TZ=UTC` and a neutral locale (`C.UTF-8` / `en_US`), and don't put real usernames, emails or host paths in image labels, env vars, build args or generated files.
- Pin base images by digest once they're known. Building and pulling over the normal connection is fine. Never add a pull, download or install that happens at container runtime.
- No telemetry, update checks, crash reporters, analytics or "phone home" features in any tool added to the stack.

### ZAP (and other scanning tools behind the gateway)
- Point ZAP's upstream proxy at the gateway with SOCKS5 and remote DNS. Turn off ZAP's direct connections, "check for updates" on start, add-on marketplace auto-updates, and telemetry or callbacks.
- Disable or route through Tor any OAST/callback service (Interactsh, BOAST, the ZAP callback server). It must not expose a host IP.
- Use a generic User-Agent, and don't send headers that reveal the operator, such as custom IDs, real email in `From`, or internal hostnames.
- Don't scan without authorisation. Anonymity doesn't replace permission.

### Repository and Claude's own behaviour
- Never write the user's name, email, machine name, Windows username or local paths into committed files, commit messages, configs, logs or examples. Use placeholders such as `<user>` or `example.com`.
- If git is initialised, use a pseudonymous author identity set locally for this repo (`git config user.name/user.email`), never the global one. Don't add Co-Authored-By or other attribution lines that tie commits to a real account unless the user asks.
- Fetching public resources during development is fine (docs, source, images). Still, don't send user details, local paths or project-specific details to external services (web searches, pastebins, issue trackers), and phrase queries generically.
- Don't run test requests from the host to "check" connectivity outside Tor (for example a plain `curl` to an IP-echo service). Verify only from a client container through the gateway, as the README shows.
- Never commit secrets, Tor control cookies, `/var/lib/tor` contents, or onion service keys.

## Tests
- Run `python -I -m unittest discover -s tests` after every change. `build.ps1` also runs it and refuses to build if it fails.
- Every new safeguard gets a test that fails when the safeguard is removed. Never weaken or delete a test to make a change pass.
- Tests must never print or store local identity values.
- Keep LF line endings in container files (`.gitattributes` enforces this).

## Verification checklist for any change
1. Does any new traffic path skip the gateway? (It must not.)
2. Can DNS resolve anywhere other than Tor? (It must not.)
3. Is any port newly reachable from the host or LAN? (It must not be.)
4. Does anything new carry host identity (hostname, TZ, locale, user, paths)?
5. Does a new tool phone home, auto-update or use a callback server?
6. From a client container, `https://check.torproject.org/api/ip` still returns `"IsTor":true`, and the healthcheck passes.

If any answer is uncertain, stop and flag it to the user before going further.
