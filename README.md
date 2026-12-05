# NightJar

```text
                    _.--~~~~~--._
                 .-'  .   ,   .  `-.
               .'  (@)  ,   '   ,   `~-.._
             <'  ,   '   ,   '   ,   '    `~~--..______
              `-._  '  ,  '  ,  '  ,  '  ,  '  ,  '    `~~~~-.__
                  `~-.._ ' , ' , ' , ' , ' , ' , ' , ' , ' , __.->
                        `~~~----......________......----~~~
   =========================================================================
          N I G H T J A R    .    ZAP  +  Tor  +  IDS    .    unseen at dusk
```

Hidden in plain sight: OWASP ZAP behind a hardened Tor client gateway, with a Suricata sensor watching for anything that tries to slip around Tor.

## Tor gateway

A minimal Tor client image based on Alpine. It runs as a non-root user and provides SOCKS5 on 9050 and DNS on 5353. The healthcheck only passes once Tor has fully bootstrapped.

## Build

From this folder:

```powershell
.\build.ps1              # builds tor-gateway:1, zaptor-zap:1 and zaptor-ids:1, then checks them offline
.\build.ps1 -Only tor    # gateway only (also: -Only zap, -Only ids)
.\build.ps1 -NoCache     # full rebuild to pick up Tor/ZAP/Suricata updates
```

The checks run inside the images with `--network none`, so they can't send any traffic. They confirm:
- the torrc parses;
- every image runs as non-root;
- the leaky add-ons are gone and `oast` is still present;
- the hardened Firefox prefs are installed;
- the entrypoints refuse unsafe settings;
- ZAP really starts with the SOCKS, User-Agent and RAM settings (asked through its API);
- the browser fingerprint self-test passes;
- every IDS rule fires on synthetic leak traffic and stays silent on normal Tor traffic.

## Components

- **Gateway** (this folder): Tor client.
- **ZAP** ([zap/](zap/README.md)): runs on the internal network behind the gateway. Start it with `zap\run.ps1`.
- **IDS sensor** ([ids/](ids/README.md)): Suricata inside the gateway's network namespace. It reports traffic that tries to get around Tor. Start it with `ids\run.ps1` after the gateway.

## Leak-prevention tests

```powershell
python -I -m unittest discover -s tests -v
```

These are offline unit tests that use only the Python standard library. `build.ps1` runs them first and refuses to build if any fail. They cover:
- **torrc:** client-only mode, SafeSocks, stream isolation, a private-only SocksPolicy, the ControlPort bound to localhost, quiet logging, and no overlap with the internal network.
- **ZAP image:** the leaky add-ons removed, `oast` kept, UTC and a neutral locale, Selenium Manager offline, the gateway given by IP, the proxy port not 8080, and no baked-in secrets.
- **Firefox prefs:** HTTP/2, HTTP/3, WebRTC, DoH, prefetch and telemetry all off, and the same User-Agent as ZAP.
- **entrypoint:** the real script runs against a stub ZAP. The tests check every anonymity `-config` and JVM flag, that these come last, that attempts to override them are refused, and that unsafe plans are refused.
- **Plans and docs:** the recon plan sends no attacks, and every documented `run` command is isolated and publishes no ports.
- **HAR tool:** endpoint listing and `--from-js` extraction from captured JavaScript.
- **IDS sensor:**
  - every rule has a test case;
  - rules are listen-only (`alert`/`pass`) and rate-limited, and `pass` rules are limited to link-local ICMPv6 housekeeping;
  - alert-only logging with no payloads;
  - only `NET_RAW`/`NET_ADMIN`, the gateway's namespace, and a RAM tmpfs;
  - the real entrypoint, run against stub commands, relays only rule IDs and messages and wipes its logs.
- **Repo hygiene:**
  - No identity from this machine appears in any file. The values (username, hostname, git identity) are read at test time and never stored or printed.
  - No user-profile paths, real email addresses or public DNS resolvers.
  - Container files use LF line endings.

The suite was mutation-checked: each of 31 deliberate regressions made it fail (21 for the gateway and ZAP, 10 for the IDS sensor). When you add a safeguard, add a test that fails without it.

The entrypoint tests need bash. On Windows they use Git Bash, or you can set `ZAPTOR_BASH`. Without bash, those tests are reported as skipped, not passed.

## Run (standalone test)

```powershell
wslc volume create tor-data
wslc run -d --name tor-gw -v tor-data:/var/lib/tor tor-gateway:1
wslc logs -f tor-gw          # wait for "Bootstrapped 100% (done)"
wslc exec tor-gw healthcheck.sh
```

Don't use `-p 9050:9050`. Publishing the port would expose the proxy on Windows and to anything that can reach it.

## Quick verification from a throwaway client

```powershell
wslc network create tor-test
wslc network connect tor-test tor-gw
wslc run --rm --network tor-test curlimages/curl `
  -s --socks5-hostname tor-gw:9050 https://check.torproject.org/api/ip
# -> {"IsTor":true,"IP":"<exit relay>"}
```

The next step (not covered here) is to put the gateway on an `--internal` network as well, so client containers have no route out except through it.

## Notes

- Keep the `tor-data` volume. It holds the entry guards, and persistent guards are part of Tor's anonymity model.
- `SafeSocks 1` rejects clients that send a raw IP. That happens when a client has already resolved DNS outside Tor, so a rejection points to a DNS leak. Use `socks5h://` or `--socks5-hostname`.
- The image pull and `wslc build` both go out over your normal Windows connection, not Tor.
- `VirtualAddrNetworkIPv4 10.192.0.0/10` must not overlap your wslc network subnets. Change it if `wslc network inspect` shows a clash.