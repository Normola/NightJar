# ZAPTOR IDS sensor

Suricata, running inside the Tor gateway's network namespace, with a small set of leak-detection rules. The other layers already make leaks fail closed. This sensor tells you when something tried, for example a scan rule, an add-on or a browser feature. It only listens: it sends nothing, fetches nothing, and has no ports.

## Where it sits

```
 internet <── Tor ── [tor-gw] ──────────────── zaptor-int ──── [zap]
                      eth0 (outside)     eth1 (internal)
                      └──── [zaptor-ids] watches both ────┘
                            (--network container:tor-gw)
```

A sensor on its own network would only see broadcasts, because a bridge forwards unicast traffic between two other containers directly. Inside the gateway's namespace it sees every packet into and out of the gateway on both sides.

## Run

```powershell
.\run.ps1            # after tor-gw is running; attaches tor-gw to zaptor-int if needed
.\run.ps1 -Follow    # same, then show alerts as they arrive
.\run.ps1 -FlowLog   # also keep the inward-side connection log (below)
wslc logs -f zaptor-ids
wslc stop zaptor-ids # wipes the alerts held in RAM
```

`run.ps1` is the only supported way to start it. Restart the sensor whenever `tor-gw` restarts, because it shares the gateway's namespace. `zap/run.ps1` warns you when the sensor isn't running.

## What it alerts on

| sid | Side | Meaning |
|---|---|---|
| 9100001 | internal | client TCP to the gateway on a port other than SOCKS 9050 or DNS 5353 |
| 9100002 | internal | client UDP to the gateway outside DNSPort (e.g. plain DNS on 53) |
| 9100003 | internal | client traffic not addressed to the gateway (broadcast, multicast, stray route) |
| 9100004 | both | any IPv6, except the bridge housekeeping below |
| 9100005 | internal | SOCKS5 CONNECT with an IP address, not a hostname, meaning a local DNS lookup (or an IP target) |
| 9100006 | internal | SOCKS4 request |
| 9100007 | internal | Windows/WSL user-profile path in outgoing traffic (`http://` only) |
| 9100008 | internal | `Proxy:` request header (HTTPoxy probe, sends local addresses) |
| 9100009 | internal | `X-ZAP-Scan-ID` header |
| 9100010 | internal | `HeadlessChrome` User-Agent |
| 9100101 | outside | the gateway sent UDP (Tor uses TCP only) |
| 9100102 | outside | the gateway sent ICMP |
| 9100103 | outside | the gateway connected to a private/LAN address |
| 9100104 | outside | the gateway sent cleartext HTTP |
| 9100105 | outside | Tor's SOCKS, control or DNS port reached from outside `zaptor-int` |
| 9100106 | outside | Tor's DNSPort reached over UDP from outside |
| 9100107 | outside | the gateway sent a DNS query |

Each rule reports at most once every 5 minutes. The rules that inspect content (9100007-9100010) only see `http://` traffic; HTTPS is encrypted before it reaches the gateway.

**Allowed IPv6 (`pass` rules 9100901-9100903):** the `zaptor-int` bridge inside the WSL VM has IPv6 link-local enabled. It sends multicast-listener reports and router/neighbour solicitations to `ff02::/16` from a random MAC. This was seen in the first live run. These messages stay on the bridge and can't be turned off without changing the VM, so exactly these ICMPv6 types are let through. Any other IPv6, including link-local mDNS or LLMNR, still alerts.

## Connection log (optional, inward side only)

`.\run.ps1 -FlowLog` starts a second, rule-free Suricata (`--disable-detection`, [flowlog.yaml](flowlog.yaml)) on the gateway's **internal** interface only. It records which client talked to the gateway, on which port, when and how much, plus any DNS a client tries to send on its own. Read it with:

```powershell
wslc exec zaptor-ids /usr/local/bin/zaptor-ids.sh flows
```

- **Never the outside side.** The outside interface would record your guard relay's address and when you were connected, which links your sessions together. It is never captured for this log.
- **Metadata only:** connection and DNS records. No payloads, no packets, no TLS or HTTP details.
- **RAM only:** in `/var/log/zaptor-ids/flows` on the tmpfs, wiped with the alerts on stop. Nothing is written to the container log (which `wslc` keeps on disk); `flows` prints to your terminal through `wslc exec`.
- A connection appears when it ends or times out, so ZAP's long-lived SOCKS connections show up late.
- It has its own capture group (`cluster-id: 98`). Sharing one with the alert sensor would split packets between the two and blind the rules; the alert sensor sets no `cluster-id`, so Suricata gives each of its interfaces its own group.
- Off by default: the alert rules already flag anything that tries to get around the gateway. Use it when you want to see what each client did.

## What happens to alerts

- Suricata writes alerts only to `eve.json`: no payloads, no packets, no HTTP bodies, no flow, DNS or TLS logs (the optional connection log above is a separate process, internal side only). The file is on a RAM tmpfs.
- The container log, which `wslc` keeps on disk, only gets `ALERT sid=<n> <message>`, with no addresses. For details while the sensor runs: `wslc exec zaptor-ids cat /var/log/zaptor-ids/eve.json`.
- On stop, every log file is overwritten with zeros and deleted. The same RAM limits as ZAP's apply (see zap/README.md).
- The sensor refuses to start without the tmpfs, or anywhere but the gateway's namespace.

## Hardening

- **Capabilities:** `NET_RAW` and `NET_ADMIN` only, needed for packet capture and promiscuous mode. Every other capability is dropped. They are file capabilities on the `suricata` binary, so the process runs as a normal user (uid 10101). This is the one capability exception in CLAUDE.md.
- **Listen-only:** `host-mode: sniffer-only`; rules are `alert` or `pass` only, never `drop` or `reject`, because those would send packets. No unix socket and no stats.
- **Rules:** only `zaptor.rules` is loaded. The bundled rules and `suricata-update` are removed, so nothing fetches rules. A rule that fails to parse stops the sensor (`--init-errors-fatal`) rather than being skipped.
- **Identity:** `TZ=UTC`, `C.UTF-8`. It shares the gateway's hostname (the container ID), because it uses that namespace.

## Tests

- **Unit tests:** `tests/test_ids.py` runs offline. It covers the rule shapes, the config, the Dockerfile, the `run.ps1` flags, and the real entrypoint run against stub `suricata` and `ip` commands. It also checks that every rule has a test case.
- **Build checks:** `build.ps1` generates synthetic traffic with [checks/make_pcap.py](checks/make_pcap.py) and runs it through the sensor offline (`--network none`):
  - **bad set:** each alert rule must fire on its leak case;
  - **benign set:** normal Tor-gateway traffic and bridge housekeeping must raise nothing.

  The traffic uses the ZAPTOR addresses, documentation IP ranges and placeholder MACs. Nothing is captured from a real machine.
- **Live check (2026-12-05):** TCP to the gateway on 80/8080, UDP to 53 and a SOCKS5 request to an IP literal each raised their alert. SafeSocks rejected the IP literal. A `socks5h` request through Tor returned `"IsTor":true` and raised nothing. Stopping the sensor ran the wipe.

## Adding a rule

1. Add it to `zaptor.rules` with the next free sid, a `threshold` limit and no `;` inside `msg`.
2. Add a case that triggers it to `BAD` in `checks/make_pcap.py`. For a `pass` rule, add one to `BENIGN`.
3. Run the unit tests and `.\build.ps1 -Only ids`.
