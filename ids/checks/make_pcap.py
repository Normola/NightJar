#!/usr/bin/env python3
"""Synthetic traffic for the ZAPTOR IDS self-test. Offline, stdlib only.

Writes a pcap (base64 on stdout, so it can be piped into a container as text)
for one of two sets:

  --set bad     one case per rule in ids/zaptor.rules; every rule must fire
  --set benign  normal Tor-gateway traffic; no rule may fire

  --expect      print the sids the chosen set must produce, space separated

Addresses are the fixed ZAPTOR layout plus documentation ranges (RFC 5737)
for "the internet". MACs are locally administered placeholders. Nothing here
is captured from a real machine.
"""
import argparse
import base64
import ipaddress
import struct
import sys

CLIENT = "172.30.99.10"     # ZAP on zaptor-int
GW = "172.30.99.2"          # gateway, internal side
GW_EXT = "172.17.0.2"       # gateway, outside side (passed to the sensor as SELFTEST_GW_EXT)
PEER = "172.17.0.5"         # another container on the outside bridge
RELAY = "198.51.100.7"      # a "Tor relay"
WEB = "198.51.100.8"        # a plain web server
RESOLVER = "192.0.2.53"     # a "DNS server"
LAN = "192.168.1.20"        # something on the LAN

MAC_A = bytes.fromhex("020000000001")
MAC_B = bytes.fromhex("020000000002")
BCAST = b"\xff" * 6


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ip4(a):
    return bytes(int(x) for x in a.split("."))


def eth(payload, ethertype=0x0800, dst=MAC_B):
    return dst + MAC_A + struct.pack("!H", ethertype) + payload


def ipv4(src, dst, proto, payload, dst_mac=MAC_B):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0x4000, 64, proto, 0, ip4(src), ip4(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return eth(hdr + payload, dst=dst_mac)


def l4_csum(src, dst, proto, seg):
    return csum(ip4(src) + ip4(dst) + struct.pack("!BBH", 0, proto, len(seg)) + seg)


def udp(src, sport, dst, dport, data, dst_mac=MAC_B):
    seg = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    seg = seg[:6] + struct.pack("!H", l4_csum(src, dst, 17, seg)) + seg[8:]
    return [ipv4(src, dst, 17, seg, dst_mac)]


def tcp_pkt(src, sport, dst, dport, seq, ack, flags, data=b""):
    seg = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    seg = seg[:16] + struct.pack("!H", l4_csum(src, dst, 6, seg)) + seg[18:]
    return ipv4(src, dst, 6, seg)


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def tcp_session(src, sport, dst, dport, client_msgs=(), server_msgs=()):
    """Handshake, then client/server messages alternating, each ACKed."""
    c, s = 1000, 5000
    pkts = [tcp_pkt(src, sport, dst, dport, c, 0, SYN),
            tcp_pkt(dst, dport, src, sport, s, c + 1, SYN | ACK),
            tcp_pkt(src, sport, dst, dport, c + 1, s + 1, ACK)]
    c, s = c + 1, s + 1
    cm, sm = list(client_msgs), list(server_msgs)
    while cm or sm:
        if cm:
            m = cm.pop(0)
            pkts.append(tcp_pkt(src, sport, dst, dport, c, s, PSH | ACK, m))
            c += len(m)
            pkts.append(tcp_pkt(dst, dport, src, sport, s, c, ACK))
        if sm:
            m = sm.pop(0)
            pkts.append(tcp_pkt(dst, dport, src, sport, s, c, PSH | ACK, m))
            s += len(m)
            pkts.append(tcp_pkt(src, sport, dst, dport, c, s, ACK))
    return pkts


def syn_only(src, sport, dst, dport):
    return [tcp_pkt(src, sport, dst, dport, 1000, 0, SYN)]


def icmp_echo(src, dst):
    body = struct.pack("!BBHHH", 8, 0, 0, 1, 1) + b"zaptor"
    body = body[:2] + struct.pack("!H", csum(body)) + body[4:]
    return [ipv4(src, dst, 1, body)]


def a6(x):
    return ipaddress.IPv6Address(x).packed


def ipv6(src, dst, nh, seg, cksum_at):
    pseudo = a6(src) + a6(dst) + struct.pack("!I3xB", len(seg), nh)
    seg = seg[:cksum_at] + struct.pack("!H", csum(pseudo + seg)) + seg[cksum_at + 2:]
    hdr = struct.pack("!IHBB", 6 << 28, len(seg), nh, 255) + a6(src) + a6(dst)
    return [eth(hdr + seg, 0x86DD, dst=b"\x33\x33" + a6(dst)[-4:])]


def ipv6_udp(src, dst, sport, dport, data):
    return ipv6(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data, 6)


def icmpv6(src, dst, itype, body):
    return ipv6(src, dst, 58, struct.pack("!BBH", itype, 0, 0) + body, 2)


# What the VM's bridge sends on zaptor-int (seen live): MLDv2 report,
# router solicitation, neighbour solicitation for duplicate address detection.
BRIDGE_LL = "fe80::7c00:ff:fe00:1"
MLD2_REPORT = icmpv6(BRIDGE_LL, "ff02::16", 143, struct.pack("!HH", 0, 1) + b"\x04\x00\x00\x00" + a6("ff02::1:ff00:1"))
ROUTER_SOL = icmpv6(BRIDGE_LL, "ff02::2", 133, bytes(4))
NEIGH_SOL = icmpv6("::", "ff02::1:ff00:1", 135, bytes(4) + a6(BRIDGE_LL))


def dns_query(name, qid=0x1234):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


# --- SOCKS helpers -------------------------------------------------------------
SOCKS_GREET = b"\x05\x02\x00\x02"                       # no-auth or user/pass
SOCKS_CHOOSE_USERPASS = b"\x05\x02"
SOCKS_AUTH = b"\x01\x03zap\x01x"                        # per-tool isolation creds
SOCKS_AUTH_OK = b"\x01\x00"
SOCKS_OK = b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00"


def socks5_hostname(host, port):
    return b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode() + struct.pack("!H", port)


def socks_session(sport, connect, then=()):
    return tcp_session(CLIENT, sport, GW, 9050,
                       [SOCKS_GREET, SOCKS_AUTH, connect, *then],
                       [SOCKS_CHOOSE_USERPASS, SOCKS_AUTH_OK, SOCKS_OK])


def http_get(extra_headers=b"", ua=b"Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0"):
    return (b"GET /?q=1 HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: " + ua + b"\r\n"
            + extra_headers + b"Accept: */*\r\n\r\n")


TLS_HELLO = b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + bytes(32) + b"\x00\x00\x02\x13\x01\x01\x00"

# Built from escapes so this file never contains a literal profile path.
WIN_PROFILE = b"C:\x5cUsers\x5cexample\x5cDocuments\x5creport.txt"


# --- Cases ---------------------------------------------------------------------
BAD = [
    # (description, packets, sids expected from this case)
    ("client TCP to gateway port 80", syn_only(CLIENT, 40001, GW, 80), {9100001}),
    ("client plain DNS to gateway:53", udp(CLIENT, 40002, GW, 53, dns_query("www.example.com")), {9100002}),
    ("client NetBIOS broadcast", udp(CLIENT, 137, "172.30.99.255", 137, b"\0" * 50, dst_mac=BCAST), {9100003}),
    ("client mDNS multicast", udp(CLIENT, 5353, "224.0.0.251", 5353, dns_query("printer.local"),
                                  dst_mac=bytes.fromhex("01005e0000fb")), {9100003}),
    ("IPv6 link-local mDNS", ipv6_udp("fe80::2", "ff02::fb", 5353, 5353, dns_query("printer.local")), {9100004}),
    ("SOCKS5 CONNECT to an IPv4 literal",
     socks_session(40003, b"\x05\x01\x00\x01" + ip4(WEB) + struct.pack("!H", 443)), {9100005}),
    ("SOCKS4 CONNECT",
     tcp_session(CLIENT, 40004, GW, 9050, [b"\x04\x01\x01\xbb" + ip4(WEB) + b"zap\0"],
                 [b"\x00\x5b" + bytes(6)]), {9100006}),
    ("profile path in an http:// request",
     socks_session(40005, socks5_hostname("www.example.com", 80),
                   [http_get(b"Referer: file:///" + WIN_PROFILE + b"\r\n")]), {9100007}),
    ("HTTPoxy Proxy: header",
     socks_session(40006, socks5_hostname("www.example.com", 80),
                   [http_get(b"Proxy: http://172.30.99.10:3128/\r\n")]), {9100008}),
    ("X-ZAP-Scan-ID header",
     socks_session(40007, socks5_hostname("www.example.com", 80),
                   [http_get(b"X-ZAP-Scan-ID: 40012\r\n")]), {9100009}),
    ("HeadlessChrome User-Agent",
     socks_session(40008, socks5_hostname("www.example.com", 80),
                   [http_get(ua=b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
                                b"HeadlessChrome/140.0.0.0 Safari/537.36")]), {9100010}),
    ("gateway UDP DNS to a resolver", udp(GW_EXT, 41001, RESOLVER, 53, dns_query("www.example.com")),
     {9100101, 9100107}),
    ("gateway ICMP echo", icmp_echo(GW_EXT, RELAY), {9100102}),
    ("gateway connects to a LAN host", syn_only(GW_EXT, 41002, LAN, 445), {9100103}),
    ("gateway cleartext HTTP",
     tcp_session(GW_EXT, 41003, WEB, 80, [b"GET / HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n"],
                 [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]), {9100104}),
    ("outside peer reaches SOCKS port", syn_only(PEER, 42001, GW_EXT, 9050), {9100105}),
    ("outside peer reaches DNSPort", udp(PEER, 42002, GW_EXT, 5353, dns_query("www.example.com")), {9100106}),
]

BENIGN = [
    ("SOCKS5 hostname CONNECT, then TLS",
     socks_session(43001, socks5_hostname("www.example.com", 443), [TLS_HELLO]), set()),
    ("SOCKS5 hostname CONNECT, then http:// with the ZAPTOR UA",
     socks_session(43002, socks5_hostname("www.example.com", 80), [http_get()]), set()),
    ("client DNS to the gateway's DNSPort (UDP)", udp(CLIENT, 43003, GW, 5353, dns_query("www.example.com")), set()),
    ("client DNS to the gateway's DNSPort (TCP)",
     tcp_session(CLIENT, 43004, GW, 5353, [struct.pack("!H", 33) + dns_query("www.example.com")]), set()),
    ("gateway TLS to a relay", tcp_session(GW_EXT, 43005, RELAY, 9001, [TLS_HELLO], [b"\x16\x03\x03\x00\x02\x02\x00"]),
     set()),
    ("gateway TLS to a relay on 443", tcp_session(GW_EXT, 43006, RELAY, 443, [TLS_HELLO]), set()),
    # For benign cases the set names the pass rule the case relies on.
    ("bridge MLDv2 report", MLD2_REPORT, {9100903}),
    ("bridge router solicitation", ROUTER_SOL, {9100901}),
    ("bridge neighbour solicitation (DAD)", NEIGH_SOL, {9100902}),
]

SETS = {"bad": BAD, "benign": BENIGN}


def pcap(packets):
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    t = 1_767_225_600  # fixed timestamp: 2026-01-01 00:00:00 UTC
    for i, p in enumerate(packets):
        ts = t + i // 1000
        out.append(struct.pack("<IIII", ts, (i % 1000) * 1000, len(p), len(p)) + p)
    return b"".join(out)


def expected(set_name):
    """Alert sids the set must produce. Benign sets must produce none."""
    if set_name == "benign":
        return []
    return sorted(set().union(*(c[2] for c in SETS[set_name])))


def covered_sids():
    """Every sid exercised by some case: alerts from BAD, pass rules from BENIGN."""
    return set().union(*(c[2] for c in BAD + BENIGN))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=SETS, required=True)
    ap.add_argument("--expect", action="store_true")
    a = ap.parse_args()
    cases = SETS[a.set]
    if a.expect:
        print(" ".join(str(s) for s in expected(a.set)))
        return
    packets = [p for _, pkts, _ in cases for p in pkts]
    sys.stdout.write(base64.b64encode(pcap(packets)).decode() + "\n")


if __name__ == "__main__":
    main()
