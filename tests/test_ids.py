"""IDS sensor (ids/): rules, config, image, run script and entrypoint. Offline."""
import importlib.util
import os
import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from _util import ROOT, dockerfile_env, find_bash, read

IDS = ROOT / "ids"

spec = importlib.util.spec_from_file_location("make_pcap", IDS / "checks" / "make_pcap.py")
make_pcap = importlib.util.module_from_spec(spec)
spec.loader.exec_module(make_pcap)


def rules():
    """(action, sid, full rule text) for every rule in ids/zaptor.rules."""
    out = []
    for line in read("ids/zaptor.rules").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        sid = re.search(r"\bsid:(\d+);", line)
        out.append((line.split()[0], int(sid.group(1)) if sid else None, line))
    return out


class Rules(unittest.TestCase):
    def test_every_rule_has_unique_sid(self):
        sids = [s for _, s, _ in rules()]
        self.assertNotIn(None, sids)
        self.assertEqual(len(sids), len(set(sids)))

    def test_listen_only_actions(self):
        # drop/reject would make Suricata send packets (RSTs, ICMP) or need
        # inline mode. The sensor must never transmit.
        for action, sid, _ in rules():
            self.assertIn(action, ("alert", "pass"), f"sid {sid}: action {action}")

    def test_every_sid_has_a_test_case(self):
        self.assertEqual({s for _, s, _ in rules()}, make_pcap.covered_sids(),
                         "each rule needs a case in ids/checks/make_pcap.py (alert: BAD, pass: BENIGN)")

    def test_alerts_in_bad_set_pass_rules_in_benign_set(self):
        alert_sids = {s for a, s, _ in rules() if a == "alert"}
        pass_sids = {s for a, s, _ in rules() if a == "pass"}
        self.assertEqual(set(make_pcap.expected("bad")), alert_sids)
        for desc, _, sids in make_pcap.BENIGN:
            self.assertTrue(sids <= pass_sids, f"benign case {desc!r} names a non-pass rule")
        self.assertEqual(make_pcap.expected("benign"), [])

    def test_alerts_rate_limited(self):
        for action, sid, text in rules():
            if action == "alert":
                self.assertIn("threshold:type limit", text, f"sid {sid} could flood the log")

    def test_pass_rules_are_narrow(self):
        # Only link-local ICMPv6 housekeeping to ff02::/16 may be let through.
        for action, sid, text in rules():
            if action != "pass":
                continue
            m = re.match(r"pass (\S+) (\S+) any -> (\S+) any", text)
            self.assertTrue(m, f"sid {sid}: unexpected pass rule shape")
            proto, src, dst = m.groups()
            self.assertEqual(proto, "icmp", f"sid {sid}")
            self.assertTrue(set(src.strip("[]").split(",")) <= {"fe80::/10", "::"}, f"sid {sid}: src {src}")
            self.assertEqual(dst, "[ff02::/16]", f"sid {sid}")
            self.assertIn("itype:", text, f"sid {sid} must name ICMPv6 types")

    def test_core_leak_rules_present(self):
        text = read("ids/zaptor.rules")
        for needle in ("-> $GW !$TOR_CLIENT_PORTS",        # wrong port on the gateway
                       "alert ip [::/0]",                    # IPv6
                       "byte_test:1,!=,3,3",                 # SOCKS5 without hostname
                       "alert udp $GW_EXT",                  # gateway UDP
                       "alert dns $GW_EXT",                  # gateway DNS
                       "-> $GW_EXT [9050,9051,5353]"):       # Tor ports reachable from outside
            self.assertIn(needle, text)


class SyntheticPcap(unittest.TestCase):
    def test_pcaps_well_formed(self):
        for name, cases in make_pcap.SETS.items():
            data = make_pcap.pcap([p for _, pkts, _ in cases for p in pkts])
            self.assertEqual(struct.unpack("<I", data[:4])[0], 0xA1B2C3D4, name)
            off, n = 24, 0
            while off < len(data):
                incl = struct.unpack("<I", data[off + 8:off + 12])[0]
                off += 16 + incl
                n += 1
            self.assertEqual(off, len(data), name)
            self.assertGreater(n, len(cases))

    def test_no_real_addresses(self):
        # Only the ZAPTOR layout, documentation ranges and locally administered MACs.
        ok = re.compile(r"^(172\.30\.99\.\d+|172\.17\.0\.\d+|192\.0\.2\.\d+|198\.51\.100\.\d+|"
                        r"192\.168\.1\.20|224\.0\.0\.251)$")
        src = read("ids/checks/make_pcap.py")
        for ip in re.findall(r'"(\d+\.\d+\.\d+\.\d+)"', src):
            self.assertRegex(ip, ok)
        for mac in (make_pcap.MAC_A, make_pcap.MAC_B):
            self.assertTrue(mac[0] & 0x02, "MACs must be locally administered placeholders")


class SuricataConfig(unittest.TestCase):
    def setUp(self):
        self.y = read("ids/suricata.yaml")

    def test_listen_only(self):
        self.assertRegex(self.y, r"(?m)^host-mode: sniffer-only$")
        code = "\n".join(l.split("#", 1)[0] for l in self.y.splitlines())
        self.assertNotRegex(code, r"(?i)nfq|ipfw|copy-mode|copy-iface|\bips\b")

    def test_no_payload_or_packet_logging(self):
        for k in ("payload", "payload-printable", "packet", "http-body", "http-body-printable", "metadata"):
            self.assertRegex(self.y, rf"(?m)^\s+{k}: no$", k)
        self.assertNotRegex(self.y, r"(?m)^\s*- (pcap-log|file-store|fast|stats|http-log|tls-log|dns-log)\s*:")
        types = re.search(r"types:\n((?:\s+- .*\n?(?:\s{14,}.*\n?)*)+)", self.y).group(1)
        self.assertEqual(re.findall(r"(?m)^\s{8}- (\S+?):?$", types), ["alert"], "eve may log alerts only")

    def test_no_sockets_or_remote_anything(self):
        self.assertRegex(self.y, r"unix-command:\n\s+enabled: no")
        self.assertRegex(self.y, r"stats:\n\s+enabled: no")
        self.assertNotRegex(self.y, r"https?://")
        self.assertRegex(self.y, r"syslog:\n\s+enabled: no")


class IdsDockerfile(unittest.TestCase):
    def setUp(self):
        self.t = read("ids/Dockerfile")
        self.env = dockerfile_env("ids/Dockerfile")

    def test_non_root(self):
        self.assertEqual(re.findall(r"^USER\s+(\S+)", self.t, re.M)[-1], "zaptor-ids")

    def test_only_capture_capabilities(self):
        caps = re.findall(r"setcap\s+(\S+)", self.t)
        self.assertEqual(caps, ["cap_net_raw,cap_net_admin=eip"])

    def test_no_runtime_rule_updates(self):
        self.assertRegex(self.t, r"rm -f [^\n]*/usr/bin/suricata-update")
        self.assertIn("rm -rf /etc/suricata/rules", self.t)
        self.assertNotRegex(self.t, r"(?i)\b(curl|wget)\b|suricata-update\s+(update|enable)")

    def test_neutral_identity(self):
        self.assertEqual(self.env.get("TZ"), "UTC")
        self.assertEqual(self.env.get("LANG"), "C.UTF-8")
        self.assertEqual(self.env.get("TOR_GW_IP"), "172.30.99.2")

    def test_healthcheck_matches_alert_sensor(self):
        # Exec form (no shell to match itself), anchored on how the
        # entrypoint really starts the alert sensor.
        m = re.search(r'HEALTHCHECK [^\n]*\\\n\s*CMD \["pgrep", "-f", "\^suricata -c ([^"]+)"\]', self.t)
        self.assertTrue(m, "healthcheck must be exec-form pgrep anchored on the alert sensor")
        ep = read("ids/entrypoint.sh")
        conf = re.search(r"^CONF=(\S+)", ep, re.M).group(1)
        self.assertEqual(m.group(1), conf)
        self.assertIn('set -- -c "$CONF"', ep, "entrypoint must start suricata with -c $CONF first")
        self.assertIn('suricata "$@" &', ep)

    def test_uid_matches_run_script(self):
        uid = re.search(r"adduser [^\n]*-u (\d+)", self.t).group(1)
        self.assertIn(f"uid={uid},gid={uid}", read("ids/run.ps1"))


class IdsRunScript(unittest.TestCase):
    """ids/run.ps1 is the only supported way to start the sensor."""

    def setUp(self):
        self.t = read("ids/run.ps1")
        block = self.t.split("$SafeFlags = @(", 1)[1].split("\n)", 1)[0]
        self.flags = " ".join(l.split("#", 1)[0].strip() for l in block.splitlines())
        self.code = "\n".join(l.split("#", 1)[0] for l in self.t.splitlines())

    def test_gateway_namespace_only(self):
        self.assertIn("'--network', \"container:$Gateway\"", self.flags)
        self.assertRegex(self.t, r"\$Gateway\s*=\s*'tor-gw'")
        self.assertEqual(len(re.findall(r"'--network'", self.code)), 1)

    def test_exactly_two_capabilities(self):
        self.assertIn("'--cap-drop', 'ALL'", self.flags)
        self.assertEqual(sorted(re.findall(r"'--cap-add',\s*'([A-Z_]+)'", self.code)), ["NET_ADMIN", "NET_RAW"])

    def test_no_ports_privileges_or_host_mounts(self):
        self.assertNotRegex(self.code, r"'(-p|--publish|-P|--publish-all|-v|--volume|--mount)'")
        self.assertNotRegex(self.code, r"--privileged|'host'")

    def test_alerts_in_ram(self):
        m = re.search(r"'--tmpfs', '/var/log/zaptor-ids:([^']+)'", self.flags)
        self.assertTrue(m)
        for o in ("rw", "noexec", "mode=0700"):
            self.assertIn(o, m.group(1).split(","))
        self.assertIn("'--rm'", self.flags)
        self.assertIn("'--stop-timeout'", self.flags)

    def test_internal_network_required(self):
        self.assertIn("-not $net.Internal", self.t)


class IdsEntrypoint(unittest.TestCase):
    """Runs the real ids/entrypoint.sh with stub `suricata` and `ip` commands."""

    STUB_SURICATA = r"""#!/bin/sh
prev=''; log=''
for a in "$@"; do [ "$prev" = "-l" ] && log=$a; prev=$a; done
case " $* " in *" --disable-detection "*)
  # connection-log instance: record its args, write a record, run until killed
  printf '%s\n' "$@" > "$TEST_ARGS.flow"
  printf '{"event_type":"flow","src_ip":"172.30.99.10","dest_ip":"172.30.99.2"}\n' > "$log/flows.json"
  exec sleep 30 ;;
esac
printf '%s\n' "$@" > "$TEST_ARGS"
printf '{"event_type":"alert","src_ip":"172.30.99.10","dest_ip":"172.30.99.2","dest_port":80,"alert":{"action":"allowed","gid":1,"signature_id":9100001,"rev":1,"signature":"ZAPTOR client TCP to the gateway","severity":1}}\n' > "$log/eve.json"
printf 'secret target detail\n' > "$log/other.log"
sleep 1
exit "${STUB_RC:-0}"
"""
    STUB_IP = r"""#!/bin/sh
case $5 in
  eth0) [ -n "${TEST_EXT_IP:-}" ] && echo "    inet $TEST_EXT_IP/16 brd 172.17.255.255 scope global eth0" ;;
  eth1) echo "    inet ${TEST_INT_IP:-172.30.99.2}/24 brd 172.30.99.255 scope global eth1" ;;
esac
exit 0
"""

    @classmethod
    def setUpClass(cls):
        cls.bash = find_bash()
        if not cls.bash:
            raise unittest.SkipTest("bash not found (set ZAPTOR_BASH)")
        cls.tmp = Path(tempfile.mkdtemp(prefix="zaptor-ids-test-"))
        b = cls.tmp / "bin"
        b.mkdir()
        for name, body in (("suricata", cls.STUB_SURICATA), ("ip", cls.STUB_IP)):
            (b / name).write_text(body, encoding="utf-8", newline="\n")
            (b / name).chmod(0o755)  # Linux needs the exec bit, or the real command runs instead
        for dev in ("lo", "eth0", "eth1"):
            (cls.tmp / "net" / dev).mkdir(parents=True)
        src = read("ids/entrypoint.sh")
        hooks = {
            "/sys/class/net/*": f"{cls.p(cls.tmp / 'net')}/*",
            'is_tmpfs() { grep -qs " ${1%/} tmpfs " /proc/mounts; }': 'is_tmpfs() { [ "${TEST_IS_TMPFS:-1}" = 1 ]; }',
        }
        for old, new in hooks.items():
            if old not in src:
                raise AssertionError(f"ids/entrypoint.sh changed; test hook not found: {old!r}")
            src = src.replace(old, new)
        cls.script = cls.tmp / "entrypoint.sh"
        cls.script.write_text(src, encoding="utf-8", newline="\n")
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @staticmethod
    def p(path):
        return str(path).replace("\\", "/")

    def run_ep(self, *args, **env):
        type(self).n += 1
        self.log = self.tmp / f"log{self.n}"
        self.log.mkdir()
        self.args_file = self.tmp / f"args{self.n}"
        e = {
            "PATH": str(self.tmp / "bin") + os.pathsep + os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "ZAPTOR_IDS_LOG_DIR": self.p(self.log),
            "TEST_ARGS": self.p(self.args_file),
            "TEST_EXT_IP": "172.17.0.2",
        }
        e.update(env)
        return subprocess.run([self.bash, self.p(self.script), *args], env=e,
                              capture_output=True, text=True, timeout=60)

    def suricata_args(self):
        return self.args_file.read_text(encoding="utf-8").splitlines() if self.args_file.exists() else None

    def test_live_relays_only_sid_and_message_then_wipes(self):
        r = self.run_ep("live", STUB_RC="3")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn("zaptor-ids: ALERT sid=9100001 ZAPTOR client TCP to the gateway", r.stdout)
        # Addresses and details stay in RAM; the container log is on disk.
        for leak in ("172.30.99.10", "dest_port", "src_ip"):
            self.assertNotIn(leak, r.stdout + r.stderr)
        self.assertIn("wiping RAM-backed logs", r.stdout)
        self.assertEqual(list(self.log.iterdir()), [], "logs must be deleted after the wipe")

    def test_live_suricata_arguments(self):
        self.run_ep("live")
        a = self.suricata_args()
        self.assertIsNotNone(a)
        for want in ("--init-errors-fatal", "--af-packet=eth0", "--af-packet=eth1",
                     "vars.address-groups.GW_EXT=[172.17.0.2]",
                     "vars.address-groups.CLIENTS=[172.30.99.0/24,!172.30.99.2]",
                     "vars.address-groups.GW=[172.30.99.2]", "/etc/zaptor-ids/zaptor.rules"):
            self.assertIn(want, a)
        self.assertNotIn("--af-packet=lo", a)

    def test_refuses_without_tmpfs(self):
        r = self.run_ep("live", TEST_IS_TMPFS="0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be a RAM tmpfs", r.stderr)
        self.assertIsNone(self.suricata_args(), "suricata must not start")

    def test_refuses_outside_gateway_namespace(self):
        r = self.run_ep("live", TEST_INT_IP="172.30.99.9")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not the Tor gateway's network namespace", r.stderr)
        self.assertIsNone(self.suricata_args())

    def test_refuses_without_outside_interface(self):
        r = self.run_ep("live", TEST_EXT_IP="")
        self.assertNotEqual(r.returncode, 0)
        self.assertIsNone(self.suricata_args())

    def test_refuses_non_ip_gateway(self):
        r = self.run_ep("live", TOR_GW_IP="tor-gw")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("must be an IPv4 address", r.stderr)

    def flow_args(self):
        f = Path(str(self.args_file) + ".flow")
        return f.read_text(encoding="utf-8").splitlines() if f.exists() else None

    def test_no_connection_log_by_default(self):
        r = self.run_ep("live")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(self.flow_args(), "the connection log must be opt-in")

    def test_connection_log_internal_interface_only(self):
        r = self.run_ep("live", ZAPTOR_FLOWLOG="1")
        self.assertEqual(r.returncode, 0, r.stderr)
        a = self.flow_args()
        self.assertIsNotNone(a, "connection log did not start")
        # Only the internal side: the outside interface would record guards.
        self.assertEqual([x for x in a if x.startswith("--af-packet")], ["--af-packet=eth1"])
        for want in ("--disable-detection", "/etc/zaptor-ids/flowlog.yaml"):
            self.assertIn(want, a)
        self.assertNotIn("/etc/zaptor-ids/zaptor.rules", a)
        self.assertEqual(a[a.index("-l") + 1], self.p(self.log) + "/flows", "must log into the RAM log dir")
        # The alert sensor still watches both sides.
        main = self.suricata_args()
        self.assertIn("--af-packet=eth0", main)
        self.assertIn("--af-packet=eth1", main)

    def test_connection_log_wiped_and_not_relayed(self):
        r = self.run_ep("live", ZAPTOR_FLOWLOG="1")
        self.assertNotIn('"event_type":"flow"', r.stdout + r.stderr)
        self.assertIn("wiping RAM-backed logs", r.stdout)
        self.assertEqual(list(self.log.iterdir()), [], "connection log must be deleted after the wipe")

    def test_refuses_bad_flowlog_value(self):
        r = self.run_ep("live", ZAPTOR_FLOWLOG="yes")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("ZAPTOR_FLOWLOG must be 0 or 1", r.stderr)
        self.assertIsNone(self.suricata_args())


class FlowLogConfig(unittest.TestCase):
    """ids/flowlog.yaml: metadata only, its own capture group."""

    def setUp(self):
        self.y = read("ids/flowlog.yaml")
        self.code = "\n".join(l.split("#", 1)[0] for l in self.y.splitlines())

    def test_listen_only(self):
        self.assertRegex(self.y, r"(?m)^host-mode: sniffer-only$")
        self.assertNotRegex(self.code, r"(?i)nfq|ipfw|copy-mode|copy-iface|\bips\b")

    def test_only_flow_and_dns_records(self):
        self.assertEqual(len(re.findall(r"(?m)^\s*- eve-log:", self.code)), 1)
        types = re.search(r"types:\n((?:\s{8}- .*\n)+)", self.code).group(1)
        self.assertEqual(re.findall(r"(?m)^\s{8}- (\S+?):?$", types), ["flow", "dns"])
        self.assertNotRegex(self.code, r"(?m)^\s*(payload|packet|http-body|tagged-packets|metadata)\s*:\s*yes")
        self.assertNotRegex(self.code, r"(?m)^\s*- (pcap-log|file-store|fast|stats|http-log|tls-log|dns-log|alert)\s*:?")

    def test_no_tls_or_http_details(self):
        self.assertRegex(self.code, r"http:\n\s+enabled: no")
        self.assertRegex(self.code, r"tls:\n\s+enabled: no")

    def test_no_sockets_or_remote_anything(self):
        self.assertRegex(self.code, r"unix-command:\n\s+enabled: no")
        self.assertRegex(self.code, r"stats:\n\s+enabled: no")
        self.assertRegex(self.code, r"syslog:\n\s+enabled: no")
        self.assertNotRegex(self.code, r"https?://")

    def test_own_capture_group(self):
        # A shared fanout group would split packets and blind the alert rules.
        # The alert sensor watches several interfaces, and one group can't
        # span interfaces, so it sets no cluster-id: Suricata then numbers
        # its groups 1, 2, ... The connection log takes a high, fixed one.
        mine = int(re.search(r"cluster-id:\s*(\d+)", self.code).group(1))
        self.assertGreaterEqual(mine, 50)
        alert_code = "\n".join(l.split("#", 1)[0] for l in read("ids/suricata.yaml").splitlines())
        self.assertNotRegex(alert_code, r"cluster-id")

    def test_logs_to_ram_dir(self):
        self.assertRegex(self.code, r"(?m)^default-log-dir: /var/log/zaptor-ids/flows$")

    def test_shipped_and_tooled(self):
        d = read("ids/Dockerfile")
        self.assertIn("flowlog.yaml", d)
        self.assertRegex(d, r"apk add --no-cache [^\n]*\bjq\b")

    def test_flows_mode_reads_ram_file_only(self):
        ep = read("ids/entrypoint.sh")
        block = ep.split("\nflows)\n", 1)[1].split("\n    ;;", 1)[0]
        self.assertIn('"$FLOW_DIR/flows.json"', block)
        self.assertNotRegex(block, r"\becho\b[^\n]*\$\(|logger|>\s*/proc/1/fd")

    def test_run_script_switch(self):
        t = read("ids/run.ps1")
        self.assertIn("[switch]$FlowLog", t)
        self.assertIn('"ZAPTOR_FLOWLOG=$(if ($FlowLog) { 1 } else { 0 })"', t)
        self.assertIn("wslc run @SafeFlags @envArgs $Image live", t)
