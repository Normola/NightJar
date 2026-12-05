"""Tor gateway: torrc, Dockerfile and healthcheck must not create a leak path."""
import ipaddress
import re
import unittest

from _util import INTERNAL_NET, dockerfile_env, read, torrc


class TorrcRole(unittest.TestCase):
    def setUp(self):
        self.opts = torrc()
        self.d = {}
        for k, v in self.opts:
            self.d.setdefault(k, []).append(v)

    def test_client_only_never_relay_or_exit(self):
        self.assertEqual(self.d.get("ClientOnly"), ["1"])
        self.assertEqual(self.d.get("ExitRelay"), ["0"])
        for forbidden in ("ORPort", "DirPort", "BridgeRelay", "ExitPolicy", "PublishServerDescriptor"):
            self.assertNotIn(forbidden, self.d, f"{forbidden} would make this a relay")

    def test_safesocks_on(self):
        # Rejects SOCKS requests carrying raw IPs = client resolved DNS itself.
        self.assertEqual(self.d.get("SafeSocks"), ["1"])

    def test_stream_isolation(self):
        socks = self.d.get("SocksPort", [])
        self.assertTrue(socks, "SocksPort missing")
        for flag in ("IsolateClientAddr", "IsolateDestAddr", "IsolateDestPort", "IsolateSOCKSAuth"):
            self.assertTrue(all(flag in s for s in socks), f"{flag} missing on SocksPort")

    def test_socks_policy_private_only_and_default_reject(self):
        pol = self.d.get("SocksPolicy", [])
        self.assertTrue(pol, "SocksPolicy missing")
        self.assertEqual(pol[-1], "reject *", "SocksPolicy must end with 'reject *'")
        for p in pol[:-1]:
            action, net = p.split()
            self.assertEqual(action, "accept")
            self.assertTrue(ipaddress.ip_network(net).is_private, f"SocksPolicy accepts non-private {net}")

    def test_internal_network_allowed_by_policy(self):
        accepts = [ipaddress.ip_network(p.split()[1]) for p in self.d["SocksPolicy"] if p.startswith("accept")]
        self.assertTrue(any(INTERNAL_NET.subnet_of(n) for n in accepts))

    def test_virtual_addr_net_does_not_overlap_internal_net(self):
        for v in self.d.get("VirtualAddrNetworkIPv4", []):
            self.assertFalse(ipaddress.ip_network(v).overlaps(INTERNAL_NET))

    def test_control_port_localhost_cookie_auth(self):
        for v in self.d.get("ControlPort", []):
            self.assertTrue(v.startswith("127.0.0.1:"), f"ControlPort exposed: {v}")
        if "ControlPort" in self.d:
            self.assertEqual(self.d.get("CookieAuthentication"), ["1"])
            self.assertNotIn("HashedControlPassword", self.d)

    def test_no_address_logging(self):
        self.assertNotIn("0", self.d.get("SafeLogging", []))
        self.assertNotIn("relaxed", self.d.get("SafeLogging", []))
        for v in self.d.get("Log", []):
            self.assertFalse(re.match(r"(debug|info)\b", v), f"verbose Tor logging: {v}")

    def test_no_transparent_proxy_unless_intended(self):
        self.assertNotIn("TransPort", self.d, "TransPort enabled; review routing before allowing")

    def test_no_per_connection_logging(self):
        # TestSocks logs a line for every SOCKS connection: a timestamped
        # activity record in the on-disk container log. The IDS (sid 9100005)
        # covers what it was for.
        self.assertNotIn("1", self.d.get("TestSocks", []))

    def test_avoid_disk_writes(self):
        self.assertEqual(self.d.get("AvoidDiskWrites"), ["1"])

    def test_seccomp_sandbox_on_by_default(self):
        self.assertEqual(self.d.get("Sandbox"), ["1"])

    def test_bridges_only_via_generated_include_last(self):
        # Bridge settings come only from the entrypoint's validated file, and it
        # must be the last line so its values (Sandbox 0 in bridge mode) win.
        self.assertEqual(self.opts[-1], ("%include", "/run/tor/bridges.conf"))
        self.assertEqual(sum(1 for k, _ in self.opts if k == "%include"), 1)
        for k in ("UseBridges", "Bridge", "ClientTransportPlugin"):
            self.assertNotIn(k, self.d, f"{k} belongs in the generated bridge config")


class TorImage(unittest.TestCase):
    def test_runs_as_non_root(self):
        users = re.findall(r"^USER\s+(\S+)", read("Dockerfile"), re.M)
        self.assertTrue(users and users[-1] not in ("root", "0"))

    def test_guards_persisted(self):
        self.assertIn("/var/lib/tor", read("Dockerfile").split("VOLUME", 1)[1].splitlines()[0])

    def test_healthcheck_makes_no_external_requests(self):
        hc = read("healthcheck.sh")
        self.assertNotRegex(hc, r"https?://", "healthcheck must not fetch URLs")
        for host in re.findall(r"\bnc\b[^|\n]*?(\S+)\s+\d+\s*\)?\s*(?:\|\||$)", hc, re.M):
            self.assertIn(host, ("127.0.0.1", "localhost"))
        self.assertIn("127.0.0.1 9051", hc)

    def test_no_env_identity(self):
        env = dockerfile_env("Dockerfile")
        for k in env:
            self.assertNotRegex(k, r"(?i)user(name)?|email|host(name)?$")

    def test_entrypoint_and_obfs4_installed(self):
        t = read("Dockerfile")
        self.assertRegex(t, r"apk add [^\n]*\blyrebird\b")
        self.assertIn('ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/tor-entrypoint.sh"]', t)
        self.assertIn("install -o tor -m 600 /dev/null /run/tor/bridges.conf", t)
        self.assertNotRegex(t, r"(?i)\b(snowflake|meek|webtunnel)\b", "only obfs4 is supported")


class GatewayRunScript(unittest.TestCase):
    """run.ps1 is the only supported way to start the gateway."""

    def setUp(self):
        self.t = read("run.ps1")
        block = self.t.split("$SafeFlags = @(", 1)[1].split("\n)", 1)[0]
        self.flags = " ".join(l.split("#", 1)[0].strip() for l in block.splitlines())
        self.code = "\n".join(l.split("#", 1)[0] for l in self.t.splitlines())

    def test_guards_volume_and_name(self):
        self.assertIn("'-v', \"${Volume}:/var/lib/tor\"", self.flags)
        self.assertRegex(self.t, r"\$Volume\s*=\s*'tor-data'")
        self.assertRegex(self.t, r"\$Name\s*=\s*'tor-gw'")

    def test_internal_network_at_fixed_ip(self):
        self.assertIn("--internal", self.t)
        self.assertIn("-not $net.Internal", self.t)
        self.assertRegex(self.t, r"\$GatewayIp\s*=\s*'172\.30\.99\.2'")
        self.assertIn("network connect --ip $GatewayIp $Network $Name", self.code)

    def test_no_ports_or_privileges(self):
        self.assertNotRegex(self.code, r"'(-p|--publish|-P|--publish-all)'")
        self.assertNotRegex(self.code, r"--privileged|--cap-add|'host'")

    def test_bridges_mounted_read_only_and_checked_offline_first(self):
        self.assertIn(":/etc/tor/bridges.txt:ro", self.code)
        self.assertRegex(self.code, r"wslc run --rm --network none @bridgeArgs \$Image --verify")
        self.assertLess(self.code.index("--verify"), self.code.index("wslc run @SafeFlags"))


class GatewayEntrypoint(unittest.TestCase):
    """Runs the real tor-entrypoint.sh with a stub `tor`."""

    GOOD = ("obfs4 198.51.100.20:443 0123456789ABCDEF0123456789ABCDEF01234567 "
            "cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0")

    @classmethod
    def setUpClass(cls):
        import shutil, tempfile
        from pathlib import Path
        from _util import find_bash
        cls.bash = find_bash()
        if not cls.bash:
            raise unittest.SkipTest("bash not found (set ZAPTOR_BASH)")
        cls.tmp = Path(tempfile.mkdtemp(prefix="zaptor-gw-test-"))
        (cls.tmp / "bin").mkdir()
        (cls.tmp / "bin" / "tor").write_text('#!/bin/sh\necho "TOR $*"\n', encoding="utf-8", newline="\n")
        (cls.tmp / "bin" / "tor").chmod(0o755)  # Linux needs the exec bit
        src = read("tor-entrypoint.sh")
        old = "GEN=/run/tor/bridges.conf"
        if old not in src:
            raise AssertionError("tor-entrypoint.sh changed; test hook not found")
        cls.gen = cls.tmp / "bridges.conf"
        src = src.replace(old, f"GEN={cls.p(cls.gen)}")
        cls.script = cls.tmp / "ep.sh"
        cls.script.write_text(src, encoding="utf-8", newline="\n")
        cls._rm = lambda: shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def tearDownClass(cls):
        cls._rm()

    @staticmethod
    def p(path):
        return str(path).replace("\\", "/")

    def run_ep(self, bridges=None, *args):
        import os, subprocess
        bf = self.tmp / "bridges.txt"
        if bf.exists():
            bf.unlink()
        if bridges is not None:
            bf.write_text(bridges, encoding="utf-8", newline="\n")
        if self.gen.exists():
            self.gen.unlink()
        env = {"PATH": str(self.tmp / "bin") + os.pathsep + os.environ.get("PATH", ""),
               "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "TOR_BRIDGES_FILE": self.p(bf)}
        r = subprocess.run([self.bash, self.p(self.script), *args], env=env,
                           capture_output=True, text=True, timeout=30)
        gen = self.gen.read_text(encoding="utf-8") if self.gen.exists() else None
        return r, gen

    def test_direct_mode_keeps_sandbox(self):
        r, gen = self.run_ep(None)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(gen, "")
        self.assertIn("TOR -f /etc/tor/torrc", r.stdout)
        self.assertIn("sandbox is ON", r.stdout)

    def test_bridge_mode_config(self):
        r, gen = self.run_ep(f"# my bridges\n{self.GOOD}\nBridge {self.GOOD.replace('198.51.100.20', '203.0.113.9')}\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = [l for l in gen.splitlines() if l and not l.startswith("#")]
        self.assertEqual(lines[:3], ["UseBridges 1", "ClientTransportPlugin obfs4 exec /usr/bin/lyrebird", "Sandbox 0"])
        self.assertEqual(sum(l.startswith("Bridge obfs4 ") for l in lines), 2)
        self.assertEqual(len(lines), 5, "nothing but these settings may be generated")
        self.assertIn("TOR -f /etc/tor/torrc", r.stdout)

    def test_verify_mode(self):
        r, _ = self.run_ep(None, "--verify")
        self.assertIn("TOR --verify-config -f /etc/tor/torrc", r.stdout)

    def assert_refused(self, bridges, why):
        r, gen = self.run_ep(bridges)
        self.assertNotEqual(r.returncode, 0, f"{why}: must refuse")
        self.assertNotIn("TOR ", r.stdout, f"{why}: tor must not start (no direct fallback)")
        self.assertIn("refus", r.stderr)

    def test_refuses_empty_or_comment_only(self):
        self.assert_refused("", "empty file")
        self.assert_refused("# nothing here\n\n", "comments only")

    def test_refuses_other_transports_and_plain_bridges(self):
        self.assert_refused("snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://x/\n", "snowflake")
        self.assert_refused("webtunnel [2001:db8::1]:443 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://x/\n", "webtunnel")
        self.assert_refused("198.51.100.20:443 0123456789ABCDEF0123456789ABCDEF01234567\n", "plain bridge")

    def test_refuses_injected_options(self):
        self.assert_refused(self.GOOD + "\nSandbox 0\n", "extra torrc option")
        self.assert_refused(self.GOOD + " SocksPort 0.0.0.0:1080\n", "trailing option")
        self.assert_refused(self.GOOD + "\nUseBridges 0\n", "UseBridges override")

    def test_refuses_private_and_malformed_addresses(self):
        for ip in ("10.1.2.3", "192.168.1.5", "172.20.0.1", "127.0.0.1", "100.64.0.1", "224.0.0.1"):
            self.assert_refused(self.GOOD.replace("198.51.100.20", ip), ip)
        self.assert_refused(self.GOOD.replace("198.51.100.20", "300.1.1.1"), "octet > 255")
        self.assert_refused(self.GOOD.replace(":443", ":70000"), "port > 65535")


if __name__ == "__main__":
    unittest.main()
