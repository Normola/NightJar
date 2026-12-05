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


if __name__ == "__main__":
    unittest.main()
