"""ZAP image: add-on removals, environment, Firefox hardening."""
import ipaddress
import re
import unittest

from _util import INTERNAL_NET, dockerfile_env, firefox_prefs, read


class ZapDockerfile(unittest.TestCase):
    def setUp(self):
        self.text = read("zap/Dockerfile")
        self.env = dockerfile_env("zap/Dockerfile")
        self.rm_lines = " ".join(l for l in self.text.splitlines() if "rm " in l or l.strip().startswith("&&"))

    def test_runs_as_non_root(self):
        users = re.findall(r"^USER\s+(\S+)", self.text, re.M)
        self.assertEqual(users[-1], "zap")

    def test_leaky_addons_removed(self):
        for addon in ("ascanrulesBeta", "invoke"):
            self.assertIn(f"/zap/plugin/{addon}-*.zap", self.rm_lines, f"{addon} not removed")

    def test_oast_not_removed(self):
        # ascanrules hard-depends on oast; removing it silently disables active scanning.
        self.assertNotRegex(self.rm_lines, r"plugin/oast-")

    def test_callhome_not_removed(self):
        # Mandatory in ZAP 2.17: without it ZAP refuses to start (seen in a real run).
        self.assertNotRegex(self.rm_lines, r"plugin/callhome-")

    def test_neutral_identity(self):
        self.assertEqual(self.env.get("TZ"), "UTC")
        self.assertEqual(self.env.get("LANG"), "C.UTF-8")
        self.assertEqual(self.env.get("LC_ALL"), "C.UTF-8")

    def test_selenium_manager_offline(self):
        self.assertEqual(self.env.get("SE_OFFLINE"), "true")
        self.assertEqual(self.env.get("SE_AVOID_STATS"), "true")

    def test_gateway_is_ip_in_internal_net(self):
        ip = ipaddress.ip_address(self.env["TOR_SOCKS_HOST"])
        self.assertIn(ip, INTERNAL_NET)
        self.assertEqual(self.env.get("TOR_SOCKS_PORT"), "9050")

    def test_proxy_port_not_8080(self):
        # ZAP resolves target names locally when target port == its proxy port.
        self.assertNotIn(self.env.get("ZAP_PORT"), (None, "8080", "8090", "80", "443"))

    def test_no_baked_api_key_or_secrets(self):
        for k in self.env:
            self.assertNotRegex(k, r"(?i)api_?key|secret|token|password")

    def test_user_agent_is_tor_browser_style(self):
        ua = self.env["ZAP_USER_AGENT"]
        # Firefox resistFingerprinting format (what the image's browser reports).
        self.assertRegex(ua, r"^Mozilla/5\.0 \((Windows NT 10\.0|X11; Linux x86_64|Macintosh; Intel Mac OS X 10\.15); "
                             r"rv:\d+\.0\) Gecko/20100101 Firefox/\d+\.0$")
        rv, ff = re.findall(r"rv:(\d+)\.0\).*Firefox/(\d+)\.0", ua)[0]
        self.assertEqual(rv, ff)

    def test_healthcheck_local_only(self):
        hc = self.text.split("HEALTHCHECK", 1)[1].split("\n\n", 1)[0]
        for url in re.findall(r"https?://([^/:\"']+)", hc):
            self.assertIn(url, ("127.0.0.1", "localhost"))


class FirefoxHardening(unittest.TestCase):
    REQUIRED = {
        "network.http.http2.enabled": "false",   # h2 client bypasses SOCKS
        "network.http.http3.enable": "false",    # QUIC = UDP
        "media.peerconnection.enabled": "false", # WebRTC local IP leak
        "media.navigator.enabled": "false",
        "network.trr.mode": "5",                  # no DoH
        "network.dns.disablePrefetch": "true",
        "network.prefetch-next": "false",
        "network.predictor.enabled": "false",
        "network.captive-portal-service.enabled": "false",
        "network.connectivity-service.enabled": "false",
        "toolkit.telemetry.enabled": "false",
        "datareporting.healthreport.uploadEnabled": "false",
        "app.update.enabled": "false",
        "app.normandy.enabled": "false",
        "browser.safebrowsing.malware.enabled": "false",
        "browser.safebrowsing.phishing.enabled": "false",
        "geo.enabled": "false",
        "privacy.resistFingerprinting": "true",
    }

    def setUp(self):
        self.prefs = firefox_prefs()

    def test_required_prefs(self):
        for k, v in self.REQUIRED.items():
            self.assertEqual(self.prefs.get(k), v, f"Firefox pref {k} must be {v}")

    def test_browser_ua_matches_zap_ua(self):
        self.assertEqual(
            self.prefs.get("general.useragent.override"),
            dockerfile_env("zap/Dockerfile")["ZAP_USER_AGENT"],
            "browser and ZAP User-Agents differ: traffic from one source would look inconsistent",
        )

    def test_language_neutral(self):
        self.assertTrue(self.prefs.get("intl.accept_languages", "").startswith("en-US"))

    def test_no_proxy_prefs_override(self):
        # Selenium sets the proxy; a default pref here could point it elsewhere.
        self.assertFalse([k for k in self.prefs if k.startswith("network.proxy.")])


if __name__ == "__main__":
    unittest.main()
