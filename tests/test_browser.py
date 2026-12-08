"""Sandboxed Tor Browser: image, entrypoint (policies and guards) and run.ps1."""
import ipaddress
import json
import os
import re
import subprocess
import tempfile
import unittest

from _util import INTERNAL_NET, ROOT, dockerfile_env, find_bash, read

TB_KEY = "EF6E286DDA85EA2A4BA7DE684E2C6E8793298290"   # Tor Browser Developers (signing key)
GEOMETRIES = {"1280x800", "1400x900", "1600x900", "1920x1080"}


def code_only(text, comment="#"):
    return "\n".join(l.split(comment, 1)[0] for l in text.splitlines())


class BrowserDockerfile(unittest.TestCase):
    def setUp(self):
        self.t = read("browser/Dockerfile")
        self.code = code_only(self.t)
        self.env = dockerfile_env("browser/Dockerfile")

    def test_runs_as_non_root(self):
        self.assertEqual(re.findall(r"^USER\s+(\S+)", self.t, re.M)[-1], "browser")

    def test_signature_verified_against_pinned_key(self):
        self.assertRegex(self.code, rf"ARG TOR_BROWSER_KEY={TB_KEY}\b")
        # The primary-key fingerprint in gpg's VALIDSIG line must be the pinned
        # one, and a mismatch must stop the build.
        self.assertIn(r'VALIDSIG [0-9A-F]+ .* ${TOR_BROWSER_KEY}\$', self.code)
        self.assertRegex(self.code, r"refusing to build\" >&2; cat status >&2; exit 1")

    def test_downloads_https_only_from_torproject(self):
        curls = re.findall(r"curl -[^;]+", self.code)
        self.assertEqual(len(curls), 2)
        for c in curls:
            self.assertIn("--proto '=https'", c)
        self.assertIn('url="https://dist.torproject.org/torbrowser/', self.code)

    def test_no_own_tor_and_no_updater(self):
        for path in ('"$b/TorBrowser/Tor/tor"', '"$b/TorBrowser/Tor/PluggableTransports"', '"$b/updater"'):
            self.assertIn(path, self.code, f"{path} must be deleted")

    def test_packaged_mode_and_runtime_policies(self):
        self.assertIn('touch "$b/is-packaged-app"', self.code)
        self.assertIn('ln -s /tmp/nightjar/policies.json "$b/distribution/policies.json"', self.code)

    def test_novnc_scales_on_viewer_side(self):
        self.assertIn('"resize": "scale"', self.code)
        self.assertIn("/usr/share/novnc/mandatory.json", self.code)

    def test_neutral_identity_and_gateway(self):
        self.assertEqual(self.env.get("TZ"), "UTC")
        self.assertEqual(self.env.get("LANG"), "C.UTF-8")
        self.assertEqual(self.env.get("LC_ALL"), "C.UTF-8")
        self.assertIn(ipaddress.ip_address(self.env["TOR_SOCKS_HOST"]), INTERNAL_NET)
        self.assertEqual(self.env.get("TOR_SOCKS_PORT"), "9050")
        self.assertIn(self.env.get("NIGHTJAR_GEOMETRY"), GEOMETRIES)

    def test_nothing_exposed_and_no_secrets(self):
        self.assertNotRegex(self.code, r"(?m)^EXPOSE\b")
        for k in self.env:
            self.assertNotRegex(k, r"(?i)pass|secret|token|key")

    def test_tini_entrypoint(self):
        self.assertIn('ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/nightjar-browser"]', self.t)


class BrowserEntrypointStatic(unittest.TestCase):
    def setUp(self):
        self.code = code_only(read("browser/entrypoint.sh"))

    def test_vnc_localhost_password_no_clipboard_no_resize(self):
        xvnc = self.code.split("Xvnc :1", 1)[1].split(">", 1)[0]
        for flag in ("-interface 127.0.0.1", "-nolisten tcp", "-SecurityTypes VncAuth",
                     "-AcceptCutText=0", "-SendCutText=0", "-SendPrimary=0", "-SetPrimary=0",
                     "-AcceptSetDesktopSize=0"):
            self.assertIn(flag, xvnc, f"Xvnc needs {flag}")

    def test_websockify_localhost_only(self):
        ws = [l for l in self.code.splitlines() if l.strip().startswith("websockify")]
        self.assertEqual(len(ws), 1)
        self.assertIn(' 127.0.0.1:"$WEB_PORT" 127.0.0.1:"$VNC_PORT"', ws[0])
        self.assertNotIn("0.0.0.0", self.code)

    def test_proxy_only_mode(self):
        self.assertIn("export TOR_PROVIDER=none TOR_SKIP_LAUNCH=1 TOR_SKIP_CONTROLPORT=1", self.code)

    def test_ram_only_and_wiped(self):
        self.assertIn('is_tmpfs "$HOME" || die', self.code)
        self.assertIn("is_tmpfs /tmp || die", self.code)
        self.assertIn('WIPE_DIRS=("$HOME" /tmp)', self.code)
        self.assertIn("trap shutdown_all TERM INT", self.code)
        body = self.code.split("shutdown_all() {", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("wipe_ram_dirs", body)

    def test_password_from_stdin_only(self):
        self.assertIn("IFS= read -r pw", self.code)
        self.assertNotRegex(self.code, r"\$\{?VNC_PASS")

    def test_geometry_whitelist_matches_run_script(self):
        case = re.search(r"case \"\$\{NIGHTJAR_GEOMETRY:-\}\" in\s*\n\s*([^)]+)\)", self.code).group(1)
        self.assertEqual(set(case.split("|")), GEOMETRIES)
        vs = re.search(r"ValidateSet\(([^)]*1400x900[^)]*)\)", read("browser/run.ps1")).group(1)
        self.assertEqual(set(re.findall(r"'([^']+)'", vs)), GEOMETRIES)


class BrowserEntrypointRun(unittest.TestCase):
    """Runs the real entrypoint in `policies` mode: the address guard and the
    policy file the browser actually gets."""

    @classmethod
    def setUpClass(cls):
        cls.bash = find_bash()
        if not cls.bash:
            raise unittest.SkipTest("bash not found (set ZAPTOR_BASH)")
        cls.home = tempfile.mkdtemp(prefix="nightjar-browser-test-")

    def run_ep(self, host, port="9050"):
        env = {"PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
               "HOME": self.home.replace("\\", "/"), "TOR_SOCKS_HOST": host, "TOR_SOCKS_PORT": port}
        p = subprocess.run([self.bash, str(ROOT / "browser" / "entrypoint.sh").replace("\\", "/"), "policies"],
                           env=env, capture_output=True, text=True, timeout=30)
        return p.returncode, p.stdout, p.stderr

    def policies(self, host="172.30.99.2", port="9050"):
        rc, out, err = self.run_ep(host, port)
        self.assertEqual(rc, 0, err)
        return json.loads(out)["policies"]

    def test_proxy_locked_to_gateway_with_remote_dns(self):
        px = self.policies()["Proxy"]
        self.assertEqual(px["Mode"], "manual")
        self.assertIs(px["Locked"], True)
        self.assertEqual(px["SOCKSProxy"], "172.30.99.2:9050")
        self.assertEqual(px["SOCKSVersion"], 5)
        self.assertIs(px["UseProxyForDNS"], True)
        self.assertEqual(px["Passthrough"], "")
        self.assertNotIn("HTTPProxy", px)

    def test_no_updates_or_phone_home(self):
        p = self.policies()
        self.assertIs(p["DisableAppUpdate"], True)
        self.assertIs(p["AppAutoUpdate"], False)
        self.assertIs(p["ExtensionUpdate"], False)
        self.assertIs(p["DisableTelemetry"], True)
        self.assertIs(p["CaptivePortal"], False)
        self.assertEqual(p["DNSOverHTTPS"], {"Enabled": False, "Locked": True})

    def test_locked_prefs(self):
        want = {
            "network.proxy.socks_remote_dns": True,
            "network.proxy.failover_direct": False,
            "network.http.http3.enable": False,       # QUIC = UDP
            "network.trr.mode": 5,                     # no DoH
            "media.peerconnection.enabled": False,     # WebRTC
            "extensions.update.enabled": False,
            "app.update.auto": False,
            # SecureDrop onion-names ruleset: fetched from securedrop.org at
            # every start otherwise (caught by the build's self-test).
            "browser.urlbar.onionRewrites.enabled": False,
            "network.dns.disablePrefetch": True,
            "network.predictor.enabled": False,
        }
        prefs = self.policies()["Preferences"]
        for k, v in want.items():
            self.assertEqual(prefs.get(k), {"Value": v, "Status": "locked"}, k)

    def test_accepts_gateway_and_loopback(self):
        for host in ("172.30.99.2", "127.0.0.1", "10.1.2.3", "192.168.5.5"):
            self.assertEqual(self.run_ep(host)[0], 0, host)

    def test_refuses_names_public_and_bad_values(self):
        for host, port in (("tor-gw", "9050"), ("203.0.113.5", "9050"), ("172.32.0.1", "9050"),
                           ("999.1.1.1", "9050"), ("", "9050"), ("172.30.99.2", "abc"),
                           ("172.30.99.2", "70000"), ("172.30.99.2.example", "9050")):
            rc, out, err = self.run_ep(host, port)
            self.assertNotEqual(rc, 0, f"{host}:{port} must be refused")
            self.assertEqual(out, "", "no policies may be printed when refusing")
            self.assertIn("refusing to start", err)


class BrowserRunScript(unittest.TestCase):
    """browser/run.ps1 is the only supported way to start the browser."""

    def setUp(self):
        self.t = read("browser/run.ps1")
        block = self.t.split("$SafeFlags = @(", 1)[1].split("\n)", 1)[0]
        self.flags = " ".join(l.split("#", 1)[0].strip() for l in block.splitlines())
        self.code = code_only(self.t)

    def flag(self, name, value):
        self.assertIn(f"'{name}', {value}", self.flags, f"run.ps1 must pass {name} {value}")

    def test_network_isolation(self):
        self.flag("--network", "$Network")
        self.assertRegex(self.t, r"\$Network\s*=\s*'zaptor-int'")
        self.assertIn("-not $net.Internal", self.t)
        self.assertIn("--internal", self.t)
        self.assertIn("healthy", self.t)

    def test_ips_in_internal_net_and_distinct(self):
        ip = re.search(r"\$BrowserIp\s*=\s*'([\d.]+)'", self.t).group(1)
        self.assertIn(ipaddress.ip_address(ip), INTERNAL_NET)
        self.assertNotIn(ip, ("172.30.99.2", "172.30.99.10", "172.30.99.11"))
        self.flag("--ip", "$BrowserIp")
        self.assertRegex(self.t, r"\$GatewayIp\s*=\s*'172\.30\.99\.2'")

    def test_dns_identity_privileges(self):
        self.flag("--dns", "'127.0.0.1'")
        self.flag("--dns-search", "'.'")
        self.flag("--hostname", "'WORKSTATION'")
        self.flag("--cap-drop", "'ALL'")
        for f in ("'--rm'", "'--memory'", "'--shm-size'", "'--stop-timeout'"):
            self.assertIn(f, self.flags)

    def test_ram_only_state(self):
        uid = re.search(r"useradd --uid (\d+)", read("browser/Dockerfile")).group(1)
        for mount in ("/home/browser", "/tmp"):
            m = re.search(rf"'--tmpfs', '{re.escape(mount)}:([^']+)'", self.flags)
            self.assertTrue(m, f"{mount} must be tmpfs")
            opts = m.group(1).split(",")
            for o in ("rw", "nosuid", "nodev", f"uid={uid}", f"gid={uid}"):
                self.assertIn(o, opts, f"{mount} tmpfs needs {o}")

    def test_no_published_ports_mounts_or_privileges(self):
        self.assertNotRegex(self.code, r"'(-p|--publish|-P|--publish-all|-v|--volume|--mount)'")
        self.assertNotRegex(self.code, r"--privileged|--cap-add|'--network',\s*'host'")

    def test_relay_listens_on_loopback_only(self):
        # The relay itself is checked in tests/test_vnc_relay.py.
        self.assertIn(r". (Join-Path $PSScriptRoot '..\lib\vnc-relay.ps1')", self.code)
        self.assertIn("$listener = New-LoopbackListener $Port", self.code)
        self.assertNotRegex(self.code, r"TcpListener|HttpListener|IPAddress\]::(Any|IPv6Any)|0\.0\.0\.0|'\+'|http://\*")

    def test_relay_goes_through_exec_not_network(self):
        self.assertIn("Invoke-RelayLoop $listener $Name $InnerPort", self.code)
        self.assertRegex(self.t, r"\$InnerPort = @\{ web = 6080; native = 5901 \}\[\$Viewer\]")

    def test_password_never_in_container_config(self):
        # Set through stdin (setpass), never as an env var or argument.
        self.assertNotRegex(self.code, r"'-e',\s*\"[^\"]*(?i:pass)")
        self.assertIn("Set-VncPassword $Name @('/usr/local/bin/nightjar-browser', 'setpass')", self.code)

    def test_password_not_in_url(self):
        url = re.search(r'\$url = "([^"]+)"', self.t).group(1)
        self.assertNotIn("password", url.lower())
        self.assertIn("resize=scale", url)

    def test_container_stopped_and_wiped_on_exit(self):
        fin = self.t.split("} finally {", 1)[1]
        self.assertIn("Stop-Relay $listener", fin)
        self.assertIn("wslc stop $Name", fin)


class BuildIntegration(unittest.TestCase):
    def setUp(self):
        self.t = read("build.ps1")

    def test_selftest_assertions_present(self):
        for name in ("no local DNS lookups", "never uses Tor's default ports", "hostnames only (remote DNS)",
                     "no background requests (phone-home)", "each site gets its own circuit",
                     "nothing listens outside 127.0.0.1", "RAM wipe ran on stop"):
            self.assertIn(name, self.t)

    def test_version_lookup_validated(self):
        self.assertIn("download-linux-x86_64.json", self.t)
        self.assertIn(r"-notmatch '^\d+(\.\d+)+$'", self.t)


if __name__ == "__main__":
    unittest.main()
