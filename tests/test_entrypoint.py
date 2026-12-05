"""zap/entrypoint.sh: exactly what ZAP is launched with, in every mode."""
import re
import unittest

from _util import EntrypointRunner, configs, dockerfile_env

R = None


def setUpModule():
    global R
    R = EntrypointRunner()
    if not R.bash:
        raise unittest.SkipTest("bash not found: entrypoint leak tests NOT run (set ZAPTOR_BASH)")


def tearDownModule():
    if R:
        R.cleanup()


REQUIRED_CONFIG = {
    "network.connection.socksProxy.enabled": "true",
    "network.connection.socksProxy.host": "172.30.99.2",
    "network.connection.socksProxy.port": "9050",
    "network.connection.socksProxy.version": "5",
    "network.connection.socksProxy.dns": "true",
    "network.connection.httpProxy.enabled": "false",
    "network.localServers.mainProxy.alpn.enabled": "false",
    "network.localServers.browserRequestAction": "BLOCK",
    "network.localServers.mainProxy.removeAcceptEncoding": "false",
    "api.disablekey": "false",
    "oast.activeScanService": "None",
    "oast.callback.localaddr": "127.0.0.1",
    "oast.callback.remoteaddr": "127.0.0.1",
    "start.checkForUpdates": "false",
    "start.checkAddonUpdates": "false",
    "start.installAddonUpdates": "false",
    "start.installScannerRules": "false",
    "start.downloadNewRelease": "false",
    "callhome.tel.enabled": "false",
    # Without this a fresh config resets the UA to ZAP's Chrome default
    # (found by build.ps1's live start-up check).
    "network.connection[@version]": "6",
}


class LaunchArguments(unittest.TestCase):
    def assert_anonymous(self, argv, jto):
        cfg = configs(argv)
        for k, v in REQUIRED_CONFIG.items():
            self.assertEqual(cfg.get(k), v, f"{k} must be {v}")
        self.assertEqual(cfg.get("network.connection.defaultUserAgent"),
                         dockerfile_env("zap/Dockerfile")["ZAP_USER_AGENT"])
        self.assertTrue(cfg.get("api.key"), "API key must never be empty")
        self.assertIn("-silent", argv)
        # JVM layer
        self.assertIn("-DsocksProxyHost=172.30.99.2", jto)
        self.assertIn("-DsocksProxyPort=9050", jto)
        self.assertIn("-DsocksProxyVersion=5", jto)  # 4 would mean local DNS
        self.assertNotRegex(jto, r"socksProxyVersion=4")
        self.assertIn("-Duser.timezone=UTC", jto)
        self.assertIn("-Djava.net.preferIPv4Stack=true", jto)

    def test_daemon(self):
        rc, argv, jto, err = R.run("daemon", env={"ZAP_API_KEY": "k" * 32})
        self.assertEqual(rc, 0, err)
        self.assert_anonymous(argv, jto)
        self.assertEqual(configs(argv)["api.key"], "k" * 32)
        self.assertIn("58431", argv)
        self.assertNotIn("8080", argv)

    def test_autorun(self):
        plan = R.write_plan("ok.yaml", "env:\n  contexts: []\njobs: []\n")
        rc, argv, jto, err = R.run("autorun", plan)
        self.assertEqual(rc, 0, err)
        self.assert_anonymous(argv, jto)

    def test_autorun_generates_unique_random_key(self):
        plan = R.write_plan("ok2.yaml", "jobs: []\n")
        k1 = configs(R.run("autorun", plan)[1])["api.key"]
        k2 = configs(R.run("autorun", plan)[1])["api.key"]
        self.assertRegex(k1, r"^[0-9a-f]{64}$")
        self.assertNotEqual(k1, k2)

    def test_passthrough_mode(self):
        rc, argv, jto, err = R.run("-cmd", "-version")
        self.assertEqual(rc, 0, err)
        self.assert_anonymous(argv, jto)

    def test_anon_args_come_last(self):
        # ZAP applies -config in order; ours must win.
        rc, argv, _, err = R.run("daemon", "-config", "scanner.threadPerHost=1", env={"ZAP_API_KEY": "x" * 32})
        self.assertEqual(rc, 0, err)
        user_idx = argv.index("scanner.threadPerHost=1")
        socks_idx = argv.index("network.connection.socksProxy.enabled=true")
        self.assertGreater(socks_idx, user_idx)


class RamOnlyState(unittest.TestCase):
    """Scan data lives in RAM (tmpfs) and is zeroed + deleted when ZAP exits."""

    def test_session_data_wiped_after_exit(self):
        rc, argv, _, err = R.run("-cmd", "-version")
        self.assertEqual(rc, 0, err)
        self.assertTrue(argv, "stub ZAP did not run")
        leftovers = [p for p in R.last_home.rglob("*")]
        self.assertEqual(leftovers, [], "files left in RAM home after exit")

    def test_wipe_happens_even_when_zap_fails(self):
        rc, _, _, err = R.run("-cmd", "-version", env={"STUB_RC": "3"})
        self.assertEqual(rc, 3, "ZAP's exit code must be passed through")
        self.assertEqual(list(R.last_home.rglob("*")), [])

    def test_no_wipe_when_home_is_not_tmpfs(self):
        # Never zero a disk-backed directory someone mounted on purpose.
        rc, _, _, err = R.run("-cmd", "-version", env={"TEST_IS_TMPFS": "0"})
        self.assertEqual(rc, 0, err)
        self.assertTrue((R.last_home / "session" / "zap.db").exists())

    def test_home_seeded_from_image_copy(self):
        # Seeding happens before ZAP starts; check via a non-tmpfs home so the
        # wipe doesn't remove the evidence.
        R.run("-cmd", "-version", env={"TEST_IS_TMPFS": "0"})
        self.assertTrue((R.last_home / ".ZAP" / "policies" / "Default Policy.policy").exists())

    def test_heap_sized_from_container_limit(self):
        _, argv, _, _ = R.run("-cmd", "-version")
        self.assertIn(f"-Xmx{4294967296 * 40 // 100 // 1048576}m", argv)

    def test_quiet_by_default_output_stays_in_ram(self):
        rc, argv, _, err = R.run("-cmd", "-version", env={"ZAPTOR_VERBOSE": "0", "TEST_IS_TMPFS": "0"})
        self.assertEqual(rc, 0, err)
        self.assertEqual(argv, [], "ZAP output must not reach the container log by default")
        console = R.last_home / "zaptor-console.log"
        self.assertTrue(console.exists())
        self.assertIn("ARG=-cmd", console.read_text(encoding="utf-8"))


class Refusals(unittest.TestCase):
    def test_hostname_gateway_refused(self):
        rc, argv, _, err = R.run("daemon", env={"ZAP_API_KEY": "x", "TOR_SOCKS_HOST": "tor-gw"})
        self.assertNotEqual(rc, 0)
        self.assertEqual(argv, [], "ZAP must not start")
        self.assertIn("IPv4 literal", err)

    def test_daemon_without_key_refused(self):
        rc, argv, _, err = R.run("daemon", env={"ZAP_API_KEY": None})
        self.assertNotEqual(rc, 0)
        self.assertEqual(argv, [])

    def test_protected_overrides_refused(self):
        attacks = [
            "network.connection.socksProxy.enabled=false",
            "network.connection.socksProxy.dns=false",
            "network.connection.httpProxy.enabled=true",
            "network.connection.defaultUserAgent=Custom",
            "network.localServers.mainProxy.alpn.enabled=true",
            "network.localServers.passThroughs.passThrough(0).authority=x",
            "api.disablekey=true",
            "oast.activeScanService=Interactsh",
            "scanner.pluginHeader=true",
            "spider.userAgent=Custom",
            "start.checkForUpdates=true",
            "callhome.tel.enabled=true",
            "network.connection[@version]=1",
        ]
        for a in attacks:
            with self.subTest(arg=a):
                rc, argv, _, err = R.run("daemon", "-config", a, env={"ZAP_API_KEY": "x" * 32})
                self.assertNotEqual(rc, 0)
                self.assertEqual(argv, [])
                self.assertIn("protected", err)
        for flag in ("-configfile", "-addoninstall", "-addonupdate"):
            with self.subTest(flag=flag):
                rc, argv, _, _ = R.run("-cmd", flag, "x")
                self.assertNotEqual(rc, 0)
                self.assertEqual(argv, [])

    def test_unsafe_plans_refused(self):
        bad = {
            "configs": "env:\n  configs:\n    network.connection.socksProxy.enabled: false\njobs: []\n",
            "proxy": "env:\n  proxy:\n    hostname: 10.0.0.1\n    port: 8080\njobs: []\n",
            "userAgent": "jobs:\n  - type: spider\n    parameters:\n      userAgent: curl/8\n",
            "pluginHeader": "jobs:\n  - type: activeScan\n    parameters:\n      injectPluginIdInHeader: true\n",
            "chrome": "jobs:\n  - type: spiderAjax\n    parameters:\n      browserId: chrome-headless\n",
        }
        for i, (name, text) in enumerate(bad.items()):
            with self.subTest(plan=name):
                rc, argv, _, err = R.run("autorun", R.write_plan(f"bad-{i}.yaml", text))
                self.assertNotEqual(rc, 0)
                self.assertEqual(argv, [])
                self.assertIn("Refusing plan", err)

    def test_comments_in_plans_are_ignored(self):
        plan = R.write_plan("commented.yaml", "# never set userAgent: x or proxy: y\njobs: []\n")
        rc, _, _, err = R.run("autorun", plan)
        self.assertEqual(rc, 0, err)

    def test_missing_plan_refused(self):
        rc, argv, _, _ = R.run("autorun", "/nonexistent/plan.yaml")
        self.assertNotEqual(rc, 0)
        self.assertEqual(argv, [])


if __name__ == "__main__":
    unittest.main()
