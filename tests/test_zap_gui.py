"""ZAP desktop UI (zap/run.ps1 gui): display, entrypoint, run script and build checks."""
import ipaddress
import re
import unittest

from _util import INTERNAL_NET, read

GEOMETRIES = {"1280x800", "1400x900", "1600x900", "1920x1080"}


def code_only(text):
    return "\n".join(l.split("#", 1)[0] for l in text.splitlines())


class ZapGuiImage(unittest.TestCase):
    def setUp(self):
        self.t = code_only(read("zap/Dockerfile"))

    def test_desktop_addons_and_webswing_removed(self):
        for p in ("/zap/plugin/hud-*.zap", "/zap/plugin/onlineMenu-*.zap",
                  "/home/zap/.ZAP/plugin/hud-*", "/home/zap/.ZAP/plugin/onlineMenu-*",
                  "/zap/webswing", "/zap/zap-webswing.sh"):
            self.assertIn(p, self.t)

    def test_novnc_scales_on_viewer_side(self):
        self.assertIn('"resize": "scale"', self.t)
        self.assertIn("/usr/share/novnc/mandatory.json", self.t)

    def test_only_zap_main_window_maximized(self):
        # A maximized browser would show pages the exact display size.
        rc = re.sub(r"<!--.*?-->", "", read("zap/openbox-rc.xml"), flags=re.S)
        apps = re.findall(r"<application\b([^>]*)>(.*?)</application>", rc, re.S)
        self.assertEqual(len(apps), 1)
        attrs, body = apps[0]
        self.assertIn('class="org-zaproxy-zap-ZAP"', attrs)
        self.assertIn('type="normal"', attrs)
        self.assertNotRegex(attrs, r'(name|class|title|role)="[^"]*[*?]', "no wildcard matches")
        self.assertIn("<maximized>yes</maximized>", body)

    def test_display_files_installed(self):
        self.assertIn("openbox-rc.xml /etc/zaptor/openbox-rc.xml", self.t)
        self.assertIn("checks/gui-selftest.py /opt/zaptor-checks/gui-selftest.py", self.t)


class ZapGuiEntrypoint(unittest.TestCase):
    def setUp(self):
        self.code = code_only(read("zap/entrypoint.sh"))
        self.display = self.code.split("start_display() {", 1)[1].split("\n}", 1)[0]
        self.gui = re.search(r"\n  gui\)\n(.*?)\n    ;;", self.code, re.S).group(1)

    def test_vnc_localhost_password_no_clipboard_no_resize(self):
        for f in ("-interface 127.0.0.1", "-nolisten tcp", "-SecurityTypes VncAuth", "-PasswordFile",
                  '-AcceptCutText="$clip"', '-SendCutText="$clip"', "-SendPrimary=0", "-SetPrimary=0",
                  "-AcceptSetDesktopSize=0"):
            self.assertIn(f, self.display)
        self.assertNotRegex(self.display, r"SecurityTypes\s+\S*None")

    def test_clipboard_off_unless_asked(self):
        case = re.search(r'case "\$\{ZAPTOR_CLIPBOARD:-0\}" in\n(.*?)\n  esac', self.display, re.S)
        self.assertTrue(case, "ZAPTOR_CLIPBOARD must default to 0")
        body = case.group(1)
        self.assertRegex(body, r"(?m)^\s*0\) clip=0 ;;")
        self.assertRegex(body, r"(?m)^\s*1\) clip=1;")
        self.assertRegex(body, r"(?m)^\s*\*\) .*exit 1 ;;", "anything else must be refused")
        self.assertEqual(len(re.findall(r"clip=1", self.display)), 1)
        self.assertNotRegex(self.display, r"-(SendPrimary|SetPrimary)=(1|\"?\$)", "PRIMARY never crosses")

    def test_run_script_clipboard_switch_default_off(self):
        t = read("zap/run.ps1")
        self.assertIn("[switch]$Clipboard", t)
        self.assertIn('"ZAPTOR_CLIPBOARD=$(if ($Clipboard) { 1 } else { 0 })"', t)
        self.assertEqual(len(re.findall(r"ZAPTOR_CLIPBOARD=", t)), 1)

    def test_websockify_localhost_only(self):
        m = re.search(r"websockify .*", self.display).group(0)
        self.assertIn('127.0.0.1:"$WEB_PORT" 127.0.0.1:"$VNC_PORT"', m)
        self.assertNotRegex(m, r"0\.0\.0\.0|--cert|--token")

    def test_display_needs_ram_tmpfs(self):
        self.assertIn('is_tmpfs "$HOME" ||', self.display)
        self.assertIn("is_tmpfs /tmp ||", self.display)

    def test_password_from_stdin_only(self):
        block = read("zap/entrypoint.sh").split('if [ "$mode" = setpass ]; then', 1)[1].split("\nfi", 1)[0]
        self.assertIn("read -r pw", block)
        self.assertIn('tmpfs " /proc/mounts', block)
        self.assertIn("vncpasswd -f", block)
        self.assertIn('-ge 8', block)

    def test_geometry_whitelist_matches_run_script(self):
        allowed = set(re.search(r"\n\s*([\dx|]+)\) ;;", self.display).group(1).split("|"))
        self.assertEqual(allowed, GEOMETRIES)
        vs = re.search(r"ValidateSet\(([^)]*1600x900[^)]*)\)", read("zap/run.ps1")).group(1)
        self.assertEqual(set(re.findall(r"'([^']+)'", vs)), GEOMETRIES)

    def test_gui_proxy_and_api_on_loopback_with_anon_args(self):
        self.assertIn("start_display", self.gui)
        self.assertIn('-host 127.0.0.1 -port "${ZAP_PORT}"', self.gui)
        self.assertIn('"${ANON_ARGS[@]}"', self.gui)
        self.assertNotIn("user_args", self.gui, "gui takes no extra arguments")
        self.assertNotRegex(self.gui, r"0\.0\.0\.0|api\.addrs")

    def test_session_not_persisted_and_no_blocking_prompt(self):
        # 3 = do not persist (the session stays in RAM and is wiped);
        # without these, start-up blocks on a modal dialog.
        self.assertIn("-config database.newsession=3", self.gui)
        self.assertIn("-config database.newsessionprompt=false", self.gui)

    def test_display_stopped_with_zap(self):
        self.assertIn('[ -n "$DISPLAY_PIDS" ] && kill $DISPLAY_PIDS', self.code)


class ZapGuiRunScript(unittest.TestCase):
    def setUp(self):
        self.t = read("zap/run.ps1")
        self.code = code_only(self.t)
        self.gui = self.code.split("if ($Mode -eq 'gui') {", 1)[1]
        self.drift = self.gui.split("function Get-ZapDrift {", 1)[1].split("\n    }\n", 1)[0]

    def test_gui_ip_in_internal_net_and_distinct(self):
        ips = dict(re.findall(r"(\w+) = '(172\.30\.99\.\d+)'", self.t.split("$ZapIp", 1)[1].split("\n", 1)[0]))
        self.assertIn(ipaddress.ip_address(ips["gui"]), INTERNAL_NET)
        others = {"172.30.99.2", "172.30.99.20", ips["daemon"], ips["recon"]}
        self.assertNotIn(ips["gui"], others)

    def test_relay_shared_and_loopback(self):
        self.assertIn(r". (Join-Path $PSScriptRoot '..\lib\vnc-relay.ps1')", self.gui)
        self.assertIn("$listener = New-LoopbackListener $Port", self.gui)
        self.assertNotRegex(self.code, r"TcpListener|HttpListener|IPAddress\]::(Any|IPv6Any)|0\.0\.0\.0")
        self.assertIn("Invoke-RelayLoop $listener $Name $InnerPort", self.gui)

    def test_password_on_stdin(self):
        self.assertIn("Set-VncPassword $Name @('/usr/local/bin/zaptor-entrypoint.sh', 'setpass')", self.gui)
        self.assertNotRegex(self.code, r"'-e',\s*\"[^\"]*(?i:pass)")

    def test_password_not_in_url(self):
        url = re.search(r'\$url = "([^"]+)"', self.gui).group(1)
        self.assertNotIn("password", url.lower())

    def test_gui_uses_safe_flags_and_random_key(self):
        block = self.code.split("'gui' {", 1)[1].split("\n    }", 1)[0]
        self.assertIn("RandomNumberGenerator]::Fill", block)
        self.assertIn("$SafeFlags = @('-d', '--name', 'zap-gui') + $SafeFlags", block)
        self.assertIn("wslc run @SafeFlags @envArgs @mounts $Image @cmd", self.gui)

    def test_drift_check_covers_locked_settings(self):
        for key in (".isSocksProxyEnabled", ".getSocksProxy", "$GatewayIp", "'9050'", ".version", ".useDns",
                    ".isHttpProxyEnabled", ".getPassThroughs", ".getDefaultUserAgent", "$script:ExpectedUa",
                    ".InjectPluginIdInHeader", "$script:BaselineAddons", "'hud'"):
            self.assertIn(key, self.drift)

    def test_drift_check_fails_closed(self):
        # Compare to the one safe value (-ne), so a missing value is drift too.
        self.assertIn("\"$($en.isSocksProxyEnabled)\" -ne 'true'", self.drift)
        self.assertIn("isHttpProxyEnabled)\" -ne 'false'", self.drift)
        self.assertIn("InjectPluginIdInHeader)\" -ne 'false'", self.drift)
        self.assertIn("$null -eq $pt.getPassThroughs", self.drift)

    def test_addon_ids_ignore_missing_list(self):
        # Piping a missing list into ForEach-Object yields one $null "id",
        # which once made the baseline [$null] and hid every add-on.
        fn = self.gui.split("function Get-ZapAddonIds {", 1)[1].split("\n    }", 1)[0]
        self.assertIn("Where-Object { $_ -and $_.id }", fn)
        self.assertIn("$script:BaselineAddons = Get-ZapAddonIds", self.gui)
        self.assertIn("$ids = Get-ZapAddonIds", self.drift)
        self.assertIn("if ($ids.Count -eq 0) { return $null }", self.drift)

    def test_no_answer_is_not_a_clean_start(self):
        self.assertIn("if ($null -eq $first) {", self.gui)
        self.assertIn("Stop-Run \"ZAP's API did not answer", self.gui.split("if ($null -eq $first) {", 1)[1])
        self.assertIn("return ,$d", self.drift)

    def test_refuses_to_start_with_drift_and_warns_while_running(self):
        self.assertIn('if ($first.Count -gt 0) { Stop-Run', self.gui)
        self.assertIn("-OnTick {", self.gui)
        self.assertIn("$now = Get-ZapDrift", self.gui)

    def test_stopped_and_wiped_on_exit(self):
        fin = self.gui.split("} finally {", 1)[1]
        self.assertIn("Stop-Relay $listener", fin)
        self.assertIn("wslc stop $Name", fin)


class ZapGuiBuild(unittest.TestCase):
    def test_selftest_assertions_present(self):
        t = read("build.ps1")
        self.assertIn("/opt/zaptor-checks/gui-selftest.py", t)
        for name in ("desktop UI starts and API answers (no blocking dialog)", "no requests while idle (phone-home)",
                     "desktop add-ons absent (hud, onlineMenu)", "request went over SOCKS5 with remote DNS",
                     "desktop add-ons removed (hud, onlineMenu), no Webswing", "gui refuses to run without RAM tmpfs",
                     "clipboard off by default (Xvnc flags)"):
            self.assertIn(name, t)


if __name__ == "__main__":
    unittest.main()
