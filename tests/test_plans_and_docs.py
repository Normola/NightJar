"""Automation plans, documented run commands and repo hygiene."""
import getpass
import os
import re
import shutil
import socket
import subprocess
import unittest

from _util import EntrypointRunner, ROOT, ZAP, read

PLANS = sorted((ZAP / "plans").glob("*.y*ml"))
SHIPPED = [p for p in ROOT.rglob("*") if p.is_file()
           and ".git" not in p.parts and "__pycache__" not in p.parts
           and p.suffix in ("", ".sh", ".ps1", ".py", ".js", ".yaml", ".yml", ".md", ".rules", ".html", ".xml")
           or p.name in ("Dockerfile", "torrc")]


def strip_comments(text):
    return "\n".join(l.split("#", 1)[0] for l in text.splitlines())


class Plans(unittest.TestCase):
    def test_plans_exist(self):
        self.assertTrue(PLANS)

    def test_plans_pass_entrypoint_guard(self):
        r = EntrypointRunner()
        if not r.bash:
            self.skipTest("bash not found")
        try:
            for p in PLANS:
                with self.subTest(plan=p.name):
                    rc, _, _, err = r.run("autorun", r._p(p))
                    self.assertEqual(rc, 0, err)
        finally:
            r.cleanup()

    def test_recon_plan_is_non_attacking(self):
        t = strip_comments(read("zap/plans/recon-api-discovery.yaml"))
        self.assertNotRegex(t, r"type:\s*activeScan\b")
        self.assertNotRegex(t, r"type:\s*(openapi|graphql|soap|postman|import)\b",
                            "spec importers fetch remote refs outside HttpSender")
        for k, v in {"processForm": "false", "postForm": "false", "randomInputs": "false",
                     "inScopeOnly": "true", "clickDefaultElems": "false",
                     "browserId": "firefox-headless", "enableExtensions": "false"}.items():
            self.assertRegex(t, rf"\b{k}:\s*{v}\b", f"{k} must be {v}")
        self.assertNotRegex(t, r"template:\s*modern", "modern report pulls Google Fonts")

    def test_exports_valid_for_zap(self):
        # ZAP 2.17 exports the sites tree as YAML only; anything else fails the
        # plan (failOnError) before the outputs are written.
        for p in PLANS:
            t = strip_comments(p.read_text(encoding="utf-8"))
            jobs = [j for j in re.split(r"(?m)^\s*- type:\s*", t)[1:] if j.startswith("export")]
            self.assertTrue(jobs or "type: export" not in t, f"{p.name}: export jobs not parsed")
            for job in jobs:
                typ = re.search(r"\btype:\s*(\S+)", job).group(1)
                src = re.search(r"source:\s*(\S+)", job)
                if src and src.group(1).lower() == "sitestree":
                    with self.subTest(plan=p.name):
                        self.assertEqual(typ, "yaml", "sitestree export must be type yaml")


class DocumentedCommands(unittest.TestCase):
    def run_commands(self):
        """Every 'wslc run' / 'docker run' command in the docs, line-continuations joined."""
        cmds = []
        for md in ROOT.rglob("*.md"):
            if md.name == "CLAUDE.md":
                continue
            text = re.sub(r"`\r?\n\s*", " ", md.read_text(encoding="utf-8"))  # PowerShell continuations
            for line in text.splitlines():
                if re.search(r"\b(wslc|docker)\s+run\b", line) and not line.lstrip().startswith(("Don", "#")):
                    cmds.append((md.name, line.strip()))
        return cmds

    def test_never_publish_ports(self):
        for name, c in self.run_commands():
            with self.subTest(cmd=c[:80]):
                self.assertNotRegex(c, r"(\s-p\s|--publish)", f"{name}: publishes a port")

    def test_docs_never_run_zap_directly(self):
        # ZAP must be started via zap/run.ps1, where the safety flags live.
        for name, c in self.run_commands():
            self.assertNotIn("zaptor-zap", c, f"{name}: start ZAP via run.ps1, not wslc run")

    def test_no_privileged_anywhere(self):
        for name, c in self.run_commands():
            self.assertNotRegex(c, r"--privileged|--cap-add|--network\s+host")


class RunScript(unittest.TestCase):
    """zap/run.ps1 is the only supported way to start ZAP: lock in its flags."""

    def setUp(self):
        self.t = read("zap/run.ps1")
        # The $SafeFlags array literal, comments stripped.
        block = self.t.split("$SafeFlags = @(", 1)[1].split("\n)", 1)[0]
        self.flags = " ".join(l.split("#", 1)[0].strip() for l in block.splitlines())

    def flag(self, name, value):
        self.assertIn(f"'{name}', {value}", self.flags, f"run.ps1 must pass {name} {value}")

    def test_network_isolation(self):
        self.flag("--network", "$Network")
        self.assertRegex(self.t, r"\$Network\s*=\s*'zaptor-int'")
        self.assertIn("-not $net.Internal", self.t, "must refuse a non-internal network")
        self.assertIn("--internal", self.t)

    def test_dns_and_identity(self):
        self.flag("--dns", "'127.0.0.1'")
        self.flag("--dns-search", "'.'")
        self.flag("--hostname", "'WORKSTATION'")

    def test_ram_only_state(self):
        for mount in ("/home/zap", "/tmp"):
            m = re.search(rf"'--tmpfs', '{re.escape(mount)}:([^']+)'", self.flags)
            self.assertTrue(m, f"{mount} must be tmpfs")
            opts = m.group(1).split(",")
            for o in ("rw", "exec", "uid=1000", "gid=1000", "mode=0700"):
                self.assertIn(o, opts, f"{mount} tmpfs needs {o}")
        self.assertIn("'--stop-timeout'", self.flags)
        self.assertIn("'--memory'", self.flags)
        self.assertIn("'--rm'", self.flags)

    def test_no_published_ports_or_privileges(self):
        code = "\n".join(l.split("#", 1)[0] for l in self.t.splitlines())
        self.assertNotRegex(code, r"'(-p|--publish|-P|--publish-all)'")
        self.assertNotRegex(code, r"--privileged|--cap-add|'--network',\s*'host'")

    def test_gateway_checked_before_start(self):
        self.assertIn("healthy", self.t)
        self.assertRegex(self.t, r"\$GatewayIp\s*=\s*'172\.30\.99\.2'")

    def test_zap_ips_in_internal_net(self):
        import ipaddress
        from _util import INTERNAL_NET
        for ip in re.findall(r"'(172\.30\.99\.\d+)'", self.t):
            self.assertIn(ipaddress.ip_address(ip), INTERNAL_NET)



class RepoHygiene(unittest.TestCase):
    """No operator identity in anything that could be committed or shipped.
    Identity values are read from this machine at test time, never stored."""

    def identity_strings(self):
        vals = set()
        for f in (getpass.getuser, socket.gethostname):
            try:
                vals.add(f())
            except Exception:
                pass
        for var in ("USERNAME", "USER", "COMPUTERNAME", "USERDOMAIN"):
            if os.environ.get(var):
                vals.add(os.environ[var])
        for key in ("user.email", "user.name"):
            try:
                out = subprocess.run(["git", "config", "--global", key], capture_output=True, text=True, timeout=10)
                if out.stdout.strip():
                    vals.add(out.stdout.strip())
            except Exception:
                pass
        # Ignore generic values that would match everywhere. "runner" is the
        # account name on GitHub's CI machines, and a word the workflow uses.
        return {v for v in vals if len(v) >= 4 and v.lower() not in
                ("root", "user", "admin", "localhost", "workgroup", "zap", "runner")}

    def test_no_local_identity_in_repo(self):
        # Whole-word match; the failure message deliberately never prints the
        # matched value (test logs must not leak it either).
        pats = [re.compile(rf"(?<![\w.-]){re.escape(v)}(?![\w-])", re.I) for v in self.identity_strings()]
        for p in SHIPPED:
            text = p.read_text(encoding="utf-8", errors="ignore")
            for i, pat in enumerate(pats):
                self.assertFalse(pat.search(text), f"{p.relative_to(ROOT)} contains local identity value #{i}")

    def test_no_user_profile_paths(self):
        for p in SHIPPED:
            t = p.read_text(encoding="utf-8", errors="ignore")
            self.assertNotRegex(t, r"(?i)[a-z]:[\\/]+users[\\/]+(?!public|<)[^\\/\s'\"]+", f"{p.relative_to(ROOT)}")
            self.assertNotRegex(t, r"/home/(?!zap\b)[a-z][\w-]+/", f"{p.relative_to(ROOT)}")

    def test_no_real_emails(self):
        # torproject.org: the Tor Browser signing key is looked up by its public address.
        allowed = r"(example\.(com|org|net)|anthropic\.com|@torproject\.org)$"
        for p in SHIPPED:
            for e in re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", p.read_text(encoding="utf-8", errors="ignore")):
                if "/" in e or e.endswith((".yaml", ".js", ".zap")):
                    continue
                self.assertRegex(e.lower(), allowed, f"{p.relative_to(ROOT)}: {e}")

    def test_no_public_resolvers(self):
        for p in SHIPPED:
            if p.name.startswith("test_") or p.name == "CLAUDE.md":  # CLAUDE.md names them as forbidden
                continue
            t = p.read_text(encoding="utf-8", errors="ignore")
            self.assertNotRegex(t, r"\b(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|208\.67\.222\.222)\b",
                                f"{p.relative_to(ROOT)} references a public DNS resolver")

    def check_ignore(self, paths):
        """Paths git would ignore, per the repo's .gitignore (no index needed)."""
        if not shutil.which("git"):
            self.skipTest("git not found")
        r = subprocess.run(["git", "-C", str(ROOT), "check-ignore", "--no-index", "--stdin"],
                           input="\n".join(paths).encode(), capture_output=True, timeout=30)  # bytes: no CRLF
        self.assertIn(r.returncode, (0, 1), r.stderr.decode(errors="replace"))
        return set(r.stdout.decode().splitlines())

    def test_gitignore_keeps_run_output_and_secrets_out(self):
        sensitive = [
            "zap/out/traffic.har", "zap/out/urls.txt", "zap/out/passive-alerts.json", "out/endpoints.json",
            "capture.pcap", "ids/eve.json", "tor-data/state", "control_auth_cookie",
            "hs_ed25519_secret_key", "bridges.txt", "private/my-bridges.txt", ".env", ".claude/settings.local.json", "tests/__pycache__/x.pyc",
        ]
        self.assertEqual(set(sensitive) - self.check_ignore(sensitive), set(), "not ignored")

    def test_gitignore_keeps_project_files(self):
        files = [str(p.relative_to(ROOT)).replace("\\", "/") for p in SHIPPED
                 if "__pycache__" not in p.parts and "out" not in p.parts]
        files += [".gitignore", ".gitattributes"]
        self.assertEqual(self.check_ignore(files), set(), "project files would be ignored")

    def test_lf_line_endings_for_container_files(self):
        for rel in ("torrc", "healthcheck.sh", "tor-entrypoint.sh", "Dockerfile", "zap/Dockerfile", "zap/entrypoint.sh",
                    "zap/firefox-zaptor.js", "ids/Dockerfile", "ids/entrypoint.sh", "ids/suricata.yaml",
                    "ids/zaptor.rules", "browser/Dockerfile", "browser/entrypoint.sh", "browser/openbox-rc.xml",
                    "browser/checks/selftest.py", "zap/openbox-rc.xml", "zap/checks/gui-selftest.py", "ids/flowlog.yaml", "zap/wordlists/seclists.lock",
                    *[str(p.relative_to(ROOT)) for p in PLANS]):
            self.assertNotIn(b"\r", (ROOT / rel).read_bytes(), f"{rel} has CRLF")


if __name__ == "__main__":
    unittest.main()
