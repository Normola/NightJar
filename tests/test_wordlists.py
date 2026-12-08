"""Wordlists packaged with ZAP: pinned, hash-checked, read-only, private lists kept out of git."""
import re
import shutil
import subprocess
import unittest

from _util import ROOT, read

LOCK = "zap/wordlists/seclists.lock"


def code_only(text):
    return "\n".join(l.split("#", 1)[0] for l in text.splitlines())


class SecListsLock(unittest.TestCase):
    def setUp(self):
        self.lines = [l for l in read(LOCK).splitlines() if l and not l.startswith("#")]

    def test_pinned_commit(self):
        commits = [l.split()[1] for l in self.lines if l.startswith("commit ")]
        self.assertEqual(len(commits), 1)
        self.assertRegex(commits[0], r"^[0-9a-f]{40}$", "pin a full commit id, not a branch or tag")

    def test_every_file_hashed(self):
        entries = [l for l in self.lines if not l.startswith("commit ")]
        self.assertGreater(len(entries), 20)
        for e in entries:
            with self.subTest(entry=e):
                m = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._/+-]+)", e)
                self.assertTrue(m, "each line: <sha256>  <path>")
                path = m.group(2)
                self.assertFalse(path.startswith("/") or ".." in path.split("/"), "relative paths only")
        self.assertIn("LICENSE", [e.split()[1] for e in entries], "ship the licence with the lists")


class WordlistsInImage(unittest.TestCase):
    def setUp(self):
        self.t = read("zap/Dockerfile")
        self.code = code_only(self.t)
        self.stage = self.code.split("AS wordlists", 1)[1].split("\nFROM ", 1)[0]
        self.final = self.code.split("\nFROM ${ZAP_IMAGE}", 1)[1]

    def test_fetch_is_https_pinned_and_verified(self):
        s = self.stage
        self.assertIn("COPY wordlists/seclists.lock", s)
        self.assertEqual(s.count("-c protocol.allow=never -c protocol.https.allow=always"), 2,
                         "every git network command must be HTTPS-only")
        self.assertIn("https://github.com/danielmiessler/SecLists.git", s)
        self.assertIn('[ "$(git rev-parse HEAD)" = "$commit" ]', s)
        self.assertIn("| sha256sum -c -", s)
        self.assertNotRegex(s, r"\bcurl\b|\bwget\b|http://")

    def test_runtime_stage_only_copies(self):
        self.assertIn("COPY --from=wordlists --chown=root:root /out/ /opt/wordlists/", self.final)
        self.assertNotRegex(self.final, r"\bgit (clone|fetch)\b|SecLists\.git")

    def test_read_only_and_linked_not_copied(self):
        self.assertIn("chmod -R u=rwX,go=rX /opt/wordlists", self.final)
        self.assertIn('ln -s /opt/wordlists/seclists "$z/fuzzers/seclists"', self.final)
        self.assertIn('ln -s /opt/wordlists/custom "$z/fuzzers/custom"', self.final)
        self.assertRegex(self.final, r'ln -s "\$f" "\$z/dirbuster/seclists-')
        # The links must exist before the RAM-home seed is taken.
        self.assertLess(self.final.index("ln -s /opt/wordlists/seclists"),
                        self.final.index("cp -a /home/zap /opt/zaptor-home"))

    def test_wipe_never_follows_links_into_the_lists(self):
        ep = read("zap/entrypoint.sh")
        self.assertIn('find "$d" -xdev -type f -print0', ep)
        self.assertNotRegex(code_only(ep), r"find -L|-follow|cp -L|cp -rL")
        self.assertIn('cp -a "$SEED_HOME/." "$HOME/"', ep, "seed copy must keep links as links")

    def test_build_checks_present(self):
        b = read("build.ps1")
        for name in ("wordlists match the pinned lock (SHA-256)", "wordlists read-only for ZAP",
                     "wordlists linked into Fuzzer and Forced Browse",
                     "wordlists linked in the RAM home (as links, no copy)"):
            self.assertIn(name, b)


class CustomListsStayLocal(unittest.TestCase):
    def test_custom_lists_ignored_readme_kept(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("git not found")
        paths = ["zap/wordlists/custom/targets.txt", "zap/wordlists/custom/sub/x.txt",
                 "zap/wordlists/custom/README.md"]
        r = subprocess.run([git, "-C", str(ROOT), "check-ignore", "--stdin"],
                           input="\n".join(paths).encode(), capture_output=True, timeout=30)
        ignored = set(r.stdout.decode().split())
        self.assertIn("zap/wordlists/custom/targets.txt", ignored)
        self.assertIn("zap/wordlists/custom/sub/x.txt", ignored)
        self.assertNotIn("zap/wordlists/custom/README.md", ignored)

    def test_readme_not_shipped_in_image(self):
        self.assertIn("rm -f /opt/wordlists/custom/README.md", read("zap/Dockerfile"))


if __name__ == "__main__":
    unittest.main()
