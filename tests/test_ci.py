"""GitHub Actions workflow: images are only published after every check passes,
with minimal permissions, pinned actions and no account names in the file."""
import re
import unittest

from _util import read

WF = ".github/workflows/build.yml"


class Workflow(unittest.TestCase):
    def setUp(self):
        self.t = read(WF)
        self.code = "\n".join(l.split(" #", 1)[0] for l in self.t.splitlines() if not l.lstrip().startswith("#"))

    def test_default_permissions_read_only(self):
        top = self.code.split("\njobs:", 1)[0]
        self.assertRegex(top, r"\npermissions:\n  contents: read\n")
        self.assertNotIn("write", top)

    def test_actions_pinned_to_commits(self):
        uses = re.findall(r"uses:\s*(\S+)", self.code)
        self.assertTrue(uses)
        for u in uses:
            self.assertRegex(u, r"@[0-9a-f]{40}$", f"{u} must be pinned to a full commit SHA")

    def test_checkout_does_not_keep_credentials(self):
        self.assertIn("persist-credentials: false", self.code)

    def test_full_checks_run_and_are_not_skipped(self):
        self.assertIn("./build.ps1 -Engine docker", self.code)
        self.assertNotRegex(self.code, r"-Skip(Tests|Verify)")

    def test_push_only_after_checks_and_never_for_pull_requests(self):
        build = self.code.split("  publish:", 1)[0]
        self.assertLess(build.index("./build.ps1"), build.index("docker push"))
        for job in ("Push this architecture", "publish:"):
            block = self.code.split(job, 1)[1][:400]
            self.assertIn("if: github.event_name == 'workflow_dispatch' || startsWith(github.ref, 'refs/tags/v')", block)
        self.assertIn("needs: build", self.code)

    def test_only_the_built_in_token(self):
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", self.code)), {"GITHUB_TOKEN"})

    def test_no_hard_coded_registry_owner(self):
        # The owner comes from GitHub at run time, never written into the repo.
        for ref in re.findall(r"ghcr\.io/(\S+)", self.code):
            self.assertTrue(ref.startswith("${GITHUB_REPOSITORY_OWNER,,}"), ref)


if __name__ == "__main__":
    unittest.main()
