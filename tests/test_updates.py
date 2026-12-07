"""Every image upgrades its OS packages at build time, and build.ps1 refreshes
that layer at least daily. Old libraries (TLS, libc, the browser engines) are
a risk for an anonymity tool; build-time network use is allowed."""
import re
import unittest

from _util import read

# Dockerfile -> package-manager upgrade command expected in its final stage.
IMAGES = {
    "Dockerfile": "apk upgrade --no-cache",
    "ids/Dockerfile": "apk upgrade --no-cache",
    "zap/Dockerfile": "apt-get -y -o Dpkg::Options::=--force-confold upgrade",
    "browser/Dockerfile": "apt-get -y -o Dpkg::Options::=--force-confold upgrade",
}


def final_stage(text):
    code = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    return code.rsplit("\nFROM ", 1)[-1]


class ImageUpgrades(unittest.TestCase):
    def test_final_stage_upgrades_before_installing(self):
        for rel, upgrade in IMAGES.items():
            with self.subTest(image=rel):
                stage = final_stage(read(rel))
                self.assertIn(upgrade, stage, f"{rel}: no OS package upgrade")
                stamp = stage.find("ARG UPDATE_STAMP")
                self.assertGreaterEqual(stamp, 0, f"{rel}: ARG UPDATE_STAMP missing (layer would stay cached)")
                self.assertLess(stamp, stage.index(upgrade), f"{rel}: UPDATE_STAMP must come before the upgrade")
                install = re.search(r"apk add|apt-get install", stage)
                if install:
                    self.assertLess(stage.index(upgrade), install.start(), f"{rel}: upgrade must run before installs")

    def test_build_passes_daily_stamp_to_every_build(self):
        t = read("build.ps1")
        self.assertIn("$cacheArgs += @('--build-arg', \"UPDATE_STAMP=$([DateTime]::UtcNow.ToString('yyyy-MM-dd'))\")", t)
        builds = re.findall(r"Invoke-Engine build ([^\n]+)", t)
        self.assertEqual(len(builds), 4)
        for b in builds:
            self.assertTrue(b.startswith("@cacheArgs"), b)


if __name__ == "__main__":
    unittest.main()
