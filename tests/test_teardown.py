"""teardown.ps1: stops clients, then the IDS, then the gateway; never touches the guards."""
import re
import unittest

from _util import read


def code_only(text):
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    return "\n".join(l.split("#", 1)[0] for l in text.splitlines())


class Teardown(unittest.TestCase):
    def setUp(self):
        self.code = code_only(read("teardown.ps1"))

    def test_never_removes_guards_volume(self):
        self.assertNotRegex(self.code, r"volume\s+(rm|remove|prune)|system\s+prune|--volumes|'-v'|\s-v\s")
        self.assertNotIn("tor-data", self.code.replace("The tor-data volume (entry guards) was kept", ""))

    def test_order_clients_then_ids_then_gateway(self):
        c = self.code
        clients = c.index("foreach ($c in $clients) { Stop-Container $c }")
        ids = c.index("Stop-Container $Ids")
        gw = c.index("Stop-Container $Gateway")
        self.assertLess(clients, ids)
        self.assertLess(ids, gw)

    def test_finds_every_client(self):
        for n in ("'nightjar-browser'", "'zap-gui'", "'zap'"):
            self.assertIn(n, self.code)
        self.assertIn("'^(zaptor-zap|nightjar-browser)(:|$)'", self.code)
        self.assertIn("wslc container ls --all --format json", self.code)

    def test_graceful_stop_before_force(self):
        fn = self.code.split("function Stop-Container", 1)[1].split("\n}", 1)[0]
        self.assertLess(fn.index("wslc stop $Name"), fn.index("wslc rm -f $Name"),
                        "stop gracefully first so the RAM wipes run")
        self.assertNotRegex(fn, r"wslc (stop|kill)\s+(-t|--time|-s|--signal)", "use each container's own stop time-out")

    def test_network_only_on_request(self):
        rm = self.code.index("wslc network rm")
        self.assertIn("if ($RemoveNetwork) {", self.code[:rm])


if __name__ == "__main__":
    unittest.main()
