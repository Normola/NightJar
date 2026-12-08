"""lib/vnc-relay.ps1: the loopback relay shared by browser/run.ps1 and zap/run.ps1 gui."""
import re
import unittest

from _util import read


def code_only(text):
    return "\n".join(l.split("#", 1)[0] if not l.lstrip().startswith("//") else "" for l in text.splitlines())


class VncRelay(unittest.TestCase):
    def setUp(self):
        self.t = read("lib/vnc-relay.ps1")
        self.code = code_only(self.t)

    def test_listens_on_loopback_only(self):
        self.assertIn("[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)", self.code)
        self.assertEqual(len(re.findall(r"TcpListener\]::new|HttpListener", self.code)), 1,
                         "exactly one listener, the loopback one")
        self.assertNotRegex(self.code, r"IPAddress\]::(Any|IPv6Any)|0\.0\.0\.0|'\+'|http://\*")

    def test_goes_through_exec_not_network(self):
        # Each viewer connection is carried over `wslc exec -i` stdin/stdout to
        # the container's own 127.0.0.1, never over a network.
        self.assertIn('"exec", "-i", container, "socat", "-", "TCP:127.0.0.1:" + innerPort', self.code)
        self.assertIn("[NightjarRelay]::Pump($Listener.AcceptTcpClient(), $Container, $InnerPort)", self.code)
        self.assertNotRegex(self.code, r"TcpClient\]::new|\.Connect\(", "the relay must not open network connections")

    def test_password_random_and_on_stdin_only(self):
        self.assertIn("[Security.Cryptography.RandomNumberGenerator]::GetInt32(", self.code)
        self.assertNotRegex(self.code, r"Get-Random|System\.Random")
        self.assertIn("$sp.StandardInput.WriteLine($password)", self.code)
        args = re.search(r"foreach \(\$a in (@\([^)]*\)[^)]*)\) \{ \$psi\.ArgumentList", self.code).group(1)
        self.assertNotIn("password", args.lower(), "password must not be a command-line argument")
        self.assertIn("throw", self.code.split("function Set-VncPassword", 1)[1].split("\n}", 1)[0])

    def test_stops_when_container_stops(self):
        loop = self.code.split("function Invoke-RelayLoop", 1)[1].split("\n}", 1)[0]
        self.assertIn("wslc container inspect $Container", loop)
        self.assertIn("return", loop)

    def test_stop_closes_listener_and_kills_pipes(self):
        stop = self.code.split("function Stop-Relay", 1)[1].split("\n}", 1)[0]
        self.assertIn("$Listener.Stop()", stop)
        self.assertIn("[NightjarRelay]::KillAll()", stop)


if __name__ == "__main__":
    unittest.main()
