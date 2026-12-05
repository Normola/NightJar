"""Shared helpers for the ZAPTOR leak-prevention tests. Stdlib only, offline."""
import ipaddress
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ZAP = ROOT / "zap"

# Must match zap/README.md network layout.
INTERNAL_NET = ipaddress.ip_network("172.30.99.0/24")


def read(rel):
    return (ROOT / rel).read_text(encoding="utf-8")


def torrc():
    """torrc as list of (option, value) with comments/blank lines removed."""
    out = []
    for line in read("torrc").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            opt, _, val = line.partition(" ")
            out.append((opt, val.strip()))
    return out


def dockerfile_env(rel):
    """Collect ENV key=value pairs (handles multi-line ENV with \\ and quotes)."""
    text = read(rel)
    # Join continuation lines, drop full-line comments inside continuations.
    lines, buf = [], ""
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith("#"):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
            continue
        lines.append(buf + s)
        buf = ""
    env = {}
    for l in lines:
        if l.startswith("ENV "):
            for k, v in re.findall(r'(\w+)=("[^"]*"|\S+)', l[4:]):
                env[k] = v.strip('"')
    return env


def firefox_prefs():
    return {
        m.group(1): m.group(2).strip().strip('"')
        for m in re.finditer(r'^\s*pref\("([^"]+)",\s*(.+?)\);', read("zap/firefox-zaptor.js"), re.M)
    }


def find_bash():
    """Prefer an explicit override, then Git Bash on Windows, then PATH.
    (On Windows, PATH 'bash' may be WSL's, which can't see Windows paths.)"""
    cands = [os.environ.get("ZAPTOR_BASH")]
    if os.name == "nt":
        for base in (os.environ.get("ProgramFiles"), os.environ.get("ProgramW6432"), r"C:\Program Files"):
            if base:
                cands.append(str(Path(base) / "Git" / "bin" / "bash.exe"))
    cands.append(shutil.which("bash"))
    for c in cands:
        if c and Path(c).exists() and "System32" not in c:
            return c
    return None


class EntrypointRunner:
    """Runs zap/entrypoint.sh with /zap/zap.sh replaced by a stub that records
    its argv and JAVA_TOOL_OPTIONS, so we can assert exactly what ZAP gets."""

    def __init__(self):
        self.bash = find_bash()
        self.tmp = Path(tempfile.mkdtemp(prefix="zaptor-test-"))
        stub = self.tmp / "zap.sh"
        # Records argv/JVM opts, leaves a "session DB" in $HOME (to prove the
        # wipe), and exits with STUB_RC.
        stub.write_text(
            '#!/bin/bash\nprintf "JTO=%s\\n" "$JAVA_TOOL_OPTIONS"\nfor a in "$@"; do printf "ARG=%s\\n" "$a"; done\n'
            'mkdir -p "$HOME/session" && printf "GET https://target.example/secret\\n" > "$HOME/session/zap.db"\n'
            'exit "${STUB_RC:-0}"\n',
            encoding="utf-8", newline="\n",
        )
        stub.chmod(0o755)  # Linux needs the exec bit; Windows ignores it
        self.seed = self.tmp / "seed"
        (self.seed / ".ZAP" / "policies").mkdir(parents=True)
        (self.seed / ".ZAP" / "policies" / "Default Policy.policy").write_text("<policy/>", encoding="utf-8")
        self.cgroup = self.tmp / "memory.max"
        self.cgroup.write_text("4294967296\n", encoding="utf-8")
        src = read("zap/entrypoint.sh")
        replacements = {
            "/zap/zap.sh": self._p(stub),
            "$(hostname -i 2>/dev/null | awk '{print $1}')": "172.30.99.10",
            "SEED_HOME=/opt/zaptor-home": f"SEED_HOME={self._p(self.seed)}",
            # NEVER let the test wipe the real /tmp (on Git Bash that is the user's temp dir).
            'WIPE_DIRS=("$HOME" /tmp)': 'WIPE_DIRS=("$HOME")',
            "CGROUP_MEM_FILES=(/sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes)":
                f"CGROUP_MEM_FILES=({self._p(self.cgroup)})",
            'is_tmpfs() { grep -qs " ${1%/} tmpfs " /proc/mounts; }': 'is_tmpfs() { [ "${TEST_IS_TMPFS:-1}" = 1 ]; }',
        }
        for old, new in replacements.items():
            if old not in src:
                raise AssertionError(f"entrypoint.sh changed; test hook not found: {old!r}")
            src = src.replace(old, new)
        self.script = self.tmp / "entrypoint.sh"
        self.script.write_text(src, encoding="utf-8", newline="\n")
        self.runs = 0

    @staticmethod
    def _p(path):
        return str(path).replace("\\", "/")

    def new_home(self):
        self.runs += 1
        home = self.tmp / f"home{self.runs}"
        home.mkdir()
        return home

    def run(self, *args, env=None, home=None):
        self.last_home = home or self.new_home()
        base = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "HOME": self._p(self.last_home),
            "ZAPTOR_VERBOSE": "1",
            "TOR_SOCKS_HOST": "172.30.99.2",
            "TOR_SOCKS_PORT": "9050",
            "TOR_SOCKS_USER": "zap",
            "ZAP_PORT": "58431",
            "ZAP_USER_AGENT": dockerfile_env("zap/Dockerfile")["ZAP_USER_AGENT"],
        }
        base.update(env or {})
        base = {k: v for k, v in base.items() if v is not None}
        p = subprocess.run(
            [self.bash, self._p(self.script), *args],
            env=base, capture_output=True, text=True, timeout=30,
        )
        argv = [l[4:] for l in p.stdout.splitlines() if l.startswith("ARG=")]
        jto = next((l[4:] for l in p.stdout.splitlines() if l.startswith("JTO=")), "")
        return p.returncode, argv, jto, p.stderr

    def write_plan(self, name, text):
        f = self.tmp / name
        f.write_text(text, encoding="utf-8", newline="\n")
        return self._p(f)

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def configs(argv):
    """-config key=value pairs in order (later wins, like ZAP)."""
    out = {}
    for i, a in enumerate(argv[:-1]):
        if a == "-config":
            k, _, v = argv[i + 1].partition("=")
            out[k] = v
    return out
