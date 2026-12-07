#!/bin/bash
# NightJar sandboxed Tor Browser.
#
# Modes:
#   live [URL...]   start the display and Tor Browser (default)
#   policies        validate the settings and print the browser policies (tests)
#   setpass         read a VNC password on stdin and store it (used by run.ps1)
#   selftest        offline self-test (build.ps1, --network none)
set -euo pipefail

die() { echo "nightjar-browser: refusing to start: $*" >&2; exit 1; }
say() { echo "nightjar-browser: $*"; }

TB=/opt/tor-browser/Browser
POLICY_DIR=/tmp/nightjar
VNC_DIR="$HOME/.vnc"
VNC_PORT=5901
WEB_PORT=6080
WIPE_DIRS=("$HOME" /tmp)

is_tmpfs() { grep -qs " ${1%/} tmpfs " /proc/mounts; }

# --- Gateway address: IPv4 literal (no DNS), private or loopback only --------
check_socks() {
  local h="${TOR_SOCKS_HOST:-}" p="${TOR_SOCKS_PORT:-}" a b c d
  [[ "$h" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] \
    || die "TOR_SOCKS_HOST must be an IPv4 literal, got '$h'"
  a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]} c=${BASH_REMATCH[3]} d=${BASH_REMATCH[4]}
  for o in "$a" "$b" "$c" "$d"; do [ "$o" -le 255 ] || die "TOR_SOCKS_HOST '$h' is not a valid address"; done
  # Only addresses that can't be on the internet: the gateway on a container
  # network, or loopback (the offline self-test). Anything else could send
  # browser traffic somewhere other than Tor.
  if ! { [ "$a" = 10 ] || { [ "$a" = 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]; } \
         || { [ "$a" = 192 ] && [ "$b" = 168 ]; } || [ "$a" = 127 ]; }; then
    die "TOR_SOCKS_HOST '$h' is not a private address (the gateway must be on the internal network)"
  fi
  [[ "$p" =~ ^[0-9]{1,5}$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "TOR_SOCKS_PORT must be a port number, got '$p'"
}

# --- Locked browser policies ----------------------------------------------------
# Proxy: the gateway only, SOCKS5 with remote DNS, locked so the settings UI
# can't change it. Updates (browser and add-ons) and other background
# services are off, so nothing phones home, even through Tor. That includes
# the SecureDrop "onion names" ruleset, which Tor Browser otherwise fetches
# from securedrop.org at every start (the self-test caught it).
policies_json() {
  cat <<EOF
{
  "policies": {
    "DisableAppUpdate": true,
    "AppAutoUpdate": false,
    "ExtensionUpdate": false,
    "DisableSystemAddonUpdate": true,
    "DisableTelemetry": true,
    "DisableFirefoxStudies": true,
    "DisableDefaultBrowserAgent": true,
    "DisableProfileImport": true,
    "CaptivePortal": false,
    "NetworkPrediction": false,
    "DNSOverHTTPS": { "Enabled": false, "Locked": true },
    "Proxy": {
      "Mode": "manual",
      "Locked": true,
      "SOCKSProxy": "${TOR_SOCKS_HOST}:${TOR_SOCKS_PORT}",
      "SOCKSVersion": 5,
      "UseProxyForDNS": true,
      "Passthrough": ""
    },
    "Preferences": {
      "network.proxy.socks_remote_dns": { "Value": true, "Status": "locked" },
      "network.proxy.failover_direct": { "Value": false, "Status": "locked" },
      "network.http.http3.enable": { "Value": false, "Status": "locked" },
      "network.trr.mode": { "Value": 5, "Status": "locked" },
      "network.dns.disablePrefetch": { "Value": true, "Status": "locked" },
      "network.prefetch-next": { "Value": false, "Status": "locked" },
      "network.predictor.enabled": { "Value": false, "Status": "locked" },
      "network.captive-portal-service.enabled": { "Value": false, "Status": "locked" },
      "network.connectivity-service.enabled": { "Value": false, "Status": "locked" },
      "media.peerconnection.enabled": { "Value": false, "Status": "locked" },
      "extensions.update.enabled": { "Value": false, "Status": "locked" },
      "extensions.update.autoUpdateDefault": { "Value": false, "Status": "locked" },
      "app.update.auto": { "Value": false, "Status": "locked" },
      "browser.safebrowsing.malware.enabled": { "Value": false, "Status": "locked" },
      "browser.safebrowsing.phishing.enabled": { "Value": false, "Status": "locked" },
      "browser.search.update": { "Value": false, "Status": "locked" },
      "browser.urlbar.onionRewrites.enabled": { "Value": false, "Status": "locked" },
      "geo.enabled": { "Value": false, "Status": "locked" }
    }
  }
}
EOF
}

write_policies() {
  mkdir -p "$POLICY_DIR"
  chmod 0700 "$POLICY_DIR"
  policies_json > "$POLICY_DIR/policies.json"
  chmod 0444 "$POLICY_DIR/policies.json"
}

# Tor Browser in proxy-only mode: no tor of its own, no control port. Its
# per-site SOCKS credentials still give every site its own circuit
# (the gateway has IsolateSOCKSAuth).
export TOR_PROVIDER=none TOR_SKIP_LAUNCH=1 TOR_SKIP_CONTROLPORT=1
export TOR_SOCKS_HOST TOR_SOCKS_PORT

wipe_ram_dirs() {
  local d f s
  for d in "${WIPE_DIRS[@]}"; do
    d="${d%/}"
    is_tmpfs "$d" || continue
    # Overwrite every file in place with zeros, then delete.
    while IFS= read -r -d '' f; do
      chmod u+w "$f" 2>/dev/null || true
      s=$(stat -c %s "$f" 2>/dev/null || echo 0)
      [ "$s" -gt 0 ] && head -c "$s" /dev/zero 2>/dev/null 1<>"$f" || true
    done < <(find "$d" -xdev -type f -print0 2>/dev/null)
    find "$d" -xdev -mindepth 1 -delete 2>/dev/null || true
  done
}

# Checks the browser only reaches its tmpfs and the display, and that the
# geometry is one of a few common sizes (an unusual size is a fingerprint).
check_live_env() {
  is_tmpfs "$HOME" || die "$HOME must be a RAM tmpfs (start with browser/run.ps1)"
  is_tmpfs /tmp || die "/tmp must be a RAM tmpfs (start with browser/run.ps1)"
  case "${NIGHTJAR_GEOMETRY:-}" in
    1280x800|1400x900|1600x900|1920x1080) ;;
    *) die "NIGHTJAR_GEOMETRY must be 1280x800, 1400x900, 1600x900 or 1920x1080" ;;
  esac
}

start_display() {
  local i
  # Xvnc: 127.0.0.1 only, password required, no clipboard in either
  # direction, and the viewer can't resize the desktop (which would pass the
  # host's window size into the browser).
  Xvnc :1 \
    -interface 127.0.0.1 -rfbport "$VNC_PORT" -nolisten tcp \
    -SecurityTypes VncAuth -PasswordFile "$VNC_DIR/passwd" \
    -AcceptCutText=0 -SendCutText=0 -SendPrimary=0 -SetPrimary=0 \
    -AcceptSetDesktopSize=0 \
    -geometry "$NIGHTJAR_GEOMETRY" -depth 24 -desktop NightJar \
    >"$HOME/xvnc.log" 2>&1 &
  XVNC_PID=$!
  for i in $(seq 1 50); do [ -S /tmp/.X11-unix/X1 ] && break; sleep 0.2; done
  [ -S /tmp/.X11-unix/X1 ] || { cat "$HOME/xvnc.log" >&2; die "Xvnc did not start"; }
  export DISPLAY=:1

  openbox --config-file /etc/nightjar/openbox-rc.xml >"$HOME/openbox.log" 2>&1 &
  WM_PID=$!

  # The noVNC page and its websocket, 127.0.0.1 only.
  websockify --web /usr/share/novnc 127.0.0.1:"$WEB_PORT" 127.0.0.1:"$VNC_PORT" >"$HOME/websockify.log" 2>&1 &
  WEB_PID=$!
}

# One browser run with a brand-new profile. Closing the window ends it; the
# loop then wipes the profile and opens a fresh one (like New Identity).
browser_loop() {
  local first=1
  while :; do
    rm -rf "$HOME/.tor-browser"
    say "Tor Browser starting (fresh profile)"
    if [ "$first" = 1 ]; then
      "$TB/start-tor-browser" --verbose "$@" >"$HOME/browser.log" 2>&1 </dev/null || true
      first=0
    else
      "$TB/start-tor-browser" --verbose >"$HOME/browser.log" 2>&1 </dev/null || true
    fi
    say "Tor Browser closed; wiping its profile"
    find "$HOME/.tor-browser" -xdev -type f -exec sh -c 'for f; do s=$(stat -c %s "$f"); [ "$s" -gt 0 ] && head -c "$s" /dev/zero 1<>"$f"; done' _ {} + 2>/dev/null || true
    sleep 1
  done
}

shutdown_all() {
  trap - TERM INT
  say "stopping; wiping RAM-backed files"
  # The restart loop first, so it can't open a new browser during the wipe.
  [ -n "${LOOP_PID:-}" ] && kill -KILL "$LOOP_PID" 2>/dev/null || true
  pkill -TERM -u "$(id -u)" -f "$TB/" 2>/dev/null || true
  kill -TERM "${WEB_PID:-}" "${WM_PID:-}" "${XVNC_PID:-}" 2>/dev/null || true
  for _ in 1 2 3 4 5 6 7 8 9 10; do pgrep -u "$(id -u)" -f "$TB/" >/dev/null || break; sleep 0.5; done
  pkill -KILL -u "$(id -u)" -f "$TB/" 2>/dev/null || true
  kill -KILL "${WEB_PID:-}" "${WM_PID:-}" "${XVNC_PID:-}" 2>/dev/null || true
  wipe_ram_dirs
  say "wiped"
  exit 0
}

mode="${1:-live}"
[ $# -gt 0 ] && shift

case "$mode" in
  policies)
    check_socks
    policies_json
    ;;
  setpass)
    # Password arrives on stdin (never in env vars or the container config).
    is_tmpfs "$HOME" || die "$HOME must be a RAM tmpfs"
    IFS= read -r pw || true
    [ "${#pw}" -ge 8 ] || die "VNC password must be at least 8 characters"
    mkdir -p "$VNC_DIR"; chmod 0700 "$VNC_DIR"
    umask 077
    printf '%s\n' "$pw" | vncpasswd -f > "$VNC_DIR/passwd.tmp"
    mv "$VNC_DIR/passwd.tmp" "$VNC_DIR/passwd"
    say "VNC password set"
    ;;
  live)
    check_socks
    check_live_env
    write_policies
    trap shutdown_all TERM INT
    say "waiting for the VNC password (run.ps1 sets it)"
    for _ in $(seq 1 120); do [ -s "$VNC_DIR/passwd" ] && break; sleep 0.5; done
    [ -s "$VNC_DIR/passwd" ] || die "no VNC password was set; start with browser/run.ps1"
    start_display
    say "display ready on 127.0.0.1 inside the container (no network listener)"
    browser_loop "$@" &
    LOOP_PID=$!
    # Stay in the foreground; the trap does the cleanup.
    while kill -0 "$XVNC_PID" 2>/dev/null; do sleep 1 & wait $!; done
    say "Xvnc exited"
    shutdown_all
    ;;
  selftest)
    exec python3 -I /opt/nightjar-checks/selftest.py
    ;;
  *)
    die "unknown mode '$mode' (live, policies, setpass, selftest)"
    ;;
esac
