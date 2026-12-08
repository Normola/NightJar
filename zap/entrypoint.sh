#!/bin/bash
# Starts ZAP with every outbound path forced through the Tor gateway.
# Usage:
#   daemon                -> headless ZAP with API on :8080 (needs ZAP_API_KEY)
#   autorun <plan.yaml>   -> run an Automation Framework plan, then exit
#   gui                   -> ZAP's desktop UI on a VNC display that listens on
#                            127.0.0.1 inside the container (zap/run.ps1 gui)
#   setpass               -> read the VNC password on stdin (zap/run.ps1 gui)
#   <anything else>       -> passed to zap.sh after the anonymity flags
set -euo pipefail

: "${TOR_SOCKS_HOST:?TOR_SOCKS_HOST must be set}"
: "${TOR_SOCKS_PORT:?TOR_SOCKS_PORT must be set}"

# Refuse to start if the gateway isn't an IP literal: resolving a hostname
# here would mean using DNS outside Tor.
if ! [[ "$TOR_SOCKS_HOST" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
  echo "TOR_SOCKS_HOST must be an IPv4 literal, got '$TOR_SOCKS_HOST'" >&2
  exit 1
fi

mode="${1:-daemon}"
ZAP_PORT="${ZAP_PORT:-58431}"

# VNC display for the desktop UI (gui mode). Everything listens on 127.0.0.1
# INSIDE the container; zap/run.ps1 reaches it through `wslc exec`.
VNC_DIR="$HOME/.vnc"
VNC_PORT=5901
WEB_PORT=6080
DISPLAY_PIDS=""

# Password arrives on stdin (never in env vars or the container config).
if [ "$mode" = setpass ]; then
  grep -qs " ${HOME%/} tmpfs " /proc/mounts || { echo "zaptor: $HOME must be a RAM tmpfs" >&2; exit 1; }
  IFS= read -r pw || true
  [ "${#pw}" -ge 8 ] || { echo "zaptor: VNC password must be at least 8 characters" >&2; exit 1; }
  mkdir -p "$VNC_DIR"; chmod 0700 "$VNC_DIR"
  umask 077
  printf '%s\n' "$pw" | vncpasswd -f > "$VNC_DIR/passwd.tmp"
  mv "$VNC_DIR/passwd.tmp" "$VNC_DIR/passwd"
  echo "zaptor: VNC password set"
  exit 0
fi

# API key: daemon mode needs one you know (to drive ZAP); other modes get a
# random throwaway key so the API is never open without one.
if [ -z "${ZAP_API_KEY:-}" ]; then
  if [ "$mode" = "daemon" ]; then
    echo "ZAP_API_KEY must be set (pass at runtime, never bake into the image)" >&2
    exit 1
  fi
  ZAP_API_KEY=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')
fi

# JVM layer: force SOCKS for all Java sockets, IPv4 only, UTC, neutral locale.
# ZAP's network add-on also honours socksProxyHost and forces SOCKS on when set.
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} \
-DsocksProxyHost=${TOR_SOCKS_HOST} -DsocksProxyPort=${TOR_SOCKS_PORT} -DsocksProxyVersion=5 \
-DsocksNonProxyHosts=localhost|127.*|$(hostname -i 2>/dev/null | awk '{print $1}') \
-Djava.net.preferIPv4Stack=true -Duser.timezone=UTC -Duser.language=en -Duser.country=US"

ANON_ARGS=(
  -silent                                   # no unsolicited requests (update checks etc.)
  -config network.connection.socksProxy.enabled=true
  -config network.connection.socksProxy.host="${TOR_SOCKS_HOST}"
  -config network.connection.socksProxy.port="${TOR_SOCKS_PORT}"
  -config network.connection.socksProxy.version=5
  -config network.connection.socksProxy.dns=true      # resolve via Tor, not locally
  -config network.connection.socksProxy.username="${TOR_SOCKS_USER:-zap}"
  -config network.connection.socksProxy.password=x
  -config network.connection.httpProxy.enabled=false
  -config network.connection.defaultUserAgent="${ZAP_USER_AGENT}"
  # A fresh (RAM) config has no version, so the network add-on treats it as an
  # upgrade and RESETS the User-Agent to its Chrome default after -config is
  # applied. Marking the config current (6 in network add-on 0.33) prevents
  # that. build.ps1's start-up check asks ZAP for the live UA to catch drift.
  -config "network.connection[@version]=6"
  -config start.checkForUpdates=false
  -config start.checkAddonUpdates=false
  -config start.installAddonUpdates=false
  -config start.installScannerRules=false
  -config start.downloadNewRelease=false
  -config callhome.tel.enabled=false        # telemetry off (also gated by -silent)
  # OAST: no external callback service (Interactsh/BOAST never contacted), and
  # the built-in callback payloads (XXE 90023, SSTI-blind 90036) carry
  # 127.0.0.1 instead of the container's real IPv4.
  -config oast.activeScanService=None
  -config oast.callback.localaddr=127.0.0.1
  -config oast.callback.remoteaddr=127.0.0.1
  # HTTP/2 upstream client (NIO) ignores SOCKS entirely and resolves DNS
  # locally. Turning off ALPN on the local proxy keeps browsers on HTTP/1.1,
  # so ZAP forwards with the SOCKS-aware client.
  -config network.localServers.mainProxy.alpn.enabled=false
  # Block (not just hide) browsers' own telemetry/update/remote-settings calls.
  -config network.localServers.browserRequestAction=BLOCK
  # Don't strip Accept-Encoding from browser requests (a "Firefox" without it
  # is an obvious proxy tell).
  -config network.localServers.mainProxy.removeAcceptEncoding=false
  # API always requires the key: target pages loaded in the scan browser can
  # reach http://zap/ and could otherwise e.g. turn SOCKS off.
  -config api.disablekey=false
  -config api.key="${ZAP_API_KEY}"
)

# Caller-supplied arguments must not be able to undo the anonymity settings.
# ZAP applies -config in order (last wins), so ANON_ARGS always go LAST, and
# arguments touching protected settings are refused outright.
PROTECTED='socksProxy|httpProxy|proxyChain|connection\.|connection\[|passThrough|alpn|browserRequestAction|defaultUserAgent|api\.(disablekey|key|noKeyForSafeOps)|oast\.|callhome\.|pluginHeader|spider\.userAgent|start\.|statsd|-configfile|-addoninstall|-addonupdate|-addoninstallall'
user_args=("$@")
case "$mode" in
  daemon)  user_args=("${@:2}") ;;
  autorun) user_args=() ;;   # takes only the plan path; extra args are ignored
  gui)     user_args=() ;;   # takes no extra arguments
esac
for a in "${user_args[@]}"; do
  if [[ "$a" =~ $PROTECTED ]]; then
    echo "Refusing argument '$a': it touches a protected anonymity setting" >&2
    exit 1
  fi
done

# ---------------------------------------------------------------------------
# RAM-only working state (run with --tmpfs on $HOME and /tmp, see README).
# ZAP's session DB holds every request/response; it must never touch disk,
# and is overwritten with zeros when ZAP exits.
# ---------------------------------------------------------------------------
SEED_HOME=/opt/zaptor-home
WIPE_DIRS=("$HOME" /tmp)
CGROUP_MEM_FILES=(/sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes)

is_tmpfs() { grep -qs " ${1%/} tmpfs " /proc/mounts; }

# Populate an empty RAM home from the copy baked into the image.
if [ -d "$SEED_HOME" ] && [ ! -e "$HOME/.zaptor-seeded" ]; then
  cp -a "$SEED_HOME/." "$HOME/"
  touch "$HOME/.zaptor-seeded"
fi

# Java heap: 40% of the container memory limit, leaving room for the tmpfs
# mounts (which count against the limit) and Firefox. zap.sh would otherwise
# size it from the whole VM's RAM and the container could be OOM-killed.
HEAP_ARGS=()
for f in "${CGROUP_MEM_FILES[@]}"; do
  lim=$(cat "$f" 2>/dev/null || true)
  if [[ "$lim" =~ ^[0-9]+$ ]] && [ "$lim" -lt 1099511627776 ]; then
    HEAP_ARGS=("-Xmx$(( lim * 40 / 100 / 1048576 ))m")
    break
  fi
done

wipe_ram_dirs() {
  local d f s
  for d in "${WIPE_DIRS[@]}"; do
    d="${d%/}"
    is_tmpfs "$d" || continue
    # Overwrite every file in place with zeros (same pages, no truncation),
    # then delete. Freed tmpfs pages then hold zeros, not scan data.
    while IFS= read -r -d '' f; do
      s=$(stat -c %s "$f" 2>/dev/null || echo 0)
      [ "$s" -gt 0 ] && head -c "$s" /dev/zero 1<>"$f" 2>/dev/null || true
    done < <(find "$d" -xdev -type f -print0 2>/dev/null)
    find "$d" -xdev -mindepth 1 -delete 2>/dev/null || true
  done
}

# Runs ZAP as a child (not exec) so we regain control when it exits or the
# container is stopped, then wipes. Use --stop-timeout so there is time.
# Desktop UI display: Xvnc on 127.0.0.1 only, password required, and the
# viewer can't resize the desktop (which would pass the host's window size
# in). Fixed, common sizes only. No clipboard unless ZAPTOR_CLIPBOARD=1
# (zap/run.ps1 gui -Clipboard), and even then only the CLIPBOARD selection:
# PRIMARY (anything merely highlighted) never crosses in either direction.
start_display() {
  local i clip
  is_tmpfs "$HOME" || { echo "zaptor: $HOME must be a RAM tmpfs (start with zap/run.ps1)" >&2; exit 1; }
  is_tmpfs /tmp || { echo "zaptor: /tmp must be a RAM tmpfs (start with zap/run.ps1)" >&2; exit 1; }
  case "${ZAPTOR_GEOMETRY:-}" in
    1280x800|1400x900|1600x900|1920x1080) ;;
    *) echo "zaptor: ZAPTOR_GEOMETRY must be 1280x800, 1400x900, 1600x900 or 1920x1080" >&2; exit 1 ;;
  esac
  case "${ZAPTOR_CLIPBOARD:-0}" in
    0) clip=0 ;;
    1) clip=1; echo "zaptor: clipboard ON (CLIPBOARD selection only, both directions)" ;;
    *) echo "zaptor: ZAPTOR_CLIPBOARD must be 0 or 1" >&2; exit 1 ;;
  esac
  for i in $(seq 1 120); do [ -s "$VNC_DIR/passwd" ] && break; sleep 0.5; done
  [ -s "$VNC_DIR/passwd" ] || { echo "zaptor: no VNC password was set; start with zap/run.ps1 gui" >&2; exit 1; }
  Xvnc :1 \
    -interface 127.0.0.1 -rfbport "$VNC_PORT" -nolisten tcp \
    -SecurityTypes VncAuth -PasswordFile "$VNC_DIR/passwd" \
    -AcceptCutText="$clip" -SendCutText="$clip" -SendPrimary=0 -SetPrimary=0 \
    -AcceptSetDesktopSize=0 \
    -geometry "$ZAPTOR_GEOMETRY" -depth 24 -desktop ZAPTOR \
    >"$HOME/xvnc.log" 2>&1 &
  DISPLAY_PIDS="$!"
  for i in $(seq 1 50); do [ -S /tmp/.X11-unix/X1 ] && break; sleep 0.2; done
  [ -S /tmp/.X11-unix/X1 ] || { cat "$HOME/xvnc.log" >&2; echo "zaptor: Xvnc did not start" >&2; exit 1; }
  export DISPLAY=:1
  openbox --config-file /etc/zaptor/openbox-rc.xml >"$HOME/openbox.log" 2>&1 &
  DISPLAY_PIDS="$DISPLAY_PIDS $!"
  websockify --web /usr/share/novnc 127.0.0.1:"$WEB_PORT" 127.0.0.1:"$VNC_PORT" >"$HOME/websockify.log" 2>&1 &
  DISPLAY_PIDS="$DISPLAY_PIDS $!"
  echo "zaptor: display ready on 127.0.0.1 inside the container (no network listener)"
}

run_zap() {
  local child rc
  if [ "${ZAPTOR_VERBOSE:-0}" = 1 ]; then
    "$@" &
  else
    # Container logs are written to disk by the engine and ZAP's output
    # includes target URLs, so by default it stays in RAM instead.
    echo "zaptor: ZAP starting; output kept in RAM (set ZAPTOR_VERBOSE=1 to show it)"
    "$@" >"$HOME/zaptor-console.log" 2>&1 &
  fi
  child=$!
  trap 'kill -TERM "$child" 2>/dev/null || true' TERM INT
  set +e
  wait "$child"; rc=$?
  while kill -0 "$child" 2>/dev/null; do wait "$child"; rc=$?; done
  set -e
  trap - TERM INT
  echo "zaptor: ZAP exited (code $rc); wiping RAM-backed files"
  # shellcheck disable=SC2086
  [ -n "$DISPLAY_PIDS" ] && kill $DISPLAY_PIDS 2>/dev/null || true
  wipe_ram_dirs
  exit "$rc"
}

case "$mode" in
  daemon)
    run_zap /zap/zap.sh "${HEAP_ARGS[@]}" -daemon -host 0.0.0.0 -port "${ZAP_PORT}" \
      -config api.addrs.addr.name='.*' -config api.addrs.addr.regex=true \
      "${user_args[@]}" "${ANON_ARGS[@]}"
    ;;
  gui)
    start_display
    # Proxy and API on 127.0.0.1 only: nothing on zaptor-int can reach them.
    # The desktop otherwise blocks start-up on a modal "persist the session?"
    # dialog (the API never comes up). Pre-answer it: do not persist (3; 1 is
    # timestamped, 2 opens a Save dialog), so the session stays in the
    # RAM-backed home and is wiped on exit.
    run_zap /zap/zap.sh "${HEAP_ARGS[@]}" -host 127.0.0.1 -port "${ZAP_PORT}" \
      -config database.newsession=3 -config database.newsessionprompt=false \
      "${ANON_ARGS[@]}"
    ;;
  autorun)
    plan="${2:?usage: autorun /zap/wrk/plan.yaml}"
    [ -r "$plan" ] || { echo "Plan not readable: $plan" >&2; exit 1; }
    # Plans are applied AFTER the command line, so a plan could undo ANON_ARGS.
    # Refuse plans (comments stripped) that set configs, an upstream proxy, a
    # custom User-Agent, the scan-ID header, or a non-hardened browser.
    if sed 's/#.*//' "$plan" | grep -nE '^[[:space:]]*(configs|proxy|userAgent|injectPluginIdInHeader)[[:space:]]*:[[:space:]]*[^[:space:]]|^[[:space:]]*(configs|proxy)[[:space:]]*:[[:space:]]*$|browserId[[:space:]]*:[[:space:]]*["'"'"']?(chrome|edge|safari|htmlunit)' >&2; then
      echo "Refusing plan $plan: the lines above would override anonymity settings" >&2
      exit 1
    fi
    run_zap /zap/zap.sh "${HEAP_ARGS[@]}" -cmd -port "${ZAP_PORT}" -autorun "$plan" "${ANON_ARGS[@]}"
    ;;
  *)
    run_zap /zap/zap.sh "${HEAP_ARGS[@]}" "${user_args[@]}" "${ANON_ARGS[@]}"
    ;;
esac
