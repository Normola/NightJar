#!/bin/sh
# ZAPTOR IDS sensor entrypoint.
#
# live      (default) watch every interface of the Tor gateway's network
#           namespace. Must be started with --network container:tor-gw and
#           a tmpfs on the log dir (use ids/run.ps1).
# selftest  read a base64 pcap on stdin, run the rules over it offline and
#           print "SIDS: <fired sids>". Used by build.ps1.
# check     parse the config and rules, then exit.
# flows     print a summary of the inward-side connection log (only when the
#           sensor was started with ids/run.ps1 -FlowLog). Run it with
#           `wslc exec`, so the output goes to your terminal, not the
#           container log.
#
# ZAPTOR_FLOWLOG=1 (ids/run.ps1 -FlowLog) also starts a second, rule-free
# Suricata on the gateway's INTERNAL interface only, logging connections and
# DNS to RAM (ids/flowlog.yaml). The outside interface is never logged.
#
# The sensor only listens. It sends nothing, fetches nothing, and keeps its
# alerts in RAM, overwriting and deleting them when it stops.
set -eu
umask 077

CONF=/etc/zaptor-ids/suricata.yaml
RULES=/etc/zaptor-ids/zaptor.rules
FLOW_CONF=/etc/zaptor-ids/flowlog.yaml
LOG_DIR=${ZAPTOR_IDS_LOG_DIR:-/var/log/zaptor-ids}
FLOW_DIR=$LOG_DIR/flows
FLOWLOG=${ZAPTOR_FLOWLOG:-0}
ZAPNET=${ZAPTOR_NET:-172.30.99.0/24}
GW=${TOR_GW_IP:-172.30.99.2}

die() { echo "zaptor-ids: $*" >&2; exit 1; }
is_tmpfs() { grep -qs " ${1%/} tmpfs " /proc/mounts; }

[ "$(id -u)" != 0 ] || die "refusing to run as root"
case $GW in ''|*[!0-9.]*) die "TOR_GW_IP must be an IPv4 address" ;; esac
case $ZAPNET in ''|*[!0-9./]*) die "ZAPTOR_NET must be an IPv4 CIDR" ;; esac
case $FLOWLOG in 0|1) ;; *) die "ZAPTOR_FLOWLOG must be 0 or 1" ;; esac

# Suricata arguments shared by every mode. $1 = comma-separated GW_EXT list.
base_args() {
    # --init-errors-fatal: a rule that fails to parse stops the sensor
    # instead of being skipped silently.
    set -- -c "$CONF" -S "$RULES" -k none --init-errors-fatal \
        --set "vars.address-groups.HOME_NET=[$ZAPNET]" \
        --set "vars.address-groups.CLIENTS=[$ZAPNET,!$GW]" \
        --set "vars.address-groups.GW=[$GW]" \
        --set "vars.address-groups.GW_EXT=[$1]"
    printf '%s\n' "$@"
}

# Overwrite each file with zeros, then delete it. Only on tmpfs: on a disk
# the overwrite gives no guarantee, so don't pretend.
wipe_logs() {
    is_tmpfs "$LOG_DIR" || return 0
    find "$LOG_DIR" -type f | while IFS= read -r f; do
        s=$(stat -c %s "$f" 2>/dev/null || echo 0)
        [ "$s" -gt 0 ] && head -c "$s" /dev/zero 1<>"$f" 2>/dev/null || true
        rm -f "$f"
    done
    find "$LOG_DIR" -mindepth 1 -type d -empty -delete 2>/dev/null || true
}

mode=${1:-live}
case $mode in
check)
    tmp=$(mktemp -d)
    # shellcheck disable=SC2046
    IFS='
'
    suricata -c "$FLOW_CONF" -k none --disable-detection -T -l "$tmp" > "$tmp/flow-check.log" 2>&1 \
        || { cat "$tmp/flow-check.log" >&2; die "flowlog.yaml does not load"; }
    exec suricata $(base_args 192.0.2.254) -T -l "$tmp"
    ;;

selftest)
    tmp=$(mktemp -d)
    base64 -d > "$tmp/in.pcap"
    gw_ext=${SELFTEST_GW_EXT:-172.17.0.2}
    IFS='
'
    if ! suricata $(base_args "$gw_ext") -l "$tmp" -r "$tmp/in.pcap" > "$tmp/console.log" 2>&1; then
        cat "$tmp/console.log" >&2
        die "suricata failed on the self-test pcap"
    fi
    unset IFS
    printf 'SIDS:'
    if [ -f "$tmp/eve.json" ]; then
        sed -n 's/.*"signature_id":\([0-9]*\).*/\1/p' "$tmp/eve.json" | sort -un | tr '\n' ' '
    fi
    echo
    rm -rf "$tmp"
    ;;

live)
    is_tmpfs "$LOG_DIR" || die "$LOG_DIR must be a RAM tmpfs (alerts can name targets). Start the sensor with ids/run.ps1."

    # Find the gateway's interfaces. The one holding $GW is the internal side;
    # every other IPv4 address is the gateway's outside address.
    ifaces=''
    int_if=''
    gw_ext=''
    for d in /sys/class/net/*; do
        dev=${d##*/}
        [ "$dev" = lo ] && continue
        ifaces="$ifaces $dev"
        for a in $(ip -4 addr show dev "$dev" | awk '$1 == "inet" { split($2, p, "/"); print p[1] }'); do
            if [ "$a" = "$GW" ]; then int_if=$dev; else gw_ext="$gw_ext${gw_ext:+,}$a"; fi
        done
    done
    [ -n "$int_if" ] || die "$GW is not on any interface here: this is not the Tor gateway's network namespace. Start with --network container:tor-gw (ids/run.ps1)."
    [ -n "$gw_ext" ] || die "the gateway has no outside interface; nothing to watch on that side"

    echo "zaptor-ids: watching$ifaces (internal: $int_if); alerts stay in RAM"

    # Optional connection log: INTERNAL interface only. The outside interface
    # would record guard relay addresses and connection times.
    fpid=''
    if [ "$FLOWLOG" = 1 ]; then
        mkdir -p "$FLOW_DIR"
        suricata -c "$FLOW_CONF" -k none --disable-detection -l "$FLOW_DIR" \
            --set "vars.address-groups.HOME_NET=[$ZAPNET]" \
            "--af-packet=$int_if" > "$FLOW_DIR/console.log" 2>&1 &
        fpid=$!
        echo "zaptor-ids: connection log on $int_if only (internal side), kept in RAM"
    fi

    IFS='
'
    set -- $(base_args "$gw_ext") -l "$LOG_DIR"
    unset IFS
    for dev in $ifaces; do set -- "$@" "--af-packet=$dev"; done

    suricata "$@" &
    spid=$!
    trap 'kill -TERM "$spid" $fpid 2>/dev/null || true' TERM INT

    # Relay only the rule id and message to stdout (the container log is on
    # disk). Addresses and details stay in eve.json, in RAM.
    seen=0
    relay() {
        [ -f "$LOG_DIR/eve.json" ] || return 0
        total=$(wc -l < "$LOG_DIR/eve.json")
        [ "$total" -gt "$seen" ] || return 0
        sed -n "$((seen + 1)),${total}p" "$LOG_DIR/eve.json" | awk '{
            sid = $0; sub(/.*"signature_id":/, "", sid); sub(/[^0-9].*/, "", sid)
            msg = $0; sub(/.*"signature":"/, "", msg); sub(/".*/, "", msg)
            if (sid != "") print "zaptor-ids: ALERT sid=" sid " " msg
        }'
        seen=$total
    }
    flow_warned=0
    while kill -0 "$spid" 2>/dev/null; do
        relay
        if [ -n "$fpid" ] && [ "$flow_warned" = 0 ] && ! kill -0 "$fpid" 2>/dev/null; then
            echo "zaptor-ids: WARNING connection log stopped (alerts still running)"
            flow_warned=1
        fi
        sleep 2
    done
    rc=0
    wait "$spid" || rc=$?
    relay
    if [ -n "$fpid" ]; then
        kill -TERM "$fpid" 2>/dev/null || true
        wait "$fpid" 2>/dev/null || true
    fi
    echo "zaptor-ids: sensor stopped (code $rc); wiping RAM-backed logs"
    wipe_logs
    exit "$rc"
    ;;

flows)
    # One line per record, from RAM. Run through `wslc exec`, so this goes to
    # your terminal and never into the container log.
    [ -f "$FLOW_DIR/flows.json" ] || die "no connection log (start the sensor with ids/run.ps1 -FlowLog; records appear when a connection ends)"
    jq -r '
      def s: if . == null then "-" else tostring end;
      if .event_type == "flow" then
        "\(.timestamp[0:19]) \(.proto|s) \(.src_ip):\(.src_port|s) -> \(.dest_ip):\(.dest_port|s) app=\(.app_proto|s) pkts=\(.flow.pkts_toserver|s)/\(.flow.pkts_toclient|s) bytes=\(.flow.bytes_toserver|s)/\(.flow.bytes_toclient|s) \(.flow.state|s)"
      elif .event_type == "dns" then
        "\(.timestamp[0:19]) DNS \(.src_ip) -> \(.dest_ip):\(.dest_port|s) \(.dns.type|s) \(((.dns.queries // [{}])[0].rrname // .dns.rrname)|s) \(((.dns.queries // [{}])[0].rrtype // .dns.rrtype)|s)"
      else empty end' "$FLOW_DIR/flows.json"
    ;;

*)
    die "unknown mode '$mode' (live, selftest, check, flows)"
    ;;
esac
