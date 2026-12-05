#!/bin/sh
# Healthy only when Tor reports 100% bootstrap.
# Asks the local ControlPort and makes no network requests of its own.
set -eu

COOKIE=/var/lib/tor/control_auth_cookie
[ -r "$COOKIE" ] || exit 1

HEX=$(od -An -v -tx1 "$COOKIE" | tr -d ' \n')

RESP=$(printf 'AUTHENTICATE %s\r\nGETINFO status/bootstrap-phase\r\nQUIT\r\n' "$HEX" \
  | nc -w 5 127.0.0.1 9051) || exit 1

echo "$RESP" | grep -q 'PROGRESS=100' || { echo "$RESP" | grep bootstrap-phase; exit 1; }
echo "Tor bootstrapped"
