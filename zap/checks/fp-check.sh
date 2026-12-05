#!/bin/bash
# Runs the hardened Firefox (same binary + default prefs ZAP's Selenium uses)
# on fingerprint.html and prints the JSON line it reports.
# Run with NO network:  wslc run --rm --network none --entrypoint /opt/zaptor-checks/fp-check.sh ...
set -euo pipefail

ff=$(command -v firefox-esr || command -v firefox)
prof=$(mktemp -d)
# Only addition to the image's hardened defaults: allow window.dump() output.
printf 'user_pref("browser.dom.window.dump.enabled", true);\n' > "$prof/user.js"
cp /opt/zaptor-checks/fingerprint.html "$prof/fp.html"

out=$(timeout 60 "$ff" --headless --no-remote --profile "$prof" "file://$prof/fp.html" 2>/dev/null || true)
rm -rf "$prof"

line=$(printf '%s\n' "$out" | grep -m1 '^ZAPTOR_FP {' || true)
if [ -z "$line" ]; then
  echo "fp-check: no result from Firefox" >&2
  exit 1
fi
echo "${line#ZAPTOR_FP }"
