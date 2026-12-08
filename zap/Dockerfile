# ZAP behind the Tor gateway. Headless (daemon / automation only), non-root.
#
# Fail-closed design, four independent layers:
#   1. ZAP config: network.connection.socksProxy.* -> gateway, remote DNS on.
#   2. JVM:  -DsocksProxyHost/Port force SOCKS even if ZAP config is changed.
#   3. DNS:  container resolver points at nothing, so local lookups fail.
#   4. Net:  container lives only on an --internal network (no route out).
#
# Pin to a digest once you've pulled it:  ghcr.io/zaproxy/zaproxy:stable@sha256:...
ARG ZAP_IMAGE=ghcr.io/zaproxy/zaproxy:stable
ARG ALPINE_VERSION=3

# --- Wordlists (build time only) ---------------------------------------------
# A curated SecLists subset, fetched at the commit pinned in
# wordlists/seclists.lock, over HTTPS only. The build fails unless the commit
# and every file's SHA-256 match the lock. Nothing is fetched at runtime.
FROM alpine:${ALPINE_VERSION} AS wordlists
RUN apk add --no-cache git
COPY wordlists/seclists.lock /tmp/seclists.lock
RUN set -eu; \
    commit=$(awk '$1 == "commit" { print $2 }' /tmp/seclists.lock); \
    echo "$commit" | grep -Eqx '[0-9a-f]{40}' || { echo "seclists.lock: bad commit" >&2; exit 1; }; \
    paths=$(awk '$1 ~ /^[0-9a-f]{64}$/ { print $2 }' /tmp/seclists.lock); \
    git init -q /src; cd /src; \
    git -c protocol.allow=never -c protocol.https.allow=always \
        fetch -q --depth 1 --filter=blob:none https://github.com/danielmiessler/SecLists.git "$commit"; \
    git sparse-checkout set --no-cone $paths; \
    git -c protocol.allow=never -c protocol.https.allow=always checkout -q FETCH_HEAD; \
    [ "$(git rev-parse HEAD)" = "$commit" ] || { echo "SecLists: wrong commit" >&2; exit 1; }; \
    grep -E '^[0-9a-f]{64}  ' /tmp/seclists.lock | sha256sum -c -; \
    mkdir -p /out/seclists; tar -cf - $paths | tar -xf - -C /out/seclists; \
    cp /tmp/seclists.lock /out/seclists.lock

FROM ${ZAP_IMAGE}

# Security updates for the base OS, Java and Firefox ESR (build time).
# build.ps1 passes a daily UPDATE_STAMP so this layer is rebuilt at least
# daily. A Firefox ESR update changes the browser's User-Agent; the build's
# fingerprint self-test then fails and prints the new ZAP_USER_AGENT value.
USER root
ARG UPDATE_STAMP=unset
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold upgrade \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

# Desktop UI (zap/run.ps1 gui): an X server with VNC on 127.0.0.1 inside the
# container, the noVNC page, and socat for run.ps1's relay. Nothing listens
# on the container network.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      tigervnc-standalone-server tigervnc-tools novnc python3-websockify socat \
 && apt-get clean && rm -rf /var/lib/apt/lists/* \
 # noVNC: always scale on the viewer side ("remote" would send the host
 # window's size to the desktop; Xvnc refuses that too).
 && printf '{\n  "resize": "scale"\n}\n' > /usr/share/novnc/mandatory.json \
 # Webswing (a web server for ZAP's GUI) is never used: VNC is.
 && rm -rf /zap/webswing /zap/zap-webswing.sh
USER zap

# Remove add-ons that leak on their own:
#   ascanrulesBeta = rule 10107 (HTTPoxy) sends every local interface IP to
#                    the target in a Proxy: header; rule 90028 sends CONNECT
#                    (local DNS). Not bundled by default; removed in case an
#                    update pulled it in.
#   invoke         = runs external programs that bypass the proxy
#   hud            = injects ZAP's scripts into target pages (never audited)
#   onlineMenu     = links to zaproxy.org, opened in a browser outside ZAP's
#                    proxy (they would fail closed, but there's no use for it)
# NOT removed: oast. ascanrules has a hard dependency on it, so without it
# every active scan rule silently fails to load. It is neutralised in
# entrypoint.sh instead (no external service, callback address = 127.0.0.1).
# NOT removed: callhome. ZAP 2.17 refuses to start without it ("mandatory
# add-on"). Its telemetry and update checks are off via -silent plus
# callhome.tel.enabled=false / start.* = false; anything that still slipped
# through would go via HttpSender (Tor), with a per-container random ID.
RUN rm -f /zap/plugin/ascanrulesBeta-*.zap /zap/plugin/invoke-*.zap \
          /zap/plugin/hud-*.zap /zap/plugin/onlineMenu-*.zap \
 && rm -rf /home/zap/.ZAP/plugin/ascanrulesBeta-* /home/zap/.ZAP/plugin/invoke-* \
           /home/zap/.ZAP/plugin/hud-* /home/zap/.ZAP/plugin/onlineMenu-*

# Firefox (used by AJAX spider, DOM XSS rule, browser auth) gets hardened
# default prefs for every profile Selenium creates: Tor Browser UA, no WebRTC,
# no telemetry/safebrowsing/captive-portal/DoH/prefetch background traffic.
USER root
COPY --chown=root:root --chmod=0644 firefox-zaptor.js /tmp/firefox-zaptor.js
RUN set -e; ff=$(dirname "$(readlink -f "$(command -v firefox-esr || command -v firefox)")"); \
    test -d "$ff" || { echo "Firefox not found; refusing to build without hardened prefs" >&2; exit 1; }; \
    mkdir -p "$ff/defaults/pref"; mv /tmp/firefox-zaptor.js "$ff/defaults/pref/zaptor.js"; \
    echo "Firefox prefs installed in $ff/defaults/pref"
# Browser fingerprint self-test (run by build.ps1 with --network none).
COPY --chown=root:root --chmod=0644 checks/fingerprint.html /opt/zaptor-checks/fingerprint.html
COPY --chown=root:root --chmod=0755 checks/fp-check.sh /opt/zaptor-checks/fp-check.sh
# Desktop UI: window manager config and the offline GUI self-test.
COPY --chown=root:root --chmod=0644 openbox-rc.xml /etc/zaptor/openbox-rc.xml
COPY --chown=root:root --chmod=0755 checks/gui-selftest.py /opt/zaptor-checks/gui-selftest.py
# Wordlists, read-only in the image (not in the RAM home): the curated
# SecLists subset plus your own lists from wordlists/custom/ (git-ignored, so
# they never reach the repo or CI-published images). Linked into ZAP's
# Fuzzer (~/.ZAP/fuzzers) and Forced Browse (~/.ZAP/dirbuster) folders; the
# links are copied into the RAM home as links, so they cost no memory.
COPY --from=wordlists --chown=root:root /out/ /opt/wordlists/
COPY --chown=root:root wordlists/custom/ /opt/wordlists/custom/
RUN set -eu; \
    rm -f /opt/wordlists/custom/README.md; \
    chmod -R u=rwX,go=rX /opt/wordlists; \
    z=/home/zap/.ZAP; mkdir -p "$z/fuzzers" "$z/dirbuster"; \
    ln -s /opt/wordlists/seclists "$z/fuzzers/seclists"; \
    ln -s /opt/wordlists/custom "$z/fuzzers/custom"; \
    for f in /opt/wordlists/seclists/Discovery/Web-Content/*.txt /opt/wordlists/seclists/Discovery/Web-Content/api/*.txt; do \
      ln -s "$f" "$z/dirbuster/seclists-$(basename "$f")"; done; \
    for f in /opt/wordlists/custom/*.txt; do if [ -e "$f" ]; then ln -s "$f" "$z/dirbuster/custom-$(basename "$f")"; fi; done; \
    chown -h zap:zap "$z/fuzzers" "$z/dirbuster" "$z/fuzzers"/* "$z/dirbuster"/*
# At runtime $HOME is an empty RAM tmpfs. Keep a copy of the image's home
# (default scan policies, scripts) for entrypoint.sh to seed it from.
RUN cp -a /home/zap /opt/zaptor-home
USER zap

# Neutral identity: no host timezone, locale or language leaks into requests
# or reports.
ENV TZ=UTC \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    # Must equal what the image's Firefox reports under resistFingerprinting
    # (RFP ignores general.useragent.override and reports Linux + the real ESR
    # version), so ZAP's own requests and the browser's look like ONE client.
    # build.ps1's fingerprint self-test fails the build if they drift (e.g.
    # after a Firefox ESR update) and prints the value to use.
    ZAP_USER_AGENT="Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0" \
    # Gateway is addressed by IP so ZAP never needs DNS for anything.
    TOR_SOCKS_HOST=172.30.99.2 \
    TOR_SOCKS_PORT=9050 \
    # SOCKS username -> separate Tor circuits from other tools (IsolateSOCKSAuth).
    TOR_SOCKS_USER=zap \
    # ZAP API/proxy port. Deliberately not 8080: ZAP does a local DNS lookup of
    # any target whose port equals its own proxy port (recursion check).
    ZAP_PORT=58431 \
    # Selenium Manager is a native binary that ignores Java proxy settings.
    SE_OFFLINE=true \
    SE_AVOID_STATS=true

COPY --chown=root:root --chmod=0755 entrypoint.sh /usr/local/bin/zaptor-entrypoint.sh

USER zap
WORKDIR /zap

# ZAP API / proxy, reachable from the internal network only.
# Do NOT publish it to the host with -p.
EXPOSE 58431

# Local-only check; makes no outbound request.
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
  CMD curl --silent --output /dev/null --fail "http://127.0.0.1:${ZAP_PORT}/" || exit 1

ENTRYPOINT ["/usr/local/bin/zaptor-entrypoint.sh"]
CMD ["daemon"]
