# Sandboxed Tor Browser behind the Tor gateway, shown over VNC.
#
#   - Tor Browser is downloaded at BUILD time and must carry a valid signature
#     from the Tor Browser Developers key (fingerprint pinned below).
#   - Its own tor, pluggable transports and updater are deleted: it can only
#     use the gateway's SOCKS port, and it can't update itself at runtime.
#   - The install is root-owned and read-only. The profile lives in $HOME,
#     which run.ps1 makes a RAM tmpfs, and is wiped when the container stops.
#   - Xvnc and websockify listen on 127.0.0.1 INSIDE the container only.
#     Nothing listens on the container network; browser/run.ps1 reaches the
#     display through `wslc exec`, never through a published port.
#
# Pin to a digest once you've pulled it:  debian:stable-slim@sha256:...
ARG DEBIAN_IMAGE=debian:stable-slim

# --- Stage 1: fetch and verify Tor Browser (build time, normal connection) ---
FROM ${DEBIAN_IMAGE} AS fetch
# build.ps1 passes the current release; this default is the fallback.
ARG TOR_BROWSER_VERSION=16.0.3
# Tor Browser Developers signing key (primary key fingerprint).
ARG TOR_BROWSER_KEY=EF6E286DDA85EA2A4BA7DE684E2C6E8793298290
ARG UPDATE_STAMP=unset
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade \
 && apt-get install -y --no-install-recommends ca-certificates curl gpg gpg-agent dirmngr xz-utils \
 && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$TOR_BROWSER_VERSION" in ''|*[!0-9a-z.]*) echo "bad TOR_BROWSER_VERSION" >&2; exit 1 ;; esac; \
    f="tor-browser-linux-x86_64-${TOR_BROWSER_VERSION}.tar.xz"; \
    url="https://dist.torproject.org/torbrowser/${TOR_BROWSER_VERSION}/$f"; \
    cd /tmp; \
    curl -fsSL --proto '=https' --tlsv1.2 -o "$f" "$url"; \
    curl -fsSL --proto '=https' --tlsv1.2 -o "$f.asc" "$url.asc"; \
    export GNUPGHOME="$(mktemp -d)"; \
    gpg --batch --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org >/dev/null 2>&1 \
      || gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys "$TOR_BROWSER_KEY"; \
    gpg --batch --status-fd 1 --verify "$f.asc" "$f" > status 2>/dev/null || true; \
    # VALIDSIG's last field is the PRIMARY key fingerprint: it must be the pinned one.
    if ! grep -Eq "^\[GNUPG:\] VALIDSIG [0-9A-F]+ .* ${TOR_BROWSER_KEY}\$" status; then \
      echo "Tor Browser signature is NOT valid for key ${TOR_BROWSER_KEY}; refusing to build" >&2; cat status >&2; exit 1; \
    fi; \
    echo "Tor Browser ${TOR_BROWSER_VERSION}: signature OK (${TOR_BROWSER_KEY})"; \
    mkdir /opt/tor-browser; \
    tar -xJf "$f" -C /opt/tor-browser --strip-components=1; \
    b=/opt/tor-browser/Browser; \
    # No own tor / transports (only the gateway may reach the network), and
    # no updater (no update checks or downloads at runtime).
    rm -rf "$b/TorBrowser/Tor/tor" "$b/TorBrowser/Tor/PluggableTransports" \
           "$b/TorBrowser/Tor/torrc" "$b/TorBrowser/Tor/torrc-defaults" \
           "$b/TorBrowser/Tor/geoip" "$b/TorBrowser/Tor/geoip6" \
           "$b/updater" "$b/updater.ini" "$b/TorBrowser/Data/Tor"; \
    # "Packaged" mode: the profile goes to $HOME/.tor-browser, not the install dir.
    touch "$b/is-packaged-app"; \
    # Policies are written per start by the entrypoint (they hold the gateway
    # address, which is validated there). The install itself stays read-only.
    mkdir -p "$b/distribution"; \
    ln -s /tmp/nightjar/policies.json "$b/distribution/policies.json"; \
    rm -rf "$GNUPGHOME" /tmp/*.tar.xz*

# --- Stage 2: runtime ---------------------------------------------------------
FROM ${DEBIAN_IMAGE}

# tini: PID 1. tigervnc: X server with built-in VNC (localhost only).
# novnc + websockify: the viewer page, served on 127.0.0.1 inside the
# container. socat: the stdio end of run.ps1's relay. The rest are Tor
# Browser's runtime libraries (it bundles its own fonts).
# apt-get upgrade first: security fixes for what the base image contains.
# build.ps1 passes a daily UPDATE_STAMP so this layer is rebuilt at least daily.
ARG UPDATE_STAMP=unset
RUN set -eu; apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold upgrade; \
    if apt-cache show libgtk-3-0t64 >/dev/null 2>&1; then libs="libgtk-3-0t64 libasound2t64"; else libs="libgtk-3-0 libasound2"; fi; \
    apt-get install -y --no-install-recommends \
      tini tigervnc-standalone-server tigervnc-tools novnc python3-websockify socat \
      openbox $libs libdbus-glib-1-2 libx11-xcb1 libxtst6 libpci3 xz-utils procps; \
    rm -rf /var/lib/apt/lists/*; \
    # noVNC: always scale on the viewer side. "remote" resizing would send the
    # host window's size to the desktop (Xvnc refuses that too).
    printf '{\n  "resize": "scale"\n}\n' > /usr/share/novnc/mandatory.json; \
    useradd --uid 10200 --user-group --home-dir /home/browser --no-create-home --shell /usr/sbin/nologin browser

COPY --from=fetch --chown=root:root /opt/tor-browser /opt/tor-browser
RUN chmod -R a+rX,go-w /opt/tor-browser
COPY --chown=root:root --chmod=0755 entrypoint.sh /usr/local/bin/nightjar-browser
COPY --chown=root:root --chmod=0644 openbox-rc.xml /etc/nightjar/openbox-rc.xml
COPY --chown=root:root --chmod=0755 checks/selftest.py /opt/nightjar-checks/selftest.py

# Neutral identity. TOR_SOCKS_HOST is an IP literal, so nothing needs DNS.
ENV TZ=UTC \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    HOME=/home/browser \
    TOR_SOCKS_HOST=172.30.99.2 \
    TOR_SOCKS_PORT=9050 \
    NIGHTJAR_GEOMETRY=1400x900

USER browser
WORKDIR /home/browser

# No EXPOSE: nothing is meant to be reachable from the network.

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/nightjar-browser"]
CMD ["live"]
