# Minimal Tor client gateway (SOCKS + DNS), runs as non-root.
# Pin to a digest once you've pulled it:  alpine:3@sha256:...
ARG ALPINE_VERSION=3
FROM alpine:${ALPINE_VERSION}

# tor: the daemon. tini: proper PID 1 (signal handling, zombie reaping).
# lyrebird: the obfs4 pluggable transport, used only in bridge mode.
# busybox (already present) provides nc/od for the healthcheck.
# apk upgrade first: security fixes for what the base image already contains.
# build.ps1 passes a daily UPDATE_STAMP so this layer is rebuilt at least daily.
ARG UPDATE_STAMP=unset
RUN apk upgrade --no-cache \
 && apk add --no-cache tor tini lyrebird \
 && (id tor >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/tor -s /sbin/nologin tor) \
 && mkdir -p /var/lib/tor /run/tor \
 && chown -R tor /var/lib/tor /run/tor \
 && chmod 700 /var/lib/tor /run/tor \
 && rm -rf /etc/tor/*

COPY --chown=root:root torrc /etc/tor/torrc
COPY --chown=root:root --chmod=0755 healthcheck.sh /usr/local/bin/healthcheck.sh
COPY --chown=root:root --chmod=0755 tor-entrypoint.sh /usr/local/bin/tor-entrypoint.sh

# Empty bridge config, so the torrc's %include also works without the entrypoint
# (e.g. tor --verify-config). The entrypoint rewrites it at every start.
RUN install -o tor -m 600 /dev/null /run/tor/bridges.conf

# Persist this so Tor keeps the same entry guards across restarts.
# Rotating guards on every restart makes you easier to profile, not harder.
VOLUME ["/var/lib/tor"]

USER tor
WORKDIR /var/lib/tor

# 9050 = SOCKS5, 5353 = DNS (UDP+TCP). Do NOT publish these to the host with -p.
EXPOSE 9050 5353/udp 5353/tcp

# Healthy only when Tor has fully bootstrapped (PROGRESS=100).
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
  CMD ["/usr/local/bin/healthcheck.sh"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/tor-entrypoint.sh"]