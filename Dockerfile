# Minimal Tor client gateway (SOCKS + DNS), runs as non-root.
# Pin to a digest once you've pulled it:  alpine:3@sha256:...
ARG ALPINE_VERSION=3
FROM alpine:${ALPINE_VERSION}

# tor: the daemon. tini: proper PID 1 (signal handling, zombie reaping).
# busybox (already present) provides nc/od for the healthcheck.
RUN apk add --no-cache tor tini \
 && (id tor >/dev/null 2>&1 || adduser -S -D -H -h /var/lib/tor -s /sbin/nologin tor) \
 && mkdir -p /var/lib/tor \
 && chown -R tor /var/lib/tor \
 && chmod 700 /var/lib/tor \
 && rm -rf /etc/tor/*

COPY --chown=root:root torrc /etc/tor/torrc
COPY --chown=root:root --chmod=0755 healthcheck.sh /usr/local/bin/healthcheck.sh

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

ENTRYPOINT ["/sbin/tini", "--"]
CMD ["tor", "-f", "/etc/tor/torrc"]