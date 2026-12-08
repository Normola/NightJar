# ZAPTOR IDS sensor: Suricata in the Tor gateway's network namespace,
# watching for traffic that tries to get around Tor. Listen-only.
# Pin to a digest once you've pulled it:  alpine:3@sha256:...
ARG ALPINE_VERSION=3
FROM alpine:${ALPINE_VERSION}

# Packet capture needs CAP_NET_RAW and CAP_NET_ADMIN (promiscuous mode). They
# are granted to the suricata binary only, so the container runs as a normal
# user; ids/run.ps1 drops every other capability. Only the rules in this repo
# are used: the bundled ones and suricata-update are removed so nothing
# fetches rules at runtime.
# apk upgrade first: security fixes for what the base image already contains.
# build.ps1 passes a daily UPDATE_STAMP so this layer is rebuilt at least daily.
ARG UPDATE_STAMP=unset
RUN apk upgrade --no-cache \
 && apk add --no-cache suricata tini jq libcap-utils \
 && addgroup -S -g 10101 zaptor-ids \
 && adduser -S -D -H -u 10101 -G zaptor-ids -h /nonexistent -s /sbin/nologin zaptor-ids \
 && setcap cap_net_raw,cap_net_admin=eip "$(readlink -f /usr/bin/suricata)" \
 && apk del libcap-utils \
 && rm -rf /etc/suricata/rules /etc/suricata/suricata.yaml /var/lib/suricata/* \
 && rm -f /usr/bin/suricata-update /usr/bin/suricatasc \
 && mkdir -p /etc/zaptor-ids /var/log/zaptor-ids \
 && chown zaptor-ids:zaptor-ids /var/log/zaptor-ids \
 && chmod 700 /var/log/zaptor-ids \
 && chmod 755 /etc/suricata \
 && chmod 644 /etc/suricata/*.config

COPY --chown=root:root suricata.yaml flowlog.yaml zaptor.rules /etc/zaptor-ids/
COPY --chown=root:root --chmod=0755 entrypoint.sh /usr/local/bin/zaptor-ids.sh

ENV TZ=UTC \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    ZAPTOR_NET=172.30.99.0/24 \
    TOR_GW_IP=172.30.99.2

USER zaptor-ids

# Healthy only while the ALERT sensor runs (not just the optional connection
# log). Exec form, no shell: a wrapping `sh -c` would match the pattern itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["pgrep", "-f", "^suricata -c /etc/zaptor-ids/suricata.yaml"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/zaptor-ids.sh"]
CMD ["live"]
