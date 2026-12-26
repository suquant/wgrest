# The context holds this folder's files and `wgrest`, the static program of the release for the
# platform that is built.
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
# The base stands still, its packages do not: the fixes since then come with each build.
RUN apk upgrade --no-cache \
    && apk add --no-cache iptables iptables-legacy nftables tar wireguard-tools \
    && adduser -S -D -H -h /var/lib/wgrest -s /sbin/nologin wgrest \
    # One volume holds all that must stay: the three folders lead into it.
    && rm -rf /etc/wireguard /etc/wgrest /var/lib/wgrest \
    && ln -s /data/wireguard /etc/wireguard \
    && ln -s /data/wgrest /etc/wgrest \
    && ln -s /data/lib /var/lib/wgrest
COPY wgrest /usr/local/bin/wgrest
COPY entrypoint.sh /usr/local/bin/entrypoint
VOLUME /data
ENTRYPOINT ["/usr/local/bin/entrypoint"]
CMD ["keep"]
