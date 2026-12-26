# A machine for the installer: systemd and what a server has, nothing of wgrest.
ARG BASE=ubuntu:26.04
FROM ${BASE}
# The packages of one row, such as ufw or firewalld.
ARG EXTRA=
RUN if command -v apt-get >/dev/null; then \
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
            busybox ca-certificates curl iproute2 iptables iputils-ping kmod nftables openssh-client \
            openssh-server openssl procps python3-minimal libpython3-stdlib systemd systemd-sysv \
            wireguard-tools $EXTRA \
        && rm -rf /var/lib/apt/lists/*; \
    else \
        dnf install -y busybox ca-certificates curl iproute iptables-nft iputils kmod nftables \
            openssh-clients openssh-server openssl procps-ng python3 shadow-utils systemd tar gzip \
            wireguard-tools $EXTRA \
        && dnf clean all; \
    fi
# These would reach for the host's kernel from a privileged container.
RUN systemctl mask systemd-sysctl.service systemd-modules-load.service systemd-udevd.service \
    systemd-udev-trigger.service systemd-resolved.service getty.target console-getty.service \
    sys-kernel-config.mount sys-kernel-debug.mount sys-kernel-tracing.mount
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
