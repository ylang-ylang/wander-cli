FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV container=docker

RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd \
    systemd-sysv \
    dbus \
    openssh-server \
    nftables \
    iptables \
    iproute2 \
    docker.io \
    docker-compose-v2 \
    openssl \
    logrotate \
    curl \
    ca-certificates \
    python3 \
    procps \
  && apt-get clean \
  && rm -rf /var/lib/apt/lists/*

# Keep container systemd clean: mask hardware/TTY units not used inside containers.
RUN systemctl mask \
    systemd-udevd.service \
    systemd-udevd-kernel.socket \
    systemd-udevd-control.socket \
    systemd-remount-fs.service \
    getty@.service \
    console-getty.service \
    dev-hugepages.mount \
    sys-fs-fuse-connections.mount || true

# Use classic ssh.service on port 22 (not socket activation) with pubkey-only root login.
RUN systemctl disable ssh.socket 2>/dev/null || true \
  && systemctl enable ssh.service docker.service containerd.service \
  && mkdir -p /run/sshd /root/.ssh /etc/docker /etc/ssh/sshd_config.d \
  && chmod 0700 /root/.ssh

RUN printf '%s\n' \
    'Port 22' \
    'PermitRootLogin prohibit-password' \
    'PubkeyAuthentication yes' \
    'PasswordAuthentication no' \
    'UsePAM no' \
    > /etc/ssh/sshd_config.d/99-wander-sim.conf

# Named volume backs /var/lib/docker so overlay2 works cleanly without overlay-on-overlay.
RUN printf '%s\n' '{"storage-driver":"overlay2"}' > /etc/docker/daemon.json

# Sentinel /etc/nftables.conf so E2E can assert wander never modifies it.
RUN printf '%s\n' \
    '#!/usr/sbin/nft -f' \
    '# wander-sim-vps original /etc/nftables.conf (must remain untouched)' \
    'flush ruleset' \
    > /etc/nftables.conf

# Boot prep unit: make root mount rshared so node-exporter /:/host:ro,rslave works inside DinD.
RUN printf '%s\n' \
    '[Unit]' \
    'Description=WANDer sim-vps mount propagation and sshd runtime prep' \
    'Before=docker.service ssh.service' \
    '' \
    '[Service]' \
    'Type=oneshot' \
    'ExecStart=/bin/sh -c "mount --make-rshared / || true; mkdir -p /run/sshd /root/.ssh && chmod 0700 /root/.ssh"' \
    'RemainAfterExit=yes' \
    '' \
    '[Install]' \
    'WantedBy=multi-user.target' \
    > /etc/systemd/system/wander-sim-prep.service \
  && systemctl enable wander-sim-prep.service

STOPSIGNAL SIGRTMIN+3
EXPOSE 22
ENTRYPOINT ["/sbin/init"]
