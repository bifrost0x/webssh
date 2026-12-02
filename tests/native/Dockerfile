# A Linux system with systemd as PID 1, as in an LXC, Incus or Proxmox
# container, for tests/native/check.sh: the release binary runs there under
# deploy/systemd/webssh.service. The same image, started with
# /usr/local/bin/native-sshd instead of systemd, is the SSH and SFTP target.
# Test only; never deploy it.
FROM docker.io/library/ubuntu:24.04@sha256:261d8cb462e9e7dba34577fd5e443220b1d9cc650157958bbab4523a5c5124e2

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        systemd systemd-sysv dbus openssh-server ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && systemctl mask ssh.service ssh.socket systemd-logind.service getty.target \
        console-getty.service systemd-firstboot.service systemd-resolved.service \
        systemd-timesyncd.service apt-daily.timer apt-daily-upgrade.timer \
        proc-sys-fs-binfmt_misc.automount sys-kernel-config.mount sys-kernel-debug.mount \
        sys-kernel-tracing.mount \
    && systemctl set-default multi-user.target
COPY native-sshd.sh /usr/local/bin/native-sshd
RUN chmod 0755 /usr/local/bin/native-sshd

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
