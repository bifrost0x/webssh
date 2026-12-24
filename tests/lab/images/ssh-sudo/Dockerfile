# OpenSSH (Debian 12) with sudo: sudouser may run any command as root
# without a password (sudo -n), as automation's sudo steps need. No
# systemd: sudo steps take the setsid runner. Lab only, bound to loopback.
FROM docker.io/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install --yes --no-install-recommends \
        openssh-server sudo procps \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/ssh/ssh_host_* \
    && mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config
COPY sudoers /etc/sudoers.d/lab
COPY entrypoint.sh /usr/local/bin/lab-sshd-sudo
RUN chmod 0440 /etc/sudoers.d/lab && chmod 0755 /usr/local/bin/lab-sshd-sudo && visudo -cf /etc/sudoers.d/lab

EXPOSE 22
ENTRYPOINT ["/usr/local/bin/lab-sshd-sudo"]
