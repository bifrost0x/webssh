#!/bin/sh
# sshd for sudouser with the password from the read-only runtime. The host
# key is made at each start; tests trust it on first use.
set -eu
install -d -m 0755 /etc/ssh/keys
[ -f /etc/ssh/keys/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/keys/ssh_host_ed25519_key
id -u sudouser >/dev/null 2>&1 || useradd --create-home --shell /bin/sh sudouser
printf 'sudouser:%s\n' "$(head -n1 /lab/secrets/ssh-sudouser)" | chpasswd
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
