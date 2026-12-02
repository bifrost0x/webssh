#!/bin/sh
# The SSH and SFTP target of tests/native/check.sh: one user with the
# password from /secret (read-only mount), a host key made at each start.
set -eu
ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key
id -u nativeuser >/dev/null 2>&1 || useradd --create-home --shell /bin/sh nativeuser
printf 'nativeuser:%s\n' "$(head -n1 /secret)" | chpasswd
mkdir -p /run/sshd
cat >/etc/ssh/sshd_config.d/native.conf <<'CONF'
HostKey /etc/ssh/ssh_host_ed25519_key
PasswordAuthentication yes
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers nativeuser
CONF
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e
