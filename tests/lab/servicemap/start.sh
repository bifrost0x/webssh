#!/bin/bash
# Starts SSH and the engine, loads the shared images and sets the server up
# with the compose files and web server configuration of its directory.
set -eu
password=$(cat /runtime/password)
for user in root ops gast; do echo "$user:$password" | chpasswd >/dev/null 2>&1; done
mkdir -p /run/sshd /srv
for user in root ops gast; do
  home=$(eval echo "~$user")
  mkdir -p "$home/.ssh"
  cat /runtime/id_ed25519.pub > "$home/.ssh/authorized_keys"
  chown -R "$user:$user" "$home/.ssh"
  chmod 700 "$home/.ssh"
  chmod 600 "$home/.ssh/authorized_keys"
done
install -m 600 "/runtime/hostkey-$(hostname)" /run/hostkey
/usr/sbin/sshd -h /run/hostkey
rm -f /var/run/docker.pid
dockerd --host=unix:///var/run/docker.sock --bip=172.31.0.1/24 \
  --default-address-pool=base=172.30.0.0/16,size=24 >/var/log/dockerd.log 2>&1 &
engine=$!
until docker info >/dev/null 2>&1; do sleep 0.5; done
chgrp docker /var/run/docker.sock
if [ ! -f /srv/.ready ]; then
  for image in $LAB_IMAGES; do docker load -q -i "/runtime/images/$image.tar"; done
  cp -r "/opt/lab/$(hostname)/." /srv/
  bash /srv/setup.sh
  touch /srv/.ready
fi
[ ! -f /srv/boot.sh ] || bash /srv/boot.sh
touch /run/lab-ready
wait "$engine"
