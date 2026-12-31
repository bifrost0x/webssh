#!/usr/bin/env bash
# Starts the test servers of the service map, with --webssh also WebSSH
# built from this checkout.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p runtime/images
[ -s runtime/password ] || head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n' > runtime/password
# Host keys that outlive the servers, so WebSSH keeps trusting them.
for name in id_ed25519 hostkey-docker-01 hostkey-web-01 hostkey-edge-01 hostkey-caddy-01 hostkey-pve-01; do
  [ -s "runtime/$name" ] || ssh-keygen -q -t ed25519 -N '' -C map-lab -f "runtime/$name"
done
save() { [ -s "runtime/images/$1.tar" ] || { docker image inspect "$2" >/dev/null 2>&1 || docker pull -q "$2"; docker save -o "runtime/images/$1.tar" "$2"; }; }
save whoami traefik/whoami:v1.11
save npm jc21/nginx-proxy-manager:latest
save traefik traefik:v3.6
save caddy caddy:2-alpine
# A recreated server starts with an empty engine: with the old one its
# containers would start before their files are in place.
docker compose up -d --build --wait -V docker-01 web-01 edge-01 caddy-01 pve-01
if [ "${1:-}" = --webssh ]; then
  docker compose --profile webssh up -d --build --wait webssh
  # Refused when the account is there already.
  MSYS_NO_PATHCONV=1 docker compose exec -T webssh /app/webssh create-admin --username admin --password-file /run/lab-password || true
fi
