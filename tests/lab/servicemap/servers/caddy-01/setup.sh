# Caddy in a container with a mounted Caddyfile.
for tag in miniflux/miniflux:2 freshrss/freshrss:1 postgres:17; do docker tag traefik/whoami:v1.11 "$tag"; done
cd /srv && docker compose up -d
