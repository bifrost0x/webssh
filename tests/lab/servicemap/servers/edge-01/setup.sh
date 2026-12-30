# Traefik with labels and with its file provider.
for tag in gitea/gitea:1.24 n8nio/n8n:2 homeassistant/home-assistant:2026 postgres:17 uptime-kuma:2; do docker tag traefik/whoami:v1.11 "$tag"; done
docker network create web
cd /srv
docker compose -f traefik/compose.yml up -d
docker compose -f apps/compose.yml up -d
docker stop -t 1 kuma
