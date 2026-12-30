# Everything runs in containers behind Nginx Proxy Manager.
for tag in nextcloud:31 ghcr.io/immich-app/immich-server:v2 vaultwarden/server:1.34 grafana/grafana:12 postgres:17 redis:8 \
  ghcr.io/immich-app/postgres:16 ghcr.io/paperless-ngx/paperless-ngx:2 jellyfin/jellyfin:10; do docker tag traefik/whoami:v1.11 "$tag"; done
docker network create proxy
cd /srv
for p in npm nextcloud immich tools; do docker compose -f "$p/compose.yml" up -d --quiet-pull; done
docker stop -t 1 paperless
bash /srv/hosts.sh
