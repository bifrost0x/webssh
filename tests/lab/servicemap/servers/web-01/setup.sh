# nginx on the host in front of two projects whose service has one name.
for tag in shop-frontend:4 shop-api:4 ghost:6 mariadb:11 postgres:17; do docker tag traefik/whoami:v1.11 "$tag"; done
cd /srv
for p in shop blog; do docker compose -f "$p/compose.yml" up -d; done
mkdir -p /etc/nginx/ssl /var/www/status
echo 'status page' > /var/www/status/index.html
cert() { # cert NAME DOMAIN DAYS: issued so that it lives 90 days in all
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "/etc/nginx/ssl/$1.key" -out "/etc/nginx/ssl/$1.crt" \
    -subj "/O=Lab CA/CN=$2" -addext "subjectAltName=DNS:$2" \
    -not_before "$(date -u -d "@$(($(date +%s) - (90 - $3) * 86400))" +%Y%m%d%H%M%SZ)" -not_after "$(date -u -d "@$(($(date +%s) + $3 * 86400 + 3600))" +%Y%m%d%H%M%SZ)" 2>/dev/null
}
cert shop shop.lab.test 80
cert blog blog.lab.test 9
cert wrong other.lab.test 60
cp /srv/nginx/*.conf /etc/nginx/http.d/
