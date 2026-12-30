# Creates the hosts through the API of Nginx Proxy Manager, as its pages do.
password=$(cat /runtime/password)
api=http://127.0.0.1:81/api
until curl -fs $api/ | grep -q OK; do sleep 1; done
token=
until [ -n "$token" ]; do
  token=$(curl -s $api/tokens -H 'Content-Type: application/json' -d "{\"identity\":\"admin@lab.test\",\"secret\":\"$password\"}" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
  [ -n "$token" ] || sleep 1
done
host() { # host DOMAIN FORWARD PORT LOCATIONS ADVANCED [ENABLED]
  curl -fsS -o /dev/null $api/nginx/proxy-hosts -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d "{\"domain_names\":[\"$1\"],\"forward_scheme\":\"http\",\"forward_host\":\"$2\",\"forward_port\":$3,\"access_list_id\":0,\"certificate_id\":0,\"ssl_forced\":false,\"caching_enabled\":false,\"block_exploits\":true,\"advanced_config\":\"$5\",\"meta\":{},\"allow_websocket_upgrade\":true,\"http2_support\":false,\"hsts_enabled\":false,\"hsts_subdomains\":false,\"locations\":[$4],\"enabled\":${6:-true}}"
}
host cloud.lab.test nextcloud 80 '' ''
host photos.lab.test immich-server 2283 '{"path":"/share","forward_scheme":"http","forward_host":"jellyfin","forward_port":8096,"advanced_config":""}' ''
host vault.lab.test vaultwarden 80 '' 'client_max_body_size 525m;'
host grafana.lab.test 172.31.0.1 3000 '' ''
host docs.lab.test paperless 8000 '' ''
host media.lab.test jellyfin 8096 '' ''
host old.lab.test jellyfin 8096 '' '' false
id=$(curl -s $api/nginx/proxy-hosts -H "Authorization: Bearer $token" | tr '{' '\n' | sed -n 's/^"id":\([0-9]*\).*old\.lab\.test.*/\1/p' | head -n 1)
[ -z "$id" ] || curl -s -o /dev/null -X POST "$api/nginx/proxy-hosts/$id/disable" -H "Authorization: Bearer $token"
