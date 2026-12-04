#!/usr/bin/env bash
# The way back with the 3.3 data still in DATA_DIR (state S2) and a local
# source configured: the candidate migrates the golden 3.3 data, the
# previous release starts on it, the candidate starts again. While the 3.3
# data is there the migration compares DATA_DIR at every start, so the
# candidate writes nothing new at its top: the instance marker lies in go/,
# which the comparison of every release leaves out.
#
#   IMG=webssh:local [OLD_IMG=...] tests/image/rollback-s2.sh
#
# Only the container and the volumes named $P* are created, and removed again.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 1

IMG=${IMG:-webssh:local}
# The pin of rollback.sh: the newest published release before the candidate.
OLD_IMG=${OLD_IMG:-$(sed -n 's/^OLD_IMG=${OLD_IMG:-\(.*\)}$/\1/p' tests/image/rollback.sh)}
BUSYBOX=busybox:1.38-musl@sha256:80e38f9a1b39188b8bdb28879178edb322a4402b081a9aedda1924609decd6f6
GOLDEN=tests/golden/fixture/legacy/datadir-extended.tar
P=${P:-rb-s2}
WORK=
fail=0

cleanup() {
  docker rm -f "$P-web" >/dev/null 2>&1
  docker volume rm -f "$P-data" "$P-recovery" "$P-share" >/dev/null 2>&1
  [ -n "$WORK" ] && rm -rf "$WORK"
}
trap cleanup EXIT
cleanup
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rb-s2.XXXXXX")
mkdir "$WORK/local"
printf '{"sources": [{"id": "share", "name": "Share", "path": "/srv/share", "users": ["admin"]}]}\n' >"$WORK/local/sources.json"
cp "$GOLDEN" "$WORK/golden.tar"
chmod -R a+rX,go-w "$WORK"
docker image inspect "$OLD_IMG" >/dev/null 2>&1 || docker pull -q "$OLD_IMG" >/dev/null || { echo "cannot pull $OLD_IMG"; exit 1; }
docker run --rm -v "$P-data:/d" -v "$WORK:/w:ro" "$BUSYBOX" \
  sh -c 'tar xf /w/golden.tar -C /tmp && cp -a /tmp/data/. /d/ && chown -R 1000:1000 /d && chmod 700 /d' || exit 1
docker run --rm -v "$P-recovery:/r" "$BUSYBOX" chown 1000:1000 /r || exit 1
docker run --rm -v "$P-share:/s" "$BUSYBOX" sh -c 'touch /s/.webssh-source && mkdir /s/docs' || exit 1

# round NAME IMAGE: start, wait for /ready, check the log, stop.
round() {
  local code=000 port logs
  docker rm -f "$P-web" >/dev/null 2>&1
  docker run -d --name "$P-web" -e DEPLOYMENT_PROFILE=homelab -e SESSION_COOKIE_SECURE=false \
    -e BACKUP_TEMP_DIR=/app/recovery -e LOCAL_SOURCES_FILE=/srv/config/sources.json \
    -v "$P-data:/app/data" -v "$P-recovery:/app/recovery" -v "$P-share:/srv/share:ro" -v "$WORK/local:/srv/config:ro" \
    -p 127.0.0.1::5000 "$2" >/dev/null || { echo "FAIL $1: the container does not start"; fail=1; return; }
  for _ in $(seq 120); do
    port=$(docker port "$P-web" 5000/tcp 2>/dev/null | head -1)
    [ -n "$port" ] && code=$(curl -s -o /dev/null -w '%{http_code}' "http://$port/ready")
    [ "$code" = 200 ] && break
    [ "$(docker inspect -f '{{.State.Running}}' "$P-web")" = true ] || break
    sleep 0.5
  done
  logs=$(docker logs "$P-web" 2>&1)
  if [ "$code" = 200 ] && grep -q 'msg="data state" state=S2' <<<"$logs"; then echo "PASS $1: ready in S2"
  else echo "FAIL $1: /ready $code"; tail -5 <<<"$logs"; fail=1; fi
  if grep -q 'legacy_changed' <<<"$logs"; then echo "FAIL $1: the 3.3 data reads as changed"; fail=1; fi
  if grep -q 'local source not usable' <<<"$logs"; then echo "FAIL $1: the local source is not usable"; fail=1; fi
  docker stop -t 30 "$P-web" >/dev/null
  if docker run --rm -v "$P-data:/d:ro" "$BUSYBOX" test -e /d/.webssh-instance -o -e /d/backups; then
    echo "FAIL $1: a new entry in DATA_DIR beside the 3.3 data"; fail=1
  fi
  if [ "$2" = "$IMG" ] && ! docker run --rm -v "$P-data:/d:ro" "$BUSYBOX" \
      sh -c '[ "$(wc -c </d/go/.webssh-instance)" -eq 64 ]'; then
    echo "FAIL $1: no instance marker in DATA_DIR/go"; fail=1
  fi
}

round "the candidate migrates" "$IMG"
round "the previous release" "$OLD_IMG"
round "the candidate again" "$IMG"
[ "$fail" -eq 0 ] && echo "== the way back in S2 works"
[ "$fail" -eq 0 ]
