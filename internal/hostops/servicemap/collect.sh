# Reads what a server runs for the service map: containers, networks, open
# ports and sockets with their services, and the configuration of known web
# servers. It writes nothing, asks only systemd and local container sockets
# and never wakes a sleeping engine.
#
# Every line of read content starts with "|", every line of the program
# itself with "@", so nothing read from the host can pass for a result.
LC_ALL=C
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL PATH
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG CONTAINER_HOST
umask 077
quote() { sed 's/^/|/'; }
begin() { printf '@begin %s\n' "$1"; }
end() { printf '\n@end %s %s\n' "$1" "$2"; }
have() { command -v "$1" >/dev/null 2>&1; }
printf '@webssh-map 1\n'
if ! have timeout || ! have sed || ! have awk || ! have find || ! have head; then
  printf '@end map unsupported\n'
  exit 0
fi

begin host
{ printf 'uid=%s\n' "$(id -u)"; printf 'name=%s\n' "$(head -c 255 /proc/sys/kernel/hostname 2>/dev/null)"; } | quote
end host ok

begin addresses
if have ip && a=$(timeout 2 ip -o addr show 2>/dev/null); then
  printf '%s\n' "$a" | awk 'NR <= 512 { print $2, $4 }' | quote
  end addresses "$(printf '%s\n' "$a" | awk 'END { print (NR > 512) ? "truncated" : "ok" }')"
else
  end addresses unsupported
fi

# Programs of the host itself: a program in a container has a further
# process ID in the nested namespace.
begin programs
# Read without a further process: a web server can have hundreds of them.
facts() {
  u= d=
  while read -r k v rest; do
    case $k in
      Uid:) u=$v ;;
      NSpid:) set -- $v $rest; d=$#; break ;;
    esac
  done < "$1/status"
}
facts /proc/self 2>/dev/null
own=$d
for p in /proc/[0-9]*; do
  read -r c < "$p/comm" || continue
  case $c in
    nginx|openresty|angie|apache2|httpd|haproxy|caddy|traefik|cloudflared|lighttpd|envoy|litespeed|lshttpd|h2o|varnishd|pound) ;;
    *) continue ;;
  esac
  facts "$p"
  [ "$d" = "$own" ] || continue
  # With the account it runs as, which tells whose port it can be.
  printf '%s %s\n' "$c" "$u"
done 2>/dev/null | sort -u | head -n 200 | quote
end programs ok

# Which programs run in which control group. Every account may read this; it
# links a program to a service of another name.
begin services
for p in /proc/[0-9]*; do
  read -r c < "$p/comm" || continue
  while read -r g; do
    case $g in
      0::*.service*|*:name=systemd:*.service*|0::*/openrc.*) printf '%s %s\n' "${g#*:*:}" "$c" ;;
    esac
  done < "$p/cgroup"
done 2>/dev/null | sort -u | head -n 2000 | quote
end services ok

uids=
begin ports
# -e adds the control group, which names the service behind a port that
# belongs to another account. Versions without it answer the plain call.
listeners() {
  o=$(timeout 3 ss -lntupe 2>/dev/null)
  case $? in
    0) printf '%s\n' "$o" ;;
    124|143) return 1 ;;
    *) timeout 3 ss -lntup 2>/dev/null ;;
  esac
}
if have ss && s=$(listeners) && [ -n "$s" ]; then
  # Counted apart: a wide range of UDP ports must not push out TCP.
  printf '%s\n' "$s" | awk '($1 == "tcp" && ++t <= 2000) || ($1 == "udp" && ++u <= 1000) { print "ss", $0 }' | quote
  uids=$(printf '%s\n' "$s" | awk '{ for (i = 7; i <= NF; i++) if ($i ~ /^uid:[0-9]+$/) print substr($i, 5) }' | sort -u)
  end ports "$(printf '%s\n' "$s" | awk '{ n[$1]++ } END { print (n["tcp"] > 2000 || n["udp"] > 1000) ? "truncated" : "ok" }')"
elif [ -r /proc/net/tcp ]; then
  s=$(for f in tcp tcp6 udp udp6; do
    [ -r "/proc/net/$f" ] && awk -v f="$f" 'FNR > 1 && ($4 == "0A" || (f ~ /^udp/ && $4 == "07")) { if (++n > 1000) { print "cut"; exit }; print f, $2, $8 }' "/proc/net/$f"
  done)
  printf '%s\n' "$s" | awk 'NF == 3' | quote
  uids=$(printf '%s\n' "$s" | awk 'NF == 3 { print $3 }' | sort -u)
  end ports "$(printf '%s\n' "$s" | awk '$0 == "cut" { c = 1 } END { print c ? "truncated" : "ok" }')"
else
  end ports unsupported
fi

# The names of the accounts that hold these ports, and no others.
begin accounts
if [ -n "$uids" ] && [ -r /etc/passwd ]; then
  awk -F: -v uids=" $(printf '%s ' $uids)" '$3 ~ /^[0-9]+$/ && index(uids, " " $3 " ") && ++n <= 200 { print $3, $1 }' /etc/passwd | quote
fi
end accounts ok

# Socket files that are listened on, and which running service owns which
# directory below /run.
begin sockets
if have ss; then
  timeout 2 ss -lxp 2>/dev/null | awk '$1 ~ /^u_/ && $5 ~ /^\// && ++n <= 500 { print "ss", $0 }' | quote
fi
if [ -d /run/systemd/system ] && have systemctl; then
  timeout 2 systemctl show --type=service --state=running -p Id -p RuntimeDirectory '*' 2>/dev/null | awk '
    function flush() { if (unit != "" && dirs != "" && ++n <= 200) print "run", unit, dirs; unit = dirs = "" }
    $0 == "" { flush() }
    sub(/^Id=/, "") { unit = $0 }
    sub(/^RuntimeDirectory=/, "") { dirs = $0 }
    END { flush() }' | quote
fi
end sockets ok

begin hosts
if [ -r /etc/hosts ]; then
  head -c 65536 /etc/hosts | quote
  end hosts ok
else
  end hosts absent
fi

# Only these fields leave the engine: no environment values, no command
# lines and no labels beyond routing and Compose.
fields='{"id":{{json .ID}},"name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}},"finished":{{json .State.FinishedAt}},"exit":{{json .State.ExitCode}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}""{{end}},"netmode":{{json .HostConfig.NetworkMode}},"networks":[{{range $n, $v := .NetworkSettings.Networks}}{"name":{{json $n}},"id":{{json $v.NetworkID}},"aliases":{{json $v.Aliases}},"ip":{{json $v.IPAddress}},"ip6":{{json $v.GlobalIPv6Address}}},{{end}}null],"ports":{{json .NetworkSettings.Ports}},"bindings":{{json .HostConfig.PortBindings}},"extrahosts":{{json .HostConfig.ExtraHosts}},"mounts":[{{range .Mounts}}{"type":{{json .Type}},"name":{{json .Name}},"source":{{json .Source}},"target":{{json .Destination}}},{{end}}null],"labels":[{{range $k, $v := .Config.Labels}}{{$l := lower $k}}{{$p := split $l "."}}{{if or (eq $l "com.docker.compose.project") (eq $l "com.docker.compose.service") (eq $l "com.docker.compose.depends_on") (eq $l "traefik.enable") (eq $l "traefik.docker.network") (eq $l "com.docker.swarm.service.name")}}[{{json $l}},{{json $v}}],{{else if eq (index $p 0) "traefik"}}{{$u := ""}}{{if ge (len $p) 5}}{{if and (eq (index $p 1) "http") (eq (index $p 2) "routers")}}{{if and (eq (len $p) 5) (or (eq (index $p 4) "rule") (eq (index $p 4) "rulesyntax") (eq (index $p 4) "service") (eq (index $p 4) "entrypoints") (eq (index $p 4) "tls") (eq (index $p 4) "priority"))}}{{$u = "v"}}{{end}}{{if eq (index $p 4) "tls"}}{{if ne $u "v"}}{{$u = "k"}}{{end}}{{end}}{{end}}{{end}}{{if eq (len $p) 7}}{{if and (eq (index $p 1) "http") (eq (index $p 2) "services") (eq (index $p 4) "loadbalancer") (eq (index $p 5) "server") (or (eq (index $p 6) "port") (eq (index $p 6) "scheme"))}}{{$u = "v"}}{{end}}{{end}}{{if ge (len $p) 2}}{{if or (eq (index $p 1) "tcp") (eq (index $p 1) "udp")}}{{$u = "k"}}{{end}}{{end}}{{if eq $u "v"}}[{{json $l}},{{json $v}}],{{else if eq $u "k"}}[{{json $l}},""],{{end}}{{end}}{{end}}null],"options":[{{range .Args}}{{$a := split . "="}}{{$o := lower (index $a 0)}}{{$p := split $o "."}}{{if or (eq $o "--configfile") (eq $o "--providers.docker") (eq $o "--providers.docker.exposedbydefault") (eq $o "--providers.docker.constraints") (eq $o "--providers.docker.defaultrule") (eq $o "--providers.docker.network") (eq $o "--providers.docker.endpoint") (eq $o "--providers.docker.allowemptyservices") (eq $o "--providers.docker.allownonrunning") (eq $o "--providers.docker.usebindportip") (eq $o "--providers.swarm") (eq $o "--providers.file.filename") (eq $o "--providers.file.directory")}}{{json .}},{{else if and (eq (index $p 0) "--entrypoints") (eq (len $p) 3)}}{{if eq (index $p 2) "address"}}{{json .}},{{end}}{{else if eq (index $p 0) "--providers"}}{{json $o}},{{end}}{{end}}null],"envnames":[{{range .Config.Env}}{{$n := index (split . "=") 0}}{{if eq (index (split $n "_") 0) "TRAEFIK"}}{{json $n}},{{end}}{{end}}null]}'
mounts='{{$i := .Config.Image}}{{$d := .ID}}{{range .Mounts}}{{$d}}{{"\t"}}{{$i}}{{"\t"}}{{.Destination}}{{"\t"}}{{.Source}}{{"\n"}}{{end}}'
table=
# mounted keeps the rows of the table that may hold configuration, before
# anything is cut. The loop at the end decides about each.
mounted() {
  awk -F '\t' 'NF == 4 && length($1) == 64 && $3 ~ /^\// && $4 ~ /^\// && !($2 ~ /[^A-Za-z0-9._\/:@-]/) && ($3 ~ /^\/etc\/(nginx|caddy|traefik)(\/|$)/ || $3 ~ /^\/traefik\.(yml|yaml|toml)$/ || ($3 == "/data" && $2 ~ /nginx-proxy-manager|npmplus/) || ($2 ~ /traefik/ && $3 ~ /(\.(yml|yaml|toml)|^\/(dynamic|config|rules|conf))$/))' | sort -u | head -n 401
}

# engine KIND COMMAND...: one engine through its local socket.
engine() {
  kind=$1
  shift
  begin "$kind"
  ids=$(timeout 4 "$@" ps -aq --no-trunc 2>/dev/null)
  case $? in
    0) ;;
    124|143) end "$kind" timeout; return ;;
    *) end "$kind" denied; return ;;
  esac
  state=ok
  count=$(printf '%s\n' "$ids" | awk '/^[0-9a-f]+$/ { n++ } END { print n + 0 }')
  [ "$count" -gt 200 ] && state=truncated
  ids=$(printf '%s\n' "$ids" | awk '/^[0-9a-f]+$/ && length($0) == 64' | head -n 200)
  if [ -n "$ids" ]; then
    # A container that ends meanwhile makes the command fail after it
    # printed the others; the second list below shows the change.
    # The word splitting of the checked IDs is intended.
    timeout 6 "$@" inspect --type container --format "$fields" $ids 2>/dev/null | head -c 1500000 | quote
    table=$(timeout 6 "$@" inspect --type container --format "$mounts" $ids 2>/dev/null | mounted)
    [ "$(printf '%s\n' "$table" | awk 'END { print NR }')" -gt 400 ] && state=truncated
  fi
  printf '\n@count %s\n' "$(printf '%s\n' "$ids" | awk 'NF { n++ } END { print n + 0 }')"
  # The same facts again: a difference means the server changed meanwhile.
  again=$(timeout 4 "$@" ps -aq --no-trunc 2>/dev/null | awk '/^[0-9a-f]+$/ && length($0) == 64' | head -n 200)
  if [ -n "$again" ]; then
    timeout 6 "$@" inspect --type container --format '{{.ID}} {{.State.Status}} {{.State.StartedAt}}' $again 2>/dev/null | head -c 65536 | sed 's/^/|=/'
  fi
  end "$kind" "$state"
}

dstart() {
  { [ -d /run/systemd/system ] && have systemctl; } || return 1
  systemctl -q "$@" is-active docker.service && return 1
  systemctl -q "$@" is-active docker.socket; [ $? -le 1 ]
}
du=
dsock=
psock=
if [ -S /var/run/docker.sock ]; then dsock=/var/run/docker.sock
elif [ -n "$XDG_RUNTIME_DIR" ] && [ -S "$XDG_RUNTIME_DIR/docker.sock" ]; then dsock=$XDG_RUNTIME_DIR/docker.sock; du=--user
fi
if [ -n "$dsock" ] && [ -h "$dsock" ] && have readlink; then
  case $(readlink "$dsock" 2>/dev/null | head -c 256) in
    *podman*) psock=$dsock; dsock= ;;
  esac
fi
if [ -n "$dsock" ]; then
  if dstart $du; then begin docker; end docker asleep
  elif ! have docker; then begin docker; end docker unsupported
  else engine docker docker -H "unix://$dsock"
  fi
elif have dockerd; then begin docker; end docker asleep
else begin docker; end docker absent
fi
# Podman is only named; its containers are not read.
if [ -n "$psock" ] || have podman; then
  begin podman; end podman unsupported
fi

# Configuration files. Keys, password files and backups are never read; only
# their names are sent, so that an include of one shows as a gap. A file is
# content for the reader only, never for a command.
total=0
files=0
top=
named=
nl='
'
# real PATH: where it leads, judged below the directory that is read ($top). Nothing if that is no place for configuration:
# a link must not make the reader fetch a key or a file of the kernel.
real() {
  r=$(readlink -f "$1" 2>/dev/null)
  if [ -z "$r" ]; then
    [ -h "$1" ] && return
    r=$1
  fi
  case $r in *"$nl"*|/proc/*|/sys/*|/dev/*) return ;; esac
  if [ "$r" != "$1" ]; then
    b=/$r
    [ -n "$top" ] && b=${r#"$top"}
    case $b in */private/*|*/ssl/*|*/certs/*|*/acme/*) return ;; esac
    case $r in /run/*|/etc/*shadow*) return ;; esac
    case ${r##*/} in *.key|*.pem|*.crt|*.csr|*.p12|*.pfx|*.jks|*passwd*|*secret*|*.json|*.sqlite*|*.log) return ;; esac
  fi
  printf '%s\n' "$r"
}
emit() { # emit LABEL REAL SHOWN
  case $3 in *[!A-Za-z0-9._/@:+,=~\ -]*) printf '@skip name\n'; return ;; esac
  if [ ! -f "$2" ]; then return; fi
  if [ ! -r "$2" ]; then printf '@denied %s\n' "$3"; return; fi
  from=$(real "$2")
  if [ -z "$from" ]; then printf '@left %s\n' "$3"; return; fi
  # The redirection is inside: opening a pipe would wait as well.
  size=$(timeout 2 sh -c 'wc -c < "$1"' sh "$from" 2>/dev/null) || { printf '@denied %s\n' "$3"; return; }
  if [ "$size" -gt 262144 ]; then printf '@skip size\n'; return; fi
  if [ "$files" -ge 400 ] || [ $((total + size)) -gt 1500000 ]; then
    # Sites that are only available matter where something includes them.
    case $3 in
      */sites-available/*)
        d=${3%%/sites-available/*}/sites-available/
        [ "$d" = "$named" ] || printf '@left %s\n' "$d"
        named=$d ;;
      *) printf '@skip size\n' ;;
    esac
    return
  fi
  files=$((files + 1))
  total=$((total + size))
  printf '@file %s\n' "$3"
  timeout 2 head -c 262144 "$from" 2>/dev/null | quote
  printf '\n@eof\n'
}
# tree LABEL REAL-DIR SHOWN-DIR -L|-H DEPTH: the files below a directory.
tree() {
  if [ ! -d "$2" ]; then printf '@denied %s\n' "$3"; return; fi
  if [ ! -r "$2" ] || [ ! -x "$2" ]; then printf '@denied %s\n' "$3"; return; fi
  top=$(readlink -f "$2" 2>/dev/null)
  if timeout 3 find "$4" "$2" -mindepth 1 -maxdepth "$5" -type d \( -name private -o -name ssl -o -name certs -o -name acme -o -path "*$nl*" \) -prune -o -type d -print 2>/dev/null | head -n 200 | {
    while IFS= read -r d; do [ -r "$d" ] && [ -x "$d" ] || exit 1; done; exit 0; }; then :; else printf '@denied %s\n' "$3"; fi
  printf '@root %s\n' "$3"
  # A line break in a name would make two paths of one.
  [ -z "$(timeout 3 find "$4" "$2" -maxdepth "$5" -path "*$nl*" 2>/dev/null | head -c 1)" ] || printf '@skip name\n'
  # Links to available sites come before the sites, which would else use up
  # the room for what is enabled.
  list=$(timeout 3 find "$4" "$2" -mindepth 1 -maxdepth "$5" -type d \( -name private -o -name ssl -o -name certs -o -name acme -o -path "*$nl*" \) -prune -o -type f ! -path "*$nl*" ! -name '*.key' ! -name '*.pem' ! -name '*.crt' ! -name '*.csr' ! -name '*.p12' ! -name '*.pfx' ! -name '*.jks' ! -name '*htpasswd*' ! -name '*passwd*' ! -name '*secret*' ! -name '*.bak' ! -name '*~' ! -name '*.json' ! -name '*.sqlite*' ! -name '*.log' ! -name '*.gz' ! -name '*.so' -print 2>/dev/null | sort | awk '/\/sites-available\// { late[++n] = $0; next } { print } END { for (i = 1; i <= n; i++) print late[i] }' | head -n 401)
  # What the list leaves out is named, so that an include of it is a gap:
  # files by their name, links that were not followed and whole directories.
  rest=$({
    printf '%s\n' "$list"
    printf '\n'
    timeout 3 find "$4" "$2" -mindepth 1 -maxdepth "$5" -type d \( -name private -o -name ssl -o -name certs -o -name acme -o -path "*$nl*" \) -prune -o ! -type d ! -path "*$nl*" -print 2>/dev/null
    timeout 3 find "$4" "$2" -mindepth 1 -maxdepth "$5" -type d \( -name private -o -name ssl -o -name certs -o -name acme \) ! -path "*$nl*" 2>/dev/null | sed 's|$|/|'
    timeout 3 find "$4" "$2" -mindepth "$5" -maxdepth "$5" -type d ! -path "*$nl*" 2>/dev/null | sed 's|$|/|'
  } | awk '!body { if ($0 == "") body = 1; else { read[$0]; all++ }; next }
    $0 == "" || $0 in read { next }
    all > 400 { sub(/\/sites-available\/.*/, "/sites-available/") }
    !seen[$0]++ { if (++n > 400) { print "+"; exit }; print }')
  old=$IFS
  IFS='
'
  set -f
  for f in $list; do
    IFS=$old
    case $f in "$2"/*) ;; *) continue ;; esac
    emit "$1" "$f" "$3${f#"$2"}"
  done
  IFS='
'
  for f in $rest; do
    IFS=$old
    [ "$f" = + ] && { printf '@skip size\n'; continue; }
    shown=$3${f#"$2"}
    case $shown in *[!A-Za-z0-9._/@:+,=~\ -]*) printf '@skip name\n' ;; *) printf '@left %s\n' "$shown" ;; esac
  done
  IFS=$old
  set +f
}

if [ -d /etc/nginx ]; then
  begin "config nginx host"
  tree nginx /etc/nginx /etc/nginx -L 4
  top=
  [ -f /etc/letsencrypt/options-ssl-nginx.conf ] && emit nginx /etc/letsencrypt/options-ssl-nginx.conf /etc/letsencrypt/options-ssl-nginx.conf
  end "config nginx host" ok
fi
if [ -d /etc/caddy ]; then
  begin "config caddy host"
  tree caddy /etc/caddy /etc/caddy -L 4
  end "config caddy host" ok
fi
if [ -d /etc/traefik ]; then
  begin "config traefik host"
  tree traefik /etc/traefik /etc/traefik -L 4
  end "config traefik host" ok
fi

# Mounted configuration of containers. The table holds container ID, image,
# path in the container and path on the host.
tab=$(printf '\t')
printf '%s\n' "$table" | awk 'NF' | head -n 400 | {
  while IFS=$tab read -r id image target source; do
    kind=
    case $target in
      /etc/nginx|/etc/nginx/nginx.conf|/etc/nginx/conf.d|/etc/nginx/conf.d/*|/etc/nginx/http.d|/etc/nginx/http.d/*|/etc/nginx/sites-enabled|/etc/nginx/sites-enabled/*|/etc/nginx/snippets|/etc/nginx/snippets/*|/etc/nginx/templates|/etc/nginx/templates/*) kind=nginx ;;
      /etc/caddy|/etc/caddy/*) kind=caddy ;;
      /etc/traefik|/etc/traefik/*|/traefik.yml|/traefik.yaml|/traefik.toml) kind=traefik ;;
      /data) case $image in *nginx-proxy-manager*|*npmplus*) kind=npm; source=$source/nginx; target=/data/nginx ;; esac ;;
    esac
    case $image in
      *traefik*) case $target in *.yml|*.yaml|*.toml|/dynamic|/config|/rules|/conf) kind=traefik ;; esac ;;
    esac
    [ -n "$kind" ] || continue
    case $target in */ssl|*/ssl/*|*/certs|*/certs/*|*.key|*.pem|*.crt|*.json) continue ;; esac
    case $target in *[!A-Za-z0-9._/@:+,=~\ -]*) continue ;; esac
    label="config $kind $id"
    begin "$label"
    top=$(readlink -f "${source%/*}/" 2>/dev/null)
    if [ -f "$source" ]; then emit "$kind" "$source" "$target"
    elif [ -d "$source" ]; then tree "$kind" "$source" "$target" -H 4
    else printf '@denied %s\n' "$target"
    fi
    end "$label" ok
  done
}
printf '@end map ok\n'
