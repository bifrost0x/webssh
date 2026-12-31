# A stand-in for a Proxmox node: what WebSSH reads there, and nothing behind it.
mkdir -p /etc/pve /usr/share/pve-manager
echo '{}' > /etc/pve/.version
cp -r /srv/lxc /srv/qemu-server /etc/pve/
install -m 755 /srv/bin/pvesh /usr/bin/pvesh
install -m 755 /srv/bin/pct /usr/sbin/pct
cp /srv/proxy.conf /etc/nginx/http.d/
