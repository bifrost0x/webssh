package hosts

import (
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// fields is the part of an Identity a corpus case pins, keyed like the
// stored facts. nil stands for an absent value.
type fields map[string]any

// identityCase is probe output as a real host prints it, with the identity
// it must map to. os-release lines carry the ID, ID_LIKE and VERSION_ID
// values the systems ship.
type identityCase struct {
	name   string
	output string
	want   fields
}

var identityCorpus = []identityCase{
	{"ubuntu-24.04-vm", "ID=ubuntu\nVERSION_ID=\"24.04\"\nkernel=Linux\nvirt=kvm\nengine=docker:ok\nimage=ghcr.io/paperless-ngx/paperless-ngx:2\nimage=postgres:16", fields{"state": "detected", "platform": "ubuntu", "os_version": "24.04", "virt": "vm", "container_access": "ok", "services": []string{"docker", "paperless", "postgresql"}}},
	{"omarchy-bare-metal", "ID=omarchy\nID_LIKE=arch\nVERSION_ID=4.5.0\nkernel=Linux\nvirt=none\ntarget=graphical.target", fields{"platform": "archlinux", "family": "archlinux", "os_id": "omarchy", "os_version": "4.5.0", "virt": "bare-metal", "graphical": true}},
	{"proxmox-ve-host", "ID=debian\nVERSION_ID=\"13\"\nkernel=Linux\nmarker=proxmox\nvirt=none\nguests=7", fields{"platform": "proxmox", "os_version": nil, "virt": "bare-metal", "guests": 7}},
	{"pbs-vm", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nmarker=proxmoxbackup\nvirt=kvm", fields{"platform": "proxmoxbackup", "os_version": nil, "virt": "vm"}},
	{"debian-lxc", "ID=debian\nVERSION_ID=\"13\"\nkernel=Linux\nvirt=lxc\nservice=wireguard", fields{"platform": "debian", "virt": "lxc", "services": []string{"wireguard"}}},
	{"docker-denied", "ID=ubuntu\nkernel=Linux\nservice=docker\nengine=docker:denied", fields{"container_access": "denied", "services": []string{"docker"}}},
	{"unknown-rhel-derivative", "ID=foolinux\nID_LIKE=\"rhel centos fedora\"\nkernel=Linux", fields{"platform": "redhat", "family": "redhat", "os_id": "foolinux"}},
	{"forced-command", "This account is currently not available.", fields{"state": "unavailable", "platform": nil, "services": []string{}}},
	{"hostile-id", "ID=ubuntu;$(touch /x)\nVERSION_ID=\"24.04 $(id)\"\nkernel=Linux", fields{"platform": "linux", "os_id": nil, "os_version": nil}},
	{"busybox", "kernel=Linux", fields{"state": "detected", "platform": "linux"}},
	{"openwrt", "ID=\"openwrt\"\nVERSION_ID=\"23.05.5\"\nkernel=Linux\nmarker=openwrt", fields{"platform": "openwrt", "os_version": "23.05.5"}},
	{"wsl", "ID=ubuntu\nkernel=Linux\nvirt=wsl", fields{"virt": "wsl"}},
	{"darwin", "kernel=Darwin", fields{"platform": "apple"}},
	{"ubuntu-desktop", "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.10\"\nkernel=Linux\nvirt=none\ntarget=graphical.target", fields{"platform": "ubuntu", "family": "debian", "os_id": nil, "os_version": "24.10", "virt": "bare-metal", "graphical": true}},
	{"debian-12-server", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nvirt=none\ntarget=multi-user.target\nunit=nginx\nunit=postgresql", fields{"platform": "debian", "family": nil, "os_version": "12", "graphical": false, "services": []string{"nginx", "postgresql"}, "container_access": nil}},
	{"fedora-workstation", "ID=fedora\nVERSION_ID=41\nVARIANT_ID=workstation\nkernel=Linux\nvirt=none\ntarget=graphical.target", fields{"platform": "fedora", "os_version": "41", "graphical": true}},
	{"fedora-server-podman", "ID=fedora\nVERSION_ID=41\nVARIANT_ID=server\nkernel=Linux\nvirt=kvm\nservice=podman", fields{"platform": "fedora", "virt": "vm", "services": []string{"podman"}, "container_access": nil}},
	{"rocky-9", "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\nkernel=Linux\nvirt=vmware\nunit=httpd", fields{"platform": "rockylinux", "family": "redhat", "os_id": nil, "os_version": "9.5", "virt": "vm", "services": []string{"apache"}}},
	{"almalinux-9", "ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\nkernel=Linux\nvirt=microsoft", fields{"platform": "almalinux", "os_version": "9.5", "virt": "vm"}},
	{"rhel-9", "ID=\"rhel\"\nID_LIKE=\"fedora\"\nVERSION_ID=\"9.4\"\nkernel=Linux\nvirt=kvm", fields{"platform": "redhat", "family": "fedora", "os_version": "9.4"}},
	{"centos-stream-9", "ID=\"centos\"\nID_LIKE=\"rhel fedora\"\nVERSION_ID=\"9\"\nkernel=Linux", fields{"platform": "centos", "os_version": "9"}},
	{"opensuse-leap", "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\nkernel=Linux", fields{"platform": "opensuse", "family": "opensuse", "os_version": "15.6"}},
	{"opensuse-tumbleweed", "ID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\nVERSION_ID=\"20241120\"\nkernel=Linux", fields{"platform": "opensuse", "os_version": "20241120"}},
	{"sles-15", "ID=\"sles\"\nID_LIKE=\"suse\"\nVERSION_ID=\"15.6\"\nkernel=Linux", fields{"platform": "opensuse", "os_version": "15.6"}},
	{"nixos", "ID=nixos\nVERSION_ID=\"24.11\"\nkernel=Linux\nvirt=none\nunit=tailscaled", fields{"platform": "nixos", "os_version": "24.11", "services": []string{"tailscale"}}},
	{"arch", "ID=arch\nkernel=Linux\nvirt=none\ntarget=graphical.target", fields{"platform": "archlinux", "family": nil, "os_version": nil, "graphical": true}},
	{"manjaro", "ID=manjaro\nID_LIKE=arch\nkernel=Linux\ntarget=graphical.target", fields{"platform": "manjaro", "family": "archlinux", "os_id": nil}},
	{"endeavouros", "ID=endeavouros\nID_LIKE=arch\nkernel=Linux", fields{"platform": "endeavouros", "os_id": nil}},
	{"linuxmint", "ID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nkernel=Linux", fields{"platform": "linuxmint", "family": "ubuntu", "os_version": "22"}},
	{"popos", "ID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.04\"\nkernel=Linux", fields{"platform": "popos", "os_version": "22.04"}},
	{"kali", "ID=kali\nID_LIKE=debian\nVERSION_ID=\"2024.4\"\nkernel=Linux\nvirt=oracle", fields{"platform": "kalilinux", "os_version": "2024.4", "virt": "vm"}},
	{"gentoo", "ID=gentoo\nVERSION_ID=2.17\nkernel=Linux", fields{"platform": "gentoo", "os_version": "2.17"}},
	{"void", "ID=\"void\"\nkernel=Linux", fields{"platform": "voidlinux", "virt": nil, "graphical": nil}},
	{"alpine-container", "ID=alpine\nVERSION_ID=3.20.3\nkernel=Linux\nvirt=docker", fields{"platform": "alpinelinux", "os_version": "3.20.3", "virt": "container"}},
	{"raspbian-32bit", "ID=raspbian\nID_LIKE=debian\nVERSION_ID=\"12\"\nkernel=Linux", fields{"platform": "raspberrypi", "os_version": "12"}},
	{"home-assistant-os", "ID=haos\nVERSION_ID=14.0\nkernel=Linux\nvirt=kvm\nengine=docker:ok\nimage=ghcr.io/home-assistant/qemux86-64-homeassistant:2024.11.3", fields{"platform": "homeassistant", "os_version": "14.0", "services": []string{"docker", "homeassistant"}, "container_access": "ok"}},
	{"freebsd", "ID=freebsd\nVERSION_ID='14.1'\nkernel=FreeBSD", fields{"platform": "freebsd", "os_id": nil, "os_version": "14.1"}},
	{"unknown-debian-derivative", "ID=armbian\nID_LIKE=debian\nVERSION_ID=\"24.11\"\nkernel=Linux", fields{"platform": "debian", "family": "debian", "os_id": "armbian", "os_version": "24.11"}},
	{"raspberry-pi-os-bookworm", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nmodel=Raspberry Pi 5 Model B Rev 1.0\nvirt=none", fields{"platform": "raspberrypi", "os_version": nil, "virt": "bare-metal"}},
	{"truenas-core", "ID=freebsd\nVERSION_ID=\"13.1\"\nkernel=FreeBSD\nmarker=truenas", fields{"platform": "truenas", "os_version": nil}},
	{"truenas-scale", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nmarker=truenas\nvirt=none", fields{"platform": "truenas", "os_version": nil}},
	{"opnsense", "ID=freebsd\nVERSION_ID=\"14.1\"\nkernel=FreeBSD\nmarker=opnsense", fields{"platform": "opnsense", "os_version": nil}},
	{"pfsense", "kernel=FreeBSD\nmarker=pfsense", fields{"platform": "pfsense", "virt": nil}},
	{"unraid", "kernel=Linux\nmarker=unraid\nservice=docker\nengine=docker:ok\nimage=lscr.io/linuxserver/plex:latest\nimage=binhex/arch-sonarr", fields{"platform": "unraid", "services": []string{"docker", "plex"}, "container_access": "ok"}},
	{"synology-dsm", "kernel=Linux\nmarker=synology\nservice=docker\nengine=docker:denied", fields{"platform": "synology", "container_access": "denied"}},
	{"qnap-qts", "kernel=Linux\nmarker=qnap", fields{"platform": "qnap"}},
	{"unifi-os", "ID=debian\nVERSION_ID=\"11\"\nkernel=Linux\nmarker=ubiquiti\nvirt=none", fields{"platform": "ubiquiti", "family": nil, "os_version": nil}},
	{"vyos-1.4", "ID=vyos\nID_LIKE=debian\nVERSION_ID=\"1.4.0\"\nkernel=Linux\nvirt=kvm", fields{"platform": "debian", "family": "debian", "os_id": "vyos", "os_version": "1.4.0", "virt": "vm"}},
	{"proxmox-with-backup-server", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nmarker=proxmox\nmarker=proxmoxbackup\nguests=0", fields{"platform": "proxmox", "os_version": nil, "guests": 0}},
	{"proxmox-unreadable-pve", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nmarker=proxmox", fields{"platform": "proxmox", "os_version": nil, "guests": nil}},
	{"self-hosted-stack", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nvirt=kvm\nservice=docker\nengine=docker:ok\nimage=jc21/nginx-proxy-manager:latest\nimage=ghcr.io/immich-app/immich-server:release\nimage=ghcr.io/immich-app/immich-machine-learning:release\nimage=lscr.io/linuxserver/jellyfin:10.10\nimage=vaultwarden/server:1.32.5\nimage=louislam/uptime-kuma:1\nimage=traefik/whoami\nimage=ghcr.io/jmbannon/jellyfin-exporter:1\nimage=nextcloud:30-apache\nimage=redis:7-alpine", fields{"services": []string{"docker", "immich", "jellyfin", "nextcloud", "nginxproxymanager", "redis", "uptimekuma", "vaultwarden"}}},
	{"snaps-and-paths", "ID=ubuntu\nkernel=Linux\nsnap=nextcloud\nsnap=adguard-home\nsnap=unknown-snap\nservice=pihole\nunit=pihole-FTL", fields{"services": []string{"adguard", "nextcloud", "pihole"}, "container_access": nil}},
	{"podman-socket-ok", "ID=fedora\nkernel=Linux\nengine=podman:ok\nimage=docker.io/library/caddy:2", fields{"services": []string{"caddy", "podman"}, "container_access": "ok"}},
	{"docker-ok-podman-denied", "ID=fedora\nkernel=Linux\nservice=docker\nengine=docker:ok\nengine=podman:denied", fields{"services": []string{"docker", "podman"}, "container_access": "ok"}},
	{"podman-denied-only", "ID=fedora\nkernel=Linux\nservice=podman\nengine=podman:denied", fields{"services": []string{"podman"}, "container_access": "denied"}},
	{"cloud-vm", "ID=debian\nVERSION_ID=\"12\"\nkernel=Linux\nvirt=amazon", fields{"platform": "debian", "virt": "vm"}},
	{"registry-port-image", "ID=debian\nkernel=Linux\nengine=docker:ok\nimage=gitea:3000/me/app:latest\nimage=traefik:5000/whoami", fields{"services": []string{"docker"}, "container_access": "ok"}},
	{"docker-without-timeout", "ID=debian\nkernel=Linux\nservice=docker", fields{"services": []string{"docker"}, "container_access": nil}},
	{"unknown-facts-dropped", "ID=debian\nkernel=Linux\nservice=evil\nservice=unit:nginx\nunit=sshd\nsnap=core22\nimage=$(rm -rf /)\nengine=docker:maybe\nengine=lxd:ok\nunrelated=nextcloud\nmarker=windows", fields{"platform": "debian", "services": []string{}, "container_access": nil}},
	{"truncated-before-kernel", "ID=ubuntu\nVERSION_ID=\"24.0", fields{"state": "unavailable", "platform": nil, "os_version": nil}},
	{"truncated-image", "ID=ubuntu\nkernel=Linux\nengine=docker:ok\nimage=ghcr.io/immi", fields{"platform": "ubuntu", "services": []string{"docker"}}},
	{"banner-garbage", "Welcome to host!\n*** Authorized use only ***\n\n", fields{"state": "unavailable", "services": []string{}, "virt": nil}},
	{"empty-output", "", fields{"state": "unavailable", "platform": nil, "family": nil, "guests": nil}},
	{"foreign-characters", "ID=übuntu\nID_LIKE=débian\nVERSION_ID=２４.04\nkernel=Linux", fields{"platform": "linux", "family": nil, "os_id": nil, "os_version": nil}},
	{"oversized-values", "ID=" + strings.Repeat("a", 33) + "\nVERSION_ID=" + strings.Repeat("1", 17) + "\nkernel=Linux\nguests=10000\nmodel=Raspberry Pi " + strings.Repeat("x", 190),
		fields{"platform": "linux", "os_id": nil, "os_version": nil, "guests": nil}},
	{"duplicate-os-release", "ID=ubuntu\nID=debian\nVERSION_ID=1\nVERSION_ID=2\nkernel=Linux", fields{"platform": "linux", "os_id": nil, "os_version": nil}},
	{"hostile-numbers", "kernel=Linux\nguests=-1\nvirt=hypervisor-x\ntarget=", fields{"guests": nil, "virt": nil, "graphical": nil}},
	{"unknown-kernel", "kernel=SunOS", fields{"state": "detected", "platform": nil}},
	{"marker-before-model", "ID=debian\nkernel=Linux\nmodel=Raspberry Pi 4 Model B Rev 1.4\nmarker=openwrt", fields{"platform": "openwrt"}},
	{"model-not-a-pi", "ID=debian\nkernel=Linux\nmodel=Raspberry Pie; $(id)", fields{"platform": "debian"}},
	{"armbian-on-pi", "ID=armbian\nID_LIKE=debian\nVERSION_ID=\"24.11\"\nkernel=Linux\nmodel=Raspberry Pi 4 Model B Rev 1.4", fields{"platform": "raspberrypi", "os_id": "armbian", "os_version": "24.11"}},
	{"pfsense-on-freebsd", "ID=freebsd\nVERSION_ID=\"14.0\"\nkernel=FreeBSD\nmarker=pfsense", fields{"platform": "pfsense", "os_version": nil}},
	{"unknown-id-only", "ID=foo\nVERSION_ID=3\nkernel=Linux", fields{"platform": "linux", "os_id": "foo", "os_version": "3"}},
	{"version-without-id", "VERSION_ID=3\nkernel=Linux", fields{"platform": "linux", "os_version": nil}},
	{"crlf-output", "ID=ubuntu\r\nVERSION_ID=\"22.04\"\r\nkernel=Linux\r\n", fields{"platform": "ubuntu", "os_version": "22.04"}},
}

func identityFieldsOf(id Identity) fields {
	text := func(s string) any {
		if s == "" {
			return nil
		}
		return s
	}
	f := fields{
		"state": id.State, "platform": text(id.Platform), "family": text(id.Family), "os_id": text(id.OSID),
		"os_version": text(id.OSVersion), "virt": text(id.Virt), "graphical": nil, "guests": nil,
		"services": id.Services, "container_access": text(id.ContainerAccess),
	}
	if id.Graphical != nil {
		f["graphical"] = *id.Graphical
	}
	if id.Guests != nil {
		f["guests"] = *id.Guests
	}
	return f
}

func TestIdentityCorpus(t *testing.T) {
	for _, c := range identityCorpus {
		t.Run(c.name, func(t *testing.T) {
			id, err := ParseIdentity(c.output)
			if err != nil {
				t.Fatalf("ParseIdentity: %v", err)
			}
			got := identityFieldsOf(id)
			for key, want := range c.want {
				if !reflect.DeepEqual(got[key], want) {
					t.Errorf("%s = %#v, want %#v", key, got[key], want)
				}
			}
			if id.Platform == "server" {
				t.Errorf("platform = server")
			}
		})
	}
}

func TestIdentityCorpusHoldsOnlyCatalogValues(t *testing.T) {
	allowedFamilies := map[string]bool{}
	for _, f := range familyOf {
		allowedFamilies[f] = true
	}
	for _, c := range identityCorpus {
		id, err := ParseIdentity(c.output)
		if err != nil {
			t.Fatalf("%s: ParseIdentity: %v", c.name, err)
		}
		if id.State != StateDetected && id.State != StateUnavailable {
			t.Errorf("%s: state %q", c.name, id.State)
		}
		if id.Platform != "" && !platforms[id.Platform] {
			t.Errorf("%s: platform %q not in the catalog", c.name, id.Platform)
		}
		if id.Family != "" && !allowedFamilies[id.Family] {
			t.Errorf("%s: family %q not in the catalog", c.name, id.Family)
		}
		if id.Virt != "" && !virtKinds[id.Virt] {
			t.Errorf("%s: virt %q not in the catalog", c.name, id.Virt)
		}
		if id.ContainerAccess != "" && !containerAccess[id.ContainerAccess] {
			t.Errorf("%s: container access %q not in the catalog", c.name, id.ContainerAccess)
		}
		if !slices.IsSorted(id.Services) || len(slices.Compact(slices.Clone(id.Services))) != len(id.Services) {
			t.Errorf("%s: services %v not sorted and unique", c.name, id.Services)
		}
		if len(id.Services) > maxServices {
			t.Errorf("%s: %d services, limit %d", c.name, len(id.Services), maxServices)
		}
		for _, s := range id.Services {
			if !services[s] {
				t.Errorf("%s: service %q not in the catalog", c.name, s)
			}
		}
	}
}

// Every platform the probe can detect has a corpus case; the rest only
// come from an SSH banner, or are no detection result at all.
func TestIdentityCorpusCoversEveryDetectablePlatform(t *testing.T) {
	seen := map[string]bool{}
	names := map[string]bool{}
	for _, c := range identityCorpus {
		if names[c.name] {
			t.Errorf("duplicate case %q", c.name)
		}
		names[c.name] = true
		id, err := ParseIdentity(c.output)
		if err != nil {
			t.Fatalf("%s: ParseIdentity: %v", c.name, err)
		}
		seen[id.Platform] = true
	}
	for _, p := range slices.Sorted(maps.Keys(platforms)) {
		if nonPOSIXPlatforms[p] || p == "embedded" || p == "server" || p == "docker" {
			continue
		}
		if !seen[p] {
			t.Errorf("no corpus case detects %q", p)
		}
	}
	if len(identityCorpus) < 40 {
		t.Errorf("corpus has %d cases, want at least 40", len(identityCorpus))
	}
}
