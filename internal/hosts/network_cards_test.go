package hosts

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const nicAnswer = `/etc/pve/lxc/101.conf net0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:01,ip=192.0.2.11/24,ip6=2001:db8::11/64,type=veth
/etc/pve/lxc/103.conf net0: name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:03,ip=dhcp,ip6=auto
/etc/pve/qemu-server/120.conf net0: virtio=BC:24:11:00:00:20,bridge=vmbr0,firewall=1
/etc/pve/qemu-server/120.conf net1: model=e1000,macaddr=BC:24:11:00:00:21,bridge=vmbr1
/etc/pve/qemu-server/120.conf ipconfig0: ip=192.0.2.20/24,gw=192.0.2.1
/etc/pve/lxc/x.conf net0: hwaddr=BC:24:11:00:00:99
motd net0: hwaddr=BC:24:11:00:00:98
`

func TestParseGuestsReadsNetworkCards(t *testing.T) {
	guests, err := parseGuests([]byte(clusterAnswer + "\n" + nicsMark + "\n" + nicAnswer))
	if err != nil {
		t.Fatal(err)
	}
	got := map[int]string{}
	for _, g := range guests {
		got[g.VMID] = fmt.Sprint(g.MACs, g.IPs)
	}
	for id, want := range map[int]string{
		101: "[bc:24:11:00:00:01] [192.0.2.11 2001:db8::11]", 102: "[] []", 103: "[bc:24:11:00:00:03] []",
		120: "[bc:24:11:00:00:20 bc:24:11:00:00:21] [192.0.2.20]",
	} {
		if got[id] != want {
			t.Errorf("%d: got %s, want %s", id, got[id], want)
		}
	}
}

// The script runs against a copy of the node's files, snapshots included.
func TestGuestsScriptOutput(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	node, err := exec.Command("uname", "-n").Output()
	if err != nil {
		t.Skip("uname is missing")
	}
	name, _, _ := strings.Cut(strings.TrimSpace(string(node)), ".")
	run := func() ([]Guest, error) {
		t.Helper()
		script := strings.NewReplacer("/etc/pve", dir+"/pve", "/usr/bin/pvesh", dir+"/pvesh").Replace(GuestsScript)
		cmd := exec.Command("sh", "-c", `eval "$(cat)"`)
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.Output()
		if err != nil {
			return nil, err
		}
		return parseGuests([]byte(strings.ReplaceAll(string(out), dir+"/pve", "/etc/pve")))
	}
	write("pvesh", "#!/bin/sh\nprintf '%s' '[{\"vmid\":120,\"type\":\"qemu\",\"name\":\"web\",\"status\":\"running\",\"node\":\""+name+"\"}]'\n", 0o755)
	if guests, err := run(); err != nil || len(guests) != 1 || guests[0].MACs != nil {
		t.Fatalf("without configurations: %v, %v", guests, err)
	}
	// No container on the node, so the first pattern matches no file.
	write("pve/qemu-server/120.conf", "name: web\nnet0: virtio=BC:24:11:00:00:20,bridge=vmbr0\n\n[before-update]\nnet0: virtio=BC:24:11:00:00:AA,bridge=vmbr0\n", 0o644)
	guests, err := run()
	if err != nil || len(guests) != 1 || fmt.Sprint(guests[0].MACs) != "[bc:24:11:00:00:20]" {
		t.Fatalf("got %+v, %v", guests, err)
	}
	write("pvesh", "#!/bin/sh\nexit 2\n", 0o755)
	if _, err := run(); err == nil {
		t.Fatal("a failed machine list was accepted")
	}
}

func TestMACsScriptOutput(t *testing.T) {
	cmd := exec.Command("sh", "-c", `eval "$(cat)"`)
	cmd.Stdin = strings.NewReader(MACsScript)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(out)) {
		if !strings.HasPrefix(line, "mac=") {
			t.Errorf("unexpected line %q", line)
		}
	}
	if got := parseMACs([]byte("Welcome\nmac=BC:24:11:00:00:01\r\nmac=bc:24:11:00:00:01\nmac=00:00:00:00:00:00\nmac=x\n")); fmt.Sprint(got) != "[bc:24:11:00:00:01]" {
		t.Fatalf("got %v", got)
	}
	if got := parseMACs([]byte("menu")); got == nil || len(got) != 0 {
		t.Fatalf("no network card: %v", got)
	}
}

func TestDetectorReadsNetworkCardsOfMachines(t *testing.T) {
	machine := func(extra string) string {
		return savedHost("web", `,"detected_platform":"debian","detection_state":"detected","platform_checked_at":`+jsonFloat(float64(time.Now().Unix()))+extra)
	}
	const virt = `,"detected_virt":"vm"`
	fresh := `,"network_cards":{"checked_at":` + jsonFloat(float64(time.Now().Unix())) + `,"macs":[]}`
	for name, c := range map[string]struct {
		hosts []string
		read  bool
	}{
		"virtual machine":       {[]string{machine(virt), proxmoxHost(storedList)}, true},
		"read a month ago":      {[]string{machine(virt + `,"network_cards":{"checked_at":1,"macs":[]}`), proxmoxHost(storedList)}, true},
		"read today":            {[]string{machine(virt + fresh), proxmoxHost(storedList)}, false},
		"no Proxmox host":       {[]string{machine(virt)}, false},
		"physical host":         {[]string{machine(`,"detected_virt":"bare-metal"`), proxmoxHost(storedList)}, false},
		"system not recognised": {[]string{machine(""), proxmoxHost(storedList)}, false},
		"manual icon":           {[]string{machine(virt + `,"platform_icon":"debian"`), proxmoxHost(storedList)}, false},
	} {
		f := newDetectFixture(t, c.hosts...)
		conn := &fakeDetectConn{version: "SSH-2.0-OpenSSH_10.0", macs: "mac=BC:24:11:00:00:01\n"}
		f.run(t, "web", conn)
		if got := slices.Contains(conn.ran(), "macs"); got != c.read {
			t.Errorf("%s: read %v", name, got)
		}
		if stored, _ := f.profile(t, "web")[macsField].(map[string]any); c.read && fmt.Sprint(stored["macs"]) != "[bc:24:11:00:00:01]" {
			t.Errorf("%s: stored %v", name, stored)
		}
	}
	// The addresses belong to one login on one host, and only valid ones are served.
	f := newDetectFixture(t, machine(virt+`,"network_cards":{"checked_at":1,"macs":["<b>"]}`))
	if _, ok := f.profile(t, "web")[macsField]; ok {
		t.Fatal("an invalid address was served")
	}
}
