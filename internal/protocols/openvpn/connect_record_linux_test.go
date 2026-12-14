package openvpn

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const connectRecordCN = "11111111-2222-4333-8444-555555555555"

type connectRig struct {
	dir, seats, script string
}

func newConnectRig(t *testing.T, seatExit string) connectRig {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, "openvpn")
	for _, sub := range []string{dir, filepath.Join(root, "local-node"), filepath.Join(root, "bin")} {
		if err := os.MkdirAll(sub, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "names"), []byte(connectRecordCN+" alice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	seats := filepath.Join(root, "seats")
	panel := filepath.Join(root, "bin", "apadana-panel")
	if err := os.WriteFile(panel, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '"+seats+"'\nexit "+seatExit+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(root, "panel-api.json")
	if err := os.WriteFile(cfg, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := connectScript(dir)
	body = strings.ReplaceAll(body, "/var/lib/apadana/local-node", filepath.Join(root, "local-node"))
	body = strings.ReplaceAll(body, "/var/lib/apadana/", filepath.Join(root, "absent")+"/")
	body = strings.ReplaceAll(body, "/opt/apadana/bin/apadana-panel", panel)
	body = strings.ReplaceAll(body, "/etc/apadana/panel-api.json", cfg)
	body = strings.ReplaceAll(body, "runuser -u apadana -- ", "")
	script := filepath.Join(root, "connect")
	if err := os.WriteFile(script, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	return connectRig{dir: dir, seats: seats, script: script}
}

func (r connectRig) connect(t *testing.T, ip string) error {
	t.Helper()
	cmd := exec.Command("/bin/sh", r.script)
	cmd.Env = append(os.Environ(), "common_name="+connectRecordCN, "ifconfig_pool_remote_ip="+ip)
	return cmd.Run()
}

func TestConnectRecordsTheSessionWithoutACapFile(t *testing.T) {
	rig := newConnectRig(t, "0")
	if err := rig.connect(t, "10.71.0.4"); err != nil {
		t.Fatalf("an unlimited login was refused: %v", err)
	}
	if body, err := os.ReadFile(filepath.Join(rig.dir, "live", connectRecordCN, "10.71.0.4")); err != nil || string(body) != "10.71.0.4\n" {
		t.Fatalf("no openvpn/live record for the new session: %q %v", body, err)
	}
	if _, err := os.Stat(filepath.Join(rig.dir, "fresh", "10.71.0.4")); err != nil {
		t.Fatal("the new session was not marked for shaping")
	}
	if seats, _ := os.ReadFile(rig.seats); !strings.Contains(string(seats), "seat hold --config") || !strings.Contains(string(seats), "alice openvpn 10x71x0x4") {
		t.Fatalf("no seat was held: %q", seats)
	}
}

func TestConnectWithoutACapFileFollowsTheSeatAnswer(t *testing.T) {
	rig := newConnectRig(t, "2")
	if rig.connect(t, "10.71.0.5") == nil {
		t.Fatal("a login whose seat could not be held was admitted")
	}
	if _, err := os.Stat(filepath.Join(rig.dir, "live", connectRecordCN, "10.71.0.5")); err == nil {
		t.Fatal("a refused login left a live record")
	}
}

func TestConnectStillRefusesAtTheCap(t *testing.T) {
	rig := newConnectRig(t, "0")
	if err := os.MkdirAll(filepath.Join(rig.dir, "caps"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rig.dir, "caps", connectRecordCN), []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := rig.connect(t, "10.71.0.6"); err != nil {
		t.Fatalf("the first session under cap 1 was refused: %v", err)
	}
	if rig.connect(t, "10.71.0.7") == nil {
		t.Fatal("a second session over cap 1 was admitted")
	}
	if _, err := os.Stat(filepath.Join(rig.dir, "live", connectRecordCN, "10.71.0.6")); err != nil {
		t.Fatal("the capped session has no live record")
	}
}
