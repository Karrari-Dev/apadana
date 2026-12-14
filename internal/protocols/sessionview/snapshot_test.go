package sessionview

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"apadana.local/apadana/internal/domain/command"
)

func TestSnapshotKeepsOneRowPerSession(t *testing.T) {
	name := "device-user"
	if !command.ValidLoginName(name) {
		t.Fatal("fixture name")
	}
	id := "0123456789abcdef"
	body := Format([]Row{
		{Protocol: "wireguard", ID: id, Subject: name, IP: "203.0.113.8", Up: 3, Down: 4, Connected: 10},
		{Protocol: "wireguard", ID: "not hex", Subject: name, Up: 1, Down: 1, Connected: 1},
		{Protocol: "l2tp_ipsec", ID: "44", Subject: name, Connected: 11},
	})
	rows := Parse(body)
	if len(rows) != 2 || rows[0].IP != "203.0.113.8" || rows[1].IP != "" || rows[1].Protocol != "l2tp_ipsec" {
		t.Fatal("snapshot dropped or invented a session")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "live"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if got := Read(dir, time.Now()); len(got) != 2 {
		t.Fatal("fresh snapshot was dropped")
	}
	old := time.Now().Add(Fresh + time.Second)
	if got := Read(dir, old); len(got) != 0 {
		t.Fatal("stale snapshot stayed visible")
	}
	if err := AppendStop(dir, "wireguard", id); err != nil {
		t.Fatal(err)
	}
	stale := "wireguard " + id + " " + strconv.FormatInt(time.Now().Add(-StopKeep-time.Minute).UnixNano(), 16) + "\nwireguard " + id + "\n"
	stop, err := os.ReadFile(filepath.Join(dir, "stop"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "stop"), append([]byte(stale), stop...), 0600); err != nil {
		t.Fatal(err)
	}
	if err = AppendStop(dir, "wireguard", id); err != nil {
		t.Fatal(err)
	}
	stop, err = os.ReadFile(filepath.Join(dir, "stop"))
	lines := strings.Split(strings.TrimSpace(string(stop)), "\n")
	if err != nil || len(lines) != 2 || lines[0] == lines[1] {
		t.Fatalf("a repeated disconnect was not a new request: %q", stop)
	}
	for _, line := range lines {
		if stamp, ok := StopStamp(line); !ok || !strings.HasPrefix(line, "wireguard "+id+" ") || time.Since(stamp) > time.Minute {
			t.Fatalf("disconnect line %q", line)
		}
	}
	if AppendStop(dir, "wireguard", "ZZ") == nil {
		t.Fatal("a bad session id was stored")
	}
}

func TestLiveSnapshotIsOutsideTheAPIDirectory(t *testing.T) {
	if !strings.HasPrefix(LivePath, "/var/lib/apadana/l2tp/") || strings.Contains(LivePath, "/api/") {
		t.Fatal("live snapshot path")
	}
}

func TestPublishReplacesTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel-live")
	body := Format([]Row{{Protocol: "wireguard", ID: "ab", Subject: "device-user", Connected: 3}})
	if err := Publish(path, []byte(body)); err != nil {
		t.Fatal(err)
	}
	if got, fresh := readFile(path, time.Now()); !fresh || len(got) != 1 || got[0].Subject != "device-user" {
		t.Fatal("published snapshot was not readable")
	}
	if runtime.GOOS == "linux" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0644 {
			t.Fatal("snapshot was not left readable")
		}
	}
	if err := Publish(path, nil); err != nil {
		t.Fatal(err)
	}
	if got, fresh := readFile(path, time.Now()); !fresh || len(got) != 0 {
		t.Fatal("an empty snapshot kept an old session")
	}
}
