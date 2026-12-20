package nodesvc

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNodeUpdateRequiresFreshTargetHeartbeat(t *testing.T) {
	started := time.Unix(100, 0)
	newBeat := started.Add(time.Second)
	for _, tc := range []struct {
		name, actual, target string
		at                   *time.Time
		want                 bool
	}{
		{"missing", "1.0.2", "1.0.2", nil, false},
		{"stale", "1.0.2", "1.0.2", &started, false},
		{"different", "1.0.1", "1.0.2", &newBeat, false},
		{"target", "1.0.2", "1.0.2", &newBeat, true},
		{"reconnect", "1.0.1", "", &newBeat, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := heartbeatMatches(tc.at, started, tc.actual, tc.target); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNodeUpdateRunsTheOfficialCLI(t *testing.T) {
	bash := os.Getenv("APADANA_TEST_BASH")
	if bash == "" && runtime.GOOS != "windows" {
		bash, _ = exec.LookPath("bash")
	}
	if bash == "" {
		t.Skip("bash unavailable")
	}
	fixture := "#!/usr/bin/env bash\nprintf 'BOOTSTRAP:%s\\n' \"$*\"\n"
	command, err := updateNodeCommand("1.0.2", fixture)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, stdin, want string
		node, panel, cli  bool
		fail              bool
	}{
		{"existing CLI", fixture, "INSTALLED:update --version v1.0.2", true, false, true, false},
		{"older node with no CLI", fixture, "BOOTSTRAP:update --version v1.0.2", true, false, false, false},
		{"panel host", fixture, "", true, true, true, true},
		{"uninstalled host", fixture, "", false, false, true, true},
		{"incomplete transfer", fixture[:len(fixture)-1], "", true, false, false, true},
		{"updater failed", fixture, "INSTALLED:update --version v1.0.2", true, false, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.ToSlash(t.TempDir())
			for _, entry := range []struct {
				file, body string
				enabled    bool
			}{
				{"node", "", tc.node}, {"panel", "", tc.panel},
				{"cli", "#!/usr/bin/env bash\nprintf 'INSTALLED:%s\\n' \"$*\"\n" + map[bool]string{true: "exit 1\n"}[tc.name == "updater failed"], tc.cli},
			} {
				if entry.enabled {
					if err := os.WriteFile(dir+"/"+entry.file, []byte(entry.body), 0700); err != nil {
						t.Fatal(err)
					}
				}
			}
			local := strings.NewReplacer("/etc/apadana/node-agent.json", dir+"/node", "/etc/apadana/panel-api.json", dir+"/panel", "/usr/local/bin/apadana", dir+"/cli").Replace(command)
			local = strings.ReplaceAll(local, "$(id -u)", "0")
			cmd := exec.Command(bash, "--noprofile", "--norc", "-c", local)
			cmd.Stdin = strings.NewReader(tc.stdin)
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fail || (tc.want != "" && !strings.Contains(string(out), tc.want)) || (tc.want == "" && (strings.Contains(string(out), "INSTALLED:") || strings.Contains(string(out), "BOOTSTRAP:"))) {
				t.Fatalf("exit %v, output %q, want %q (fail=%v)", err, out, tc.want, tc.fail)
			}
		})
	}
	if _, err := updateNodeCommand("invalid", fixture); err == nil {
		t.Fatal("invalid version was accepted")
	}
}
