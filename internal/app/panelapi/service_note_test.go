package panelapi

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"apadana.local/apadana/internal/panel/panelsettings"
	"apadana.local/apadana/internal/panel/telegramalert"
)

func TestPanelServiceNoteReportsLossAndRecovery(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1\" = is-enabled ]; then\n  case \"$2\" in\n    apadana-charon.service) exit 1 ;;\n    *) exit 0 ;;\n  esac\nfi\ncase \"$2\" in\n  apadana-local-node.service) echo inactive; exit 3 ;;\n  *) echo active; exit 0 ;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prev := os.Getenv("PATH")
	if err := os.Setenv("PATH", dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Setenv("PATH", prev) })
	notePanelDown = map[string]bool{}
	var got []string
	values := panelsettings.Values{TgEnabled: true, TgToken: "12345:abcdefghijklmnopqrstuvwxyz", TgChat: "1", TgSystem: true}
	sender := &telegramalert.Sender{Read: func() panelsettings.Values { return values }, Send: func(_, _, text string) error {
		got = append(got, text)
		return nil
	}}
	notePanelServices(sender)
	if len(got) != 1 || !strings.Contains(got[0], "VPN service is not healthy") || !strings.Contains(got[0], "apadana-local-node.service") || strings.Contains(got[0], "apadana-panel.service") || strings.Contains(got[0], "charon") {
		t.Fatal(got)
	}
	notePanelServices(sender)
	if len(got) != 1 {
		t.Fatal(got)
	}
	script = "#!/bin/sh\nif [ \"$1\" = is-enabled ]; then exit 0; fi\necho active\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	notePanelServices(sender)
	if len(got) != 2 || !strings.Contains(got[1], "VPN service recovered") {
		t.Fatal(got)
	}
	notePanelServices(sender)
	if len(got) != 2 {
		t.Fatal(got)
	}
	values.TgSystem = false
	notePanelDown["local-node"] = true
	notePanelServices(sender)
	if len(got) != 2 {
		t.Fatal(got)
	}
}
