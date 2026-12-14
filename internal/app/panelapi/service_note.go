package panelapi

import (
	"os/exec"
	"strings"

	"apadana.local/apadana/internal/panel/telegramalert"
)

func notePanelServices(alerts *telegramalert.Sender) {
	if alerts == nil {
		return
	}
	if notePanelDown == nil {
		notePanelDown = map[string]bool{}
	}
	for _, item := range []struct{ id, unit string }{
		{"local-node", "apadana-local-node.service"},
		{"l2tp", "apadana-charon.service"},
	} {
		if !unitEnabled(item.unit) {
			if notePanelDown[item.id] {
				notePanelDown[item.id] = false
			}
			continue
		}
		out, err := exec.Command("systemctl", "is-active", item.unit).Output()
		state := strings.TrimSpace(string(out))
		if err != nil || state != "active" {
			if state == "" {
				state = "inactive"
			}
			if !notePanelDown[item.id] {
				alerts.ServiceUnhealthy(item.id, item.unit, state)
				notePanelDown[item.id] = true
			}
			continue
		}
		if notePanelDown[item.id] {
			alerts.ServiceRecovered(item.id, item.unit)
			notePanelDown[item.id] = false
		}
	}
}

func unitEnabled(unit string) bool {
	return exec.Command("systemctl", "is-enabled", unit).Run() == nil
}

var notePanelDown map[string]bool
