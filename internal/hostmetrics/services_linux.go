//go:build linux

package hostmetrics

import (
	"os"
	"os/exec"
	"strings"
)

func PanelServices() []Service {
	units := []Service{
		{ID: "panel", Unit: "apadana-panel"},
		{ID: "local-node", Unit: "apadana-local-node"},
		{ID: "postgresql", Unit: "apadana-postgresql"},
		{ID: "network", Unit: "apadana-network"},
	}
	for i := range units {
		units[i].Status = unitStatus(units[i].Unit)
	}
	local := "inactive"
	for _, item := range units {
		if item.ID == "local-node" {
			local = item.Status
		}
	}
	files := []Service{
		{ID: "openvpn", Unit: "apadana-local-node"},
		{ID: "wireguard", Unit: "apadana-local-node"},
		{ID: "anyconnect", Unit: "apadana-local-node"},
		{ID: "l2tp", Unit: "apadana-local-node"},
	}
	paths := []string{
		"/var/lib/apadana/openvpn/server.conf",
		"/var/lib/apadana/wireguard/wg0.conf",
		"/var/lib/apadana/ocserv/ocserv.conf",
		"/var/lib/apadana/l2tp/xl2tpd.conf",
	}
	for i, path := range paths {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		files[i].Status = local
		units = append(units, files[i])
	}
	return units
}

func unitStatus(unit string) string {
	out, err := exec.Command("systemctl", "is-active", unit).Output()
	status := strings.TrimSpace(string(out))
	if status == "" {
		if err != nil {
			return "inactive"
		}
		return "unknown"
	}
	switch status {
	case "active", "inactive", "failed", "activating", "deactivating":
		return status
	default:
		return "inactive"
	}
}
