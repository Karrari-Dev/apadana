package localnode

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"fmt"
	"strings"
)

var transitPools = []string{vpnpool.PanelOpenVPN.String(), vpnpool.PanelOpenVPNTCP.String(), vpnpool.PanelAnyConnect.String(), vpnpool.PanelL2TP.String()}

func transitProgram(egress string) (string, bool) {
	if !validEgress(egress) {
		return "", false
	}
	body := "add table ip apadana_transit\nadd chain ip apadana_transit postrouting { type nat hook postrouting priority 100 ; policy accept ; }\n"
	for _, pool := range transitPools {
		body += fmt.Sprintf("add rule ip apadana_transit postrouting oifname %q ip saddr %s masquerade\n", egress, pool)
	}
	return body, true
}

func transitReady(list, egress string) bool {
	if !validEgress(egress) || !strings.Contains(list, "masquerade") || !strings.Contains(list, egress) {
		return false
	}
	for _, pool := range transitPools {
		if !strings.Contains(list, pool) {
			return false
		}
	}
	return true
}

func validEgress(name string) bool {
	if len(name) < 2 || len(name) > 15 || name == "lo" || name == "apovpn0" || name == "apovpn1" || name == "apocs0" || name == "apdwg0" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && (c < 'a' || c > 'z') {
			return false
		}
		if i > 0 && !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func egressName(route string) (string, bool) {
	line := route
	if cut := strings.IndexByte(route, '\n'); cut >= 0 {
		line = route[:cut]
	}
	fields := strings.Fields(line)
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == "dev" {
			return fields[i+1], validEgress(fields[i+1])
		}
	}
	return "", false
}
