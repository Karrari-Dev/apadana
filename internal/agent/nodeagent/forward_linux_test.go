//go:build linux

package nodeagent

import (
	"strings"
	"testing"

	"apadana.local/apadana/internal/domain/vpnpool"
)

func TestNodeForwardRulesIncludeMasqueradeAndMSSClamping(t *testing.T) {
	pools := []string{vpnpool.NodeOpenVPN.String(), vpnpool.NodeOpenVPNTCP.String(), vpnpool.NodeAnyConnect.String(), vpnpool.NodeL2TP.String()}
	rules := nodeForwardRules("eth0", pools)
	for _, want := range []string{
		"table inet apadana_node\nflush table inet apadana_node\n",
		"type nat hook postrouting priority srcnat; policy accept;",
		"ip saddr " + vpnpool.NodeL2TP.String() + " oifname \"eth0\" masquerade",
		"chain forward {",
		"type filter hook forward priority mangle; policy accept;",
		"tcp flags syn / syn,rst tcp option maxseg size set rt mtu",
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("missing %q in node forward rules:\n%s", want, rules)
		}
	}
}
