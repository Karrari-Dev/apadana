package openvpn

import (
	"strings"
	"testing"
)

func TestManagedOpenVPNHooksDelegateSeatWithoutChangingUID(t *testing.T) {
	dir := "/var/lib/apadana/openvpn"
	for action, script := range map[string]string{"hold": connectScript(dir), "drop": disconnectScript(dir)} {
		want := "openvpn-seat " + action
		if !strings.Contains(script, want) || strings.Contains(script, "runuser") || strings.Contains(script, "/etc/apadana/panel-api.json") {
			t.Errorf("managed %s must call the narrow seat broker without switching UID or reading panel config", action)
		}
	}
}
