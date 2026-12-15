package l2tp

import (
	"strings"
	"testing"
)

func TestManagedL2TPHooksDelegateSeatWithoutChangingUID(t *testing.T) {
	for action, script := range map[string]string{"hold": string(sessionUpScript()), "drop": string(sessionDownScript())} {
		if !strings.Contains(script, "l2tp-seat "+action) || strings.Contains(script, "runuser") || strings.Contains(script, "/etc/apadana/panel-api.json") {
			t.Errorf("L2TP %s must delegate to the local broker without switching UID", action)
		}
	}
}
