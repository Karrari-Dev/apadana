package panelapi

import "testing"

func TestPanelConfigManagedPolicyFlag(t *testing.T) {
	base := configFixture()
	if _, err := parseConfig(configBytes(t, base)); err != nil {
		t.Fatal("the current config was rejected", err)
	}
	base["managed_policies"] = true
	if _, err := parseConfig(configBytes(t, base)); err != nil {
		t.Fatal("an installed config with managed_policies true was rejected", err)
	}
	for _, value := range []any{false, "true", 1} {
		base["managed_policies"] = value
		if _, err := parseConfig(configBytes(t, base)); err == nil {
			t.Fatalf("managed_policies %v was accepted", value)
		}
	}
}
