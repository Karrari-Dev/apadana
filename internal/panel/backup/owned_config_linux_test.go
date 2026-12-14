package backup

import "testing"

func TestRestoreHandsOnlyCurrentPanelConfigToThePanel(t *testing.T) {
	for _, rel := range []string{"etc/apadana/panel-api.json", "etc/apadana/protocol-keyring.json", "etc/apadana/tls-private.key", "etc/apadana/issuer-ca.pem"} {
		if !panelOwnedConfig(rel) {
			t.Fatalf("control: %s is not panel owned", rel)
		}
	}
	for _, rel := range []string{"etc/apadana/vault-keyring.json", "tmp/panel-api.json"} {
		if panelOwnedConfig(rel) {
			t.Fatalf("%s is handed to the panel user", rel)
		}
	}
}
