package protocolsettings

import (
	"strings"
	"testing"
)

func TestPanelQuickConfigNameNonDisruptive(t *testing.T) {
	ResetConfigNamesForTest()
	t.Cleanup(ResetConfigNamesForTest)

	prevExchange := Exchange
	writeCalls := 0
	Exchange = func(id string, port, udp int, transport, content string) (string, error) {
		if port != 0 || udp != 0 || transport != "" || (content != "" && content != "present\n" && content != "alive\n") {
			writeCalls++
		}
		return "", nil
	}
	t.Cleanup(func() { Exchange = prevExchange })

	ovpnTpl := "Apadana-{node}-{username}"
	res, err := PanelQuick("openvpn", Quick{ConfigName: &ovpnTpl, Restart: true})
	if err != nil {
		t.Fatalf("PanelQuick openvpn config_name failed: %v", err)
	}
	if res.Restarted {
		t.Fatal("expected zero restart when only config_name changed for OpenVPN")
	}
	if writeCalls != 0 {
		t.Fatalf("expected 0 daemon write calls, got %d", writeCalls)
	}
	if res.Settings.ConfigName != ovpnTpl || !res.Settings.CanEditConfigName {
		t.Fatalf("unexpected openvpn view: %+v", res.Settings)
	}
	if ConfigName("openvpn") != ovpnTpl {
		t.Fatalf("ConfigName(openvpn) = %q, want %q", ConfigName("openvpn"), ovpnTpl)
	}

	wgTpl := "Apadana-{username}"
	res, err = PanelQuick("wireguard", Quick{ConfigName: &wgTpl, Restart: true})
	if err != nil {
		t.Fatalf("PanelQuick wireguard config_name failed: %v", err)
	}
	if res.Restarted {
		t.Fatal("expected zero restart when only config_name changed for WireGuard")
	}
	if writeCalls != 0 {
		t.Fatalf("expected 0 daemon write calls, got %d", writeCalls)
	}
	if res.Settings.ConfigName != wgTpl || !res.Settings.CanEditConfigName {
		t.Fatalf("unexpected wireguard view: %+v", res.Settings)
	}

	empty := ""
	res, err = PanelQuick("openvpn", Quick{ConfigName: &empty, Restart: true})
	if err != nil {
		t.Fatalf("clearing openvpn config_name failed: %v", err)
	}
	if res.Restarted || res.Settings.ConfigName != "" {
		t.Fatalf("expected cleared config_name without restart, got %+v", res)
	}

	tooLong := strings.Repeat("a", 65)
	if _, err := PanelQuick("wireguard", Quick{ConfigName: &tooLong}); err == nil {
		t.Fatal("expected validation error for >64 char template")
	}
	badCtrl := "bad\nname"
	if _, err := PanelQuick("openvpn", Quick{ConfigName: &badCtrl}); err == nil {
		t.Fatal("expected validation error for control characters")
	}
}
