package nodesvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestPrivateKeyProvisionIsAccepted(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(block))
	got, err := NormalizeProvision(Provision{Name: "edge", Region: "a", SSH: SSH{Host: "192.0.2.10", AuthMethod: "key", PrivateKey: key, Fingerprint: "SHA256:x"}, Protocols: []string{"wireguard"}, PanelURL: "http://192.0.2.1:8443"})
	if err != nil || got.SSH.AuthMethod != "key" || got.SSH.PrivateKey == "" {
		t.Fatal("private key was rejected")
	}
	if _, err = NormalizeProvision(Provision{Name: "edge", Region: "a", SSH: SSH{Host: "192.0.2.10", AuthMethod: "key", PrivateKey: "not-a-key", Fingerprint: "SHA256:x"}, Protocols: []string{"wireguard"}, PanelURL: "http://192.0.2.1:8443"}); err == nil {
		t.Fatal("a broken private key was accepted")
	}
}

func TestOmittedNodePortsMatchThePreviousPanel(t *testing.T) {
	got, err := NormalizeProvision(Provision{Name: "edge", Region: "lab", SSH: SSH{Host: "192.0.2.10", Password: "secret", Fingerprint: "SHA256:x"}, Protocols: []string{"openvpn", "wireguard", "anyconnect", "l2tp"}, PanelURL: "http://192.0.2.1:8443"})
	if err != nil || got.OpenVPNPort != 1194 || got.WireGuardPort != 51821 || got.AnyConnectPort != 4443 || got.AnyConnectUDP != 4443 {
		t.Fatal("node install ports drifted")
	}
}

func TestPasswordProvisionKeepsSelectedPorts(t *testing.T) {
	got, err := NormalizeProvision(Provision{Name: "edge", Region: "lab", SSH: SSH{Host: "192.0.2.10", Password: "secret", Fingerprint: "SHA256:x"}, Protocols: []string{"wireguard", "wireguard", "openvpn"}, PanelURL: "http://192.0.2.1:8443/", OpenVPNPort: 42000})
	if err != nil || len(got.Protocols) != 2 || got.OpenVPNPort != 42000 || got.WireGuardPort != DefaultWireGuardPort || got.AnyConnectPort != 0 || got.PanelURL != "http://192.0.2.1:8000" {
		t.Fatal("provision normalization drifted")
	}
}

func TestUsedEnrollmentIsClosed(t *testing.T) {
	if EnrollmentOpen(true, time.Now().Add(time.Minute), time.Now()) != ErrConflict {
		t.Fatal("used enrollment accepted")
	}
	if EnrollmentOpen(false, time.Now().Add(-time.Second), time.Now()) != ErrConflict {
		t.Fatal("expired enrollment accepted")
	}
	if EnrollmentOpen(false, time.Now().Add(time.Minute), time.Now()) != nil {
		t.Fatal("open enrollment rejected")
	}
}

func TestNodeOriginAlwaysUsesTheDedicatedPort(t *testing.T) {
	old := PanelAddress
	PanelAddress = func() string { return "https://panel.example:8443/admin" }
	t.Cleanup(func() { PanelAddress = old })
	for raw, expected := range map[string]string{
		"": "https://panel.example:8000",
		"https://panel.example:6501/another-path": "https://panel.example:8000",
		"http://[2001:db8::1]:6501":               "http://[2001:db8::1]:8000",
		"https://owner@panel.example:8443":        "",
		"https://panel.example:8443?invalid":      "",
		"https://panel.example:8443#invalid":      "",
	} {
		if got := readyPanelURL(raw); got != expected {
			t.Errorf("input %q: got %q; want %q", raw, got, expected)
		}
	}
}
