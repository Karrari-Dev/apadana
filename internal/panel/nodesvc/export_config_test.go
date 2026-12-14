package nodesvc

import (
	"strings"
	"testing"
)

func TestLongOpenVPNConfigAcceptsOnlyTheExactCaseCanonicalName(t *testing.T) {
	username := "Exact" + strings.Repeat("Z", 91)
	canonical := ClientConfig{Username: username, Protocol: "openvpn", Filename: username + ".ovpn", Content: "profile"}
	if !validConfig(canonical) {
		t.Fatal("valid long OpenVPN name rejected")
	}
	canonical.Filename = strings.ToLower(username) + ".ovpn"
	if validConfig(canonical) {
		t.Fatal("wrong case accepted")
	}
}

func TestL2TPStorageAcceptsOnlyCanonicalOverBudgetFallback(t *testing.T) {
	username := "Exact" + strings.Repeat("Z", 67)
	row := ClientConfig{Username: username, Protocol: "l2tp", Filename: "profile.l2tp.txt", Content: "profile"}
	if !validConfig(row) {
		t.Fatal("long L2TP fallback rejected")
	}
	row.Username = "Exact"
	if validConfig(row) {
		t.Fatal("short L2TP name accepted fallback")
	}
}

func TestOpenVPNStorageUsesCanonicalBudgetAndRejectsDuplicate(t *testing.T) {
	for _, size := range []int{75, 76, 96} {
		username := "Exact" + strings.Repeat("Z", size-5)
		row := ClientConfig{Username: username, Protocol: "openvpn", Filename: username + ".ovpn", Content: "profile"}
		normalized, ok := storageConfigs([]ClientConfig{row})
		if !ok || len(normalized) != 1 || len(normalized[0].Filename) > 80 || (size <= 75) != (normalized[0].Filename == row.Filename) {
			t.Fatal("canonical filename was not normalized to the storage budget")
		}
		if _, ok := storageConfigs([]ClientConfig{row, normalized[0]}); ok {
			t.Fatal("multiple OpenVPN configs were accepted")
		}
	}
	for _, name := range []string{"../Exact.ovpn", "exact.ovpn", "profile.ovpn", "Exact.txt"} {
		if validConfig(ClientConfig{Username: "Exact", Protocol: "openvpn", Filename: name, Content: "profile"}) {
			t.Fatal("invalid OpenVPN filename was accepted")
		}
	}
}
