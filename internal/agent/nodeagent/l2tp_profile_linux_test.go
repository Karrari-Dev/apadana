//go:build linux

package nodeagent

import (
	"strings"
	"testing"
)

func TestL2TPRotationPublishesOnlyL2TPIncludingSuspendedAccounts(t *testing.T) {
	key := strings.Repeat("S", 32)
	long := "Mixed" + strings.Repeat("A", 91)
	held := map[string]desiredAccount{
		"normal": {Username: "normal", Protocols: []string{"l2tp", "openvpn"}, Open: true},
		"other":  {Username: "other", Protocols: []string{"openvpn", "wireguard"}},
		long:     {Username: long, Protocols: []string{"l2tp"}, Open: false},
	}
	read := func() ([]byte, error) { return []byte(key + "\n"), nil }
	files, err := l2tpRotationProfiles(held, true, "vpn.example.test", key, read)
	if err != nil || len(files) != 2 || files[0].Username != long || files[0].Filename != "profile.l2tp.txt" || files[1].Filename != "normal.l2tp.txt" {
		t.Fatal("L2TP roster was not published with canonical filenames")
	}
	for _, file := range files {
		if file.Protocol != "l2tp" || file.Extra != key || strings.Contains(file.Content, key) {
			t.Fatal("wrong protocol or wrong key placement")
		}
	}
	for _, tc := range []struct {
		ready          bool
		addr, expected string
	}{
		{false, "vpn.example.test", key}, {true, "", key}, {true, "vpn.example.test", strings.Repeat("T", 32)},
	} {
		if rows, err := l2tpRotationProfiles(held, tc.ready, tc.addr, tc.expected, read); err == nil || len(rows) != 0 {
			t.Fatal("unconfirmed rotation produced downloadable profiles")
		}
	}
	if rows, err := l2tpRotationProfiles(nil, true, "", key, func() ([]byte, error) {
		t.Fatal("known empty roster does not need profiles")
		return nil, nil
	}); err != nil || len(rows) != 0 {
		t.Fatal("known empty roster should be a no-op")
	}
}
