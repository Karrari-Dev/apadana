package ocserv

import "testing"

func TestSpeedDeviceAcceptsEverySessionIndex(t *testing.T) {
	for _, device := range []string{"apocs0", "apocs00", "apocs09", "apocs010", "apocs0199", "apocs012345678"} {
		if !speedDevice("apocs0", device) {
			t.Fatal("refused", device)
		}
	}
	for _, device := range []string{"apocs", "apocs0x", "apocs01a", "apdwg0", "apocs01234567890", "ocstmp00"} {
		if speedDevice("apocs0", device) {
			t.Fatal("accepted", device)
		}
	}
	body := []byte(`[{"Username":"lt321","IPv4":"10.72.245.169","Device":"apocs010"},{"Username":"lt322","IPv4":"10.72.212.54","Device":"apocs01"}]`)
	got, err := parseUserAddresses(body)
	if err != nil || len(got["lt321"]) != 1 || got["lt321"][0].Device != "apocs010" {
		t.Fatal(got, err)
	}
}
