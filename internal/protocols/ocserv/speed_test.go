package ocserv

import "testing"

func TestSpeedStaysOnTheAnyConnectTunnel(t *testing.T) {
	name, ok := ingressName("apocs0")
	if !ok || name != "ocsifb0" {
		t.Fatal("the product upload device was not chosen")
	}
	name, ok = ingressName("ocstmp0")
	if !ok || name != "iocstmp0" {
		t.Fatal("the temporary upload device was not chosen")
	}
	if _, ok = ingressName("apdwg0"); ok {
		t.Fatal("the wireguard device was accepted")
	}
	if _, ok = ingressName("apovpn0"); ok {
		t.Fatal("the openvpn device was accepted")
	}
	if _, ok = ingressName("apd123"); ok {
		t.Fatal("a wireguard helper was accepted")
	}
	if err := speedTarget("apocs00", "10.72.0.0", "10.72.0.2"); err != nil {
		t.Fatal("a product client address was refused")
	}
	if err := speedTarget("ocstmp00", "10.77.41.0", "10.77.41.2"); err != nil {
		t.Fatal("a temporary client address was refused")
	}
	for _, target := range []struct{ device, network, address string }{
		{"apdwg0", "10.66.10.0", "10.66.10.2"},
		{"apovpn0", "10.71.0.0", "10.71.0.2"},
		{"apocs0", "10.72.0.0", "10.71.0.2"},
		{"apocs0", "10.72.0.0", "10.72.0.1"},
		{"apocs0", "10.72.0.0", "10.72.255.255"},
		{"apocs0", "10.72.0.0", "10.66.10.2"},
		{"ocstmp0", "10.72.0.0", "10.72.0.2"},
	} {
		if speedTarget(target.device, target.network, target.address) == nil {
			t.Fatal("another tunnel was accepted")
		}
	}
	device, network, err := configuredTunnel("device = apocs0\nipv4-network = 10.72.0.0\n")
	if err != nil || device != "apocs0" || network != "10.72.0.0" {
		t.Fatal("the product tunnel was not read")
	}
	if _, _, err = configuredTunnel("device = apovpn0\nipv4-network = 10.77.30.0\n"); err == nil {
		t.Fatal("the openvpn tunnel was accepted")
	}
	body := renderConfig("/tmp/ocserv-proof", Settings{Address: "127.0.0.1", Port: 11948, Device: "ocstmp0", Network: "10.77.41.0", Mask: "255.255.255.0"})
	device, network, err = configuredTunnel(body)
	if err != nil || device != "ocstmp0" || network != "10.77.41.0" {
		t.Fatal("the temporary config was not a speed target")
	}
}

func TestSessionAddressStaysWithTheAccount(t *testing.T) {
	name := "11111111-1111-4111-8111-111111111111"
	body := []byte(`[{"Username":"` + name + `","IPv4":"10.77.31.5","Device":"apocs00"}]`)
	got, err := parseUserAddresses(body)
	if err != nil || len(got[name]) != 1 || got[name][0].Address != "10.77.31.5" || got[name][0].Device != "apocs00" {
		t.Fatal("the session address was dropped")
	}
	if _, err = parseUserAddresses([]byte(`[{"Username":"` + name + `","IPv4":"10.77.31.5","Device":"apocs00"},{"Username":"` + name + `","IPv4":"10.77.31.5","Device":"apocs00"}]`)); err == nil {
		t.Fatal("one address was accepted twice")
	}
	if _, err = parseUserAddresses([]byte(`{"Username":"bad name","IPv4":"10.77.31.5","Device":"apocs00"}`)); err == nil {
		t.Fatal("an unnamed session was accepted")
	}
	if _, err = parseUserAddresses([]byte(`{"Username":"` + name + `","IPv4":"10.77.31.5","Device":"apovpn0"}`)); err == nil {
		t.Fatal("another tunnel was accepted")
	}
	empty, err := parseUserAddresses([]byte("user or ID not found\n"))
	if err != nil || len(empty) != 0 {
		t.Fatal("a missing session invented an address")
	}
}
