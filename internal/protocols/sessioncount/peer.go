package sessioncount

func PeerArgs(iface, key, address string, stop, present bool, have string) ([]string, bool) {
	if iface == "" || key == "" {
		return nil, false
	}
	if stop {
		if !present {
			return nil, false
		}
		return []string{"set", iface, "peer", key, "remove"}, true
	}
	if address == "" {
		return nil, false
	}
	want := address + "/32"
	if present && have == want {
		return nil, false
	}
	return []string{"set", iface, "peer", key, "allowed-ips", want}, true
}

func GateArgs(iface, key string, present bool, have string) ([]string, bool) {
	if iface == "" || key == "" {
		return nil, false
	}
	if present && (have == "" || have == "(none)") {
		return nil, false
	}
	return []string{"set", iface, "peer", key, "allowed-ips", ""}, true
}
