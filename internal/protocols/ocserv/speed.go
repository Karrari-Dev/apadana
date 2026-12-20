package ocserv

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/vpnpool"

	"apadana.local/apadana/internal/domain/command"
)

type SpeedLimit struct {
	Name string
	Kbps *int64
}

type SpeedLimiter interface {
	ApplySpeeds(limits []SpeedLimit) error
	MergeSpeeds(limits []SpeedLimit) error
}

func burstFor(kbps int64) int64 {
	value := kbps * 1000 / 8 / 100
	if value < 1600 {
		return 1600
	}
	return value
}

func ingressName(device string) (string, bool) {
	switch {
	case speedDevice("apocs0", device):
		return "ocsifb0", true
	case speedDevice("ocstmp0", device):
		return "iocstmp0", true
	default:
		return "", false
	}
}

func speedDevice(prefix, device string) bool {
	if device == prefix {
		return true
	}
	if !strings.HasPrefix(device, prefix) || len(device) <= len(prefix) || len(device) > 15 {
		return false
	}
	for _, c := range device[len(prefix):] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func allowedTunnel(device, network string) bool {
	return device == "apocs0" && network == vpnpool.Network(vpnpool.PanelAnyConnect) || device == "ocstmp0" && network == "10.77.41.0"
}

func configuredTunnel(body string) (string, string, error) {
	var device, network string
	for _, line := range strings.Split(body, "\n") {
		switch {
		case strings.HasPrefix(line, "device = "):
			if device != "" {
				return "", "", ErrInvalid
			}
			device = strings.TrimPrefix(line, "device = ")
		case strings.HasPrefix(line, "ipv4-network = "):
			if network != "" {
				return "", "", ErrInvalid
			}
			network = strings.TrimPrefix(line, "ipv4-network = ")
		}
	}
	if !allowedTunnel(device, network) {
		return "", "", ErrInvalid
	}
	return device, network, nil
}

func speedTarget(device, network, address string) error {
	prefix := ""
	var pool netip.Prefix
	switch network {
	case vpnpool.Network(vpnpool.PanelAnyConnect):
		prefix, pool = "apocs0", vpnpool.PanelAnyConnect
	case "10.77.41.0":
		prefix, pool = "ocstmp0", netip.MustParsePrefix("10.77.41.0/24")
	}
	if prefix == "" || !speedDevice(prefix, device) || strings.HasPrefix(device, "apd") || device == "apdwg0" || device == "apovpn0" || device == "apovpn1" {
		return ErrInvalid
	}
	if !canonicalIPv4(address) {
		return ErrInvalid
	}
	if !vpnpool.Contains(pool, address) || address == vpnpool.LastClient(pool).Next().String() {
		return ErrInvalid
	}
	if _, ok := vpnpool.HostIndex(address); !ok {
		return ErrInvalid
	}
	return nil
}

func classToken(address string) (string, bool) {
	index, ok := vpnpool.HostIndex(address)
	if !ok {
		return "", false
	}
	return strconv.FormatUint(uint64(index), 16), true
}

func canonicalIPv4(host string) bool {
	ip := net.ParseIP(host).To4()
	return ip != nil && ip.String() == host && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.Equal(net.IPv4bcast)
}

func parseUserAddresses(body []byte) (map[string][]sessionPeer, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("{}")) || bytes.Contains(trimmed, []byte("user or ID not found")) {
		return map[string][]sessionPeer{}, nil
	}
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, ErrDaemon
	}
	rows := []map[string]any{}
	switch item := decoded.(type) {
	case map[string]any:
		rows = append(rows, item)
	case []any:
		for _, raw := range item {
			object, ok := raw.(map[string]any)
			if !ok {
				return nil, ErrDaemon
			}
			rows = append(rows, object)
		}
	default:
		return nil, ErrDaemon
	}
	out := map[string][]sessionPeer{}
	seen := map[string]bool{}
	for _, object := range rows {
		name, _ := object["Username"].(string)
		address, _ := object["IPv4"].(string)
		device, _ := object["Device"].(string)
		if !command.ValidLoginName(name) || !canonicalIPv4(address) || (!speedDevice("apocs0", device) && !speedDevice("ocstmp0", device)) || seen[address] {
			return nil, ErrDaemon
		}
		seen[address] = true
		out[name] = append(out[name], sessionPeer{Address: address, Device: device})
	}
	return out, nil
}

type sessionPeer struct {
	Address, Device string
}
