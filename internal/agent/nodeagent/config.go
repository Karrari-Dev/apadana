package nodeagent

import (
	"encoding/json"
	"os"
	"strings"

	"apadana.local/apadana"
	"apadana.local/apadana/internal/panel/nodesvc"
)

const configPath = "/etc/apadana/node-agent.json"

var version = apadana.ReleaseVersion()

var stateDir = "/var/lib/apadana/node"

type Config struct {
	PanelURL         string   `json:"panel_url"`
	Credential       string   `json:"credential"`
	Protocols        []string `json:"protocols"`
	OpenVPNPort      int      `json:"openvpn_port"`
	OpenVPNTCPPort   int      `json:"openvpn_tcp_port,omitempty"`
	OpenVPNTransport string   `json:"openvpn_transport"`
	WireGuardPort    int      `json:"wireguard_port"`
	WireGuardPool    string   `json:"wireguard_pool"`
	AnyConnectPort   int      `json:"anyconnect_port"`
	AnyConnectUDP    int      `json:"anyconnect_port_udp"`
	Pin              string   `json:"pin"`
	L2TPPSK          string   `json:"-"`
}

func (c Config) selected(name string) bool {
	for _, item := range c.Protocols {
		if item == name {
			return true
		}
	}
	return false
}

func normalize(c Config) (Config, error) {
	c.PanelURL = strings.TrimRight(strings.TrimSpace(c.PanelURL), "/")
	c.OpenVPNTransport = strings.TrimSpace(c.OpenVPNTransport)
	seen := map[string]bool{}
	kept := make([]string, 0, len(c.Protocols))
	for _, item := range c.Protocols {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		if item != "openvpn" && item != "wireguard" && item != "anyconnect" && item != "l2tp" {
			return Config{}, nodesvc.ErrInvalid
		}
		seen[item] = true
		kept = append(kept, item)
	}
	c.Protocols = kept
	if len(kept) == 0 || (c.PanelURL != "" && !strings.HasPrefix(c.PanelURL, "http://") && !strings.HasPrefix(c.PanelURL, "https://")) {
		return Config{}, nodesvc.ErrInvalid
	}
	if c.PanelURL == "" {
		return Config{}, nodesvc.ErrPanel
	}
	if seen["openvpn"] {
		if c.OpenVPNPort == 0 {
			c.OpenVPNPort = nodesvc.DefaultOpenVPNPort
		}
		if c.OpenVPNTransport == "" {
			c.OpenVPNTransport = "udp"
		}
		if c.OpenVPNTransport == "both" && c.OpenVPNTCPPort == 0 {
			c.OpenVPNTCPPort = nodesvc.DefaultOpenVPNTCPPort
		}
		if c.OpenVPNPort < 1 || c.OpenVPNPort > 65535 || (c.OpenVPNTransport != "udp" && c.OpenVPNTransport != "tcp" && c.OpenVPNTransport != "both") || (c.OpenVPNTransport == "both" && (c.OpenVPNTCPPort < 1 || c.OpenVPNTCPPort > 65535)) {
			return Config{}, nodesvc.ErrInvalid
		}
	}
	if seen["wireguard"] {
		if c.WireGuardPort == 0 {
			c.WireGuardPort = nodesvc.DefaultWireGuardPort
		}
		if c.WireGuardPort < 1 || c.WireGuardPort > 65535 {
			return Config{}, nodesvc.ErrInvalid
		}
	}
	if seen["wireguard"] || strings.TrimSpace(c.WireGuardPool) != "" {
		parsed, err := parseNodePool(c.WireGuardPool)
		if err != nil {
			return Config{}, nodesvc.ErrInvalid
		}
		c.WireGuardPool = parsed.String()
	}
	if seen["anyconnect"] {
		if c.AnyConnectPort == 0 {
			c.AnyConnectPort = nodesvc.DefaultAnyConnectPort
		}
		if c.AnyConnectUDP == 0 {
			c.AnyConnectUDP = nodesvc.DefaultAnyConnectPort
		}
		if c.AnyConnectPort < 1 || c.AnyConnectPort > 65535 || c.AnyConnectUDP < 1 || c.AnyConnectUDP > 65535 {
			return Config{}, nodesvc.ErrInvalid
		}
	}
	return c, nil
}

func loadConfig() (Config, error) {
	body, err := os.ReadFile(configPath)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err = json.Unmarshal(body, &cfg); err != nil {
		return Config{}, err
	}
	return normalize(cfg)
}

func saveConfig(cfg Config) error {
	body, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err = os.MkdirAll("/etc/apadana", 0700); err != nil {
		return err
	}
	return os.WriteFile(configPath, append(body, '\n'), 0600)
}
