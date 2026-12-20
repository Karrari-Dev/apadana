package nodesvc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"apadana.local/apadana/internal/domain/nodeendpoint"
)

const (
	DefaultOpenVPNPort    = 1194
	DefaultOpenVPNTCPPort = 1195
	DefaultWireGuardPort  = 51821
	DefaultAnyConnectPort = 4443
	EnrollmentTTL         = 30 * time.Minute
	HeartbeatLockAfter    = 2 * time.Minute
)

var (
	ErrInvalid   = errors.New("invalid node request")
	ErrPanel     = errors.New("panel address is required")
	ErrKey       = errors.New("ssh private key is not accepted")
	ErrNotFound  = errors.New("node not found")
	ErrConflict  = errors.New("node operation conflicts")
	ErrUnreached = errors.New("node server did not answer")
	ErrLogin     = errors.New("the node server refused the SSH login")
	ErrStorage   = errors.New("node storage unavailable")
)

var protocols = map[string]bool{"openvpn": true, "wireguard": true, "anyconnect": true, "l2tp": true}

type SSH struct {
	Host        string
	Port        int
	Username    string
	AuthMethod  string
	Password    string
	PrivateKey  string
	Fingerprint string
}

type Provision struct {
	Name                string
	Region              string
	Address             string
	Protocols           []string
	OpenVPNPort         int
	OpenVPNTCPPort      int
	OpenVPNTransport    string
	WireGuardPort       int
	WireGuardPool       string
	AnyConnectPort      int
	AnyConnectUDP       int
	PanelURL            string
	AssignExistingUsers bool
	SSH                 SSH
}

func (p *Provision) clear() {
	p.SSH.Password = ""
	p.SSH.PrivateKey = ""
}

func NormalizeProvision(p Provision) (Provision, error) {
	p.Name = strings.TrimSpace(p.Name)
	p.Region = strings.TrimSpace(p.Region)
	p.Address = strings.TrimSpace(p.Address)
	p.SSH.Host = strings.TrimSpace(p.SSH.Host)
	p.SSH.Username = strings.TrimSpace(p.SSH.Username)
	p.SSH.AuthMethod = strings.TrimSpace(p.SSH.AuthMethod)
	p.PanelURL = readyPanelURL(p.PanelURL)
	if p.SSH.AuthMethod == "" {
		p.SSH.AuthMethod = "password"
	}
	if p.SSH.PrivateKey != "" || p.SSH.AuthMethod == "key" {
		p.SSH.AuthMethod = "key"
		if _, err := signerFrom(p.SSH.PrivateKey, p.SSH.Password); err != nil {
			return Provision{}, ErrInvalid
		}
	} else if p.SSH.AuthMethod != "password" || strings.TrimSpace(p.SSH.Password) == "" {
		return Provision{}, ErrInvalid
	}
	if p.SSH.Port == 0 {
		p.SSH.Port = 22
	}
	if p.SSH.Username == "" {
		p.SSH.Username = "root"
	}
	if p.Address == "" {
		p.Address = p.SSH.Host
	}
	if p.OpenVPNPort == 0 {
		p.OpenVPNPort = DefaultOpenVPNPort
	}
	if p.OpenVPNTransport == "" {
		p.OpenVPNTransport = "udp"
	}
	if p.OpenVPNTransport == "both" && p.OpenVPNTCPPort == 0 {
		p.OpenVPNTCPPort = DefaultOpenVPNTCPPort
	}
	if p.WireGuardPort == 0 {
		p.WireGuardPort = DefaultWireGuardPort
	}
	if p.AnyConnectPort == 0 {
		p.AnyConnectPort = DefaultAnyConnectPort
	}
	if p.AnyConnectUDP == 0 {
		p.AnyConnectUDP = DefaultAnyConnectPort
	}
	seen := map[string]bool{}
	kept := make([]string, 0, len(p.Protocols))
	for _, item := range p.Protocols {
		item = strings.TrimSpace(item)
		if !protocols[item] || seen[item] {
			if item == "" || seen[item] {
				continue
			}
			return Provision{}, ErrInvalid
		}
		seen[item] = true
		kept = append(kept, item)
	}
	p.Protocols = kept
	if !validPanelURL(p.PanelURL) {
		return Provision{}, ErrPanel
	}
	if p.Name == "" || len(p.Name) > 96 || p.Region == "" || len(p.Region) > 64 || p.SSH.Host == "" || len(p.SSH.Host) > 255 || p.SSH.Port < 1 || p.SSH.Port > 65535 || p.SSH.Username == "" || len(p.SSH.Username) > 64 || len(p.Protocols) == 0 || p.OpenVPNTransport != "udp" && p.OpenVPNTransport != "tcp" && p.OpenVPNTransport != "both" || !validPort(p.OpenVPNPort) || (p.OpenVPNTransport == "both" && !validPort(p.OpenVPNTCPPort)) || !validPort(p.WireGuardPort) || !validPort(p.AnyConnectPort) || !validPort(p.AnyConnectUDP) || p.SSH.Fingerprint == "" {
		return Provision{}, ErrInvalid
	}
	if !seen["openvpn"] {
		p.OpenVPNPort = 0
		p.OpenVPNTCPPort = 0
	} else if p.OpenVPNTransport != "both" {
		p.OpenVPNTCPPort = 0
	}
	if !seen["wireguard"] {
		p.WireGuardPort = 0
	}
	if !seen["anyconnect"] {
		p.AnyConnectPort = 0
		p.AnyConnectUDP = 0
	}
	return p, nil
}

func validPort(port int) bool { return port >= 1 && port <= 65535 }

var PanelAddress func() string

func readyPanelURL(raw string) string {
	if strings.TrimSpace(raw) == "" && PanelAddress != nil {
		raw = PanelAddress()
	}
	return nodeendpoint.Origin(raw)
}

func validPanelURL(raw string) bool { return raw != "" && nodeendpoint.Origin(raw) == raw }

func NewSecret() (string, [32]byte, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, err
	}
	text := hex.EncodeToString(raw[:])
	return text, sha256.Sum256([]byte(text)), nil
}

func HashSecret(text string) [32]byte { return sha256.Sum256([]byte(text)) }

func EnrollmentOpen(used bool, expires, now time.Time) error {
	if used || !expires.After(now) {
		return ErrConflict
	}
	return nil
}
