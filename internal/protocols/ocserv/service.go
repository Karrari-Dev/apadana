package ocserv

import (
	"apadana.local/apadana/internal/domain/vpnpool"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"apadana.local/apadana/internal/domain/command"
)

type Settings struct {
	Address, Device, Network, Mask string
	Port                           int
}

func ProductSettings() Settings {
	return Settings{Address: "0.0.0.0", Port: 41143, Device: "apocs0", Network: vpnpool.Network(vpnpool.PanelAnyConnect), Mask: vpnpool.Mask(vpnpool.PanelAnyConnect)}
}

func productSettings(s Settings) bool {
	want := ProductSettings()
	return s.Address == want.Address && s.Port == want.Port && s.Device == want.Device && s.Network == want.Network && s.Mask == want.Mask
}

func validSettings(s Settings) bool {
	if s.Port < 1024 || s.Port > 65534 || forbiddenPort(s.Port) {
		return false
	}
	if productSettings(s) {
		return true
	}
	if s.Mask != "255.255.255.0" || s.Address != "127.0.0.1" || s.Device != "ocstmp0" || s.Network != "10.77.41.0" {
		return false
	}
	return !forbiddenPort(s.Port + 1)
}

type Login struct {
	Name     string
	Password []byte
}

func validLogins(logins []Login) bool {
	seen := map[string]bool{}
	for _, login := range logins {
		if !command.ValidLoginName(login.Name) || seen[login.Name] || !PasswordAccepted(login.Password) {
			return false
		}
		seen[login.Name] = true
	}
	return true
}

func forbiddenPort(port int) bool {
	switch port {
	case 8443, 41194, 51820:
		return true
	default:
		return false
	}
}

func ListenerPort(port int) bool {
	switch port {
	case 22, 53, 80, 443, 3306, 5432, 6379, 8000, 8090, 8443, 41194, 51820:
		return false
	default:
		return port >= 1024 && port <= 65534
	}
}

func reservedDirectory(dir string) bool {
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	for _, banned := range []string{"/var/lib/apadana/openvpn", "/var/lib/apadana/ocserv", "/etc/ocserv", "/etc/openvpn"} {
		if clean == banned || strings.HasPrefix(clean, banned+"/") {
			return true
		}
	}
	return false
}

func runnableDirectory(dir string) bool {
	if dir == "" || !filepath.IsAbs(dir) || strings.ContainsAny(dir, " \t\r\n\"'") {
		return false
	}
	clean := strings.TrimRight(strings.ReplaceAll(filepath.Clean(dir), "\\", "/"), "/")
	if clean == "/var/lib/apadana/ocserv" {
		return true
	}
	return !reservedDirectory(dir)
}

func udpPort(s Settings) int {
	if productSettings(s) {
		return s.Port
	}
	return s.Port + 1
}

func sessionCeilings(s Settings) (clients, same int) {
	if productSettings(s) {
		return 0, 0
	}
	return 4, 2
}

func renderConfig(dir string, s Settings) string {
	clients, same := sessionCeilings(s)
	body := fmt.Sprintf(`auth = "plain[passwd=%s/passwd]"
tcp-port = %d
udp-port = %d
listen-host = %s
server-cert = %s/server.crt
server-key = %s/server.key
device = %s
ipv4-network = %s
ipv4-netmask = %s
max-clients = %d
max-same-clients = %d
keepalive = 30
dpd = 15
mobile-dpd = 15
try-mtu-discovery = false
tls-priorities = "NORMAL:%%SERVER_PRECEDENCE:%%COMPAT:-VERS-SSL3.0"
socket-file = %s/ocserv.sock
occtl-socket-file = %s/occtl.sock
pid-file = %s/ocserv.pid
log-level = 2
use-occtl = true
connect-script = %s/connect
disconnect-script = %s/disconnect
isolate-workers = false
predictable-ips = true
default-domain = example.test
ipv4-dns = 1.1.1.1
%s
cisco-client-compat = true
`, dir, s.Port, udpPort(s), s.Address, dir, dir, s.Device, s.Network, s.Mask, clients, same, dir, dir, dir, dir, dir, tunnelRoutes(s))
	if productSettings(s) {
		body += fmt.Sprintf("config-per-user = %s/per-user\n", dir)
	}
	return body
}

func DisplayConfig(tcp, udp int) string {
	if !ListenerPort(tcp) {
		tcp = ProductSettings().Port
	}
	if !ListenerPort(udp) {
		udp = ProductSettings().Port
	}
	return installedConfig("/var/lib/apadana/ocserv", tcp, udp)
}

func installedConfig(dir string, tcp, udp int) string {
	if !ListenerPort(tcp) {
		tcp = ProductSettings().Port
	}
	if !ListenerPort(udp) {
		udp = ProductSettings().Port
	}
	base := strconv.Itoa(ProductSettings().Port)
	body := renderConfig(dir, ProductSettings())
	body = strings.Replace(body, "tcp-port = "+base+"\n", "tcp-port = "+strconv.Itoa(tcp)+"\n", 1)
	body = strings.Replace(body, "udp-port = "+base+"\n", "udp-port = "+strconv.Itoa(udp)+"\n", 1)
	return body
}

func installedPorts(current []byte) (int, int) {
	tcp, udp := ProductSettings().Port, ProductSettings().Port
	if text, err := oneLine(current, "tcp-port"); err == nil {
		if port, conv := strconv.Atoi(text); conv == nil && ListenerPort(port) {
			tcp = port
		}
	}
	if text, err := oneLine(current, "udp-port"); err == nil {
		if port, conv := strconv.Atoi(text); conv == nil && ListenerPort(port) {
			udp = port
		}
	}
	return tcp, udp
}

func tunnelRoutes(s Settings) string {
	if productSettings(s) {
		return "tunnel-all-dns = true\nroute = default"
	}
	return fmt.Sprintf("tunnel-all-dns = false\nroute = %s/%s\nno-route = 0.0.0.0/0.0.0.0", s.Network, s.Mask)
}

func AcceptableCertificateHost(name string) bool { return validCertificateName(name) }

func validCertificateName(name string) bool {
	if name == "" || len(name) > 253 || strings.ContainsAny(name, " \t\r\n#\"'\\/%:") {
		return false
	}
	if ip := net.ParseIP(name); ip != nil {
		return ip.To4() != nil && ip.String() == name && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLoopback()
	}
	if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}
